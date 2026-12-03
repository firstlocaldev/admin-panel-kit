const crypto = require('crypto');
const { MailError } = require('./errors');
const { renderTemplate } = require('./template');
const { assertAddress, validateMessage, assertIntInRange } = require('./validate');

const DEFAULTS = {
  baseUrl: 'https://api.resend.com',
  retries: 2,
  retryDelayMs: 500,
  maxDelayMs: 10000,
  timeoutMs: 10000,
  maxRecipients: 50,
  maxBodyBytes: 1024 * 1024,
  maxOutbox: 1000, // dry-run only: oldest mails are dropped beyond this
};
const MAX_RETRIES = 10;
const MAX_TIMEOUT_MS = 120000;
const MAX_RECIPIENTS_LIMIT = 1000;
const MAX_OUTBOX_LIMIT = 100000;

const defaultSleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const isRetryable = (status) => status === 429 || status >= 500;

function checkOptions(o) {
  if (!o.dryRun && (typeof o.apiKey !== 'string' || !o.apiKey)) {
    throw new MailError('Option "apiKey" is required (or use dryRun: true).');
  }
  assertAddress(o.from, 'from');
  assertIntInRange(o.retries, 'retries', 0, MAX_RETRIES);
  assertIntInRange(o.maxDelayMs, 'maxDelayMs', 0, MAX_TIMEOUT_MS);
  assertIntInRange(o.retryDelayMs, 'retryDelayMs', 0, o.maxDelayMs);
  assertIntInRange(o.timeoutMs, 'timeoutMs', 1, MAX_TIMEOUT_MS);
  assertIntInRange(o.maxRecipients, 'maxRecipients', 1, MAX_RECIPIENTS_LIMIT);
  assertIntInRange(o.maxOutbox, 'maxOutbox', 1, MAX_OUTBOX_LIMIT);
  const url = new URL(o.baseUrl);
  const local = ['localhost', '127.0.0.1'].includes(url.hostname);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && local)) {
    throw new MailError('Option "baseUrl" must use https (http only for localhost).');
  }
}

function createMailer(options = {}) {
  const o = { ...DEFAULTS, dryRun: false, fetch: globalThis.fetch, sleep: defaultSleep, templates: {}, logger: null, ...options };
  checkOptions(o);
  const outbox = [];
  let dryRunCount = 0;

  // Retry-After (seconds) beats our own backoff, but is capped so a hostile
  // or buggy server cannot park the process for hours.
  function delayFor(attempt, response) {
    const asked = response ? Number(response.headers.get('retry-after')) : NaN;
    const wanted = Number.isFinite(asked) && asked > 0 ? asked * 1000 : o.retryDelayMs * 2 ** attempt;
    return Math.min(wanted, o.maxDelayMs);
  }

  function post(body, idempotencyKey) {
    return o.fetch(`${o.baseUrl}/emails`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${o.apiKey}`, 'Content-Type': 'application/json', 'Idempotency-Key': idempotencyKey },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(o.timeoutMs),
    });
  }

  async function send(msg) {
    const to = validateMessage(msg, o);
    const body = { from: o.from, to, subject: msg.subject, html: msg.html, text: msg.text, reply_to: msg.replyTo };
    if (o.dryRun) {
      outbox.push({ ...body });
      if (outbox.length > o.maxOutbox) outbox.shift();
      dryRunCount += 1;
      return { id: `dry-run-${dryRunCount}`, dryRun: true };
    }
    // One key for all attempts: a retry after a lost answer must not mail twice.
    const idempotencyKey = msg.idempotencyKey || crypto.randomUUID();
    let lastError;
    for (let attempt = 0; attempt <= o.retries; attempt++) {
      let response;
      try {
        response = await post(body, idempotencyKey);
      } catch (cause) {
        lastError = new MailError(`Network error while sending: ${cause.message}`, { cause });
      }
      if (response && response.ok) {
        // The mail is already accepted: an unreadable answer must not look like a failure (a retry would send twice).
        const accepted = await response.json().catch(() => ({}));
        return { id: accepted && accepted.id };
      }
      if (response) {
        const info = await response.json().catch(() => ({}));
        const detail = info.message ? `: ${info.message}` : '';
        lastError = new MailError(`Resend answered ${response.status}${detail}`, { status: response.status });
        if (!isRetryable(response.status)) throw lastError;
      }
      if (attempt < o.retries) {
        if (o.logger) o.logger('retry', { attempt: attempt + 1, status: lastError.status });
        await o.sleep(delayFor(attempt, response));
      }
    }
    throw lastError;
  }

  function sendTemplate(name, { to, vars = {}, replyTo, idempotencyKey } = {}) {
    const t = o.templates[name];
    if (!t) return Promise.reject(new MailError(`Unknown template "${name}". Add it to the "templates" option.`));
    return send({
      to,
      replyTo,
      idempotencyKey,
      subject: renderTemplate(t.subject, vars, { escape: false }),
      html: t.html && renderTemplate(t.html, vars),
      text: t.text && renderTemplate(t.text, vars, { escape: false }),
    });
  }

  return { send, sendTemplate, outbox };
}

module.exports = { createMailer };
