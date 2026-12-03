const test = require('node:test');
const assert = require('node:assert/strict');
const { createMailer, renderTemplate, htmlTemplate, escapeHtml, MailError } = require('../src');

// A scripted fake fetch: each call pops the next response.
function fakeFetch(responses) {
  const calls = [];
  const fn = async (url, init) => {
    calls.push({ url, init });
    const r = responses.shift();
    if (r instanceof Error) throw r;
    return {
      status: r.status,
      ok: r.status >= 200 && r.status < 300,
      headers: { get: (k) => (r.headers || {})[k.toLowerCase()] ?? null },
      json: async () => r.body || {},
    };
  };
  fn.calls = calls;
  return fn;
}
const base = (fetch, extra = {}) =>
  createMailer({ apiKey: 're_secret_key', from: 'Shop <no-reply@example.com>', fetch, sleep: async () => {}, ...extra });
const msg = { to: 'a@example.com', subject: 'Hi', html: '<p>x</p>' };

test('sends and returns id, with bearer + idempotency key', async () => {
  const f = fakeFetch([{ status: 200, body: { id: 'abc' } }]);
  const r = await base(f).send(msg);
  assert.equal(r.id, 'abc');
  const { url, init } = f.calls[0];
  assert.equal(url, 'https://api.resend.com/emails');
  assert.equal(init.headers.Authorization, 'Bearer re_secret_key');
  assert.ok(init.headers['Idempotency-Key']);
  const body = JSON.parse(init.body);
  assert.deepEqual(body.to, ['a@example.com']);
  assert.equal(body.from, 'Shop <no-reply@example.com>');
});

test('retries 429 and 5xx with the same idempotency key', async () => {
  const f = fakeFetch([{ status: 429 }, { status: 503 }, { status: 200, body: { id: 'z' } }]);
  const r = await base(f).send(msg);
  assert.equal(r.id, 'z');
  assert.equal(f.calls.length, 3);
  const keys = new Set(f.calls.map((c) => c.init.headers['Idempotency-Key']));
  assert.equal(keys.size, 1);
});

test('retries network errors', async () => {
  const f = fakeFetch([new Error('ECONNRESET'), { status: 200, body: { id: 'n' } }]);
  assert.equal((await base(f).send(msg)).id, 'n');
});

test('gives up after retries and does not leak the key', async () => {
  const f = fakeFetch([{ status: 500 }, { status: 500 }, { status: 500 }]);
  await assert.rejects(base(f, { retries: 2 }).send(msg), (e) => {
    assert.ok(e instanceof MailError);
    assert.equal(e.status, 500);
    assert.ok(!String(e.message).includes('re_secret_key'));
    return true;
  });
  assert.equal(f.calls.length, 3);
});

test('4xx other than 429 fails without retry', async () => {
  const f = fakeFetch([{ status: 422, body: { message: 'bad' } }]);
  await assert.rejects(base(f).send(msg), (e) => e.status === 422);
  assert.equal(f.calls.length, 1);
});

test('Retry-After is honoured but capped by maxDelayMs', async () => {
  const delays = [];
  const f = fakeFetch([{ status: 429, headers: { 'retry-after': '9999' } }, { status: 200, body: { id: '1' } }]);
  await base(f, { maxDelayMs: 3000, sleep: async (ms) => delays.push(ms) }).send(msg);
  assert.deepEqual(delays, [3000]);
});

test('exponential backoff without Retry-After', async () => {
  const delays = [];
  const f = fakeFetch([{ status: 500 }, { status: 500 }, { status: 200, body: { id: '1' } }]);
  await base(f, { retryDelayMs: 100, sleep: async (ms) => delays.push(ms) }).send(msg);
  assert.deepEqual(delays, [100, 200]);
});

test('dry-run does not call fetch and fills outbox', async () => {
  const f = fakeFetch([]);
  const m = base(f, { dryRun: true });
  const r = await m.send(msg);
  assert.equal(r.dryRun, true);
  assert.equal(f.calls.length, 0);
  assert.equal(m.outbox.length, 1);
  assert.equal(m.outbox[0].subject, 'Hi');
});

test('dry-run still validates', async () => {
  const m = base(fakeFetch([]), { dryRun: true });
  await assert.rejects(m.send({ ...msg, to: 'nope' }), MailError);
});

test('header injection is rejected', async () => {
  const m = base(fakeFetch([]));
  await assert.rejects(m.send({ ...msg, subject: 'Hi\r\nBcc: evil@x.com' }), /line break/);
  await assert.rejects(m.send({ ...msg, to: 'a@example.com\nbcc:b@x.com' }), MailError);
  await assert.rejects(m.send({ ...msg, replyTo: 'a@x.com\r\nX: 1' }), MailError);
});

test('recipient limits and shape', async () => {
  const m = base(fakeFetch([]));
  await assert.rejects(m.send({ ...msg, to: [] }), MailError);
  const many = Array.from({ length: 51 }, (_, i) => `u${i}@example.com`);
  await assert.rejects(m.send({ ...msg, to: many }), /at most 50/);
  await assert.rejects(m.send({ ...msg, to: 'a b@example.com' }), MailError);
  await assert.rejects(m.send({ ...msg, to: 'x'.repeat(250) + '@example.com' }), MailError);
});

test('needs a body and a subject; body size capped', async () => {
  const m = base(fakeFetch([]), { maxBodyBytes: 100 });
  await assert.rejects(m.send({ to: 'a@example.com', subject: 'x' }), /html or text/);
  await assert.rejects(m.send({ to: 'a@example.com', html: 'x' }), /subject/);
  await assert.rejects(m.send({ ...msg, html: 'x'.repeat(101) }), /too large/);
});

test('option validation', () => {
  assert.throws(() => createMailer({ from: 'a@b.co' }), /apiKey/);
  assert.throws(() => createMailer({ apiKey: 'k' }), /from/);
  assert.throws(() => createMailer({ apiKey: 'k', from: 'a@b.co', retries: -1 }), /retries/);
  assert.throws(() => createMailer({ apiKey: 'k', from: 'a@b.co', retries: 99 }), /retries/);
  assert.throws(() => createMailer({ apiKey: 'k', from: 'a@b.co', timeoutMs: 0 }), /timeoutMs/);
  assert.throws(() => createMailer({ apiKey: 'k', from: 'a@b.co', baseUrl: 'http://evil.example.com' }), /https/);
  assert.doesNotThrow(() => createMailer({ apiKey: 'k', from: 'a@b.co', baseUrl: 'http://localhost:8080' }));
});

test('dryRun does not need an apiKey', () => {
  assert.doesNotThrow(() => createMailer({ from: 'a@b.co', dryRun: true }));
});

test('escapeHtml and templates', () => {
  assert.equal(escapeHtml(`<a href="x">'&'</a>`), '&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;');
  assert.equal(renderTemplate('Hi {{ name }}!', { name: '<b>Bob</b>' }), 'Hi &lt;b&gt;Bob&lt;/b&gt;!');
  assert.throws(() => renderTemplate('Hi {{name}}', {}), /name/);
  const who = '<script>';
  assert.equal(htmlTemplate`<p>${who}</p>`, '<p>&lt;script&gt;</p>');
});

test('sendTemplate renders with escaping then sends', async () => {
  const f = fakeFetch([{ status: 200, body: { id: 't' } }]);
  const m = base(f, { templates: { hello: { subject: 'Hello {{name}}', html: '<p>Hi {{name}}</p>' } } });
  await m.sendTemplate('hello', { to: 'a@example.com', vars: { name: '<x>' } });
  const body = JSON.parse(f.calls[0].init.body);
  assert.equal(body.html, '<p>Hi &lt;x&gt;</p>');
  await assert.rejects(m.sendTemplate('nope', { to: 'a@example.com', vars: {} }), /template/);
});

test('200 with an unreadable body is a success: the mail is out, no retry, no throw', async () => {
  const calls = [];
  const fetch = async () => {
    calls.push(1);
    return { status: 200, ok: true, headers: { get: () => null }, json: async () => { throw new SyntaxError('bad json'); } };
  };
  const res = await base(fetch).send(msg);
  assert.equal(res.id, undefined);
  assert.equal(calls.length, 1);
});

test('dry-run outbox is capped', async () => {
  const mailer = createMailer({ dryRun: true, from: 'a@example.com', maxOutbox: 3 });
  for (let i = 0; i < 10; i++) await mailer.send(msg);
  assert.equal(mailer.outbox.length, 3);
  assert.throws(() => createMailer({ dryRun: true, from: 'a@example.com', maxOutbox: 0 }), MailError);
});
