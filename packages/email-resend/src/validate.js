const { MailError } = require('./errors');

const MAX_ADDRESS_LENGTH = 254; // RFC 5321
const MAX_SUBJECT_LENGTH = 998; // RFC 5322 line limit
const SIMPLE_ADDRESS = /^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/;
const CONTROL_CHARS = /[\r\n\0]/;

function assertNoLineBreaks(value, field) {
  if (CONTROL_CHARS.test(value)) {
    throw new MailError(`"${field}" must not contain a line break (header injection).`);
  }
}

// Accepts "a@b.co" or "Name <a@b.co>".
function assertAddress(value, field) {
  if (typeof value !== 'string' || !value) throw new MailError(`"${field}" must be a non-empty string.`);
  assertNoLineBreaks(value, field);
  const m = value.match(/<([^>]+)>\s*$/);
  const address = m ? m[1] : value;
  if (address.length > MAX_ADDRESS_LENGTH || !SIMPLE_ADDRESS.test(address)) {
    throw new MailError(`"${field}" is not a valid email address.`);
  }
}

function normalizeRecipients(to, maxRecipients) {
  const list = Array.isArray(to) ? to : [to];
  if (list.length === 0) throw new MailError('"to" must have at least one recipient.');
  if (list.length > maxRecipients) throw new MailError(`"to" has at most ${maxRecipients} recipients per send.`);
  list.forEach((a) => assertAddress(a, 'to'));
  return list;
}

function validateMessage(msg, { maxRecipients, maxBodyBytes }) {
  const to = normalizeRecipients(msg.to, maxRecipients);
  if (typeof msg.subject !== 'string' || !msg.subject) throw new MailError('"subject" is required.');
  assertNoLineBreaks(msg.subject, 'subject');
  if (msg.subject.length > MAX_SUBJECT_LENGTH) throw new MailError(`"subject" is longer than ${MAX_SUBJECT_LENGTH}.`);
  if (!msg.html && !msg.text) throw new MailError('Provide html or text.');
  const size = Buffer.byteLength(msg.html || '') + Buffer.byteLength(msg.text || '');
  if (size > maxBodyBytes) throw new MailError(`Message body is too large (${size} > ${maxBodyBytes} bytes).`);
  if (msg.replyTo) assertAddress(msg.replyTo, 'replyTo');
  return to;
}

function assertIntInRange(value, name, min, max) {
  if (!Number.isInteger(value) || value < min || value > max) {
    throw new MailError(`Option "${name}" must be an integer from ${min} to ${max}.`);
  }
}

module.exports = { assertAddress, validateMessage, assertIntInRange };
