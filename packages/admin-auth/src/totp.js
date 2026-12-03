const crypto = require('crypto');

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const STEP_SEC = 30;
const DIGITS = 6;
const SECRET_BYTES = 20; // 160 bit, as recommended by RFC 4226
const DEFAULT_WINDOW = 1; // accept one step either side for clock drift

function base32Encode(buf) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

function base32Decode(text) {
  const clean = String(text).replace(/[\s=]/g, '').toUpperCase();
  let bits = 0;
  let value = 0;
  const bytes = [];
  for (const ch of clean) {
    const idx = ALPHABET.indexOf(ch);
    if (idx < 0) throw new Error('Invalid base32 secret.');
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

function generateTotpSecret() {
  return base32Encode(crypto.randomBytes(SECRET_BYTES));
}

function stepAt(timeMs) {
  return Math.floor(timeMs / 1000 / STEP_SEC);
}

function hotp(secret, counter, digits) {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const mac = crypto.createHmac('sha1', base32Decode(secret)).update(msg).digest();
  const offset = mac[mac.length - 1] & 15;
  const bin = mac.readUInt32BE(offset) & 0x7fffffff;
  return String(bin % 10 ** digits).padStart(digits, '0');
}

function totpCode(secret, timeMs = Date.now(), { digits = DIGITS } = {}) {
  return hotp(secret, stepAt(timeMs), digits);
}

// Returns the matched step number (store it as lastStep to block replay) or null.
function verifyTotp(secret, code, { window = DEFAULT_WINDOW, lastStep = -1, now = Date.now(), digits = DIGITS } = {}) {
  if (typeof code !== 'string' || code.length !== digits || !/^\d+$/.test(code)) return null;
  const current = stepAt(now);
  const given = Buffer.from(code);
  let matched = null;
  // No early exit: same work for a hit and a miss.
  for (let step = current - window; step <= current + window; step++) {
    const ok = crypto.timingSafeEqual(given, Buffer.from(hotp(secret, step, digits)));
    if (ok && step > lastStep && (matched === null || step > matched)) matched = step;
  }
  return matched;
}

function otpauthUri({ secret, account, issuer }) {
  const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(account)}`;
  return `otpauth://totp/${label}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=${DIGITS}&period=${STEP_SEC}`;
}

module.exports = { generateTotpSecret, totpCode, verifyTotp, otpauthUri, base32Encode, base32Decode };
