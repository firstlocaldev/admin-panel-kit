const crypto = require('crypto');
const { promisify } = require('util');

const scrypt = promisify(crypto.scrypt);

const COST = { N: 16384, r: 8, p: 1 }; // OWASP-acceptable interactive cost
const SALT_BYTES = 16;
const KEY_BYTES = 64;
const MIN_LENGTH = 10;
const MAX_LENGTH = 1024; // caps CPU spent on a single hostile input
// Bounds for parameters read back from a stored hash, so a corrupted or
// planted value cannot make us allocate gigabytes.
const MAX_N = 2 ** 17;
const MAX_R = 16;
const MAX_P = 4;

async function hashPassword(password, { minLength = MIN_LENGTH } = {}) {
  if (typeof password !== 'string') throw new TypeError('Password must be a string.');
  if (password.length < minLength) throw new RangeError(`Password must be at least ${minLength} characters.`);
  if (password.length > MAX_LENGTH) throw new RangeError(`Password must be at most ${MAX_LENGTH} characters.`);
  const salt = crypto.randomBytes(SALT_BYTES);
  const key = await scrypt(password, salt, KEY_BYTES, COST);
  return ['scrypt', COST.N, COST.r, COST.p, salt.toString('base64url'), key.toString('base64url')].join('$');
}

function parseStored(stored) {
  if (typeof stored !== 'string') return null;
  const [tag, n, r, p, salt, key] = stored.split('$');
  if (tag !== 'scrypt' || !key) return null;
  const params = { N: Number(n), r: Number(r), p: Number(p) };
  const isPowerOfTwo = (x) => Number.isInteger(x) && x >= 2 && (x & (x - 1)) === 0;
  if (!isPowerOfTwo(params.N) || params.N > MAX_N) return null;
  if (!Number.isInteger(params.r) || params.r < 1 || params.r > MAX_R) return null;
  if (!Number.isInteger(params.p) || params.p < 1 || params.p > MAX_P) return null;
  const saltBuf = Buffer.from(salt, 'base64url');
  const keyBuf = Buffer.from(key, 'base64url');
  if (saltBuf.length < 1 || keyBuf.length < 16) return null;
  return { params, saltBuf, keyBuf };
}

// Never throws on bad input: a wrong or malformed credential is just "false".
async function verifyPassword(password, stored) {
  const parsed = parseStored(stored);
  if (!parsed || typeof password !== 'string' || password.length > MAX_LENGTH) return false;
  const key = await scrypt(password, parsed.saltBuf, parsed.keyBuf.length, parsed.params);
  return crypto.timingSafeEqual(key, parsed.keyBuf);
}

module.exports = { hashPassword, verifyPassword };
