const crypto = require('crypto');

const MIN_SECRET_LENGTH = 32;
const MIN_DISTINCT_CHARS = 8; // rejects 'xxxx…' and 'abab…' that pass the length check
const DEFAULT_TTL_SEC = 8 * 60 * 60;
const MAX_TTL_SEC = 30 * 24 * 60 * 60;
const MAX_TOKEN_LENGTH = 2048;
const CLOCK_SKEW_SEC = 60;
const DEFAULT_COOKIE_NAME = 'admin_session';

function assertSecret(secret) {
  if (typeof secret !== 'string' || secret.length < MIN_SECRET_LENGTH) {
    throw new Error(`Session secret must be a string of at least ${MIN_SECRET_LENGTH} characters.`);
  }
  if (new Set(secret).size < MIN_DISTINCT_CHARS) {
    throw new Error(`Session secret is too weak: use at least ${MIN_DISTINCT_CHARS} different characters (random, e.g. from openssl rand -hex 32).`);
  }
}

const hmac = (secret, data) => crypto.createHmac('sha256', secret).update(data).digest();

function signSession({ sub }, secret, { ttlSec = DEFAULT_TTL_SEC, now = Date.now() } = {}) {
  assertSecret(secret);
  if (typeof sub !== 'string' || !sub) throw new TypeError('Session needs a "sub" (who is logged in).');
  if (!Number.isInteger(ttlSec) || ttlSec < 1 || ttlSec > MAX_TTL_SEC) {
    throw new RangeError(`ttlSec must be an integer from 1 to ${MAX_TTL_SEC}.`);
  }
  const iat = Math.floor(now / 1000);
  const payload = Buffer.from(JSON.stringify({ sub, iat, exp: iat + ttlSec })).toString('base64url');
  return `${payload}.${hmac(secret, payload).toString('base64url')}`;
}

// Returns the payload or null; never throws on bad tokens.
function verifySession(token, secret, { now = Date.now() } = {}) {
  assertSecret(secret);
  if (typeof token !== 'string' || token.length > MAX_TOKEN_LENGTH) return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const given = Buffer.from(parts[1], 'base64url');
  const expected = hmac(secret, parts[0]);
  if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) return null;
  let payload;
  try {
    payload = JSON.parse(Buffer.from(parts[0], 'base64url').toString());
  } catch {
    return null;
  }
  const t = Math.floor(now / 1000);
  if (!payload || typeof payload.sub !== 'string') return null;
  if (!Number.isFinite(payload.exp) || !Number.isFinite(payload.iat)) return null;
  if (payload.exp <= t || payload.iat > t + CLOCK_SKEW_SEC) return null;
  return payload;
}

function sessionCookie(token, { name = DEFAULT_COOKIE_NAME, maxAgeSec = DEFAULT_TTL_SEC, path = '/' } = {}) {
  if (!/^[\w.-]+$/.test(token)) throw new TypeError('Invalid session token for a cookie.');
  return `${name}=${token}; Path=${path}; Max-Age=${maxAgeSec}; HttpOnly; Secure; SameSite=Strict`;
}

function clearSessionCookie({ name = DEFAULT_COOKIE_NAME, path = '/' } = {}) {
  return `${name}=; Path=${path}; Max-Age=0; HttpOnly; Secure; SameSite=Strict`;
}

// Tiny cookie reader so no cookie-parser is needed.
function readCookie(header, name) {
  if (typeof header !== 'string') return null;
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return null;
}

module.exports = {
  signSession, verifySession, sessionCookie, clearSessionCookie, readCookie,
  assertSecret, DEFAULT_COOKIE_NAME, DEFAULT_TTL_SEC, MIN_SECRET_LENGTH,
};
