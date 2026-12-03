const test = require('node:test');
const assert = require('node:assert/strict');
const { signSession, verifySession, sessionCookie, clearSessionCookie } = require('../src');

const SECRET = 'session-secret-0123456789-abcdefgh';
const NOW = 1700000000000;

test('sign and verify', () => {
  const t = signSession({ sub: 'admin' }, SECRET, { ttlSec: 60, now: NOW });
  const s = verifySession(t, SECRET, { now: NOW + 1000 });
  assert.equal(s.sub, 'admin');
});

test('expired, future-dated, wrong secret, tampered, malformed', () => {
  const t = signSession({ sub: 'admin' }, SECRET, { ttlSec: 60, now: NOW });
  assert.equal(verifySession(t, SECRET, { now: NOW + 61000 }), null);
  assert.equal(verifySession(t, SECRET, { now: NOW - 120000 }), null);
  assert.equal(verifySession(t, 'other-secret-0123456789-abcdefghi', { now: NOW }), null);
  const [p, sig] = t.split('.');
  const forged = Buffer.from(JSON.stringify({ sub: 'root', iat: NOW / 1000, exp: NOW / 1000 + 9999 })).toString('base64url');
  assert.equal(verifySession(`${forged}.${sig}`, SECRET, { now: NOW }), null);
  assert.equal(verifySession(`${p}.${sig.slice(0, -2)}AA`, SECRET, { now: NOW }), null);
  for (const bad of ['', 'abc', 'a.b.c', null, undefined, 42, '.', 'x'.repeat(5000)]) {
    assert.equal(verifySession(bad, SECRET, { now: NOW }), null);
  }
});

test('weak secret and bad ttl refused', () => {
  assert.throws(() => signSession({ sub: 'a' }, 'short'), /32/);
  assert.throws(() => signSession({ sub: 'a' }, 'x'.repeat(40)), /different characters/); // long but obviously weak
  assert.throws(() => signSession({ sub: 'a' }, 'abab'.repeat(10)), /different characters/);
  assert.throws(() => signSession({ sub: 'a' }, SECRET, { ttlSec: 0 }), /ttlSec/);
  assert.throws(() => signSession({ sub: 'a' }, SECRET, { ttlSec: 1e9 }), /ttlSec/);
  assert.throws(() => signSession({}, SECRET), /sub/);
});

test('cookie flags', () => {
  const c = sessionCookie('tok', { name: 'sid', maxAgeSec: 60 });
  assert.match(c, /^sid=tok;/);
  for (const f of ['HttpOnly', 'Secure', 'SameSite=Strict', 'Path=/', 'Max-Age=60']) assert.ok(c.includes(f), f);
  assert.match(clearSessionCookie({ name: 'sid' }), /Max-Age=0/);
  assert.throws(() => sessionCookie('a;b'), /token/);
});
