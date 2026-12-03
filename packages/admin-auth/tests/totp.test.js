const test = require('node:test');
const assert = require('node:assert/strict');
const { generateTotpSecret, totpCode, verifyTotp, otpauthUri, base32Encode, base32Decode } = require('../src');

// RFC 6238 appendix B, SHA-1 secret "12345678901234567890"
const RFC_SECRET = base32Encode(Buffer.from('12345678901234567890'));

test('RFC 6238 test vectors (8 digits)', () => {
  assert.equal(totpCode(RFC_SECRET, 59 * 1000, { digits: 8 }), '94287082');
  assert.equal(totpCode(RFC_SECRET, 1111111109 * 1000, { digits: 8 }), '07081804');
  assert.equal(totpCode(RFC_SECRET, 2000000000 * 1000, { digits: 8 }), '69279037');
});

test('base32 round trip', () => {
  const buf = Buffer.from([0, 1, 2, 250, 251, 252, 253]);
  assert.deepEqual(base32Decode(base32Encode(buf)), buf);
  assert.throws(() => base32Decode('abc1!'), /base32/);
});

test('generated secret is 160-bit base32 and random', () => {
  const a = generateTotpSecret();
  assert.match(a, /^[A-Z2-7]{32}$/);
  assert.notEqual(a, generateTotpSecret());
});

test('verify accepts current and neighbour steps, rejects far ones', () => {
  const now = 1700000000000;
  const code = (offsetSteps) => totpCode(RFC_SECRET, now + offsetSteps * 30000);
  assert.notEqual(verifyTotp(RFC_SECRET, code(0), { now }), null);
  assert.notEqual(verifyTotp(RFC_SECRET, code(-1), { now }), null);
  assert.notEqual(verifyTotp(RFC_SECRET, code(1), { now }), null);
  assert.equal(verifyTotp(RFC_SECRET, code(3), { now }), null);
  assert.equal(verifyTotp(RFC_SECRET, code(-3), { now }), null);
  assert.equal(verifyTotp(RFC_SECRET, code(3), { now, window: 0 }), null);
});

test('verify rejects junk input', () => {
  const now = 1700000000000;
  for (const bad of ['', '12345', '1234567', 'abcdef', '12345 ', null, undefined, 123456, ['123456']]) {
    assert.equal(verifyTotp(RFC_SECRET, bad, { now }), null);
  }
});

test('replay: a step at or below lastStep is refused', () => {
  const now = 1700000000000;
  const step = verifyTotp(RFC_SECRET, totpCode(RFC_SECRET, now), { now });
  assert.equal(verifyTotp(RFC_SECRET, totpCode(RFC_SECRET, now), { now, lastStep: step }), null);
  assert.equal(verifyTotp(RFC_SECRET, totpCode(RFC_SECRET, now - 30000), { now, lastStep: step }), null);
  assert.notEqual(verifyTotp(RFC_SECRET, totpCode(RFC_SECRET, now + 30000), { now, lastStep: step }), null);
});

test('otpauth uri is URL-encoded', () => {
  const uri = otpauthUri({ secret: 'ABC', account: 'a b@x.com', issuer: 'My App' });
  assert.equal(uri, 'otpauth://totp/My%20App:a%20b%40x.com?secret=ABC&issuer=My%20App&algorithm=SHA1&digits=6&period=30');
});
