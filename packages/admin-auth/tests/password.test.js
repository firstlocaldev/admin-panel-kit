const test = require('node:test');
const assert = require('node:assert/strict');
const { hashPassword, verifyPassword } = require('../src');

test('hash then verify', async () => {
  const h = await hashPassword('correct horse battery');
  assert.match(h, /^scrypt\$\d+\$\d+\$\d+\$/);
  assert.equal(await verifyPassword('correct horse battery', h), true);
  assert.equal(await verifyPassword('wrong horse battery', h), false);
});

test('salt makes hashes differ', async () => {
  const a = await hashPassword('same password 1');
  const b = await hashPassword('same password 1');
  assert.notEqual(a, b);
});

test('malformed or hostile stored hash is just false', async () => {
  assert.equal(await verifyPassword('x'.repeat(12), ''), false);
  assert.equal(await verifyPassword('x'.repeat(12), 'plain'), false);
  assert.equal(await verifyPassword('x'.repeat(12), 'scrypt$1$8$1$AAAA$AAAA'), false);
  // huge cost parameter must not be executed
  assert.equal(await verifyPassword('x'.repeat(12), 'scrypt$1073741824$8$1$AAAA$AAAA'), false);
  assert.equal(await verifyPassword(undefined, 'scrypt$16384$8$1$AAAA$AAAA'), false);
});

test('length limits', async () => {
  await assert.rejects(hashPassword('short'), /at least/);
  await assert.rejects(hashPassword('x'.repeat(1025)), /at most/);
  await assert.rejects(hashPassword(123456789012), /string/);
  const h = await hashPassword('x'.repeat(12));
  assert.equal(await verifyPassword('x'.repeat(5000), h), false);
});
