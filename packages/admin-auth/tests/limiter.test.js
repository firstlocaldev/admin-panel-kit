const test = require('node:test');
const assert = require('node:assert/strict');
const { Limiter } = require('../src/limiter');
const { ipKey } = require('../src/ipKey');

const tick = () => new Promise((r) => setTimeout(r, 5));

test('limiter runs at most N at once, queues the rest, refuses past the queue', async () => {
  const limiter = new Limiter({ maxParallel: 2, maxQueued: 3 });
  let active = 0;
  let peak = 0;
  const job = async () => { active++; peak = Math.max(peak, active); await tick(); active--; return 'ok'; };
  const results = await Promise.allSettled(Array.from({ length: 8 }, () => limiter.run(job)));
  assert.equal(peak, 2);
  assert.equal(results.filter((r) => r.status === 'fulfilled').length, 5); // 2 running + 3 queued
  assert.equal(results.filter((r) => r.status === 'rejected' && r.reason.code === 'busy').length, 3);
  assert.equal(await limiter.run(job), 'ok'); // free again
});

test('limiter keeps working after a job throws', async () => {
  const limiter = new Limiter({ maxParallel: 1, maxQueued: 1 });
  await assert.rejects(limiter.run(async () => { throw new Error('boom'); }), /boom/);
  assert.equal(await limiter.run(async () => 1), 1);
});

test('ipKey: ipv4 as is, ipv6 by /64, mapped ipv4 unwrapped, junk safe', () => {
  assert.equal(ipKey('1.2.3.4'), '1.2.3.4');
  assert.equal(ipKey('::ffff:1.2.3.4'), '1.2.3.4');
  assert.equal(ipKey('2001:db8:1:2:aaaa:bbbb:cccc:dddd'), ipKey('2001:0DB8:0001:0002::1'));
  assert.notEqual(ipKey('2001:db8:1:2::1'), ipKey('2001:db8:1:3::1'));
  assert.equal(ipKey('::1'), ipKey('0:0:0:0:ffff::5'));
  assert.equal(ipKey('fe80::1%eth0'), ipKey('fe80::2'));
  assert.equal(ipKey(undefined), '');
  assert.equal(ipKey(42), '');
});

test('ipKey: ipv6 with a dotted ipv4 tail also becomes a /64', () => {
  assert.equal(ipKey('2001:db8:1:2::1.2.3.4'), ipKey('2001:db8:1:2::9'));
  assert.notEqual(ipKey('2001:db8:1:2::1.2.3.4'), ipKey('2001:db8:1:3::1.2.3.4'));
});
