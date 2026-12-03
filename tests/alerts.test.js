'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { createAlerts } = require('../src/alerts');
const { createMailer } = require('../src');

const setup = (extra = {}) => {
  const clock = { now: 1_000_000 };
  const mailer = createMailer({ from: 'App <app@example.com>', dryRun: true });
  const alerts = createAlerts({ mailer, to: 'o@example.com', logger: { error() {} }, now: () => clock.now, ...extra });
  return { clock, mailer, alerts };
};

test('one pause for all locked admins, then the next admin gets a mail', async () => {
  const { clock, mailer, alerts } = setup();
  await alerts.locked(async () => 'a', '1.1.1.1');
  await alerts.locked(async () => 'b', '1.1.1.1'); // inside the common pause
  assert.equal(mailer.outbox.length, 1);
  clock.now += 61_000;
  await alerts.locked(async () => 'b', '1.1.1.1');
  assert.equal(mailer.outbox.length, 2);
});

test('the same admin waits for his own, longer pause', async () => {
  const { clock, mailer, alerts } = setup();
  await alerts.locked(async () => 'a', 'ip');
  clock.now += 61_000;
  await alerts.locked(async () => 'a', 'ip');
  assert.equal(mailer.outbox.length, 1);
  clock.now += 10 * 60_000;
  await alerts.locked(async () => 'a', 'ip');
  assert.equal(mailer.outbox.length, 2);
});

test('no such admin: no mail, and the pause is not spent', async () => {
  const { mailer, alerts } = setup();
  await alerts.locked(async () => null, 'ip');
  await alerts.locked(async () => 'a', 'ip');
  assert.equal(mailer.outbox.length, 1);
});

test('a long name is cut and a failing lookup is only logged', async () => {
  const { mailer, alerts } = setup();
  await alerts.locked(async () => 'n'.repeat(5000), 'ip');
  assert.ok(mailer.outbox[0].text.length < 400);
  const second = setup();
  await second.alerts.locked(async () => { throw new Error('db down'); }, 'ip');
  assert.equal(second.mailer.outbox.length, 0);
});

test('the per-admin memory stays small', async () => {
  const { clock, mailer, alerts } = setup({ maxTrackedAdmins: 2, anyLockCooldownMs: 1 });
  for (const name of ['a', 'b', 'c']) { await alerts.locked(async () => name, 'ip'); clock.now += 10; }
  await alerts.locked(async () => 'a', 'ip'); // 'a' was forgotten, so it is mailed again
  assert.equal(mailer.outbox.length, 4);
});
