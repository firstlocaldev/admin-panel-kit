'use strict';
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const { createAdminPanel, createMailer, hashPassword } = require('../src');

const PASSWORD = 'correct horse battery staple';
const SECRET = 'panel-secret-0123456789-abcdefghijklmn';
let server;
let base;
let mailer;

const post = (path, body, cookie) => fetch(base + path, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json', ...(cookie ? { Cookie: cookie } : {}) },
  body: JSON.stringify(body),
});
const flush = () => new Promise((resolve) => setImmediate(resolve)); // let the fire-and-forget mails finish

before(async () => {
  const admin = { username: 'boss', passwordHash: await hashPassword(PASSWORD) };
  mailer = createMailer({ from: 'App <app@example.com>', dryRun: true });
  const panel = createAdminPanel({
    secret: SECRET,
    getUser: async (name) => (name === 'boss' ? admin : null),
    mailer,
    alertTo: 'owner@example.com',
    maxFailures: 3,
    logger: { error() {} },
  });
  const app = express();
  app.use('/admin', panel.router);
  app.get('/admin/secret', panel.requireAdmin, (req, res) => res.json({ ok: true }));
  await new Promise((resolve) => { server = app.listen(0, '127.0.0.1', resolve); });
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => server.close());

test('login sets a safe cookie that opens protected routes; logout clears it; the owner gets one mail', async () => {
  const res = await post('/admin/login', { username: 'Boss', password: PASSWORD });
  assert.equal(res.status, 200);
  const setCookie = res.headers.get('set-cookie');
  for (const flag of ['HttpOnly', 'Secure', 'SameSite=Strict']) assert.match(setCookie, new RegExp(flag));
  const cookie = setCookie.split(';')[0];

  const me = await fetch(base + '/admin/me', { headers: { Cookie: cookie } });
  assert.deepEqual(await me.json(), { username: 'boss' });
  assert.equal((await fetch(base + '/admin/secret', { headers: { Cookie: cookie } })).status, 200);
  assert.equal((await fetch(base + '/admin/secret')).status, 401);
  assert.equal((await fetch(base + '/admin/secret', { headers: { Cookie: '__Host-admin_session=forged.value' } })).status, 401);

  assert.match((await post('/admin/logout', {}, cookie)).headers.get('set-cookie'), /Max-Age=0|Expires=/);
  await flush();
  assert.equal(mailer.outbox.filter((m) => m.subject === 'Admin login').length, 1);
});

test('wrong password and unknown user look the same; a lock sends one alert, not a flood', async () => {
  const wrong = await post('/admin/login', { username: 'boss', password: 'nope' });
  const unknown = await post('/admin/login', { username: 'ghost', password: 'nope' });
  assert.equal(wrong.status, 401);
  assert.deepEqual(await wrong.json(), await unknown.json());

  const statuses = [];
  for (let i = 0; i < 4; i++) statuses.push((await post('/admin/login', { username: 'boss', password: 'nope' })).status);
  assert.ok(statuses.includes(429));
  assert.equal((await post('/admin/login', { username: 'boss', password: PASSWORD })).status, 429); // the right password does not help during a lock
  await flush();
  assert.equal(mailer.outbox.filter((m) => m.subject === 'Admin login locked').length, 1);
});

test('an oversized login body is refused', async () => {
  const big = await post('/admin/login', { username: 'x', password: 'y'.repeat(10_000) });
  assert.equal(big.status, 413);
});

// A fresh panel on its own server, so the lock state of the tests above does not leak in.
async function freshPanel(options = {}) {
  const admin = { username: 'boss', passwordHash: await hashPassword(PASSWORD) };
  const mail = createMailer({ from: 'App <app@example.com>', dryRun: true });
  const panel = createAdminPanel({
    secret: SECRET, getUser: async (name) => (name === 'boss' ? admin : null),
    mailer: mail, alertTo: 'owner@example.com', maxFailures: 3, logger: { error() {} }, ...options,
  });
  const app = express();
  app.set('trust proxy', 1);
  app.use('/admin', panel.router);
  const srv = await new Promise((resolve) => { const s = app.listen(0, '127.0.0.1', () => resolve(s)); });
  const url = `http://127.0.0.1:${srv.address().port}/admin`;
  const send = (path, body, headers = {}) => fetch(url + path, {
    method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(body),
  });
  return { srv, url, send, mail };
}
const lockMails = (mail) => mail.outbox.filter((m) => m.subject === 'Admin login locked');

test('made-up usernames from a locked address send no mail at all', async () => {
  const p = await freshPanel();
  for (let i = 0; i < 3; i++) await p.send('/login', { username: 'x', password: 'nope' });
  for (let i = 0; i < 60; i++) await p.send('/login', { username: `Click https://evil.example/reset ${i}`, password: 'p' });
  await flush();
  assert.equal(lockMails(p.mail).length, 0);
  p.srv.close();
});

test('locking the real admin from many addresses gives one mail, with no text of the attacker', async () => {
  const p = await freshPanel();
  for (let a = 0; a < 5; a++) {
    const ip = { 'X-Forwarded-For': `6.6.6.${a}` };
    for (let i = 0; i < 4; i++) await p.send('/login', { username: i === 3 ? 'BOSS' : 'boss', password: 'nope' }, ip);
  }
  await flush();
  const mails = lockMails(p.mail);
  assert.equal(mails.length, 1);
  assert.match(mails[0].text, /"boss"/);
  p.srv.close();
});

test('a stranger locking the admin name from his own address does not stop the admin elsewhere', async () => {
  const p = await freshPanel();
  for (let i = 0; i < 4; i++) await p.send('/login', { username: 'boss', password: 'nope' }, { 'X-Forwarded-For': '6.6.6.6' });
  const ok = await p.send('/login', { username: 'boss', password: PASSWORD }, { 'X-Forwarded-For': '1.2.3.4' });
  assert.equal(ok.status, 200);
  p.srv.close();
});

test('too many password checks at once answer 429 with Retry-After', async () => {
  const p = await freshPanel({ maxParallelChecks: 1, maxQueuedChecks: 1 });
  const rs = await Promise.all(Array.from({ length: 6 }, (_, i) => p.send('/login', { username: `u${i}`, password: 'nope' }, { 'X-Forwarded-For': `7.7.7.${i}` })));
  const busy = rs.filter((r) => r.status === 429);
  assert.ok(busy.length > 0);
  assert.ok(busy.every((r) => r.headers.get('retry-after')));
  p.srv.close();
});

test('logout needs JSON like login: a cross-site text/plain form cannot log the admin out', async () => {
  const p = await freshPanel();
  const form = await fetch(p.url + '/logout', { method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: 'x' });
  assert.equal(form.status, 415);
  assert.equal(form.headers.get('set-cookie'), null);
  const bare = await fetch(p.url + '/logout', { method: 'POST' });
  assert.equal(bare.status, 415);
  assert.equal((await p.send('/logout', {})).status, 200);
  p.srv.close();
});

test('cookie has the __Host- prefix and answers are not cached', async () => {
  const p = await freshPanel();
  const res = await p.send('/login', { username: 'boss', password: PASSWORD });
  const setCookie = res.headers.get('set-cookie');
  assert.match(setCookie, /^__Host-admin_session=/);
  assert.match(setCookie, /Path=\//);
  assert.equal(res.headers.get('cache-control'), 'no-store');
  const me = await fetch(p.url + '/me', { headers: { Cookie: setCookie.split(';')[0] } });
  assert.equal(me.status, 200);
  assert.equal(me.headers.get('cache-control'), 'no-store');
  assert.equal((await fetch(p.url + '/me')).headers.get('cache-control'), 'no-store');
  p.srv.close();
});

test('a weak session secret is refused', () => {
  assert.throws(() => createAdminPanel({ secret: 'x'.repeat(40), getUser: async () => null, mailer, alertTo: 'o@example.com' }), /different characters/);
});

test('guessing the admin from many addresses: new addresses are refused and the owner gets one mail', async () => {
  const p = await freshPanel({ maxFailures: 5, userMaxFailures: 3 });
  for (let i = 0; i < 4; i++) await p.send('/login', { username: 'boss', password: 'nope' }, { 'X-Forwarded-For': `2001:db8:${i}::1` });
  const fresh = await p.send('/login', { username: 'boss', password: PASSWORD }, { 'X-Forwarded-For': '8.8.8.8' });
  assert.equal(fresh.status, 429);
  assert.ok(fresh.headers.get('retry-after'));
  await flush();
  assert.equal(lockMails(p.mail).length, 1);
  p.srv.close();
});
