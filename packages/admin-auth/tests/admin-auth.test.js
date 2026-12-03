const test = require('node:test');
const assert = require('node:assert/strict');
const { createAdminAuth, hashPassword, generateTotpSecret, totpCode, AuthError } = require('../src');

const SECRET = 'test-secret-0123456789-abcdefghij-XYZ';
const PASSWORD = 'a long enough password';

async function setup(extra = {}) {
  const clock = { now: 1700000000000 };
  const totpSecret = generateTotpSecret();
  const users = {
    root: { username: 'root', passwordHash: await hashPassword(PASSWORD), totpSecret },
    plain: { username: 'plain', passwordHash: await hashPassword(PASSWORD) },
  };
  const auth = createAdminAuth({
    secret: SECRET,
    getUser: async (name) => users[name] || null,
    now: () => clock.now,
    maxFailures: 3,
    lockMs: 60000,
    ...extra,
  });
  return { auth, clock, totpSecret, code: () => totpCode(totpSecret, clock.now) };
}
const codeOf = async (p) => (await p.catch((e) => e)).code;

test('login with password and totp gives a verifiable session cookie', async () => {
  const { auth, code } = await setup();
  const r = await auth.login({ username: ' Root ', password: PASSWORD, totp: code(), ip: '1.1.1.1' });
  assert.match(r.cookie, /HttpOnly/);
  assert.equal(auth.verify(r.token).sub, 'root');
});

test('user without totp configured logs in with password only', async () => {
  const { auth } = await setup();
  assert.ok((await auth.login({ username: 'plain', password: PASSWORD })).token);
});

test('unknown user and wrong password look the same', async () => {
  const { auth } = await setup();
  assert.equal(await codeOf(auth.login({ username: 'nobody', password: PASSWORD })), 'invalid_credentials');
  assert.equal(await codeOf(auth.login({ username: 'plain', password: 'wrong password!!' })), 'invalid_credentials');
});

test('missing or wrong totp is refused and counted', async () => {
  const { auth } = await setup();
  assert.equal(await codeOf(auth.login({ username: 'root', password: PASSWORD })), 'invalid_credentials');
  assert.equal(await codeOf(auth.login({ username: 'root', password: PASSWORD, totp: '000000' })), 'invalid_credentials');
});

test('totp code cannot be reused', async () => {
  const { auth, code } = await setup();
  const c = code();
  await auth.login({ username: 'root', password: PASSWORD, totp: c });
  assert.equal(await codeOf(auth.login({ username: 'root', password: PASSWORD, totp: c })), 'invalid_credentials');
});

test('lockout after N failures, even the right password fails, then unlocks', async () => {
  const { auth, clock } = await setup();
  for (let i = 0; i < 3; i++) await auth.login({ username: 'plain', password: 'nope nope nope' }).catch(() => {});
  const err = await auth.login({ username: 'plain', password: PASSWORD }).catch((e) => e);
  assert.ok(err instanceof AuthError);
  assert.equal(err.code, 'locked');
  assert.equal(err.retryAfterSec, 60);
  clock.now += 61000;
  assert.ok((await auth.login({ username: 'plain', password: PASSWORD })).token);

});

test('success resets the failure counter', async () => {
  const { auth } = await setup();
  for (let round = 0; round < 3; round++) {
    await auth.login({ username: 'plain', password: 'nope nope nope' }).catch(() => {});
    await auth.login({ username: 'plain', password: 'nope nope nope' }).catch(() => {});
    assert.ok((await auth.login({ username: 'plain', password: PASSWORD })).token);
  }
});

test('one ip guessing many usernames gets locked', async () => {
  const { auth } = await setup();
  for (const u of ['a', 'b', 'c']) await auth.login({ username: u, password: 'x'.repeat(12), ip: '9.9.9.9' }).catch(() => {});
  assert.equal(await codeOf(auth.login({ username: 'plain', password: PASSWORD, ip: '9.9.9.9' })), 'locked');
  assert.ok((await auth.login({ username: 'plain', password: PASSWORD, ip: '8.8.8.8' })).token);
});

test('junk input does not crash and counts as failure', async () => {
  const { auth } = await setup();
  assert.equal(await codeOf(auth.login({})), 'invalid_credentials');
  assert.equal(await codeOf(auth.login({ username: 'u'.repeat(500), password: PASSWORD })), 'invalid_credentials');
  assert.equal(await codeOf(auth.login({ username: {}, password: [] })), 'invalid_credentials');
});

test('lockout store stays bounded', async () => {
  const { auth } = await setup({ maxTrackedKeys: 50 });
  for (let i = 0; i < 120; i++) await auth.login({ username: `u${i}`, password: 'x'.repeat(12) }).catch(() => {});
  assert.ok(auth.trackedKeys() <= 50);
});

test('options are validated', async () => {
  assert.throws(() => createAdminAuth({ secret: 'short', getUser: async () => null }), /32/);
  assert.throws(() => createAdminAuth({ secret: SECRET }), /getUser/);
  assert.throws(() => createAdminAuth({ secret: SECRET, getUser: async () => null, maxFailures: 0 }), /maxFailures/);
  assert.throws(() => createAdminAuth({ secret: SECRET, getUser: async () => null, lockMs: -1 }), /lockMs/);
});

test('middleware: no cookie 401, good cookie passes, bad cookie 401', async () => {
  const { auth } = await setup();
  const { token } = await auth.login({ username: 'plain', password: PASSWORD });
  const mw = auth.middleware();
  const run = (cookie) =>
    new Promise((resolve) => {
      const req = { headers: cookie ? { cookie } : {} };
      const res = { headers: {}, setHeader(k, v) { this.headers[k] = v; }, status(c) { this.code = c; return this; }, json() { resolve({ code: this.code, req, res: this }); }, end() { resolve({ code: this.code, req }); } };
      mw(req, res, () => resolve({ code: 200, req }));
    });
  assert.equal((await run()).code, 401);
  assert.equal((await run('other=1; sid=garbage')).code, 401);
  const ok = await run(`theme=dark; __Host-admin_session=${token}`);
  assert.equal(ok.code, 200);
  assert.equal(ok.req.admin.sub, 'plain');
});

test('parallel guesses cannot outrun the lockout', async () => {
  const { auth } = await setup({ maxFailures: 5 });
  const tries = Array.from({ length: 40 }, (_, i) => codeOf(auth.login({
    username: 'plain', password: i === 39 ? PASSWORD : `wrong-guess-${i}`, ip: '9.9.9.9',
  })));
  const codes = await Promise.all(tries);
  assert.equal(codes.filter((c) => c === 'invalid_credentials').length, 5);
  assert.equal(codes.filter((c) => c === 'locked').length, 35);
});

test('same totp code cannot be used twice in parallel', async () => {
  const { auth, code } = await setup();
  const c = code();
  const r = await Promise.all([1, 2].map((i) => codeOf(auth.login({ username: 'root', password: PASSWORD, totp: c, ip: `2.2.2.${i}` }))));
  assert.equal(r.filter((x) => x === 'invalid_credentials').length, 1);
});

test('strangers on other ips cannot lock the real admin out', async () => {
  const { auth } = await setup();
  for (let i = 0; i < 6; i++) await auth.login({ username: 'plain', password: 'nope nope nope', ip: `6.6.6.${i}` }).catch(() => {});
  assert.ok((await auth.login({ username: 'plain', password: PASSWORD, ip: '1.2.3.4' })).token);
});

test('the same ip guessing the same username is still locked (per pair)', async () => {
  const { auth } = await setup();
  for (let i = 0; i < 3; i++) await auth.login({ username: 'plain', password: 'nope nope nope', ip: '6.6.6.6' }).catch(() => {});
  assert.equal(await codeOf(auth.login({ username: 'plain', password: PASSWORD, ip: '6.6.6.6' })), 'locked');
});

test('ipv6 addresses of one /64 share a lock', async () => {
  const { auth } = await setup();
  for (let i = 0; i < 3; i++) await auth.login({ username: `u${i}`, password: 'x'.repeat(12), ip: `2001:db8:1:2:${i}::${i + 1}` }).catch(() => {});
  assert.equal(await codeOf(auth.login({ username: 'plain', password: PASSWORD, ip: '2001:db8:1:2:ffff::1' })), 'locked');
  assert.ok((await auth.login({ username: 'plain', password: PASSWORD, ip: '2001:db8:1:3::1' })).token);
});

test('a flood of password checks is queued, and refused when the queue is full', async () => {
  const { auth } = await setup({ maxParallelChecks: 1, maxQueuedChecks: 1 });
  const codes = await Promise.all(Array.from({ length: 6 }, (_, i) => codeOf(auth.login({ username: `u${i}`, password: 'x'.repeat(12), ip: `3.3.3.${i}` }))));
  assert.ok(codes.includes('busy'));
  assert.ok(codes.includes('invalid_credentials'));
  assert.ok((await auth.login({ username: 'plain', password: PASSWORD, ip: '4.4.4.4' })).token); // recovers
});

test('session cookie uses the __Host- prefix by default and the guard reads it', async () => {
  const { auth } = await setup();
  const { cookie, token } = await auth.login({ username: 'plain', password: PASSWORD });
  assert.match(cookie, /^__Host-admin_session=/);
  assert.match(cookie, /Path=\//);
  assert.doesNotMatch(cookie, /Domain/);
  assert.match(auth.logoutCookie(), /^__Host-admin_session=;/);
  const mw = auth.middleware();
  const req = { headers: { cookie: `__Host-admin_session=${token}` } };
  let passed = false;
  mw(req, { setHeader() {}, status() { return this; }, json() {} }, () => { passed = true; });
  assert.ok(passed);
  const plain = await setup({ hostPrefix: false });
  assert.match((await plain.auth.login({ username: 'plain', password: PASSWORD })).cookie, /^admin_session=/);
});

test('protected answers are never cached', async () => {
  const { auth } = await setup();
  const headers = {};
  auth.middleware()({ headers: {} }, { setHeader: (k, v) => { headers[k] = v; }, status() { return this; }, json() {} }, () => {});
  assert.equal(headers['Cache-Control'], 'no-store');
});

test('an obviously weak secret is refused', () => {
  assert.throws(() => createAdminAuth({ secret: 'a'.repeat(40), getUser: async () => null }), /different characters/);
});

test('guessing one login from many networks is slowed: new addresses wait, a known address still gets in', async () => {
  const { auth, clock } = await setup({ userMaxFailures: 20, userWindowMs: 3600000 });
  await auth.login({ username: 'plain', password: PASSWORD, ip: '1.1.1.1' }); // the admin's usual address
  for (let i = 0; i < 21; i++) await auth.login({ username: 'plain', password: 'nope nope nope', ip: `2001:db8:${i}::1` }).catch(() => {});
  const refused = await auth.login({ username: 'plain', password: PASSWORD, ip: '5.5.5.5' }).catch((e) => e);
  assert.equal(refused.code, 'locked');
  assert.ok(refused.retryAfterSec > 0 && refused.retryAfterSec <= 3600);
  assert.ok((await auth.login({ username: 'plain', password: PASSWORD, ip: '1.1.1.1' })).token); // known address
  assert.equal(await codeOf(auth.login({ username: 'root', password: PASSWORD, ip: '5.5.5.5' })), 'invalid_credentials'); // other logins are not affected (root needs totp)
  clock.now += 3600001;
  assert.ok((await auth.login({ username: 'plain', password: PASSWORD, ip: '5.5.5.5' })).token); // the window passed
});

test('known addresses of one login are remembered in a limited number', async () => {
  const { auth } = await setup({ userMaxFailures: 1, maxKnownIps: 2 });
  for (const ip of ['1.1.1.1', '1.1.1.2', '1.1.1.3']) await auth.login({ username: 'plain', password: PASSWORD, ip });
  for (let i = 0; i < 3; i++) await auth.login({ username: 'plain', password: 'nope nope nope', ip: `9.9.9.${i}` }).catch(() => {});
  assert.equal(await codeOf(auth.login({ username: 'plain', password: PASSWORD, ip: '1.1.1.1' })), 'locked'); // forgotten (oldest)
  assert.ok((await auth.login({ username: 'plain', password: PASSWORD, ip: '1.1.1.3' })).token);
});

test('a "busy" answer is not counted as a failed login', async () => {
  const { auth } = await setup({ maxParallelChecks: 1, maxQueuedChecks: 1, maxFailures: 5 });
  const codes = await Promise.all(Array.from({ length: 8 }, () => codeOf(auth.login({ username: 'plain', password: 'nope nope nope', ip: '5.5.5.5' }))));
  assert.equal(codes.filter((c) => c === 'busy').length, 3);
  assert.ok((await auth.login({ username: 'plain', password: PASSWORD, ip: '5.5.5.5' })).token); // only 2 real failures count, no lock
});

test('a flood of made-up logins cannot push the attacked login out of memory', async () => {
  const { auth } = await setup({ maxTrackedKeys: 50, userMaxFailures: 3 });
  for (let i = 0; i < 5; i++) await auth.login({ username: 'plain', password: 'nope nope nope', ip: `2001:db8:${i}::1` }).catch(() => {});
  for (let i = 0; i < 200; i++) await auth.login({ username: `junk${i}`, password: 'x'.repeat(12), ip: `2002:db8:${i}::1` }).catch(() => {});
  assert.equal(await codeOf(auth.login({ username: 'plain', password: PASSWORD, ip: '5.5.5.5' })), 'locked');
});
