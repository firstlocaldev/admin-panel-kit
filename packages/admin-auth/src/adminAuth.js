const { AuthError } = require('./errors');
const { Lockout } = require('./lockout');
const { Limiter } = require('./limiter');
const { LoginPressure } = require('./pressure');
const { ipKey } = require('./ipKey');
const { hashPassword, verifyPassword } = require('./password');
const { verifyTotp } = require('./totp');
const {
  signSession, verifySession, sessionCookie, clearSessionCookie, readCookie,
  assertSecret, DEFAULT_COOKIE_NAME, DEFAULT_TTL_SEC,
} = require('./session');

const DEFAULTS = {
  maxFailures: 5,
  lockMs: 15 * 60 * 1000,
  maxTrackedKeys: 10000,
  sessionTtlSec: DEFAULT_TTL_SEC,
  cookieName: DEFAULT_COOKIE_NAME,
  hostPrefix: true, // cookie name starts with __Host-: a sibling subdomain cannot plant it
  maxParallelChecks: 2, // scrypt is heavy: this many password checks at once
  maxQueuedChecks: 8, // this many wait in line, the rest get 'busy'
  userMaxFailures: 20, // failures of one login (from all addresses) per window before new addresses are refused
  userWindowMs: 60 * 60 * 1000,
  maxKnownIps: 50, // addresses of successful logins remembered per login
};
const HOST_PREFIX = '__Host-';
const MAX_USERNAME_LENGTH = 128;
const INVALID = 'Wrong username, password or code.';

function checkOptions(o) {
  assertSecret(o.secret);
  if (typeof o.getUser !== 'function') throw new Error('Option "getUser" is required: async (username) => { username, passwordHash, totpSecret? } | null.');
  const positive = (name) => {
    if (!Number.isInteger(o[name]) || o[name] < 1) throw new Error(`Option "${name}" must be a positive integer.`);
  };
  ['maxFailures', 'lockMs', 'maxTrackedKeys', 'sessionTtlSec', 'maxParallelChecks', 'maxQueuedChecks', 'userMaxFailures', 'userWindowMs', 'maxKnownIps'].forEach(positive);
}

function createAdminAuth(options = {}) {
  const o = { ...DEFAULTS, now: Date.now, ...options };
  checkOptions(o);
  const lockout = new Lockout(o);
  const lastTotpStep = new Map(); // username -> step; replay protection
  const cookieName = o.hostPrefix && !o.cookieName.startsWith(HOST_PREFIX) ? HOST_PREFIX + o.cookieName : o.cookieName;
  const pressure = new LoginPressure({
    maxFailures: o.userMaxFailures, windowMs: o.userWindowMs, maxNames: o.maxTrackedKeys, maxKnownIps: o.maxKnownIps, now: o.now,
  });
  const checks = new Limiter({ maxParallel: o.maxParallelChecks, maxQueued: o.maxQueuedChecks });
  // Lets an unknown user cost the same time as a known one. Made now, not on the first request.
  const dummyHash = hashPassword('dummy-password-for-timing');
  dummyHash.catch(() => {}); // a failure is reported when a login awaits it, not as an unhandled rejection

  const normalize = (name) => (typeof name === 'string' ? name.trim().toLowerCase().slice(0, MAX_USERNAME_LENGTH) : '');

  async function login({ username, password, totp, ip } = {}) {
    const name = normalize(username);
    // Lock per (username, ip), not per username alone: otherwise a stranger could lock the real admin out
    // just by guessing his name. The ip key also stops one address spraying many usernames.
    const where = ipKey(ip);
    const keys = [`pair:${name}|${where}`, where ? `ip:${where}` : null].filter(Boolean);

    const waitSec = Math.max(0, pressure.blockedForSec(name, where), ...keys.map((k) => lockout.lockedForSec(k)));
    if (waitSec > 0) throw new AuthError('locked', `Too many failed attempts. Try again in ${waitSec} s.`, { retryAfterSec: waitSec });

    // Count the attempt BEFORE any await, so parallel guesses cannot all slip
    // past the check above. A successful login resets the counters below.
    keys.forEach((k) => lockout.fail(k));
    pressure.fail(name);
    // A refusal because we are busy says nothing about the guess: take the failure back.
    const check = async (job) => {
      try {
        return await checks.run(job);
      } catch (err) {
        if (err.code === 'busy') {
          keys.forEach((k) => lockout.unfail(k));
          pressure.unfail(name);
        }
        throw err;
      }
    };

    const user = name ? await o.getUser(name) : null;
    let passwordOk;
    if (user) {
      passwordOk = await check(() => verifyPassword(password, user.passwordHash));
    } else {
      const fake = await dummyHash;
      await check(() => verifyPassword(password, fake));
      passwordOk = false;
    }

    let totpStep = null;
    let totpOk = true;
    if (user && user.totpSecret) {
      totpStep = verifyTotp(user.totpSecret, totp, { lastStep: lastTotpStep.get(name), now: o.now() });
      totpOk = totpStep !== null;
    }

    if (!passwordOk || !totpOk) {
      throw new AuthError('invalid_credentials', INVALID);
    }
    if (totpStep !== null) lastTotpStep.set(name, totpStep);
    keys.forEach((k) => lockout.reset(k));
    pressure.unfail(name); // it was counted before the check; a success is not a failure
    pressure.trust(name, where);
    const token = signSession({ sub: user.username || name }, o.secret, { ttlSec: o.sessionTtlSec, now: o.now() });
    return { token, cookie: sessionCookie(token, { name: cookieName, maxAgeSec: o.sessionTtlSec }) };
  }

  const verify = (token) => verifySession(token, o.secret, { now: o.now() });
  const logoutCookie = () => clearSessionCookie({ name: cookieName });

  // Express-style: sets req.admin = { sub, iat, exp } or answers 401.
  function middleware() {
    return (req, res, next) => {
      res.setHeader('Cache-Control', 'no-store'); // never keep admin pages in a shared or browser cache
      const session = verify(readCookie(req.headers && req.headers.cookie, cookieName));
      if (!session) return res.status(401).json({ error: 'Not logged in.' });
      req.admin = session;
      return next();
    };
  }

  return { login, verify, logoutCookie, middleware, trackedKeys: () => lockout.size() };
}

module.exports = { createAdminAuth };
