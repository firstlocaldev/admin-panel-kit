'use strict';

const express = require('express');
const { createAdminAuth } = require('../packages/admin-auth');
const { createAlerts, MAX_NAME_LENGTH } = require('./alerts');

const MAX_BODY = '2kb'; // a login form is tiny; refuse anything bigger
const JSON_TYPE = /^application\/json\s*(;|$)/i; // a cross-site page cannot send this without a CORS check

// Same shape the login uses for lookups: no attacker-sized or non-string names
const cleanName = (username) => (typeof username === 'string' ? username.trim().toLowerCase().slice(0, MAX_NAME_LENGTH) : '');

/**
 * Admin router: POST /login, POST /logout, GET /me (protect your own routes with `panel.requireAdmin`).
 * Mount it on /admin; serve it over https (the session cookie is Secure).
 * `getUser(username)` -> { username, passwordHash, totpSecret? } or null.
 */
function createAdminPanel({ secret, getUser, mailer, alertTo, logger = console, ...authOptions }) {
  const auth = createAdminAuth({ secret, getUser, ...authOptions });
  const alerts = createAlerts({ mailer, to: alertTo, logger });
  const router = express.Router();
  const findAdmin = async (name) => {
    const user = name ? await getUser(name) : null;
    return user ? user.username || name : null;
  };
  router.use((req, res, next) => {
    res.set('Cache-Control', 'no-store'); // login answers and /me must never sit in a cache
    next();
  });
  router.use(express.json({ limit: MAX_BODY }));

  router.post('/login', async (req, res) => {
    const { username, password, totp } = req.body || {};
    const name = cleanName(username);
    try {
      const { cookie } = await auth.login({ username, password, totp, ip: req.ip });
      alerts.loggedIn(name, req.ip);
      res.setHeader('Set-Cookie', cookie).json({ ok: true });
    } catch (err) {
      if (err.code === 'locked') {
        alerts.locked(() => findAdmin(name), req.ip);
        return res.set('Retry-After', String(err.retryAfterSec)).status(429).json({ error: err.message });
      }
      if (err.code === 'busy') return res.set('Retry-After', String(err.retryAfterSec)).status(429).json({ error: err.message });
      if (err.code === 'invalid_credentials') return res.status(401).json({ error: err.message });
      logger.error('login failed:', err);
      return res.status(500).json({ error: 'Server error.' });
    }
  });

  router.post('/logout', (req, res) => {
    // Same rule as login (JSON only), so another site cannot log the admin out with a hidden form
    if (!JSON_TYPE.test(req.get('content-type') || '')) return res.status(415).json({ error: 'Send JSON.' });
    res.setHeader('Set-Cookie', auth.logoutCookie()).json({ ok: true });
  });

  router.get('/me', auth.middleware(), (req, res) => res.json({ username: req.admin.sub }));

  // body-parser errors (too big, broken JSON): a short JSON answer, never a stack trace
  router.use((err, req, res, next) => {
    if (!err.status || err.status >= 500) return next(err);
    return res.status(err.status).json({ error: 'Bad request.' });
  });

  return { router, requireAdmin: auth.middleware() };
}

module.exports = { createAdminPanel };
