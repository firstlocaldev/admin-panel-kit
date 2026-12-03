'use strict';
// Run: cp .env.example .env, fill it, then `npm start`
const express = require('express');
const { createAdminPanel, createMailer } = require('../src');

// One admin, kept in the environment. For several admins read them from your database in getUser.
const admin = {
  username: process.env.ADMIN_USERNAME,
  passwordHash: process.env.ADMIN_PASSWORD_HASH, // make it with: npm run hash
  totpSecret: process.env.ADMIN_TOTP_SECRET || undefined,
};

if (!admin.totpSecret) console.warn('WARNING: ADMIN_TOTP_SECRET is not set - the admin logs in with the password alone. Set it (npm run hash prints one).');

const mailer = createMailer({ apiKey: process.env.RESEND_API_KEY, from: process.env.MAIL_FROM });
const panel = createAdminPanel({
  secret: process.env.SESSION_SECRET, // 32+ random characters (openssl rand -hex 32)
  getUser: async (username) => (username === admin.username.toLowerCase() ? admin : null),
  mailer,
  alertTo: process.env.ALERT_EMAIL,
});

const app = express();
if (process.env.TRUST_PROXY) app.set('trust proxy', Number(process.env.TRUST_PROXY));
app.use('/admin', panel.router);
app.get('/admin/secret', panel.requireAdmin, (req, res) => res.json({ hello: req.admin.sub })); // your own protected routes

// Last resort: log the real error on the server, tell the client nothing about it (no stack trace).
app.use((err, req, res, next) => {
  console.error('request failed:', err.message);
  res.status(500).json({ error: 'Server error.' });
});

app.listen(Number(process.env.PORT) || 3000);
