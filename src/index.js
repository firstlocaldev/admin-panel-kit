'use strict';

const { hashPassword, generateTotpSecret, otpauthUri } = require('../packages/admin-auth');
const { createMailer } = require('../packages/email-resend');
const { createAdminPanel } = require('./panel');
const { createAlerts } = require('./alerts');

module.exports = { createAdminPanel, createAlerts, createMailer, hashPassword, generateTotpSecret, otpauthUri };
