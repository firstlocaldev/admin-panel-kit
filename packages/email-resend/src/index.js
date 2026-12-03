const { createMailer } = require('./mailer');
const { escapeHtml, renderTemplate, htmlTemplate } = require('./template');
const { MailError } = require('./errors');

module.exports = { createMailer, escapeHtml, renderTemplate, htmlTemplate, MailError };
