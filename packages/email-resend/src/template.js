const { MailError } = require('./errors');

const HTML_ESCAPES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (c) => HTML_ESCAPES[c]);
}

// "Hi {{name}}": values are HTML-escaped by default. Pass { escape: false }
// only for plain-text parts (subject, text body).
function renderTemplate(template, vars = {}, { escape = true } = {}) {
  return String(template).replace(/\{\{\s*([\w.-]+)\s*\}\}/g, (_, name) => {
    if (!Object.prototype.hasOwnProperty.call(vars, name)) {
      throw new MailError(`Template variable "${name}" was not provided.`);
    }
    return escape ? escapeHtml(vars[name]) : String(vars[name]);
  });
}

// htmlTemplate`<p>${userName}</p>` escapes every interpolated value.
function htmlTemplate(strings, ...values) {
  return strings.reduce((out, s, i) => out + s + (i < values.length ? escapeHtml(values[i]) : ''), '');
}

module.exports = { escapeHtml, renderTemplate, htmlTemplate };
