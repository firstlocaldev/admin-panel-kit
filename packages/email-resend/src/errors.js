class MailError extends Error {
  constructor(message, { status, cause } = {}) {
    super(message);
    this.name = 'MailError';
    if (status !== undefined) this.status = status;
    if (cause) this.cause = cause;
  }
}

module.exports = { MailError };
