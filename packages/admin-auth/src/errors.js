// code: "invalid_credentials" | "locked" | "busy" (retryAfterSec is set for the last two)
class AuthError extends Error {
  constructor(code, message, { retryAfterSec } = {}) {
    super(message);
    this.name = 'AuthError';
    this.code = code;
    if (retryAfterSec !== undefined) this.retryAfterSec = retryAfterSec;
  }
}

module.exports = { AuthError };
