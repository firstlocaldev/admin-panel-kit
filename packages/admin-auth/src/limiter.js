const { AuthError } = require('./errors');

// Lets at most `maxParallel` jobs run at once; a few more wait in line, the rest are refused.
// Used for password checks: scrypt is deliberately heavy, so a flood of logins must not eat the server.
class Limiter {
  constructor({ maxParallel, maxQueued }) {
    this.maxParallel = maxParallel;
    this.maxQueued = maxQueued;
    this.active = 0;
    this.waiting = []; // resolve functions of jobs waiting for a free slot
  }

  async run(job) {
    if (this.active >= this.maxParallel) {
      if (this.waiting.length >= this.maxQueued) {
        throw new AuthError('busy', 'Too many login attempts at once. Try again in a moment.', { retryAfterSec: 1 });
      }
      await new Promise((resolve) => this.waiting.push(resolve)); // the slot is handed over by release()
    } else {
      this.active += 1;
    }
    try {
      return await job();
    } finally {
      this.release();
    }
  }

  release() {
    const next = this.waiting.shift();
    if (next) next(); // keep the slot: active stays the same
    else this.active -= 1;
  }
}

module.exports = { Limiter };
