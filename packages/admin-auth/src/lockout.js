// Failure counter with temporary lock, kept in memory (one process).
class Lockout {
  constructor({ maxFailures, lockMs, maxTrackedKeys, now }) {
    this.maxFailures = maxFailures;
    this.lockMs = lockMs;
    this.maxTrackedKeys = maxTrackedKeys;
    this.now = now;
    this.entries = new Map(); // key -> { failures, lockedUntil }
  }

  isLocked(entry) {
    return entry.lockedUntil > this.now();
  }

  // Seconds left on the lock, or 0 when free.
  lockedForSec(key) {
    const e = this.entries.get(key);
    return e && this.isLocked(e) ? Math.ceil((e.lockedUntil - this.now()) / 1000) : 0;
  }

  fail(key) {
    this.makeRoom();
    const e = this.entries.get(key) || { failures: 0, lockedUntil: 0 };
    if (e.lockedUntil && !this.isLocked(e)) Object.assign(e, { failures: 0, lockedUntil: 0 });
    e.failures += 1;
    if (e.failures >= this.maxFailures) e.lockedUntil = this.now() + this.lockMs;
    this.entries.delete(key); // re-insert: Map order = recency
    this.entries.set(key, e);
  }

  // Takes back one failure (the attempt never really happened, e.g. the server was busy).
  unfail(key) {
    const e = this.entries.get(key);
    if (!e || e.failures < 1) return;
    e.failures -= 1;
    if (e.failures < this.maxFailures) e.lockedUntil = 0;
  }

  reset(key) {
    this.entries.delete(key);
  }

  // Junk usernames must not grow memory without bound. Evict oldest entries
  // that are not locked first, so flooding cannot unlock a victim.
  makeRoom() {
    if (this.entries.size < this.maxTrackedKeys) return;
    for (const [k, e] of this.entries) {
      if (this.entries.size < this.maxTrackedKeys) return;
      if (!this.isLocked(e)) this.entries.delete(k);
    }
    while (this.entries.size >= this.maxTrackedKeys) this.entries.delete(this.entries.keys().next().value);
  }

  size() {
    return this.entries.size;
  }
}

module.exports = { Lockout };
