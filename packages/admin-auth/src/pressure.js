// Soft limit on ONE login across all addresses. A per-address lock alone lets an attacker spread guesses
// over thousands of networks. Past `maxFailures` failures within `windowMs`, addresses from which this login
// never logged in successfully are refused until the window ends; known addresses still get in.
class LoginPressure {
  constructor({ maxFailures, windowMs, maxNames, maxKnownIps, now }) {
    Object.assign(this, { maxFailures, windowMs, maxNames, maxKnownIps, now });
    this.failures = new Map(); // name -> { count, since }
    this.known = new Map(); // name -> Set of addresses of successful logins (oldest first)
  }

  fail(name) {
    let e = this.failures.get(name);
    if (!e || this.now() - e.since >= this.windowMs) e = { count: 0, since: this.now() };
    e.count += 1;
    this.remember(this.failures, name, e);
  }

  unfail(name) {
    const e = this.failures.get(name);
    if (!e) return;
    e.count -= 1;
    if (e.count < 1) this.failures.delete(name); // do not leave an empty record behind
  }

  // Seconds this address must wait for this login, or 0.
  blockedForSec(name, where) {
    const e = this.failures.get(name);
    if (!e || e.count <= this.maxFailures) return 0;
    const left = e.since + this.windowMs - this.now();
    if (left <= 0 || (this.known.get(name) || new Set()).has(where)) return 0;
    return Math.ceil(left / 1000);
  }

  trust(name, where) {
    const ips = this.known.get(name) || new Set();
    ips.delete(where);
    ips.add(where);
    if (ips.size > this.maxKnownIps) ips.delete(ips.values().next().value);
    this.remember(this.known, name, ips);
  }

  // Junk usernames must not grow memory: the oldest entries go first (Map order = recency).
  // Logins already over the limit go last, so a flood of made-up names cannot push the attacked admin out.
  remember(map, name, value) {
    map.delete(name);
    map.set(name, value);
    if (map.size <= this.maxNames) return;
    const quiet = [...map].find(([, v]) => !(map === this.failures && v.count > this.maxFailures));
    map.delete((quiet || [map.keys().next().value])[0]);
  }
}

module.exports = { LoginPressure };
