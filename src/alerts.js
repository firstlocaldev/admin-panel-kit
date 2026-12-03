'use strict';

const MAX_NAME_LENGTH = 128;

/**
 * Emails the owner about login events. Sending never blocks or breaks a login:
 * a mail error is logged and forgotten.
 * A lock alert goes out only for a REAL admin (an attacker typing made-up names gets nothing),
 * at most one per `anyLockCooldownMs` for everybody and one per `lockCooldownMs` per admin,
 * so nobody can turn your inbox into a flood.
 */
function createAlerts({
  mailer, to, logger = console, now = Date.now,
  lockCooldownMs = 10 * 60_000, anyLockCooldownMs = 60_000, maxTrackedAdmins = 1000,
}) {
  if (!mailer) throw new Error('mailer is required: pass createMailer(...) from packages/email-resend (use dryRun: true while testing)');
  if (!to) throw new Error('to is required: the address that should get security alerts');
  const lastLockAlert = new Map(); // admin -> time of the last alert; oldest dropped past maxTrackedAdmins
  let lastAnyLockAlert = -Infinity;
  let checking = false; // one lookup at a time, so a flood of locked requests does not become a flood of queries

  const send = (subject, text) =>
    mailer.send({ to, subject, text }).catch((err) => logger.error('alert mail failed:', err.message));

  function remember(admin) {
    lastLockAlert.delete(admin);
    lastLockAlert.set(admin, now());
    if (lastLockAlert.size > maxTrackedAdmins) lastLockAlert.delete(lastLockAlert.keys().next().value);
    lastAnyLockAlert = now();
  }

  return {
    loggedIn: (username, ip) => send('Admin login', `${username} logged in from ${ip || 'unknown ip'}.`),

    // `findAdmin()` answers the real username of the locked admin, or null when there is no such admin.
    async locked(findAdmin, ip) {
      if (checking || now() - lastAnyLockAlert < anyLockCooldownMs) return;
      checking = true;
      try {
        const found = await findAdmin();
        if (!found) return;
        const admin = String(found).slice(0, MAX_NAME_LENGTH);
        const last = lastLockAlert.get(admin);
        if (last !== undefined && now() - last < lockCooldownMs) return;
        remember(admin);
        await send('Admin login locked', `Too many failed logins for "${admin}" (last from ${ip || 'unknown ip'}). Logins from this address, or from new addresses, are refused for a while.`);
      } catch (err) {
        logger.error('lock alert failed:', err.message);
      } finally {
        checking = false;
      }
    },
  };
}

module.exports = { createAlerts, MAX_NAME_LENGTH };
