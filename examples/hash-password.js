'use strict';
// npm run hash   (asks for the passphrase without showing it, prints the hash for ADMIN_PASSWORD_HASH)
// The passphrase is never taken from the command line: it would stay in your shell history.
const { hashPassword, generateTotpSecret } = require('../src');

function readPassphrase() {
  return new Promise((resolve) => {
    const stdin = process.stdin;
    stdin.setEncoding('utf8');
    if (!stdin.isTTY) { // piped: printf '%s' "$PASS" | npm run hash
      let text = '';
      stdin.on('data', (chunk) => { text += chunk; });
      stdin.on('end', () => resolve(text.replace(/\r?\n$/, '')));
      return;
    }
    process.stderr.write('Passphrase (hidden): ');
    stdin.setRawMode(true);
    stdin.resume();
    let typed = '';
    stdin.on('data', (chunk) => {
      for (const ch of chunk) {
        if (ch === '\r' || ch === '\n') {
          stdin.setRawMode(false);
          stdin.pause();
          process.stderr.write('\n');
          return resolve(typed);
        }
        if (ch === '\u0003') process.exit(130); // Ctrl+C
        if (ch === '\u007f' || ch === '\b') typed = typed.slice(0, -1);
        else typed += ch;
      }
    });
  });
}

(async () => {
  const password = await readPassphrase();
  if (!password) throw new Error('No passphrase given. Run: npm run hash');
  console.log('ADMIN_PASSWORD_HASH=' + (await hashPassword(password)));
  console.log('ADMIN_TOTP_SECRET=' + generateTotpSecret()); // optional: add it to an authenticator app
})().catch((err) => {
  console.error(err.message);
  process.exit(1);
});
