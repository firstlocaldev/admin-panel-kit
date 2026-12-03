# admin-auth

Admin login with no dependencies: scrypt password hashes, TOTP codes (RFC 6238, Google Authenticator
compatible), a signed session cookie, and a lockout after repeated failures.
Pieces work alone or together through `createAdminAuth`.

```js
const { createAdminAuth, hashPassword, generateTotpSecret, otpauthUri } = require('admin-auth');

// once, when creating the admin: store passwordHash and totpSecret in your database
const passwordHash = await hashPassword('a long passphrase');
const totpSecret = generateTotpSecret(); // show otpauthUri({ secret, account, issuer }) as a QR code

const auth = createAdminAuth({
  secret: process.env.SESSION_SECRET, // 32+ characters, e.g. from `openssl rand -hex 32`
  getUser: async (username) => db.findAdmin(username), // { username, passwordHash, totpSecret? } or null
});

app.post('/admin/login', async (req, res) => {
  try {
    const { cookie } = await auth.login({ ...req.body, ip: req.ip });
    res.setHeader('Set-Cookie', cookie).json({ ok: true });
  } catch (e) {
    res.status(e.code === 'locked' || e.code === 'busy' ? 429 : 401).json({ error: e.message });
  }
});
app.use('/admin/api', auth.middleware()); // sets req.admin
```

## Options

| Option | Default | Meaning |
|---|---|---|
| `secret` | required | 32+ characters (8+ different ones), signs sessions |
| `getUser` | required | `async (username) => user or null` |
| `maxFailures` | `5` | failures before a lock (per username + ip pair, and per ip) |
| `lockMs` | `900000` | lock length, 15 min |
| `maxTrackedKeys` | `10000` | memory cap of the failure table |
| `sessionTtlSec` | `28800` | session life, 8 h (max 30 days) |
| `cookieName` | `admin_session` | |
| `userMaxFailures` / `userWindowMs` | `20` / 1 h | failures of one login from ALL addresses; past it, addresses that never logged in successfully get `locked` until the window ends |
| `maxKnownIps` | `50` | successful-login addresses remembered per login |
| `hostPrefix` | `true` | names the cookie `__Host-admin_session`: only the exact host can set it |
| `maxParallelChecks` / `maxQueuedChecks` | `2` / `8` | password checks at once / waiting in line; more get error `busy` (answer 429) |
| `now` | `Date.now` | clock, replace in tests |

## Safety

- Same error for unknown user and wrong password; unknown users cost the same time.
- A flood of logins cannot eat the CPU: scrypt runs at most `maxParallelChecks` at a time. IPv6 addresses are counted by /64 network.
- Behind a reverse proxy set Express `trust proxy` AND make the proxy overwrite `X-Forwarded-For` (not append to it); otherwise anyone can fake a new address on every request and dodge the ip lock.
- Protected answers carry `Cache-Control: no-store`.
- The lock is checked before the password, so a lucky guess during a lock does nothing.
- A TOTP code works once (replay blocked).
- Cookie is `HttpOnly; Secure; SameSite=Strict`. Serve the admin over https.
- The attempt is counted before the password is checked, so parallel guesses cannot outrun the lock.
- When one login is guessed from many addresses, a new address of the admin waits for the window to end; an address he logged in from before still gets in.
- That limit still allows about 21 guesses an hour per login, so turn on TOTP or use a password of 16+ characters. During an attack a new address of the admin waits up to an hour.
- Sessions are not revoked on the server: `logoutCookie()` only clears the cookie, a stolen token lives until it expires, also after a password change or removing the admin (keep `sessionTtlSec` short; change `secret` to kill all sessions).
- The `Secure` cookie is not sent over plain http, so local dev needs https (browsers treat `localhost` as secure).

## Limits (read before relying on it)

- No lock on the username alone, so many addresses together can still guess one password slowly. Use a long passphrase and TOTP.
- TOTP is optional: an admin without `totpSecret` logs in with the password only.
- The lockout table and the used-code memory are in process memory: a restart forgets them (the last code can be used again within its window) and several processes do not share them. Rate-limit at the proxy too.

Also exported: `hashPassword`, `verifyPassword`, `totpCode`, `verifyTotp`, `signSession`, `verifySession`.
See [SPEC.md](SPEC.md). MIT license.
