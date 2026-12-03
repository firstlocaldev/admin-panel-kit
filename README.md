# admin-panel-kit

[![CI](https://github.com/firstlocaldev/admin-panel-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/firstlocaldev/admin-panel-kit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![version](https://img.shields.io/badge/version-0.2.0-informational)

Admin login for a small web app or bot backend: a password stored as an scrypt hash, optional authenticator-app code (TOTP), a signed `HttpOnly` session cookie, lockout after failed attempts and an email alert to the owner.
There is no outside auth provider; mail goes through your own Resend account, and only if you turn alerts on.
You get a ready Express router and a guard for your own admin routes.

The login logic is in [`admin-auth`](packages/admin-auth), the alert mail in [`email-resend`](packages/email-resend), and `src/` joins them.

Not an npm package: clone the repo and run the example. It does not replace a security review of your own app.

## Example

```js
const { createAdminPanel, createMailer } = require('./src');

const panel = createAdminPanel({
  secret: process.env.SESSION_SECRET,                       // 32+ random characters
  getUser: async (name) => (name === 'boss' ? { username: 'boss', passwordHash, totpSecret } : null),
  mailer: createMailer({ apiKey: process.env.RESEND_API_KEY, from: 'App <no-reply@example.com>' }),
  alertTo: 'owner@example.com',
});
app.use('/admin', panel.router);                            // POST /login, POST /logout, GET /me
app.get('/admin/stats', panel.requireAdmin, (req, res) => res.json({ by: req.admin.sub }));
```

Full file: [`examples/server.js`](examples/server.js). `npm install`, make a hash with `npm run hash` (it asks for the passphrase and does not show it), copy `.env.example` to `.env`, fill it, `npm start`.

## Settings

| Variable / option | Default | Meaning |
|---|---|---|
| `ADMIN_USERNAME`, `ADMIN_PASSWORD_HASH` | required | the admin; hash from `npm run hash` |
| `ADMIN_TOTP_SECRET` | none | adds a 6-digit code to the login |
| `SESSION_SECRET` | required | 32+ random characters (`openssl rand -hex 32`); obviously weak ones are refused; changing it logs everyone out |
| `RESEND_API_KEY`, `MAIL_FROM`, `ALERT_EMAIL` | required for alerts | sender and receiver of security mails |
| `TRUST_PROXY` | off | `1` only behind one reverse proxy that OVERWRITES `X-Forwarded-For` (nginx: `proxy_set_header X-Forwarded-For $remote_addr;`), otherwise anyone can fake an address |
| `maxFailures` / `lockMs` | `5` / 15 min | lockout (per username + IP pair, and per IP; IPv6 by /64) |
| `maxParallelChecks` / `maxQueuedChecks` | `2` / `8` | password checks at once / waiting; more get 429 |
| `hostPrefix` | `true` | session cookie is `__Host-admin_session` (needs https, no `Domain`) |
| `sessionTtlSec` | 8 h | session life |

More: [`packages/admin-auth/README.md`](packages/admin-auth/README.md), [`packages/email-resend/README.md`](packages/email-resend/README.md).

## Good to know

- Serve it over https: the cookie is `Secure`.
- You get one mail per successful login. A lock mail is sent only for a real admin, at most one per minute in total and one per 10 minutes per admin, so an attacker typing made-up names cannot flood your inbox. A failed mail never breaks a login.
- `POST /logout` must be sent as JSON (`Content-Type: application/json`), like login; a cross-site form is refused with 415.
- Admin answers carry `Cache-Control: no-store`.
- Tests: `npm test` runs the glue tests and the tests of both modules (mail is in dry-run mode, nothing is sent).

## Limits

- Sessions are signed tokens, not stored: logout clears the cookie, but a stolen token lives until it expires, also after a password change or removing the admin (keep the TTL short; changing `SESSION_SECRET` ends all sessions).
- TOTP is optional: an admin without `ADMIN_TOTP_SECRET` logs in with the password only. Set it.
- One login is also limited across all addresses: after more than 20 failures in an hour, addresses from which that login never signed in successfully get 429 until the hour passes (you get a mail). During an attack a NEW address of the admin waits; an address he logged in from before (the last 50 are remembered, in memory) still gets in. That is still about 21 guesses an hour per login, so turn on TOTP or use a password of 16+ characters; during an attack a new address of the admin waits up to an hour.
- Lockout, known addresses and used-code memory live in the process: a restart forgets them and several processes do not share them. Limit at the proxy too.

## Origin

Extracted from a subscription service I have been building and running since October 2026, then made standalone and covered by its own tests.

## License

MIT, see [LICENSE](LICENSE).
