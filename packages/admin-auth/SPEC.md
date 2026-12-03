# admin-auth: spec

## Parts
- `hashPassword(pw)` / `verifyPassword(pw, stored)`: scrypt, random 16-byte salt, stored as `scrypt$N$r$p$salt$hash` (base64url). Verification uses `timingSafeEqual`.
- TOTP (RFC 6238, HMAC-SHA1, 30 s, 6 digits): `generateTotpSecret()` (base32), `totpCode(secret, time)`, `verifyTotp(secret, code, { window, lastStep })` returns the matched step or `null`, `otpauthUri(...)`.
- Sessions: `signSession` / `verifySession`: `base64url(payload).base64url(HMAC-SHA256)`, payload `{ sub, iat, exp }`. Cookie: `HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age`.
- `createAdminAuth(options)`: `login`, `verify`, `logout cookie`, `middleware`, with lockout.

## Login flow
1. Normalise the username (trim, lower-case, max 128 chars).
2. If username or ip is locked: fail with `locked` and `retryAfterSec`, without checking the password (a correct guess during a lock gives nothing).
3. Load the user (`getUser`). Unknown user: still run a scrypt verify against a dummy hash, same error as wrong password.
4. Wrong password, missing/wrong TOTP: count a failure for username and ip. After `maxFailures` the key is locked for `lockMs`.
5. TOTP code must be a newer step than the last accepted one (replay protection).
6. Success: clear counters, return signed session cookie.

## Abuse and safety
- User enumeration: the same error code `invalid_credentials` and similar timing for unknown user and wrong password.
- Brute force: lockout per (username, ip) pair and per ip (not per username alone: strangers must not lock the admin out); at most 2 scrypt checks at once; a soft limit per login over all addresses (unknown addresses wait after 20 failures an hour); a 'busy' refusal is not counted as a failure; lock check comes before the password check.
- Password length capped (1024 chars) so a huge input cannot burn CPU; minimum length at hash time (default 10).
- Stored-hash parameters are range-checked before use.
- Session secret must be at least 32 bytes; tampered, expired, future-dated or malformed tokens are rejected; constant-time signature compare.
- Cookie is HttpOnly, Secure, SameSite=Strict (also CSRF defence for cookie auth).
- Lockout store is capped in size so junk usernames cannot exhaust memory.
- No secrets in errors or logs.
