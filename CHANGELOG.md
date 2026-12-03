# Changelog

## 0.2.0
- Lock mails only for a real admin, with one common pause; the per-admin memory is capped.
- Lock per username + IP pair (strangers can no longer lock the admin out); at most 2 password checks at once; IPv6 by /64.
- Logout needs JSON (CSRF); `Cache-Control: no-store`; `__Host-` cookie; weak `SESSION_SECRET` refused.
- `npm run hash` asks for the passphrase instead of taking it from the command line; the example server hides error details.
- A login hit by 20+ failures an hour from many addresses refuses new addresses (known ones still get in) and mails the owner; a "busy" answer no longer counts as a failed login; IPv6 with a dotted tail is counted by /64; the example warns when TOTP is not set.
- README: new "Limits" section.

## 0.1.0
- First release.
