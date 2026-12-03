# Changelog

## 0.2.0
- Security: the lock is per username + ip pair (and per ip), so strangers on other addresses can no longer lock the real admin out.
- Security: at most 2 password checks run at once, 8 wait in line, the rest get `busy` (answer 429). IPv6 addresses are counted by /64.
- Security: the session cookie is named `__Host-admin_session` by default (option `hostPrefix`); protected answers carry `Cache-Control: no-store`.
- Security: an obviously weak secret (fewer than 8 different characters) is refused; the timing-equalizing dummy hash is made at creation.
- Security: one login hit by 20+ failures an hour from many addresses refuses addresses it never saw succeed (options `userMaxFailures`, `userWindowMs`, `maxKnownIps`); a `busy` answer is no longer counted as a failure; IPv6 with a dotted IPv4 tail is counted by /64.
- Changed: the default cookie name now has the `__Host-` prefix, so existing sessions end once after the update.

## 0.1.0
- First release.
