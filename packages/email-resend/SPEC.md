# email-resend: spec

## Behaviour
- `createMailer(options)` returns `{ send, sendTemplate, outbox }`.
- `send({ to, subject, html?, text?, replyTo?, idempotencyKey? })` POSTs to `<baseUrl>/emails` with `Authorization: Bearer <apiKey>` and resolves `{ id }`.
- Retry on HTTP 429, 5xx and network errors: up to `retries` extra attempts, delay `retryDelayMs * 2^attempt` (capped by `maxDelayMs`); a `Retry-After` header (seconds) wins, also capped. Other 4xx fail at once.
- Every logical send carries one `Idempotency-Key` (given or random), reused by retries, so a retry never makes a duplicate mail.
- `dryRun: true`: nothing leaves the process; the message is validated and pushed to `outbox`, `send` resolves `{ id: "dry-run-N", dryRun: true }`.
- Templates: `renderTemplate("Hi {{name}}", vars)` escapes every value for HTML (`& < > " '`); a missing variable throws. `htmlTemplate` tagged literal escapes interpolations. There is deliberately no "raw" syntax.

## Abuse and safety
- Header injection: `to`, `from`, `subject`, `replyTo` containing CR/LF/NUL are rejected.
- Addresses are validated (simple shape, <= 254 chars); at most `maxRecipients` (default 50) per send.
- `subject` <= 998 chars, body <= `maxBodyBytes` (default 1 MB) — cheap guard against a runaway template.
- API key is never put in errors or logs; the error carries `status` and the API message only.
- `baseUrl` is fixed by the developer (option), never taken from message data. Must be https (http allowed only for localhost).
- Request timeout (`timeoutMs`, default 10 s) so a hung API cannot hang the app.
- Numeric options are range-checked (`retries` 0..10, delays >= 0, timeout >= 1).
