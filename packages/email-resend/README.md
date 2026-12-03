# email-resend

Send email through the [Resend](https://resend.com) API with no dependencies.
Templates escape HTML by default, failed sends are retried safely (no duplicate mails),
and a dry-run mode lets you develop and test without sending anything.

```js
const { createMailer } = require('email-resend');

const mailer = createMailer({
  apiKey: process.env.RESEND_API_KEY,
  from: 'Shop <no-reply@example.com>',
  templates: {
    welcome: { subject: 'Welcome, {{name}}', html: '<p>Hi {{name}}!</p>' },
  },
});

await mailer.sendTemplate('welcome', { to: 'user@example.com', vars: { name: '<b>Ann</b>' } });
await mailer.send({ to: 'user@example.com', subject: 'Plain', text: 'Hello' });
```

In tests use `createMailer({ from, dryRun: true })` and read `mailer.outbox`.

## Options

| Option | Default | Meaning |
|---|---|---|
| `apiKey` | required (not in dry-run) | Resend API key |
| `from` | required | sender, `a@b.co` or `Name <a@b.co>` |
| `dryRun` | `false` | validate and collect into `outbox`, send nothing |
| `maxOutbox` | `1000` | dry-run only: how many mails `outbox` keeps, oldest dropped |
| `retries` | `2` (0..10) | extra attempts on 429, 5xx, network errors |
| `retryDelayMs` | `500` | first pause; doubles each attempt; `Retry-After` wins |
| `maxDelayMs` | `10000` | cap for any pause |
| `timeoutMs` | `10000` | per-request timeout |
| `maxRecipients` | `50` | recipients per send |
| `maxBodyBytes` | `1048576` | html + text size cap |
| `templates` | `{}` | `{ name: { subject, html?, text? } }` with `{{var}}` placeholders |
| `baseUrl` | Resend API | https only (http for localhost, e.g. a mock) |
| `logger` | none | `(event, data) => void`, called on retries; never gets the key |
| `fetch`, `sleep` | global / timer | replace for tests |

## Safety

- Values in `{{var}}` and in `htmlTemplate` are HTML-escaped; a missing variable throws.
- Line breaks in `to`, `from`, `subject`, `replyTo` are rejected (header injection).
- One `Idempotency-Key` per send is reused by retries.
- The API key never appears in errors.
- If Resend answers 200 with an unreadable body, `send` still succeeds (`id` is `undefined`): the mail is out and must not be retried.
- Escaping does not make a link safe: never put a user-supplied value into `href="{{url}}"`. A `javascript:` address passes HTML escaping. Check that links start with `https://` first.

See [SPEC.md](SPEC.md). MIT license.
