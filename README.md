# receiptvalet.email relay

The server half of "forward any receipt email to your receipts address", and since Nov 21, 2026 the
way a registered phone has a receipt read by Claude. One Cloudflare Worker.

- `src/worker.js` — everything the server does, about 480 lines, commented.
- `src/privacy.js` — the privacy page served at `https://receiptvalet.email/privacy` (wording approved by the operator, Nov 22, 2026).
- `test/worker.test.js` — 23 tests that run on any computer with Node 20+: `npm install`, then `npm test`.
- `wrangler.toml` — deployment settings. Deployed Nov 14, 2026; deployed again Nov 22, 2026 with the
  `/read` route and the rate limit on `/register` (written Nov 21).

## What the server can and cannot see

It receives each forwarded email, encrypts it in memory to the public key registered for that
address (HPKE, RFC 9180: P-256, HKDF-SHA256, AES-256-GCM), stores only the ciphertext, and forgets
the original. The matching private key is created inside the phone's Secure Enclave and never
leaves it. Stored per address: the public key, a hash of the pickup token, the registration date.
Stored per waiting email: ciphertext, its size, its arrival time. Never stored or logged: sender,
subject, body, attachments, the pickup token.

A receipt sent to be read by Claude (`POST /read`) is held in memory while Anthropic answers and is
never stored; nor is the answer. Stored for it: what the month's reads cost in total, and how many
reads each address has had this month (deleted when the month is over). Never logged.

Whoever operates the Cloudflare account could deploy different code. Publishing this source shows
what the code is meant to be; it does not prove what is running.

## The phone's side (HTTP, at https://api.receiptvalet.email)

| Request | Purpose |
|---|---|
| `POST /register` `{invite, name, publicKey}` | New address. Returns `{address, token}`; the token is shown only once. |
| `GET /inbox` | List waiting messages `{id, size, receivedAt}`. |
| `GET /inbox/<id>` | Download one ciphertext: 65-byte encapsulated key, then the encrypted email. |
| `DELETE /inbox/<id>` | Delete it after the phone has decrypted and saved it. |
| `DELETE /registration` | Remove the address, its token and any waiting mail. |
| `POST /read` | Have a receipt read by Claude. The body is an Anthropic Messages request built by the phone (system text, one tool, one user message of text and pictures); the Worker sets the model and the answer's length and adds the key. Returns `{answer, reads, readsLimit}`. |

All but `/register` need `Authorization: Bearer <token>`.

## Limits

15 MB per email (larger ones bounce with a plain reason). Uncollected mail is deleted after 7 days.

Claude: $2 a month for all phones together (worked out from each answer's token counts) and 60 reads
a month per address; a read request may be 3 MB. At a limit the answer is 429 with `monthly_cap` or
`phone_limit`, and the app reads on the phone alone. `/register`: 5 attempts a minute from one
network address, then 429 `too_many_attempts`.
