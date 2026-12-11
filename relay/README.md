# Longevity Mothership relay

The Cloudflare Pages relay between PLSI and the Mother. Its routes, bodies, error codes and keys are the wire contract,
[../contracts/WIRE.md](../contracts/WIRE.md) §4; this file holds only implementation notes.

Pages advanced mode runs the `public/_worker.js/` folder, which must sit at the root of the build output directory
(`pages_build_output_dir = "public"`). `public/` also holds the landing page, `join.html`, `pro.html` and their
stylesheet `relay.css`; the worker serves the two pages at `/join` and `/pro` with the Turnstile widget filled in.

| Module | Job |
|---|---|
| `index.js` | entry: the `ROUTES` table (method, KV need, enrollment gate, D1 need) and dispatch; anything else goes to the static assets |
| `config.js` | every tunable: lifetimes (`TTL`), body caps (`MAX`), rate limits (`LIMITS`) |
| `join.js` | `/join/issue` and `/enroll`: one-time enroll codes for an install token |
| `invites.js` | `/admin/invite`, `/admin/invite/status` and `/pro/claim`: one-time professional invites |
| `relay.js` | `/relay`: kind gate, parking, the `relay_ref` forward |
| `ack.js` | `/ack`, `/admin/ack` and `/admin/body`: the Mother's ACK and the one-time body take |
| `reads.js` | `/public/*` and `/admin/publish` |
| `admin.js` | `/admin/*`: the key check and the `ADMIN` handler table |
| `tokens.js` | install and professional tokens: mint, verify, revoke |
| `turnstile.js` | the `/join` and `/pro` pages, the closed page, siteverify |
| `limits.js` | fixed-window rate limits and the shared form-route preamble |
| `http.js` | JSON and HTML responses, security headers, bounded body reads |
| `sign.js` | encoding, HMAC, hashing, constant-time comparison |
| `canon.js` | canon-v1 canonical JSON and `sha256:` hashes of COORD documents (`contracts/canon-v1/`); no route uses it yet |
| `coord.js` | `GET /coord/info` and a JSON 404 for any other `/coord/*` path (COORD §2) |
| `coord-store.js` | the `COORD_DB` (D1) store: `stmt()`, `all`, `batch` and the guarded change (COORD §11) |

## Parking and forwarding

The relay reads a body only for `kind`, `professional_id` and a withdrawal's `request`. A Grok Bot webhook wake shows
only the first ~4 KiB of its body and answers the caller with its own run id, so no body is forwarded as is: the relay
parks it as `body:<random uuid>` with its sender and forwards only a `relay_ref`. A `plsi_withdrawal` with `request:
delete_all` also writes `deleting:<ref>` = the install id (as long as the ACK lives); once that install reads a
`deleted` ACK at `/ack`, its token is revoked. Both keys are written before the forward and dropped when it fails. A
failed KV write while parking is 503 `relay_unavailable`, an unreachable Mother 503 `upstream_unavailable`, any
non-2xx webhook reply 502 `upstream_error`; nothing of the webhook's reply reaches the sender.

## Configuration

Secrets (Pages project settings, never in the repo): `TOKEN_HMAC_SECRET`, `MOTHERSHIP_WEBHOOK_URL`,
`MOTHERSHIP_SENDER_KEY`, `TURNSTILE_SITE_KEY`, `TURNSTILE_SECRET_KEY`, `ADMIN_KEY`, `INTAKE_KEY` (a different random
value). Variables `ENROLLMENT_OPEN` and optional `PUBLIC_FINDINGS`, KV binding `RELAY_KV` (see `wrangler.toml`), all
as in WIRE §4. The Turnstile widget must list the relay's hostname.

The D1 binding `COORD_DB` is not in `wrangler.toml`: no D1 database is bound or verified yet (COORD §15, gates P1 and
P2). Without it every `/coord/*` path answers 503 `coord_not_configured`; WIRE routes never read it.

## Coordination store

`relay/migrations/NNNN_name.sql` (outside `public/`, so never served) only move forward, and a committed file is never
edited. Tables are `STRICT` and named `coord_*`. Each file ends by recording its number in `coord_schema`, and
`GET /coord/info` answers 200 `{ok, coord_version, schema_version}` only when the recorded versions are exactly
1..`SCHEMA_VERSION` (`coord.js`); otherwise 503 `coord_schema_mismatch`, or 503 `coord_unavailable` when the read
fails. An operator applies migrations; no request does.

All SQL is written in the code. `stmt(sql, values)` turns `@name` into `?N` and refuses, before anything is sent: a
statement other than SELECT, INSERT, UPDATE, DELETE or WITH; `;` or `?` anywhere; `:name`, `$name`, comments, `` ` ``
or `[` outside quotes; a missing or unused value; a value other than null, a well-formed string or a finite number
(whole numbers only when safe); more than 100 names or 100,000 bytes. These checks are textual, not a SQL parser,
an authorization check or a sandbox, and they cannot tell whether a statement is right.

A protected change is one `guarded(key, build)` call, which is one D1 batch. The store draws a fresh random `attempt`
and calls `build(attempt)` for `[guard, ...effects]`, each binding `@key` and `@attempt`. The guard is an INSERT that
records (key, attempt) only when every check holds and adds nothing on a replayed key (`ON CONFLICT DO NOTHING`, after
a `WHERE`); each effect acts only `WHERE EXISTS (SELECT 1 FROM <guard table> WHERE key = @key AND attempt = @attempt)`.
Conditioning an effect on the key alone is wrong: a replay or a refused attempt would see the row an earlier call left
and act again. The guard table should hold `attempt` as `NOT NULL UNIQUE`.

- `StoreError`: no success reported. `bad_statement`: refused, nothing sent. `store_failed`: the outcome is unknown.
  D1 documents that a failed batch is rolled back, but a lost response also arrives as `store_failed`, after a batch
  that may have committed. It is no permission to retry blindly: a repeated `batch()` may apply twice, and a repeated
  `guarded()` with the same key answers `applied: false` whether or not the lost attempt applied.
- `CommittedViolation`: the store reported success, so a batch committed. `bad_result` (an unreadable answer),
  `guard_rows` (the guard added several rows), `unguarded_effect` (an effect changed rows while the guard refused).
  These are diagnostics found after commit: they undo nothing and are never retried. Binding `@attempt` does not
  prove an effect is conditioned on it, and nothing detects a badly guarded effect when its guard applies, or a guard
  that replaces a replayed key's row.

Outstanding before any protected mutation endpoint is exposed: reconciling a lost response; limits on string values
and on batch size; a correctness review of each operation's guard SQL; the result shape and `changes` counts of
deployed D1; atomicity of concurrent batches on deployed D1; a check of the bundled worker (`npm run upload`); and
Cloudflare gates P1 and P2 (COORD §15).

## Limits

Every number lives in `public/_worker.js/config.js`. Rate-limit windows are fixed hours (`rl:<key>`). A request counts
only once its cheap checks pass (Turnstile on join and claim, the token and `kind` on relay), so a failed Turnstile or
a refused kind costs no KV write. IPv4 clients count per address, IPv6 clients per /64. An oversize body is refused
from `content-length` before reading, or cut off as soon as the stream passes the cap.

Rate limits, the one-time enroll code (`used:<nonce>`) and the one-time invite (`invite:<id>`) are KV read-then-put:
not atomic, and KV is eventually consistent across locations (up to about 60 s). Quotas are soft, and one code or
invite can, in a narrow race, be spent twice (two tokens from one invite share its pid, so one revoke stops both). A
failed KV write (about 1 write/s per key) answers 429 `rate_limited`, except on the global forward counter, where it
is ignored. If one-time use or the caps must hold strictly, move code spending and counters to a Durable Object or
the Rate Limiting binding.

## Headers and logging

Pages and static assets carry the WIRE §4 security headers: the pages' own and inline scripts plus Turnstile, no
framing and no inline styles, so the pages' CSS lives in `relay.css`. Nothing may join a connection to a submission:
- Workers logs and observability stay **off** for the Pages project (no `console.*` in the code, no Logpush, no tail).
- No body, token or IP is logged. A parked body and an ACK are stored under a random id with nothing about the
  sender; the ticket alone reads the ACK. IP rate-limit keys are HMACs of the UTC date and the IP (or /64), token
  rate-limit keys HMACs of the id, so a per-IP window also resets at UTC midnight.

## Test and deploy

```sh
npm test            # node --test, offline: fake KV and assets, stubbed Turnstile and Mother, D1 faked on node:sqlite
npm run upload && RELAY_WORKER=upload npm test    # the same tests against the drag-and-drop bundle
npx wrangler pages dev public     # check before deploying: GET /relay answers 405, GET /join and GET /pro show their pages
npx wrangler pages deploy public --project-name=plsi-mothership-relay
```

The D1 fake (`test/d1.js`) copies D1's result shape and batch semantics over node:sqlite (Node prints an experimental
warning) and is stricter than node:sqlite about multiple statements, binding counts and transaction control. Its
results are node:sqlite evidence: sequential, local, and silent on deployed D1 and on concurrent batches.

For a dashboard drag-and-drop deploy (Direct Upload), which takes a single `_worker.js` file but not the module
folder: `npm run upload` bundles the worker into `upload/_worker.js` (esbuild) next to the HTML pages and `relay.css`;
drop the `upload/` folder. The deploy is run by a human after review.
