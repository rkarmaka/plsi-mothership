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
| `research-auth.js` | research credentials (COORD §3): the `plsr1` check, the read-time identity check and the actor check for a guard; no route uses it yet |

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

`RESEARCH_TOKEN_SECRET` (research credentials, COORD §3.3) is set in no environment yet; nothing needs it until a
route uses research credentials. When it is set, it is 32 to 64 bytes from a cryptographically secure generator,
written as lowercase hex (`openssl rand -hex 32`), and the HMAC key is the decoded bytes. The worker checks the format
only: it cannot tell whether the bytes were drawn at random. It must be a new value. The worker refuses one that shares
key material with `TOKEN_HMAC_SECRET`, `ADMIN_KEY`, `INTAKE_KEY`, `MOTHERSHIP_SENDER_KEY` or `TURNSTILE_SECRET_KEY`,
compared as HMAC uses a key and in the UTF-8, hex and base64 readings of their text. Missing, malformed or reused, it
makes research authentication answer 503 `coord_not_configured`. Never echo or log it. Changing it invalidates every
research credential at once and, with no recovery (COORD §9.3), ends every identity's access: a response to
compromise only.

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

## Research identity

Migration 0002 (schema version 2) adds `coord_identities` (`rid`, `handle`, `tv`, `status`, `created_at`) and
`coord_restrictions` (`rid`, `kind`, `reason`, `since`; a restriction is in force while its row exists). A research id
is `r_` and 32 lowercase hex digits (COORD §3.1), a handle `[a-z0-9_-]{3,32}`, `tv` the current credential version (1
to 15 digits), `status` one of `active`, `suspended` and `revoked`. No credential is stored, and no column holds an
install id, pid, pseudonym or email address. Nothing creates an identity, a restriction or a credential yet: there is
no enrollment, bootstrap, rotation, revocation, suspension, restriction or `whoami` endpoint.

`research-auth.js`:

- `credential(request, env)`: reads `Authorization: Bearer plsr1.<b64url("<rid>:<tv>")>.<b64url(sig)>`, where
  `sig = HMAC-SHA256(key, "v1r:<rid>:<tv>")`, and returns a frozen `{rid, tv}` or an error Response. It checks the
  signature only and never reads the store. Both parts are unpadded base64url in their one spelling, so a second
  spelling of the same bytes is refused. The payload is exactly `<rid>:<tv>`, with no leading zero. The length bounds
  follow from `RID_BYTES` and `TV_MAX`, and the CHECKs in 0002 must agree with them. The signature is compared with
  `same()`. There is no expiry.
- `identity(cred, scope, COORD_DB)`: the read-time check. One batch reads the schema versions, the identity and, in a
  kind scope, its restriction there. It returns a frozen `{rid, handle, tv, status}`, which is not a credential and
  authorizes no change.
- `actorCheck(cred, scope)`: returns a frozen `{sql, values, bind}` for a guard. The guard holds when the credential's
  `tv` is the stored one, the identity is `active` and, in a kind scope, it is not restricted in that kind. Its values
  are named `actor_*`. `bind(own)` adds them to the operation's values and refuses any own value with that prefix.
- The scope is always explicit: `{scope: 'identity'}` (kind restrictions do not apply) or `{scope: 'kind', kind}`,
  with `kind` in the `coord_restrictions.kind` format. A missing, unknown or contradictory scope throws. So does any
  credential not made by `credential()`: a copy, a read result or an object from a request.

`actorCheck` is the identity part of COORD §3.4 (steps 1 and 2) and nothing more. Each protected operation must still
add role authority (step 3), its own guards (step 4), the exact-schema condition inside its transaction and its audit
event. An identity-scope check authorizes no operation on its own.

Failures, in order of precedence (no refusal names an id, handle, reason, token, secret or store message):

| # | Condition | Answer | Store read |
|---|---|---|---|
| 1 | `RESEARCH_TOKEN_SECRET` missing, malformed or reused | 503 `coord_not_configured` | no |
| 2 | no credential, a wrong form or a second spelling | 401 `unauthorized` | no |
| 3 | the crypto implementation fails (here or while checking the secret) | 503 `coord_unavailable` | no |
| 4 | a wrong signature | 401 `unauthorized` | no |
| 5 | the store fails or answers something unreadable | 503 `coord_unavailable` | yes |
| 6 | the recorded schema versions are not exactly 1..`SCHEMA_VERSION` | 503 `coord_schema_mismatch` | yes |
| 7 | an unknown identity, or a `tv` above the stored one | 401 `unauthorized` | yes |
| 8 | a `tv` below the stored one (says nothing of the current state) | 401 `credential_outdated` | yes |
| 9 | revoked | 401 `identity_revoked` | yes |
| 10 | suspended | 403 `identity_suspended` | yes |
| 11 | a kind scope, restricted in that kind | 403 `identity_restricted` | yes |

The triggers in 0002 keep application SQL from:
- deleting an identity;
- changing its `rid` or `handle`;
- moving it out of `revoked`;
- changing `tv` to anything but `tv + 1`. An update that keeps `tv` is allowed.

With `recursive_triggers` off (SQLite's default), the REPLACE conflict resolution deletes a row without firing its
DELETE trigger. `INSERT OR REPLACE` would therefore get round the other rules. The insert trigger closes that gap: it
refuses any row whose `rid` or `handle` is already taken, before conflict resolution runs. As a result, a duplicate
insert is an error even with `OR IGNORE` or `ON CONFLICT DO NOTHING`.

These are integrity rules, not an authorization boundary: anyone with write access to the database can drop them. The
evidence is node:sqlite only (`test/research-auth.test.js`, T2 to T5). Still unverified, pending gate P1:
- D1's trigger support;
- its `recursive_triggers` and `foreign_keys` settings;
- how wrangler applies a migration that holds trigger bodies.

Outstanding before research credentials guard any change, in addition to the list above:
- **Restores.** Restoring an older database (for example with D1 Time Travel) brings back credentials invalidated
  since the restore point, and undoes suspensions, revocations and restrictions. A restore needs its own reviewed
  security procedure (O10), and restored state must not silently bring back authority that was invalidated.
- **Secret changes.** Changing `RESEARCH_TOKEN_SECRET` invalidates every research credential, and there is no
  ordinary credential recovery (COORD §9.3).
- **Stolen credentials.** Credentials do not expire, so a stolen one keeps working until the identity rotates (not
  built), is suspended or is revoked.
- **Audit.** It arrives with the first protected change (COORD §10); its event id scheme is not approved.
- **Evidence.** The tests ran on node:sqlite and Node's WebCrypto only. Nothing here ran on workerd: the local workerd
  runs of Investigation 03 covered its prototype, not this code. Deployed D1 is unverified (P1, P2).

Requirements carried into 008C (enrollment and later). None of them is implemented here:
- **Duplicates are errors.** Inserting an identity whose `rid` or `handle` is already taken raises an error, even with
  `INSERT OR IGNORE` or `ON CONFLICT DO NOTHING`. Enrollment must check that the id and the handle are free inside its
  authoritative transaction, and must not rely on a silent no-op.
- **Kinds.** A kind identifier is only format-checked here. Kind-scoped operations need an explicit registry of
  supported kinds (O1).
- **Credential generation** follows COORD §3.1 as amended: `r_` and 16 bytes from a cryptographically secure
  generator, in lowercase hex. A rid generator and token minting arrive with enrollment.
- **Guards.** Every protected mutation carries all of these inside its one transaction:
  - `actorCheck` with the operation's true scope. An identity scope skips kind restrictions, so choosing it for a
    kind operation would bypass them;
  - role authority;
  - its scope and operation guards;
  - the exact-schema condition.

  Its `actor_*` values come only from `bind()`. `stmt()` does not know about the reservation, so code does not stop
  values built by hand; review must catch them.
- **Audit.** Each protected mutation writes its audit event in the same transaction, so both commit or neither does.
- **Lost responses.** Reconciliation of lost responses (COORD §9.4, §9.5; O11, O12) must be settled before enrollment
  or bootstrap is exposed.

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
