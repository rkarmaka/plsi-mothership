# Longevity Mothership relay

The Cloudflare Pages relay between PLSI and the Mother. Its routes, bodies, error codes and keys are the wire contract,
[../contracts/WIRE.md](../contracts/WIRE.md) §4; this file holds only implementation notes.

Pages advanced mode runs the `public/_worker.js/` folder, which must sit at the root of the build output directory
(`pages_build_output_dir = "public"`). `public/` also holds the landing page, `join.html`, `pro.html` and their
stylesheet `relay.css`; the worker serves the two pages at `/join` and `/pro` with the Turnstile widget filled in.

| Module | Job |
|---|---|
| `index.js` | entry: the `ROUTES` table (method, KV need, enrollment gate, D1 need) and dispatch; anything else goes to the static assets |
| `config.js` | every tunable: lifetimes (`TTL`), body caps (`MAX`), rate limits (`LIMITS`); COORD code and membership-offer lifetimes, the recovery window, issuance and project-creation quotas and the restriction, suspension and scientific-decision reason codes (`COORD`) |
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
| `canon.js` | canon-v1 canonical JSON and `sha256:` hashes of COORD documents (`contracts/canon-v1/`); imported only by `coord-content.js`; no route uses it yet |
| `coord.js` | `GET /coord/info` and a JSON 404 for any other `/coord/*` path (COORD §2) |
| `coord-store.js` | the `COORD_DB` (D1) store: `stmt()`, `all`, `batch` and the guarded change (COORD §11); the one bound-value exemption, `contentValue()`, for a version's content (008E.2) |
| `research-auth.js` | research credentials (COORD §3): the `plsr1` check, the read-time identity check, the actor check for a guard, the minter for enrollment, `successorMinter()` for rotation and its recovery (it mints only under the key that authenticated the credential), and `credentialOf()` for rotation recovery alone; no route uses it yet |
| `coord-keys.js` | the COORD secrets: `RESEARCH_TOKEN_SECRET`, `COORD_BOOTSTRAP_SECRET`, `COORD_OPERATOR_SECRET` and `COORD_EXECUTOR_SECRET` (008F.1), their format and that they share no key material; the one constant-time check of a presented secret |
| `coord-ids.js` | random `r_`, `e_`, `g_`, `c_`, `x_`, `s_`, `p_`, `i_`, `m_`, `o_`, `v_`, `w_`, `n_`, `k_`, `f_`, `a_`, `d_` and `h_` ids (executors draw `r_` ids); `idList()`, the strictly ascending id lists of decisions and reviews |
| `coord-codes.js` | codes, request and recovery nonces, and the digests stored instead of them; request fingerprints (COORD §8.1, §10.1) |
| `coord-authority.js` | SQL conditions for guards and post-conditions: role held, grant effective, last steward over `coord_effective_roles` (COORD §4.4, §5); a live restriction; the expected prior state of a lifecycle change (008D.1) |
| `coord-voids.js` | the codes a restriction, suspension or permanent revocation voids, read from migration 0004's one definition: the guard's count, the effect, the post-condition and the redemption check (008D.1); no route uses it yet |
| `coord-op.js` | `protectedChange()`: one protected change as one guarded batch with its audit event (COORD §10.1), for research, executor (008F.1), bootstrap, enrollment and operator principals; `answered()`: an operation's internal result and its external answer; no route uses it yet |
| `coord-bootstrap.js` | the bootstrap secret check and mode B redemption (COORD §6); no route uses it yet |
| `coord-issue.js` | issuing and cancelling enrollment, bootstrap and kind role codes, by the operator or a kind steward (COORD §4.3, §8); the shared `issue()` that project role codes use too; no route uses it yet |
| `coord-enroll.js` | enrollment and its commit-reveal recovery (COORD §8.2, §9.4); no route uses it yet |
| `coord-roles.js` | kind role-code redemption, revocation and renunciation in a kind, with last-steward protection (COORD §4.3 to §4.5, §5); never a project code or grant; no route uses it yet |
| `coord-restrict.js` | a kind steward restricts another identity in the kind and lifts one named restriction (COORD §3.2, §4.5, §5); no route uses it yet |
| `coord-suspend.js` | the operator's secret check (`operatorRefusal`), and the operator's suspension and reinstatement of an identity (COORD §9.1); no route uses it yet |
| `coord-revoke.js` | an identity's permanent revocation of itself (COORD §9.1); no route uses it yet |
| `coord-rotate.js` | an identity's rotation of its own credential and the commit-reveal recovery of a lost rotation answer (COORD §9.1, §9.4); no route uses it yet |
| `coord-fields.js` | the strict request-field check every operation since 008D.2 makes first (COORD §10.1); no route uses it yet |
| `coord-domains.js` | the static domain registration (008E.1a skeleton; 008E.2 author, attribution and artifacts choices; 008E.3 reviews, conflicts, consent and agreements choices; 008E.4 successor policy, requirements and decision records): `defineDomain`, `registry`, `domainFor` and the kernel SQL of a domain's fixed menus; no domain is registered and no route uses it yet |
| `coord-projects.js` | project creation in an initialized kind, owner-led or communal as the kind's domain chooses, within a per-creator quota (008E.1a); no route uses it yet |
| `coord-membership.js` | membership offers bound to one identity, their cancellation and acceptance, leaving and removal (008E.1a); no route uses it yet |
| `coord-project-roles.js` | project-scoped steward and reviewer roles (008E.1b): project role-code issuance, cancellation and redemption by a kind steward and the bound identity, revocation and renunciation of an exact project grant; no route uses it yet |
| `coord-content.js` | a scientific version's content (008E.2): the strict canon-v1 read, the 16 KiB UTF-8 limit, the declared artifact references and the relay's `sha256:` digest; the only module that imports `canon.js`; no route uses it yet |
| `coord-subjects.js` | scientific subjects and immutable versions with their content and contributors (008E.2), and the domain's policy for successors after a rejection, in the guard and before commit (008E.4): `createSubject`, `createVersion`; no route uses it yet |
| `coord-eligibility.js` | the SQL conditions of scientific eligibility (008E.3): the kernel's exclusions and a domain's conflicts, review requalification, the consents a decision counts, the moderation and consent revisions; and the kernel's conditions for the requirements a domain may add to a decision, as guard checks and as independent post-conditions (008E.4, `decisionRequirements`, `requirementsHeld`); no route uses it yet |
| `coord-reviews.js` | independent reviews of an exact version (008E.3): `reviewVersion`, `supersedeReview`, `withdrawReview`; no route uses it yet |
| `coord-consent.js` | exact-version scientific consent (008E.3): `grantConsent`, `withdrawConsent`; no route uses it yet |
| `coord-decisions.js` | the one final scientific adjudication of an exact version (008E.3), with the domain's requirements (in the guard and before commit) and its records of the decision in the same batch (008E.4): `decideVersion`; no route uses it yet |
| `executor-auth.js` | executor credentials (008F.1, COORD §4.10): the `plsx1` check, the minter, the actor check for a guard and its refusal precedence; it and `research-auth.js` import nothing from each other; no route uses it yet |
| `coord-executors.js` | executor creation and revocation by a kind's stewards (008F.1): `createExecutor`, `revokeExecutor`; no route uses it yet |
| `coord-effects.js` | the transactional outbox (008F.1): the fixed effect types and `outbox()`, the one statement a producing change adds; called by subject and version creation and the verification request (008F.3) |
| `coord-execution.js` | execution (008F.2, COORD §4.11): `claimEffect`, `reportAttempt`, `observeEffect` by an executor credential, and the execution hold (`held`); no route uses it yet |
| `coord-effect-controls.js` | a kind steward's control of effects (008F.2): `cancelEffect`, `requeueEffect`; no route uses it yet |
| `coord-effect-reads.js` | authorized execution reads (008F.2): an executor's `listEffects` and `readEffect`, a steward's `executionReport`; no route uses them yet |
| `coord-locators.js` | the locator classes (008F.3, COORD §4.12): `drive:file/<id>` for artifacts and snapshots, `drive:folder/<id>` for sources |
| `coord-sources.js` | a project's authorized artifact source scope (008F.3): `assignSource`, `endSource`, by a steward of the project; no route uses it yet |
| `coord-artifacts.js` | the verification request (008F.3): `requestVerification` (`artifact_verify`), the one path to retry or replace a verification; no route uses it yet |
| `coord-snapshots.js` | snapshot verification (008F.3): an executor's `snapshotOrder`, `reportSnapshot` and `invalidateVerification`; no route uses it yet |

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
compared as HMAC uses a key and in the UTF-8, hex and base64 readings of their text, and with
`COORD_BOOTSTRAP_SECRET`. Missing, malformed or reused, it makes research authentication answer 503
`coord_not_configured`. Never echo or log it. Changing it invalidates every research credential at once and, with no
recovery (COORD §9.3), ends every identity's access: a response to compromise only.

`COORD_BOOTSTRAP_SECRET` (the operator's bootstrap secret, COORD §6) is set in no environment either. Only
`coord-bootstrap.js` reads it, and no route reaches that module. It has the same format and the same rule: `coord-keys.js`
refuses it when it shares key material with `RESEARCH_TOKEN_SECRET` or a WIRE secret, either way round, and then every
operator operation answers `coord_not_configured`. It grants no scientific authority: it issues and cancels operator
codes only.

`COORD_OPERATOR_SECRET` (the operator's suspension secret, COORD §9.1, 008D.1) is set in no environment. Only
`coord-suspend.js` presents it (008D.2), and no route or endpoint reaches that module. Same format and same rule: it shares no key material with any other
COORD or WIRE secret, either way round, or each one involved answers `coord_not_configured`. It authenticates suspension
and reinstatement only (`OPERATOR`, below), never a role, code, credential operation or read. It is set only for an
authorized intervention and removed afterwards, under the runbook (O10).

`COORD_EXECUTOR_SECRET` (executor credentials, COORD §4.10, 008F.1) is set in no environment. Only `executor-auth.js`
reads it, and no route reaches it. Same format and same rule: it shares no key material with any other COORD or WIRE
secret, either way round, or executor authentication answers `coord_not_configured`. Rotating it invalidates every
executor credential at once; executors are then re-created. It never signs a research credential.

`COORD_EXECUTION_HOLD` (the execution hold, COORD §4.11, 008F.2) is a deployment variable, unset everywhere. Any value,
an empty one included, holds execution: no effect is claimed (claim replays included) or requeued, while reports,
observations, cancellations and reads continue. Only its removal releases. It lives outside D1 so that it survives a
database restore; it stops no external call already running. Only the operator sets or removes it, under the restore
runbook.

## Coordination store

`relay/migrations/NNNN_name.sql` (outside `public/`, so never served) only move forward, and a committed file is never
edited. Tables are `STRICT` and named `coord_*`. Each file ends by recording its number in `coord_schema`, and
`GET /coord/info` answers 200 `{ok, coord_version, schema_version}` only when the recorded versions are exactly
1..`SCHEMA_VERSION` (`coord.js`); otherwise 503 `coord_schema_mismatch`, or 503 `coord_unavailable` when the read
fails. An operator applies migrations; no request does.

All SQL is written in the code. `stmt(sql, values)` turns `@name` into `?N` and refuses, before anything is sent: a
statement other than SELECT, INSERT, UPDATE, DELETE or WITH; `;` or `?` anywhere; `:name`, `$name`, comments, `` ` ``
or `[` outside quotes; a missing or unused value; a value other than null, a well-formed string of at most 1,024 UTF-8
bytes or a finite number (whole numbers only when safe), with one exception (a version's content value, below, 008E.2);
more than 100 names or 100,000 bytes. A batch holds at most
16 statements. These checks are textual, not a SQL parser, an authorization check or a sandbox, and they cannot tell
whether a statement is right. The 1,024-byte and 16-statement limits are COORD policy (D11), not D1's.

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

Outstanding before any protected mutation endpoint is exposed: a correctness review of each operation's guard SQL;
the result shape and `changes` counts of deployed D1; atomicity of concurrent batches on deployed D1; a check of the
bundled worker (`npm run upload`); and Cloudflare gates P1 and P2 (COORD §15). Lost-response reconciliation and the
value and batch limits now exist locally (below), and so does enrollment recovery (008C.2).

## Research identity

Migration 0002 (schema version 2) adds `coord_identities` (`rid`, `handle`, `tv`, `status`, `created_at`) and
`coord_restrictions` (`rid`, `kind`, `reason`, `since`; a restriction is in force while its row exists). Migration 0004
replaces `coord_restrictions` with `coord_kind_restrictions` and adds the lifecycle generation `gen` (008D.1, below). A
research id is `r_` and 32 lowercase hex digits (COORD §3.1), a handle `[a-z0-9_-]{3,32}`, `tv` the current credential
version (1 to 15 digits), `status` one of `active`, `suspended` and `revoked`. No credential is stored, and no column
holds an install id, pid, pseudonym or email address. Only enrollment (`coord-enroll.js`, 008C.2) creates an identity and
mints its credential, and no route reaches it. There is no enrollment, bootstrap, rotation, revocation, suspension,
restriction or `whoami` endpoint.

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
  with `kind` in the `coord_kinds.kind` format. A missing, unknown or contradictory scope throws. So does any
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

Migration 0004 adds that a new identity starts active at version 1 and generation 0, and that every change of status,
version or generation needs its own event (008D.1, below).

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
- **Audit.** It arrives with the first protected change (COORD §10); events are `e_` ids (D10, 008C.1).
- **Evidence.** The tests ran on node:sqlite and Node's WebCrypto only. Nothing here ran on workerd: the local workerd
  runs of Investigation 03 covered its prototype, not this code. Deployed D1 is unverified (P1, P2).

Requirements carried into 008C (enrollment and later), as 008B.2 recorded them. 008C.1 (below) supplies the kind
registry, the protected-change runner (guards, the exact-schema condition, the audit event) and lost-response
reconciliation for ordinary changes; enrollment and bootstrap (008C.2, below) meet each of them:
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

## Enrollment, roles and audit: shared infrastructure (008C.1)

Migration 0003 (schema version 3) adds the registries, the code and grant records, the audit events and the runner's
assertion view. It registers no kind: each kind arrives in its own reviewed migration (COORD §4.1, D1). Nothing here
is on a route. Bootstrap, enrollment and code issuance are 008C.2 (below); role codes, their redemption, revocation and
renunciation are 008C.3 (below).

| Object | Holds |
|---|---|
| `coord_kinds`, `coord_actions` | the registries; rows come from migrations only (0003 registers the nine 008C actions) |
| `coord_events` | the audit events: random `e_` id, request key, fingerprint, the store's attempt, time, actor, action, and subject, kind, role, code id, grant id and recovery commitment when they apply |
| `coord_kind_init` | a kind's permanent initialization: its first steward, bootstrap code and redeeming event |
| `coord_codes` | a code's random `c_` id and SHA-256 verification digest (never the text), type, kind, role and bound identity, the issuing grant (NULL for an operator code), lifetime, and its closing |
| `coord_roles` | grants (`g_`): identity, role, kind, the redeemed code, and the granting and ending events |
| `coord_effective_roles` (view) | effective authority (COORD §4.4): live grants of active identities not restricted in the grant's kind, in initialized kinds |
| `coord_assert` (view) | pre-commit assertions: inserting a row whose `ok` is not exactly 1 aborts the batch |

The triggers make every row agree with the event that created or closed it: a code with its issuing event and, for a
steward's code, a live steward grant in the same kind held by the event's actor; a grant with its own code (same
kind, role and identity, still outstanding) and, for a bootstrap redemption, the kind's initialization by the same
event; a closing or an ending with an event of the same code or grant and the right action. Events, kinds, actions
and initializations are append-only; a code closes once and a grant ends once; nothing is deleted; no executor grant.
Each insert rule refuses a taken key before conflict resolution, so `INSERT OR REPLACE`, `INSERT OR IGNORE`,
`REPLACE`, `ON CONFLICT DO NOTHING` and `ON CONFLICT DO UPDATE` all fail on a duplicate; `UPDATE OR REPLACE` cannot
change a fixed field or take another row's event. Like 0002's, these are integrity rules for application SQL, not a
security boundary against whoever can write the database. They cannot require that an event has all its effects: the
runner does that, for the changes it runs.

`protectedChange(COORD_DB, spec)` (`coord-op.js`) runs one change as one `guarded()` batch:

1. the guard inserts the audit event only when every check holds: the exact schema (`SCHEMA_EXACT`, `coord.js`), the
   kind registered (kind scope), the actor (`actorCheck`, or the `BOOTSTRAP` or `ENROLLMENT` principal), the request
   key unused, then the operation's own checks in precedence order. A kind-scoped change records its scope's kind.
   Each principal runs only its own actions (COORD §10.1): `BOOTSTRAP` `bootstrap_issue` and `bootstrap_cancel`,
   `ENROLLMENT` `enroll`, a credential any other. The triggers read an event's actor as authenticated, so without
   this an enrollment could act as the identity it names;
2. the diagnosis reads each check and any event already holding the request key. It decides nothing, and the runner
   reports no outcome that disagrees with the guard;
3. each effect, an INSERT, UPDATE or DELETE, reads this attempt's event (`FROM ${CURRENT}`) and copies its values. An
   assertion follows it: exactly its declared rows when the guard applied, none when it refused. The assertion reads
   `changes()`, which counts the last INSERT, UPDATE or DELETE's own rows (never a trigger's) and which a SELECT
   leaves unchanged, so a SELECT is never an effect;
4. optional post-conditions, asserted when the change applied.

Outcomes: `applied`; `replayed` (the identical request committed earlier, answered from its event, only while the
current authentication and every check marked `replay` still hold); `refused` with a fixed error code, including
`request_reused` for a nonce reused with another fingerprint; `unknown` (the store call failed: the change may have
committed, so the client sends the identical request again, never with a new nonce); `inconsistent` (the batch
committed but broke an invariant found after commit: not retried); and `unavailable` (the crypto failed, nothing was
sent). A defective spec throws before anything is sent. A replay answer holds only the event's fields; codes and
credentials are never reconstructed from it.

Before commit, inside the batch: the guard's checks, one event per change (a second row with the key is an error),
every effect's row count, the post-conditions and every trigger. After commit, and only as diagnostics: the store's
`guard_rows` and `unguarded_effect` checks and the diagnosis's agreement. A pre-commit abort rolls the whole batch
back, but the store reports it as a failed call, so it reads as `unknown` although nothing committed; the identical
request resolves it. No failure is classified by D1's error text, which is undocumented. A refusing guard stores no
clock, so an operation checks time only as an upper bound (an expiry); a lower bound could flip before the diagnosis
and would be reported as `inconsistent` (`bad_diagnosis`).

Request fingerprints and every stored digest use one framing (`coord-codes.js`): a domain string, a zero byte, then
each field as a 4-byte big-endian length and its UTF-8 bytes, hashed with SHA-256. COORD §10.1 specifies it with its
vectors (test U6). It frames fixed atoms and is not the COORD document form, which `canon.js` keeps (canon test G6
keeps the two apart). Using that form here would change G6 and depend on the open identifier-derivation decision
(COORD §13, A4).

Evidence: node:sqlite and Node's WebCrypto, one call at a time (`test/coord-infra.test.js`; the test clock is
`control.now` in `test/d1.js`). Unverified until gate P1: triggers, views with INSTEAD OF triggers and the `changes`
D1 reports for an INSERT into one (it must be 0), the partial unique index, foreign key enforcement, `changes()`
across the statements of a D1 batch, that `unixepoch()` never decreases between them, and how wrangler applies 0003.
Concurrent redemptions, bootstraps and last-steward removals need P2.

Requirements carried forward:
- **008C.2 (bootstrap, enrollment, recovery), met in the next section:** the commit-reveal recovery of COORD §9.4, on the event's
  `commitment`, writing nothing; an identical initial enrollment answered as committed, with no credential or research
  id; operator codes refused once their kind is initialized; any Authorization header refused on enrollment; the
  effect orders initialization, grant, code (bootstrap) and identity, code (enrollment); refusals that let no
  unauthenticated caller tell code records or identities apart. Also:
  - `BOOTSTRAP` is passed only after the presented secret has been checked against
    `coordKey(env, 'COORD_BOOTSTRAP_SECRET')` in constant time. Today the runner trusts its caller for that, and no
    route reaches it;
  - a `replayed` result carries the event's actor and subject. For an enrollment those are the new research id, which
    the endpoint must not return (COORD §9.4);
  - recovery writes nothing, so it is a read: the 900-second window is one upper-bound comparison on the service
    clock, never extended, with tests on both sides of the boundary;
  - each guard checks its code inside the transaction: digest, type, kind, bound identity, outstanding, and
    `expires_at > clock.now`. The enrollment close rule checks only that the subject's identity exists, so the change
    must insert that identity (a fresh `newId('r')`, one row) before closing the code (one row);
  - codes and nonces reach SQL only as digests, ids come only from `newId()`, and checks depend only on the stored
    state, the bound values and `clock.now`.
- **008C.3 (roles), met in "Role administration" below:** grant-bound role codes, no self-issued code, one
  outstanding code per target role, the issuer re-checked through its grant at redemption, quotas counted inside the
  guard. Also: a role redemption inserts the
  grant and closes the code, one row each and in that order; `code_cancel` and `role_revoke` check the actor's
  effective steward authority in the guard, because their triggers check only the event (and, for a revocation, that
  the actor is not the holder); revocation and renunciation keep last-steward protection.
- **008D:** suspension, restriction and permanent revocation invalidate the affected outstanding codes in the same
  transaction (a variable-count effect with a post-condition, as test R12 shows); the whole-identity last-steward guard
  (`everyKindKeepsSteward`); restrictions only in initialized kinds; the rotation replay (COORD §9.4). The route this
  note first planned, a migration letting `coord_codes_close_matches` accept those actions, does not work: a closing
  event names one code and `close_event` is unique, so one event cannot close several codes. 008D.1 records voids in
  their own table instead, and ties identity status and version changes and restrictions to their events (below). The
  operator's suspension mechanism (O10) is its own principal, `OPERATOR`, never `BOOTSTRAP`.
- **Retention:** events are append-only. Deleting one would let its identical request apply again, so a retention
  design must keep request keys and fingerprints for as long as replays are answered.

## Bootstrap, enrollment and recovery (008C.2)

The operations below run on the 008C.1 runner. They add no migration, table or route. Each takes the `COORD_DB`
binding and returns `{internal, external}` (`answered()` in `coord-op.js`).
- `internal` is the outcome and its event (ids, actor, subject), for the relay only. It never holds a code, a nonce or a
  credential.
- `external` is what the caller may be told: `{ok: true, ...}` with the fields listed below, or `{ok: false, error}` with
  a fixed code.

The other errors:
- `outcome_unknown`: send the identical request again, never with a new nonce;
- `coord_inconsistent`: a committed inconsistency, never retried;
- `coord_unavailable`: the crypto failed and nothing was sent.

HTTP paths, request fields and statuses are decided at the endpoint stage (COORD O2).

| Operation | Principal, action, scope | Checks in the transaction, in order, after the runner's | Effects | Success answer |
|---|---|---|---|---|
| `issueOperatorEnrollmentCode(db, env, secret, {kind, nonce})` | bootstrap secret, `bootstrap_issue`, kind | `kind_initialized`; `code_quota` (3 outstanding operator enrollment codes per kind); `id_collision` | the code, for 7 days | `replay` and `code_id`; `code` and `expires_at` the first time only |
| `issueBootstrapCode(db, env, secret, {kind, rid, nonce})` | bootstrap secret, `bootstrap_issue`, kind | `kind_initialized`; `target_ineligible` (the identity is unknown, not active, or restricted in the kind); `code_quota` (3 bootstrap codes per kind); `id_collision` | the code, bound to `rid` as steward, for 24 hours | as above |
| `cancelOperatorCode(db, env, secret, {kind, code_id, nonce})` | bootstrap secret, `bootstrap_cancel`, kind | `code_not_found` (no operator code with this id in the kind); `code_closed` | the code cancelled | `replay`, `code_id` |
| `issueStewardEnrollmentCode(db, cred, {kind, nonce})` | credential, `code_issue`, kind | `not_steward` (also on a replay); `code_quota` (10 outstanding per steward grant); `id_collision` | the code, recorded against the steward's grant | as for issuance |
| `cancelStewardCode(db, cred, {kind, code_id, nonce})` | credential, `code_cancel`, kind | `not_steward` (also on a replay); `code_not_found` (no steward code with this id in the kind); `code_closed` | the code cancelled | `replay`, `code_id` |
| `redeemBootstrapCode(db, cred, {kind, code, nonce})` | credential, `bootstrap_redeem`, kind | `code_invalid` (no outstanding, unexpired bootstrap code of the kind bound to the caller); `kind_initialized`; `id_collision` | the initialization, the steward grant, the code redeemed | `replay`, `kind`, `role`, `grant_id` (the steward grant it created, from its event; since 2026-12-12, 008C.3) |
| `enroll(db, env, headers, {code, handle, commitment, nonce})` | `ENROLLMENT`, `enroll`, identity | `code_invalid` (unknown, closed or expired, or its issuer no longer eligible); `handle_taken`; `id_collision` | the identity (version 1, active), the code redeemed | `replay: false`, `rid`, `handle`, `credential`; or `replay: true` alone |
| `recoverEnrollment(db, env, headers, {code, handle, recovery})` | none: a read | `recovery_unavailable`, the same for every ineligible request | none | `rid`, `credential` |

The runner's refusals come first: `coord_schema_mismatch`, `kind_unsupported`, the actor's refusals and
`request_reused`. Before the store, an operation also refuses:
- `bad_request`: a malformed kind, nonce, research id, code id, handle or commitment;
- `unauthorized`, `coord_not_configured` or `coord_unavailable` from the bootstrap secret, which is checked before the
  request's form;
- `credential_not_allowed`: an enrollment or recovery request that carries any Authorization header. This is checked
  before anything else, and the header's value is never read;
- `code_invalid` (`recovery_unavailable` for recovery): a code text that is malformed or of another type.

**The bootstrap secret.** `bootstrapRefusal(env, presented)` takes the key from `coordKey()`, so a missing, malformed
or reused secret fails closed for every presented value. It compares the SHA-256 digests of the presented and the
configured text with `same()`, which reveals neither the secret's bytes nor its length. It refuses a non-string, or a
text over 256 characters, without hashing it.

Only `coord-issue.js` acts as `BOOTSTRAP`, and each of its operator operations checks the secret first (test BZ1). The
secret never redeems a code, never acts as a research credential and opens no WIRE route (BA4).

**Issuance.**
- The code text is drawn before the batch. It leaves only in the answer of the change that stored its digest under that
  id.
- The identical request after a commit (a lost response) is answered with the code id only. This needs the issuer still
  authenticated and, for a steward, still an effective steward of the kind, with a current credential and unrestricted
  there. The operator's identical request is still answered after the kind is initialized, with only the code id and
  `replay`, because the operator may still cancel that code.
- The text is not stored and never drawn again, so a lost code is cancelled and a new one issued: two operations (D5).
- Quotas count outstanding codes, and an expired code stays outstanding: it never redeems, but it keeps consuming its
  issuer's quota until the issuer cancels it. Nothing expires or cancels codes automatically. The reason: a refusing
  guard stores no clock, so a guard compares the clock only as an upper bound. A count of unexpired codes falls as time
  passes, so it could flip between the guard and its diagnosis.
- An issuer can cancel only a code whose id it holds. A read that lists an issuer's outstanding codes must therefore
  exist before any issuance endpoint is exposed. It is not built.

**A kind's first steward (mode B).**
1. The operator issues an enrollment code for a registered kind that is not yet initialized.
2. The person enrolls and receives one identity with no role, and its credential.
3. Out of band, the operator verifies that the person controls that identity and its credential. The relay makes no
   identity-verification claim.
4. The operator issues a bootstrap code bound to that research id.
5. The person redeems it with their own credential. One transaction writes the event, the kind's initialization and the
   steward grant, then closes the code. Post-conditions check that:
   - the initialization, the grant and the closing all name this event;
   - the grant counts as effective authority;
   - the kind holds exactly one grant.
6. Initialization is permanent. A competing or repeated redemption is refused as `kind_initialized` or `code_invalid`,
   and its code stays outstanding. The identical request is answered from its event.

Initialization does not cancel outstanding operator codes. They can never be redeemed, and the operator may still
cancel them.

**Enrollment.** The research id is drawn and its credential minted before the batch. An unusable
`RESEARCH_TOKEN_SECRET` therefore refuses (`coord_not_configured`) before anything is sent. The guard checks, against
the stored state:
- the code, found by its digest: outstanding, before `expires_at`, and its issuer still eligible (an operator code's
  kind still uninitialized; a steward code's grant still effective);
- the handle and the research id, both free.

The identity is inserted before the code closes. The code-closing rule only checks that some identity with the event's
subject exists, so a post-condition also requires that:
- the identity named by this attempt's event was created by that event, with the requested handle, at version 1 and
  active;
- the new identity holds no grant and initialized no kind.

After commit, the credential leaves only if the event's actor and subject are the drawn research id. Otherwise the
answer is `coord_inconsistent`.

Two more rules:
- a commitment made from the request nonce itself is refused (`bad_request`), since that nonce is sent in the clear and
  would reveal the recovery nonce;
- every code failure is one refusal, `code_invalid`, checked before the handle, so a caller without a valid code learns
  nothing about codes, handles or identities.

**Recovery and lost responses.** The identical enrollment request after a commit answers `{ok: true, replay: true}`
and nothing more: no research id and no credential. Recovery is one SELECT, so it reads one consistent state. It
requires:
- the code, found by its digest, redeemed by an `enroll` event;
- the event's commitment equal to the commitment of the revealed nonce;
- the event's identity created by that event, with the handle, still at version 1 and active;
- the code's issuer still eligible;
- `at <= now < at + 900` on the service clock. A request exactly 900 seconds after the commit is refused, and so is
  one whose clock reads earlier than the committed event.

The lower bound keeps a clock that went backward before the commit from counting as inside the window. It does not
remove every clock risk. A read stores nothing, so it cannot tell that the clock went back to a time inside the window
after the window had closed. How D1's `unixepoch()` behaves (its source, skew and monotonicity) is unverified (P1).

It writes nothing, spends nothing, records no event and never extends the window, so it may be asked again within it. A
kind restriction does not stop it, because enrollment concerns the whole identity (D7). A rotation, suspension or
revocation does stop it.

Each operation's lost response is reconciled by sending the identical request:
- issuance: answered with the code id;
- redemption and cancellation: answered from the event;
- enrollment: answered with `replay: true`, then recovery.

**Risks that remain (COORD §8.1, §9.4).**
- A code is a bearer secret until it is spent. Whoever intercepts an enrollment code and uses it first enrolls in the
  holder's place. The code and the commitment cannot tell an intercepted copy from the first submission.
- Whoever intercepts a recovery request (code, handle and nonce) gets the credential within the window.
- A stolen credential keeps working until rotation, suspension or revocation (008D).
- A limited disclosure: whoever holds a valid enrollment code can learn whether a handle is taken (`handle_taken`),
  one request at a time, without spending the code. The refusals resist enumeration only by callers without a valid
  code. Endpoint throttling (O14) must limit this before enrollment is exposed.
- An enrollment whose response is lost and whose recovery window passes leaves an orphan identity with no role. Its
  handle stays reserved and nothing links it to a later identity (COORD §9.3, §9.5).
- There is no general credential recovery (COORD §9.2, §9.3): only the 900-second enrollment recovery exists.

TLS is the protection against interception.

Evidence: node:sqlite and Node's WebCrypto, one call at a time (`test/coord-bootstrap.test.js`,
`test/coord-enroll.test.js`). Competing requests are interleaved sequentially: the competitor commits after the other
request's checks before the store, and before its batch runs. Nothing here ran on workerd or deployed D1.

Still unverified: everything listed for 008C.1 (P1, P2), the bundled worker, WebCrypto on workerd, and concurrent
redemptions and enrollments.

Outstanding before any of this is on a route:
- Cloudflare gates P1 and P2 (COORD §15), including D1's transaction and clock behaviour (one batch as one transaction,
  `changes()`, `unixepoch()` within a batch and across locations);
- reads and writes on the primary database only, never a read replica (recovery and every guard);
- a check of the bundled worker (`npm run upload`);
- HTTP paths, request fields and statuses;
- endpoint failure throttles (O14), which also bound handle probing;
- the operator's runbook for verifying a bound identity out of band;
- a read listing an issuer's outstanding codes, before any issuance endpoint.

General credential recovery stays deferred (COORD §9.2).

Decided on the 008C.2 review (2026-12-11), and recorded in COORD §17:
- quotas count outstanding codes, expired ones included;
- the recovery window `at <= now < at + 900`;
- the generic `code_invalid` and `recovery_unavailable` refusals;
- recovery through the code's closing event;
- refusing any Authorization header on enrollment and recovery;
- the credential minted before the enrollment's transaction;
- refusing a commitment derived from the request nonce;
- the operator's issuance replay after initialization;
- a steward cancelling any steward's code of the kind;
- the module placement and the internal error codes. HTTP mappings stay deferred.

## Role administration (008C.3)

The operations below run on the 008C.1 runner, as 008C.2's do, and return `{internal, external}`. They add no
migration, table or route: migration 0003 already holds role codes, grants and their rules. Each acts as a research
credential in the kind's scope, so the runner's refusals come first: `coord_schema_mismatch`, `kind_unsupported`, the
caller's credential version, status and restriction in the kind, and `request_reused`.

| Operation | Action | Checks in the transaction, in order, after the runner's | Effects | Success answer |
|---|---|---|---|---|
| `issueRoleCode(db, cred, {kind, rid, role, nonce})` (`coord-issue.js`) | `code_issue` | `not_steward` (also on a replay); `target_self`; `target_ineligible` (unknown, not active, or restricted in the kind); `role_held` (a live grant of the role in the kind); `code_outstanding` (one outstanding role code per identity, role and kind, from any issuer, expired or not); `code_quota` (10 outstanding role codes per steward grant, expired or not); `id_collision` | the code, bound to `rid`, `role` and the kind and recorded against the caller's grant, for 72 hours | `replay` and `code_id`; `code` and `expires_at` the first time only |
| `cancelStewardCode(db, cred, {kind, code_id, nonce})` (008C.2) | `code_cancel` | as in 008C.2: any effective steward of the kind cancels any steward's code of the kind, role codes included | the code cancelled | `replay`, `code_id` |
| `redeemRoleCode(db, cred, {kind, code, nonce})` | `role_grant` | `code_invalid` (unknown, of another kind, bound to another identity, closed, expired, or its issuing grant no longer effective); `role_held`; `id_collision` | the grant, then the code redeemed | `replay`, `kind`, `role`, `grant_id` (the grant it created) |
| `revokeRole(db, cred, {kind, rid, role, grant_id, nonce})` | `role_revoke` | `not_steward` (also on a replay); `target_self`; `grant_not_found` (`grant_id` is not a live grant of `rid`'s, of the role, in the kind; effective or not); `last_steward` | that grant ended | `replay`, `kind`, `rid`, `role`, `grant_id` (the grant ended) |
| `renounceRole(db, cred, {kind, role, grant_id, nonce})` | `role_renounce` | `grant_not_found` (`grant_id` is not the caller's own effective grant of the role in the kind); `last_steward` | that grant ended | `replay`, `kind`, `role`, `grant_id` (the grant ended) |

Before the store an operation also refuses `bad_request` (a malformed kind, research id, grant id or nonce; a missing
grant id too), then `role_unsupported` (anything but `steward` and `reviewer`: no executor until O8), and a redemption
`code_invalid` for a code text that is malformed or of another type.

**Lifecycle.**
- A kind steward issues a role code bound to one existing identity other than itself, one role and the kind. The code
  records the steward's grant. A post-condition ties the stored code to the requested identity, role and kind and to
  the caller's effective steward grant.
- The bound identity redeems it with its own current credential. One transaction writes the event, inserts the grant,
  then closes the code, one row each, in the order 0003's rules require. Post-conditions require that the grant is
  this event's, the caller's live grant of the code's role, and effective, and that this event closed the presented
  code. A refusal leaves the code outstanding, including for a caller who holds the role already or is restricted in
  the kind.
- A grant ends once: revoked by an effective steward of the kind, never by its holder (`target_self`), or renounced by
  its holder. The request names the grant by its id, the event records that id, and the effect ends exactly that grant;
  a post-condition checks that it was the holder's grant of that role in the kind. An ended grant stays recorded, and
  re-appointment is a new grant, with a new id, from a new code.
- A code redeems only while its issuing grant is effective. A grant that ended never becomes effective again, so its
  codes stay dead after the issuer is appointed again. While the issuer is restricted or suspended its codes are
  `code_invalid`. Since migration 0004 a restriction or suspension is recorded only once it has voided them, so they
  stay `code_invalid` after the lift or reinstatement too (008D.1, below).
- Nothing cancels codes automatically. A code issued through an ended grant stays outstanding and keeps its target's
  place (`code_outstanding`) until an effective steward of the kind cancels it, which needs its id. The read listing
  outstanding codes, required before any issuance endpoint, must therefore show such dead codes too.

**Last-steward protection (COORD §5).** Revocation and renunciation share one guard, read from
`coord_effective_roles`: when the grant is a steward grant, another identity must be an effective steward of the kind.
A post-condition counts the kind's effective stewards again after the change. Suspended, revoked and restricted
stewards do not count, and neither do stored grants alone. Removing an ineffective steward's grant is allowed: the
count does not change. For a revocation the guard is implied by the checks before it, since the revoker is an
effective steward other than the holder and stays one. Reviewer grants are not guarded. The guard runs inside the
change's transaction; that two concurrent removals cannot both pass on deployed D1 needs P2.

**Replays: applying and acknowledging.** The identical request after a commit is answered from its event and never
applied again. Applying needs every check above. Acknowledging needs:
- the same identity, since the fingerprint names it;
- the runner's checks: its current credential, active, and not restricted in the kind;
- for an issuance or a revocation, that the caller is still an effective steward of the kind.

A change's own preconditions are not required again, because the change consumed them:
- the code a redemption closed;
- the grant a renunciation ended;
- the target grant and the last-steward count of an ending.

So a renunciation is acknowledged although its holder no longer holds the role. An acknowledgement grants, restores
and ends nothing: after a re-appointment, the identical revocation or renunciation leaves the new grant live, and its
`grant_id` names the grant the original change ended. It needs no time window. A historical event establishes no
authority: a revoker who is no longer a steward gets `not_steward`.

**Exact grant targeting (COORD §4.3, §10.1).** Revocation and renunciation are destructive, so each names the exact
grant it ends by its immutable id, and that id is part of the request fingerprint. Inside the transaction the guard
requires that grant to exist, to be live (effective, for a renunciation), and to be of the named kind and role and
belong to the named identity (the caller itself, for a renunciation). It never falls back to another grant: a missing
or malformed id is `bad_request`; an ended grant, or one of another identity, role or kind, is `grant_not_found`.
Re-appointment creates a distinct grant, so a request whose outcome is unknown cannot end a replacement:
- if it never committed (it never reached the store, or rolled back), sending it again with its nonce after its grant
  ended and a replacement was made is `grant_not_found`, and nothing changes (test RX1);
- if it committed, the identical request is acknowledged from its event, naming the original grant, and the
  replacement stays live (RL5);
- the same nonce with another grant id is `request_reused` once the original committed (RV4, RN3, RL5).

The same holds for redemptions: an authorized replay answers the `grant_id` of the grant the redemption created, from
its event, even after that grant ended and was replaced (RX6).

**Grant ids in answers.** A grant id is a record reference, not a credential. The success answers of a role-code
redemption, a bootstrap redemption, a revocation and a renunciation carry the `grant_id` of the grant made or ended, and
so do their authorized replays, always from the original committed event. They are given only under each operation's
current authentication and authorization; no unauthenticated lookup exposes them.

**Lost responses.** Every operation's lost response is reconciled by the identical request: an issuance with the code
id (the text is lost: cancel the code and issue another), and the others from the event. A request with a fresh nonce
after a commit never applies twice, but its refusal (`code_invalid`, `grant_not_found`, `code_outstanding`) reads as
if nothing had happened. A client therefore never answers an unknown outcome with a new nonce.

**Refused retries (COORD §10.1).** The identical request is acknowledged only under the caller's current standing
(and stewardship, where the operation needs it), so a retry can be refused although the original committed:
- the refusal never establishes that the original request failed to commit, and never undoes it (tests RA2, RL5);
- a client that loses the standing or authority to reconcile keeps the outcome unresolved. It never reports the
  change as failed and never retries it with a new nonce;
- nothing offers an unauthenticated outcome lookup, and reconciliation never relaxes authorization.

Evidence: node:sqlite and Node's WebCrypto, one call at a time (`test/coord-roles.test.js`). Competing redemptions,
cancellations, revocations and renunciations are interleaved sequentially, as in 008C.2. Nothing here ran on workerd
or deployed D1, and nothing shows behaviour under concurrent batches.

Outstanding before any of this is on a route, in addition to the 008C.2 list:
- P2 for concurrent redemptions and last-steward removals;
- the outstanding-code read (COORD §9.5). It shows each outstanding code as usable, expired or permanently invalid
  (for example, its issuing grant has ended), and gives the ids an authorized canceller needs;
- an authorized roles read (COORD §10.1), before the revocation and renunciation endpoints: a caller needs the exact
  grant id to end a grant. Not built;
- 008D: suspension, restriction and permanent revocation invalidate the affected issuer's outstanding codes atomically,
  and keep the whole-identity last-steward guard. The shared records, rules and guards are in place (008D.1, below), and
  the operations exist locally on no route (008D.2, below);
- 008D, 008E and 008F: wherever an operation targets a versioned or replaceable record, it names that exact record by
  its immutable id, bound into the fingerprint, as revocation and renunciation do (COORD §10.1). Not implemented there;
- HTTP paths, request fields, statuses and failure throttles.

Decided on the 008C.3 review (2026-12-12), and recorded in COORD §17:
- outstanding role codes count towards quotas and the per-target limit until redeemed or cancelled, expired and dead
  codes included. No automatic cleanup;
- `target_self`;
- at most one outstanding role code per target identity, role and kind, as a policy invariant;
- role codes cancelled through the existing steward cancellation;
- a self-renunciation acknowledged on replay under the holder's current identity authentication;
- no grant id in the external answers then approved (superseded the same day, below);
- the explicit code-type, effective-authority and last-steward checks kept, even where redundant;
- what the outstanding-code read must show;
- a refused retry never read as a failed commit.

Decided on exact grant targeting (2026-12-12), and recorded in COORD §17:
- revocation and renunciation require an immutable `grant_id`, bound into the fingerprint, and end exactly that grant,
  never falling back to another; a grant that does not match is `grant_not_found`;
- grant ids are returned to authorized callers: redemptions (role code and bootstrap), revocations, renunciations and
  their authorized replays, from the original event;
- an authorized roles read is required before the revocation and renunciation endpoints are exposed;
- the exact-record targeting principle carries forward to 008D, 008E and 008F.

## Identity lifecycle: shared protection (008D.1)

Migration 0004 (schema version 4) adds the records, integrity rules and runner support that restriction, suspension,
permanent self-revocation and rotation will use (008D.2 and 008D.3). One migration serves all three stages (L12). It
adds no operation and no route: nothing here restricts, suspends, revokes or rotates. The tests build those states
through their events (`test/coord-states.js`).

| Object | Holds |
|---|---|
| `coord_identities.gen` | the lifecycle generation: 0 at creation, one more at each suspension, reinstatement and permanent revocation |
| `coord_events`: `restriction_id`, `suspension_id`, `gen`, `tv`, `voided` | the record an event creates or ends; the identity's generation and credential version after the event; the number of codes it voided |
| `coord_kind_restrictions` | a restriction: `x_` id, identity, initialized kind, reason code, and its restricting and lifting events. Replaces 0002's `coord_restrictions` |
| `coord_suspensions` | a suspension: `s_` id, identity, reason code, and its suspending and reinstating events |
| `coord_code_voids` | one row per voided code: the code, the voiding event and that event's time |
| `coord_voidable` (view) | the codes a restriction (by kind) or a change to the whole identity (kind NULL) voids: the one definition |
| `coord_effective_roles` (view) | recreated with the same four columns, over the live rows of `coord_kind_restrictions` |

**The migration's preconditions.** Before anything changes, one assertion requires:
- that `coord_restrictions` is empty;
- that every identity is active at version 1;
- that no recovery commitment appears on two events.

0003's code can produce none of these. On any of them the migration aborts, and nothing is deleted or converted. It
then registers the six 008D actions and drops `coord_restrictions` only after creating its replacement. Version 4 is
recorded last, so a migration that stops part way leaves no version 4. Every read and change then fails closed with
`coord_schema_mismatch`, or fails before it commits. Running it again fails too, so the repair is manual. On
node:sqlite (`exec`, no transaction) a failure part way leaves the earlier statements applied. Whether wrangler applies
a D1 migration atomically is unverified (P1). 0001 to 0003 are unchanged, byte for byte (test IR1).

**Transitions bound to their events (L5).**
- A new identity starts active, at version 1 and generation 0.
- A change of status, version or generation is one of four transitions. Each matches the one event that produced the
  identity's new (generation, version):

  | Transition | From, to | Generation, version | Its event and record |
  |---|---|---|---|
  | rotation | active, active | same, + 1 | the rotation to that version, made in this generation |
  | suspension | active, suspended | + 1, same | that generation's suspension event, whose suspension record exists |
  | reinstatement | suspended, active | + 1, same | that generation's reinstatement event, which ended a suspension |
  | permanent revocation | active, revoked | + 1, same | that generation's revocation by the identity itself, once every code it voids is void |

- A unique index gives each (identity, generation) one status event and each (identity, version) one rotation.
  Generations and versions only rise, so an earlier event never authorizes a later change. The times are never
  compared: transitions in the same second stay distinct.
- A suspension record needs an active identity and that identity's next-generation event. It ends only by the
  reinstatement of the next generation that names it, while it is the suspension that began the identity's current
  generation.
- A restriction record matches its event (id, identity, kind, time), only in an initialized kind, with at most one
  live per identity and kind. It is lifted once, by the matching lift event.
- The event-shape rule gives each new field to its own actions. The operator is the actor of exactly the suspensions
  and reinstatements. A restriction or lift is made by a research id other than its subject. A revocation or rotation
  is made by the subject itself.
- Records, voids and events are never deleted. Each insert rule refuses a taken key before conflict resolution, the
  new unique indexes on events included, so no REPLACE or UPSERT form gets round them.

These are integrity rules for application SQL, as in 0002 and 0003, not a boundary against whoever can write the
database. They cannot require an event to have all its effects. An event written without them (out of band) authorizes
only its own transition, and only while the identity is still in the state it expects.

**Expected prior state (L6, as revised).** A request that creates a lifecycle record names the state it was built
against, as a fingerprint parameter. Its guard compares that state inside the transaction (`coord-authority.js`):
- a suspension or a permanent self-revocation names the identity's generation (`identityGeneration`);
- a restriction names the identity's restriction revision in the kind (`restrictionRevision`): the count of its
  restrictions and lifts there, 0 before the first.

Both counts only rise, and neither is a time.
- A request left unresolved across a restriction and lift, or a suspension and reinstatement, never applies: its
  expected state is gone.
- A request built against the current state is judged by the operation's ordinary refusals (`already_restricted`,
  and so on).
- A committed request sent again is acknowledged from its event, naming its own record, and never touches a newer one.

A rotation keeps the generation, so a credential holder cannot make the operator's pending suspension stale by
rotating. The kind-scoped revision is separate from the generation, so a steward's restrictions never make a
suspension stale, nor the reverse. Lifts and reinstatements name their exact record (`restriction_id`,
`suspension_id`).

Approved on the 008D.1 final review (COORD §10.1), for 008D.2 and 008D.3:
- A restriction binds `rev`. A suspension binds `gen`. A self-revocation binds its credential's version and `gen`. A
  rotation (008D.3) binds the same two. Each value goes into the fingerprint and is checked by the guard inside the
  transaction. A mismatch is `state_changed`.
- The expected-state check is an ordinary guard check, never a `replay` one. So a committed request is acknowledged
  even though its own success moved the generation or revision on, and the acknowledgement still needs current
  authentication and authorization (test IR9).
- `rev` and `gen` are parsed as safe non-negative integers and refused otherwise, before anything is sent;
  `requestFingerprint` takes safe integers only.
- The schema bounds generations and versions at 999,999,999,999,999 (below 2^53). A transition past the bound is
  refused before commit, outcome `unknown`, and nothing wraps (test IR5). That is reachable only after 10^15
  transitions, so no refusal code is defined for it.
- Rotation must bind `gen`: suspension and reinstatement keep the version, so an unresolved rotation request bound
  to its version alone would apply as a new rotation after them. A local scratch experiment (node:sqlite) showed
  this. It is not committed.

Reads required before the endpoints, built with them (L17):
- the identity's generation, for self-revocation;
- a restrictions read giving the revision and the record ids, for restriction and lift;
- an operator identity read giving the generation and the live suspension's id, for suspension and reinstatement.

**Voids (L1, L2, L3, L18).** `coord_voidable` is the one definition of the void set, and `coord-voids.js` reads it by
(identity, kind):
- the guard's count, recorded on the event as `voided`;
- the effect, one `INSERT ... SELECT` for every kind at once, which must insert exactly that count;
- the post-condition `allVoided`;
- the redemption check `notVoided`.

The rules read the same view:
- a void needs a restriction, suspension or revocation event, at that event's time, for a code in that event's set,
  within its count;
- a restriction, suspension or revocation is recorded only once its count is void and nothing in its set is left.

The set reads codes, grants and voids only, never an identity's status or restrictions, so a change cannot move its
own set.

| Codes | Restriction in *k* | Suspension, permanent revocation |
|---|---|---|
| issued through the identity's live steward grant (enrollment and role codes), expired or not | of kind *k* | every kind |
| role codes bound to the identity, issued through a live grant | of kind *k* | every kind |
| bootstrap codes bound to the identity | never (*k* is initialized, so they are dead already) | every kind |
| issued through an ended grant | never: dead already, for good | never |
| operator enrollment codes (no bound identity) | never | never |
| redeemed or cancelled codes | never | never |

A voided code keeps its row and stays outstanding. It still counts towards quotas and its target's one-code limit
until it is cancelled (L3), and it may be cancelled. It never redeems: every redemption refuses it as `code_invalid`,
and `coord_codes_void_final` refuses to mark it redeemed. A lift or reinstatement revives nothing.

Since the 008D.1 final review, two more rules hold, so SQL that never closes the code still gets nothing:
- `coord_roles_void_code` refuses a role grant from a voided code;
- `coord_kind_init_void_code` refuses a kind initialization from one.

Like the other insert rules they run before conflict resolution. Every insertion form is refused: `OR REPLACE`,
`REPLACE`, `OR IGNORE`, `OR FAIL`, `OR ABORT`, `OR ROLLBACK` and both upserts. A batch that attempts one rolls back
whole, its event included (test IR15). A code voided only after its grant was written is still refused its closing by
`coord_codes_void_final`. These are integrity rules for application SQL, not a boundary against a privileged database
operator. Neither rebuilds `coord_codes` or changes its states.

**Last-effective-steward guards (`coord-authority.js`).**
- A restriction keeps `stewardRemains(k, rid)` as its guard and as its post-condition.
- A suspension or revocation keeps `everyKindKeepsSteward(rid)` as its guard and `stewardsKeptAfter(rid)` as its
  post-condition. The post-condition rebuilds the kinds where the identity was an effective steward from facts the
  change does not alter: a live steward grant and no live restriction there.

One condition covers every kind, so the change applies everywhere or nowhere. A kind where the identity is not
effective is never checked (its grant ended, it is restricted there, or the kind already has no effective steward), so
it blocks nothing (L10). Nothing restores an initialized kind with no effective steward. Such a kind is an exceptional
integrity or operational incident for the §7 procedure. Through the operations it is refused (test IR13). It could
still come from a restore, out-of-band intervention, or platform behaviour not yet verified (P2).

**Recovery invalidation (COORD §9.4).** Enrollment recovery also requires generation 0. Any suspension, even one
reinstated inside the window and in the same second, therefore ends it for good, and so does a revocation. A kind
restriction does not. A rotation event records the generation it was made in, so rotation recovery (008D.3) can require
the identity to be in it still. A recovery commitment is used by one event, enrollment or rotation: a unique index, and
enrollment refuses a reused one as `commitment_reused`.
- `commitment_reused` comes after `code_invalid`. A caller without an eligible code gets `code_invalid` whatever the
  commitment, and nothing is written (test IR7).
- The identical committed enrollment, its answer lost, is acknowledged and not refused by its own commitment.
- A reinstated identity's ordinary credential works again, a previously compromised one included, although its
  earlier recoveries stay invalid for good (COORD §9.1). Reinstatement keeps the credential version and rotates
  nothing.

**The operator (L7, L19).**
- `OPERATOR` (`coord-op.js`) runs `suspend` and `reinstate` only, at identity scope only, with actor `operator` and
  fingerprint principal `operator`. No other principal runs those two actions, and the database refuses the actor
  `operator` on any other action.
- The caller must check the presented secret first with `presentedRefusal(env, 'COORD_OPERATOR_SECRET', secret)`
  (`coord-keys.js`). That is the one constant-time check, shared with the bootstrap secret.
- The principal grants no role, code issuance, bootstrap, credential operation, read or SQL.

**Runner.** The event fields above are stored and reported on the event of an applied or replayed change; the
commitment is stored and never reported. A check that reads events must exclude this attempt's own event, because the
diagnosis reads every check again after the guard has written it (enrollment's `commitment_reused` does; rotation's
will). The runner's diagnosis, `actorCheck`, `identity()` and target eligibility read restrictions through
`restrictedIn`. No production module names `coord_restrictions`.

**Fixtures.** `test/coord-states.js` writes each state the way the operations will: the event, the voids, then the
record and the status or version. It skips the operations' guards, so a test that builds a state an operation would
refuse says so.

Evidence: node:sqlite and Node's WebCrypto, one call at a time (`test/coord-identity-rules.test.js`, IR1 to IR15, and
the rewritten fixtures of the other suites). The 008D-shaped changes in IR6 and IR9 to IR13 are test scaffolding built
from this infrastructure, not the 008D.2 operations. Nothing here ran on workerd or deployed D1, and competing changes
are interleaved sequentially only.

Platform verification, in addition to the 008C list (P1, P2, P5):
- the migration as wrangler applies it: whether it is atomic, the `coord_assert` abort, how a partial application is
  detected and repaired. D1 migration atomicity and a safe repair procedure both remain unverified;
- `ALTER TABLE ADD COLUMN` with a CHECK on STRICT tables, `DROP VIEW` and `DROP TABLE`;
- views with a CTE and UNION read by triggers;
- partial unique indexes on `coord_events`;
- the voided-code rules on grants and initializations in every insertion form, and the rollback of a batch that
  attempts one;
- per-row trigger visibility within one `INSERT ... SELECT` (the void count bound);
- the `changes` reported for a multi-row `INSERT ... SELECT`;
- foreign keys to `coord_kind_init`;
- concurrency of the multi-kind guards;
- the void statement's time with full quotas (P5).

Required before 008D.2's endpoints:
- the reads above: generations, restriction revisions, and restriction and suspension ids for authorized callers;
- the outstanding-code read (COORD §9.5) and the roles read (COORD §10.1);
- the operator's secret checked with `presentedRefusal` before `OPERATOR` is used;
- primary-database reads for every guard;
- the operator's runbook (O10). It must say who authorizes a suspension or reinstatement and how that is recorded;
  the checks before acting, including that §5 refuses to suspend a last steward; when the secret is set and removed;
  and how a suspension's id is found. On compromised credentials it must say that suspension contains access but
  reinstatement restores the same credential, including a stolen one (L11), and that a new identity inherits none of
  the old one's authority or credit;
- a separate review of database restores, which undo revocations, suspensions, restrictions, rotations and voids;
- endpoint security and failure throttling (O14), which also bound handle and commitment probing;
- platform verification P1, P2 and P5 (above).

Required of 008D.3 (rotation and its recovery): the bindings above, `gen` included; recovery that requires the exact
committed rotation, its version still current and its generation unchanged (COORD §9.4); and a check that reads
events and excludes this attempt's own event. All built in 008D.3 (below).

## Identity lifecycle operations (008D.2)

Five operations on the 008D.1 infrastructure, each one protected change (`coord-op.js`) returning `{internal,
external}`. They add no migration, route, endpoint, binding or secret value. Rotation and its recovery are 008D.3.
Each input is exactly the fields shown, all required (strict request fields, below).

| Operation | Principal and scope; action | Checks in the transaction, in order, after the runner's | Effects, in 0004's order | Success answer |
|---|---|---|---|---|
| `restrictIdentity(db, cred, {kind, rid, reason, rev, nonce})` (`coord-restrict.js`) | credential, kind; `restrict` | `not_steward` (also on a replay; also in a kind not yet initialized); `target_self`; `target_ineligible` (no such identity, or revoked; a suspended one may be restricted, L15); `state_changed` (the restriction revision is not `rev`); `already_restricted`; `last_steward`; `id_collision` | the voids of the target's codes in the kind (exactly the event's `voided`), then the restriction record | `replay`, `kind`, `rid`, `restriction_id` |
| `liftRestriction(db, cred, {kind, rid, restriction_id, nonce})` | credential, kind; `unrestrict` | `not_steward` (also on a replay); `restriction_not_found` (`restriction_id` is not a live restriction of `rid`'s in the kind) | that record lifted | `replay`, `kind`, `rid`, `restriction_id` (the record lifted) |
| `suspendIdentity(db, env, secret, {rid, reason, gen, nonce})` (`coord-suspend.js`) | `OPERATOR`, identity; `suspend` | `target_unknown`; `target_revoked`; `state_changed` (the generation is not `gen`); `already_suspended`; `last_steward` (every kind where `rid` is an effective steward); `id_collision` | the voids of its codes in every kind, the suspension record, then status `suspended` at generation `gen + 1`, version kept | `replay`, `rid`, `suspension_id` |
| `reinstateIdentity(db, env, secret, {rid, suspension_id, nonce})` | `OPERATOR`, identity; `reinstate` | `suspension_not_found` (`suspension_id` is not a live suspension of `rid`'s) | that suspension ended, then status `active` at the next generation, version kept | `replay`, `rid`, `suspension_id` (the record ended) |
| `revokeIdentity(db, cred, {tv, gen, nonce})` (`coord-revoke.js`) | credential, identity; `revoke_self` | `state_changed` (the generation is not `gen`); `last_steward` (every kind where the caller is an effective steward) | the voids of its codes in every kind, then status `revoked` at the next generation, version kept | `replay: false` |

The runner's refusals come first: `coord_schema_mismatch`; for a kind scope `kind_unsupported`; for a credential its
version, status and, in a kind scope, restriction there (`unauthorized`, `credential_outdated`, `identity_revoked`,
`identity_suspended`, `identity_restricted`); then `request_reused`. Before any store call:
- `bad_request`: an input that is not exactly the operation's fields (below); a malformed kind, research id, record id,
  reason, `rev`, `gen`, `tv` or nonce; for a self-revocation, a `tv` other than the credential's. `rev` and `gen` are
  safe non-negative integers; a reason has 0004's format, 1 to 32 of `[a-z_]`;
- `reason_unsupported`: a well-formed reason not on the operation's list (`COORD.reasons` in `config.js`);
- the operator's authentication, before the input is even read: `coord_not_configured` (`COORD_OPERATOR_SECRET`
  missing, malformed or sharing key material with another COORD or WIRE secret), `unauthorized` (anything else that is
  not exactly the secret, the bootstrap and research secrets included), and outcome `unavailable` (`coord_unavailable`)
  when the crypto implementation fails. It is `presentedRefusal`, the one constant-time check shared with the
  bootstrap secret, exported as `operatorRefusal`.

**Strict request fields (COORD §10.1; 008D.2 final review, 2026-12-13).** Each operation checks its input first, with
`exactly(input, names)` from `coord-fields.js` (one shared module since 008D.3, no dependency; it replaced three
identical local copies, behaviour unchanged): a plain object (prototype the
plain object prototype, or none) whose own properties are exactly the operation's fields, each an enumerable data
property. Anything else is `bad_request` before any store call: a missing field; an unexpected one, whatever its
value (an unknown name, a scope, generation, version, record or actor field the operation does not have, a symbol
key, a hidden property, an own `__proto__`); an accessor, which is never read; an inherited field; and null, strings,
arrays, functions, maps and class instances. The request is refused whole, never trimmed, so an unexpected field
reaches no fingerprint, guard or effect, and the refusal echoes no field name or value. The operator's secret is
checked before the input is looked at at all (SU15 counts every look through a proxy). A self-revocation names no
target: a `rid`, the caller's own included, is refused and never read as the caller's (RV14). Tests: RS15, SU15,
RV14.

The earlier operation libraries are not retrofitted and still ignore fields they do not name: `issueBootstrapCode`,
`cancelOperatorCode`, `redeemBootstrapCode`, `enroll`, `recoverEnrollment`, `issueOperatorEnrollmentCode`,
`issueStewardEnrollmentCode`, `issueRoleCode`, `cancelStewardCode`, `redeemRoleCode`, `revokeRole` and `renounceRole`.
Each is an endpoint-readiness review item: before it is on a route, it or its endpoint enforces the same rule. Every
later operation enforces it itself, as 008D.3's rotation and recovery do.

**Reason codes (D7; contents decided 2026-12-12).** Fixed lists, changeable without a migration as long as each code
keeps 0004's format. A reason is stored on its record, never on an event or in an answer.

| Operation | Reasons |
|---|---|
| restriction | `conduct`, `security`, `inactive`, `error`, `other` |
| suspension | `security`, `conduct`, `legal`, `holder_request`, `other` |

**Authorization.**

| Operation | Effective steward of *k* | Other identities (reviewer, another kind's steward, no role) | The target itself | `OPERATOR` | `BOOTSTRAP`, `ENROLLMENT` |
|---|---|---|---|---|---|
| restrict in *k* | yes, never itself | `not_steward` | `target_self` | never (runner) | never (runner) |
| lift in *k* | yes | `not_steward` | refused as `identity_restricted` while restricted; 0004 refuses a lift by its subject | never | never |
| suspend, reinstate | no (no credential runs them) | no | no | yes, identity scope only | never |
| revoke itself | only itself | only itself | yes, with its current credential, while active | never | never |

- A caller restricted in *k* is refused there only. A restriction never blocks self-revocation (L9), enrollment
  recovery, a read at identity scope or the operator; it never moves the generation.
- `OPERATOR` runs `suspend` and `reinstate` only: no role, code issuance, bootstrap, rotation, recovery, read or SQL
  of its own. The operator's secret is not the bootstrap secret, and neither authenticates as the other.
- No operation revokes another identity: a self-revocation names no target, a request that names one is refused
  (RV14), and 0004 refuses a `revoke_self` event whose actor is not its subject (test RV11).
- A restriction is lifted whatever its subject's status, a revoked identity's included (approved in the final review).
  The lift touches only its record and adds one event (RV15).

**Expected state and exact targeting (COORD §10.1).**
- A restriction binds `rev`, a suspension `gen`, a self-revocation its credential's `tv` and `gen`. Each is in the
  fingerprint and compared inside the transaction. A request left unresolved across a restriction and a lift, or a
  suspension and a reinstatement, is `state_changed`, even when every change happened in the same second (RS10, SU8,
  RV7).
- A rotation keeps the generation, so a pending suspension stays valid across it (SU9, built with the rotation
  fixture: it shows the state a rotation leaves, not the 008D.3 operation).
- A lift and a reinstatement name their exact record, bound into the fingerprint. Nothing falls back to the live record:
  an unresolved request whose record has since ended is `restriction_not_found` or `suspension_not_found`, and a
  replacement record is never touched (RS11, SU8).
- The expected-state and record checks are ordinary guard checks, never replay ones, so a committed request is
  acknowledged although its own success moved the revision or generation on or ended the record.
- The same nonce with any other parameter is `request_reused` once the original committed.

**Transactions.** Each change writes its audit event first, with the number of codes it voids (`voided`). Its effects
follow in 0004's order, each counted (the voids against the event's `voided`). Post-conditions are checked before
commit:
- restriction: this event's record is live, of the target in the kind, with the request's reason and the event's time;
  the revision moved on by one; nothing in the target's set is left; the target holds no effective role there;
  another effective steward of the kind remains;
- lift: this event lifted the named record; nothing of the target's is live in the kind;
- suspension: this event's record is live with the reason and time; the identity is `suspended` at exactly `gen + 1`
  and the event's version; nothing in its set is left; `stewardsKeptAfter`;
- reinstatement: this event ended the named record, one generation after the event that began it; the identity is
  `active` at the event's generation and version; no suspension of it is live;
- self-revocation: the caller is `revoked` at exactly `gen + 1` and its own version; nothing in its set is left;
  `stewardsKeptAfter`.

A failure at any statement rolls everything back (RS12, SU11, RV8). With 0004's rules dropped, the runner's counted
effects and post-conditions still abort a missing, short or excess void, a wrong record, a generation left or moved
twice and a version moved (RS13, SU12, RV9). [008D.3 final review] The version-moved variants of SU12 (suspension and
reinstatement) and RV9 wrote an unqualified `tv`, which is ambiguous in `UPDATE ... FROM` (the event has a `tv` too):
the batch failed as SQL before any rule was reached, so the tests passed without testing the post-condition. They now
write `coord_identities.tv + 1` (valid, and allowed by 0002's step rule), and each asserts the store's own message:
the runner's post-condition (`coord_assert`) at the batch's last statement.

**Voids and last-steward protection.** Each change voids exactly `coord_voidable` for its scope, through
`coord-voids.js`, and never restates the set: a restriction the target's codes in its kind, a suspension or
self-revocation every kind's and the bootstrap codes bound to it. Voids are permanent:
- a lift or a reinstatement revives nothing;
- a voided code stays outstanding, still counts towards its quotas and its target's one-code limit until cancelled,
  and may be cancelled (RS6);
- a code is voided once only; a later change voids only what is left (RV1);
- codes of ended grants, operator enrollment codes and closed codes are never voided.

The last-steward guards read `coord_effective_roles`. A restriction keeps `stewardRemains`, which the checks before it
already imply, so it stays explicit. A suspension and a self-revocation keep `everyKindKeepsSteward`, all kinds at once
or nowhere. A kind that already has no effective steward never blocks a change elsewhere, and nothing restores it (§7
only). Competing removals are interleaved sequentially only (RS4, SU7, RV10); P2 is still required.

**Reinstatement.** It ends the named suspension and restores `active`. The identity's own grants that were never ended
count again (L20). It restores no ended grant, voided code, enrollment or rotation recovery, or authority of anyone
else, and never touches a revoked identity, which has no live suspension. **It restores the usability of the
identity's current ordinary credential, a previously stolen one included.** It is not compromised-credential recovery:
it rotates nothing (COORD §9.1, L11).

**Self-revocation** is permanent. Revoked is final (0002), and every credential version is refused afterwards
(`credential_outdated` below the current one, `identity_revoked` at it). The research id and handle stay reserved,
and the grants, codes, voids, restrictions, suspensions, events and credit stay as they were (RV1, RV6). There is no
acknowledgement and no authentication exception (L16): the identical request after a commit is `identity_revoked`.
That refusal, like any refused retry, does not establish that an earlier unresolved request committed. A request never
sent can also be refused, for example after a suspension (RV7). Lifting a revoked identity's restriction restores
nothing: it stays `revoked` at the same generation and version, every credential version stays refused, its grants
(never ended, L20) still count nowhere, its voided codes stay void and never redeem, and enrollment recovery stays
unavailable (RV15). Rotation and its recovery (008D.3, below) both require an active identity.

**Replays and unknown outcomes.** The identical request after a commit is answered from its event, naming its own
record, and never applied again. An acknowledgement needs current authentication and authorization:
- for a restriction or a lift, the runner's checks and effective stewardship of the kind now;
- for the operator, the operator's secret now.

A historical event establishes nothing. A refused acknowledgement never undoes the change and never shows that it did
not commit (RS7, SU8). A client that can no longer reconcile keeps the outcome unresolved, and never sends the request
again with a new nonce. A request that never reached the store, or rolled back, applies once when sent again (RS12,
SU11, RV8).

Evidence: node:sqlite and Node's WebCrypto, one call at a time (`test/coord-restrict.test.js`,
`test/coord-suspend.test.js`, `test/coord-revoke.test.js`). Competing changes are interleaved sequentially. Nothing
here ran on workerd or deployed D1, and nothing shows behaviour under concurrent batches. Two states come from the
event-backed fixtures, each labelled: a rotated identity, and a kind with no effective steward. The strict-field tests
build their inputs in Node; that a Workers request body parses into the same plain objects is checked with the
endpoints.

Required before these operations are on any route (the 008D.1 list above still applies):
- authorized reads giving the identity's generation (self-revocation), the restriction revision and restriction ids
  (restriction, lift), and the operator's generation and live suspension id (suspension, reinstatement); the roles
  read and the outstanding-code read, which shows voided codes as permanently invalid;
- the operator's authorization and verification runbook (O10): who authorizes a suspension or reinstatement and how
  that is recorded, the checks before acting (including that §5 refuses to suspend a last steward), when the secret is
  set and removed, how a suspension id is found, and that suspension only contains a compromised credential while
  reinstatement restores it;
- compromised-credential containment beyond suspension: rotation exists locally (008D.3, below), but a stolen
  current credential can rotate too; the outstanding-code read and the operator runbook remain;
- a separate review of database restores, which undo revocations, suspensions, restrictions, voids and rotations;
- endpoint security and failure throttling (O14), and HTTP paths and statuses. These five operations already refuse
  unexpected fields (strict request fields, above); that the endpoint passes them the parsed body unchanged is checked
  then, and the earlier operation libraries are reviewed against the same rule (COORD §10.1);
- primary-database reads for every guard;
- platform verification P1, P2 and P5.

Deferred integrity hardening, recorded and not done: `coord_identities.created_at` has no rule that keeps it fixed.
Application SQL never writes it after enrollment, and enrollment recovery compares it with the enrollment event, so a
change fails closed. Making it immutable needs its own migration; 0004 is not reopened for it.

Required of 008D.3 (COORD §9.4): rotation binds its credential's current version, the expected generation, an
independent recovery commitment and its request nonce, in its fingerprint and its guard. Its recovery requires the
exact committed rotation, the replacement version still current, the generation unchanged, an active identity, the
exact schema and the original 900-second window. A suspension ends every earlier recovery for good; a kind restriction
alone blocks neither. Both accept exactly their fields (strict request fields, above). Built in 008D.3 (next
section).

## Credential rotation and recovery (008D.3)

Two operations in `coord-rotate.js`, each returning `{internal, external}`. No migration: 0004 already holds the
`rotate` action, the event's `tv`, `gen` and `commitment`, the unique rotation per (identity, version), global
commitment uniqueness and the transition rule that ties a version step to its event. No route, endpoint, binding or
secret value. Each input is exactly the fields shown (`coord-fields.js`).

| Operation | Principal and scope; action | Refusals, in order | Effects | Success answer |
|---|---|---|---|---|
| `rotateCredential(db, env, cred, {tv, gen, commitment, nonce})` | the caller's current credential, identity scope; `rotate` | before any store call: `bad_request` (strict fields; `tv` a safe integer from 1 to `TV_MAX` − 1 and the credential's version; `gen` a safe integer from 0 to 999,999,999,999,999; `commitment` 64 lowercase hex digits and not the commitment of `nonce`; `nonce`), `coord_not_configured` (no usable research secret), `unauthorized` (the credential does not verify under that secret: it was authenticated with another key), outcome `unavailable` (minting failed); then the runner's `coord_schema_mismatch`, `unauthorized`, `credential_outdated`, `identity_revoked`, `identity_suspended`, `request_reused`; then `state_changed` (the generation is not `gen`), `commitment_reused` (on any other event, enrollment or rotation) | the `rotate` event, then the identity's version `tv + 1`, generation and status kept | `replay: false`, `tv` (the new version), `credential` |
| `recoverRotation(db, env, cred, {recovery})` | the credential the rotation superseded, read through `credentialOf()`; no action, no event | `bad_request` (strict fields, a malformed nonce), `coord_not_configured`, `unauthorized` (as rotation's), outcome `unavailable` (crypto or store failed); then one read: `coord_schema_mismatch`, `recovery_unavailable` | none | `tv`, `credential` |

**Credentials (COORD §3.3).** A superseded credential still passes the signature check, which reads nothing; every
ordinary operation and read then refuses it inside its own transaction or read (`credential_outdated`, RO2: eleven
operation libraries and both read scopes, one and two versions behind). Rotation recovery alone accepts it, through
`credentialOf()`, which no other module imports (RO16) and which refuses any object that `credential()` did not
make (RO4, RO11). The replacement is minted for `tv + 1` with the research secret before anything is sent and is
never stored; recovery derives it again (RO1, RO11).

**The key that mints is the key that authenticated (008D.3 final review).** Both operations mint only through
`successorMinter(env, cred)` in `research-auth.js`, never through the enrollment minter (RO16). `credential()` keeps
each credential's own signature in a module-private `WeakMap`, beside the existing brand. `successorMinter` signs the
credential's `v1r:<rid>:<tv>` again with the key from the `env` it is given, compares the result with that signature
in constant time, and mints `(rid, tv + 1)` only if they match. A credential authenticated under one
`RESEARCH_TOKEN_SECRET` therefore never yields a successor signed with another, even if a caller passes a different
`env` to the operation than the one the credential was checked with. The answer is `unauthorized`, what `credential()`
would answer under that key, before any store call: no event, no version step, no credential (RO18, both directions,
rotation and recovery of an otherwise eligible committed rotation). Keys compare as HMAC uses them, as `coordKey()`
compares secrets: a secret and the same secret zero-padded are one key, and `credential()` already accepts the same
tokens under both (RO18). Nothing of the binding leaves: a credential is still exactly `{rid, tv}`, `credentialOf()`
returns only those, and no signature or secret is stored, logged, put in an event or fingerprint, or answered (RO14,
RO18). Caller-built, copied, cloned, proxied or prototype-derived objects are refused as before (TypeError, before any
store call), and a forged token fails `credential()` (RO18). Missing, malformed or reused key configuration is still
`coord_not_configured`, and a failing crypto implementation `unavailable`, in both operations (RO4, RO11, RO18).

**The rotation's transaction.** The guard holds when the schema is exact, the credential's version is the stored one
and the identity active, the nonce is unused, the generation is `gen` and the commitment is on no other event (the
check excludes this attempt's own event, for the diagnosis). Then the event (the caller as actor and subject, version
`tv + 1`, the stored generation, the commitment, the service time), and one counted effect: the version step, from
the event, on an active identity in the event's generation at the version before it. Before commit: this attempt's
event is a `rotate` by the caller of itself, at `tv + 1`, in generation `gen`, with the request's commitment, and the
identity is active at exactly that version and generation. Codes, grants, restrictions, the status and the generation
are untouched (RO1, whole tables compared). A failure at any of the five statements rolls everything back; a missing,
doubled or misdirected step, a moved generation or status, an event at the wrong version or with another commitment
abort before commit, with 0004's rules and again with them dropped (RO8). With 0004's event-shape rule dropped as well
(labelled), an event with another action (`revoke_self`) or another commitment reaches the post-condition, which
refuses it at the batch's last statement (`coord_assert`, RO8): the action and the commitment are checked inside the
transaction.

**Releasing the credential.** The credential leaves only when the outcome is `applied` and the event's actor, subject,
version and generation are the intended ones; its action and commitment were checked before commit. Any discrepancy
is `coord_inconsistent`, with no credential, although the rotation may have committed: recovery then returns the
credential (RO15). A `replayed` outcome contradicts the stored state (a rotation is never acknowledged) and is
`coord_inconsistent` too.

**Expected state.** `tv`, `gen` and the commitment are in the fingerprint. A request left unresolved across a
suspension and a reinstatement, sent or rolled back, in the same second, is `state_changed` and leaves the version
alone (RO7). Two rotations from one credential, interleaved: one applies, the other is `credential_outdated`, and only
the first's recovery works (RO9). A suspension or a revocation first refuses the rotation; a restriction first does
not (RO9, L9).

**Recovery (COORD §9.4).** One statement, on the service clock: the exact schema; the `rotate` event of the
credential's identity to the presented version + 1, by the identity itself, with the commitment of the revealed nonce;
that version still current, the generation still the event's, the identity active; `at <= now < at + 900`. Every
mismatch is `recovery_unavailable`: a wrong nonce, another identity's proof or credential, the current credential, a
credential two versions behind, no rotation, a later rotation (RO11), a suspension, even reinstated in the same second
inside the window, a revocation (RO12), outside the window or a clock before the commit (RO13). A kind restriction
does not block it (RO12). Repeated inside the window, it returns the identical credential, one read each, and the
database is unchanged (RO11). It writes nothing and records no event. A clock set back inside the window is not
noticed (RO13): a read stores nothing.

**Commitments.** One recovery nonce opens one recovery: a commitment on an enrollment is refused for a rotation, one on
a rotation for another rotation, by the same or another identity, and for an enrollment (`commitment_reused`); the
commitment of the request nonce is `bad_request`. Without a credential that holds, the answer is the same whatever
the commitment (`credential_outdated`, `identity_suspended`), so stored commitments cannot be probed (RO6). No answer
carries a commitment, event id, request key, fingerprint or attempt (RO14).

**Lost responses and the client (COORD §9.4).** The client stores its request nonce and recovery nonce durably before
sending. On an unknown outcome it tries recovery first, then the identical original request, never a new nonce or
commitment. Never sent or rolled back: recovery is unavailable, and the identical request applies once (RO10). Lost
after commit: recovery returns the credential the answer would have carried; the identical request is
`credential_outdated`, which alone does not say which rotation committed, and never advances the version again; after
the window recovery is unavailable although the rotation committed (RO10). If the answer and the recovery nonce are
both lost, there is no general recovery (COORD §9.2, §9.3).

**Remaining risks.** A research credential is a bearer token with no expiry: whoever holds the current one can perform
every authorized identity-wide operation, rotate it (keeping the holder out) or revoke the identity. Whoever intercepts
a recovery request (the superseded credential and the recovery nonce) inside the window obtains the replacement.
Reinstatement restores the current ordinary credential, a stolen one included. There is no general credential
recovery (COORD §9.2). A clock set back inside the window is not noticed (RO13; COORD §9.4). A database restore can
bring back superseded credentials, ended recoveries and voided codes. TLS is the protection against interception;
throttling bounds probing. Enrollment recovery ends at the first rotation (RO14).

Evidence: node:sqlite and Node's WebCrypto, one call at a time (`test/coord-rotate.test.js`). Competing changes are
interleaved sequentially; nothing ran on workerd or deployed D1. States written outside the operations are labelled:
the version set next to `TV_MAX` with 0004's transition rule and 0002's version step dropped (RO5), those rules and
then 0004's event-shape rule dropped to test the runner alone (RO8), and a rotation event stored with a request's own key while the version stayed,
as only a restore or an out-of-band write could leave it (RO15).

**Final review (2026-12-13).** Approved as built: `TV_MAX` refused as `bad_request` before the store; a `replayed`
rotation outcome treated as `coord_inconsistent` with no credential; the event's action and commitment checked by the
pre-commit post-condition; the expected generation in both the guard and the post-condition; the shared
`coord-fields.js`; the strict-field semantics; the limited disclosure that a commitment is taken, to an authenticated
eligible caller only (`commitment_reused`), subject to endpoint throttling; the existing internal error codes. Two
corrections were made in the review: the key binding above (RO18), and the SU12/RV9 version-moved variants
(Identity lifecycle operations, above). The 008C operation libraries still ignore unexpected fields; they are reviewed
against the strict-field rule before their endpoints, not in this milestone.

Required before rotation or its recovery is on any route (the 008D.1 and 008D.2 lists still apply):
- an authorized read of the identity's current version and generation, from which a client builds a rotation;
- PLSI-side durable storage of the request nonce, the recovery nonce and the replacement credential (D8, COORD §9.2);
- endpoint security: TLS only, failure throttling of rotation and recovery (O14), HTTP paths and statuses, and the
  parsed body passed unchanged;
- the operator runbook (O10), including a compromised credential that has already been rotated;
- the database restore review: a restore can bring back a superseded credential and its recovery;
- primary-database reads for the guard and for recovery's read: a stale replica could still show the version and
  generation of a rotation that a later suspension or rotation has ended;
- platform verification P1, P2 and P5.

## Projects and membership (008E.1a)

The first slice of the shared scientific kernel: subject-independent projects, project membership and the static
domain registration skeleton. Migration 0005 (schema version 5) and three modules, `coord-domains.js`,
`coord-projects.js` and `coord-membership.js`, each operation returning `{internal, external}`. No route, endpoint,
binding, secret value or production domain; no project role, subject, version, review, consent, decision, outbox, Drive
or email. Each input is exactly the fields shown (`coord-fields.js`).

**Static domain registration (`coord-domains.js`).** A supported kind's domain is trusted code in this repository:
`defineDomain({kind, ownership, create, offer, remove})` returns a frozen, branded domain; `registry(...domains)` a
frozen, branded registry, one domain per kind; `domainFor(registry, kind)` the kind's domain or `null`. The trusted
caller passes the registry to an operation; the request's kind (its scope) selects the domain, so a request never names,
supplies or overrides one. Each choice comes from a fixed menu, and the kernel owns the SQL of every entry:

| Field | Entries | Kernel condition |
|---|---|---|
| `ownership` | `owner_led` (the creator owns the project), `communal` (no owner) | the project's `owner`: the creator, or NULL |
| `create` | `any`, `kind_steward` | `1`; effective steward of the scope's kind (`coord_effective_roles`) |
| `offer` (also cancellation) | `owner`, `kind_steward` | `p.owner IS @actor_rid`; effective steward of the kind |
| `remove` | `owner`, `kind_steward` | as for `offer` |

A menu is a non-empty list of distinct entries; a communal domain never names `owner`; any other field (SQL, guards,
effects, callbacks, a policy) is refused at definition with a TypeError (DM1, DM2). A domain only chooses who may act; it
cannot remove, weaken or reorder a kernel check (schema, kind, credential, status, restriction, request key, project
scope, expected state, effect counts, post-conditions). A kind with no domain in the registry is `kind_unsupported`
before any store call, for every operation; an object that is not a registry is a TypeError (DM3, DM5). There is no
production registry yet and no module but `coord-domains.js` can define one (DM7). Domain guards and transactional
effects are a later stage (008E.4), so no domain writes any table.

**Migration 0005.** It asserts the store is exactly at version 4, then registers six actions (`project_create`,
`member_offer`, `offer_cancel`, `member_join`, `member_leave`, `member_remove`) and adds three event columns at the end
of `coord_events` (`project_id` `p_`, `offer_id` `i_`, `membership_id` `m_`), each with a format CHECK, an event-shape
rule that ties each to its own actions (a research-id actor, a kind, no role, code or commitment, only an offer naming a
grant, and each action's subject rule), and one creating event per project, offer and membership. Three STRICT tables,
each record tied to the event that made or closed it, never deleted:

| Table | Fixed | Changes once | Unique | Bound to |
|---|---|---|---|---|
| `coord_projects` | everything: `id`, `kind` (references `coord_kind_init`), `owner` (the creator or NULL; CHECK), `created_by`, `created_at`, `create_event` | — | `create_event` | its `project_create` event (kind, creator, owner, time); one ownership policy per kind |
| `coord_member_offers` | `id`, `project_id`, `rid`, `issuer`, `issuer_grant`, `issuer_gen`, `issuer_rev`, `rid_gen`, `rid_rev`, `issued_at`, `expires_at` (at most 72 hours, CHECK), `issue_event` | `state` outstanding → accepted or cancelled, `closed_at`, `close_event` | one outstanding per (project, rid) | its `member_offer` event; the target not the owner, not the issuer and no live member, and active and unrestricted in the kind at the recorded generation and revision (`rid_gen`, `rid_rev`); the issuer active and unrestricted in the kind at its recorded generation and revision, and the owner (no grant) or the holder of the live steward grant named; closed by its target's `member_join`, which wrote the membership first, or by an `offer_cancel` |
| `coord_memberships` | `id`, `project_id`, `rid`, `offer_id` (unique), `joined_at`, `join_event` | `ended_at`, `end_event` | one live per (project, rid) | its `member_join` event by its own member, from an outstanding, unexpired offer of the same project bound to that member, whose generation and restriction revision in the kind are still the offer's `rid_gen` and `rid_rev`; ended by a `member_leave` of the member itself or a `member_remove` by another identity |

**Operations.** Each is one protected change in the kind's scope: the runner checks the exact schema, the registered
kind and the caller's current credential, active and unrestricted there. A project named under another kind's scope is
`project_not_found`.

| Operation | Who | Refusals after the runner's, in order | Effects | Statements | Success answer |
|---|---|---|---|---|---|
| `createProject(db, domains, cred, {kind, nonce})` | the domain's `create` menu | `kind_uninitialized`, `not_permitted` (also on a replay), `project_quota`, `id_collision` | the project | 5 | `replay`, `kind`, `project_id` |
| `offerMembership(db, domains, cred, {kind, project_id, rid, rev, nonce})` | the `offer` menu | `project_not_found`, `not_permitted` (also on a replay), `target_self`, `target_owner`, `target_ineligible` (unknown, not active, or restricted in the kind), `state_changed`, `already_member`, `offer_outstanding` (expired or not), `id_collision` | the offer | 5 | `replay`, `kind`, `project_id`, `rid`, `offer_id`, and the first time only `expires_at` |
| `cancelOffer(db, domains, cred, {kind, project_id, offer_id, nonce})` | the `offer` menu | `project_not_found`, `not_permitted` (also on a replay), `offer_not_found`, `offer_closed` | the offer closed as cancelled | 5 | `replay`, `kind`, `project_id`, `offer_id` |
| `acceptOffer(db, domains, cred, {kind, project_id, offer_id, nonce})` | the bound identity | `project_not_found`, `offer_invalid`, `id_collision` | the membership, then the offer closed as accepted | 7 | `replay`, `kind`, `project_id`, `offer_id`, `membership_id` |
| `leaveProject(db, domains, cred, {kind, project_id, membership_id, nonce})` | the member | `project_not_found`, `target_owner`, `membership_not_found` | the membership ended | 5 | `replay`, `kind`, `project_id`, `membership_id` |
| `removeMember(db, domains, cred, {kind, project_id, rid, membership_id, nonce})` | the `remove` menu | `project_not_found`, `not_permitted` (also on a replay), `target_self`, `target_owner`, `membership_not_found` | the membership ended | 5 | `replay`, `kind`, `project_id`, `rid`, `membership_id` |

Before any store call each operation refuses `bad_request` (strict fields, a malformed field, a negative, fractional or
unsafe `rev`), then `kind_unsupported` (no domain). Every reason an offer cannot be accepted (another identity's, another
project's, closed, expired, its recipient's generation or restriction revision moved since issuance, or its issuance no
longer standing) is the one refusal `offer_invalid`, so the invitee learns nothing about the issuer's standing or about
which change ended the offer (MB4, MB19, MB20). A drawn id already taken is `id_collision`, a definite refusal that
writes nothing (PJ18, MB24: the draw forced). Without that check the creating event's unique index would abort the
batch instead, which a caller sees as `outcome_unknown`. The statement counts are unchanged by the final review.

**Ownership (D-E4).** In an owner-led kind the creator owns the project for good: never transferred, never a member, so
it never leaves and is never removed (`target_owner`), and owning confers no role, review or steward authority (MB9).
While the owner is suspended, restricted in the kind or permanently revoked, the runner refuses everything it tries, so
its project can be left stranded: in `syn_owned` nobody else may offer membership, though a kind steward may still
remove members (MB5, MB8, MB9). There is no succession, recovery or transfer (COORD §9.2, §14). In a communal kind
nobody owns a project, membership is administered by the menu's kind stewards (the existing scoped authority of that
kind, never a standing administrator), and the creator gains nothing by creating one (PJ2).

**The quota (decided 2026-12-13).** `COORD.quota.projectsPerCreator` = 10 projects per creator per kind, counted inside
the transaction and again by a post-condition. 008E.1a has no project closure, so every project the identity created
in the kind counts, and nothing frees the quota (PJ5). Whether a later closure frees quota is decided with closure.

**Expected state and exact targeting (COORD §10.1).** An offer names `rev`, the membership revision of (project, rid):
offers + closed offers + memberships + ended memberships. It only rises and is not a time; it is in the fingerprint,
checked in the guard, and the post-condition requires it moved on by exactly one. So an offer left unresolved across an
offer, an acceptance and a leave in the same second is `state_changed` and recreates nothing (MB11). Cancellation and
acceptance name the exact offer, leaving and removal the exact membership, by immutable id in the fingerprint; an ended
membership never revives and rejoining is a new offer and a new membership, so a stale request never touches a
replacement (MB11), and a committed one is acknowledged naming its own records (MB12). An offer records its issuer's
generation and restriction revision in the kind and, for a steward, the grant it went through; it is accepted only while
neither number moved, the grant is still effective and the domain still allows that basis. A suspension, revocation or
restriction of the issuer, or the end of its grant, kills it for good, even once undone; a rotation or a restriction in
another kind does not (MB5).

**Recipient-side invalidation (final review, 2026-12-14).** An offer also records its recipient's generation and
restriction revision in the kind (`rid_gen`, `rid_rev`; 0005's insert rule requires the recipient active and
unrestricted there at those numbers). The acceptance guard compares both inside the transaction, and 0005's membership
rule independently refuses a membership whose member's numbers differ from its offer's (MB16). So the recipient's
suspension, permanent revocation or restriction in the project's kind kills the offer for good: refused as
`identity_suspended`, `identity_revoked` or `identity_restricted` while it lasts, as any change of that identity's is,
and `offer_invalid` once reinstated or lifted, in the same second too (MB20), also when the change commits after the
caller's authentication and before its batch (MB22). A rotation keeps the generation, so the recipient accepts with its
new current credential; a restriction in another kind is not counted (MB20, MB22). The issuer-side rules are unchanged
(MB5). A dead offer is not cancelled silently: it stays outstanding as issued and keeps blocking another offer to the
same identity until an identity allowed to offer cancels it; the fresh offer records the current numbers, and the old
one, in a new or a stale request, never touches the replacement membership (MB21).

**Replays.** The identical request after a commit is answered from its event, naming its own records, while the
runner's checks hold and, for a creation, an offer, a cancellation or a removal, the caller is still allowed by the
domain's menu. Acceptance and leaving need only the runner's checks: the caller's current credential, active and
unrestricted in the kind, and the fingerprint, which names the caller, so another identity's identical request is
`request_reused`. The quota, the expected revision, each record's state and an offer's eligibility are consumed by the
change and never replay checks (PJ8, MB13). An acceptance replayed after its member's later suspension and
reinstatement, restriction and lift, rotation or leaving names its original membership and creates none; it is refused,
exactly as a fresh request would be, while the member is suspended, restricted or on an outdated credential, and for
good once revoked (MB23). A refused acknowledgement undoes nothing and does not establish the original request's
outcome; an acknowledgement never establishes current membership or authority.

**Authorization.** Every change needs the exact schema and the caller's current credential, active and unrestricted in
the project's kind. The bootstrap secret, an enrollment and the operator's secret run none of the six actions: the
runner refuses each before any store call, the operations take a research credential only, and 0005's shape rule refuses
either secret as the actor of each (R13, PJ7, MB10). A membership confers no role and a role no membership; a kind
reviewer who joins a project keeps exactly its role (MB9). A restricted or suspended member cannot leave until that ends
(COORD D7), and a member is removed whatever its own status (MB7, MB8). Project-scoped reviewer and steward roles are
008E.1b.

**Decisions on the final review (2026-12-14).** Approved: the quota and no closure; 72-hour, identity-bound offers; the
static registry and its fixed menus; owner-led and ownerless communal projects; permanent ownership; self-offers refused
(`target_self`), so no administrator admits itself; membership confers no scientific role; the generic `offer_invalid`;
one ownership policy per kind, enforced by the database; the communal creator recorded for the quota only; exact schema
version 4 as 0005's precondition; an expired or permanently invalid outstanding offer cancelled before a replacement;
the existing restriction policy (D7) covering every kind-scoped mutation. Corrected: recipient-side invalidation
(above). Accepted for now and kept as endpoint-readiness review items, not implemented: an invitee cannot decline an
offer (it expires and is cancelled by an identity allowed to offer); no per-project limit on outstanding offers or
members; a restricted or suspended member cannot leave until that ends; no view of participants yet (008E.2 needs it).
Kept: the stranded-project limitation and deferred ownership succession.

Evidence: node:sqlite and Node's WebCrypto, one call at a time (`test/coord-domains.test.js` DM1–DM7,
`test/coord-projects.test.js` PJ1–PJ18, `test/coord-membership.test.js` MB1–MB24, synthetic domains and the forced
random draw in `test/coord-synthetic.js`). Competing requests are interleaved sequentially (a competitor committing
between a request's construction and its batch: PJ5, MB3, MB4, MB22); nothing ran on workerd or deployed D1, and nothing
here shows behaviour under concurrent batches. States written outside the operations are labelled: raw SQL standing in
for a defective statement (PJ4, PJ11, PJ13, MB16), 0005's matching rules dropped to test the runner alone (PJ10, MB15),
and 0005's event-shape rule dropped to test the membership ending rule alone (MB16). node:sqlite fires the later-created
of two BEFORE rules first; each refuses on its own, and the tests that target one rule build rows that pass the others.
The existing suites changed only where they pinned the event shape, the schema version or the migration list (008D.1's
precedent): their expected events gained the three null fields; IR1's exact "latest migration" pin moved to PJ12; R13
counts the six new actions, refused by 0005's shape rule like 0004's.

Required before any project or membership endpoint (the earlier lists still apply):
- authorized reads of projects, offers (with ids, issuer and expiry, and the membership revision a client builds an
  offer from) and memberships (with ids), each with its own authorization policy;
- an offer-status representation for those reads: "expired" and "no longer valid" are not stored states (an outstanding
  offer past `expires_at`, or one whose recorded numbers moved), so a read derives them without disclosing either
  identity's lifecycle to the other;
- the review items above: invitee decline, per-project offer and member limits, and voluntary departure while
  restricted or suspended;
- endpoint throttling of project creation and offers (O14);
- primary-database reads for every guard;
- a production registry, and each production domain (Gazette, Geroprotectors) reviewed and registered by its own
  migration of the kind;
- platform verification P1 and P2, including the event-shape and membership rules, partial unique indexes and
  `ALTER TABLE ... ADD COLUMN` with a CHECK on deployed D1, and P5 (Workers limits on `/coord`);
- the restore review, extended to projects, offers and memberships: a point-in-time restore can bring back an offer
  that a later lifecycle change had killed, or a membership that had ended;
- the operator runbook (O10).

Kept for 008E.1b (project-scoped scientific authority; implemented in the next section), not implemented here: a project role code never redeems as a
kind-wide grant, refused by the application and by database rules; exact project scope; project grants in their own
records; kind role semantics unchanged; effective project grants respect restrictions, suspension and permanent
revocation; project role codes in the applicable permanent code invalidation; exact immutable grant targeting; a review
of whether ending a membership affects project-scoped authority or outstanding project-role codes; and no reviewer or
steward authority from ownership or membership.

## Project-scoped scientific authority (008E.1b)

Steward and reviewer roles for one project, in their own grant records. Migration 0006 (schema version 6), one module,
`coord-project-roles.js`, and narrow changes to `coord-issue.js`, `coord-roles.js` and `coord-bootstrap.js` that keep the
kind operations to kind codes and grants. No route, endpoint, binding, secret value or production domain; no subject,
version, review, consent, decision, outbox, Drive or email. Each input is exactly the fields shown (`coord-fields.js`).

**Policies (approved 2026-12-14).**
- A project grant is a separate record (`coord_project_roles`), never a kind grant: it confers nothing in the kind or in
  another project, never counts as a kind steward (no kind-authority read, last-steward guard or kind operation sees it),
  and no project is a placeholder kind.
- Only an effective steward of the project's kind issues, cancels and revokes project role codes and grants. A project's
  owner does not appoint (ownership confers no review or steward authority), and a project steward never appoints another
  steward, raises its own authority or grants a kind role. Membership confers no scientific role.
- A project role needs no membership: an external independent reviewer is appointed without becoming a collaborator.
  Ending a membership ends no project grant and invalidates no project role code; each keeps its own authorization and
  identity lifecycle rules.
- Leaving a project is not evidence of independence. Independence, historical contributions and conflicts of interest
  are decided at review and decision (008E.2, 008E.3), never here.

**Migration 0006.** It asserts the store is exactly at version 5, registers five actions (`project_code_issue`,
`project_code_cancel`, `project_role_grant`, `project_role_revoke`, `project_role_renounce`) and adds no event column (an
event reuses `project_id`, `code_id`, `grant_id`, `role` and `subject`). It replaces three earlier rules, keeping every
condition they had for the actions they already covered and adding only the project lane (PX1 lists exactly what changes;
PX3 applies the same cases to a version 5 and a version 6 store and requires the same outcome for every earlier action):

| Replaced rule | Kept | Added |
|---|---|---|
| 0003 `coord_codes_insert_matches` | a new code matches its issuing event (code, kind, role, subject, grant, time); an operator code from `bootstrap_issue` by the bootstrap secret; a steward's code from a steward issuance by the holder of the live steward grant named, in the code's kind | the event names the code's project, or none; a kind code only from `code_issue`, a project code only from `project_code_issue`, a role code of a project of the code's kind |
| 0003 `coord_codes_close_matches` | the closing event names the code, kind and time; enrollment by an `enroll` that created its identity; bootstrap by its redemption with its grant; cancellation by the issuer class's action | the event names the code's project, or none; a kind role code redeems only by `role_grant` into `coord_roles` and is cancelled only by `code_cancel`; a project role code redeems only by `project_role_grant` into its own project grant and is cancelled only by `project_code_cancel` |
| 0005 `coord_events_project_shape` | every condition for the six membership actions | `project_id` on the five new actions (and only project actions), each with exactly its fields: an issuance names the target (never the issuer), the code and the issuer's kind steward grant; a cancellation the code alone; a redemption the redeemer (the actor), the code and the new grant; a revocation the holder (never the actor) and the grant; a renunciation the holder (the actor) and the grant; always a research-id actor and a kind, never a commitment |

New records and rules:

| Object | Content | Rules |
|---|---|---|
| `coord_codes.project_id` | nullable, references `coord_projects`, a `p_` CHECK that also requires `type = 'role'` | fixed for ever (`coord_codes_project_fixed`); partial index |
| `coord_project_roles` (STRICT) | `id` (`g_`), `rid`, `role` (steward or reviewer; no executor), `project_id`, `kind` (references `coord_kind_init`), `code_id` (unique), `granted_at`, `grant_event` (unique); `ended_at`, `end_event` change once | one live per (rid, role, project); a taken id, code or event, or an id used by a kind grant, refused before conflict resolution; created live by its own `project_role_grant` event, by its holder, from that holder's outstanding project code of the same project, kind and role, before the code's expiry, the holder active and unrestricted in the kind, and the code's issuer still an effective steward of the kind through the exact grant the code names (`coord_effective_roles`: live, its holder active and unrestricted in the kind, the kind initialized); never from a voided code; fixed but for its end; ended once by its own `project_role_revoke` (another actor) or `project_role_renounce` (its holder) in its project, kind and role; never deleted |
| `coord_roles_project_code`, `coord_roles_project_id` | new rules on `coord_roles` | no kind grant from a project code, whatever the event, in every insertion form; no kind grant id that is a project grant's |
| `coord_effective_project_roles` | view: `grant_id, rid, role, project_id, kind` | a live project grant of an active identity, unrestricted in the grant's kind, in an initialized kind, for a project of that kind |
| `coord_project_authority` | view: `grant_id, rid, role, project_id, kind, source` | who holds a role in a project: every effective kind grant over each project of its kind (`kind`), and every effective project grant (`project`); reads no membership or ownership |
| `coord_memberships_issuer_standing` | new rule on `coord_memberships` | see "Membership, issuer side" below |

**Operations.** Each is one protected change in the kind's scope: the runner checks the exact schema, the registered
kind and the caller's current credential, active and unrestricted there; the kind's domain must be registered.

| Operation | Who | Refusals after the runner's, in order | Effects | Statements | Success answer |
|---|---|---|---|---|---|
| `issueProjectRoleCode(db, domains, cred, {kind, project_id, rid, role, rev, nonce})` | an effective steward of the kind | `not_steward` (also on a replay), `project_not_found` (unknown or of another kind), `target_self`, `target_ineligible` (unknown, not active, or restricted in the kind), `state_changed`, `role_held` (a live project grant of the role in the project), `code_outstanding` (a project code for the same identity, role and project, from any issuer, expired or voided or not), `code_quota` (`rolePerGrant` outstanding role codes, kind and project, through this grant), `id_collision` | the code | 5 | `replay`, `kind`, `project_id`, `code_id`, and the first time only `code` and `expires_at` |
| `cancelProjectRoleCode(db, domains, cred, {kind, project_id, code_id, nonce})` | an effective steward of the kind | `not_steward` (also on a replay), `code_not_found` (unknown, a kind code, of another project or kind), `code_closed` | the code closed as cancelled | 5 | `replay`, `kind`, `project_id`, `code_id` |
| `redeemProjectRoleCode(db, domains, cred, {kind, project_id, role, code, nonce})` | the bound identity, naming the role it accepts | `code_invalid` (unknown, a kind code, of another project or kind, bound to another identity, of another role, closed, expired, void, or its issuing grant no longer effective), `role_held`, `id_collision` (the drawn id is a kind or project grant's) | the grant, then the code closed as redeemed | 7 | `replay`, `kind`, `project_id`, `role`, `grant_id` |
| `revokeProjectRole(db, domains, cred, {kind, project_id, rid, role, grant_id, nonce})` | an effective steward of the kind | `not_steward` (also on a replay), `target_self` (a holder renounces instead), `grant_not_found` (not a live project grant of rid's, of the role, in the project and kind; a kind grant's id is never found) | the grant ended | 5 | `replay`, `kind`, `project_id`, `rid`, `role`, `grant_id` |
| `renounceProjectRole(db, domains, cred, {kind, project_id, role, grant_id, nonce})` | the holder | `grant_not_found` (not the caller's own effective project grant of the role in the project and kind) | the grant ended | 5 | `replay`, `kind`, `project_id`, `role`, `grant_id` |

Before any store call each refuses `bad_request` (strict fields, a malformed field, a negative, fractional or unsafe
`rev`), then `role_unsupported` (anything but steward and reviewer), then `kind_unsupported` (no domain); a redemption
then refuses a malformed code, or one of another type, as `code_invalid`. Project role codes keep the `plsc1-r-` format:
their lane is in their record, never in their text. There is no last-steward guard at project scope (COORD §5): a
project's kind stewards keep authority over it, and the only project steward may renounce (PR6).

**Kind and project lanes never cross.** Each conversion is refused independently by the operation, by its pre-commit
post-condition and by migration 0006's rules, in every insertion form (INSERT, OR REPLACE, OR IGNORE, REPLACE, ON
CONFLICT DO NOTHING or DO UPDATE):

| Conversion | Operation | Post-condition | Database |
|---|---|---|---|
| a project code redeemed as a kind grant | `redeemRoleCode` joins kind codes only (`code_invalid`) | the kind redemption's closed code has no project | `coord_roles_project_code`; the closing rule (`role_grant` closes kind codes only) |
| a kind code redeemed as a project grant | `redeemProjectRoleCode` joins the request's project only (`code_invalid`) | the closed code and the grant are of the request's project | the grant rule (`c.project_id IS NEW.project_id`); the closing rule |
| a project code used in another project or kind | the code join names the project and the scope kind (`code_invalid`) | the grant's project and kind | the grant rule (code, event, project and issuer of the grant's kind) |
| a kind issuance writing a project, or a project issuance none | each issuance writes its event's project; `code_issue` events never carry one | the kind issuance's code has no project; the project issuance's has the request's | the issuance rule (action lane, `e.project_id IS NEW.project_id`), the shape rule |
| a cancellation in the other lane | `cancelStewardCode` and `cancelProjectRoleCode` find only their lane (`code_not_found`) | each cancelled code's project | the closing rule |
| a grant id of one lane revoked or renounced in the other | each joins its own table only (`grant_not_found`) | the ended grant is the event's | the ending rules (`project_role_*` versus `role_*`) |
| a project grant or project steward read as kind authority | nothing kind reads `coord_project_roles` | — | `coord_effective_roles` is unchanged |

The kind lane is otherwise unchanged: a kind role code's per-target limit counts kind codes only, the per-grant quota
counts both lanes (008E Phase A D-E3), and the kind redemption's and bootstrap redemption's `id_collision` also check the
project grants, since 0006 makes grant ids unique across both tables (PR15).

**Effective project authority.** A project role counts only through `coord_effective_project_roles`: the exact live
grant, its holder active and unrestricted in the project's kind, the kind initialized, the project of that kind; the
operation's runner adds the caller's current credential. So a restriction in the project's kind, a suspension and a
permanent revocation each leave no effective project authority, while the grant stays live and recorded; a lift or a
reinstatement makes it effective again, as for a kind grant (COORD §4.4); a restriction in another kind and a rotation
change nothing (PR8). Historical grants stay recorded with their end; only effective ones count.
`coord_project_authority` adds the kind source, so a kind steward or reviewer keeps its separately approved authority over
every project of its kind (PR1, PR8). Neither view reads membership or ownership.

`coord_project_authority` has one row per effective grant, not per person. One identity may hold a role in a project from
both sources at once: a kind reviewer appointed a reviewer of the project too has two rows, each with its own grant id
and source and its own record, code and event, and both name the same `rid`. That is one research identity, not two
researchers. Ending either grant (a revocation or a renunciation in its own lane) leaves the other, which keeps giving the
role (PR18). Later independence and quorum checks (008E.3) count distinct research identities, never rows or grants.

**Code invalidation.** A project role code is a role code bound to its identity and issued through a kind steward grant,
so 0004's `coord_voidable`, the one definition of the voided set, covers it unchanged, and so do the counts the
lifecycle events record, the void rules and the completeness post-conditions (PX7, PR9): a restriction in the kind, a
suspension or a permanent revocation of its issuer or of its bound identity voids it for good; a lift, a reinstatement
or the issuer's re-appointment revives nothing. A code issued through a grant that has since ended is already dead and
never voided (L18), and redemption re-checks the exact issuing grant. A rotation of either identity and a membership's
end invalidate nothing. A voided or dead code stays outstanding: it keeps blocking another code for its target and
counting towards its issuer's quota until it is cancelled (PR9). 0006 also refuses a project grant from a voided code,
an expired one, or one issued through a grant that has ended, in every insertion form (PX6), and one whose issuer is not
now an effective steward of the kind through that exact grant (PX9).

**Issuer authority at redemption (final review, 2026-12-15).** The redemption guard already required the code's exact
issuing grant to be effective (`grantEffective`, `coord_effective_roles`). 0006's grant rule first required only that
grant unended; it now reads the same view, so the database independently requires the original issuer to hold that
exact kind steward grant, to be active and unrestricted in the kind, and the kind initialized. In every state the
operations reach, the voids already refuse these codes (a restriction, suspension or permanent revocation voids the
issuer's codes), so the rule adds an independent check rather than a new refusal; it is not protection against a
privileged database operator, who can drop it. PX9 separates it from the voids: a code written raw after its issuer's
restriction, suspension or permanent revocation is unvoided and refused by this rule alone, which the earlier form of
the rule (labelled, recreated in a savepoint) accepts; a code voided by the restriction is refused by each rule alone;
after a lift or a reinstatement an unvoided code is accepted again while a voided one stays refused; an ended issuing
grant stays refused after the issuer's re-appointment, by either form; a restriction in another kind and the rotation
of either identity change nothing; through the operation, a redemption whose guard lost its issuer check (labelled) is
aborted by the rule with every table unchanged.

**Quotas (unchanged; Phase A).** One outstanding project role code per (target, role, project) and one kind role code per
(target, role, kind), each counting outstanding codes of its own lane, expired or voided or dead or not; and
`rolePerGrant` (10) outstanding role codes through the issuing grant, kind and project counted together, in both
issuance operations, so the separate lanes do not multiply the per-grant quota (PR3). A voided or dead code counts until
it is cancelled: a voided code towards the per-grant quota in both lanes (PR3) and, voided or dead, towards its target's
limit (PR9). No new quota.

**Expected state and exact targeting (COORD §10.1).** An issuance names `rev`, the project-role revision of (project,
rid, role): project role codes issued and closed, and project grants made and ended, for that identity, role and project.
It only rises and is not a time; it is in the fingerprint, checked in the guard, and the post-condition requires it moved
on by exactly one. So an issuance left unresolved across an issuance and redemption, a revocation, or an issuance and
cancellation is `state_changed` and never re-appoints (PR7). Cancellation names the exact code, revocation and
renunciation the exact grant by its immutable id, redemption its code (by digest), each with the project, in the
fingerprint; nothing falls back to the identity's current grant. Re-appointment is a new grant with a new id, so an
unresolved request meant for grant A is `grant_not_found` once A ended, and never ends replacement B; a committed request
is acknowledged naming A; the same nonce with any other bound value (project, holder, role, revision, code or grant) is
`request_reused` (PR7, PR17).

**Replays.** The identical request after a commit is answered from its event, naming its own code or grant, while the
runner's checks hold and, for an issuance, a cancellation or a revocation, the caller is still an effective steward of
the kind. A redemption and a renunciation consumed their own code and grant, so they need only the runner's checks (the
holder's current credential, active and unrestricted in the kind); the revision, the code and the grant are never replay
checks. An issuance replay never returns the code text. A refused acknowledgement undoes nothing and does not establish
the original request's outcome (PR11).

**Membership, issuer side (narrow improvement; COORD §4.6).** 0005 refused a membership whose member had moved since the
offer; issuer eligibility was enforced only by the acceptance guard. 0006's `coord_memberships_issuer_standing`
independently refuses a membership whose offer's issuer moved: its lifecycle generation or its restriction revision in
the project's kind differs from the offer's, or, for a steward's offer, the exact steward grant it went through has ended.
It reuses the offer's recorded numbers and grant and adds no state; owner-issued and steward-issued offers stay valid
while their issuer stands (PX8). The domain-menu part of an offer's standing remains the acceptance guard's alone, since
domains are code, not data. MB16 now builds its membership rows from offers whose issuer kept its standing, so that 0005's
rule alone refuses each.

**Decisions taken in this task (approved at the final review, 2026-12-15).** Distinct actions for the project lane (Phase A had proposed reusing
`code_issue` and `code_cancel`), so audit and the database tell the lanes apart by action as well as by `project_id`; the
expected revision `rev` on issuance, with its definition above; `role` bound in the redemption request (the redeemer
states the role it accepts); the kind's registered domain required by every project-role operation (fail closed, as for
the other project operations); the project codes' text format unchanged; `not_steward` before `project_not_found`, so a
non-steward learns nothing of projects; no separate `project_not_found` for cancellation, revocation or renunciation (the
record lookup is project-scoped); appointing a kind role holder, a project member or the owner to a project role allowed,
with independence left to 008E.3; grant ids unique across both grant tables; the 0006 grant rule's extra eligibility
checks (expiry, the issuer an effective steward through the exact issuing grant, the holder active and unrestricted).

Evidence: node:sqlite and Node's WebCrypto, one call at a time (`test/coord-project-roles.test.js` PR1–PR18,
`test/coord-project-rules.test.js` PX1–PX9, helpers in `test/coord-synthetic.js`). Competing requests are interleaved
sequentially; nothing ran on workerd or deployed D1. States written outside the operations are labelled: raw SQL
standing in for a defective statement or a bypassed guard (PR4, PX3 to PX9), rules dropped or recreated in an earlier form
to test another rule or the runner alone (PR13, PX5, PX6, PX8, PX9, MB16), and a stand-in trigger for a defective effect that would also write a kind grant (PR13). The existing
suites changed only where they pin the schema version, the migration list or the stored code row: version fixtures moved
from 6 to 7 for "a newer schema" (C4, C5, C12, I2 and the coord-schema inserts); expected code rows gained
`project_id: null` (BI1, RI1); PJ12's exact latest-migration pin moved to PX1; K1 and R13 count the five new actions; Z2
excepts the two replaced 0003 rules (PX3 checks their behaviour); C10 lists the new table; C11 adds the module to the
off-route list; and MB16 (above).

Trigger order. SQLite documents no order among a table's triggers (node:sqlite fires the later-created first), and the
runner never reads a rule's message: any failed batch is `unknown`. So production correctness relies on no order; only a
test's expected message can. A scratch run of the whole suite with every trigger re-created in reverse order found two
assertions that held only under node:sqlite's order, each a row refused by two rules where the test named one: MB16's
membership "from another's accepted offer" (also a taken offer id) and PX5's plain `project_id` update (also refused by
0003's closing rules). Each now accepts either rule's refusal and adds a labelled step with the other rule dropped, so
that the intended rule is shown to refuse alone. The suite passes in both orders.

Required before any project-role endpoint (the earlier lists still apply):
- an authorized read of project grants and outstanding project codes (with ids and the project-role revision), each with
  its own policy: revocation, renunciation and cancellation need exact ids;
- the endpoint-readiness review of the kind operations against the strict-field rule (they still ignore unknown fields);
- endpoint throttling of issuance and redemption (O14), primary-database reads for every guard;
- platform verification P1 and P2, including `ALTER TABLE ... ADD COLUMN ... REFERENCES ... CHECK` on STRICT
  `coord_codes`, `DROP TRIGGER` and re-creation in a migration, triggers reading views, and deployed D1 trigger
  behaviour: each rule refusing on its own whatever the firing order (COORD §15); P5;
- deferred endpoint-readiness hardening: an expected revision for kind role-code issuance (`issueRoleCode` binds none,
  COORD §10.1); not retrofitted in 008E.1b;
- the restore review, extended to project grants and codes (a restore can bring back a revoked grant or a voided code);
- the operator runbook (O10).

Kept for 008E.2 and 008E.3: a project role is authority, not independence. Review eligibility, the exclusion of owners,
contributors and (by domain) members, historical contributions, conflicts of interest and the re-check at the decision
(D-E10) are decided there; nothing here treats leaving a project, or not being a member, as independence.

## Scientific subjects and versions (008E.2)

The subject-independent scientific record: subjects, immutable versions, their canonical content and digest, contributor
attribution and declared external artifacts. Migration 0007 (schema version 7), two modules, `coord-content.js` and
`coord-subjects.js`, and narrow changes to `coord-store.js` (one exemption), `coord-domains.js` (three scientific choices),
`coord-op.js` (event fields), `coord-ids.js` (`o_`, `v_`) and `config.js` (the contributor limit). No route, endpoint,
binding, secret value or production domain; no review, consent, decision, publication, outbox, artifact fetch or Drive
access. Each input is exactly the fields shown (`coord-fields.js`).

**Policies.** Approved in 008E Phase A (D-E5 to D-E9, 2026-12-13); the narrow decisions of 2026-12-15 are marked, and
the whole stage was approved at its final review the same day.
- A subject is a permanent record in one project, of that project's kind for ever. It is never a task, ticket or claim,
  and the kernel gives it no domain meaning. It has no type (decided 2026-12-15; a later migration adds one with the
  first domain that needs it).
- A version is immutable. A correction is a new version; nothing is updated, deleted, branched or merged. History is
  linear, and the head is the highest number, derived and never stored.
- Record identity is random and relay-minted; content identity is the relay's digest. Equal content never makes two
  records one.
- The relay computes the digest from the text it stores. No request carries a digest, and no client computes an
  authoritative one before Python canon-v1 parity (D-E7).
- Content is stored inline, at most 16 KiB of UTF-8, through one narrow storage exemption.
- Authorship comes from participation, never from a role. The kind's domain chooses the project's owner, its live
  members, or both (decided 2026-12-15). There is no entry for every identity of the kind; that waits for a domain review.
- Contributors are fixed per version: the creator, and up to 20 attributed current participants (decided 2026-12-15).
  Attribution is not consent, approval, authentication or endorsement.
- External artifact references are declarations. A version that declares any cannot be accepted before 008F's
  verification exists.
- A successor identical to its parent is `no_change`; a contributor-only correction is allowed (decided 2026-12-15).
- No per-project or per-identity version quota in this local milestone (approved at the final review). Version quotas
  and storage-abuse prevention are endpoint-readiness requirements (below).

**Operations** (`coord-subjects.js`). Each is one protected change in the kind's scope, so the runner checks the exact
schema, the registered kind, and the caller's current credential, active and unrestricted there.

| Operation | Input (exactly) | Refusals, in order | Answer | Statements |
|---|---|---|---|---|
| `createSubject(binding, domains, cred, input)` | `{kind, project_id, content, contributors, nonce}` | before the store: `bad_request`, `kind_unsupported`, `contributor_limit`, `content_too_large`, `content_invalid`, `artifact_invalid`, `artifacts_unsupported`, `contributor_ineligible` (a domain that attributes nobody); then the runner's; then `project_not_found`, `not_permitted` (also on a replay), `contributor_ineligible`, `id_collision` | `{ok, replay, kind, project_id, subject_id, version_id, digest}` | 11: guard, diagnosis, subject, version, content, contributors (each with its count assertion), post-conditions |
| `createVersion(binding, domains, cred, input)` | `{kind, project_id, subject_id, parent, content, contributors, nonce}` | as above before the store; then the runner's; then `project_not_found`, `not_permitted` (also on a replay), `subject_not_found`, `version_not_found`, `state_changed`, `contributor_ineligible`, `no_change`, `id_collision` | as above | 9: guard, diagnosis, version, content, contributors, post-conditions |

- `content` is the document's canonical canon-v1 text, a string.
- `contributors` is the list of identities the version attributes besides its creator: distinct research ids, ascending,
  in a plain array. That is the one spelling accepted; anything else is `bad_request`.
- `parent` is the exact version the new one follows.
- `not_permitted` comes before `subject_not_found`, so a caller who may not author learns nothing about subjects.
- A refusal changes nothing and writes no event. Store failure, a lost response or an aborted batch is `outcome_unknown`:
  send the identical request again, never with a new nonce.

**Migration 0007.** It asserts the store is exactly at version 6 and registers `subject_create` and `version_create`. It
adds the event columns `subject_id` (`o_`), `version_id` (`v_`) and `digest` (`sha256:` and 64 hex digits). Each subject
and each version has exactly one creating event, protected by unique indexes and a rule that refuses a taken key before
conflict resolution (otherwise a REPLACE would delete the earlier event). A shape rule ties the three columns to the two
actions, a research-id actor and a kind, with no identity subject, role, code, grant or commitment.

One earlier rule is replaced: 0006's `coord_events_project_shape`, keeping every condition and adding the two actions to
those that name a project. SX1 shows the text differs by exactly that; SX3 shows a version-6 and a version-7 store agree
on every earlier project action.

| Table (STRICT) | Content | Rules |
|---|---|---|
| `coord_subjects` | `id` (`o_`), `project_id`, `created_by`, `created_at`, `create_event` | from its own `subject_create`, which names it, its project and that project's kind, its creator and time; a taken id or event refused before conflict resolution; never updated or deleted |
| `coord_versions` | `id` (`v_`), `subject_id`, `n`, `parent`, `digest`, `contributors` (1–21), `artifacts` (≥ 0), `created_by`, `created_at`, `create_event`; UNIQUE (subject, n), UNIQUE parent; parent NULL exactly for n = 1 | from its creating event, which names it, its subject, the subject's project and kind, its digest, creator and time: version 1 from the subject's own `subject_create`, a later one from `version_create`; lineage: version n > 1 names the exact version n − 1 of the same subject; the creator is the project's owner or a live member; a taken id, event, number or parent refused before conflict resolution; never updated or deleted |
| `coord_version_content` | `version_id` (key), `body`, `create_event` | written once by its version's own creating event; a JSON object of 2 to 16,384 UTF-8 bytes (CHECK); the version's `artifacts` equals the number of references its body declares; never updated or deleted |
| `coord_version_contributors` | (`version_id`, `rid`) key, `source` (`creator` or `attributed`), `create_event` | written by its version's own creating event; `creator` exactly for the version's creator; never more rows than the version declares (so the complete set never grows); an attributed identity is the project's owner or a live member, active and unrestricted in the kind; a duplicate refused before conflict resolution; never updated or deleted |

No review, consent, decision, outbox, task or type table. 0001 to 0006 are byte-identical (SX1 pins their hashes).

**Content and its digest** (`coord-content.js`, the one module besides `canon.js` that names canon-v1).
- The content is read strictly with canon.js `strictLoads`: A1 (well-formed, no BOM, byte for byte the canonical form),
  A2 (JSON values only, safe numbers, no lone surrogate, no duplicate key) and A3 (depth 32). It is never repaired, and
  there is no second normalization.
- The top level is an object, and the document is at most 16,384 UTF-8 bytes, counted before it is parsed.
- The digest is canon.js `sha256` of the parsed document, whose canonical text is exactly the stored text: `sha256:`
  and the lowercase hex SHA-256 of the stored UTF-8 bytes. The historical vectors are unchanged (G1, CT1), and each
  accepting object vector's recorded digest is the version digest of its text.
- The fingerprint carries the digest, never the content.

**Content and digest integrity (final review, 2026-12-15).** One validated text, a JavaScript string that cannot change,
is the source of everything the operation writes about the content:
- the strict canon-v1 read;
- the UTF-8 size;
- the digest;
- the store's content value;
- the text cut into ordinary bound pieces of at most 1,024 bytes, split between code points.

Before commit, the post-condition requires the stored body to equal the pieces joined, byte for byte. A defective or
substituted content effect therefore aborts the batch:
- another valid body, even of the same length and artifact count;
- the parent's body;
- content written twice, for another version, or with another event;
- no content at all.

Every table is left as it was (SV16). This needs no second large value, no change to the exemption and no SQL hash
function, and statement counts are unchanged (11 and 9).

Trusted boundary: the relay alone computes the SHA-256, from that text (canon.js), and the database verifies no
cryptographic hash. What the database guarantees is structural: the content row exists once, belongs to its version and
that version's creating event, is a JSON object within 16,384 bytes, and declares the artifact count the version records.
SV16 recomputes canon-v1's SHA-256 and Node's own SHA-256 from the stored body; both equal the version's and its event's
digest, including for a 16,384-byte multibyte document with an artifact reference.

**The storage exemption** (`coord-store.js`). Every plain bound string keeps the 1,024-byte limit, under any name.
`contentValue(text)` makes an opaque, frozen value of 1 to 16,384 UTF-8 bytes of well-formed text, and `stmt()` binds
such a value only:
- as `@content`;
- in a statement of exactly the form `INSERT INTO coord_version_content (`;
- binding the value's text.

Any other name, statement, table, copy or look-alike is `bad_statement`. `coord-content.js` is the only caller, after
validating the document (CT7 pins it). The 100-name, 100,000-byte SQL and 16-statement limits are unchanged, and the
content travels as a bound value, never in SQL text. The contributor list is one bound value within the 1 KiB limit
(20 ids are 741 bytes).

**canon-v1 isolation (G6, narrowed).** Only `canon.js` and `coord-content.js` contain the text "canon". Only
`coord-content.js` imports `canon.js`, and only `coord-subjects.js` imports `coord-content.js`. None of the three is on
the route graph, and no worker module uses a dynamic import. WIRE, credentials, request fingerprints, codes, the store,
the runner and every other operation keep their original isolation, and the WIRE-distinction assertions are unchanged.

**Contributors and provenance.**

| Fact | Where | Meaning |
|---|---|---|
| authenticated creation | `coord_versions.created_by` = the event's actor; a `creator` contributor row | the identity whose current credential created the version |
| claimed attribution | `attributed` contributor rows | the creator's claim, fixed with the version: no event, record or status of the named identity changes, and it says nothing of its approval or consent |
| independently verified contribution | none | not provided; a later stage would add it as its own record |
| exact-version consent | none | 008E.3 |
| provenance of the content (sources, tools, derivations) | inside the content document | domain schema, covered by the digest; the kernel does not interpret it |

- An attributed identity must be, when the version is created, the project's owner or a live member, active and
  unrestricted in the kind, and not the creator. A domain choosing `attribution: 'none'` attributes nobody.
- A creator therefore cannot attach arbitrary identities, reviewers included, to make them ineligible as reviewers.
- People without a research identity are credited inside the content, never as stand-in identities.
- The set is complete at creation and never changes: departure, removal, suspension, restriction and revocation leave
  every earlier attribution as recorded (SV13).

**Contributor-set integrity and sealing (final review, 2026-12-15).** Before commit, the post-conditions require exactly
the intended set:
- the version's declared count equals the list plus the creator, and so does the number of rows;
- the creator's row is present, as `creator`;
- every listed identity is present, as `attributed`.

With rows unique per identity, that is the whole set and nobody else. 0007's rules add that the `creator` source belongs
to the version's creator alone and that every row names the version's own creating event. A count alone is not
accepted: a defective effect that replaces an intended identity with another eligible participant, keeping the count,
aborts (SV17).

After commit the set is sealed by 0007's declared-count rule: even the version's own historical event adds nobody, in any
insertion form, and nothing is replaced, updated or deleted. SV17 also shows, in a labelled, rolled-back step, that
without that one rule the historical event would admit another participant: the rule is the seal, and no other stands
in for it.

**Historical scientific participation** (for 008E.3; nothing here decides eligibility).

| Standing | Read from |
|---|---|
| project owner | `coord_projects.owner` |
| current member, former member | `coord_memberships` (`ended_at`) |
| creator of the version | `coord_versions.created_by` |
| attributed contributor | `coord_version_contributors`, source `attributed` |
| contributor to an earlier version | contributor rows of the same subject's versions with a lower number |
| kind-wide review authority, project-scoped review authority | `coord_project_authority`, by `source` |

Every standing is told apart, and one identity may hold several (SV14). Independence and quorum count distinct research
identities, never rows or grants.

**External artifact references.** A domain choosing `artifacts: 'referenced'` lets a version's content carry, at its top
level, `artifacts`: a non-empty list of references, each exactly `{name, locator, bytes_sha256, bytes, media_type}`.
- `name`: 1 to 64 of `[a-z0-9._-]`, unique in the list.
- `locator`: printable ASCII, no space, at most 512 bytes; opaque. A locator is an unverified reference, never an
  instruction to fetch, open or trust a resource. Trusted locator handling, access control and snapshot verification
  are 008F.
- `bytes_sha256`: bare lowercase hex, never `sha256:`-prefixed.
- `bytes`: a safe non-negative integer.
- `media_type`: lowercase type/subtype without parameters.

A malformed list is `artifact_invalid`; references where the domain allows none are `artifacts_unsupported`.

| Concept | Here |
|---|---|
| the reference (locator) and its declared expected raw digest | in the content, covered by the version's digest |
| the version referencing it | the version, which records how many references it declares |
| an independently verified digest, an immutable snapshot, verified availability | none: no field can say so, and the relay fetches, freezes and verifies nothing (CT5) |

008E.3 must refuse acceptance of any version with `artifacts > 0` until 008F's verification records exist (D-E9).

**Lineage and expected state.**
- A version names its exact `parent`, compared with the subject's head inside the transaction. Of two competing
  successors, one applies and the other is `state_changed`; so is a stale one, and so is one whose competitor commits
  between its checks and its batch (SV7).
- With the guard's head check removed, the uniqueness of (subject, number) and of parent aborts the second successor on
  its own.
- Numbers, not times, order versions: same-second versions are ordered by `n`.
- `no_change` (approved at the final review): an immediate successor with its parent's digest and the parent's whole
  contributor set, the same creator and the same attributed identities, is refused. Each of these applies:
  - the same content with another valid contributor set, including the same identities with creator and attributed
    exchanged, or another identity at the same count;
  - changed content;
  - a return to an older version's content.
  The comparison uses the parent's recorded rows, which are its exact set (above), never a count alone (SV8).
- Content digests are not record identifiers: other subjects may hold identical content, and there is no global digest
  uniqueness.
- Equal content in another version or subject keeps its own ids.

**Replays.**
- The identical request after a commit is answered from its event, naming its own subject and version. Even after later
  versions moved the head, it creates nothing and moves nothing.
- A replay needs the runner's checks and the author menu now: a member who left, or a restricted owner, is refused, and
  that refusal says nothing about whether the original committed.
- The same nonce with other content, contributors, parent or project is `request_reused`.

**Static domain registry** (`coord-domains.js`). `defineDomain` now requires three more fixed choices, with no callback,
SQL or other field:
- `author`: a non-empty menu of `owner` and `member`;
- `attribution`: `participants` or `none`;
- `artifacts`: `referenced` or `none`.

A communal domain cannot name `owner`. Synthetic domains only; nothing registers a production kind.

**Decisions taken in this task, approved at the final review (2026-12-15)** (beyond the four decided before
implementation).
- No client digest field. A request with one is `bad_request`.
- The content's top level is an object, so `artifacts` can be a reserved top-level key.
- The reference shape and its field formats above. A list is never empty, so "no references" has one spelling: no key.
- `contributor_limit` is its own refusal, before the store.
- The version records the number of references, checked by the database against the body.
- Content and contributor rows name their creating event.
- The exemption is bound to the exact statement form.
- `not_permitted` precedes `subject_not_found`.
- `contributor_ineligible` is one code for every reason (unknown, inactive, restricted, not a participant, the creator
  itself).

**Evidence.** node:sqlite and Node's WebCrypto, one call at a time: `test/coord-content.test.js` CT1–CT8,
`test/coord-subjects.test.js` SV1–SV17 and `test/coord-subject-rules.test.js` SX1–SX8, with helpers in
`test/coord-synthetic.js`. Competing requests are interleaved sequentially; nothing ran on workerd or deployed D1.

States written outside the operations are labelled:
- raw SQL standing in for a defective statement or a bypassed guard (SV7, SV12, SX3–SX8);
- an operation's SQL rewritten to drop a guard check or mis-write an effect (SV7, SV12);
- the event uniqueness rule and its index dropped in a savepoint, to show the version rule refuses alone (SX6);
- the declared-count rule dropped in a rolled-back savepoint, to show it is what seals the contributor set (SV17).

Each raw refusal breaks one rule and names it, beside a positive control. Where two independent checks necessarily refuse
the same row, the test accepts either.

The existing suites changed only where they pin the schema, the migration list, the action count, an event's fields or a
domain's fields:
- event fixtures gained `subject_id`, `version_id` and `digest`, all null;
- "a newer schema" fixtures moved from 7 to 8 (C4, C5, C12, I2 and the coord-schema inserts);
- the exact latest-migration pin moved from PX1 to SX1;
- K1 and R13 count the two new actions;
- C10 lists the four new tables, and C11 the new modules;
- G6 is narrowed;
- the DM tests and the synthetic domains declare the three new choices.

**Trigger order.** The suite also passes with every trigger re-created in reverse order (a scratch experiment). It found
four SX assertions (one in SX4, three in SX6) on rows that a second rule also refused, and each now uses a row that
breaks only the rule it names. SX3 compares acceptance, not messages, between versions 6 and 7.

Required before any subject or version endpoint (the earlier lists still apply):
- authorized reads of subjects, version heads, versions, their content and contributors, each with its own policy; a
  client needs the head's exact id to build a successor;
- version quotas and storage-abuse prevention: endpoint throttling of subject and version creation, a per-project or
  per-identity version quota if review requires one, and request body caps sized for 16 KiB of content (O14); the
  operations have none locally (approved at the final review);
- platform verification P1, P2 and P3 (COORD §15), including:
  - a 16 KiB bound value;
  - JSON functions in CHECK constraints and triggers;
  - `json_each` in guards, effects and post-conditions;
  - the `changes` of the multi-row contributor insert;
  - `DROP TRIGGER` and re-creation in a migration;
  - order-independent rules;
- P5; canon-v1 on workerd; Python canon-v1 parity before any client computes a digest (D-E7);
- the retention and deletion policy for stored scientific content (O13), and the restore review extended to subjects,
  versions, content and contributors;
- the operator runbook (O10).

Kept for 008E.3 (none implemented here):
- exact-version independent reviews, exact-version consent and exact-version scientific decisions;
- the version's creator and every attributed contributor excluded from its independent review and decision, and the
  owner under the approved policy;
- the domain's current- and former-member conflict rules, and historical contributor conflict checks (contributors to
  earlier versions; leaving a project is not independence);
- distinct research identities counted, never rows or grants;
- reviewer eligibility re-checked at the decision (D-E10); reviewer and decider separate;
- one final scientific adjudication per version (D-E12);
- consent withdrawal distinct from the historical consent (D-E11), and historical approval distinct from current
  publication eligibility;
- acceptance of any version that declares external artifacts refused until 008F's verification exists (D-E9).

## Independent reviews, exact-version consent and scientific decisions (008E.3)

The subject-independent scientific adjudication: independent reviews of an exact version, exact-version consent and its
withdrawal, and the one final scientific decision on a version. Migration 0008 (schema version 8), four modules,
`coord-eligibility.js`, `coord-reviews.js`, `coord-consent.js` and `coord-decisions.js`, and narrow changes to
`coord-domains.js` (four scientific choices), `coord-op.js` (event fields), `coord-ids.js` (`w_`, `n_`, `k_`) and
`config.js` (decision reasons and the review capacity). No route, endpoint, binding, secret value or production domain; no publication,
retraction, external withdrawal effect, artifact fetch or verification, outbox, Drive access, task, claim or
leaderboard. Each input is exactly the fields shown (`coord-fields.js`).

**Policies.** Approved in 008E Phase A (D-E9 to D-E12, 2026-12-13); the narrow decisions taken before implementation on
2026-12-16 are marked.
- Every review, consent and decision names one exact immutable version. Only the undecided head of a subject takes a
  review record, a consent or a decision (Phase A). A consent is withdrawn at any later time.
- Approval is never inferred from membership, ownership, attribution, authorship, the submission of a version, an
  artifact's availability or a role alone. Scientific authority and independence are separate requirements.
- A reviewer needs an effective reviewer or steward grant covering the project, from either source: a kind grant over
  every project of its kind, or a project grant (COORD §14). A decider needs an effective steward grant covering it.
- Kernel exclusions, in every kind: neither the project's owner nor any contributor (creator or attributed) of any
  version of the subject reviews or decides it. The subject-wide part was decided 2026-12-16. A domain adds live
  members, former members or both (decided 2026-12-16); departure is never independence unless the domain says so.
- A review counts towards a decision only while the exact grant it was made under is effective (decided 2026-12-16).
  Another grant of the same identity never stands in for it; a reviewer re-appointed must supersede its review under the
  new grant.
- Recommendations are `ok`, `revise` and `reject`; only `ok` qualifies, and a negative review vetoes nothing (decided
  2026-12-16). Withdrawing a review is final for that version (decided 2026-12-16).
- At most 25 current reviews per version, of any recommendation (`COORD.limits.reviews`; decided at the final review,
  2026-12-16): a first review beyond them is `review_limit`, in the guard and in 0008's rule. Supersession and
  withdrawal are never limited, and a withdrawal frees its place.
- Consent: only an identity whose consent the domain requires gives it, for itself (the owner and/or the version's
  contributors, decided 2026-12-16), for one purpose (`publication`), under one agreement-text version the domain
  accepts. It is required for acceptance only. A consent is never given after a decision (decided 2026-12-16).
- Restriction and suspension (decided 2026-12-16): D7 is kept. A restricted or suspended consenter cannot withdraw until
  that ends, and meanwhile its consent counts at no decision. There is no authentication exception.
- One final decision per version: `accept`, `revise` or `reject`; revise and reject carry a reason from
  `COORD.reasons.decision` (`scope`, `methods`, `evidence`, `presentation`, `integrity`, `other`; decided 2026-12-16).
- Acceptance: at least the domain's number (1 to 5) of distinct identities, other than the decider, with a qualifying
  review; every required consent; and a version that declares no external artifact (D-E9). The two-person rule holds in
  every kind.

**Operations.** Each is one protected change in the kind's scope, so the runner checks the exact schema, the registered
kind, and the caller's current credential, active and unrestricted there. A kind with no domain is `kind_unsupported`
before anything is sent.

| Operation | Input (exactly) | Refusals after the runner's, in order | Answer | Statements |
|---|---|---|---|---|
| `reviewVersion` (`coord-reviews.js`) | `{kind, project_id, version_id, digest, verdict, grant_id, nonce}` | `not_reviewer` (also on a replay), `project_not_found`, `version_not_found`, `not_independent`, `already_decided`, `version_superseded`, `digest_mismatch`, `review_exists`, `review_limit`, `id_collision` | `{ok, replay, kind, project_id, version_id, review_id}` | 5 |
| `supersedeReview` | `{kind, project_id, review_id, digest, verdict, grant_id, nonce}` (`review_id`: the current review replaced) | `not_reviewer` (also on a replay), `project_not_found`, `review_not_found`, `not_independent`, `already_decided`, `version_superseded`, `digest_mismatch`, `no_change`, `id_collision` | as above, with the new record's id | 5 |
| `withdrawReview` | `{kind, project_id, review_id, nonce}` | `project_not_found`, `review_not_found`, `already_decided`, `version_superseded`, `id_collision` | as above, with the withdrawal record's id | 5 |
| `grantConsent` (`coord-consent.js`) | `{kind, project_id, version_id, digest, purpose, agreement, rev, nonce}` | before the store: `purpose_unsupported`, `consent_unsupported`, `agreement_unsupported`; then `project_not_found`, `version_not_found`, `not_permitted` (also on a replay), `already_decided`, `version_superseded`, `digest_mismatch`, `state_changed`, `consent_exists`, `id_collision` | `{ok, replay, kind, project_id, version_id, consent_id}` | 5 |
| `withdrawConsent` | `{kind, project_id, consent_id, nonce}` | `project_not_found`, `consent_not_found` | as above | 5 |
| `decideVersion` (`coord-decisions.js`) | `{kind, project_id, version_id, outcome, reason, grant_id, rev, reviews, consents, nonce}` | before the store: `reason_unsupported`; then `not_steward` (also on a replay), `project_not_found`, `version_not_found`, `not_independent`, `already_decided`, `version_superseded`, `artifacts_unverified`, `state_changed` (revision, then evidence), `reviews_insufficient`, `consent_missing`, `id_collision` | `{ok, replay, kind, project_id, version_id, decision_id, outcome}` | 7: guard, diagnosis, evidence, decision (each with its count assertion), post-conditions |

- `digest` echoes the version's relay digest (Phase A §8.1); no client computes one.
- `grant_id` names the caller's own grant: its authority is that exact grant. `not_reviewer` and `not_steward` come
  before `project_not_found`, so a caller without authority learns nothing about projects (as 008E.1b).
- `reason` is `''` for accept and a reason code otherwise. `reviews` and `consents` are strictly ascending ids, at most
  25 each (one bound value of at most 1 KiB), and both `[]` unless accepting. Every set an acceptance must name fits:
  at most 25 current reviews per version, and at most 22 required consents (21 contributors and an owner who is none of
  them).
- A refusal changes nothing and writes no event. A store failure, a lost response or an aborted batch is
  `outcome_unknown`: send the identical request again, never with a new nonce.

**Migration 0008.**
- It asserts the store is exactly at version 7 and registers the six actions `review`, `review_supersede`,
  `review_withdraw`, `consent_grant`, `consent_withdraw` and `decide`.
- It adds the event columns `review_id` (`w_`), `consent_id` (`n_`) and `decision_id` (`k_`). Each review record,
  consent, consent withdrawal and decision has exactly one event, and each version at most one `decide` event: unique
  indexes, plus a rule that refuses a taken key before conflict resolution.
- 0007's two shape rules are replaced with every earlier condition kept (DX1 shows the project rule differs by the six
  actions alone; DX3 shows versions 7 and 8 agree on every earlier project and scientific action). The scientific shape
  rule binds each new column to its actions. Every new event is by a research identity in a kind and names its project
  and version. Reviews, supersessions and consent grants carry the version's digest; reviews, supersessions and
  decisions carry their grant and its role (a decision's is `steward`); withdrawals carry neither.

| Table (STRICT) | Content | Rules |
|---|---|---|
| `coord_reviews` | `id` (`w_`), `version_id`, `reviewer`, `verdict` (`ok`/`revise`/`reject`, NULL for a withdrawal), `grant_id`, `role`, `supersedes` (UNIQUE), `created_at`, `create_event` | from its own event, matching action, version, project, kind, reviewer, grant, role, time and digest; one first record per (version, reviewer); a supersession or withdrawal follows a review (never a withdrawal) of the same version by the same reviewer; only the undecided head; at most 25 current reviews per version (a first review beyond them refused); a review or supersession under the exact grant it records, effective and covering the project; its reviewer neither the owner nor a contributor of the subject; never updated or deleted |
| `coord_consents` | `id` (`n_`), `version_id`, `rid`, `purpose`, `agreement` (`<name>/<n>`), `granted_at`, `grant_event`, `withdrawn_at`, `withdraw_event` | live when given, from its own `consent_grant` (the consenter is the event's actor); one live per (version, rid, purpose); only the undecided head; the consenter the project's owner or a contributor of the version, active and unrestricted; only the withdrawal fields change, once, by the consenter's own `consent_withdraw` naming this consent; never deleted |
| `coord_decision_evidence` | `decide_event`, `review_id` or `consent_id` (exactly one) | written only by a `decide` event before its decision exists, so the decision seals it; a review counted is current, `ok`, of the decision's version, by another identity than the decider, independent, and still authorized through its own grant; a consent counted is live, of the version, by a participant active and unrestricted; never updated or deleted |
| `coord_decisions` | `id` (`k_`), `version_id` (UNIQUE), `decider`, `grant_id`, `outcome`, `reason`, `rev`, `reviews`, `consents`, `decided_at`, `decide_event` | from its own `decide` event; only the head; the decider's exact effective steward grant covering the project; the decider independent; `rev` the version's moderation revision now; the counts equal its own evidence rows, reviews by as many distinct reviewers; accept needs `reviews >= 1` and no reason, revise and reject a reason and no evidence (CHECKs); an artifact-bearing version is never accepted; never updated or deleted |

The view `coord_current_reviews` is each chain's last record when that is not a withdrawal. 0001 to 0007 are
byte-identical (DX1 pins their hashes). No publication, outbox, task or verification table.

**Authorization and independence.**

| Identity | Review | Consent | Decide |
|---|---|---|---|
| project owner | never (kernel), whatever its grants | when the domain requires the owner's | never (kernel) |
| creator or attributed contributor of any version of the subject | never (kernel) | when the domain requires the version's contributors (that version's only) | never (kernel) |
| live member, former member | unless the domain's conflicts exclude it | no | unless the domain's conflicts exclude it |
| kind or project reviewer, independent | through its grant | no | no |
| kind or project steward, independent | through its grant | no | through its grant; its own review never counts |
| restricted in the kind, suspended, revoked | no; its reviews do not count meanwhile (for ever once revoked) | no; its consents do not count meanwhile | no |
| operator, bootstrap secret, enrollment | no (runner and shape rule) | no | no |

**Review lifecycle.** A first review starts the reviewer's chain on the version. A supersession names the reviewer's
current review by its exact id and adds a new record; a withdrawal does the same with no recommendation and ends the
chain. Nothing is overwritten. A stale supersession or withdrawal, naming a record that is no longer current, is
`review_not_found`, and a first review after any record is `review_exists`. One identity has one chain per version,
however many grants it holds (WR5).

**Exact-version consent and withdrawal.** A consent names one version record; equal content in another version is
another record needing its own consent (CS4). A grant binds the consent revision of (version, caller): that identity's
consents and withdrawals there, a count that only rises. An unresolved grant never re-consents after a withdrawal
(`state_changed`), and a live consent makes it `consent_exists`. A withdrawal names the exact consent and never ends a
later one (CS5). Whether a consent counts is decided at the decision. A recorded consent stays visible, together with
whether it still counts.

**Decisions, evidence and expected state.** The request binds the version's moderation revision `rev`: its review
records, consents and consent withdrawals, a count that only rises and is never a time. It also binds, for an
acceptance, the exact evidence: the ids of the qualifying reviews and of the counted consents. Inside the transaction
the guard requires:
- the revision unchanged;
- each list equal to the qualifying or counted set now.

So none of these can turn an unresolved request into a decision on evidence its decider did not intend:
- a new, superseded or withdrawn review, including in the same second;
- a new, withdrawn or replaced consent;
- a reviewer's lost grant, restriction, suspension, revocation or new conflict;
- a consenter's lost standing;
- an agreement text the domain stopped accepting;
- a competing decision or a later version.

Each makes the request `state_changed`, `already_decided` or `version_superseded` (DC8, DC9). The decision then writes
exactly the named evidence and its own row in one batch; 0008's rules recheck every evidence row and seal the set. A
committed decision is acknowledged from its event while its grant still makes the caller a steward of the project. The
revision, the evidence and the consents it consumed are never replay checks, and a replay writes nothing (DC10, DC13).

**Historical decisions and current eligibility.** A decision is historical and immutable. A later consent withdrawal, a
reviewer's lost authority or a new version never changes it or its evidence (DC10). It is not a permission to publish
or distribute, and nothing here records publication. Current publication eligibility, which must respect current
consent, is 008F's.

**External artifacts (D-E9).** Accepting a version that declares any external artifact reference is
`artifacts_unverified`, in the guard and in 0008's rule. Revise and reject remain (DC11). No locator is fetched, and no
field can claim a verification.

**Static domain registry** (`coord-domains.js`). `defineDomain` now requires four more fixed choices, with no callback,
SQL or other field:
- `reviews`: an integer from 1 to 5;
- `conflicts`: a list, possibly empty, of `members` and `former_members`;
- `consent`: a list, possibly empty, of `owner` and `contributors`;
- `agreements`: 1 to 4 distinct `<name>/<n>` texts when consent names anyone, none otherwise. Removing a text makes its
  consents stop counting: that is how a domain makes a wording change need new consent (D-E11).

A communal domain cannot require the owner's consent. The kernel's exclusions, its minimum of one review and its consent
rules hold whatever is chosen. Synthetic domains only.

**Decisions taken in this task** (for the final review; the eight decided before implementation are marked above).
- The decision binds the exact evidence lists as well as the revision (the task's preferred exact-state mechanism);
  revise and reject carry none.
- A consent grant binds the consent revision of (version, caller).
- Reviews and consents echo the version's digest (Phase A §8.1).
- Authority comes before `project_not_found`.
- A review records its grant's role. A withdrawal needs no grant, only the reviewer's own current review on an open
  version.
- Reviews are frozen at the decision: none is added, superseded or withdrawn after it, and none after a later version.
- `no_change` for a supersession with the same recommendation under the same grant.
- `consent_unsupported`, `agreement_unsupported` and `purpose_unsupported` are refusals before the store.
- The consent purpose is a one-value vocabulary, `publication`, recorded on each consent.
- The evidence lists hold at most 25 ids each.
- One evidence table for reviews and consents keeps the decision at 7 statements.

**Final review (2026-12-16).** Every choice above and the eight earlier decisions were approved, with these findings and
one correction. The record is kept outside this repository (`plsi-investigations`, decision record §12).
- *Evidence capacity (correction, decided 2026-12-16).* Before it, a version with 26 qualifying `ok` reviews could not
  be accepted: naming all 26 was `bad_request` (the list holds 25), naming any 25 `state_changed`. Revise and reject
  still worked, and acceptance came back only if a reviewer withdrew or lost eligibility. Now a version has at most 25
  current reviews, of any recommendation, so the qualifying set always fits; the exact-set binding is unchanged and
  nothing is truncated or selected. Consents need no cap (at most 22 required identities). Statements unchanged (5, 7).
- *Current eligibility versus the historical record.* Qualification is decided at the decision from current state. A
  review stops counting while its reviewer is restricted in the kind, suspended or (where only live members conflict) a
  live member, and counts again once that ends: restriction and suspension end no grant, so the exact grant is
  effective again. An unresolved request naming exactly that evidence, at an unchanged revision, is then decided
  (DC18–DC20); there is no global eligibility revision. Consents alike. An ended grant (revoked or renounced), a
  revoked identity, joining where former members conflict, and an agreement text the domain no longer accepts end it
  for good. Any change in the qualifying or counted set, including one at the same count and revision, is
  `state_changed`.
- *Exact authorizing grant.* A review made under an ended grant never counts again, whatever grant the reviewer holds or
  receives; a new assessment under the new grant is a new record and moves the revision (DC5, DC18).
- *Historical contributor independence* (contributors of any version of the subject never review or decide it) is a
  conservative initial policy for the shared kernel; long-lived communal records may need it reviewed in the
  Geroprotectors domain design. Unchanged here.
- *Supporting evidence versus the moderation history.* The evidence holds only what the decision counted: the
  qualifying `ok` reviews and the counted consents. Negative, superseded, withdrawn and non-qualifying reviews are not
  evidence, are never copied into it and stay unchanged in `coord_reviews`. No review record follows a decision, so the
  version's review records and current reviews are exactly those beside which it was decided; its `rev` gives how many
  consent withdrawals preceded it (DC21). Limitation: events carry second-granular times and no sequence, so two or more
  same-second withdrawals of consents the decision did not count cannot each be placed before or after it; the counted
  evidence and the review history are unaffected.
- *Frozen reviews.* No supersession or withdrawal after a decision or once a later version exists (WR6, WR7, WR13).
  Later scientific criticism or retraction of an adjudicated version needs its own approved lifecycle; none exists.
- *Consent withdrawal.* D7 kept for this local milestone: no withdrawal while restricted or suspended, and no
  authentication bypass. Whether withdrawal must be possible during a restriction or suspension must be resolved before
  production publication (008F). Whether an accepted version may receive a replacement consent after a withdrawal is
  also 008F's; consent is given only to the undecided head until then.
- *Historical decisions versus publication.* A decision stays as decided after any later withdrawal; current
  publication eligibility is 008F's. An artifact-bearing version stays unacceptable until 008F verification exists.

**Evidence.** node:sqlite and Node's WebCrypto, one call at a time, with helpers in `test/coord-synthetic.js`:
- `test/coord-reviews.test.js` WR1–WR14 (WR13 withdrawal standing and the frozen chain, WR14 capacity: final review);
- `test/coord-consent.test.js` CS1–CS11;
- `test/coord-decisions.test.js` DC1–DC22 (DC18–DC20 unresolved requests across eligibility changes, DC21 the
  moderation history, DC22 evidence capacity: final review);
- `test/coord-science-rules.test.js` DX1–DX9 (DX9 the capacity rule: final review).

Competing requests are interleaved sequentially; nothing ran on workerd or deployed D1. States written outside the
operations are labelled:
- raw SQL standing in for a defective statement or a bypassed guard (DX3–DX8), and one raw consent by a contributor
  the domain does not require, which no operation writes (DC16);
- an operation's SQL rewritten to mis-write an effect, or to drop guard checks (WR11, CS10, DC16). A check is dropped
  by the guard's structure, its top-level conditions (`withoutCheck`, `test/coord-synthetic.js`), never by matching
  the check's own text, so a mutant of that text cannot change what the test exercises;
- rules dropped in rolled-back savepoints, to show another rule refusing alone (DX5, DX6, DX8, DX9);
- a domain registry with another choice for a synthetic kind (DC7, DC20, DC22), standing for a later deployment.

Each raw refusal breaks one rule and names it, beside a positive control. Where a row necessarily breaks two rules, the
test accepts either message and shows the intended rule alone. The suite also passes with every trigger re-created in
reverse order (a scratch experiment).

The existing suites changed only where they pin the schema, the migration list, the action count, an event's fields or a
domain's fields:
- event fixtures gained `review_id`, `consent_id` and `decision_id`, all null;
- "a newer schema" fixtures moved from 8 to 9 (C4, C5, C12, I2 and the coord-schema inserts);
- the exact latest-migration pin moved from SX1 to DX1;
- K1 and R13 count the six new actions;
- C10 lists the four new tables, and C11 the new modules;
- the DM tests, the synthetic domains and PR10's extra domain declare the four new choices, and DM5 runs every new
  operation against a missing domain;
- BZ1 and RZ2 list 0008.

Required before any review, consent or decision endpoint (the earlier lists still apply):
- authorized reads of reviews (chains and current), consents with whether each still counts, the moderation revision,
  the consent revision, the qualifying and counted evidence sets, and decisions with their evidence, each with its own
  policy. A decider needs the exact sets to build a request, a consenter its revision, a reviewer its grant ids;
- throttling of reviews, supersessions and consents, since each moves the moderation revision and can delay a pending
  decision (O14);
- the review of the D7 interaction: a restricted or suspended consenter cannot withdraw meanwhile (its consent counts
  nowhere), recorded with voluntary departure (008E.1a);
- platform verification P1, P2 and P3 (COORD §15), including JSON functions and views over views in triggers, the
  `changes` of the two-part evidence insert (and of an empty one, for revise and reject), correlated references inside
  FROM-clause subqueries (the decision guard's evidence sets; shown on SQLite 3.54.1 only), `DROP TRIGGER` and
  re-creation, and order-independent rules; P5;
- the restore review extended to reviews, consents, withdrawals, decisions and their evidence; the operator runbook (O10).

For 008E.4: static trusted domain guards and constrained transactional domain effects on a decision (at most two
`dom_<kind>_*` statements; the decision has room), shared-kernel bypass tests, an explicit policy for successors
following a rejection, and no production domain implementation; then the Gazette and Geroprotectors domain reviews
(conflict details such as cooling-off periods, historical contributor independence for long-lived records, agreement
wording, consent confirmation P4).

For 008F:
- external artifact verification records (exact version, artifact name, observed digest, locator class) with immutable
  artifact snapshots and trusted locator handling, after which artifact-bearing versions can be accepted;
- current publication eligibility from a historical acceptance and current consent, including whether an accepted version
  whose consent was withdrawn may receive a replacement consent (not here: consent is given only before the decision);
- the review of consent withdrawal during a restriction or suspension, before production publication;
- publication and external withdrawal lifecycle, retraction and their external effects, through an outbox written in the
  decision's batch (two statements reserved), its authorized execution and reconciliation.

## Static domain integration (008E.4)

The trusted static interface through which a registered domain adds requirements and records to the shared kernel, and
chooses what may follow a rejection. Approved at the final review (2026-12-16), with its pre-commit integrity checks.
Narrow changes to `coord-domains.js` (three required choices), `coord-eligibility.js` (the kernel's conditions for the
requirements, in the guard and as post-conditions), `coord-decisions.js` (requirements and records in the decision's
batch) and `coord-subjects.js` (the successor policy, in the guard and as a post-condition). No migration: the schema stays at version 8, and
domain record tables exist only as test fixtures. No route, endpoint, binding, secret value, dependency, WIRE change or
production domain. No outbox, external effect, publication, retraction, artifact fetch, Drive access, task, claim, lease,
quota or leaderboard.

**The interface.** A domain is still declarative data, defined once with `defineDomain()` in reviewed code and collected
into a branded `registry()` that the trusted caller passes to an operation. No request names, supplies or selects a
domain. There is no client registration, plugin loading, callback, client or domain SQL, workflow engine or domain
administrator. No domain module, handler or binding exists. 008E.4 adds three required fields, each stated explicitly in
every definition:
- `after_rejection`: `'allow'` (an author may create the successor of a rejected head) or `'deny'` (no successor of a
  rejected version).
- `requires`: further requirements, a possibly empty list from a fixed kernel list. Each entry belongs to one
  operation, and the kernel owns its condition and its refusal (`coord-eligibility.js`). Both 008E.4 entries belong to
  the decision:
  - `assigned_decider`: the decider acts under a steward grant of the project itself, never a kind-wide one. The refusal
    is `decider_unassigned`, on every outcome.
  - `participating_creator`: an acceptance only while the version's creator is the project's owner or a live member of
    it. The refusal is `creator_departed`; revise and reject are not affected.
- `records`: the domain's own records of a decision, 0 to 2 entries, each exactly `{table, on, record}`:
  - `table` is 1 to 16 of `[a-z0-9]` starting with a letter, and the kernel writes `dom_<kind>_<table>`;
  - `on` is the outcomes it records (`accept`, `revise`, `reject`; at least one);
  - `record` is the further fields it keeps (`subject_id`, `digest`, `outcome`; possibly none). Tables are distinct.

Anything else is refused at definition (`TypeError`): another field, an unknown entry, SQL, a function, an accessor, a
third record, a table name with an underscore. The 008E.1a to 008E.3 menus and choices are unchanged.

**Shared invariants no domain changes.** The runner's checks (exact schema, registered kind, current credential, active
and unrestricted identity, request key and fingerprint), kind and project scope, ownership and membership, scientific
authority through the exact grant, immutable versions with their content and contributors, the kernel's independence
exclusions, quorum by distinct identities, exact-version reviews and consent, the exact evidence sets and moderation
revision, the artifact restriction, one decision per version, exact-record targeting, the counted effects with their
post-conditions, and the one event per change. A domain can only add a refusal or a record.

**Requirements.** The decision checks them inside its own guard, after every kernel check, in the kernel's fixed order
whatever order the domain listed. Each reads the transaction's own rows (the project `p`, the version `v`, the authority
row `a` of the grant named), never an earlier read. They are bounded reads with no write and no external call. A
requirement only refuses: a kernel refusal is reported first, and an operation the kernel refuses is never admitted.
Requirements are never replay checks: a committed decision is acknowledged under the kernel's current-authority replay
check alone. An entry with no kernel condition fails closed (`TypeError`). No other operation takes a requirement yet.

**Pre-commit integrity of the requirements.** Each requirement is written a second time, independently, as a
post-condition of the decision as stored (`requirementsHeld`, `coord-eligibility.js`). It reads this attempt's decision
row `d`, its version `dv` and its project `dp`; it never reads the guard's joined rows or reuses its text:
- `assigned_decider`: `d`'s grant is a project grant (a row of `coord_project_roles`). Grant ids are unique across
  kind and project grants (migration 0006), and migration 0008 already makes the recorded grant the decider's effective
  steward grant over the version's project.
- `participating_creator`: `d.outcome` is not `accept`, or `dv`'s creator is `dp`'s owner or a live member of `dp`.

They join the decision's one post-condition statement, which the runner evaluates only when the guard applied. So:
- a guard refusal stays a refusal with its own code, and evaluates no post-condition;
- a replay never re-evaluates a consumed requirement and writes nothing;
- a guard that omits a requirement (a defect) admits the request, and the post-condition then aborts the whole batch
  before commit: `outcome_unknown`, every table as it was (DB7).

An eligible decision commits as before, under a defective guard too.

**Records.**
- *The statement.* Each record the domain keeps of the requested outcome is one more effect of the decision's protected
  change, after the decision row. It is the kernel's own `INSERT INTO dom_<kind>_<table> (decide_event, decision_id,
  project_id, version_id[, fields]) SELECT … FROM coord_decisions AS d, <this attempt's event> AND d.decide_event =
  ev.id`.
- *What it holds.* Every row holds the event and the decision (provenance) and the project and the version (scope).
  Each field the domain chose is written by the kernel's expression from the decision row; the domain gives none.
- *Before commit.* The row's count is asserted (exactly 1). The post-conditions then require exactly one row in that
  table for this event or decision, holding the decision's id, project, version and each chosen field as the request
  and the version give it. Any failure aborts the decision with its evidence and every record.
- *Replays.* A replay writes nothing, whatever the registry then says.
- *Ownership.* `table` has no underscore, so `dom_<kind>_<table>` has one reading: it names this kind's table, never
  another kind's and never a kernel table (`coord_*`).
- *Updates.* No update or deletion is offered: records only append.

**Successors after a rejection.** Under `'deny'`, a version whose exact parent has a `reject` decision is refused
`rejection_final`. The check runs inside the transaction, after the head check (a stale request stays `state_changed`),
and is never a replay check: a committed successor is acknowledged from its event, not judged again as a new request.
Only the parent counts: an earlier rejected version (possible only after a policy change) does not stop a successor of
the undecided head. The policy is also written a second time as a post-condition of the stored version: under `'deny'`,
the new version's own stored parent has no `reject` decision. A guard that omits the check aborts the batch before
commit (`outcome_unknown`, nothing written; DB7). Under `'allow'` there is no such post-condition. A rejected version and its decision never change, and a successor never erases the rejection. A
parent accepted or sent back for revision takes its successor as before, under either policy. There is no reopening,
reversal or decision editing. Under either policy an author may still submit the same content as a new subject; the
policy governs lineage only.

**Statements.** Within the 16 (D11) statements:

| Operation | Statements |
|---|---|
| decide, no record for the outcome | 7 (unchanged) |
| decide, one record | 9 |
| decide, two records (the maximum) | 11, leaving 5 for 008F's two outbox inserts and their assertions |
| version_create | 9 (unchanged, under either policy) |
| every other operation | unchanged |

The integrity checks add no statement. Requirements and the successor policy each join the guard, and again the one
post-condition statement the operation already had; the record post-conditions join that statement too. The 16 were not
raised.

**Trust boundaries.**
- *Confinement by construction and review, not a sandbox.* A domain gives data, and only the kernel turns it into SQL.
  The domain gets no binding, no statement, no callback and no transaction of its own.
- *What the kernel cannot see.* A domain's record table is created by the domain's own reviewed migration, and the
  kernel cannot see what that table's own schema does (triggers, defaults). A trigger that changes, adds or removes a
  record row is caught by the post-conditions (DB4). A trigger writing a kernel table meets the kernel's own rules,
  which refuse what they cover (DB4). A trigger writing another domain's table would not be seen. Domain migrations
  are therefore trusted code, reviewed like this module. Each production domain migration must be reviewed explicitly
  for:
  - append-only record semantics;
  - exact domain ownership (its own `dom_<kind>_` tables only);
  - exact project, version and decision scope;
  - no cross-domain write;
  - no unauthorized write to a shared kernel table;
  - no unexpected trigger side effect;
  - the provenance and uniqueness constraints its records need.

  A trusted domain migration must not add a trigger that bypasses these boundaries. No generic SQL sandbox is provided.
- *Independent pre-commit checks, not a database rule.* Domain policy has no rule in the database, as for every domain
  choice since 008E.1a; the database enforces the kernel's minimum. Each domain requirement and the `'deny'` policy are
  enforced twice inside the transaction: by the guard, and by an independently written post-condition of what was
  stored. Either one alone refuses, and an omitted guard check aborts before commit (DB7).
- *What rests on the trusted operation.* Omitting a condition from both the guard and the post-condition (DB7, the
  paired omission), or defining the domain without it, commits the change. The runner's diagnosis may report that as
  `coord_inconsistent` after the fact; that undoes nothing and is not a protection. The checks protect against a
  defective or omitted check in one place. They do not protect against malicious repository code, which could omit
  both.
- *A missing domain table.* A domain whose record table is missing, or lacks a recorded field, aborts every decision of
  that outcome as `outcome_unknown`: fail closed, nothing committed (DB3). The table's migration must therefore precede
  the domain's registration.

**Kept from 008E.3, unchanged.** Migration 0008 is not reopened. Kept as they were:
- the 25-current-review cap;
- the exact review and consent evidence sets;
- current-state eligibility restoration;
- permanent invalidation when an exact authorizing grant ends;
- negative reviews without veto;
- frozen review chains;
- historical adjudication after a consent withdrawal;
- the external-artifact restriction.

The same-second ordering limitation of uncounted consent withdrawals is recorded as deferred audit hardening; no global
event sequence or eligibility revision was added.

**Decisions** (taken in this task; approved at the final review, 2026-12-16, with the pre-commit correction below).
- Requirements are a fixed kernel list chosen by name, not domain SQL (the task's preference for kernel-owned choices).
  Phase A's sketch allowed predicates checked against an allow-list.
- Records are kernel-built single-row INSERTs into `dom_<kind>_<table>` with a fixed field list, at most two, append
  only. No UPDATE or DELETE, no domain-chosen column expression, no constant.
- The two requirement entries and their refusal codes: `assigned_decider` (`decider_unassigned`, every outcome) and
  `participating_creator` (`creator_departed`, acceptance only; the owner or a live member of this project).
- `after_rejection` checks the exact parent only, and with the refusal `rejection_final`. Anything but `'allow'` is
  treated as deny.
- The record post-conditions count rows of this event or this decision, and compare values with the request and the
  version, not with the inserted row.
- (Final review correction.) Each requirement and the `'deny'` policy are also post-conditions, written independently
  over the stored rows and joined to the existing post-condition statement. A failing one answers `outcome_unknown`,
  the runner's answer for every failed pre-commit assertion, so that answer applies only to a defective guard.
  `assigned_decider`'s post-condition checks only that the grant is a project grant; migrations 0006 and 0008 supply
  the rest.

**Synthetic domains** (`test/coord-synthetic.js`; registered and initialized only in `world({ domains: true })`, with
their record tables as test fixtures):

| | `syn_lab` (owner-led collaboration) | `syn_collective` (communal) |
|---|---|---|
| Ownership, who creates | the creator owns; any identity creates | no owner; kind stewards create |
| Membership | the owner offers and removes | kind stewards offer and remove |
| Authors, attribution | owner and members; participants | members; participants |
| Reviews, conflicts | 1; live and former members | 2; none |
| Consent | owner and contributors (`syn_lab/1`) | contributors (`syn_collective/1`) |
| After a rejection | deny | allow |
| Requirement | `assigned_decider` | `participating_creator` |
| Records | `accepted` (on accept: subject, digest), `outcomes` (every outcome: outcome) | `ledger` (every outcome: subject, outcome) |

The four earlier synthetic domains declare `after_rejection: 'allow'`, `requires: []` and `records: []`, so their
behaviour is unchanged.

**Evidence.** node:sqlite and Node's WebCrypto, one call at a time.
- `test/coord-domains.test.js` DM8 and DM9: the definitions, and the kernel's requirement conditions (in the guard
  and as post-conditions, in the kernel's order, never the guard's text).
- `test/coord-domain-integration.test.js` DI1–DI5:
  - DI1 and DI2: both lifecycles end to end through the operation libraries (enrollment, roles, project, membership,
    subject, successor, review, consent, a requirement refusal, the decision with its records, consent withdrawal
    after the decision, history kept);
  - DI3: successors after a rejection under each policy, with lost responses, replays and a later registry;
  - DI4: one shared infrastructure, and the statements of each decision and of a successor under `'deny'`;
  - DI5: requirements inside the transaction, after construction, never admitting, never replayed.
- `test/coord-domain-bypass.test.js` DB1–DB9:
  - DB1 and DB2: every shared protection, through the integration;
  - DB3: defective record statements;
  - DB4: domain-table triggers against the post-conditions;
  - DB5: a failure at each of the 11 statements;
  - DB6: a lost response and replays under other registries;
  - DB7: for `assigned_decider`, `participating_creator` and `'deny'`, each four ways:
    - as built, refused with its own code;
    - the guard's check omitted: aborted before commit, every table as it was;
    - the post-condition omitted: still refused by the guard;
    - both omitted: commits, and the runner reports it only afterwards (the trust boundary).

    Then the eligible request commits under the defective guard, and a committed replay after the creator leaves again
    re-evaluates nothing and writes nothing. Also the database's own rule when the kernel's independence check is
    omitted;
  - DB8: the sources;
  - DB9: a safety probe that asserts only that a forbidden decision or successor never commits, whatever the answer
    (the mutation runner's TRUSTED-ONLY class reads it).

Labelled states written outside the operations:
- record statements rewritten to drop, duplicate, mis-scope or retarget a record, each keeping every placeholder bound
  (DB3);
- raw triggers on fixture record tables, each dropped after its case (DB4);
- a fixture record table dropped or re-created without a field, then restored (DB3);
- guards with a check removed by structure (`withoutCheck`), and post-condition statements with a condition removed by
  structure (`withoutPost`) (DB7);
- other registries for a synthetic kind, standing for a later deployment (DI3, DI5, DB2, DB6).

Changes to the existing suites, all mechanical:
- the synthetic domains, PR10's extra domain and DM1's definitions declare the three new fields;
- DM1's `valid()` and `menus()` helpers carry them.

No assertion was removed or weakened. `world()` without options is unchanged.

**Mutation** (final review; scratch runner `run-h.mjs`: the 008E.3 engine with the LOAD-KILLED class, and one more
class, TRUSTED-ONLY). TRUSTED-ONLY marks a mutant some test detects but under which the DB9 safety probe fails with its
own message: a forbidden decision or successor *commits*, and nothing in the transaction stops it. It is never counted
as killed, nor is a commit the runner reports only afterwards as `coord_inconsistent`. The run covered 96 mutants on the
final tree, plus 8 calibration mutants, all classified as expected (8/8):
- 82 killed by behavioural tests;
- 5 TRUSTED-ONLY, each a condition removed from both the guard and its post-condition: the paired omissions PB1, PB2
  and PB3, the requirement list emptied for both (RQ13), and a domain stored as `'allow'` whatever it declared (DV19);
- 1 load-killed: DV3, where a valid synthetic definition is refused while the fixtures load;
- 1 SQL-invalid: DD17, a record table named without its kind (no such table);
- 7 genuine equivalent survivors:
  - DD25 and DD26: equal columns of the decision row and the event;
  - SU9 and SP4: the request's parent for the joined or stored one (equal by the kernel's checks);
  - RH10: the request's outcome for the stored one (equal by the kernel's post-condition);
  - RH12: any attempt of this request key (an earlier committed attempt makes the guard refuse);
  - RH13: the event's project for the version's (equal by 0008);
- no untested condition, source-text-only detection or execution failure.

How the guards and post-conditions divide the work, mutated separately:
- *Guard only.* Each requirement's or the policy's guard check made always true or removed (RQ1, RQ3, RQ5, RQ7 to RQ9,
  DD1, SU1): killed by the refusal tests, which now see `outcome_unknown`; the safety probe holds, so nothing commits.
- *Post-condition only* (RH1, RH2, RH6 to RH8, RH11, RH14, RH15, SP1 to SP3, SP7): killed by DB7's rollback
  assertion (outcome_unknown with every table unchanged under an omitted guard check).
- *Both:* TRUSTED-ONLY, as above. That guarantee rests on the trusted operation code.

DM9 no longer pins the post-conditions' SQL text, so each of their mutants is judged by behaviour. Of the earlier
history:
- *Before the first 008E.4 run.* Writing the mutants exposed conditions no test exercised: an owner who creates under
  `participating_creator`, a live membership of another project, and the successor policy reading the parent only
  and coming after the head check. Tests for them were added first.
- *The first 008E.4 run.* DB3 detected DD25 and DD26 only through its rewrite anchors, which matched expression text.
  DB3 now rewrites by the statement's structure (the n-th SELECT item).
- *This run.* The world of each DB7 case first commits an eligible decision or version, so a post-condition about
  anything but this attempt's own row would hold (RH11, SP3 killed).

The suite also passes (519) with every trigger re-created in reverse order (a scratch experiment).

Required before any endpoint uses a domain (the earlier lists still apply):
- each production domain's own review: Gazette and Geroprotectors choices, agreement wording, conflict details,
  historical contributor independence, the Geroprotectors acceptance budget (D-E16);
- record tables created by a reviewed migration (the review list under *Trust boundaries*), with their own append-only
  rules, before the domain is registered;
- authorized reads of domain records;
- P1–P3 for the record statements (`changes()` of `INSERT … SELECT` over a comma join, correlated subqueries in the
  values, the post-conditions, including the requirement and successor post-conditions);
- P5.

For 008F:
- authorized creation of external effects, and an outbox row inserted atomically in the decision's batch (5 statements
  free at the maximum of two records);
- an executor authority independent of scientific authority, with idempotent execution, attempt fencing and
  reconciliation;
- trusted locator handling, artifact verification and immutable snapshots;
- current publication eligibility from a historical acceptance and current consent, and publication withdrawal;
- consent withdrawal during a restriction or suspension, and replacement consent after a historical acceptance.

No generic external workflow engine: scientific adjudication stays separate from external execution, and a decision
remains a record of intent. 008E.4 creates nothing 008F has to undo: a record is internal state of a domain, never an external effect, and no
domain may declare one.

## Executors and the transactional outbox (008F.1)

The independent executor principal and the transactional outbox of 008F Phase A (approved with refinements on
2026-12-16; the record is kept outside this repository, `plsi-investigations/consolidation-06/008F-phase-a-decisions.md`).
The contract is COORD §4.10.
- **New:** migration 0009 (schema version 9) and three modules, `executor-auth.js`, `coord-executors.js` and
  `coord-effects.js`.
- **Narrow changes:**
  - `coord-op.js`: the executor principal, three event fields, and its assertion builders exported for the tests;
  - `coord-keys.js`: the executor secret;
  - `coord-ids.js`: `f_` and `a_` ids;
  - `coord-codes.js`: the fingerprint principal `executor:<id>`;
  - `coord-enroll.js`: `id_collision` also against executor ids;
  - `config.js`: the executor lifetime, the active-executor quota and the execution values used from 008F.2.
- **Not here:** routes, endpoints, bindings, secret values, dependencies, WIRE changes and production effect
  producers. Also no execution operation (claim, report, observe, cancel, requeue: 008F.2), artifact verification
  (008F.3), publication (008F.4), provider call, or Drive or KV operation.

**Executors.** An executor is a row of `coord_executors`, never a research identity or a role holder.
- **Scope.** One initialized kind and an explicit, fixed list of effect types (a sealed `coord_executor_types` set).
- **Id.** The actor format (`r_` and 32 hex digits), in the one namespace research ids also use, never overlapping:
  - creation and enrollment both refuse a drawn id that is either kind's (`id_collision`);
  - 0009 refuses an executor with an identity's id, and an identity with an executor's.
- **Credential.** `plsx1.<b64url(xid:tv)>.<b64url(HMAC-SHA256(COORD_EXECUTOR_SECRET, "v1x:" + xid + ":" + tv))>`,
  version 1, valid for 90 days from creation, never stored.
- **Inside a change.** `executorCheck()` requires the executor live, at the credential's version, of the change's kind
  and unexpired. Its refusals, in order: `unauthorized`, `credential_outdated`, `executor_revoked`,
  `executor_expired`, `executor_scope`.
- **The runner** lets an executor run `effect_claim`, `effect_report` and `effect_observe` only, and no other principal
  run them. An executor's change never inserts an effect, a producer, an executor or a type.

| Operation | Input (exactly) | Refusals after the form and the runner's | Answer | Statements |
|---|---|---|---|---|
| `createExecutor(binding, env, cred, input)` | `{kind, name, types, nonce}`: name `[a-z0-9_-]{3,32}`; types a non-empty list of distinct effect types in their fixed order | before the store: `bad_request`, `coord_not_configured` (no usable executor secret); then `not_steward` (also on a replay), `executor_quota` (10 active in the kind; not on a replay), `name_taken` (in the kind, for good), `id_collision` | `{ok, replay: false, kind, executor_id, name, types, expires_at, credential}`; a replay `{ok, replay: true, kind, executor_id}`, never the credential | 7: guard, diagnosis, executor, types (each with its count), post-conditions |
| `revokeExecutor(binding, cred, input)` | `{kind, executor_id, nonce}` | `not_steward` (also on a replay), `executor_not_found` (none of that id in the kind), `already_revoked` | `{ok, replay, kind, executor_id}` | 5 |

- **Authority.** A creator acts under their exact effective steward grant, recorded on the event and the row and
  checked by the database. Any effective steward of the kind revokes, also after the creator's grant ended or the
  executor expired.
- **No recovery.** A credential whose answer was lost is never recovered: the identical request answers the executor's
  id only; revoke that executor and create another, which gets a new id and credential (EX12).
- **Rotation** is by replacement (create, install, revoke).
- **Quota** (decided 2026-12-17). At most `COORD.quota.executorsPerKind` (10) active executors per kind, counted in the
  creating transaction by the guard and again by a post-condition. Revoked or expired executors stay recorded and hold
  no place; a replay takes none; kinds count apart. A capacity limit on live credentials, not a retention policy;
  there is no database rule, as for the other quotas.
- **Outstanding attempts.** Revocation and expiry move no effect and close no attempt, so they never establish that an
  external operation failed. An attempt left open stays open until its lease ends; then an observation by any live
  executor of the kind holding the type lapses it (observe-first), recorded as the observer's own. A replacement never
  reports the earlier attempt, names the earlier executor or reassigns an attempt (XR14). A lease may end after its
  executor expires (0009 checks expiry at the claim); 008F.2's claim shortens the lease to the executor's lifetime.

**The outbox.**
- **The builder.** `outbox(types)` returns the one statement a producing change adds to its own batch: an
  `INSERT … SELECT` over this attempt's event and the version's stored content. With it come:
  - its exact count;
  - an `id_collision` check;
  - post-conditions: the event's effects are exactly one intended set: their number, ids from this draw (25 snapshot
    ids at most in one bound list), pending, and each intended effect once, under its exact id (a snapshot the id drawn
    at its reference's position), with its type, producing event, scope and declaration;
  - the drawn ids.
- **One result per change.** All the types a change authorizes go into one `outbox()` result and its one statement. Two
  independent results in one change contradict each other's conditions, so the change aborts whole (fails closed).
- **What it builds.** `artifact_snapshot` (one per declared reference, `drive:file/<id>` only) and `projection_sync`
  (one per kind). `snapshot_share` and `snapshot_unshare` wait for 0011.
- **Who may produce.** The database admits an effect only from an action registered in `coord_effect_producers`, which
  only migrations fill. 0009 fills none, so no production operation calls `outbox()`. The tests produce effects through
  labelled synthetic producers, in their own stores:
  - `syn_outbox`, a test-only action run through the runner alone;
  - `producing()`, which adds the outbox statement to a real operation's batch in the runner's own assertion form.

**Migration 0009.** The precondition is exactly version 8. It adds:
- the seven actions;
- three event columns (`executor_id`, `effect_id`, `attempt_id`), with one creation and one revocation per executor and
  one claim and one report per attempt;
- the event-shape rule binding executors to their three actions, live, unexpired and of the event's kind;
- `coord_executors`, `coord_executor_types` and `coord_effect_producers`;
- `coord_effects`, `coord_effect_attempts` and `coord_effect_observations`, with every lifecycle rule of COORD §4.10:
  each transition by its own event, attempt fencing, one open attempt, lapse only after the lease, the caps (20
  attempts, one-hour lease, six-hour backoff, 90-day lifetime).

Nothing earlier is replaced or dropped, and 0001–0008 are byte for byte as committed. Every table is `STRICT`, and every
insert rule refuses a taken key before conflict resolution, so `REPLACE`, `OR IGNORE` and `ON CONFLICT` forms fail.

**Statements.**
- Executor creation is 7 and revocation 5.
- A producer's outbox costs 2 statements whatever the number of effects.
- Committed in the tests: the runner-only producer 5; a version with its outbox 11 (four effects in EF13); the maximal
  decision with its one outbox statement 13 (EF13; one effect, since no schema-9 decision can carry an artifact).
- A budget experiment, not the contract (EF4): that decision with one outbox result written as two counted statements is
  15 of 16 and commits; a third is over the limit and nothing is sent.

**Tests.** `executor-auth.test.js` (EA1–EA12), `coord-executors.test.js` (EX1–EX12), `coord-effects.test.js` (EF1–EF13)
and `coord-execution-rules.test.js` (XR1–XR14), with the labelled synthetic support in `test/coord-execution-synthetic.js`.
- **Credentials.** Parsing and separation, research credentials refused as executor credentials and the reverse, an
  executor id never a research identity.
- **Authority.** The runner's partition generated over every registered action; executor authority and revocation;
  collisions forced in both directions, enrollment included.
- **The outbox.** Atomic insertion, a failure at every statement position (5, 7, 11, 13 and 15 statements), lost
  responses and replays; missing, duplicated, extra and misdirected effects, each refused by the count assertion, the
  post-conditions and the database on its own; every defective statement of EF12 (same-count substitutions, wrong or
  swapped ids, wrong type, scope, declaration or locator, another event's effect) shown stopping at its own statement
  and condition, each beside a control in which it otherwise applies.
- **Lifecycle.** Executors revoked or expired with attempts outstanding, and their replacements (XR14); the three
  executor actions refused through a revoked or expired credential, and by the database alone (EA12); the quota (EX11).
- **The rules.** Every 0009 rule in every insertion form, through 008F.2's batch layouts written by hand as labelled
  raw SQL; foreign keys keeping executors out of the seventeen identity columns.
- **Safety probes.** EF5 and EX7 print `committed (safety probe)` when a defective statement commits, which marks
  trusted-code-only protection. EX7 and EF12 also carry labelled boundary steps that commit on purpose, to pin what
  the database alone does not know (an executor's intended expiry and types; an extra effect for another event with
  its count raised).
- **Existing suites** changed mechanically only: three null event fields, version 9 (a newer version is now 10), the
  action, secret, table and migration lists, and DX1's latest-migration pin moved to XR1. CT7 now admits the outbox
  reading stored content (never writing it). The shared `otherForms()` builds its function form with
  `defineProperties`, so a field named `name` works.

**Evidence and limitations.**
- Node's `node:sqlite` and WebCrypto only. Nothing ran on workerd, deployed D1, Drive or KV, and P1, P2, P5, P8, P9
  and P16 stay open (COORD §15).
- The database cannot tell a migration's producer registration from application SQL. The exact outbox set, an
  executor's exact expiry below the cap and its exact type set, and the quota rest on trusted operation code (their
  post-conditions); so does pairing an outbox statement with its own count.
- The execution hold, leases in use, retry classes and observe-first resolution are 008F.2's (below).
- Concurrent creations are shown only as serialized node:sqlite transactions; deployed D1 is P2.

## Execution, reconciliation and steward controls (008F.2)

The execution lifecycle of 008F Phase A on the committed migration 0009, with no new migration. The contract is COORD
§4.11; the decisions of 2026-12-17 are recorded outside this repository
(`plsi-investigations/consolidation-06/008F-phase-a-decisions.md`).
- **New:** `coord-execution.js` (claim, report, observe; the execution hold), `coord-effect-controls.js` (a steward's
  cancel and requeue) and `coord-effect-reads.js` (the executor's reads and the stewards' report).
- **Narrow changes:** `config.js` (the fixed failure codes and their classes, the read page size).
- **Not here:** routes, endpoints, bindings, secret values, dependencies, WIRE changes, producers, provider calls,
  Drive or KV operations, artifact verification (008F.3) and publication (008F.4).

| Operation | Input (exactly) | Refusals after the form and the runner's | Answer | Statements |
|---|---|---|---|---|
| `claimEffect(binding, env, cred, input)` (executor) | `{kind, effect_id, attempts, nonce}` | before the store `bad_request`, `execution_held`; then `effect_not_found`, `effect_unsupported`, `state_changed`, `attempts_exhausted`, `effect_not_due`, `id_collision` | `{ok, replay, kind, effect_id, state, attempt}` | 7 |
| `reportAttempt(binding, cred, input)` (executor) | `{kind, effect_id, attempt_id, outcome, failure, external_ref, nonce}` | `effect_not_found`, `attempt_stale`, `not_attempt_owner`, `attempt_closed` | `{ok, replay, kind, effect_id, attempt_id, outcome}` | 7 |
| `observeEffect(binding, cred, input)` (executor) | `{kind, effect_id, attempt_id, state, result, external_ref, detail, nonce}` | `effect_not_found`, `attempt_stale`, `state_changed`, `lease_active`, `observation_unsupported`, `attempts_exhausted` | `{ok, replay, kind, effect_id, attempt_id, result}` | 9 or 7 |
| `cancelEffect(binding, cred, input)` (steward) | `{kind, effect_id, state, attempts, nonce}` | `not_steward`, `effect_not_found`, `state_changed` | `{ok, replay, kind, effect_id, state}` | 5 |
| `requeueEffect(binding, env, cred, input)` (steward) | `{kind, effect_id, attempts, nonce}` | before the store `bad_request`, `execution_held`; then `not_steward`, `effect_not_found`, `state_changed`, `attempts_exhausted` | `{ok, replay, kind, effect_id, state}` | 5 |
| `listEffects`, `readEffect` (executor); `executionReport` (steward) | `{kind, view}`; `{kind, effect_id}`; `{kind}` | `coord_schema_mismatch`, the credential's refusals; `effect_not_found`; `not_steward` | at most 25 items and `more` | 2, 2, 3 reads |

- **Claims.** The exact pending effect and its expected attempt count; due, under 5 attempts, of an executable type.
  One random immutable attempt, numbered next, open; the lease ends at the earlier of 900 s and the executor's own
  expiry, checked exactly before commit. An `artifact_snapshot` no longer its subject's undecided head is cancelled
  (`inapplicable`) by the claim, with no attempt. A claimed effect is never claimed again: an ended lease is resolved
  by an observation first.
- **A claim's answer is history, not authority.** Fresh or replayed, it acknowledges the committed claim (its attempt
  and the lease written then); `state` is what that claim set, not the effect's state now. A replay in any later state
  writes nothing: no lease extended, no attempt started, reassigned or reopened, no attempt consumed. Before any
  external call an executor confirms current authority: the identical claim again (the hold and its credential), then
  a fresh `readEffect` (claimed, this attempt current, `mine`, open, lease running). The check narrows the race; it
  does not remove it. The tests' synthetic executor (`authority`, `guardedExecute`) does exactly this.
- **Reports.** Only the caller's own current, open attempt. `succeeded` is done, `unknown` stays unknown until
  observed, `failed` carries one fixed code: retryable codes retry after 60, 120, 240 and 480 s, terminal codes and the
  fifth failure fail the effect. A late report is accepted until an observation lapses the attempt: it records a
  result the executor already has, from a call begun under its lease, and never starts work; a revoked or expired
  executor reports nothing. A report and an observation racing for one attempt: the first to commit is the one
  transition.
- **Attempt bounds.** The application's 5 (`COORD.execution.attempts`) under 0009's structural 20. Only a claim raises
  the count; a retry, an absence after a lapse or an unknown outcome, a requeue and a drift reopening keep it, and at
  the fifth attempt each ends or is refused. A long-lived `projection_sync` would exhaust its effect: 008F.4's
  coalescing and generations must budget per generation.
- **Observations.** The current attempt and the expected state. A lapsed lease or an unknown outcome resolves to done
  (present), pending or `attempts_exhausted` (absent), or blocked (conflict, duplicate, drift); a done
  `projection_sync` found absent or drifted is pending again at once. No `uncertain` result exists: an adapter that
  cannot tell records nothing. Any live executor of the kind holding the type observes; the attempt keeps its executor.
- **Steward controls.** Cancel a pending or blocked effect (never a claimed or unknown one; it undoes nothing outside);
  requeue a blocked one at once, keeping its id, attempts and history; no requeue at the attempt limit or while held.
- **The hold.** Claims and requeues refused before the store; reports, observations, cancellations and reads continue.
- **Reads.** One batch, authority and rows in one transaction, each rows statement carrying the authority itself; the
  executor's kind and types only, `mine` rather than another executor's id; the steward report with ids only. They must
  read the primary database (P1). A fixed first page can hide later unresolved effects (never silently: `more` and the
  counts); bounded pagination or a fair traversal is mandatory before any production endpoint, and not built here.

**Tests.** `coord-execution.test.js` (XC1–XC18), `coord-reconcile.test.js` (XO1–XO18), `coord-effect-controls.test.js`
(XS1–XS9) and `coord-effect-reads.test.js` (XV1–XV10), with the labelled support in `test/coord-execution-synthetic.js` and
the synthetic provider adapters in `test/fake-provider.js` (a keyed provider with durable idempotency and a tagged one
without it, with scripted faults: lost answers, refusals, timeouts, late landings, partial writes, double writes).
- Claims, reports, observations and controls: exact rows and events, every refusal with the whole database unchanged,
  replays and lost responses, refused acknowledgements after revocation, expiry and the hold.
- A failure between any two statements of every layout; defective statements (missing, misnumbered or misdirected
  attempts, another effect moved, two effects moved, another outcome, no backoff, a lease past the executor) each
  refused before commit at its own statement, with 0009's rules and in labelled stores with them dropped (XC12, XO16,
  XS9: there the post-conditions alone refuse a misnumbered or misdirected attempt, an attempt for an inapplicable
  snapshot, a cancelled applicable sync, another outcome, failure code or backoff, a misrecorded observation or lapse,
  and a defective cancellation or requeue).
- Safety probes: a defective change that commits prints `committed (safety probe)`; a test whose rewrite no longer
  matches the code prints `rewrite did not apply (shape)`; a defect refused at another statement than the one pinned
  prints `(position)`. Each also fails its test, and the mutation runner classifies by these markers.
- Reconciliation through the adapters: success with the answer lost, operations not applied, uncertain outcomes kept
  unresolved, earlier calls landing after their lease (within and beyond the assumed in-flight time), partial,
  duplicated and conflicting external state, outstanding attempts of revoked and expired executors.
- The final review's checks: a committed claim replayed in every later state, and the synthetic executor's check before
  any external call (XC15); the five-attempt limit on every route back to pending (XC16); the hold against new calls,
  and no module that writes the environment (XC17, XC18); late reports, replacements, revocation and a report racing an
  observation (XO17); unknown outcomes kept unresolved however long, with no steward path (XO18); a fixed page never
  hiding silently, and each rows statement carrying its authority (XV10). Every executor loop in the reconciliation
  tests goes through the synthetic executor's check.
- Concurrency as serialized node:sqlite transactions only (P2 is deployed D1's).
- `coord.test.js` C11 now lists the two new modules that use the research actor check and the one that must stay off
  every route.

**Evidence and limitations.** node:sqlite and Node WebCrypto only; nothing ran on workerd, deployed D1, Drive, KV or a
provider. The adapters' guarantees are assumptions to verify per provider (P8): durable keys, the longest in-flight
time, listing lag, and the executor's own fencing (no call for an attempt after its lease). The hold, the failure
classes, the configured attempt limit and conclusive absence rest on trusted code; the exact lease and backoff rest on
the post-conditions (the database knows only its caps). The executor's check before a call is executor code the kernel
cannot observe. An observation is an executor's attestation: a steward who kept an executor credential it created could
attest through it (attributable to that executor and its creator, not prevented); executor credential custody is a
production requirement.

## Artifact sources, snapshot verification and evidence binding (008F.3)

Migration 0010 (schema version 10) and four libraries on no route: `coord-locators.js`, `coord-sources.js`,
`coord-artifacts.js`, `coord-snapshots.js`. The contract is COORD §4.12; these are implementation notes. Nothing calls
Drive: `test/fake-drive.js` (LABELLED) is a synthetic Drive and the executor-side snapshot adapter.

- **Locators.** `coord-locators.js` holds `DRIVE_FILE` (`drive:file/` and 20 to 80 of `[A-Za-z0-9_-]`) and
  `DRIVE_FOLDER`; `coord-content.js` refuses other classes (`locator_unsupported`) and more than
  `COORD.limits.artifacts` (25) references (`artifact_limit`) before any store call; 0010 refuses both for new rows.
  `coord-content.js` still imports `canon.js` alone among the worker modules; it now also imports `config.js` and
  `coord-locators.js` (canon test G6).
- **Sources.** `assignSource` and `endSource` (5 statements each) by a steward of the project through an exact grant;
  one live source per project and folder. `coord-sources.js` also exports `SOURCE_LIVE` (the guard condition,
  `source_unassigned`) and `SOURCE_HELD` (its post-condition, of the project the event records), which
  `coord-subjects.js` (only when the content declares references) and `coord-artifacts.js` add; 0010's
  `coord_effects_snapshot_source` refuses a snapshot effect of a project with no live source. Not a replay check
  (final review, COORD §4.12).
- **Intent.** `coord-subjects.js` adds `outbox(['artifact_snapshot'])` when the content declares references (subject 13,
  successor 11 statements; artifact-free unchanged). The snapshot part of `outbox()` writes an effect only for a
  reference that needs one (no current verification, no live effect of another event) and fails closed on a change
  naming no version. `requestVerification` (5) re-creates effects for the references that need them.
- **Execution.** `snapshotOrder` (two reads) gives the executor its declaration and the project's live source for its own
  open attempt, within its lease (a lapsed lease is `attempt_not_held`; final review). `reportSnapshot` (9) writes the verification, closes the attempt `succeeded` and the effect `done`;
  `reportAttempt` refuses a snapshot success (`evidence_required`), and `observeEffect` a snapshot `present`. The claim's
  applicability adds "no current verification". `invalidateVerification` (5) is an `effect_observe` naming
  `verification_id`.
- **Evidence.** Reviews and supersessions name `artifacts` (7 statements when not empty); decisions name `artifacts`
  (9, 11 or 13 for an acceptance naming any). `coord-eligibility.js` holds `currentVerifications`, `VERIFIED`,
  `boundToCurrent` and `sameSet` (moved from `coord-decisions.js`); `idList` moved to `coord-ids.js`. A list joins a
  fingerprint only when not empty.
- **Configuration.** `COORD.limits.artifacts` (25); terminal codes `source_unauthorized` and `snapshot_mismatch` added
  to `COORD.execution.terminal`.
- **Tests.** `coord-snapshots.test.js` (SN1–SN15: source authorization, integrity, the kernel's checks, observation-first
  recovery, applicability, invalidation, transactions; the source access races, every substituted value of a
  verification, temporary uncertainty against permanent invalidation), `coord-artifact-review.test.js` (AE1–AE11:
  review and acceptance binding, the cap, the 13-statement maximum, integrity loss after acceptance, negative reviews),
  `coord-artifact-sources.test.js` (AS1–AS5, AV1–AV10: sources, intent, the request, the live source required, racing
  changes, consumed conditions), `coord-artifact-rules.test.js` (AX1–AX8: 0010 alone, including a differential check
  that the two replaced shape rules accept and refuse what 0008's did for every earlier action, and the source rule).
  The helper `coord-artifact-synthetic.js` (LABELLED) verifies through the real operations with honest synthetic
  evidence. `fake-drive.js` (LABELLED) models moves, least-privilege reads, and transient against definitive read
  failures; its adapter asks the kernel again before its read and checks the file again after it.
  008F.1's outbox tests now use the real producer (EF3, EF6, EF8, EF9) or a LABELLED revise-decision carrier (EF5, EF12,
  EF13), since one change has one outbox result.
- **Evidence class.** node:sqlite and Node WebCrypto only; a synthetic Drive whose guarantees are assumptions (P8).
  Nothing ran on workerd, deployed D1, Drive or KV. The relay never hashes external bytes; a verification is an
  executor's attestation, and the provider race that repeated checks narrow is closed only by least-privilege access
  at the provider (COORD §4.12, §15).

## Publication, consent exceptions, sharing and projection generations (008F.4)

Migration 0011 (schema version 11; precondition exactly version 10; 0001 to 0010 byte for byte) and five libraries on
no route: `coord-publications.js`, `coord-generations.js`, `coord-projection.js`, `coord-shares.js`, `coord-rechecks.js`.
The contract is COORD §4.13; these are implementation notes. Nothing calls Drive or KV: `test/fake-shares.js` and
`test/fake-kv.js` (LABELLED) are the synthetic providers, and no binding is configured.

- **0011.** Actions `publication_request`, `publication_withdraw`, `projection_refresh`; event column `publication_id`
  (`l_`); tables `coord_publications`, `coord_publication_evidence`, `coord_projection_generations`,
  `coord_artifact_rechecks` (STRICT); effect columns `publication_id`, `verification_id`, `generation`; attempt and
  observation column `observed_generation`; ten producer registrations. Replaced by name: 0008's `coord_consents_open`
  (F15), 0009's `coord_effects_insert_matches` (share and unshare scope moved to their publication) and
  `coord_effects_not_by_executor` (the removal-only exception); 0009's `coord_effects_staged` dropped. PM1 pins the
  objects, PM2 the replaced texts.
- **Publication.** `requestPublication` (13 statements: generation, superseded end, evidence, publication, outbox) and
  `withdrawPublication` (9; reason `withdrawn`, `restore`, or `ineligible`: the corrective ending, accepted only while a
  sealed consenter is not in good standing, `publication_eligible` otherwise) by an exact steward grant covering the
  project. `ending()` is the generation, end and
  corrective outbox that `withdrawConsent` and `invalidateVerification` add before their own mutation; `liveCounting()`
  names the publication on their event. The domain gains `publication` and `listing` (`coord-domains.js`).
- **Consent.** `withdrawConsent` authenticates with `withdrawalCheck()` (`research-auth.js`; the runner admits it for
  `consent_withdraw` alone) and is 11 statements, writing nothing extra when no live publication counts the consent;
  its answer adds `publication_id`. `grantConsent` admits the latest accepted version (`ACCEPTED`, `LATEST_ACCEPTED` in
  `coord-eligibility.js`).
- **Effects.** `coord-effects.js` gains `publicationOutbox({opens})` (shares, unshares and the generation's sync, one
  statement) and `removalOutbox()` (no shares, branded by `coord-op.js` `removalOnly`, the one executor effect
  statement the runner admits, under `effect_observe`); `APPLICABLE` and `FREE` (claim conditions) moved here from
  `coord-execution.js`; `ELIGIBLE`, `WAITS` and `REOPENABLE` (final review) make a share of a publication not eligible
  by standing wait (`publication_ineligible`) and never reopen. `coord-execution.js` now executes all four types,
  refuses a busy target (`target_busy`), requires a
  generation's sync to succeed through `reportProjection` (`evidence_required`) and reopens a done share, unshare or
  sync only while it applies.
- **Projection.** `refreshProjection` (7), `reportProjection` (7), `observeProjection` (9 or 7) in
  `coord-generations.js`; `writeProjection` (the relay-side write for the caller's attempt: one batch of reads, a
  content-addressed document, the pointer unless a later one is there, read back, old documents deleted) and
  `servedProjection` (the read path's check: the pointer's document, its digest and form, then only the entries exactly
  equal to the document the database gives now, with `stale`, `complete` and each entry's `latest_accepted_version_id`)
  in `coord-projection.js`. Both build through `goodStanding()` and `domainEligible()` (`coord-eligibility.js`, final
  review): a live publication is in the document and served only while currently eligible. Keys `coord:pub:<kind>:doc:<sha256>` and `coord:pub:<kind>:current`; WIRE keys untouched.
- **Rechecks and shares.** `recheckVerification` (5) records an intact finding and `doubtVerification` (5, final review)
  an uncertain one, each numbered next and naming the count it read (`rev`); `observedAt()` is the latest intact
  observation, which a request needs within `COORD.publication.fresh`, and `doubted()` refuses a request while the
  latest finding is uncertain (`integrity_uncertain`). `shareOrder(binding, domains, cred, input)` is the share or
  unshare executor's pre-call read; a share applies only if the kind's domain still allows it.
- **Configuration.** `COORD.publication.fresh` (24 hours, capped by 0011); terminal codes `inapplicable` and
  `target_missing`; `COORD.integrity.uncertain` (`content_unreadable`, `metadata_inconsistent`,
  `protection_unconfirmed`).
- **Tests.** `coord-publications.test.js` (PB1–PB16), `coord-consent-publication.test.js` (CP1–CP11),
  `coord-shares.test.js` (SH1–SH13), `coord-projection.test.js` (PG1–PG14), `coord-integrity.test.js` (IG1–IG11),
  `coord-publication-rules.test.js` (PM1–PM9, including the worst-case fanout, serialized competing operations and
  the database rules behind the guards, each alone). Final review: the supersession sequence (PB13), the corrective
  ending (PB14), current eligibility at five levels (PB15, PB16), waiting shares and the corrective scenario (SH12,
  SH13), authoritative serving (PG13, PG14), recorded uncertainty and its rules (IG9, IG10), every other executor
  effect tried (IG11), the corrective ending behind its guard (PM9).
  The helper `coord-publication-synthetic.js` (LABELLED) builds accepted versions and runs synthetic executors; the
  synthetic domains `syn_pub` and `syn_list` are in `coord-synthetic.js` (their kinds registered only by `pubWorld`).
  Existing tests changed only where 0011 changed behaviour or shape: event pins gain `publication_id`, schema 11 probes,
  action and migration lists, the D7 withdrawal (CS6), the consent rule's text, the staged share and unshare rules
  (EF10, XR7, XC4), the claim's applicability text (XC12, SN9), invalidation's 11 statements (SN10, SN11, SN15).
- **Evidence class.** node:sqlite and Node WebCrypto only; the synthetic providers' behaviour is an assumption (P8,
  P9). Nothing ran on workerd, deployed D1, Drive or KV; concurrency is serialized transactions only (P2).

## Audit corrections (009B)

Migration 0012 (schema version 12; precondition exactly version 11; 0001 to 0011 byte for byte) and one new library on
no route, `coord-publication-reads.js`. The contract is COORD §4.13 ("009B corrections") and §10.1 (Time); these are
implementation notes for the 009A audit findings C1, H1, H2, M1, M2, M3, L2, L3 and the consent decision of
2026-12-18.

- **0012.** Action `removal_reissue` and its producer (`snapshot_unshare`). Replaced by name, each its predecessor with
  only the stated edits (AC2 pins them): 0009's `coord_events_execution_shape` (the reissue names an effect, by a
  steward), and 0011's `coord_effects_publication_scope` (an unshare from a reissue), `coord_effect_attempts_publication`
  and `coord_effects_reopen_applicable` (an unshare inapplicable only under a live publication exposing files; a share
  waits while a sealed verification is doubted) and `coord_publications_end_matches` (a supersession event used once;
  `ineligible` also while doubted). New: `coord_effects_reissue_matches`, `coord_effects_removal_kept`,
  `coord_publications_consented`. AC1 pins the objects.
- **Removals.** coord-effects.js: `EXPOSED` counts only `listing_with_files` publications; `REMOVAL` (resolved, needed,
  carried) and `removalOpen`; `REISSUE` is the reissue's one statement and its posts. coord-effect-controls.js:
  `cancelEffect` refuses unshares (`removal_mandatory`); `reissueRemoval` (5 statements). coord-effect-reads.js:
  attention adds open removals.
- **Integrity.** coord-eligibility.js: `doubted` (moved from coord-rechecks.js, same SQL) and `integrityClear`, used by
  serving and the projection document (coord-projection.js), share eligibility (`ELIGIBLE`, hence `WAITS` and
  `REOPENABLE`) and the `ineligible` ending (coord-publications.js). `domainEligible` is split into `DOMAIN_PARTS`,
  composing the same SQL text.
- **Steward read.** `ineligiblePublications` (coord-publication-reads.js), keyset pages of 25 over the publication id.
- **Runner.** coord-op.js: checks may declare `lower: true` (the claim's `effect_not_due`, both observations'
  `lease_active`, the executor quota); the diagnosis reads them also one second earlier, and a refusal that explains
  answers the check's own error. Spec SQL with a double quote or a `main.`/`temp.` prefix is a TypeError.
- **Consent.** coord-domains.js refuses a publishing domain with no consent; coord-publications.js adds
  `consent_required` and the post-condition `consents >= 1`. coord-decisions.js restates the review minimum, conflicts
  and consent requirement as post-conditions.
- **Tests.** New: coord-removals (RM1-RM14), coord-uncertainty (UC1-UC10), coord-publication-reads (IR1-IR4),
  coord-clock (CK1-CK10), coord-audit-rules (AC1-AC3); added PM10, PM11, DM10, DC23, DC24, U7, SH14-SH16. Existing tests
  changed only where the correction changed behaviour or shape (SH12: the final authorization below): schema 12 probes
  and version lists, action, producer and migration lists, the C11 module list, PM1 pinning its prefix, and IG9, whose
  uncertain-finding assertion follows the reversed decision.
- **Evidence class.** node:sqlite and Node WebCrypto only; nothing ran on workerd, deployed D1, Drive or KV.

Final review corrections (009B, decided 2026-12-18):

- **Pre-call sharing applicability.** coord-shares.js `shareOrder` reads the share's publication's integrity
  (`integrityClear`) too: a share that still applies but whose publication has an unresolved uncertain finding is
  refused `publication_ineligible`, however early it was claimed, so the executor makes no call and sends no report;
  after the lease an observation finds nothing made, the effect is pending after the backoff, and its claim waits while
  the finding stands. A call already under way when the finding is recorded may land: it is recorded as it happened,
  serving leaves the publication out, `ineligiblePublications` lists it, and the steward's `ineligible` ending writes
  the unshares that remove it; a later intact finding reopens and recreates nothing. UC7, UC8. Standing: see the final
  authorization below, which replaced 008F.4's in-lease rule.
- **Removal-duty ordering.** `REMOVAL.carried` and 0012's `coord_effects_reissue_matches` no longer compare creation
  times (a second holds many events). An unshare is carried when a `removal_reissue` names it, when a later ending (a
  publication of a greater `closed_gen`) wrote an unshare of the same verification, or when another unshare of it is
  outstanding (pending, claimed, unknown, or blocked with attempts left: the database counts the first three), in any
  order. A done unshare counts only as its own reissue or a later ending's. Each snapshot has at most one open removal,
  the head of the latest ending's chain; a reissue is refused (`removal_outstanding`) while any other unshare of the
  snapshot is unresolved, so it never runs beside an unobserved one, and competing reissues give one. RM10-RM14; RM6
  now forces the carried check by its new text.
- **Clock boundary.** No code change; CK6-CK10 pin the M1 diagnostic: two seconds stay `coord_inconsistent`, a commit
  at the boundary is applied (and replayed from its event after a lost answer), the guard's text reads only its own
  clock and credential expiry is never read early, a failed store call stays `outcome_unknown`, and a committed change
  stays `coord_inconsistent`, never a refusal, even when the store misreports its row counts.

Final authorization (009B, 2026-12-19):

- **Standing before every new share call.** `shareOrder` reads the claim's own wait, `ELIGIBLE` from coord-effects.js
  (standing and integrity), in place of `integrityClear` alone. A share claimed while eligible makes no provider call
  once a sealed consenter is restricted, suspended or permanently revoked: refused `publication_ineligible`, nothing
  written, no report, an observation after the lease, then it waits at its claim. A publication ended by a consent
  withdrawal or a termination, and a domain that no longer allows it (wording, exposure, consent requirement), still
  answer `inapplicable` (terminal) and outrank the wait. A standing change ends no publication; a waiting share runs
  if eligibility returns while the publication is live; a revocation waits for the steward's `ineligible` ending. A
  call already under way may land, is recorded as observed, and is removed by that ending; restoration afterwards
  reopens and recreates nothing. The read narrows the race and cannot remove it. Tests: SH12's in-lease segment
  rewritten to the new rule (coord-shares.test.js); SH14 (restriction, suspension, revocation), SH15 (calls under way,
  a lost answer, restoration after the ending), SH16 (an ending or the domain outranks the wait); UC10 (integrity and
  standing both clear before a call).
- **Pilot prerequisite (009A finding L8).** Before any private pilot: executor credential custody; steward and executor
  credentials held separately; a credential-holder inventory; revocation and incident procedures (another steward
  revokes at once the executors of a restricted, suspended or revoked steward); removal verification independent of
  the reporting executor. An executor's report or observation of a removal does not by itself prove the provider
  removed the access (COORD §15).
- **Verification.** Relay 798/798 (794 + SH14-SH16, UC10); reverse trigger order 798/798; Mother Python 243; schema 12;
  0001-0011 byte-identical to `65db793`, 0012 unchanged by this pass; fresh migrations 0001-0012, three lifecycles,
  largest transaction 13 statements (cap 16). SH12, SH14 and UC10 fail against the integrity-only `shareOrder`. Scratch
  mutants: removing the eligibility read (SH12, SH14, UC7, UC10), ignoring the `inapplicable` precedence (SH16, UC9)
  and reading standing alone (UC7, UC10) are killed; extending the refusal to unshares is equivalent (`ELIGIBLE` is 1
  for every non-share). Evidence class: node:sqlite and synthetic providers only. No Worker bundle was built (esbuild
  unavailable offline); the static import closure from `index.js` (15 modules) reaches no COORD operation library.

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

Deferred test maintenance: `test/security.test.js` 'limits are fixed windows' reads the wall clock (`Date.now()`) and
expects a second not to tick over between its reading and the relay's; under load it can, and the test fails without a
defect. It predates COORD and is left as it is; the COORD mutation runs re-run a failure of that test alone.

For a dashboard drag-and-drop deploy (Direct Upload), which takes a single `_worker.js` file but not the module
folder: `npm run upload` bundles the worker into `upload/_worker.js` (esbuild) next to the HTML pages and `relay.css`;
drop the `upload/` folder. The deploy is run by a human after review.
