# COORD v1: shared coordination contract

This contract covers the shared coordination foundation of the Longevity Mothership: research identity, scopes and
roles, the codes that grant them, the credential lifecycle, and the audit of authoritative changes. COORD is versioned
separately from WIRE v4 (§2), and this document changes no WIRE route, message, token, KV key or limit.

**Status (2026-12-18, 009B).** Nothing in COORD is in production or ready for it, and this contract is ahead of the code:

| | What |
|---|---|
| Implemented locally, as operation libraries on no route (node:sqlite and Node WebCrypto evidence only) | migrations 0001 to 0012 (schema version 12; 0012 the 009A audit corrections, §4.13): research identities, the kind and action registries (no kind is registered), codes, role grants, kind initialization, restriction and suspension records, permanent code voids, projects, membership offers and memberships, project grants and project role codes, scientific subjects and their immutable versions with stored content and contributors (§4.7), independent reviews, exact-version consents and scientific decisions with their evidence (§4.8), executors and their effect types, the effect-producer registry (0010 registers the three snapshot producers), external effects, execution attempts and observations with every lifecycle rule (§4.10), project artifact source scopes, artifact verifications and the review and decision artifact evidence (§4.12), publications, their sealed evidence, projection generations and integrity rechecks (§4.13), and audit events with their integrity triggers, and the effective-authority views (kind and project); the static domain registration and integration (§4.1, §4.7, §4.9: a domain's menus and choices, its successor policy, its requirements of a decision and its records of a decision; no domain is registered); the storage adapter (§11, with its one exemption for scientific content); the scientific content check and digest (§4.7, §13); research-credential verification, the read-time identity check and the credential minter; executor-credential verification, its minter and its actor check (§4.10); the outbox statement builders, used by subject and version creation, the verification request and every publication change (§4.10, §4.12, §4.13); the consent-withdrawal check of a restricted or suspended identity (§4.13); the deployment-level execution hold (§4.11); request nonces, fingerprints and code digests (§10.1); the COORD secret checks; the protected-change runner (§10.1); the strict request-field check (§10.1); and the operations: bootstrap issuance, cancellation and redemption; enrollment and its recovery; steward and operator code issuance and cancellation; role-code issuance and redemption, revocation and renunciation; restriction and its lift; suspension and reinstatement; permanent self-revocation; credential rotation and its recovery; project creation; membership offers, their cancellation and acceptance, leaving and removal (§4.6); project role-code issuance, cancellation and redemption, project role revocation and renunciation (§4.3); scientific subject and version creation (§4.7); reviews, their supersession and withdrawal, consent and its withdrawal, and scientific decisions (§4.8); executor creation and revocation (§4.10); effect claims, attempt reports and observations, and the stewards' cancellation and requeue of effects (§4.11); the executor's execution reads and the stewards' execution report (§4.11); source scope assignment and end, the verification request, the snapshot order, the verified report and the invalidation of a verification (§4.12); publication requests and withdrawals, replacement consent, read-only integrity rechecks, the projection refresh, the projection report and observation, the share order, the relay-side projection write and the serving check over a passed KV binding (§4.13) |
| Not implemented: endpoints | every public endpoint for those operations: HTTP paths, request parsing, statuses, throttling (O14). The only COORD route is `GET /coord/info`, and no route reaches an operation library |
| Not implemented: reads | the authorized reads the endpoints need first (roles, outstanding codes, the generation, restriction revision and record ids, the live suspension id; projects, offers, memberships and the membership revision; project grants, outstanding project codes and the project-role revision; subjects, version heads, versions with their content and contributors; reviews, consents and whether each still counts, the moderation and consent revisions, the qualifying evidence and decisions), and audit reads (O13) |
| Not implemented: kernel and services | a real Drive adapter and its protected snapshot location (§4.12, P8) and a real share adapter (§4.13, P8), a KV binding and the public read path (§4.13, P9), replacement snapshots of an accepted version (none authorized), scientific retraction, project closure, the outbox and reconciliation services, general credential recovery (§9.2), and every Gazette and Geroprotectors capability |
| Not verified on the platform | nothing has run on workerd or on deployed D1. Every [VERIFY] item and gates P1, P2 and P5 (§15) are open; concurrency is shown only by sequential interleaving on node:sqlite |
| Not configured | `relay/wrangler.toml` binds no `COORD_DB`, no COORD migration has been applied to any D1 database, and `RESEARCH_TOKEN_SECRET`, `COORD_BOOTSTRAP_SECRET`, `COORD_OPERATOR_SECRET` and `COORD_EXECUTOR_SECRET` are set in no environment, and no KV namespace holds a `coord:pub:` key. Without the binding every COORD path answers 503 `coord_not_configured` |

It finalizes the identity and authorization policies ID-1…ID-8 (decided 2026-12-06, with the final clarifications
recorded in §17). It also records the approved
direction taken from the Consolidation 06 proposal and from the Task 007 decisions D1–D8 (2026-12-06). It does not
specify every future endpoint. The version, review, decision, task, Gazette and outbox interfaces each get their own
focused review before they are built (§1.3).

## 0. Reading this contract

Each rule carries a label.

| Label | Meaning | Code may rely on it |
|---|---|---|
| **POLICY** | approved policy | yes; changing it needs a new decision |
| **DIRECTION** | approved architectural direction; names and shapes may still change | as a direction; the proposal that implements it fixes the shape |
| **OPEN** | implementation detail not yet decided (a recommendation may be given) | no; decide it in the proposal that needs it |
| **DOMAIN** | domain-specific behaviour deferred to the domain's own integration (Gazette, Geroprotectors) | no |
| **DEFERRED** | a capability deliberately not provided now | no; it must not be built under another name |
| **VERIFY** | holds in local tests; relying on it in production needs a platform check (§15) | locally only |

| Source | Where | Used for |
|---|---|---|
| Consolidation 06 proposal | `plsi-investigations/consolidation-06/` (outside this repository): `COORD-v1-proposed.md`, `technical-design.md`, `security-and-trust-model.md`, `lifecycle-and-state-models.md`, `architecture-decisions.md` (ADR-nnn), `platform-verification-plan.md`, `gazette-migration-plan.md`, `engineering-backlog.md` | conventions, token, identifiers, threat model, gates |
| Task 007 decisions D1–D8 | user decisions, 2026-12-06 | kernel boundary, scopes, executor role, closed enrollment, Gazette pilot, test store, branch base, PLSI credential storage |
| ID-1…ID-8 and their final clarifications | user decisions, 2026-12-06 | §4–§10, §14, §17 |
| Platform verification (task P8) | plan accepted 2026-12-06, built on gates P0–P16 | §15 |
| canon-v1 | `contracts/canon-v1/README.md`, `contracts/canon-v1/vectors.json` | §13 |

Where this contract and the Consolidation 06 proposal differ, this contract wins. §12 and §16 list the parts it
supersedes.

## 1. Architecture boundaries

### 1.1 Kept [DIRECTION]

| Boundary | Rule |
|---|---|
| Shared kernel | subject-independent. Identity, scopes, roles, codes, audit and (later) versions, reviews and decisions know nothing about compounds, tasks or publications |
| Domain guards and effects | trusted code, explicitly registered for each supported project kind and reviewed in this repository like any other code |
| Gazette | owner-led collaborative research: an owner, members, consent bound to a version, and a listing; no task allocation |
| Geroprotectors | a separate workflow for compound evidence and communal tasks. Task allocation, leases, fences, quotas, plans and task credit live in its module, not in the kernel |
| Authority | D1 on the existing relay is the proposed authoritative transactional store for coordination state |
| Interface | the existing Cloudflare Pages relay (`relay/`) is the proposed HTTP interface; there is no standalone server |
| Artifacts | Google Drive holds scientific artifacts; it is never authoritative for coordination state |
| Public reads | KV holds public projections and caches, keyed by generation; never coordination state |
| Research | agents stay decentralised on contributors' and stewards' machines; the relay runs only deterministic checks |
| MCP | deferred |
| Legacy invitations | activation of the email invitation workflow is deferred; Gazette collaboration will use membership offers bound to one identity (§4.6; 008E Phase A D-E2 replaced the membership codes once planned in §8) |

### 1.2 Excluded [POLICY]

The contract excludes:

- pseudo-tasks (a Gazette publication is not a task);
- SQL or query fragments supplied by a client;
- dynamically loaded plugins;
- a general-purpose workflow engine;
- a global scientific steward;
- a standing application-level administrator.

### 1.3 Needs its own focused review before it is built [OPEN]

Two interfaces need their own review: the shared version, review and decision interfaces, and the shared transaction
interface through which registered domain guards and effects join an authoritative transaction. [008E] Both have had
it and are local: versions (§4.7), reviews, consent and decisions (§4.8), and the static domain integration (§4.9).

The Consolidation 06 kernel (`prototype/kernel/schema.sql`, `technical-design.md` §5–§6) is reference material, not
normative. It couples versions and decisions to tasks (`submissions.task_id`, `versions.fence NOT NULL`, a decision
that needs a submitted assignment), and it carries Geroprotectors task policy in `projects`.

## 2. Conventions [DIRECTION]

These are carried from §1 of the Consolidation 06 proposal, except where noted.

| Topic | Rule |
|---|---|
| Versioning | separate from WIRE v4: a COORD change never forces a WIRE bump. `GET /coord/info` reports `coord_version: 1`. An additive change keeps v1; a breaking change uses a new path prefix |
| Transport | HTTPS with JSON bodies; responses carry `content-type: application/json` and `cache-control: no-store`, as in `http.js` |
| Authentication | research token only (§3.3). Install (`plsi1`) and professional (`plsp1`) tokens, `ADMIN_KEY` and `INTAKE_KEY` are refused on every COORD route. Research tokens are refused on every WIRE route |
| Authorization | from authoritative server state only (identities, roles, restrictions, memberships, authorship rows); never from a request body or a claim made by the client |
| Errors | `{ok: false, error: "<snake_case>"}` in the WIRE §4 style. Error codes for the operations here are OPEN. No refusal echoes a secret, code, nonce or body |
| Not configured | without the D1 binding, every COORD route answers 503 `coord_not_configured` |
| Clock | the service clock, read inside the authoritative transaction, decides every expiry and window (codes, replay). Client clocks are never compared |
| Idempotency | every protected change carries a request nonce, and the identical request is answered from its committed event, never applied twice (§10.1, D8). Natural keys (ADR-023) are still enforced, each by its own guard and database rule. No replay returns a credential. A lost credential comes back only through the commit-reveal recovery of §9.4, within 900 seconds of the commit on the service clock: enrollment's (D3, 008C.2) and rotation's (L8, L9, L13, L16, 008D.3; `recoverRotation`, which writes nothing). The identical enrollment sent again after its commit is acknowledged with no credential and no research id; the identical rotation is refused `credential_outdated`, never acknowledged (L16). Remaining limits: both recoveries are local operation libraries on no route; there is no general credential recovery (§9.2, §9.3); where PLSI keeps the credential and the nonces is undecided (Task 007 D8, §9.2); a service clock set back inside the window is not noticed, and a database restore can bring back a superseded credential or an ended recovery (§9.4, §15) |
| Logging | the relay logs no body, credential, code, nonce, email or IP address (the existing relay rule) |
| Evidence | every claim about behaviour names its evidence: node:sqlite (local tests), local workerd, or deployed (Task 007 decision D6). Only node:sqlite is authorized now; there is no Miniflare dependency |

## 3. Research identity

### 3.1 Separation [POLICY]

A research identity is a research id (`r_` followed by 32 lowercase hex digits, 34 characters in all, encoding 16
cryptographically random bytes; minted by the relay, never reused) with a unique handle. The handle format stays as
the Consolidation 06 proposal gives it: `[a-z0-9_-]{3,32}`, never an email address or instance name. The id length
was amended on 2026-12-11 from 24 hex digits (96 bits), before any identity existed.

A research identity is separate from every health and installation identity. It is never derived from, sent with or
stored beside `install_id`, the contributor pseudonym or the professional `pid`.

An enrollment code proves possession of the code, not a real-world identity. Nothing in COORD verifies who a person
is.

### 3.2 Identity status and restrictions [POLICY]

| State or record | Set by | Effect | Reversible |
|---|---|---|---|
| `active` | enrollment (§8.2) | the identity may act within its roles and restrictions | — |
| restricted in kind *k* | an effective steward of kind *k* (§4.3) | no effective authority in kind *k* or its projects, so it counts as no steward there; every kind-scoped read and protected change in kind *k* is refused (D7), except the withdrawal of its own consent (§4.13, F14). Operations on the whole identity are not kind-scoped and stay separate (§9.1) | yes, by an effective steward of kind *k* |
| `suspended` | the operator, exceptionally (§7, §9.1) | every protected operation is refused, except the withdrawal of its own consent (§4.13, F14); no effective authority anywhere | by the operator only |
| `revoked` | the identity itself (§9.1) | permanent: every protected operation is refused; the id and handle stay reserved; attribution is kept | never |

[008D.1, 2026-12-12] Storage (migration 0004):
- status and the lifecycle generation `gen` (0 at creation, one more at each suspension, reinstatement and permanent
  revocation) are on `coord_identities`;
- restrictions are permanent records in `coord_kind_restrictions` (`x_` ids, live until lifted), in initialized kinds
  only;
- suspensions are permanent records in `coord_suspensions` (`s_` ids, live until reinstated);
- roles are in `coord_roles`.

Every change of status, credential version or generation is tied to the one event that produced it (relay/README.md).
The operations that restrict, lift, suspend, reinstate and revoke are 008D.2; rotation is 008D.3 (local since
2026-12-13, on no route: `coord-rotate.js`, §9.1, §9.4).

[008D.2, 2026-12-12] Those five operations exist locally, on no route (`coord-restrict.js`, `coord-suspend.js`,
`coord-revoke.js`; relay/README.md). Reasons come from fixed lists (D7; contents decided 2026-12-12), kept in
`relay/public/_worker.js/config.js` and changeable without a migration while each code keeps the `[a-z_]{1,32}` format:
- a restriction: `conduct`, `security`, `inactive`, `error`, `other`;
- a suspension: `security`, `conduct`, `legal`, `holder_request`, `other`.

A malformed reason is `bad_request`; a well-formed one not on the operation's list is `reason_unsupported`. A reason is
stored on its record only, never on an event or in an answer.

[POLICY, 008D.2 final review, 2026-12-13] An effective steward of the kind may lift a restriction whatever the status
of its subject, a permanently revoked identity included. Lifting one restores nothing a revocation ended: the identity
stays `revoked` at the same generation and credential version, every credential version stays refused, its grants
still count nowhere (the effective-authority view requires `active`), its voided codes stay void, and enrollment
recovery stays unavailable (test RV15). Revoked stays final.

Deferred integrity hardening: `coord_identities.created_at` has no rule that keeps it fixed. Application SQL never
writes it after enrollment, and enrollment recovery compares it with the enrollment event, so a change fails closed.
Making it immutable needs its own migration; 0004 is not reopened for it.

### 3.3 Credential [DIRECTION]

```
Authorization: Bearer plsr1.<b64url(rid:tv)>.<b64url(sig)>
sig = HMAC-SHA256(RESEARCH_TOKEN_SECRET, "v1r:" + rid + ":" + tv)
```

Here `tv` is the identity's current credential version. A token is valid only while its `tv` equals the stored
version. Rotation increments the version (§9.1), and v1 tokens carry no expiry.

[008D.3, 2026-12-13] Current and superseded credentials:
- the credential check (`credential()`) verifies the signature only and reads nothing, so a superseded token still
  parses. Every ordinary operation and read then requires the stored version, inside its own transaction or read
  (`actorCheck()`, `identity()`): a superseded credential is `credential_outdated`, one above the stored version
  `unauthorized`;
- the one exception is rotation recovery (§9.4). It accepts the credential that the rotation being recovered
  superseded (version current − 1), only through the accessor `credentialOf()`, used by that operation alone, and only
  together with the recovery nonce, within the window. It authorizes nothing else, and no other operation reads a
  credential's fields this way;
- a replacement is minted as `HMAC(RESEARCH_TOKEN_SECRET, "v1r:" + rid + ":" + (tv + 1))`, the same format, from the
  same secret, never from the bootstrap or operator secret. Nothing stores it: it is derived again when recovered;
- [008D.3 final review, 2026-12-13] the key that mints a replacement is the key that authenticated the credential.
  Rotation and its recovery mint only through `successorMinter()` (`research-auth.js`). It signs the credential's
  `v1r:<rid>:<tv>` again with the minting key and compares the result, in constant time, with the signature the
  credential's own token carried; only then does it mint `(rid, tv + 1)`. Otherwise the answer is `unauthorized` (what
  the credential check would answer under that key), before any store call. Keys compare as HMAC uses them, as the
  secret-separation check compares secrets (§9.1). The signature is held in a module-private `WeakMap` beside the
  existing brand, in memory only. It is never exported, stored, logged, put in an event or fingerprint, or answered,
  and `credentialOf()` does not return it. A credential object is still exactly `{rid, tv}`, and an object that the
  credential check did not make is still refused.

`RESEARCH_TOKEN_SECRET` is a relay secret, separate from `TOKEN_HMAC_SECRET`, `ADMIN_KEY`, `INTAKE_KEY` and the
bootstrap secret. Rotating it invalidates every research credential at once. While no recovery mechanism exists
(§9.3), that also ends every identity's access, so it is a response to compromise only.

### 3.4 The protected-mutation check [POLICY]

Every operation that changes authoritative state verifies the following inside the same authoritative transaction as
the change:

1. the token's signature, and that its `tv` equals the identity's current version;
2. the identity's status (`active`), and every restriction that applies to the operation's scope (a consent withdrawal
   admits `suspended` and a restriction too, and nothing else does: §4.13, F14);
3. the actor's effective authority for the operation (§4.4);
4. any guard the operation carries: last steward (§5), single use (§8), once-only initialization (§6).

A check made before the transaction and not repeated inside it does not count. The single exception to step 1 is the
replay of a rotation response (§9.4), which authorizes nothing else. Reads verify steps 1 to 3 at read time.

## 4. Scopes and roles (ID-1)

### 4.1 Scopes [POLICY]

There are two scope types:

- `kind:<kind>` covers every project of one supported project kind;
- `project:<id>` covers one project.

The rules:

- There is no global scope and no global scientific steward. Authority at `kind:<k>` applies to kind *k* and its
  projects only, and never authorizes another kind.
- A kind is supported only when code explicitly registers it, together with its domain guards and effects. No request
  can create a kind. [POLICY, D1, 2026-12-11] A kind is registered only by its own reviewed migration, in the
  `coord_kinds` registry, which also fixes its identifier; migration 0003 registers none. An unknown or unregistered
  kind fails closed.
- A project belongs to exactly one kind, fixed when the project is created. Authority at `kind:<k>` covers
  `project:<p>` exactly when *p*'s kind is *k*.
- The rules for creating projects in each kind are DOMAIN. Whether a project may exist in a kind that is not yet
  initialized is OPEN. The recommendation is no, because project scopes rely on their kind's authority (§5).
- [POLICY, 008E Phase A, D-E1, D-E13, 2026-12-13; local since 008E.1a] A project exists only in a registered,
  initialized kind (O17 decided: no project before initialization), with a random relay-minted `p_` id; its kind never
  changes. A kind's domain is trusted code registered statically by kind (`relay/public/_worker.js/coord-domains.js`):
  it chooses explicitly, from fixed menus, the ownership policy (owner-led: the creator owns; communal: nobody does,
  never a stand-in owner) and who may create projects, offer membership and remove members. A request never selects or
  overrides the domain or its policy. A registered kind with no domain definition fails closed. A domain never bypasses
  identity, scope, authorization or transaction protections, and clients supply no SQL, guard or code. Creation is
  bounded by a per-creator quota counted inside the transaction (§17). [008E.2] For scientific records it also chooses,
  from fixed menus, who may author subjects and versions (the owner, live members, or both), whom a version may
  attribute (current participants, or nobody) and whether a version may reference external artifacts (§4.7). [008E.3]
  For adjudication it chooses how many distinct independent reviewers an acceptance needs (1 to 5), which members also
  conflict (live members, former members, both or neither), whose consent an acceptance needs (the owner, the version's
  contributors, both or nobody) and the agreement texts it accepts; the kernel's exclusions and minimum hold whatever it
  chooses (§4.8). [008E.4] It also chooses whether a version may follow a rejected one, further requirements of a
  decision from a fixed kernel list, and at most two records of a decision in its own tables (§4.9). Each is data the
  kernel turns into its own SQL; none can loosen a kernel check.

### 4.2 Roles [POLICY]

| Role | Confers | Scopes |
|---|---|---|
| `steward` | scientific administration and decisions in scope; at `kind:` scope, also role administration (§4.3) | kind, project |
| `reviewer` | independent review in scope | kind, project |
| `executor` | operational only (Task 007 decision D3). [008F Phase A F1, 2026-12-16] Not a role: an executor is its own principal, a `coord_executors` row created by a kind steward, with its own credential (§4.10). It claims, reports on and observes authorized effects of its kind and types (008F.2); it never creates intent, reviews, decides or approves, and confers no reviewer or steward power. `coord_roles` still refuses an executor grant | one kind and explicit effect types (§4.10); no endpoints and no Drive access yet |

A Gazette project's `owner` and `member` are memberships, not roles. They manage research collaboration and confer no
scientific authority (DOMAIN). Which operations each role unlocks beyond §4.3 is defined together with those
operations (§1.3).

### 4.3 Who may administer what in the initial pilot [POLICY]

| Action | Who | Guard |
|---|---|---|
| issue a steward or reviewer role code for `kind:<k>` | an effective steward at `kind:<k>` | §4.5, §8 |
| issue a steward or reviewer role code for `project:<p>` | an effective steward at the kind scope of *p* | §4.5, §8 |
| revoke another identity's role at `kind:<k>`, or at a project of kind *k* | an effective steward at `kind:<k>` | last steward (§5) for a kind role; a project role has no separate guard (§5) |
| renounce one's own role | its holder | last steward (§5) |
| restrict an identity in kind *k*, or lift the restriction | an effective steward at `kind:<k>`, never in another kind | last steward (§5) for a restriction |
| issue an enrollment code | an effective steward of kind *k*, through their steward grant (D4); or the operator, for a registered kind not yet initialized (§6, D2) | §8 |
| issue a bootstrap code | the operator, with the bootstrap secret | §6 |
| cancel an outstanding code | for a steward's code, any effective steward of the code's kind; for an operator code, the operator (D5) | §8 |
| suspend or reinstate an identity globally | the operator, exceptionally | last steward (§5) for a suspension |
| rotate the identity's credential, or revoke the identity permanently | the identity itself | last steward (§5) for a revocation |
| offer project membership, cancel an offer, remove a member (no membership code: 008E Phase A D-E2) | as the kind's domain chooses: the project's owner and/or the kind's effective stewards (§4.6) | §4.6 |

Nobody else issues, grants or revokes roles:

- not project-scoped stewards, who also never grant broader authority or appoint other stewards;
- not reviewers or executors, who issue no role codes;
- not project owners, who cannot appoint a reviewer or a steward, even for their own project.

No executor role code exists: an executor is created directly by an effective steward of its kind (§4.10; O8).

[POLICY, 008E.1b task approval, 2026-12-14; local since 008E.1b, `relay/README.md`] Project-scoped scientific authority:
- a project grant is a separate record (`coord_project_roles`, migration 0006), never a kind grant, and a project is never
  a placeholder kind. It confers nothing in its kind or in another project and never counts as a kind steward;
- only an effective steward of the project's kind issues, cancels and revokes project role codes and grants. Project
  owners do not acquire that authority; a project steward never appoints another steward, raises its own authority or
  grants a kind role; membership alone confers no scientific role;
- a project role needs no membership, so an external independent reviewer is not made a collaborator to review. Ending a
  membership ends no separately authorized project grant and invalidates no project role code for that reason alone;
  each keeps its own authorization and identity lifecycle rules (§4.4, §4.5);
- leaving a project is not evidence of scientific independence. Historical contributions and conflicts of interest are
  decided with versions and reviews (008E.2, 008E.3);
- a project role code is a role code of the project's kind whose record names the project, bound to one identity, one
  role and the project, for 72 hours (§8.2). A project code never yields a kind grant, a kind code never a project grant,
  and a code of one project never a grant in another project or kind: each refused by the operation, by its pre-commit
  post-condition and by the database's rules, in every insertion form. Issuance, cancellation, redemption, revocation and
  renunciation of the two lanes are distinct actions (§10);
- the kind lane is unchanged: one outstanding kind role code per (target, role, kind) counts kind codes only; one
  outstanding project role code per (target, role, project) is the project lane's own invariant; the issuing grant's
  quota counts both lanes (008E Phase A D-E3).

[POLICY, 2026-12-12] Revoking and renouncing are destructive role operations. Each names the exact grant it ends by its
immutable grant id, and never another grant found by identity, role and kind. Re-appointment creates a distinct grant
with a new id; an ended grant never becomes live again. The rules are in §10.1 (exact record targeting).

### 4.4 Effective authority [POLICY]

An identity has effective authority for role R at scope S exactly when all of the following hold at the time of the
authoritative transaction:

- its status is `active`;
- it holds R at S, or at `kind:<k>` when S is a project of kind *k*, and that role has been neither revoked nor
  renounced;
- it is not restricted in the kind of S;
- that kind is initialized.

A stored role row alone never counts.

[008E.1b] At project scope the two sources stay separate records. A project grant counts only through
`coord_effective_project_roles`: the exact live grant, its holder active and unrestricted in the project's kind, that kind
initialized, the project of that kind, and, for a change, the caller's current credential (§3.4). `coord_project_authority`
lists, for each project, every effective kind grant of its kind and every effective project grant, with its source. A
restriction in the project's kind, a suspension and a permanent revocation each remove effective project authority; a
restriction in another kind does not; a lift or a reinstatement makes a still-live grant effective again, as for a kind
grant. Neither view reads membership or ownership, and no kind-authority check reads either view.

[POLICY, 008E.1b final review, 2026-12-15] `coord_project_authority` has one row per effective grant, not per person.
One identity may hold a role in a project from both sources at once, a kind grant over every project of its kind and a
project grant: both rows stay visible, each with its own grant id, source, record, code and event, and both name the
same research identity. They are one researcher, not two. Ending either grant leaves the other, which keeps giving that
identity the role in the project. Any later count of reviewers, of independent reviewers or of a quorum (008E.3) counts
distinct research identities (`rid`), never authority rows or grants.

Effective authority is the authority the system recognizes from stored identity status, applicable restrictions and
roles. It does not prove that the person still holds their credential or is available to exercise that authority.
Lost credentials remain a recovery limitation (§9.3).

### 4.5 Role-code redemption [POLICY]

A role code grants its role only if all of the following hold inside the redemption transaction:

- the code is unspent, not cancelled and not expired (§8);
- the redeemer is the identity the code is bound to, and passes §3.4;
- the issuer still has effective steward authority at the kind scope that covers the code's scope. A code from a
  steward who has since lost that authority (the role was revoked or renounced, or the issuer was restricted,
  suspended or revoked) grants nothing;
- the scope is still valid: its kind is initialized, and its project exists and belongs to that kind.

Redeeming a role code never creates an identity. A code for a role the redeemer already holds, and a code bound to a
redeemer restricted in that kind, are refused without spending the code.

[POLICY, D4, 2026-12-11] Issuer authority:

- every steward-issued code records the issuer's steward grant, and redemption re-checks that this grant is still
  effective. A grant that has ended invalidates its codes permanently, even after the issuer is appointed again with a
  new grant;
- an identity never issues a role code to itself, and at most one role code is outstanding per target identity, role
  and kind;
- suspension, restriction and permanent revocation of the issuer must keep its affected outstanding codes from ever
  becoming usable again, even after the suspension or restriction is lifted. [008D.1] Such a change voids those codes
  in its own transaction (`coord_code_voids`) and is recorded only once it has. A void is permanent, and a voided
  code never redeems. The operations themselves are 008D.2. [008D.2] Each voids exactly that set through the one
  definition, on no route yet.

[POLICY, 008D review, 2026-12-12] Voids (L1, L2, L3, L18):

- one event voids many codes: one void record per code names the code, the voiding event and that event's time. The
  event records how many it voided;
- a restriction in kind *k* voids, in *k*:
  - the outstanding codes issued through the identity's live steward grant;
  - the outstanding role codes bound to the identity, issued through a live grant;
- a suspension or permanent revocation voids those in every kind, and the outstanding bootstrap codes bound to the
  identity;
- expired outstanding codes are voided too;
- these are never voided:
  - codes issued through an ended grant, which are already permanently dead;
  - operator enrollment codes, which have no bound identity;
  - redeemed and cancelled codes;
- a voided code stays outstanding in its record. It still counts towards quotas and its target's limit until it is
  cancelled, and it may be cancelled. Nothing releases quota automatically;
- a lift or reinstatement revives nothing;
- [008D.1 final review, 2026-12-12] the database refuses to create a role grant or a kind initialization from a voided
  code, even from SQL that never closes the code, in every insertion form, and the whole transaction rolls back. It
  still refuses to mark a voided code redeemed. The code-state model is unchanged. These are integrity rules for
  application SQL, not a boundary against a privileged database operator.

[POLICY, 008C.3 review, 2026-12-12] Role codes:

- at most one role code outstanding per target identity, role and kind is a policy invariant (`code_outstanding`), not
  a quota to tune;
- an outstanding role code counts towards its issuing grant's quota and its target's limit until it is redeemed or
  cancelled. This holds for an expired code, and for a dead one (issued through a grant that has since ended, so it
  never redeems). Nothing cleans codes up automatically;
- an effective steward of the kind cancels a role code through the existing steward cancellation (§4.3, D5);
- a steward who names itself as the target of a role code or a revocation is refused as `target_self`. A holder ends
  its own role by renouncing it;
- each guard keeps its explicit code-type, effective-authority and last-steward checks, even where earlier checks
  already imply them.

**Status.** Kind-scoped role codes (steward and reviewer), their redemption and cancellation, revocation and
renunciation are implemented locally in 008C.3 (`coord-issue.js`, `coord-roles.js`; relay/README.md), on no route.
[008E.1b] Project scopes are built (`coord-project-roles.js`): a project role code redeems only for its bound identity,
naming its project and the role it accepts, while the code is outstanding, unexpired and never voided and its exact
issuing kind steward grant is still effective; the project must exist and be of the code's kind. [008E.1b final review]
Migration 0006's project-grant rule requires the same of the issuer, independently of the operation: the code's exact
issuing grant must be in `coord_effective_roles` (live, its holder active and unrestricted in the project's kind, that
kind initialized), not merely unended, and no later grant of the same issuer stands in for it. Project codes take part
in the voids above unchanged (`coord_voidable` covers every role code), the database refuses a project grant from a voided
code, and a void or an ended issuing grant is never revived by a lift, a reinstatement or a re-appointment. A rotation and
a membership's end invalidate nothing. Executor codes are not built. The evidence is node:sqlite only (§15).

### 4.6 Membership is separate [POLICY]

Future membership policy, for Gazette project membership and any later kind of membership, is kept separate from
roles. A membership confers no role, and a role confers no membership. The rules for membership are DOMAIN.

[POLICY, 008E Phase A, D-E2, D-E4, 2026-12-13; local since 008E.1a, `relay/README.md`] The shared mechanism:
- an identity the kind's domain allows offers membership to one existing research identity, active and unrestricted
  in the kind; only that identity accepts, with its own current credential, naming the offer's id. There is no bearer
  membership code, and an offer never becomes a membership otherwise. Offers expire (72 hours) and are cancelled by
  those who may offer; an expired offer blocks a new one to the same identity until it is cancelled;
- a member leaves; an identity the domain allows removes another member, whatever that member's status. Rejoining is a
  new offer and a new membership with a new id. Nothing is deleted, and ending a membership removes no history,
  contribution, authorship or credit;
- an owner-led project's owner is not a member: it is never offered membership, never leaves and is never removed, and
  ownership never transfers (succession DEFERRED, §9.2). Ownership confers no review or steward authority. While the
  owner is suspended, restricted in the kind or revoked it exercises nothing, and its project can be left stranded;
- a communal project has no individual owner, never a stand-in: membership is administered only by the identities the
  domain's menus name (the kind's effective stewards), and its creator is recorded for the creation quota alone, with
  no authority from creating it;
- an offer and its acceptance are internal authoritative records: no email, no Drive permission (DOMAIN, 008F).

[POLICY, 008E.1a final review, 2026-12-14] Permanent offer invalidation and the membership lifecycle:
- an offer records, at issuance, the lifecycle generation and the restriction revision in the project's kind (§10.1)
  of its issuer and of its recipient, and, for a steward's offer, the steward grant it went through. It is accepted
  only while none of those numbers has moved, the grant is still effective and the domain still allows the basis it was
  issued on. A suspension, a permanent revocation or a restriction in the kind of either identity, or the end of the
  issuing grant, makes the offer permanently ineligible: a reinstatement, a lift or a re-appointment never revives it.
  A credential rotation keeps the generation and a restriction in another kind is not counted, so neither touches an
  offer. Same-second changes are distinct, since both numbers are counts, never times;
- eligibility is decided inside the acceptance's own transaction, so a change committed between the caller's
  authentication and its batch is seen. Every reason an offer cannot be accepted is the one refusal `offer_invalid`,
  which reveals neither identity's standing nor which change ended the offer;
- an ineligible or expired offer is not cancelled silently: it stays outstanding and recorded, and keeps blocking
  another offer to the same identity in the project until an identity allowed to offer cancels it. A fresh offer then
  records the identities' current numbers. An earlier offer never affects a later one or its membership;
- cancellation and acceptance name the exact offer, leaving and removal the exact membership, by immutable id; an offer
  names the membership revision of (project, identity) it was built against (§10.1). A membership ends once, by leaving
  or removal, and stays as historical evidence; rejoining is a new offer and a new membership with a new id. A stale
  request never touches a replacement record;
- every change, replays included, needs the exact schema and the caller's current credential, active and unrestricted
  in the project's kind; the replay of an offer, a cancellation, a removal or a project creation also needs the domain's
  menu to allow the caller now. A committed request is acknowledged from its own event and records, creating nothing;
  the state the change itself consumed (the expected revision, the record's state, an offer's eligibility, the quota)
  is not a replay check. No earlier offer, membership or event establishes current authentication or authorization, and
  a refused acknowledgement says nothing of the original request's outcome. The bootstrap secret, an enrollment and the
  operator run no project or membership action;
- limitations kept for review before any endpoint: an invitee cannot decline an offer (it expires and is cancelled by
  an identity allowed to offer); there is no per-project limit on outstanding offers or members; a restricted or
  suspended member cannot leave until that ends (D7: every change in the kind), to be reviewed; a project whose owner
  can no longer act stays stranded (D-E4);
- before any project or membership endpoint: authorized reads of projects, offers and memberships, each with its own
  policy, and an offer-status representation for them: "expired" and "no longer valid" are not stored states (an
  outstanding offer past its expiry, or one whose recorded numbers moved), so a read derives them without disclosing
  either identity's lifecycle to the other.

[008E.1b, local] Two additions:
- membership and project roles are independent (§4.3): a membership confers no project grant and a project grant needs
  no membership; leaving or removal ends no project grant and invalidates no project role code, and removal keeps the
  ended membership and its events as historical attribution;
- issuer side in the database: a membership is refused, by migration 0006's `coord_memberships_issuer_standing`, unless
  its offer's issuer still has the lifecycle generation and the restriction revision in the project's kind recorded on the
  offer and, for a steward's offer, the exact steward grant it went through has not ended. It reuses the offer's recorded
  numbers and grant, adds no state and changes no 0005 object; the domain-menu part of an offer's standing stays with the
  acceptance guard. Owner-issued and steward-issued offers whose issuer stands are unaffected.

### 4.7 Scientific subjects and versions [POLICY, 008E Phase A D-E5 to D-E9 (2026-12-13) and the 008E.2 decisions and final review (2026-12-15); local since 008E.2]

The subject-independent scientific record (migration 0007, `relay/public/_worker.js/coord-subjects.js` and
`coord-content.js`; details in relay/README.md, 008E.2). No review, consent, decision, publication or external effect.

- **Subject.** A permanent record (`o_`, random, relay-minted) in one project, of that project's kind for ever, created
  with its version 1 by one `subject_create` event. It is never a task, a ticket or a claim, and the kernel gives it no
  domain meaning (manuscript, compound, experiment, claim); it carries no type (decided 2026-12-15: a later migration
  adds one with the first domain that needs it).
- **Version.** Immutable (`v_`, random): its subject, number `n`, exact `parent`, content digest, stored content,
  contributors and creator are fixed by its creating event; nothing is updated or deleted, and a correction is a new
  version. History is linear: version `n > 1` names as parent the exact version `n − 1` of the same subject, and no two
  versions share a parent or a number. The head (current version) is the highest number, derived and never stored, so
  superseding a version changes no row. No branching, merging or version-control system.
- **Identity (D-E5, D-E6, D-E7).** Record ids are random and separate from content identity. Content identity is the
  relay's digest: `sha256:` and the lowercase hex SHA-256 of the version's canon-v1 content text (§13), computed by the
  relay from exactly the text it stores. No request carries a digest: no client computes an authoritative digest before a
  conforming Python canon-v1 passes the vectors, the A1–A3 cases and a differential fuzz. Equal content never makes two
  records one: two versions or subjects may have the same digest and keep their own ids.
- **Content.** One canon-v1 document, a JSON object, sent as its canonical text and read strictly (A1–A3, never
  repaired), at most 16,384 UTF-8 bytes, stored inline with its version through the storage adapter's one exemption
  (§11).
- **Content and digest integrity (final review).** The strict read, the size, the digest, the stored value and the
  post-condition's comparison all come from one validated text that cannot change. Before commit, the stored body must
  equal that text byte for byte, compared through ordinary bound pieces, so no other body commits under the digest. The
  relay alone computes the SHA-256 (the trusted hashing boundary). The database verifies no cryptographic hash; it
  enforces structure: one content row per version, from that version's creating event, a JSON object within the limit,
  declaring the artifact count the version records.
- **Who may create (decided 2026-12-15).** The kind's domain chooses from a fixed `author` menu: the project's owner,
  its live members, or both. Authorship comes from participation, never from a role: a kind or project reviewer or
  steward who is neither the owner nor a member authors nothing, and authoring confers no role. No entry lets every
  identity of the kind author (deferred to a domain review). Any allowed participant may create the next version of any
  subject in the project. The database independently requires the creator to be the owner or a live member.
- **Contributors (D-E8; limit decided 2026-12-15).** Each version records its contributor set in its own creating
  event: its creator (`creator`: the authenticated identity that created it) and up to 20 identities it attributes
  (`attributed`), never more than the version declares. Under the domain's `attribution` choice an attributed identity is,
  when the version is created, the project's owner or a live member, active and unrestricted in the kind
  (`participants`), or nobody may be attributed (`none`); a creator cannot attach arbitrary identities, reviewers
  included. Naming a contributor is the creator's claim: not the named identity's authentication, approval or consent
  (008E.3), and no endorsement; no artificial identity stands for an unidentified person (such credit lives in the
  domain's content). Before commit the set must be exactly the intended one: the creator once as `creator`, each listed
  identity once as `attributed`, nobody else, the recorded count equal. A count alone never suffices. At commit it is
  sealed: no later row, not even through the version's own historical event, and nothing is replaced, updated or
  deleted. Departure, removal, suspension, restriction or revocation of a contributor leaves it as recorded. 008E.3
  excludes every contributor of the exact version from its review and decision.
- **Historical participation.** The records let 008E.3 tell apart: the owner (`coord_projects.owner`), current and
  former members (`coord_memberships`), a version's creator and attributed contributors, contributors of earlier
  versions of the subject, and kind-wide and project-scoped review authority (`coord_project_authority`, by source).
  Leaving a project erases no contribution. Independence and quorum count distinct research identities, never rows or
  grants. Which former members or other conflicts exclude a reviewer is domain policy for 008E.3; nothing here decides it.
- **External artifacts (D-E9).** A version's content may declare references to external files (`artifacts`: name,
  locator, the expected raw-file digest `bytes_sha256` as bare hex, size and media type) where the domain's `artifacts`
  choice allows it. A reference and its expected digest are declarations, covered by the content digest; they are not a
  verified digest, an immutable snapshot or verified availability, and no field can claim any of those. The relay
  fetches, freezes and verifies nothing. A locator is an unverified reference, never an instruction to fetch or trust a
  resource. References change only with a new version. The version records how many references it declares. Since
  008F.3 (§4.12): a new version declares at most 25, each locator of the one class `drive:file/<id>`
  (`artifact_limit`, `locator_unsupported`; until then any printable-ASCII locator was accepted as opaque); its creation
  requires the project's live authorized source (`source_unassigned`; 008F.3 final review) and writes one snapshot effect
  per reference; and it is reviewed and accepted only on the current verification of each.
- **Expected state and replays (§10.1).** A version names its exact parent, compared with the head inside the
  transaction (`state_changed` when another version came first), so a request built on version A never becomes a
  successor of version B; the database's uniqueness rules refuse a second successor on their own. `no_change`
  (approved at the final review) refuses only an immediate successor with its parent's digest and the parent's whole
  contributor set: the same creator and the same attributed identities. The same content with another valid
  contributor set, changed content, and a return to an older version's content each make a new version. Other
  subjects may hold identical content: a digest is never a record identifier, and there is no global digest
  uniqueness. A committed request is acknowledged from its event, naming its own subject
  and version, while the caller is authenticated, active and unrestricted, and may still author; it creates nothing and
  moves no head, and a refused acknowledgement does not tell whether the original committed.
- **After a rejection (008E.4, §4.9).** The domain chooses explicitly whether an author may create the successor of a
  rejected head (`allow`) or not (`deny`: `rejection_final`). Under `deny` the check runs inside the transaction after
  the head check, and is required again before commit of the new version's stored parent, so an omitted guard check
  aborts the batch. It is never a replay check. The rejected version and its decision never change; a successor never
  erases the rejection; an accepted or revised parent takes its successor as before. The policy governs a subject's
  lineage only: there is no global content uniqueness and no reopening.
- **Not here.** Reviews, consent, decisions and withdrawal (local since 008E.3, §4.8), publication, external effects, the outbox, tasks, claims,
  leases, leaderboards and every Gazette and Geroprotectors capability. No operator, bootstrap or enrollment principal
  creates a scientific record. No per-project or per-identity version quota locally: version quotas and storage-abuse
  prevention are endpoint-readiness requirements (O14).

### 4.8 Independent reviews, exact-version consent and scientific decisions [POLICY, 008E Phase A D-E9 to D-E12 (2026-12-13) and the 008E.3 decisions (2026-12-16); local since 008E.3]

The subject-independent scientific adjudication (migration 0008, `relay/public/_worker.js/coord-reviews.js`,
`coord-consent.js`, `coord-decisions.js` and `coord-eligibility.js`; details in relay/README.md, 008E.3). No
publication, retraction, external withdrawal effect, artifact verification or outbox.

- **Exact version.** Every review, consent and decision names one immutable version by its id. Reviews and consents
  echo its relay digest. A consent never applies to another version, equal content included. Only the undecided head of
  a subject takes a review record, a consent or a decision; a consent is withdrawn at any later time.
- **Nothing implies approval.** Not membership, ownership, contributor attribution, the submission of a version, an
  automated critique, an artifact's availability or a role alone. Scientific authority and independence are separate
  requirements, and several grants of one identity make one reviewer or decider.
- **Authority.** A reviewer acts under the exact effective reviewer or steward grant it names, of the project's kind or
  of the project (§4.4); a decider under an exact effective steward grant. Each is recorded. The authority check
  precedes the project lookup, so a caller without it learns nothing about projects.
- **Independence (kernel, every kind).** Neither the project's owner nor any contributor, creator or attributed, of any
  version of the subject reviews or decides it. Decided 2026-12-16: earlier-version contributors are not independent of
  later versions; at the final review this was recorded as a conservative initial policy for the shared kernel, which
  the Geroprotectors domain design may review for long-lived communal records. A domain may also exclude live members
  and/or former members (§4.1); leaving a project is not
  independence where the domain excludes former members, and the Gazette-shaped synthetic domain excludes both. A
  decider's own review never counts for its decision.
- **Reviews.** Recommendations `ok`, `revise`, `reject`; only `ok` qualifies, and a negative review vetoes nothing (the
  decider adjudicates; decided 2026-12-16). Each reviewer has one chain per version: a first review, supersessions each
  naming the exact current record, and possibly a withdrawal, which is final for that version (decided 2026-12-16).
  Records are never changed or deleted; a stale request naming a replaced record is refused.
- **Review capacity (decided at the final review, 2026-12-16).** A version has at most 25 current reviews, of any
  recommendation (configuration, capped by migration 0008): a first review beyond them is `review_limit`. Supersession
  and withdrawal are never limited, and a withdrawal frees its place. Every qualifying review is a current one, so the
  qualifying set always fits a decision's evidence list (25 ids). Before this, a version with 26 qualifying reviews could
  not be accepted at all. Consents need no cap: at most 22 identities' consent can be required (21 contributors and an
  owner who is none of them).
- **Frozen reviews.** No review is superseded or withdrawn after the decision or once a later version exists. Later
  scientific criticism or retraction of an adjudicated version needs its own approved lifecycle; none exists.
- **Requalification (D-E10).** At the decision, each counted review must be current, `ok`, by another identity than the
  decider, independent now and still authorized through the exact grant it was made under (decided 2026-12-16).
  Another grant never stands in. A reviewer restricted, suspended or revoked, or one who has since joined the project
  where members conflict, does not count. The historical review stays.
- **Current eligibility, not a history (final review, 2026-12-16).** Qualification is current state. Restriction and
  suspension end no grant, so a review that stopped counting while its reviewer was restricted or suspended (or, where
  only live members conflict, a live member) counts again once that ends, under the same exact grant; consents alike.
  An unresolved decision naming exactly that evidence, at an unchanged moderation revision, is then decided. There is no
  global eligibility revision. An ended grant (revoked or renounced), a revoked identity, joining where former members
  conflict, and an agreement text the domain no longer accepts end it for good. Any change in the qualifying or counted
  set, at the same count and revision included, refuses the unresolved decision (`state_changed`).
- **Consent (D-E11).** Only an identity whose consent the domain requires gives it, for itself, for the purpose
  `publication`, under an agreement text the domain accepts (decided 2026-12-16: the owner and/or the version's
  contributors; never inferred from attribution). It is never given after a decision (decided 2026-12-16), except a
  replacement, for publication, to the subject's latest accepted version (F15, 008F.4, §4.13). It counts at
  a decision only while live, under a text the domain still accepts, its consenter active and unrestricted in the kind.
  Withdrawal names the exact consent; a new consent is a new record. Unrelated to PLSI setup, installation or Mothership
  consent; no legacy bridge.
- **Restriction and withdrawal (decided 2026-12-16; F14, 008F.4).** D7 is kept for every action but one: since 008F.4 a
  restricted or suspended consenter withdraws its own exact consent with its current credential (§4.13), which ends
  any live publication counting it; it does nothing else meanwhile, and its consent counts at no decision or
  publication. A permanently revoked identity withdraws nothing, and its consents never count again.
- **Decisions (D-E12).** One final adjudication per version, `accept`, `revise` or `reject`. Revise and reject carry a
  reason from a fixed configuration list (decided 2026-12-16); a revision needs a new version for further adjudication.
  Acceptance needs:
  - at least the domain's number (1 to 5) of distinct qualifying reviewers other than the decider, the two-person rule
    holding in every kind;
  - every required consent;
  - for a version declaring external artifacts, the current verification of each, named exactly, with every counted
    review bound to that set (008F.3, §4.12; until then no such version was accepted).

  A domain may add requirements of a decision and records of it in the same batch (§4.9); neither changes these rules.
- **Exact state (§10.1).** A decision binds the version's moderation revision (its review records, consents and consent
  withdrawals; a count, never a time). An acceptance also binds the exact ids of the qualifying reviews and counted
  consents. Inside the transaction the revision must be unchanged and each list equal to the set that qualifies now, so
  a request never applies to evidence its decider did not see. The evidence and the decision are written in one batch,
  and the database rechecks and seals them.
- **Supporting evidence versus the moderation history.** A decision's evidence holds only what it counted: the
  qualifying `ok` reviews and the counted consents. Negative, superseded, withdrawn and non-qualifying reviews are not
  evidence and stay, unchanged and uncopied, in the review history. No review record follows a decision, so the
  version's review records and current reviews are exactly those it was decided beside, and its recorded revision gives
  how many consent withdrawals preceded it. Limitation: events have second-granular times and no sequence, so two or
  more same-second withdrawals of consents the decision did not count cannot each be placed before or after it; the
  counted evidence and the review history are unaffected.
- **Historical versus current.** A decision and its evidence are immutable. A later consent withdrawal, lost reviewer
  authority or a new version changes neither. A decision is not a permission to publish: current publication
  eligibility, which respects current consent and current integrity, and replacement consent after a withdrawal are
  §4.13's (008F.4).

### 4.9 Static domain integration [POLICY, 008E Phase A D-E13 (2026-12-13), the 008E.4 task and its final review (2026-12-16); local since 008E.4]

How a registered domain joins the shared kernel (`relay/public/_worker.js/coord-domains.js`, `coord-eligibility.js`,
`coord-decisions.js`, `coord-subjects.js`; details in relay/README.md, 008E.4). No migration, no production domain.

- **Static and trusted.** A domain is declarative data, defined once in code reviewed in this repository and bound to
  exactly one kind; a branded registry is passed in by the trusted caller. Requests never register, select or
  configure a domain, and supply no SQL, callback or code. There is no plugin loading, workflow engine or domain
  administrator. A domain holds no database binding, statement or transaction of its own; the kernel turns its choices
  into its own SQL. An unknown, malformed or missing configuration fails closed.
- **Shared invariants.** No domain changes:
  - identity, current authentication and standing;
  - kind and project scope, ownership and membership;
  - scientific authority through the exact grant;
  - immutable versions, content and contributors;
  - the independence exclusions and distinct-identity quorum;
  - exact-version reviews and consent, the exact evidence sets and moderation revision;
  - the artifact restriction and one decision per version;
  - expected-state protection, exact-record targeting;
  - the counted effects, post-conditions and the one audit event per change.
  A domain can add a refusal or a record, nothing else.
- **Successors after a rejection.** `after_rejection`, required in every definition: `allow` or `deny` (§4.7).
- **Requirements.** `requires`, a possibly empty list from a fixed kernel list. Each entry belongs to one operation and
  carries the kernel's condition and refusal:
  - `assigned_decider`: a decision only under a steward grant of the project itself (`decider_unassigned`);
  - `participating_creator`: an acceptance only while the version's creator is the project's owner or a live member
    (`creator_departed`).
  They are checked inside the decision's own guard, after every kernel check, from the transaction's own rows, so they
  only refuse. They are deterministic, bounded and read only. They are never replay checks.
- **Pre-commit integrity** (final review, 2026-12-16). Each requirement, and the `deny` policy (§4.7), is stated a
  second time, independently, as a post-condition of what the change stored:
  - `assigned_decider`: the decision's grant is a project grant;
  - `participating_creator`: the decision is no acceptance, or its version's creator is its project's owner or a live
    member;
  - `deny`: the new version's stored parent has no `reject` decision.

  These join the operation's existing post-condition statement, which runs only when the guard applied. A refusal
  keeps its own code; a replay re-evaluates nothing and writes nothing. A guard that omitted the check aborts the whole
  batch before commit (`outcome_unknown`, nothing written). An eligible change commits as before.
- **Records.** `records`, at most two, each a table, the outcomes it records and fields from a fixed list:
  - *The row.* One row the kernel writes into `dom_<kind>_<table>` in the decision's batch, after the decision. It holds
    the decision event and the decision (provenance), the project and the version (scope), and the chosen fields
    (subject, digest, outcome), each from the kernel's expression.
  - *Before commit.* The row's count is asserted, and the post-conditions require exactly one row for the event or the
    decision, with the decision's values. Any failure aborts the decision whole. A replay writes nothing.
  - *Ownership.* A table name has one reading (no underscore in `table`), so it never names another kind's table or a
    kernel table. Records only append; no update, deletion or external effect is offered.
- **Statements.** A decision is 7, 9 or 11 of the 16; 5 remain for 008F's outbox inserts and their assertions. A
  version is 9 under either policy. The pre-commit integrity checks add no statement.
- **Trust boundary.** This is confinement by construction and review, not a sandbox:
  - a domain's record tables are created by its own reviewed migration, which the kernel trusts. Each production domain
    migration is reviewed explicitly for:
    - append-only record semantics;
    - exact domain ownership;
    - exact project, version and decision scope;
    - no cross-domain write and no unauthorized write to a shared kernel table;
    - no unexpected trigger side effect;
    - the provenance and uniqueness constraints its records need.

    No trigger in it may bypass these boundaries;
  - domain policy, like every domain choice, has no database rule. The operation enforces it twice inside the
    transaction, in the guard and in an independent post-condition; either alone refuses (for a decision's review
    minimum, conflicts and consent requirement, the post-conditions since 009B, 009A finding L2). The database enforces the
    kernel's minimum;
  - omitting a condition from both, or defining the domain without it, commits the change. That rests on the trusted
    operation code: these checks guard against a defective check in one place, not against malicious repository
    code.
- **Not here.** Domain requirements of other operations, domain reads, the outbox and every external effect (008F),
  and any production domain (each needs its own review: Gazette, Geroprotectors with D-E16).
- **For 008F.** 008F needs these from this boundary:
  - authorized creation of external effects, and an outbox row written atomically with an applicable decision (the
    statements left free);
  - an executor authority independent of scientific authority, with idempotent execution and reconciliation;
  - trusted locator handling, artifact verification and immutable snapshots;
  - current publication eligibility and publication withdrawal;
  - consent withdrawal during a restriction or suspension, and replacement consent after a historical acceptance.
  There is no generic external workflow engine: adjudication stays separate from execution.

### 4.10 Executors and the transactional outbox [POLICY, 008F Phase A F1 to F6, F18 and F19 and the 008F.1 decisions (2026-12-16); local since 008F.1]

The decisions and their refinements are recorded outside this repository
(`plsi-investigations/consolidation-06/008F-phase-a-decisions.md`). Migration 0009 holds the schema of 008F.1 and
008F.2. The operations that claim, report, observe, cancel and requeue are 008F.2's (§4.11); artifact verification is
008F.3's (§4.12: migration 0010 registers subject and version creation and `artifact_verify` as the producers of
`artifact_snapshot`) and publication 008F.4's.

**The executor principal (F1).**
- An executor is a row of `coord_executors`: never a research identity, a role or a role holder. There is no executor
  role grant or role code (`coord_roles_no_executor` stays). This amends D3's representation, keeps its substance and
  settles O8.
- Its id has the actor format (`r_` and 32 hex digits), because `coord_events.actor` admits nothing else without a
  rebuild of the event table, which is not done. Research ids and executor ids share one namespace and never overlap.
  The operations check both tables before writing (`id_collision`, for executor creation and enrollment alike). Two
  rules refuse an executor with a research identity's id, and a research identity with an executor's.
- Events name executors in `executor_id`:
  - on `executor_create` and `executor_revoke`, the target;
  - on `effect_claim`, `effect_report` and `effect_observe`, the actor itself.

  Each event row therefore says by itself whether its actor is an executor, and `subject` stays research-only. An
  executor id is never usable as a research identity: a research credential for it names no identity
  (`unauthorized`).
- No scientific or administrative table references `coord_executors`. The seventeen actor-bearing columns of 0002–0008
  reference `coord_identities`, so foreign keys alone keep an executor out of every membership, ownership, authorship,
  consent, review, decision, grant, code, restriction and suspension. That deployed D1 enforces them is P1 (§15).

**Credential and lifecycle (F1, F3).**

```
Authorization: Bearer plsx1.<b64url(xid:tv)>.<b64url(sig)>
sig = HMAC-SHA256(COORD_EXECUTOR_SECRET, "v1x:" + xid + ":" + tv)
```

- **Separation.** Its own prefix, signing domain and secret (`executor-auth.js`).
  - `COORD_EXECUTOR_SECRET` is a COORD secret (§3.3): 32 to 64 bytes as lowercase hex. It shares no key material with
    the research, bootstrap or operator secret or any WIRE secret, in any reading; a reuse disables both.
  - One spelling: unpadded base64url that encodes back exactly, compared in constant time.
  - A research credential is refused where an executor's is required, and an executor credential where a research
    one is. Neither module imports the other, and each check accepts only its own branded objects.
- **Version.** `tv` is always 1: rotation is by replacement.
- **The check.** Inside every executor change (`executorCheck()`): the executor exists, its stored version is the
  credential's, it is of the change's kind, it is not revoked, and `now < expires_at` on the service clock.
  Refusals, in order: `unauthorized`, `credential_outdated`, `executor_revoked`, `executor_expired`, `executor_scope`.
- **Issuance.**
  - `executor_create`, by an effective steward of the kind, through their exact steward grant. It names a label
    (`[a-z0-9_-]{3,32}`, unique in the kind for good, never a credential) and a non-empty list of effect types.
  - The credential is minted before the change and answered once, by the change that created the executor.
  - The identical request after a commit answers the executor's id, never the credential, and only while the caller
    is still a steward.
  - There is no recovery: a lost or exposed credential is revoked and replaced. A steward whose creation response was
    lost sends the identical request again, learns the executor's id (never its credential), revokes that executor and
    creates a replacement under a new name; the replacement has a new id and a new credential.
- **Expiry.** 90 days from creation (decided 2026-12-16; `COORD.ttl.executor`). 0009 caps it, so a longer lifetime
  needs a migration. Renewal is by replacement: create, install, revoke the old one.
- **Quota.** At most 10 active executors per kind (decided 2026-12-17; `COORD.quota.executorsPerKind`), counted inside
  the creating transaction: the guard refuses `executor_quota` (after `not_steward`, before `name_taken`) and a
  post-condition checks the count again before commit. Active means neither revoked nor expired by the service clock,
  so a revocation or an expiry frees a place. A replay of a committed creation is answered whatever the count and
  takes no place. Different kinds count apart. It is a capacity limit on live credentials, not a retention policy:
  a revoked or expired executor keeps its row, its name and its history for good, and nothing is deleted. As with the
  other quotas there is no database rule. Endpoint throttling and storage-abuse limits remain separate requirements.
- **Revocation.** `executor_revoke`, by any effective steward of the kind, naming the exact executor. It is final and
  also allowed after expiry. An executor survives the end of its creator's grant.
- **Revoked and expired executors with outstanding attempts.** Revocation and expiry end an executor's actions and
  nothing else:
  - It can no longer claim, report or observe: its credential is refused (`executor_revoked`, `executor_expired`) and
    the database refuses any event it would act in.
  - Its executor row, attempts, observations and events stay, and its attempts keep it as their executor.
  - Neither moves an effect nor closes an attempt. A revocation therefore never establishes that an external operation
    failed: an attempt left open stays open, and its effect stays `claimed`, until the lease ends.
  - After the lease, an observation by a live executor of the kind holding the effect's type closes the attempt as
    `lapsed` and records what it found (observe-first). An `unknown` effect is reconciled the same way. The observer
    need not be the attempt's executor, and its observation is recorded as its own.
  - A replacement has a new immutable id and never acts as the earlier executor: it cannot report the earlier
    attempt (only an attempt's own executor reports it), name the earlier executor in `executor_id`, or reassign an
    attempt. No steward cancels a `claimed` or `unknown` effect.
  - 0009 checks an executor's expiry at the claim, not over the lease. 008F.2's claim shortens the lease to the
    executor's remaining lifetime (§4.11), so a lease never outlives its executor; an attempt left open by an expired
    executor is resolved like a crashed executor's, by an observation from its expiry on.
- **Emergency and restoration.**
  - The operator rotates `COORD_EXECUTOR_SECRET`. Every executor credential then fails at once, and executors are
    re-created.
  - Rotating the secret does not stop a provider operation already in progress.
  - The deployment-level execution hold (F17) is §4.11's.
  - There is no operator action on executors or effects. The operator keeps suspension, reinstatement, the hold and
    secret rotation. A blocked effect is resolved by a steward of its kind; operator review is out of band.
- **Storage.** The credential lives only in the executor host's environment. It is never in Drive, a bot, a log, a
  repository, an event or an effect, and nothing stores it.
- **Residual trust.** Until it is revoked or expires, a stolen credential can claim, report on and observe effects of
  its kind and types (008F.2). It can never create intent, change scientific records or reach another kind.

**Authority (F2).**

| Action | Executor | Research identity | Bootstrap, enrollment, operator |
|---|---|---|---|
| `effect_claim`, `effect_report`, `effect_observe` (008F.2) | its own kind and types only | never | never |
| `executor_create`, `executor_revoke`, `effect_cancel`, `effect_requeue` | never | an effective steward of the kind | never |
| every other action | never | as before | as before |

Each layer enforces this on its own:
- **The runner** (`coord-op.js`). An executor principal runs its three actions and nothing else, and no other
  principal runs them; a mismatch is refused before any store call. An executor's change never inserts into
  `coord_effects`, `coord_effect_producers`, `coord_executors` or `coord_executor_types`. Its fingerprint principal is
  `executor:<id>`, so its request never matches a research identity's.
- **The database** (0009):
  - `coord_events_execution_shape`: the actor is a live, unexpired executor of the event's kind exactly for the three
    executor actions, for every action present and future;
  - attempts and observations come from an executor of the effect's kind holding its type;
  - a steward action changes an effect only under an effective steward grant of the effect's kind;
  - an executor is created and revoked only under one too.

**The outbox (F4, F5).**
- An effect (`f_`, `coord_effects`) is durable, authorized intent that one exact external operation take place. It is
  never execution.
- **Types.** Four, in a fixed kernel list: `artifact_snapshot`, `projection_sync`, `snapshot_share`,
  `snapshot_unshare`. A domain adds none. `snapshot_share` and `snapshot_unshare` were refused until 0011 gave them
  their publication and verification scope (§4.13); a `projection_sync` of a publication change names its generation.
- **Scope.**
  - `artifact_snapshot`: the kind, project, subject and version, and one declared reference (its name). Its locator,
    expected digest, size and media type are copied from the version's stored content; only `drive:file/<id>` locators
    are admitted (F7).
  - `projection_sync`: the kind only.
- **Nothing from outside.** No request field, domain choice or executor report becomes a parameter. No effect holds a
  provider command, code, SQL, URL, credential, secret or email address.
- **Identity.** A random id from the platform CSPRNG, immutable, and the effect's stable internal idempotency
  identity across every attempt. It is not assumed to be a provider's native idempotency key.
- **Producers.** `coord_effect_producers (type, action)`, a registry filled only by reviewed migrations, says which
  actions may create which types. 0009 registers none, so no production change creates an effect.
- **Atomic with its cause.** A producer adds one outbox statement (`outbox()`, `coord-effects.js`) to its own protected
  change. That statement is one `INSERT … SELECT` reading this attempt's event, whatever the number of effects. The
  producer also adds:
  - its exact count assertion;
  - the `id_collision` check;
  - post-conditions, before commit: the event's effects are exactly one intended set. Their number equals the count;
    every id comes from this draw; each is pending and never attempted; and each intended effect is present once,
    with its exact id (a snapshot the id drawn at its reference's position, the sync its own), type, producing event,
    kind, project, subject, version and copied parameters.

  A refused, failed or aborted change leaves no effect and no event. A committed one cannot lose its effects, and a
  replay writes none. Every defective statement within these conditions aborts the whole change: a missing effect, an
  extra one, one for another event, a same-count substitution, a wrong or swapped id, a wrong type, scope, declaration
  or locator (EF5, EF12, each shown at its own condition).
- **Composition.** One producing change has exactly one outbox result. All the types it authorizes, and any number of
  effects, go into that result's one statement under one set of conditions. A second independent result in the same
  change would contradict the first's conditions (each says the change's effects are exactly its own), so such a
  change aborts whole: it fails closed. There is no second exact-set authority in a change.
- **Database rules on insertion.** An effect:
  - starts pending, never attempted, claimable from its creation;
  - names a registered producer's event, of its kind, at its time, and for a version also that event's version and
    project;
  - is never created by an executor's event;
  - is unique per producing event, type and target.

**Lifecycle (F6).** The 0009 rules bind 008F.2's operations in advance:

| From | Event | To | Conditions (database) |
|---|---|---|---|
| `pending` | `effect_claim` | `claimed` | by an executor in scope, once `not_before` has passed; one new attempt numbered `attempts + 1`, open, its lease at most 3,600 s |
| `pending` | `effect_claim` (inapplicable) | `cancelled` (`inapplicable`) | no attempt; applicability is the kernel's condition (008F.2 onwards) |
| `claimed` | `effect_report` | `done`, `unknown`, `failed` (the failure code), or `pending` (a backoff of at most 6 h) | only after the effect's current attempt was closed by this report, by its own executor |
| `claimed` (lease expired), `unknown` | `effect_observe` | `done` (present), `pending` or `failed` (`attempts_exhausted`) (absent), `blocked` (conflict, duplicate, drift) | the current attempt lapsed by this observation at or after its expiry, or already closed `unknown`; never claimed again before |
| `done` | `effect_observe` | `pending` | drift or absence of `projection_sync`, `snapshot_share` or `snapshot_unshare` only |
| `pending`, `blocked` | `effect_cancel` | `cancelled` (`cancelled`) | an effective steward of the effect's kind |
| `blocked` | `effect_requeue` | `pending` | an effective steward of the effect's kind; claimable at once |

- **Every change.** Exactly one transition, by a new event naming the effect, at that event's time. Scope and
  parameters never change. Nothing is deleted, and nothing leaves `done`, `failed` or `cancelled` but the drift
  reopening.
- **Attempts** (`a_`, one per claim). The claim fields (executor, claim event, claim time, lease expiry) are fixed. The
  result fields (outcome, failure code, external reference, closing event) are set once. At most one attempt per
  effect is open, and at most 20 attempts per effect exist.
- **Fencing.** Only the effect's current attempt closes, by its own executor's report or by an observation after its
  lease. A stale attempt never acknowledges or moves its replacement.
- **Observations.** Append-only records of what an executor found. Each names the effect's current attempt or none.
- **Leases.** A lease controls database ownership only; it does not prove that an external operation stopped.
- **Unknown outcomes.** Reconciled by observation before any retry. Retries are bounded. Exactly-once execution across
  D1 and a provider is not claimed.

**Statements (F18).** The limit stays 16. An outbox statement costs 2 (the statement and its count) whatever the number
of effects; its conditions join the change's one post-condition statement.
- **Committed in the tests** (node:sqlite, labelled synthetic producers): executor creation 7 and revocation 5; the
  runner-only producer 5 (one effect); a version creation with its outbox 11 (version creation's 9 + 2; up to 25
  snapshots and the sync); the maximal decision (a syn_lab acceptance, 11) with its outbox 13, writing one effect, the
  sync. No decision in schema 9 can write a snapshot: syn_lab allows no artifact, and 0008 accepts no artifact-bearing
  version until 008F.3. Each of these is undone whole by a failure between any two of its statements.
- **A budget experiment, not the contract:** the same decision with one outbox result written as two counted
  statements (11 + 2 + 2 = 15, one set of conditions) also commits and is undone at each statement; a third would make
  17 and is refused before the store.
- **Calculated, not shown:** an artifact-bearing acceptance is planned at 13 (008F.3); with an outbox statement it
  would be 15.
- Worst-case publication invalidation and corrective-effect fanout are to be tested with 008F.4.

**Trusted code and the database.**
- **The database stands on its own** for:
  - the principal partition and executor liveness, kind and expiry;
  - the id namespace;
  - executor authority, scope and the type seal;
  - effect provenance, scope and parameters, and the locator class;
  - every transition and attempt rule, and the caps (90-day lifetime, 20 attempts, one-hour lease, six-hour backoff).
- **The runner's assertions, before commit** (trusted code, independent of the operation's statements): the outbox's
  exact intended set; an executor's exact expiry and exact type set; the active-executor quota.
- **Trusted operation code alone ensures:**
  - an executor's exact expiry below the 90-day cap, and its exact type set: the database knows the cap, the fixed
    type list and the declared count, never the intended expiry or set (EX7 shows a defect committing with the
    post-condition removed);
  - the active-executor quota (no database rule);
  - that an outbox statement and its count come from one `outbox()` result: an extra effect for another producing
    event, with the count raised to match, is outside every condition (EF12, labelled);
  - the refusal codes and their precedence.

  A defective statement that the post-conditions would catch commits if the post-conditions are also removed. These
  are integrity rules for application SQL, not an authorization boundary (§11), and nothing here protects against
  malicious trusted code that removes both a guard and its assertions.

**Requirements carried forward.** Each later stage meets these.
- **008F.2.** Done locally (§4.11): the claim, report, observe, cancel and requeue operations on the 0009 rules,
  without a new migration; the execution hold; retry classes and backoff; observe-first resolution, including the
  attempts left open by a revoked or expired executor; leases shortened to the executor's lifetime; the executor's
  authorized reads and the stewards' execution report; synthetic provider adapters; lost-response and race tests.
- **008F.3.** Done locally (§4.12): project source scopes and their authorization before any read, snapshot intent with
  each version, snapshots of the exact bytes hashed and independently read back, verification records and their
  invalidation, reviews and acceptances bound to exact verification evidence, and the forward replacement of
  `coord_decisions_artifacts`.
- **008F.4.** Publication records, atomic withdrawal with corrective intent, F14, F15, monotonic generations and a
  platform-verified guard against stale pointer updates.
- **Restore (F17).** The runbook stops claims, quiesces executors, accounts for in-flight provider operations and
  rotates executor credentials. It reconciles effects and publications against trusted evidence, recovers consent
  withdrawals made after the restore point, and needs explicit authorization to resume. Affected publications fail
  closed when that consent history cannot be reconstructed.

### 4.11 Execution, reconciliation and steward controls [POLICY, 008F Phase A F5, F6 and F17 and the 008F.2 decisions (2026-12-17); local since 008F.2]

The operations that move effects through migration 0009's lifecycle (§4.10), as libraries on no route:
`coord-execution.js` (claim, report, observe; the execution hold), `coord-effect-controls.js` (a steward's cancel and
requeue) and `coord-effect-reads.js` (the executor's reads and the stewards' report). No migration is added: 0009's
rules bind every transition on their own, and these operations add the exact state, the policy values and the
post-conditions. Nothing here calls a provider, Drive or KV; the executor runs the external operation between its claim
and its report, and the synthetic adapters of the tests (`relay/test/fake-provider.js`) stand in for providers.

**Operations.** Each change is one protected change (§10.1): exact request fields, a request nonce and fingerprint,
the runner's checks (exact schema, registered kind, current credential), then the operation's checks in order.

[008F.4, 009B] This table states 008F.2. Since then: every one of the four effect types is executable; a claim also
refuses `publication_ineligible` (a share whose publication is not currently eligible by standing or, since 009B, by
integrity: it waits); a share, unshare or sync no longer applicable is cancelled `inapplicable` at its claim, as a
snapshot is; a done share, unshare or sync reopens on drift while it applies; `cancelEffect` refuses an unshare
(`removal_mandatory`, 009B); `reissueRemoval` reissues an open mandatory removal; and `executionReport`'s attention also
lists every open removal (009B). §4.13 states each.

| Operation | Principal | Input (exactly) | Refusals after the form and the runner's | Answer | Statements |
|---|---|---|---|---|---|
| `claimEffect(binding, env, cred, input)` | executor | `{kind, effect_id, attempts, nonce}`: the attempt count expected | before the store: `bad_request`, `execution_held`; then `effect_not_found` (also on a replay), `effect_unsupported`, `state_changed`, `attempts_exhausted`, `effect_not_due`, `target_busy` (008F.4), `id_collision` | `{ok, replay, kind, effect_id, state, attempt}`: `claimed` with `{attempt_id, n, claimed_at, expires_at}`, or `cancelled` with `null` when no longer applicable | 7 |
| `reportAttempt(binding, cred, input)` | executor | `{kind, effect_id, attempt_id, outcome, failure, external_ref, nonce}` | `effect_not_found` (also on a replay), `attempt_stale`, `not_attempt_owner`, `attempt_closed`, `evidence_required` (an `artifact_snapshot` succeeded: 008F.3, §4.12; or a generation's sync: 008F.4, §4.13) | `{ok, replay, kind, effect_id, attempt_id, outcome}` | 7 |
| `observeEffect(binding, cred, input)` | executor | `{kind, effect_id, attempt_id, state, result, external_ref, detail, nonce}` | `effect_not_found` (also on a replay), `attempt_stale`, `state_changed`, `lease_active`, `observation_unsupported`, `attempts_exhausted` | `{ok, replay, kind, effect_id, attempt_id, result}` | 9 (a lapse) or 7 |
| `cancelEffect(binding, cred, input)` | steward | `{kind, effect_id, state, attempts, nonce}`: `state` `pending` or `blocked` | `not_steward` (also on a replay), `effect_not_found`, `state_changed` | `{ok, replay, kind, effect_id, state: 'cancelled'}` | 5 |
| `requeueEffect(binding, env, cred, input)` | steward | `{kind, effect_id, attempts, nonce}` | before the store: `bad_request`, `execution_held`; then `not_steward` (also on a replay), `effect_not_found`, `state_changed`, `attempts_exhausted` | `{ok, replay, kind, effect_id, state: 'pending'}` | 5 |
| `listEffects(binding, cred, input)` | executor | `{kind, view}`: `claimable`, `held` or `unresolved` | `coord_schema_mismatch`, the executor credential's refusals | `{ok, kind, view, effects, more}` | 2 reads |
| `readEffect(binding, cred, input)` | executor | `{kind, effect_id}` | as `listEffects`, then `effect_not_found` | `{ok, kind, effect}` | 2 reads |
| `executionReport(binding, cred, input)` | steward | `{kind}` | `coord_schema_mismatch`, the research credential's refusals, `not_steward` | `{ok, kind, counts, attention, more}` | 3 reads |

Effects outside the executor's kind or types are `effect_not_found`, so an executor learns nothing about them; an
executor credential naming another kind is `executor_scope`. A research credential is never accepted where an executor
credential is required, nor the reverse (both throw before anything is sent).

**Transitions as operated.** Every row is one 0009 edge (§4.10); the policy column is what the operation adds.

| From | Operation | To | Policy |
|---|---|---|---|
| `pending` | claim | `claimed` | expected attempt count; due (`not_before ≤ now`); fewer than `COORD.execution.attempts` (5) attempts; a type with an execution definition (`artifact_snapshot`, `projection_sync`); applicable |
| `pending` | claim | `cancelled` (`inapplicable`) | an `artifact_snapshot` whose version is no longer its subject's undecided head (Phase A §4.2), or whose reference has a current verification (008F.3, §4.12); no attempt; the event names none |
| `claimed` | report | `done`, `unknown`, `failed` (the code), `pending` (backoff) | the caller's own current, open attempt; a retryable code before the last attempt retries, otherwise the effect fails with the code |
| `claimed`, lease ended | observe | `done`, `pending` (backoff) or `failed` (`attempts_exhausted`), `blocked` (the finding) | the attempt closes `lapsed`; by any live executor of the kind holding the type |
| `unknown` | observe | as above | the attempt keeps its `unknown` outcome |
| `done` (`projection_sync`) | observe absent or drift | `pending`, claimable at once | refused at the attempt limit (it could never be claimed again) |
| `pending`, `blocked` | cancel | `cancelled` (`cancelled`) | expected state and attempt count |
| `blocked` | requeue | `pending`, claimable at once | expected attempt count; refused at the attempt limit and while held |

**Claims and attempts.** A claim names the effect and the attempt count it expects. It draws a random attempt id
(`a_`), immutable, and starts attempt `attempts + 1`, open, at the event's time, by the caller. The claim fields never
change; the effect's id stays its stable internal idempotency identity across every attempt. A claimed effect is never
claimed again, whether its lease runs or ended: an ended lease is resolved by an observation first, never by a second
claim because the first executor stopped answering. Two claims built for one state cannot both commit: the second meets
the raised count (`state_changed`), and with that check removed the database refuses a second open attempt. The answer
reads the attempt's immutable claim fields back after commit; if that read fails the answer is `outcome_unknown`, and
the identical request is answered from the event.

**A claim's answer is a historical acknowledgement, never execution authority (008F.2 final review).** The answer,
fresh or replayed, acknowledges the committed claim: the attempt that claim started, with its number, claim time and
lease end as written then. Its `state` is the state that claim set (`claimed`, or `cancelled` when inapplicable), not
the effect's state now; `replay` says it came from the record. The identical request replayed while the lease runs,
after it ended, after a report (success or failure), after an observation lapsed the attempt, after a replacement
attempt (another executor's or the same executor's) answers the same acknowledgement and writes nothing: it never
extends the lease, starts another attempt, reassigns the attempt or reopens a closed one, and consumes no attempt.
While held, and once the credential is revoked, expired or outdated, it is refused. Execution authority is current, and
an executor confirms it immediately before it begins an external call, sending nothing when any part fails:
- no hold, and its credential current: in 008F.2 by sending the identical claim request again, the one hold-aware
  interface an executor has (refused `execution_held` while held; `executor_revoked`, `executor_expired`,
  `credential_outdated` or `effect_not_found` otherwise);
- a fresh read (`readEffect`): the effect `claimed`, this attempt still its current one, `mine`, open, and its lease not
  ended (a deployed executor keeps a margin for clock skew);
- (008F.4, 009B final review and final authorization) for a share or unshare, its order (`shareOrder`, §4.13), which
  also answers whether the effect still applies and, for a share, whether its publication is currently eligible by its
  domain, its integrity and its sealed consenters' standing: a claim or a running lease is never authority over current
  eligibility, so a share whose publication gained an unresolved uncertain finding, or a sealed consenter restricted,
  suspended or revoked, after its claim makes no call (standing since 2026-12-19).

The synthetic executor of the tests (`relay/test/coord-execution-synthetic.js`: `authority`, `guardedExecute`) does
exactly this, and gives its adapter the effect's parameters from that fresh read, never from the claim's answer. The
check narrows the window; it does not remove the race: a hold set, a revocation or the lease's end after the check, or
while the call runs, is not prevented, and nothing binds the external call to the check. The lease bounds the window
and observe-first resolves what lands after it.

**Leases and executor expiry (decided 2026-12-17).** `expires_at = min(claimed_at + COORD.execution.lease (900 s),
the executor's expires_at)`, computed in the claim statement from the event's time and the executor's row, and checked
exactly by a post-condition. A lease therefore never outlives its executor, and an attempt left open by an expired
executor is resolvable by an observation from that moment. No minimum is set beyond the database's (the lease ends
after the claim: at least one second); an executor whose remaining lifetime is shorter than its work should be
replaced first (renewal by replacement, §4.10). An expired executor claims nothing (`executor_expired`). The lease is
the database's execution authority only: it never proves that an external call stopped.

**Reports, retry and backoff (F6).** A report binds the effect, the exact attempt, the caller as its executor and one
outcome:
- `succeeded`: `done`. `external_ref` may name what the provider created (1 to 256 of `[A-Za-z0-9._:/-]`, starting
  with a letter or digit, never `//`): no URL with a query, credential, email address or provider body.
- `unknown`: `unknown`. Never claimable and never retried until an observation resolves it.
- `failed` with one fixed code (`COORD.execution`):

| Class | Codes |
|---|---|
| retryable | `provider_unavailable`, `rate_limited`, `source_inaccessible`, `snapshot_write_failed` |
| terminal | `source_missing`, `not_binary`, `too_large`, `size_mismatch`, `digest_mismatch`, `locator_unsupported` |

  A retryable code before the last allowed attempt makes the effect pending again at `now + min(60 × 2^(n−1),
  21,600)` seconds, n the attempt's number: 60, 120, 240 and 480 seconds after attempts 1 to 4. A terminal code, or any
  failure of the fifth attempt, fails the effect with that code. The class comes from the code, never from a
  provider's text; the executor maps what it saw to a code (residual trust in the executor, §4.10).

A report on another attempt is `attempt_stale`; on another executor's attempt `not_attempt_owner` (a replacement never
reports for the original); on a closed attempt `attempt_closed`. A late report on the current attempt after its lease
ended is accepted while no observation has lapsed it (Phase A §6.3); once lapsed, it is refused and never overrides
the observation or a later attempt. Every attempt stays recorded.

Late reporting records a result, never starts work (008F.2 final review). A late report is the attempt's own
executor recording an outcome it already has, from a call it began while its lease ran; it is accepted only while that
executor's credential is current (revoked or expired: refused, and the attempt is resolved by an observation), the
exact attempt is still the effect's current one and open, and no observation has lapsed it. No new external call
begins under an ended lease (the executor's check above refuses `lease_ended`). A report against a predecessor never
changes its replacement (`attempt_stale`), nor a report on the replacement by the predecessor's executor
(`not_attempt_owner`). A report and an observation of the same attempt, each built before the other committed: the
first to commit is the one transition, and the other is refused (`attempt_closed` or `state_changed`) and writes
nothing. That race is shown with serialized node:sqlite transactions only; deployed D1 under concurrency is P2.

**Attempt bounds: the application's 5 and the database's 20.** `COORD.execution.attempts` (5) is the application
limit; migration 0009's CHECKs (`attempts` 0 to 20, attempt `n` 1 to 20) are the structural bound, unchanged. Only a
claim raises the count. Every route back to `pending` keeps it: a retryable failure, an unknown outcome or a lapse
found absent, a steward's requeue of a blocked effect, and an observation reopening a done `projection_sync`; and at
the fifth attempt each ends instead (failed with the code, failed `attempts_exhausted`, or refused
`attempts_exhausted` with the effect left `blocked` or `done`). The claim refuses a pending effect at the limit too
(`attempts_exhausted`), a backstop for state the operations never produce. Committed replays of any operation consume
no attempt. The 5 rests on trusted code (the configuration, the claim's check and the post-conditions); the database
admits up to 20 on its own, so a limit above 20 needs a migration, and one between 5 and 20 is a configuration change.
Retry delays after attempts 1 to 4 are 60, 120, 240 and 480 seconds (the six-hour cap is unreachable at 5 attempts). An
unknown outcome is never a retryable failure: only an observation of absence returns it to `pending`.

Long-lived `projection_sync` (a limitation carried to 008F.4). Each drift reopening of a done `projection_sync`
consumes an attempt, and after five the effect can be neither reopened nor claimed. A projection kept in sync for long
would exhaust its effect. 008F.4's coalescing and generation design must give each projection generation its own
bounded budget (for example its own effect), not one effect for the projection's life. Not implemented here.

**Observation-first reconciliation.** An observation names the effect's current attempt and the state it expects
(`claimed`, `unknown` or `done`), and records what the executor found by the effect's identity: `present`, `absent`,
`conflict` (detail `partial` or `mismatch`), `duplicate` or `drift`, with an optional `external_ref`. Every accepted
observation moves the effect; there is no record-only observation and no repeated finding without a new state.
- A claimed effect is observed only once its lease ended (`lease_active` before): the attempt closes `lapsed`.
- `present` resolves to `done`; `absent` to `pending` after the backoff, or `failed` (`attempts_exhausted`) on the
  fifth attempt; `conflict`, `duplicate` and `drift` to `blocked`, for a steward.
- A done `projection_sync`, `snapshot_share` or `snapshot_unshare` found absent or drifted is pending again at once,
  only while it still applies (008F.4, §4.13); a done snapshot is not reopened here (its drift is 008F.3's verification
  matter, §4.12); `present`, `conflict` and `duplicate` on a done effect are `observation_unsupported`; so is `present`
  on any `artifact_snapshot` (008F.3: done only through its evidence) and on a generation's sync (008F.4: through
  `observeProjection`, with its generation).
- There is no `uncertain` result: schema 9 has none, and an uncertain finding is never recorded as a definite one.
  An adapter that cannot tell records nothing, and the effect stays `claimed` (lease ended) or `unknown`, unclaimable,
  visible in the stewards' report, until a later observation can tell. No steward path out of `unknown` exists (by
  design: only evidence resolves it).
- The observer is any live executor of the kind holding the type; the observation is recorded as its own, and the
  attempt keeps its original executor. Revocation and expiry fail nothing: an open attempt of a revoked or expired
  executor is resolved like a crashed one's.
- Time alone resolves nothing: an `unknown` effect stays unclaimable, listed as unresolved and in the stewards'
  attention for as long as no adapter can tell (shown to 89 days, within its executors' lifetimes). No steward
  operation records an observation or moves `claimed` or `unknown`: a research credential cannot report or observe,
  cancellation refuses both states and requeue takes only `blocked`.
- An observation is an executor's attestation, which the kernel cannot check against the provider. A steward creates
  executors and receives each credential once at creation (§4.10), so a steward who keeps one could attest through it.
  The observation is recorded as that executor's, and the executor's creating steward is on its `executor_create`
  event: attributable, not prevented. Executor credential custody (who may hold one, and that the creating steward does
  not keep it) is a production requirement, with the other credential-storage requirements.

**Provider idempotency (F5; the adapter contract).** The kernel gives an effect a stable internal identity, at most one
open attempt, a lease and observe-first resolution. It cannot stop a call already sent and never sees the provider.
Whether repeating an effect is safe is a property of each provider and its adapter, verified per provider before
production (P8). The synthetic adapters show the two shapes an adapter can take, each with stated assumptions:
- **Keyed** (durable idempotency). Every create carries the effect id as the provider's idempotency key, recorded when
  the provider accepts the call. A repeat converges on one object, so `absent` needs no waiting. Assumed: the key is
  durable, atomic and bound to the request's content. A call still in progress under its key is uncertain.
- **Tagged** (no idempotency). Every object carries the effect id as a tag; the adapter looks by tag before it creates
  and observes by tag (one object as intended `present`, none `absent`, several `duplicate`, one inconsistent
  `conflict`). `absent` is conclusive only after the attempt's lease ended plus the provider's longest in-flight time
  plus its listing lag; before then it is uncertain. Assumed: an accepted call lands within that time or never, a
  listing is complete after the lag, and the executor sends nothing for an attempt after its lease (stale-operation
  fencing, a deployment requirement).
- A provider that breaks its assumption can let a second attempt run beside a late first call. The copy is then found:
  as `duplicate` while the effect is unresolved, or as `drift` of a done effect (reopened, then found `duplicate` and
  blocked). The window is bounded and detected, never silently accepted. Exactly-once execution across D1 and a
  provider is not claimed.
- Absence is conclusive only under the adapter's stated guarantees: immediately for a keyed provider with no key
  recorded, after the in-flight window and listing lag for a tagged one. Otherwise it is inconclusive: the adapter
  records nothing and the effect stays unresolved; with a provider that can never establish safe absence it stays
  unresolved for good and is never retried. Verified success, definite failure (a fixed code), conclusive absence,
  inconclusive absence, partial execution (`conflict`, `partial`), duplicate state (`duplicate`) and conflicting state
  (`conflict`, `mismatch`; `drift` of a done effect) stay distinct, and only a reported success or an observed presence
  becomes `done`. The
  models' longest in-flight time and listing lag are synthetic assumptions, not established properties of Drive or KV
  (P8).

**Steward controls.** An effective, unrestricted steward of the effect's kind, through a research credential:
- `effect_cancel` ends a `pending` or `blocked` effect for good (`cancelled`). A claimed effect (lease running or
  ended) and an unknown one are never cancelled: an external operation may be under way or done, and they are
  reconciled by an observation first. Cancelling records that the intent will not be executed; it undoes nothing
  outside (a duplicate or partial object is removed out of band).
- `effect_requeue` makes a `blocked` effect pending again at once, after a person resolved what the observation
  reported. A blocked effect's latest attempt was closed by that observation, so requeueing never skips
  observe-first. The effect keeps its id, its attempt count and every attempt and observation. The attempt bound
  stays: a requeue at the limit is `attempts_exhausted` (cancel instead), and claims refuse there too.
- Neither fabricates an observation, an attempt or an external result; an executor runs neither, and a steward runs no
  executor action.

**The execution hold (F17; decided 2026-12-17).** `COORD_EXECUTION_HOLD`, a deployment variable outside D1, so that it
survives a database restore. Any value holds (an empty one included) and only its absence releases; an environment
that is not an object also holds (fail closed).

| While held | |
|---|---|
| claims, their replays included | refused `execution_held` before any store call: no new execution authority, and no acknowledgement that would let an executor start |
| requeues | refused `execution_held` before any store call: a requeue re-authorizes execution, which resumes only after the hold |
| reports | accepted: they record a result already obtained and issue no authority |
| observations | accepted: reconciliation runs under the hold (the restore runbook's observe-first resume) |
| cancellations | accepted: they only remove intent |
| reads | accepted |

Only the deployment's operator sets or removes it; no steward or executor can: only the claim and the requeue take
the environment, no worker module writes it, no migration stores it, and no request field can carry it. It stops no
external call already running: an executor that began before the hold finishes, and its report is accepted. The
executor's own check (above) reads the hold through the identical claim, so an executor holding an earlier claim
begins nothing new while held. The restore runbook (§4.10 and F17) still needs: stopping claims, quiescing executors, accounting for
in-flight provider operations, rotating executor credentials, reconciling effects and publications against trusted
evidence, recovering consent withdrawals made after the restore point, and explicit authorization before execution
resumes; publication fails closed where post-restore consent history cannot be reconstructed.

**Exact state and replays (§10.1).**

| Operation | Bound in the fingerprint and compared inside the transaction |
|---|---|
| claim | effect id, expected attempt count |
| report | effect id, attempt id, outcome, failure code, external reference |
| observe | effect id, attempt id, expected state, result, external reference, detail |
| cancel | effect id, expected state, expected attempt count |
| requeue | effect id, expected attempt count |

An executor's fingerprint principal is `executor:<id>`. Each (state, attempt) pair, and each pending period with its
count, occurs once in an effect's life, so a request left unresolved never applies to a later state. The identical
request after a commit is answered from its event (a claim with its attempt read back) while the runner's checks hold,
the effect is still in the executor's scope, and, for the controls, the caller is still a steward; the effect's state
was consumed by the change and is not checked again. A replay writes nothing. The same nonce with other parameters is
`request_reused`. A refused acknowledgement (revoked, expired, held) never proves that the original did not commit.

**Authorized reads (decided 2026-12-17).** Each read is one batch of reads in one transaction: the schema and the
caller's current authentication and authority, then the rows filtered by the same authority in the same statement.
- **Executor.** Its kind and its types only. Views: `claimable` (pending, due, under the limit, of an executable type;
  by `not_before`, creation, id), `held` (its own open attempts; by lease end, id) and `unresolved` (claimed past the
  lease, or unknown; by last change, id); and one exact effect in any state. Each item gives the effect's parameters
  (what to execute), its lifecycle fields and its current attempt (id, number, claim and lease times, outcome, external
  reference, and `mine`): never another executor's id, an event id, a request key or a credential.
- **Steward.** An effective, unrestricted steward of the kind: the count of the kind's effects in each state, and the
  effects needing attention (`blocked`, `unknown`, claimed past the lease, or claimed by an executor since revoked or
  expired), by last change. Ids only (effect, project, subject, version): never a locator, digest, artifact name, size or
  media type. Of each current attempt: id, number, times, outcome, executor id and its status (`live`, `revoked`,
  `expired`).
- At most `COORD.execution.page` (25) items in a fixed order, with `more` when others match; no cursor. They must read
  the primary database (P1). There is no general query interface and no public route.
- Each rows statement carries the caller's authority itself (the executor's current credential and scope; the
  steward's grant), so a defect in the authentication statement alone discloses nothing.
- A fixed first page can hide later effects: effects that stay unresolved (an adapter that cannot tell) keep the first
  page of `unresolved` and of the stewards' attention, and later ones are reachable only by id. It is never silent:
  `more` and the stewards' counts say that others exist. **Mandatory before any production endpoint:** bounded
  pagination or an equivalent fair traversal of each view, so that no fixed first page permanently conceals later
  unresolved effects. Not built in 008F.2 (no general query or pagination framework).

**Transaction statements (the limit stays 16).** Claim 7 (guard, diagnosis, attempt and its count, effect and its count,
post-conditions), for both its applicable and inapplicable outcome; report 7; observe 9 when it lapses an attempt
(observation, lapse, effect), else 7; cancel and requeue 5. A failure between any two statements undoes each whole.
Unchanged by the final review.

**Trusted code and the database.**
- **The database stands on its own** for every transition and its event, attempt fencing (only the current attempt
  closes, by its own executor's report or a lapse after its lease), one open attempt per effect, the caps (20
  attempts, one-hour lease, six-hour backoff), executor liveness, kind and type scope, and the steward authority of the
  controls.
- **The post-conditions, before commit** (trusted code, independent of each statement): the claim's exact attempt and
  lease (the database knows the one-hour cap, never the executor's expiry: a lease past it is refused only here), the
  claim's applicability, the exact backoff, the report's and observation's exact rows, the effect moved and only it.
- **Trusted operation code alone:** the execution hold (configuration, before the store); the retry class of each code;
  the configured attempt limit (5, under the database's 20); the observation-supported cases beyond 0009's; the read
  filters; the refusal codes and their precedence; and in every adapter, whether absence is conclusive.
- **Trusted executor code alone:** the check before an external call (the hold, the credential, the current attempt,
  the lease), the mapping of what a provider said to a code or a finding, and stale-operation fencing. The kernel
  cannot observe whether an executor made that check.

**Evidence.** node:sqlite and Node WebCrypto only, through the real operation libraries and in-memory synthetic
providers whose guarantees are assumptions. Concurrency is shown by serialized transactions (a competitor committed
between a request's building and its batch), never by deployed D1 (P2). Nothing ran on workerd, deployed D1, Drive or
KV.

### 4.12 Artifact sources, snapshot verification and evidence binding [POLICY, 008F Phase A F7 to F10 and the 008F.3 decisions (2026-12-17); local since 008F.3]

Migration 0010 (schema version 10; precondition: exactly version 9; 0001 to 0009 byte for byte) and the libraries
`coord-locators.js`, `coord-sources.js`, `coord-artifacts.js` and `coord-snapshots.js`, with narrow changes to
`coord-content.js`, `coord-subjects.js`, `coord-effects.js`, `coord-execution.js`, `coord-reviews.js`,
`coord-decisions.js` and `coord-eligibility.js`. No route, no Drive call: the tests drive a synthetic Drive
(`relay/test/fake-drive.js`, LABELLED) whose guarantees are assumptions. Publication, projection and consent are
unchanged (008F.4).

**Decisions (2026-12-17, all as recommended).**
- A project's artifact source scope is assigned and ended only by an identity acting under an effective steward grant
  covering the project (of its kind or of the project), named exactly. Owners, members, authors, reviewers and executors
  assign nothing.
- The scope is one Drive folder (`drive:folder/<id>`): one live source per project, and a folder live for one project
  at a time, across kinds. A file is in scope when its single parent is exactly that folder (no ancestor walk, no
  shortcut). A change is an end, then a new assignment.
- Snapshot intent is written by subject and version creation, one `artifact_snapshot` effect per declared reference, in
  the version's own batch; `artifact_verify` re-creates effects, only for references with neither a current
  verification nor a live snapshot effect: the one path to retry or replace a verification without changing the
  declaration.
- A snapshot written whose outcome is unknown, or whose lease lapsed, is never `present` (a snapshot is `done` only
  through its recorded evidence): the executor records `conflict` (`partial`), the effect is `blocked`, a steward
  requeues, and a fresh attempt re-checks the scope, re-reads and re-hashes the source, and reuses the tagged snapshot
  only when it reads back as those bytes.

**Final review (2026-12-17).** The implementation choices disclosed for review are approved: failures as attempt codes
with the two terminal codes added, the invalidation as an `effect_observe` naming `verification_id`, the locator class
and the cap enforced before the store, the artifact lists as required fields joining a fingerprint only when not empty,
and `integrity_unverifiable` as clarified below. So are: one authorized live folder per project, exclusive across
projects and kinds, assigned through an exact effective steward grant; the strict `drive:file/<id>` class; at most 25
artifacts per version; atomic snapshot effect creation; the explicit `artifact_verify` retry; exact verification
evidence; reviews bound to the complete current verification set, and their reaffirmation after a replacement;
artifact-bearing acceptance; permanent historical decisions; no compensating publication effect before 008F.4. The two
open policies are resolved:
- **A live source is mandatory** before an artifact-bearing subject and its first version, an artifact-bearing
  successor, or a verification request is created (below, Source scopes). Nothing else needs one.
- **Accepted versions:** rechecking evidence is not replacing it; a replacement never inherits an acceptance; renewed
  approval on replacement evidence takes a new version and a new adjudication (below, Accepted versions and integrity
  renewal).

**Locators and declarations.**
- One locator class for an artifact and for a snapshot: `drive:file/` and a Drive file id of 20 to 80 of
  `[A-Za-z0-9_-]`, matched exactly and case for case (no URL, query, fragment, path, traversal, encoding, whitespace or
  other provider). One class for a source: `drive:folder/` and a folder id of the same form. A locator is mapped by the
  executor to a provider call by id and never fetched as a URL. A valid locator authorizes nothing.
- A new version declares at most 25 references (`COORD.limits.artifacts`): `artifact_limit` before anything is sent,
  and 0010 caps a new version row at 25. Each locator of new content must be of the class: `locator_unsupported` before
  anything is sent, and 0010 refuses new content otherwise. Declarations are never rewritten: the declared digest and
  size are part of the immutable content and its digest.
- **Compatibility.** Until 008F.3 a locator was any 1 to 512 printable ASCII characters and accepted as opaque text.
  New content with another class is now refused. Committed versions keep their content byte for byte; one with another
  class, or with more than 25 references, gets no snapshot effect (`artifact_verify` refuses it `locator_unsupported`
  or `artifact_limit`, and 0009 refuses another class in an effect), so it is never verified, never reviewed with a
  verdict and never accepted; a successor with drive locators is the remedy. No such version exists outside tests.

**Source scopes (`coord_artifact_sources`, `d_`).**

| Operation | Input (exactly) | Refusals after the form and the runner's | Answer | Statements |
|---|---|---|---|---|
| `assignSource(binding, cred, input)` | `{kind, project_id, folder, grant_id, nonce}` | `not_steward` (also on a replay; also with no such project), `project_not_found`, `source_assigned` (a live source exists: end it first), `folder_taken` (the folder is another project's live source), `id_collision` | `{ok, replay, kind, project_id, source_id, folder}` | 5 |
| `endSource(binding, cred, input)` | `{kind, project_id, source_id, grant_id, nonce}` | `not_steward` (also on a replay), `project_not_found`, `source_not_found` (unknown or another project's), `source_ended` | `{ok, replay, kind, project_id, source_id}` | 5 |

0010 binds each record to its event (`artifact_source_assign`, `artifact_source_end`: project, kind, actor, exact
grant, time), requires the grant to be the actor's effective steward grant covering the project, keeps one live source
per project and per folder (a fresh rule before conflict resolution, and partial unique indexes), fixes every field but
the end, ends once, and never deletes. An end names its source by immutable id, so a stale end never ends a
replacement.

**Live source required (final review).** `createSubject` and `createVersion` with content declaring references, and
`requestVerification`, require the project's live authorized source, read inside the change's own transaction:
`source_unassigned`, after the caller's authority and each operation's other checks (the contributors' eligibility,
`no_change`), before `id_collision`. A post-condition written independently (of the project the event records) requires it again before
commit, and 0010 refuses any `artifact_snapshot` effect of a project without a live source of its kind
(`coord_effects_snapshot_source`). The source is a consumed condition, never a replay check: a committed creation or
request is acknowledged from its event after its source ended or was replaced. Nothing else needs a source: creating a
project or an artifact-free version (11 and 9 statements, as before), reviewing or deciding verified material, keeping
or invalidating a verification already recorded. Ending a source changes no effect, verification, review or decision:
a pending effect of a version created before the end gets an order naming no source, and the executor refuses it
without a provider call (`source_unauthorized`). A live source authorizes no file: it is the scope the executor checks
each file against before reading it. The checks add no statement (one guard condition, one post-condition in the
existing assertion). Racing changes are serialized: an end committed before the change's batch leaves it refused, and
an assignment or replacement committed before it lets it apply against the new source (`coord-artifact-sources.test.js`
AV7 to AV10).

**Snapshot intent.**
- `createSubject` and `createVersion` add the outbox of `artifact_snapshot` (§4.10) when the content declares
  references, with the live source required (above): one effect per reference, at the id drawn for its position,
  copying the declaration, in the version's own batch (13 and 11 statements; artifact-free creation stays 11 and 9). A
  failure at any statement, or a defective outbox statement, leaves neither the version nor an effect; a replay writes
  nothing. 0010 registers `subject_create`, `version_create` and `artifact_verify` as the producers of
  `artifact_snapshot` (nothing else produces).
- A reference has at most one live (`pending`, `claimed`, `unknown`, `blocked`) snapshot effect, and none while it has
  a current verification (0010: a fresh rule and a partial unique index). The outbox writes an effect only for a
  reference that needs one, and its post-conditions require exactly those (a snapshot outbox on a change naming no
  version fails closed).
- `requestVerification(binding, domains, cred, input)` (`artifact_verify`), input `{kind, project_id, version_id,
  grant_id, nonce}`: `grant_id` null acts as an author (the domain's `author` menu); a steward grant's id acts as that
  steward, recorded on the event. Only the undecided head version. Refusals, in order: `not_steward` and
  `project_not_found` (with a grant), or `project_not_found` and `not_permitted` (without); `version_not_found`,
  `already_decided`, `version_superseded`, `artifacts_none`, `artifact_limit`, `locator_unsupported`, `no_change` (every
  reference has a current verification or a live effect), `source_unassigned` (no live source), `id_collision`. 5
  statements. It is the path after a definite
  failure, a cancellation, an inapplicable claim or an invalidation; a new effect means a new snapshot and a new
  verification.
- **Applicability (claim).** An `artifact_snapshot` is applicable while its version is its subject's undecided head
  and its reference has no current verification; otherwise the claim cancels it (`inapplicable`), starting no attempt.
  The claim's post-condition requires the same, so a stale effect never starts work over a current verification.

**Execution: what the executor does, what it reports.**
1. `snapshotOrder(binding, cred, {kind, effect_id, attempt_id})`: for the caller's own current open attempt of a
   snapshot effect in its scope, within its lease, the declaration (locator, digest, size, media type) and the
   project's live source (`{source_id, folder}`, or null). A read of the primary database (P1); `attempt_not_held`
   otherwise (another executor, another kind, a replaced or closed attempt, a lapsed lease: final review).
2. No source: report `source_unauthorized`, with no provider call. Otherwise read the file's metadata only: missing,
   `source_missing`; a native document or shortcut, `not_binary`; a parent other than the source folder,
   `source_unauthorized`. No byte is read before this check. Immediately before the read, ask for the order again: a
   source ended or replaced since, a replaced attempt or a lapsed lease stops it here, `source_unauthorized`, no byte
   read (final review).
3. Read the bytes once, then the file's metadata again: a parent other than the folder now means the bytes may have come
   from outside the scope, `source_unauthorized`, and they are discarded (never hashed into evidence, never stored).
   Compute their SHA-256 and length; unequal to the declaration: `digest_mismatch` or `size_mismatch` (terminal). The
   bytes hashed are the bytes compared.
4. Look by the effect's tag in the protected snapshot location: several copies, report `unknown` (then observe
   `duplicate`); one, reuse it only if it reads back as the bytes just hashed; none, upload exactly those bytes as a new
   snapshot (`snapshot_write_failed`, retryable, on a definite refusal; no answer: `unknown`).
5. Read the snapshot back independently (the provider's own digest and size, its head revision, its protection):
   anything unequal or unprotected is `snapshot_mismatch` (terminal). An upload returning success proves nothing.
6. `reportSnapshot(binding, cred, input)`: input `{kind, effect_id, attempt_id, source_id, source_revision,
   observed_sha256, observed_bytes, snapshot_ref, snapshot_revision, snapshot_sha256, snapshot_bytes, nonce}`.
   Refusals after the runner's: `effect_not_found` (also on a replay), `attempt_stale`, `not_attempt_owner`,
   `attempt_closed`, `source_changed` (not the effect project's live source now: ended or replaced after the executor
   read it, or never its own), `evidence_mismatch` (a digest or size unlike the declaration, or the snapshot is the
   source file), `snapshot_reused`, `state_changed` (the reference already has a current verification),
   `id_collision`. One change writes the verification, closes the attempt `succeeded` (its reference the snapshot) and
   makes the effect `done`: 9 statements.
7. A failure is an ordinary report with its fixed code (`reportAttempt`); a success through `reportAttempt` is
   `evidence_required`. An unknown outcome is observed first (§4.11); `present` is `observation_unsupported` for a
   snapshot; a snapshot found without its evidence is `conflict` (`partial`), and the requeued attempt completes it
   (step 4). Retryable: `provider_unavailable`, `rate_limited`, `source_inaccessible`, `snapshot_write_failed`.
   Terminal: `source_missing`, `not_binary`, `too_large`, `size_mismatch`, `digest_mismatch`, `locator_unsupported`,
   `source_unauthorized`, `snapshot_mismatch`. No provider response body, secret or credential is recorded.

| Outcome kept apart | Record |
|---|---|
| source not authorized; source missing; digest or size mismatch; snapshot write refused; read-back mismatch | the attempt's failure code; the effect `failed` (terminal) or `pending` after the backoff (retryable); no verification |
| snapshot availability uncertain; external outcome unknown | `unknown`; observed first; never retried blindly |
| duplicate copies; a copy without recorded evidence | observation `duplicate`, `conflict` (`partial`); `blocked` for a steward; never verified |
| an effect completed and its artifact matched, a protected snapshot established | the verification (only with a `succeeded` attempt and a `done` effect, by the same event) |
| current validity | the verification not invalidated, and the only current one of its reference |
| historical evidence | every verification ever recorded, invalidated or not; never changed or deleted |

**Source access and the provider race (final review).** The relay cannot authorize a provider byte read it does not
perform. Every scope check is the executor's: the metadata before the read, the kernel asked again immediately before
it, the metadata again after it. They narrow the window in which a file can move; they do not close it. A file moved
out of the folder for the read and back before the second check is not seen, and its verification is recorded on the
executor's word (`relay/test/coord-snapshots.test.js` SN13, LABELLED). Mandatory before any real adapter (P8):
- a least-privilege service account: it reads only the authorized source folders and writes only the protected
  snapshot location; no broad, domain-wide or link-based access to arbitrary files;
- provider-level restrictions on the source folders, so that a file moved outside them is unreadable by that account
  (SN13: the provider then refuses the read before any byte is returned);
- verified parent and folder semantics: one parent, no ancestor walk; what a move, a second parent, a shared drive, a
  trashed file and a folder's own sharing look like;
- authorization of the exact bytes read: one head revision of the file checked, by id, never by URL, its revision
  compared with the metadata's;
- safe handling of relocation, shortcuts and native documents: refused, never followed or exported.
An account that reads every project's folder can still read a file moved into another project's folder; the check after
the read catches such a move unless it is undone in time, and per-project accounts would close that case at an
operational cost (a production decision, not taken here).

**Verifications (`coord_artifact_verifications`, `h_`).** One row per verified attempt: the kind, project, subject,
version and reference name; the declared digest and size; the effect, the attempt (unique), the executor and the report
event; the source, the source revision read; the observed digest and size; the snapshot (unique), its revision, its
read-back digest and size; the time. 0010 requires the report of that attempt (open, current, its own executor's),
the effect's exact declaration, the project's live source, a snapshot that is not the source, and observed and
read-back values equal to the declaration (CHECK). A snapshot effect becomes `done` and its attempt `succeeded` only
with the verification of that event. Every evidence field is fixed; nothing is deleted. At most one current
verification per reference (a fresh rule and a partial unique index). The report's post-conditions require the exact
row, including what the database cannot know: the revisions and the snapshot reported.
- **What it establishes:** that an executor of the kind, in its current attempt of the exact effect, attested that it
  read the declared file from the authorized source at a recorded revision, that those bytes hashed to the declared
  digest and size, and that it stored those bytes as a separate snapshot that read back the same.
- **What it does not establish:** that the source still matches (a source changing after verification is not a loss:
  the snapshot is the material), or anything the database observed itself. It is an attestation (below).

**The exact record (final review).** Each substituted value of a verification is refused before commit, the store equal
to its state before the change (SN14: the verification id, the snapshot, the source, the source and snapshot revisions,
the attempt, the effect, the reporting event, the declaration, the observed and read-back digest and size, a
same-count substitution of another reference's otherwise valid evidence, and the attempt's and the effect's own
updates). Four kinds of assurance are kept apart:

| Kind | What it covers |
|---|---|
| Structural consistency the database verifies (0010) | the verification id its report event names; the effect, the attempt (its current open one, the event's own), the executor, kind, project, subject, version and reference of that effect and its declared digest and size; the report event as its event; a snapshot no other verification names and not the source file; the project's live source; observed and read-back digest and size equal to the declaration (CHECK); the attempt `succeeded` and the effect `done` only with that verification, by that event |
| Intended values the relay verifies (post-conditions, trusted code) | what the database cannot know: the source revision, the snapshot revision and the snapshot reported (also as the attempt's reference), and exactly one verification by the event |
| External bytes the executor attests | that the bytes hashed were read from the file in the source folder, that the snapshot holds exactly those bytes, that the read-back came from the provider, that the snapshot is protected, and whether a failure to read it is transient or definitive |
| Provider state observed independently | none: the kernel observes nothing at the provider; only a later honest re-read can detect a false attestation |

The relay never hashes external bytes: it compares the digests and sizes an executor reports with the declaration. A
lying or defective executor can record a false verification (SN5, SN13); it is attributable (the executor, its creating
steward), revocable, and detectable by an honest re-read, which invalidates it.

**Integrity loss.** `invalidateVerification(binding, cred, {kind, verification_id, reason, nonce})`, by an executor of
the kind holding `artifact_snapshot`, as an `effect_observe` event naming the verification's effect, no attempt, and
`verification_id`: 5 statements. `reason`: `snapshot_missing`, `snapshot_changed` (another digest or size),
`revision_moved`, `protection_lost` (the pin or the read-only restriction removed), `integrity_unverifiable` (below).
Refusals: `verification_not_found` (also on a replay; another kind, or no `artifact_snapshot`),
`verification_invalidated` (the first finding stands). Set once, never cleared; the evidence and the effect stay as
they were. An invalidated verification no longer counts for any new review or acceptance; the reference may be
verified again through `artifact_verify` (undecided head only), which every review must bind afresh.
- **Temporary uncertainty and permanent invalidation (final review).** An invalidation is permanent, so it records only
  a definitive finding. `integrity_unverifiable` is recorded only on a definitive determination under the approved
  procedure: the provider answers definitively that the executor can no longer read the snapshot (denied), or no longer
  reports a digest for it, so its integrity can never again be established. A timeout, a transient read failure, a rate
  limit or a provider outage records nothing and invalidates nothing, however often it repeats: the verification stays
  current and the check is repeated later (SN15). In 008F.3 temporary uncertainty is recorded nowhere: there is no
  pending-integrity record, and none is built. The kernel cannot tell a definitive answer from a transient one; that
  classification is the executor's attestation, like the finding. For new publication authorization (008F.4), an
  integrity that cannot be confirmed now fails closed: each snapshot needs a fresh successful re-check, so an unresolved
  uncertainty blocks publication until resolved without invalidating anything. No schema limit prevents this
  distinction; the re-check's record is 008F.4's (since the 008F.4 final review, an answer that leaves integrity in
  doubt is recorded as an `uncertain` finding that blocks new publication until a later intact one; pure transients
  still record nothing: §4.13).
- **Stale and replayed findings.** An invalidation names its verification by immutable id: a stale request, built
  before the verification was replaced, is `verification_invalidated`; a committed one's replay is answered from its
  event and writes nothing; neither reaches the replacement, and 0010 refuses an invalidation of any verification
  other than the one its event names (SN15).

**Reviews bound to exact material (F8).** A review or supersession names `artifacts`, the exact verification ids it
assessed, strictly ascending, at most 25 (`[]` for a version declaring none; the list joins the fingerprint only when
not empty, so an artifact-free review's fingerprint is as before). Of a version declaring artifacts, every verdict is
refused `artifacts_unverified` until each reference has a current verification, and `state_changed` unless the list is
exactly the current set. The review's event writes one binding row per id before the record (`coord_review_artifacts`;
7 statements), which seals them; 0010 requires each row current and of the version, and a review record with a verdict
to bind one current verification of each declared reference, nothing else (a withdrawal binds nothing). A review
qualifies for a decision only while the verifications it bound are still the current set. When one is invalidated and
replaced, the review stays as history and qualifies again only through a supersession binding the new set (a
reaffirmation), even when the replacement snapshot has the same digest; a supersession with the same recommendation and
grant but another artifact set is not `no_change`. Artifact-free reviews are unchanged (5 statements).

**Acceptance bound to exact material (F9).** A decision names `artifacts` (`[]` unless accepting a version that
declares any). An acceptance requires every earlier condition (§4.8, §4.9) and the current verification of every
reference (`artifacts_unverified`), the list equal to the current set (`state_changed`), and qualifying reviews bound to
it. Its event writes the artifact evidence (`coord_decision_artifacts`) before the decision row, which seals it: 9, 11
or 13 statements with zero, one or two domain records. 0010 replaces 0008's refusal of every artifact-bearing
acceptance (`coord_decisions_artifacts`, same name): an acceptance counts exactly one current verification of each
declared reference (none for a version declaring none), every review it counts binds exactly that set, and revise and
reject count none. The post-conditions require the exact named set, each current and of the version, one per reference.
A stale request (built before an invalidation or a re-verification) is `artifacts_unverified` or `state_changed`, never
a decision on other material. One final adjudication per version, immutable decisions, the moderation revision, exact
reviewers and consenters, current grants, the review capacity of 25 and contributor independence are unchanged.

**Accepted versions and integrity renewal (final review).** Rechecking existing evidence is distinct from replacing it.
- An intact snapshot may be re-read and confirmed without changing its verification's identity or record (the
  read-only re-check and its record are 008F.4's).
- A mutable original source changing does not invalidate an intact snapshot: the snapshot is the material.
- A temporary inability to check a snapshot invalidates nothing; it blocks applicable new publication authorization
  until resolved (008F.4).
- A confirmed loss of a snapshot's integrity permanently invalidates that exact verification.
- A replacement verification is a new immutable record, of a new effect and a new snapshot. It never inherits a
  historical acceptance: an acceptance names the exact verifications it counted, and those stay its evidence.
- A historical acceptance is unchanged by any later loss: the decision, its evidence and its artifact evidence never
  change; the invalidation is its own record.
- If an accepted version permanently loses its verified material, renewed scientific approval on replacement evidence
  takes a new scientific version (a successor) with its own verification, review and adjudication.
- 008F.3 keeps the undecided-head restriction on new snapshot effects (`artifact_verify` refuses a decided version,
  `already_decided`): no replacement snapshot of an accepted version is authorized, and none is built.
Consequences: an accepted version whose current set is incomplete stays accepted as history and is never newly
published on that decision (008F.4 must check the current set, not the decision); restoring publication of its material
takes a successor and a new decision; the publication-time freshness checks and the read-only re-check belong to 008F.4.
No compensating effect was created in 008F.3; since 008F.4 an invalidation ends the live publication counting it, with
its removal-only corrective intent (§4.13).

**Transaction statements (the limit stays 16; measured on node:sqlite).**

| Change | Statements |
|---|---|
| subject creation with artifact effects (any number up to 25) | 13 |
| successor creation with artifact effects | 11 |
| `artifact_verify` | 5 |
| source assignment; source end | 5; 5 |
| verification (`reportSnapshot`) | 9 |
| invalidation | 5 (11 since 008F.4, §4.13) |
| review or supersession binding artifacts; artifact-free; withdrawal | 7; 5; 5 |
| artifact-bearing acceptance: no domain record, one, two (the maximum) | 9, 11, 13 |
| artifact-free decision: no record, one, two | 7, 9, 11 (unchanged) |

Each is undone whole by a failure between any two of its statements; a replay writes nothing. No decision carries an
outbox (F18): the maximal decision is 13. The final review's corrections add no statement: the live-source check is a
guard condition, its post-condition joins the existing assertion, and the order's lease is a read condition; the
measured counts are unchanged.

**What holds on its own, and what is trusted.**
- **The database (0010)** on its own: source records and their steward authority; one live source per project and per
  folder; a verification only from the report of its open attempt, of the exact declaration and live source, equal to
  the declaration, of a separate and unused snapshot, at most one current per reference; done and succeeded only with
  it; invalidation once, by an observation of an executor holding the type; review and acceptance artifact evidence
  current, of the version, sealed, complete, with every counted review bound to the acceptance's set; new versions at
  most 25 references of the one locator class; one live snapshot effect per reference, none while verified; no
  snapshot effect of a project without a live source (final review).
- **The post-conditions, before commit** (trusted code): the exact verification row (the revisions and the snapshot
  reported, which the database cannot know), the attempt's reference, the invalidation's reason, the exact binding and
  evidence sets, the outbox's exact intended set, the claim's applicability, and the live source of a creation or
  request (behind 0010's rule).
- **Trusted operation code alone:** the locator class and the cap before the store, the refusal codes and their
  precedence, the author menu of `artifact_verify`, and the order's source.
- **Executor attestation (the trust boundary).** The kernel cannot see Drive. That the file's parent is the source
  folder, that the bytes hashed are the bytes uploaded, that the snapshot is protected from ordinary project writers,
  and that a read-back came from the provider are an executor's attestation. A lying or defective executor can record a
  false verification (`relay/test/coord-snapshots.test.js` shows one); it is attributable (the executor, its creating
  steward), revocable, and detectable by an honest re-read, which invalidates it. Executor credential custody stays a
  production requirement (§4.11).
- **Drive is not immutable.** The future adapter must keep snapshots in a dedicated location whose only writer is the
  executors' service account, pin the revision and apply a read-only restriction, and re-read before relying on a
  snapshot; a manager of that location can still change a file, which is the residual trust, detected by re-reading.
  All of it must be verified on Drive (P8).

**Evidence.** node:sqlite and Node WebCrypto, through the real operation libraries; a synthetic Drive whose behaviour
(one parent, revisions, provider digests, protection, moves, least-privilege reads, transient and definitive read
failures, faults) is an assumption, as is the synthetic adapter's procedure. Nothing ran on workerd, deployed D1, Drive
or KV; concurrency is serialized transactions only (P2).

**Done in 008F.4 (§4.13).** Current publication eligibility; current artifact integrity and freshness at publication
time, through a read-only re-check of intact snapshots that never replaces scientific evidence; publication and
withdrawal identities; monotonic projection generations, projection coalescing and generation-specific execution
budgets; share and unshare effects; consent withdrawal while restricted or suspended (A3) and replacement consent after
acceptance (B2); atomic publication termination with corrective intent; the narrow removal-only, kernel-derived
effects an integrity loss triggers (replacing 0009's executor-effect refusal by name, removal-direction types only);
stale publication and withdrawal safeguards; worst-case invalidation fanout; safe serving of current KV projections;
(final review) current eligibility of a live publication apart from its record, the corrective `ineligible` ending,
recorded integrity uncertainty and authoritative serving.

### 4.13 Publication authorization, consent exceptions, sharing and projection generations [POLICY, 008F Phase A F10 to F17 and the 008F.4 decisions (2026-12-18); local since 008F.4]

Migration 0011 and `relay/public/_worker.js/coord-publications.js`, `coord-generations.js`, `coord-projection.js`,
`coord-shares.js`, `coord-rechecks.js`, with changes to `coord-consent.js`, `coord-snapshots.js`, `coord-effects.js`,
`coord-execution.js`, `coord-op.js`, `research-auth.js` and `coord-domains.js` (details in relay/README.md, 008F.4). No
route, no KV or Drive binding, no provider call, no production domain.

**Historical and current.** Four things are kept apart:
- a scientific acceptance (§4.8): historical, immutable, never a permission to publish;
- current publication eligibility: computed inside the transaction of each new authorization, and, for a live
  publication, wherever it is used now: serving, the projection and share execution (008F.4 final review, decided
  2026-12-18; below). A live record alone never establishes it;
- a publication (`l_`, `coord_publications`): the explicit authorization of one exact accepted version, live until one
  ending ends it, once, for good. It is never created by a decision, never reopened, never restored automatically (by
  a later consent, a lifted restriction, a reinstatement or an intact recheck). A replacement is a new request and a
  new record;
- external state: the effects it authorizes and what executors observe. An effect's state is never the authorization.

**Domain choices.** `publication`: `none`, `listing` or `listing_with_files` (only where `artifacts` is `referenced`);
`listing`: 0 to 4 top-level text fields of a version's content shown in the projection, none when `none`. Who publishes
is not a choice (decided 2026-12-18): an identity acting under an exact effective steward grant covering the project,
of its kind or of the project, named and recorded. Authorship, membership, ownership and review never publish; Phase A's
`publisher` menu with an `owner` entry is not built. An executor cannot publish: its credential runs only execution
(§4.10), and 0009's event rule refuses an executor as the actor of any other action.

**Interfaces** (operation libraries, no route; each one protected change unless marked a read):

| Operation | Caller | Input | Refusals (in order, after the runner's) | Answer | Stmts |
|---|---|---|---|---|---|
| `requestPublication(binding, domains, cred, input)` | a steward of the project or kind | `{kind, project_id, version_id, decision_id, grant_id, rev, consents, artifacts, supersedes, nonce}`; lists strictly ascending | before the store: `bad_request`, `kind_unsupported`, `publication_unsupported`; then `not_steward` (also on a replay), `project_not_found`, `version_not_found`, `not_accepted`, `version_superseded`, `publication_exists`, `integrity_lost`, `state_changed`, `consent_missing`, `integrity_uncertain`, `integrity_stale`, `id_collision` | `{ok, replay, kind, publication_id, version_id, superseded}` | 13 |
| `withdrawPublication(binding, domains, cred, input)` | any steward of the project or kind | `{kind, publication_id, grant_id, reason, nonce}`; reason `withdrawn`, `restore` or `ineligible` (the corrective ending, below) | `bad_request`, `kind_unsupported`; `not_steward` (also when there is no such publication, and on a replay), `publication_ended`, `publication_eligible` (`ineligible` while every sealed consenter is in good standing and no sealed verification's latest finding is `uncertain`) | `{ok, replay, kind, publication_id, reason}` | 9 |
| `withdrawConsent` (§4.8, changed) | the consenter: active (restricted or not) or suspended | unchanged | `unauthorized`, `credential_outdated`, `identity_revoked`; `project_not_found`, `consent_not_found`, `id_collision` | adds `publication_id` (the one it ended, or null) | 11 |
| `grantConsent` (§4.8, changed) | a required participant | unchanged | `already_decided` (revise or reject), `version_superseded` (undecided and not the head, or accepted and a later version accepted); the rest unchanged | unchanged | 5 |
| `invalidateVerification` (§4.12, changed) | an executor holding `artifact_snapshot` | unchanged | adds `id_collision` | adds `publication_id` | 11 |
| `recheckVerification(binding, cred, input)` | an executor holding `artifact_snapshot` | `{kind, verification_id, rev, snapshot_ref, snapshot_revision, snapshot_sha256, snapshot_bytes, nonce}`; `rev` the verification's finding count read | `bad_request`; `verification_not_found` (also on a replay), `verification_invalidated`, `state_changed`, `evidence_mismatch` | `{ok, replay, kind, verification_id, outcome}`: `intact` | 5 |
| `doubtVerification(binding, cred, input)` (decided 2026-12-18) | an executor holding `artifact_snapshot` | `{kind, verification_id, rev, reason, nonce}`; reason one of `COORD.integrity.uncertain` | `bad_request`; `verification_not_found` (also on a replay), `verification_invalidated`, `state_changed` | `{ok, replay, kind, verification_id, outcome}`: `uncertain` | 5 |
| `refreshProjection(binding, domains, cred, input)` | a steward of the kind | `{kind, generation, nonce}` (the latest it expects) | `bad_request`, `kind_unsupported`, `publication_unsupported`; `not_steward`, `state_changed`, `no_change` (a generation's sync is live), `id_collision` | `{ok, replay, kind, generation}` | 7 |
| `reportProjection(binding, cred, input)` | the executor of the attempt | `{kind, effect_id, attempt_id, generation, document, nonce}` | `bad_request`; `effect_not_found`, `attempt_stale`, `not_attempt_owner`, `attempt_closed`, `evidence_mismatch` | `{ok, replay, kind, effect_id, attempt_id, generation}` | 7 |
| `observeProjection(binding, cred, input)` | an executor holding `projection_sync` | `{kind, effect_id, attempt_id, state, generation, document, nonce}`; state `claimed` (lease ended) or `unknown` | `bad_request`; `effect_not_found`, `attempt_stale`, `state_changed`, `lease_active`, `evidence_mismatch` | `{ok, replay, kind, effect_id, attempt_id, generation}` | 9 or 7 |
| `shareOrder(binding, domains, cred, input)` (read) | the executor of the attempt | `{kind, effect_id, attempt_id}` | `bad_request`, `kind_unsupported`, `coord_schema_mismatch`, the executor credential's, `attempt_not_held`, `publication_ineligible` (a share that applies whose publication is not currently eligible by standing or integrity, the claim's own wait `ELIGIBLE`: no call, no report; integrity since the 009B final review, standing since its final authorization, 2026-12-19) | `{ok, kind, effect_id, attempt_id, type, expires_at, snapshot, publication_id, verification_id, applicable}`; a share applicable only if the domain also allows it now | read |
| `writeProjection(binding, kv, domains, cred, input)` (relay side) | the executor of the attempt | `{kind, effect_id, attempt_id}` | `bad_request`, `kind_unsupported`, `coord_schema_mismatch`, the executor credential's, `attempt_not_held`, `provider_unavailable`, `readback_failed` | `{ok, kind, effect_id, attempt_id, generation, document, pointer}` | read + KV |
| `servedProjection(binding, kv, domains, kind)` (the read path's check) | the future read path | the kind | `bad_request`, `kind_unsupported`, `publication_unsupported`, `projection_unavailable`, `coord_schema_mismatch`, `coord_unavailable` | `{ok, kind, generation, current, stale, complete, publications}`; each entry with `latest_accepted_version_id` | read + KV |

Claims, generic reports and observations of shares, unshares and syncs are §4.11's operations (`claimEffect` refuses
an applicable share whose publication is not eligible by standing now: `publication_ineligible`, and an applicable
effect whose target is busy: `target_busy`, each writing nothing; `reportAttempt` refuses a generation's sync succeeding
without its generation: `evidence_required`; `observeEffect` reopens a done share, unshare or sync only while it
applies and never records a generation's sync `present`).

**Current eligibility (Phase A P1 to P9, checked in the request's own transaction).** The named decision is the
version's `accept` (P1); no later version of the subject is accepted (P2: an undecided, revised or rejected successor
does not stop it); the version has no live publication (P6); none of the verifications the acceptance bound has been
invalidated (`integrity_lost`: a lost one is never replaced on the old acceptance, which is permanent: a successor and
a new adjudication); the version's moderation revision, the counted consents, the acceptance's verification set and the
subject's live publication are exactly those the request names (`state_changed`, P9); every required participant has a
counted consent (P4: live, for publication, under an agreement text the domain accepts now, by a participant active
and unrestricted in the kind; replacement consents count); no verification's latest finding is uncertain
(`integrity_uncertain`) and each was observed intact within `COORD.publication.fresh` (P5: 24 hours, decided
2026-12-18; 0011 caps it there; `integrity_stale`); and the domain publishes (P8). The
request seals its evidence (`coord_publication_evidence`) and the database requires it complete and current. A request
left unresolved never applies to replacement consents or evidence it did not name.

**Rechecks, uncertainty and freshness (008F.3 final review; decided 2026-12-18, final review the same day).** A
read-only finding records what an executor found when it read a current verification's protected snapshot again. It
creates no verification and changes no evidence, review or decision, so an intact snapshot needs no new review. A
verification's findings are numbered 1, 2, … in order (0011: the next number only, unique), and each request names the
count it read (`rev`), so a finding built before another landed is `state_changed`: a late intact read never clears a
newer doubt. The record-nothing rule alone could not meet the fail-closed requirement for known uncertainty (the
database would never learn of it, and a 23-hour-old intact observation would still authorize), so known uncertainty is
recorded (final review). The kinds of finding stay apart:

| Finding | Recorded | New publication | A live publication |
|---|---|---|---|
| historical verification | the verification (§4.12) | counts it while fresh | unaffected |
| latest successful intact observation | an `intact` finding (`recheckVerification`), the same file, revision, digest and size, still protected | renews freshness | unaffected |
| known current uncertainty: an answer that leaves integrity in doubt without establishing loss (`content_unreadable`, `metadata_inconsistent`, `protection_unconfirmed`) | an `uncertain` finding (`doubtVerification`) with its reason and no evidence | refused (`integrity_uncertain`) while it is the latest finding, however fresh the last intact one; a later intact finding resolves it | stays live but, while it is the latest finding, is not currently eligible (009B, decided 2026-12-18, reversing 008F.4's "stays live and served"): not served, left out of a new projection document, its shares waiting and not reopened, endable by a steward as `ineligible`; nothing ended or invalidated; a later intact finding restores it and creates nothing |
| a pure transient provider failure (timeout, outage, rate limit: no answer about the snapshot) | nothing; the verification stays current | counts the last intact observation while within 24 hours | unaffected |
| no intact observation within 24 hours | nothing (computed when it matters) | refused (`integrity_stale`) | stays live and served; age alone never ends a publication |
| confirmed loss (missing, changed, revision moved, protection lost) | an invalidation (§4.12) | refused (`integrity_lost`), for good on that acceptance | ended (`integrity`) in the invalidation's own batch, with its unshares and sync |
| definitive inability to verify (denied, no provider digest) | an invalidation `integrity_unverifiable` | likewise | likewise |

A transient timeout is never scientific evidence of loss. An artifact-free publication has no verification and no
finding or age applies to it. Whether an answer is intact, uncertain, transient or definitive is the executor's
attestation (P8); the database holds the order, the shape (an uncertain finding carries a reason and no evidence, an
intact one exactly the verification's evidence) and the fail-closed rule at publication.

No automatic replacement snapshot of an accepted version exists (008F.3 keeps the undecided-head restriction).

**Consent withdrawal during a restriction or suspension (F14, decided 2026-12-16 and 2026-12-18).** A consent
withdrawal authenticates with `withdrawalCheck()` (research-auth.js): the current credential version of an identity
that is `active` (restricted in the kind or not) or `suspended`. The runner lets that check run `consent_withdraw`
alone (any other action is a `TypeError` before anything is sent), so it grants no consent, no withdrawal for another
(the database requires the consenter's own event), no review, decision, role, membership or other kind-scoped change,
and recovers no credential. Revoked identities get no exception: `identity_revoked`, and 0011's rule refuses a revoked
consenter's withdrawal in the database. Exact consent id, kind and version, nonces, fingerprints and history are as
before. A restricted or suspended identity regains no scientific authority, and its other consents still count at no
decision or publication. Accepted risk: whoever holds a current credential can withdraw its owner's consent; that only
ends publications (the safe direction), is attributed and audited, and is undone by a replacement consent and a new
publication request. D7 stands for every other action.

**Replacement consent after acceptance (F15, decided 2026-12-16 and 2026-12-18).** A required participant, active and
unrestricted, gives a new consent (a new `n_` record) to the subject's latest accepted version, for publication, under
an agreement text the domain accepts now, at the exact consent revision. 0011 replaces 0008's `coord_consents_open`
forward: the undecided head as before, or an accepted version with no later accepted version, purpose `publication`;
never a version decided `revise` or `reject`, never a superseded version never accepted. It rewrites no consent and no
decision, transfers to no other version, restores no ended publication and creates no effect: a fresh publication
request counts it.

**Lifecycle and termination.**

| State | Recorded as |
|---|---|
| authorized publication intent | a live publication, its evidence, its generation and its effects, in the request's batch |
| pending external execution | its sync (and any share) not `done` |
| observed external publication | a done sync at its generation or later (the pointer, read back), its shares `done` |
| ended authorization | `ended_at`, `end_event`, `end_reason`, `closed_gen`: set once, together |
| pending external withdrawal | its unshares and the ending generation's sync not `done` |
| observed external withdrawal | those `done` (an unshare finding no public permission left) |
| failed or unresolved | an effect `failed`, `unknown` or `blocked`, for a steward (§4.11) |

A publication ends on exactly: `publication_withdraw` by any steward of the project (`withdrawn`, `restore` under the
restore runbook, or `ineligible` while a sealed consenter is not in good standing or, since 0012, a sealed
verification's latest finding is `uncertain`); the withdrawal of one of its evidence consents (`consent_withdrawn`);
the publication request of a later accepted version of its subject (`superseded`); an executor's invalidation of one
of its evidence verifications (`integrity`).

**Supersession (decided 2026-12-18; final review).** Publication-specific: creating, reviewing, revising, rejecting or
accepting a successor ends no publication and writes nothing for it; once a later version is accepted, an older one
gets no new publication (`version_superseded`, P2, and 0011); publishing the newer accepted version ends the subject's
earlier live publication in the same batch (`superseded`, with its unshares; P7). No scientific retraction follows a
successor's acceptance. A served entry names its exact version (`version_id`, `digest`) and, separately, its subject's
latest accepted version now (`latest_accepted_version_id`), which differs while a successor is accepted but not yet
published (test PB13). Each ending writes,
in its own batch and before the cause's own mutation, the kind's next generation, that generation's sync and, for a
publication that exposed files, one unshare per evidence verification. 0011 refuses a consent withdrawal or an
invalidation while a live publication still counts it, so no committed state has a live publication on withdrawn
consent or lost integrity. The decision and every evidence record stay; an acceptance is never rewritten into a
rejection.

Standing changes end no live publication record (F12, approved; final review 2026-12-18): a consenter's restriction,
suspension or revocation, or the publishing steward's loss of authority, leaves the historical authorization as
recorded and the decision untouched. They block new publications (P4), and, apart from the record, current eligibility
follows them (below). The publishing steward's later loss of authority does not affect current eligibility: its
authority was consumed when the publication opened.

**Current eligibility of a live publication (008F.4 final review, decided 2026-12-18).** A live publication is currently
eligible only while every consenter its evidence sealed is active (neither suspended nor revoked) and unrestricted in
the kind (`goodStanding`, coord-eligibility.js), and the kind's domain now still publishes this way (its `publication`
equals the publication's exposure), still accepts every sealed agreement text, and requires no consent the evidence
lacks (`domainEligible`). Live consents and current verifications are not rechecked here: a consent withdrawal or an
invalidation ends the publication in its own batch. Serving, the projection document and share execution each apply it
now; nothing is written when it changes, so a standing change fans out to nothing. Five levels, case by case (tests
PB15, PB16, SH12-SH16, PG14; for integrity UC1-UC10):

| Case | 1 historical authorization | 2 current eligibility | 3 platform serving | 4 pending or in-flight effects | 5 external sharing |
|---|---|---|---|---|---|
| a sealed consenter restricted in the kind | live record, decision unchanged | not eligible | left out at once; the view says incomplete | a pending share waits (`publication_ineligible`, nothing written; the database refuses its attempt); a done share does not reopen; a claimed share whose call has not started is stopped by its pre-call read (`shareOrder`: `publication_ineligible`, no call; 009B final authorization, 2026-12-19, replacing 008F.4's "may land"); a call already under way may land and is recorded as it happened | a shared snapshot stays readable until the corrective ending's unshare runs |
| the restriction lifted | unchanged | eligible again | served again (or after the next generation, if a refresh wrote a document without it) | a waiting share runs: its own authorization, nothing removed is recreated | unchanged; nothing re-shared that was removed |
| a sealed consenter suspended | as restricted | not eligible | as restricted | as restricted | as restricted |
| the suspension ended (reinstated) | unchanged | eligible again | as lifted | as lifted | as lifted |
| an unresolved uncertain finding of a sealed verification (009B) | live record; verification and acceptance unchanged | not eligible | left out at once | a pending share waits; a claimed share whose call has not started is stopped by its pre-call read (`shareOrder`: `publication_ineligible`, no call; 009B final review); a call already under way may land and is recorded as it happened; a done share does not reopen | a shared snapshot stays readable until a steward's `ineligible` ending's unshares run |
| a later intact finding | unchanged | eligible again | as lifted | as lifted | unchanged; nothing re-shared that was removed, nothing ended reopened |
| a sealed consenter permanently revoked | live record until ended | not eligible, never again | left out | shares wait (a claimed one is stopped by its pre-call read) until the ending, then are cancelled | removed by the terminal path: a steward's `ineligible` ending, then its unshares |
| a sealed agreement text no longer accepted (deployment) | live record | not eligible | left out at once | the pre-call read (`shareOrder`) stops a share: `inapplicable`, terminal (the claim and the database cannot see the domain) | readable until a steward's `withdrawn` ending removes it |
| the domain's exposure changed, either way, or its consent requirement widened (deployment) | live record | not eligible (exposure must equal the publication's: fail closed) | left out at once | as for wording | as for wording |
| a sealed consent withdrawn | ended (`consent_withdrawn`) in the withdrawal's batch | n/a (ended) | left out | pending shares cancelled at claim; unshares and the sync written atomically | removed when the unshares run |
| an accepted verification invalidated | ended (`integrity`) in the invalidation's batch | n/a (ended) | left out | as for a withdrawn consent | as for a withdrawn consent |

**The corrective `ineligible` ending (decided 2026-12-18).** When a live publication is no longer eligible by standing
or by integrity without any ending, its snapshots stay readable through their public permissions, and serving alone
cannot remove that. The bounded path: `withdrawPublication` with reason `ineligible`, by an identity under an effective
steward grant covering the project, naming one exact live publication. It is accepted only while one of that
publication's sealed consenters is suspended, revoked or restricted in the kind, or (009B, decided 2026-12-18) one of
the verifications it sealed has an unresolved `uncertain` finding, its latest (`integrityClear`): the guard
(`publication_eligible` otherwise), a post-condition and the database's ending rule (0011's, replaced by 0012's, which
adds the integrity reason) each check it, so it can never end an eligible publication. It ends that
publication through the ordinary ending path (the next generation, its sync and one unshare per evidence snapshot of a
`listing_with_files` publication; 9 statements, at most 26 effects) and nothing else: it authorizes no publication,
shares nothing, touches no other publication's snapshot (an unshare applies only while no live publication counts its
verification), keeps the decision, the evidence and every attempt, and records its reason and event. It is the
terminal path when a consenter is revoked. Restoring eligibility restores nothing: the ending stands, and a new request
(fresh evidence and integrity) is a new record. Domain-side ineligibility is not a ground for `ineligible` (the database
cannot check a domain); a steward ends such a publication with `withdrawn`.

Why no automatic fanout: an identity can be a sealed consenter of any number of publications, so ending or unsharing
them inside the standing change would make one change's size unbounded (the limit is 16 statements, one outbox result
per change). Instead the standing change writes nothing about publications, current eligibility is computed where it
is used, and removal is one bounded change per publication. Finding the affected publications (a steward-facing read of
live publications not currently eligible) is an endpoint requirement (§15).

**The removal-only exception (F10).** An executor's event creates effects in exactly one case: its invalidation of a
verification ends the live publication that counted it (`integrity`), and that same event writes that publication's
unshares and its generation's sync. The runner admits an executor's effect statement only as the removal outbox
coord-effects.js brands (`removalOutbox`), only under `effect_observe`; 0011 replaces 0009's `coord_effects_not_by_executor`
by name to admit only unshares of the publication that event ended for integrity and the sync of the generation it
wrote. Never a share, a snapshot, another publication's unshare, an effect from a recheck or a lapse, or any provider
parameter: every parameter is copied by kernel SQL from the publication, its sealed evidence and the generation.

**Sharing and unsharing.** A share (one per counted snapshot of a `listing_with_files` publication) makes that exact
protected snapshot readable by anyone; an unshare removes every public permission from it. A snapshot belongs to one
verification of one version, and a version has at most one live publication, so the only legitimate public readers of
a snapshot are that publication's, and only while it exposes files; removing every public permission cannot take away
access a current publication exposing files needs. Applicability at claim (coord-effects.js `APPLICABLE`, and the
attempt rule of 0011 as replaced by 0012): a share while its publication is live and its verification current; an
unshare once its publication has ended and no live publication exposing files counts the verification (009B, 009A
finding C1: a listing-only replacement needs no file access, so it no longer cancels the removal); otherwise cancelled
(`inapplicable`), with no attempt. A share of a live publication not eligible by
standing waits (`WAITS`: `publication_ineligible`, nothing written; 0011's attempt rule refuses it too, and a done one
does not reopen); the pre-call read adds the domain now (`shareOrder`: a share it no longer allows is not executed,
`inapplicable`) and applies the claim's own wait again (`ELIGIBLE`: integrity since the 009B final review, standing
since its final authorization, 2026-12-19): a share whose publication has an unresolved uncertain finding or a sealed
consenter restricted, suspended or revoked is refused `publication_ineligible` however early it was claimed (no call, no
report, an observation after the lease, then it waits). One operation per target in flight (`FREE`): a
share waits for any share or unshare of its snapshot claimed or unknown, and for a blocked unshare (the removal
direction goes first); an unshare waits only for a share in flight. A stale share never restores withdrawn material: it
is cancelled at claim, or its pre-call read (`shareOrder`) says it no longer applies and no call is made (`inapplicable`
failure); a share that lands after its publication ended is recorded as it happened, and its unshare, written when the
publication ended, runs after it. A stale unshare never removes a replacement's access: it is cancelled while the
replacement is live, and the replacement's share cannot run before it resolves. Provider calls are never assumed
idempotent (decided 2026-12-18): the adapter looks before it creates, records the permission found or made, treats a
lost answer as unknown (observation first), and blocks duplicates and partial changes for a steward. A done share or
unshare reopens on drift only while it applies.

**Projection generations, coalescing and budgets.** Each kind's desired generation rises by one with each event that
opens or ends a publication of the kind or refreshes its projection (`coord_projection_generations`: monotonic, no gap,
each naming its event). Each such event writes its generation's own `projection_sync`, with its own five attempts
(`COORD.execution.attempts`; 20 structural); no effect serves the projection's whole life, and no attempt history is
reset. Coalescing happens at claim: a sync whose generation is no longer the latest is cancelled (`inapplicable`) with
no attempt and no call, and only one generation's sync is in flight per kind; a newer generation is never dropped. A
sync succeeds only through `reportProjection`, recording the generation the relay built (at least its own, at most the
latest) and the document's digest; an unknown or expired one is resolved `present` only at its generation or later; a
done one reopens on drift only while it is the latest. When the latest generation's sync is exhausted or cannot be
reopened, a steward refreshes the projection (`projection_refresh`, decided 2026-12-18), which advances the generation
with no publication change and a fresh effect. Syncs of LABELLED test producers carry no generation and keep 008F.2's
behaviour.

**The projection and safe serving.** The relay builds a deterministic document from one batch of reads (the kind, the
generation read, and for each live publication currently eligible: its ids, the version's relay digest, the acceptance
time, its opening generation, its contributors' handles, the domain's listing fields and, for `listing_with_files`, its
snapshots), puts it under its content digest, moves the pointer unless the pointer already names a later generation,
reads both back and deletes the kind's other documents. KV is a derived projection: no conditional write or
compare-and-swap is assumed, so a slower write can still move the pointer back. The read path's check
(`servedProjection`, authoritative serving: final review) therefore trusts neither the pointer nor the document: it
checks the digest and the document's form (exactly `kind`, `generation`, `publications`, of this kind and the pointer's
generation), builds the document the database gives now, and serves only the pointed document's entries exactly equal
(as canonical JSON) to their counterpart there, each once. An entry withdrawn, ineligible now, altered in any field
(listing, digest, contributors, files, version), thinned, padded or of another kind is never served. It reports `stale`
(the document's generation is not the latest) and `complete` (the document's entries are exactly the database's now),
so a filtered, partial or altered document never passes for a complete current projection (tests PG4 to PG7, PG10,
PG13, PG14). A steward refresh builds through the same eligibility, so it never brings an ineligible entry back. Kept
apart:
- preventing stale content from being served by the platform: the read path's check, at once;
- physically removing old documents: the relay's cleanup after a sync, best effort;
- revoking direct access to shared files: the unshares, eventually (after execution and propagation);
- copies already fetched or downloaded by third parties: never recalled. Withdrawal does not guarantee deletion of
  material already distributed.
Production serving safety (the read path's own primary read, caching, propagation) remains a platform requirement.

**External races.** The database and the providers share no transaction; no distributed atomicity is claimed. A claim
is acknowledgement, not authority (§4.11): the executor reads current applicability and its lease immediately before
any call. Between that read and the call a publication can still end; the corrective unshare and sync already exist,
the exclusion keeps them after any operation in flight, and reconciliation (an observation of drift) reopens a done
unshare or the latest sync. An operation landing after its observed absence (the in-flight assumption broken) is found
only by a later observation.

**Restoration (F17; not implemented, no restore run).** Before production, the restore runbook must: set the
deployment execution hold; quiesce executors and account for operations in flight; rotate `COORD_EXECUTOR_SECRET` and
re-create executors; review resurrected identities, grants and publications; recover every consent withdrawal and other
safety-relevant change made after the restore point from trusted evidence and end the affected publications
(`publication_withdraw`, reason `restore`); fail closed, ending any publication whose post-restore consent history
cannot be reconstructed; reconcile effects and KV against the restored state; and lift the hold only on explicit
authorization. A restored database cannot establish that a withdrawal never happened.

**Transaction statements (the limit stays 16; measured on node:sqlite).**

| Change | Statements |
|---|---|
| publication request (any number of artifacts up to 25, superseding or not) | 13 |
| worst case: a successor's request superseding a 25-artifact publication, 22 required consents (47 evidence rows; 25 shares, 25 unshares and a sync in one outbox statement) | 13 |
| publication withdrawal | 9 |
| consent withdrawal (ordinary, restricted or suspended; ending a publication or not) | 11 |
| replacement consent | 5 |
| integrity invalidation (ending a publication or not; up to 26 effects) | 11 |
| integrity finding: intact (`recheckVerification`) or uncertain (`doubtVerification`) | 5; 5 |
| corrective `ineligible` ending (a 25-artifact publication: 25 unshares and a sync) | 9 |
| projection refresh | 7 |
| share or unshare claim; report (`reportAttempt`) | 7; 7 |
| sync claim; `reportProjection`; `observeProjection` | 7; 7; 9 or 7 |

Each is undone whole by a failure between any two of its statements; a replay writes nothing. One event ends at most
one publication (0011: `end_event` unique) and opens at most one, so the fanout is bounded by construction: 25 shares
and 25 unshares and one sync at most.

**What holds on its own, and what is trusted.**
- **The database (0011)** on its own: a publication only from its request event, under an effective steward grant
  covering the project, of the version's acceptance, the latest accepted version, with exactly its sealed evidence
  (live counted consents of participants in good standing; the acceptance's current verifications, one per reference,
  each observed intact within 24 hours with no uncertain finding latest), at the generation its event wrote; one live
  per version and per subject; ended once, by an allowed ending event at its generation (`ineligible` only while a
  sealed consenter is not in good standing or, since 0012, a sealed verification's latest finding is uncertain; a
  supersession only by a request event that has opened no publication and ended no other, 0012); at least one sealed
  consent (0012); generations monotonic per kind; no consent withdrawal or invalidation
  while a live publication counts it; no revoked consenter's withdrawal; replacement consent only to the latest accepted
  version; share and unshare scope through their publication; the removal-only exception; claim-time applicability,
  standing for a share's attempt and reopening, and one operation per target; a generation's sync done or present only
  at its generation or later; reopening only while applicable; findings numbered in order, an intact one exactly a
  current verification's evidence, an uncertain one a reason and no evidence.
- **The post-conditions, before commit** (trusted code): the domain's consent requirement and the current agreement
  texts of a publication's evidence, the exact outbox set (shares, unshares, sync), the exact ending and generation
  (an `ineligible` one restated), the exact publication row and evidence list, a finding's number and recorded reason.
- **Trusted operation code alone:** the refusal codes and their precedence, the 24-hour age used (the database caps
  it), the domain's `publication` choice and every domain-side eligibility condition (exposure, agreement texts,
  required consents: in serving, the projection and the pre-call read), the runner's principal partition for the
  withdrawal check and the removal brand (the database is the boundary for both), the projection's content and the
  serving comparison, and an adapter's attestation of what it found and how it classified it (intact, uncertain,
  transient, definitive).

**Evidence.** node:sqlite and Node WebCrypto, through the real operation libraries; a synthetic Drive permission model
(`relay/test/fake-shares.js`) and a synthetic KV (`relay/test/fake-kv.js`) whose behaviour is an assumption. Nothing ran
on workerd, deployed D1, Drive or KV; concurrency is serialized transactions only (P2).

**Remaining before production.** P1 for 0011 on deployed D1 (window functions in an `INSERT … SELECT … UNION ALL`, the
13-statement layouts aborting at each position, triggers reading `unixepoch()`, the replaced and dropped triggers in one
migration file); P2 (concurrent requests, withdrawals and claims of one target); P8 for the share adapter (permission
listing, creation and deletion by id, duplicates, lost answers, landing after the client gave up, propagation of a
removal, that only the service account can change a snapshot's permissions); P9 for KV (put and get, pointer
propagation, list by prefix, no conditional write, stale reads at the edge); the read path itself, reading the primary;
the restore runbook; executor credential custody; an endpoint for the steward read of live publications not currently
eligible (local since 009B: `ineligiblePublications`, §4.13); a deployment that narrows a domain (a removed agreement
text, a narrower exposure, a wider consent requirement) has stewards end the affected publications first, found by that
read (`withdrawn`), since the claim and the database cannot see a domain; it then lets their unshares run (a deployment
holding execution lifts the hold for them) and confirms every removal done, reissuing any that failed, before
republishing (009B: an unshare is now inapplicable only while a live publication exposing files counts its
verification, so a listing-only republication no longer cancels it; a changed exposure, either way, still leaves
existing publications out until they are published anew); the
recheck adapter's classification of intact, uncertain, transient and definitive answers (P8); every earlier platform,
primary-read, authorized-read, pagination, throttling, retention, restore, credential-custody and operator-runbook
requirement.

**009B corrections (009A audit, decided 2026-12-18; migration 0012).** Local, node:sqlite evidence only.

- *Exposure narrowing (C1).* An unshare is inapplicable only while a live publication exposing files counts its
  verification (`APPLICABLE`, 0012's attempt and reopening rules). A publication republished as a listing after its
  domain was narrowed no longer cancels the earlier publication's unshares, which run and remove public access.
- *Mandatory removals (H1).* An unshare is a mandatory removal: `cancelEffect` refuses it (`removal_mandatory`), and
  0012 lets an unshare become cancelled only at its claim, as inapplicable, while a live publication exposing files
  counts its verification. Five attempts per effect and the database's 20 are unchanged, but exhausting an effect never
  ends the obligation: a removal is open when its outcome is settled (failed, cancelled, or blocked with its attempts
  spent), removal is still required, and no other unshare carries it (coord-effects.js `REMOVAL`; decided by structure,
  never by creation times, at the 009B final review): it has not been reissued, no later ending (a publication of a
  greater `closed_gen`, the kind's unique per-event generation) wrote an unshare of the snapshot, and no other unshare
  of the snapshot is outstanding (pending, claimed, unknown, or blocked with attempts left) in any order. A done unshare
  meets the obligation only as the reissue of it or as a later ending's: one of an earlier ending, or merely of the same
  second, proves nothing about access exposed after it. So each snapshot has at most one open removal, the head of the
  latest ending's chain. `executionReport`'s attention lists every open removal, and an effective steward of the kind
  reissues one with `reissueRemoval` (`removal_reissue`, 5 statements): a new unshare copying the old one's scope,
  snapshot and evidence identity, pending, with its own attempts; the old one stays, with its attempts and observations,
  as history. Refusals after the runner's: `not_steward`, `effect_not_found`, `removal_unsupported` (not an unshare),
  `removal_satisfied` (done), `removal_unresolved` (pending, claimed or unknown: let it run or observe it; blocked with
  attempts left: requeue it), `removal_not_required` (a live publication exposing files counts it: that access is
  authorized), `removal_outstanding` (another unshare carries it, as above), `id_collision`; and `execution_held` before
  the store. 0012 restates the scope, the settled outcome, the requirement, the carrying and the steward grant
  (`coord_effects_reissue_matches`).
- *Integrity uncertainty (H2, reversing 008F.4's "stays live and served").* While a verification a live publication
  sealed has an unresolved uncertain finding (its latest), the publication is not currently eligible
  (coord-eligibility.js `integrityClear`): `servedProjection` does not serve it and `writeProjection` leaves it out of a
  new document; its pending shares wait (`publication_ineligible`) and its done shares are not reopened (0012 restates
  both); a steward may end it as `ineligible` (0012 accepts that reason for it), which unshares its files. Its
  verification, acceptance and record are untouched. A later intact finding restores eligibility and creates nothing:
  a waiting share then runs under its own authorization, serving resumes against the database at once, and a new
  generation's document (a steward's `projection_refresh` or any later ending) completes the projection. A claim or a
  running lease never overrides current eligibility (009B final review): a share claimed before the finding whose
  call has not started is stopped by its pre-call read (`shareOrder` refuses `publication_ineligible`; no call, no
  report; after its lease an observation finds nothing made, and the share then waits). A call already under way when
  the finding is recorded may still land: it is recorded as it happened (`unknown`, then observed), the publication is
  not served, and the corrective ending removes it. The pre-call read narrows the race and cannot remove it. Access
  granted before the finding stays until that corrective ending: the steward read below reports it; a later intact
  finding never reopens an ended publication or recreates a removed permission.
- *Standing at every new share call (009B final authorization, 2026-12-19, superseding 008F.4's "a standing change
  during a lease is treated as after completion" for external operations not yet started).* Current publication
  eligibility applies to every new external share call, and a claim or an unexpired lease never overrides an
  ineligibility established after it. `shareOrder` reads the claim's own wait (`ELIGIBLE`: every sealed consenter
  active and unrestricted in the kind, and no sealed verification doubted), so a share claimed while eligible makes no
  provider call once a sealed consenter is restricted, suspended or permanently revoked (`publication_ineligible`, no
  write, no report; after its lease an observation finds nothing made and the share waits at its claim). A consent
  withdrawal or a termination (the publication ended) and the domain now (unsupported agreement text, exposure,
  consent requirement) keep answering `inapplicable`, a terminal failure of that effect, and outrank the wait.
  Temporary and permanent stay distinct: a standing change ends no publication record and writes nothing; restored
  while the publication is live, a waiting share runs under its own authorization and nothing is created; a revocation
  waits for a steward's corrective `ineligible` ending, which cancels it; nothing ended reopens and no removed
  permission is recreated. An external operation already under way may still complete: its observed outcome is recorded
  as it happened (a lost answer stays `unknown` until observed), serving leaves the publication out,
  `ineligiblePublications` lists it, and the corrective ending's unshares remove it. The fresh read narrows the race
  between the read and the provider call and cannot remove it. Tests SH12, SH14-SH16, UC10.
- *Steward discovery (release gate A).* `ineligiblePublications(binding, domains, cred, {kind, grant_id, after})`
  (coord-publication-reads.js): one batch of reads, scoped by the exact steward grant named (a kind grant reads the
  kind, a project grant its project), of the live publications not currently eligible, each with its ids, exposure,
  opening time and generation, its reasons from a fixed list (`agreement`, `consent_requirement`, `exposure`,
  `integrity_uncertain`, `standing`, never which identity or how) and the `end_reason` its corrective ending accepts
  (`ineligible` for standing or integrity, else `withdrawn`); keyset pages of 25 with `next`. Refusals: `bad_request`,
  `kind_unsupported`, `coord_schema_mismatch`, the credential's, `not_steward`. It writes nothing; it must read the
  primary database.
- *Supersession ending (M2).* 0012's ending rule refuses a supersession by a request event that has opened a
  publication or ended another, so a raw UPDATE OR REPLACE can neither misattribute a supersession nor delete the row
  the request really superseded.
- *Consent (decided 2026-12-18).* `defineDomain` refuses a publishing domain whose consent list is empty; a request also
  needs a nonempty required-consenter set (`consent_required`, post-condition `consents >= 1`), and 0012 refuses a
  publication sealing no consent.
- *Runner (M1, L3).* Lower-bound time checks are declared (§10.1 Time); a spec naming a table quoted or with a schema
  prefix is refused before anything is sent. The one-second reading only classifies a refusal: it applies when the
  guard wrote no event, no event of this attempt exists, every check holds at the diagnosis's own reading, and a
  declared lower-bound check fails one second earlier; the first such check's refusal is the answer. The guard, and so
  every authorization and time condition, uses its own reading unchanged; upper bounds (credential and code expiry, a
  lease still running for a report) are never read early; a committed change is answered from its event's own time;
  two seconds or more between the guard and the diagnosis stay `coord_inconsistent`; a failed store call stays
  `outcome_unknown`. The diagnosis is a read.
- *Decisions (L2).* The review minimum, the domain's conflicts (reviewers and decider) and the consent requirement are
  restated as post-conditions over the stored evidence.
- *Verification (final authorization, 2026-12-19; node:sqlite and synthetic providers only).* Relay 798 tests and the
  same 798 with every trigger recreated in reverse order (254); Mother Python 243; schema 12, migrations 0001-0011
  byte-identical to `65db793`; fresh sequential migrations 0001-0012; three complete lifecycles; largest measured
  transaction 13 statements (limit 16). `shareOrder` stays one batch of two reads and writes nothing. SH12, SH14 and
  UC10 fail against the integrity-only `shareOrder` and pass now. Nothing ran on workerd, deployed D1, Workers, Drive
  or KV, and no Worker bundle was built: esbuild was not available offline. A static import inspection shows the
  deployable Worker's closure (15 modules from `index.js`, no dynamic import) reaches no COORD operation library.

## 5. Last-steward protection (ID-2) [POLICY]

- In every initialized kind scope, an ordinary operation is refused if it would leave the kind with no effective
  active steward (§4.4). This covers role revocation, role renunciation, permanent identity revocation, suspension and
  restriction in the kind. An operation on a whole identity (revocation, suspension) is checked against every kind in
  which that identity is an effective steward.
- The guard counts effective authority, not stored rows. Suspended, revoked and restricted stewards do not count, and
  neither do revoked or renounced roles.
- The guard runs in the same authoritative transaction as the change, so two concurrent removals of a kind's last two
  stewards cannot both succeed [VERIFY P2 for production].
- Project scopes have no separate guard, because their kind's authority covers them. [008E.1b] Project grants never
  count as kind stewards: the guards read `coord_effective_roles`, which holds kind grants only, so a project steward
  neither satisfies nor blocks this guard, and the only steward of a project may renounce.
- Operational requirement: before a kind is activated in production, it has at least two independently controlled
  stewards (different people, each with their own credential and device).
- Exceptional operator intervention (§7) lies outside ordinary application authority and outside this guard. It
  needs a separately authorized and reviewed out-of-band recovery procedure. Ordinary bootstrap is never reopened, and
  there is no emergency application endpoint.

What the guard does and does not do:

- It prevents ordinary administrative lockout. It does **not** prevent a malicious administrative takeover by a
  compromised authorized steward: such a steward can revoke or restrict every other steward of the kind, and the
  guard then protects them as the last one. The audit shows it, and only §7 undoes it. This is an acknowledged
  limitation of the initial trusted pilot. Multi-party approval for sensitive administrative operations is a possible
  future safeguard; it is not a v1 requirement and is not implemented.
- It counts effective authority (§4.4), which the system recognizes from stored records. A steward whose credential is
  lost, or who is unavailable, still counts. If that steward is the kind's last, the kind can no longer be
  administered and only §7 remains. Lost credentials remain a recovery limitation (§9.3).
- A compromised last steward cannot be suspended or removed through an ordinary operation. The guard stays
  transactional, and only §7 applies.

**Status.** Role revocation and renunciation keep this guard locally since 008C.3 (`coord-roles.js`), read from the
effective-authority view inside the change's transaction and checked again by a post-condition. Each targets its exact
grant (§10.1); the guard applies to that grant unchanged. Permanent revocation,
suspension and restriction are 008D. Concurrent removals are shown interleaved sequentially on node:sqlite only (P2).

[008D.1, 2026-12-12] The guards for those three exist (`coord-authority.js`), and their operations are 008D.2 (local,
on no route, since 008D.2: restriction keeps the implied guard explicit; suspension and self-revocation guard every
kind at once):
- a restriction checks that another effective steward of its kind remains, before and after;
- a suspension or permanent revocation checks every kind where the identity is an effective steward. Its
  post-condition rebuilds those kinds from facts the change does not alter: a live steward grant and no live
  restriction there;
- one condition covers every kind, so a change applies everywhere or nowhere;
- a kind where the identity is not an effective steward is not checked (its grant ended, it is restricted there, or
  the kind already has no effective steward). Such a kind never blocks an otherwise valid change (L10).

Nothing restores an initialized kind that has no effective steward. Such a state is an exceptional integrity or
operational incident for §7. The operations refuse to create one, but a restore, an out-of-band change, or platform
behaviour not yet verified (P2) could still produce it.

## 6. Bootstrap (ID-3) [POLICY]

Bootstrap initializes one explicitly supported kind scope by giving it its first steward. Issuing a bootstrap code
and initializing the scope are distinct events.

| Rule | Detail |
|---|---|
| Supported kinds only | issuance is refused for a kind that code does not register. Bootstrap never creates a kind or a project |
| First identity | for a registered kind not yet initialized, the operator may issue an enrollment code (§8.2). Redeeming it creates one research identity with no role. Such a code is refused once its kind is initialized, even if it was issued before |
| Issuance | the operator presents the bootstrap secret, names a kind and binds the code to one research id. Before issuing it, the operator verifies through a trusted procedure that the intended person controls that research identity and its credential. Issuance is refused once the kind is initialized. Several codes may be outstanding at once; at most one ever initializes the kind |
| Expiry | 24 hours from issuance. An expired or cancelled code that was never redeemed initializes nothing, and the kind stays eligible |
| Redemption | needs the bound identity's current credential and every applicable eligibility check (§3.4). One authoritative transaction spends the code, grants the initial steward role at `kind:<k>`, permanently records the kind's initialization and writes the audit event (§10). If anything fails, nothing changes |
| Once only | an initialized kind never becomes eligible for ordinary bootstrap again, even if every steward becomes unavailable (§7). Concurrent redemptions cannot both initialize it, and an outstanding code cannot initialize a kind that is already initialized |
| After initialization | issuance and cancellation differ. No operator code can be issued for the kind any more. Outstanding operator codes (bootstrap and enrollment) are not cancelled by the initialization: no state changes and no event is written for them. They can never be redeemed, because every redemption re-checks that the kind is uninitialized and initialization is permanent. The operator may still cancel them |
| Authority | the bootstrap secret grants no ordinary scientific authority. It issues and cancels operator codes and nothing else: no role, review, decision or other change |
| Secret | `COORD_BOOTSTRAP_SECRET`, separate from the WIRE credentials (`TOKEN_HMAC_SECRET`, install and professional tokens, `INTAKE_KEY`, `MOTHERSHIP_SENDER_KEY`), from `ADMIN_KEY` and from `RESEARCH_TOKEN_SECRET`, and sharing no key material with any of them. It is never echoed, logged or written to audit. Removing it after use is an extra operational measure; the initialization record is the authoritative one-time guard |
| Status | implemented locally in 008C.2 (`coord-bootstrap.js`, `coord-issue.js`; relay/README.md), on no route. The evidence is node:sqlite only (§15) |

**Redemption mode [POLICY, D2, 2026-12-11].** Mode B only: a bootstrap code is bound to an existing research id at
issuance and grants the initial steward role to that identity, authenticated by its own credential. The former mode
A, in which a bootstrap redemption created the identity, is removed. So no single intercepted code can take a kind
(the bound credential is also needed), and no lost response can lose one: the identical request is answered from its
committed event (§10.1).

## 7. Administrative recovery (ID-4) [POLICY]

A kind may become impossible to administer through ordinary operations: no usable steward is left, every steward's
credential is lost, or the last steward is compromised. The only recovery is then exceptional, out-of-band
intervention by the operator (the holders of the Cloudflare account). The application provides:

- no emergency takeover endpoint;
- no automatic or ordinary reopening of bootstrap for an initialized kind;
- no standing application-level global scientific administrator.

Any such intervention needs a recovery procedure that is separately authorized and reviewed, and it is carried out
out of band. Before production activation, the runbook for that procedure must define:

- who may authorize a recovery, and how that authorization is recorded;
- the checks to make before acting;
- the auditable evidence a recovery leaves: an audit event marked as an operator event (§10), plus the runbook's own
  record.

This contract does not specify the recovery statements, and nothing implements them.

## 8. Codes (ID-5)

### 8.1 Rules for every code [POLICY]

- Each code carries at least 128 bits of cryptographic entropy.
- Codes are stored only as a one-way hash, never as plaintext. [POLICY, D9, 2026-12-11] A code is
  `plsc1-{e,r,b}-<32 lowercase hex>` (enrollment, role, bootstrap; 128 random bits), parsed strictly. Its record has
  an independent random id (`c_` and 32 hex digits) and the full SHA-256 verification digest of its text, domain
  separated; both are unique.
- A code is single use, enforced in the redemption transaction, so concurrent redemptions cannot both succeed.
- Each code's expiry is fixed at issuance (§8.2) and checked on the service clock inside the redemption transaction.
  An authorized party may cancel a code before it is redeemed (§4.3, D5). A cancelled, expired or voided code (§4.5)
  never redeems.
- [POLICY, D9] Refusals use fixed, non-sensitive error codes. A caller who has not authenticated cannot use them to
  tell code records or identities apart. The final HTTP statuses and failure throttling are DEFERRED to the endpoint
  stage.
- The raw code appears only in the issuance response to the authorized issuer. It never appears in logs, audit,
  public responses, refusals or other reads.
- Interception risk: every code is a bearer secret until it is spent. Whoever intercepts it in transit (in email,
  chat or on a shared screen) can redeem it in the intended holder's place. Issuers send codes over a channel they
  trust, and cancel any code they believe was exposed. Role and bootstrap codes limit the damage, because they also
  need the bound identity's credential; enrollment codes do not, and an operator enrollment code yields only an
  identity with no role (§6).

### 8.2 Code types [POLICY]

| | Enrollment code | Role code | Bootstrap code | Gazette membership code |
|---|---|---|---|---|
| Issued by | an effective kind steward, through their grant; or the operator, for a registered kind not yet initialized (§6) | as in §4.3 | the operator, with the bootstrap secret | DOMAIN |
| Effect | creates a new research identity with no roles | grants one role at one scope to one existing identity | initializes one kind (§6) | a membership (DOMAIN) |
| Bound to | nothing (a bearer code); recorded against the issuing grant | a research id, a scope and a role, fixed at issuance; recorded against the issuing grant | a kind and a research id (§6) | DOMAIN (target binding deferred) |
| The redeemer presents | the code, a handle and a recovery commitment (§9.4), with no Authorization header | the code and the bound identity's valid credential | the code and the bound identity's valid credential (§6) | the valid credential of a research identity |
| Expiry | 7 days | 72 hours | 24 hours | DOMAIN |
| Creates an identity | yes, exactly one | never | never | never |

**Enrollment [POLICY, D4, D6, 2026-12-11].** A request that carries any Authorization header is refused and the code
stays unspent; the header is neither validated nor described in the answer. So an enrolled identity never creates a
second one by accident. Redemption re-verifies the issuer: the issuing grant must still be effective, or, for an
operator code, the kind must still be uninitialized.

**Project role codes [008E.1b].** A project role code is a role code (`plsc1-r-`, type `role`) whose record names its
project (`coord_codes.project_id`, fixed for ever, of the code's kind); its lane is in its record, never in its text. It
is issued by an effective kind steward through their grant, for 72 hours, and redeemed only into a project grant (§4.3).

**Gazette membership.** The rules for membership, target binding and Drive access are deferred to the Gazette
integration. [008E Phase A, D-E2, 2026-12-13] Membership is not a code: the shared mechanism is the bound offer of §4.6,
so the "Gazette membership code" column above is superseded and no membership code type exists.

## 9. Credential lifecycle (ID-6) and lost responses (ID-7)

### 9.1 Operations [POLICY]

| Operation | Who | Effect | Guard |
|---|---|---|---|
| Rotation | the identity, with its current credential | `tv + 1` in one transaction; the previous credential is invalid from that commit | §3.4; the expected generation (§10.1) |
| Scoped restriction, and its removal | an effective steward of kind *k* | as in §3.2, in kind *k* only | last steward (§5) for a restriction |
| Permanent revocation | the identity itself, with its current credential | status `revoked`: every credential stops working; the research id and handle stay reserved forever; past authorship and attribution are kept | last steward (§5) |
| Global suspension, and reinstatement | the operator, exceptionally | status `suspended`, or back to `active` | last steward (§5) for a suspension |
| Credential recovery | — | DEFERRED | — |

What revocation or suspension does to domain state (live assignments, memberships, ownership) is DOMAIN.

[008D.3, 2026-12-13] Rotation exists locally, on no route: `rotateCredential(db, env, cred, {tv, gen, commitment,
nonce})` (`coord-rotate.js`; relay/README.md):
- the caller's own current credential, at identity scope (a kind restriction does not block it, L9); the identity
  active; the exact schema; `tv` equal to the credential's version and to the stored one; `gen` equal to the stored
  generation (`state_changed` otherwise); a commitment to an independent recovery nonce, never the request nonce's,
  on no other event (`commitment_reused`); `tv`, `gen` and the commitment are in the fingerprint;
- the replacement is minted for `tv + 1` before anything is sent: without a usable research secret, or if minting
  fails, nothing is sent and nothing commits. It is minted only under the key that authenticated the credential
  (§3.3); a credential authenticated under another key is `unauthorized`, and nothing is sent. A version with no next
  one (`TV_MAX`) is refused before the store;
- one protected change: the `rotate` event (the identity as actor and subject, the new version, the unchanged
  generation, the commitment, the event's time), then the version step that migration 0004's transition rule ties to
  it, with every effect counted and the post-conditions checked before commit. Codes, grants, restrictions, the
  status and the generation are untouched;
- the answer `{ok: true, replay: false, tv, credential}` is given only when this attempt's event is exactly the
  rotation intended; any discrepancy is `coord_inconsistent` and no credential leaves. A rotation is never
  acknowledged: the identical request after the commit presents the superseded credential and is
  `credential_outdated`, with no authentication exception (L16). Rotation recovery (§9.4) is the way back to a lost
  answer.

[POLICY, L7, 2026-12-12] The operator suspends and reinstates through a separate principal (`OPERATOR`),
authenticated by `COORD_OPERATOR_SECRET`. That secret shares no key material with any other COORD or WIRE secret.
- The principal runs those two actions only, at identity scope only. The database refuses the actor `operator` on
  any other action.
- It grants no scientific role, code issuance, bootstrap, credential rotation or recovery, read or SQL.
- It is neither `ADMIN_KEY` nor a standing application administrator (§7).
- The presented secret is checked in constant time before the principal is used.
- The secret and the principal exist since 008D.1; the operations are 008D.2.
- [008D.2] `suspendIdentity` and `reinstateIdentity` (`coord-suspend.js`) check the presented secret with the shared
  constant-time check (`operatorRefusal`) before reading their input. A missing, malformed or shared secret fails closed
  (`coord_not_configured`), and so does a crypto failure. Neither is on a route or endpoint; no secret is configured.

Suspension and reinstatement keep the identity's grants (L20) and its credential version: neither changes `tv`
(008D.1 final review, 2026-12-12).

On a compromised credential (L11): suspension contains access, but reinstatement restores the same credential, a
stolen one included. A reinstated identity's ordinary credential works again, a previously compromised one included,
although every credential recovery opened before the suspension stays invalid for good (§9.4). Reinstatement does
not rotate the credential and does not make the identity safe again. The person can enroll a new identity, which
inherits none of the old one's authority or credit (§9.3). The operator's runbook (O10) must say so.

[008D.2] Reinstatement restores the usability of the identity's current ordinary credential, a previously stolen one
included. It is not compromised-credential recovery. It also restores no ended grant, voided code, enrollment or
rotation recovery, and no other identity's authority, and it never applies to a revoked identity.

### 9.2 Deferred [DEFERRED]

- General credential recovery: the Consolidation 06 recovery code, recovery through Turnstile, and re-issue assisted
  by a steward.
- Open enrollment: Turnstile and the `RESEARCH_ENROLLMENT_OPEN` switch.
- Revoking a credential without issuing a replacement, short of permanent revocation.
- Where PLSI stores the research credential (Task 007 decision D8).
- Handle changes.
- Ownership succession and recovery for Gazette projects (§14).

### 9.3 Losing a credential before recovery exists [POLICY]

Until a recovery mechanism is approved, a lost credential cannot be replaced. The consequences:

- The identity can no longer act, rotate or revoke itself. Its roles stay in place and still count as effective
  authority (§5).
- Kind stewards can revoke its roles or restrict it in their kind (subject to §5), and the operator can suspend it.
- The person can receive a new enrollment code and a new identity. The new identity starts with no roles, no
  memberships and no authorship. It does not inherit, merge with or restore the original identity's attribution or
  authority, and nothing links the two. Roles must be granted again with role codes. Work attributed to the original
  stays attributed to the original id and handle.
- Losing a credential transfers nothing automatically: no role, no membership and no project ownership (§14).
- If the identity was a kind's last effective steward, only §7 remains.

### 9.4 Bounded nonce-bound replay for enrollment and rotation [DIRECTION; enrollment POLICY (D3); rotation POLICY (L8, 2026-12-12)]

**Problem.** Enrollment and rotation commit a credential that the server does not store. If the response is lost,
the client has no credential (after enrollment) or only an invalidated one (after rotation).

**Approved direction.** A bounded replay returns the credential of the operation that was already committed. With
the original request, the client sends a fresh, high-entropy nonce (at least 128 bits) generated for that operation.
The proposed replay window is 15 minutes from the commit.

A replay must:

- present the original enrollment code (for enrollment) or the original credential (for rotation);
- present the matching nonce;
- match the committed operation and its relevant parameters (for enrollment, the handle);
- arrive within the window, measured from the commit on the service clock;
- return only the credential of that committed operation;
- confirm that this credential's version is still current;
- confirm that every applicable eligibility and authorization condition still holds. Status `active` is necessary but
  not sufficient.

The credential is reissued only if every condition above holds at the time of the replay. Any state change after the
commit that invalidates eligibility prevents reissuing it.

A replay must not:

- create a second identity;
- perform another rotation;
- reapply role grants;
- write a second committed-change audit event;
- return a superseded credential;
- bypass suspension or revocation;
- extend its own window.

**Storage.** Neither raw nonces nor issued credentials are stored. The proposal is to keep a one-way hash of the
nonce, bound to the committed operation. A research credential is a deterministic function of `(rid, tv)` and the
secret, so a valid replay can derive it again instead of reading it.

**Enrollment recovery [POLICY, D3, 2026-12-11; implementation 008C.2].** Commit-reveal, instead of sending the raw
nonce in the original request:

- the client draws a recovery nonce of 128 bits from a CSPRNG (32 lowercase hex digits), separate from its request
  nonce (§10.1). The enrollment request carries only a commitment to it: SHA-256 over a domain-separated, strictly
  encoded framing of the nonce. The committed enrollment event stores that commitment; neither the nonce nor the
  credential is stored;
- the recovery request presents the original code and reveals the nonce. It must match the committed enrollment and
  its relevant parameters, verify the code and the commitment, find the resulting credential version still current
  and the identity active, re-check the issuer's conditions (§8.2), and arrive within 900 seconds of the commit on
  the service clock. The window is exactly 900 seconds and is never extended; no credential recovery is indefinite;
- recovery never creates an identity, spends a code or writes an audit event. With no committed enrollment it
  applies nothing;
- an identical initial submission after the commit reconciles an unknown outcome without a credential: the answer
  says that the enrollment committed and gives no credential and no research id, so knowing the commitment alone
  yields nothing. The client then recovers.

Limitations, acknowledged: the code is a bearer secret, so intercepting it before redemption lets the interceptor
enroll in the holder's place. The code and the commitment alone cannot distinguish the legitimate first submission
from an intercepted copy of it: whichever arrives first is applied, and its answer carries the credential.
Intercepting the recovery request (code and nonce) yields the credential within the window. The transport (TLS) is
the protection against all three.

The rotation part below was approved on the 008D review (L8, L9, L13, 2026-12-12) and is built in 008D.3 (local, on
no route). The recovery accepts the superseded credential in that one operation only; ordinary authentication is
unchanged.

[POLICY, 008D review, 2026-12-12] Recovery invalidation:
- a suspension permanently ends every earlier outstanding recovery of the identity, enrollment or rotation, even if
  the identity is reinstated within the original window. Permanent revocation ends it too. A kind restriction alone
  does not (L9);
- the identity's lifecycle generation carries this, never a comparison of times. Enrollment recovery requires
  generation 0 (in force since 008D.1). A rotation's event records the generation it was made in, and its recovery will
  require the identity to be in that generation still (008D.3);
- a recovery commitment is used by one event, enrollment or rotation. A unique index enforces it, and enrollment
  refuses a reused commitment as `commitment_reused` (008D.1). So one recovery nonce never opens two recoveries.

[008D.1 final review, 2026-12-12]
- `commitment_reused` is checked after `code_invalid` and `handle_taken`. A caller without an eligible enrollment code
  gets `code_invalid` whatever the commitment, so it cannot probe stored commitments. The holder of an eligible code
  learns only whether a commitment it already knows is in use: no commitment, event id or recovery nonce is ever
  answered. Endpoint throttling (O14) bounds this as it bounds handle probing.
- The identical committed enrollment, sent again, is acknowledged and never refused as `commitment_reused`: the
  check does not apply to a replay, and it ignores this attempt's own event.
- **Required of 008D.3:** a rotation request names the generation it was built against, as well as the credential
  version it authenticates with. Both go into its fingerprint and its guard, and a mismatch is `state_changed`.
  Suspension and reinstatement keep the credential version, so the version alone cannot tell that one happened. A
  rotation request left unresolved would then apply as a new rotation after an intervening suspension and
  reinstatement (local experiment, node:sqlite). Like every expected-state check, this one does not apply to the
  acknowledgement of a committed rotation (§10.1).
- **Required of 008D.3 [008D.2 final review, 2026-12-13]:** rotation binds its credential's current version, the
  expected generation, an independent recovery commitment and its request nonce. Its recovery requires the exact
  committed rotation, the replacement version still current, the generation unchanged, an active identity, the exact
  schema and the original 900-second window. A suspension ends every earlier recovery for good; a kind restriction
  alone blocks neither rotation nor recovery (L9). Rotation and its recovery accept exactly their fields (strict
  request fields, §10.1).

**Invalidated-credential exception.** A rotation replay authenticates with the credential that the rotation
invalidated (version current − 1). This exception covers the replay of a rotation response only. It never authorizes
a normal protected operation.

**Risks.**

| Risk | Consequence |
|---|---|
| the original credential is compromised and the nonce intercepted | within the window, the attacker obtains the new credential. Rotating because of a compromise is therefore only as strong as the nonce's secrecy during those 15 minutes. A further rotation after the window supersedes the stolen credential |
| the enrollment code and the nonce are intercepted | within the window, the attacker obtains the new identity's credential, just as if they had intercepted the response |
| repeated rotations | only the latest committed rotation can be replayed, and only while its version is current |
| replay after a state change | any intervening change that invalidates eligibility (for example a suspension, a revocation or a later rotation) makes the replay fail, a suspension for good (above). Restrictions in one kind do not affect credential operations on a whole identity (L9) |
| nonce reuse | a nonce binds to a single operation; reusing it for another operation must be refused |

**Status.** Enrollment recovery is decided above (D3); its storage (the event's `commitment` column) and the
commitment digest exist locally since 008C.1, and the recovery operation since 008C.2 (`coord-enroll.js`, on no
route). The window holds while `at <= now < at + 900` on the service clock: a code redeems only while
`now < expires_at`, and a clock that reads earlier than the commit is refused. Rotation recovery (commit-reveal
against the event of the rotation, L8) exists locally since 008D.3 (`coord-rotate.js`, on no route). Its eligibility
needs:
- the exact committed rotation;
- the recovery nonce and the superseded credential;
- that the rotation's version is still current and its generation unchanged;
- an active identity;
- the exact schema;
- `at <= now < at + 900`.

The clock-rollback limits above apply to it as well.

**Rotation recovery as built [POLICY, L8, L9, L13, L16 (O11); implementation 008D.3, 2026-12-13].**
`recoverRotation(db, env, cred, {recovery})` (relay/README.md):
- `cred` is the credential the rotation superseded (version current − 1), from the credential check and read only
  through `credentialOf()`; `recovery` is the nonce whose commitment the rotation carried. Exactly that one field;
- one read, a single statement on the service clock, requires: the exact schema; a committed `rotate` event of that
  identity, by the identity itself, to the presented version + 1; the commitment of the revealed nonce on it; that
  version still the stored one; the stored generation still the event's; the identity active; and
  `at <= now < at + 900`;
- the answer is `{ok: true, tv, credential}`, the very credential the rotation's own answer carried, derived again.
  Every ineligible request is `recovery_unavailable`, whether or not any rotation exists; apart from it, only
  `bad_request`, `coord_not_configured`, `unauthorized` (the presented credential does not verify under the minting
  key, §3.3; checked before the read), `coord_schema_mismatch` and `coord_unavailable`. No commitment, event id,
  request key, fingerprint, attempt or event leaves;
- it writes nothing: no identity, rotation, record or audit event, and it never extends the window. Asked again
  inside the window, it gives the identical credential and changes nothing;
- a later rotation, a permanent revocation and a suspension each end it for good. A suspension ends it even when the
  identity is reinstated inside the window and in the same second: the generation moved, whatever the clock says. A
  kind restriction alone does not end it (L9).

**Unknown outcomes and the client [POLICY, 2026-12-13].** A client keeps its request nonce and its recovery nonce in
durable storage before it sends a rotation (where PLSI keeps them is D8, §9.2). When the outcome is unknown:
- it first tries recovery with the superseded credential and the recovery nonce. A credential settles it: the rotation
  committed;
- if recovery is unavailable, it reconciles with the identical original request: the same nonce, version, generation
  and commitment, with the superseded credential. A request that never committed applies once, and only if its
  expected version and generation still hold (otherwise `state_changed` or `credential_outdated`). One that committed
  never advances the version again;
- `credential_outdated` alone does not show which rotation committed, and `recovery_unavailable` alone does not show
  that the original failed (the window may have passed, or a suspension intervened). Neither undoes anything;
- it never sends an unresolved rotation again with a new request nonce or a new commitment;
- if both the answer and the recovery nonce are lost, or the window passes, there is no general recovery (§9.2): the
  superseded credential is refused, and §9.3 applies.

**Remaining risks [2026-12-13; confirmed on the 008D.3 final review].**
- A research credential is a bearer token with no expiry. Whoever holds the current one acts as the identity and can
  perform every authorized identity-wide operation: it can rotate it, which supersedes the holder's and keeps the
  holder out, or revoke the identity for good. Recovery never helps the holder against such a rotation: it returns
  only the credential of a rotation whose recovery nonce the caller holds. Suspension contains it.
- Reinstatement restores the current ordinary credential, a stolen one included (§9.1, L11).
- Whoever intercepts a rotation recovery request (the superseded credential and the recovery nonce) within the window
  obtains the replacement credential. Whoever intercepts a rotation request and its answer obtains the replacement
  directly.
- There is no general credential recovery (§9.2): with the answer and the recovery nonce both lost, or the window
  passed, §9.3 applies.
- A service clock set back inside the window is not noticed: the recovery read stores nothing (the clock-rollback
  limits above). It is an unresolved platform concern (§15).
- Restoring the database to an earlier state can bring back superseded credentials, ended recoveries and voided or
  cancelled codes. The restore review (relay/README.md) must cover it.
- TLS is the protection against interception, and endpoint throttling (O14) must bound probing before exposure.

### 9.5 Unresolved lost responses [OPEN]

The §9.4 replay covers enrollment and rotation only. It does not extend to:

- **Issuance of any code [POLICY, D5, 2026-12-11].** The raw code is not stored, so it can never be shown again.
  Sending the identical issuance request again, with current authority, returns the original code's id and never
  the code. To replace it, the issuer cancels it and issues a new one: two separate authorized operations, never an
  automatic replacement. Until cancelled, the code stays live until it expires.
- **Bootstrap redemption.** Removed with mode A (§6, D2). A lost mode B response is answered from its event (§10.1).
  A lost operator enrollment response leaves at worst an orphan identity with no role after the recovery window;
  the kind is untouched.
- **Redemption of a role code or a Gazette membership code.** The authenticated redeemer can see the result
  (`whoami`; DOMAIN for membership), and no credential is lost. A lost role-code redemption response is also answered
  from its event by the identical request (§10.1; 008C.3).

**The outstanding-code read [POLICY, 2026-12-12].** A read that lists outstanding codes must exist before any issuance
endpoint is exposed (O4). It is not built. It must:

- show each outstanding code as one of the following:
  - usable;
  - expired;
  - permanently invalid: a steward's code whose issuing grant has ended, or an operator code whose kind is
    initialized (§6), or a voided code (§4.5; `coord_code_voids` since 008D.1), which also covers codes bound to a
    suspended, restricted or revoked recipient;
- give each code's id, which an authorized party needs to cancel it (§4.3, D5);
- never give a code's text or digest.

## 10. Audit (ID-8) [POLICY]

Every committed authoritative state change appends exactly one audit event, in the same authoritative transaction as
the change: both commit, or neither does.

| Field | Content |
|---|---|
| event id | `e_` and 32 lowercase hex digits, from 16 random bytes (D10) |
| at | the service timestamp |
| actor | the research id, or an explicit `bootstrap` or `operator` marker, or an executor's id (`r_` format, a `coord_executors` row; 0009), which the event also names in `executor_id` |
| action | `enroll`, `rotate`, `role_grant`, `role_revoke`, `role_renounce`, `restrict`, `unrestrict`, `revoke_self`, `suspend`, `reinstate`, `code_issue`, `code_cancel`, `bootstrap_issue`, `bootstrap_cancel`, `bootstrap_redeem` (registered by migrations 0003 and 0004); `project_create`, `member_offer`, `offer_cancel`, `member_join`, `member_leave`, `member_remove` (0005, 008E.1a); `project_code_issue`, `project_code_cancel`, `project_role_grant`, `project_role_revoke`, `project_role_renounce` (0006, 008E.1b); `subject_create`, `version_create` (0007, 008E.2); `review`, `review_supersede`, `review_withdraw`, `consent_grant`, `consent_withdraw`, `decide` (0008, 008E.3); `executor_create`, `executor_revoke`, `effect_claim`, `effect_report`, `effect_observe`, `effect_cancel`, `effect_requeue` (0009, 008F.1; the last five are operated by 008F.2, §4.11); `artifact_source_assign`, `artifact_source_end`, `artifact_verify` (0010, 008F.3, §4.12; a verified report is an `effect_report` and an invalidation an `effect_observe`, each naming `verification_id`); `publication_request`, `publication_withdraw`, `projection_refresh` (0011, 008F.4, §4.13; a recheck is an `effect_observe` naming neither an attempt nor a verification, a projection report an `effect_report`, an ending consent withdrawal or invalidation names its `publication_id`) |
| target | the affected research id, code id or scope |
| scope | `kind:<k>` or `project:<id>`; none for an event that concerns a whole identity |
| detail | the minimal transition: role and scope, old and new credential version, code type and code id |

An audit event never contains raw credentials, raw codes, raw nonces, secrets, email addresses, IP addresses, request
bodies, user-agent strings or any other personal information the event does not need.

- Idempotent replays (§9.4, and replays matched by a natural key) write no second event.
- A refused operation is not a committed change and writes no audit event. Refusal telemetry is separate and
  DEFERRED.
- A kind steward may read only the events within their authorized scope (`kind:<k>` and the projects of kind *k*).
- Before any audit read is implemented, an explicit policy must say who may read events that concern a whole identity
  (enrollment, rotation, self-revocation, suspension) (OPEN).
- [DIRECTION] Export and retention follow the Consolidation 06 direction: a monthly export, and 18 months kept
  online. The details are OPEN, as are audit reads.
- [POLICY, D10] Retention must not silently remove idempotency protection: deleting an event would let its identical
  request apply again. A retention design keeps request keys and fingerprints for as long as replays are answered.

### 10.1 Request identity and the protected change [POLICY, D8 and D10, 2026-12-11]

- **Request nonce.** Every protected change carries a fresh request nonce: 128 bits from a CSPRNG, as 32 lowercase
  hex digits. The client saves it before sending and reuses it only for the identical request. The store keeps only
  the request key, a domain-separated SHA-256 of the nonce, which is unique among events.
- **Fingerprint.** A versioned, domain-separated SHA-256 of the action, the authenticated principal (a research id,
  the bootstrap secret or an enrollment), the scope and the request's relevant parameters, with any secret given as
  its digest (framing below). A matching nonce alone is not a replay: the fingerprint must match too, or the request
  is refused as `request_reused`. Request identification is separate from enrollment recovery (§9.4): different
  nonces and digests.
- **Principals [POLICY, 2026-12-11; operator 2026-12-12; executor 008F.1; withdrawal check 008F.4].** A change acts as
  one of four principals, besides an executor credential (`effect_claim`, `effect_report`, `effect_observe` only,
  fingerprint principal `executor:<id>`, §4.10) and a research credential's withdrawal check (`consent_withdraw` only,
  §4.13 F14), and each runs only its own actions. A research credential (the actor is its research id) runs any registered action except those
  below; its operation adds the role authority (§3.4 step 3). The bootstrap secret (actor `bootstrap`) runs
  `bootstrap_issue` and `bootstrap_cancel` only (§6). An enrollment carries no credential (§8.2), runs `enroll` only and
  acts as the identity it creates. The operator's secret (actor `operator`, §9.1) runs `suspend` and `reinstate` only,
  at identity scope. None of the last three is a scientific authority. The database's integrity rules read an
  event's actor as authenticated, so this binding is what keeps a change without a credential from acting as the
  identity it names.
- **The event is the guard.** One authoritative transaction: its first statement writes the audit event only when
  every check holds (§3.4: the exact schema, the kind, the actor, the request key unused, then the operation's own
  guards); every effect reads that attempt's event, never an event found by the key alone, and copies its values.
  Exactly one event per committed change; none for a refusal; none for a replay. A kind-scoped change records its
  scope's kind on its event, and no other. Effects run in the order the integrity rules require: a bootstrap
  redemption writes the initialization, then the grant, then closes the code; a role redemption the grant, then the
  code; an enrollment the identity, then the code.
- **Replays.** The identical request after a commit is answered from the event, with no time window, and only while
  current authentication and authorization still hold; a historical event grants nothing now. A replay answer can be
  rebuilt from the event's own fields (id, time, actor, subject, kind, role, code id, grant id), and the endpoint
  returns only those its caller may see (an enrollment's: no research id, §9.4). A raw code is never rebuilt (it is
  not stored), and a credential only through §9.4.
- **Outcomes** the client can tell apart: applied; replayed; refused, with a fixed error code; unknown (the change may
  have committed: send the identical request, never a new nonce); inconsistent (it committed and an invariant failed
  after commit: never retried, and investigated).
- **Refused retries [POLICY, 2026-12-12].** A replay is answered only under current authentication and authorization,
  so a retry can be refused although the original request committed:
  - a refused retry never establishes that the original request failed to commit;
  - a refused retry never undoes an earlier committed change;
  - a client that can no longer reconcile an unknown outcome, because its caller lost the standing or authority the
    replay needs, keeps that outcome unresolved. It neither reports the change as failed nor sends the request again
    with a new nonce;
  - there is no unauthenticated lookup of an operation's outcome, and reconciliation never relaxes authorization.

  What a replay needs, per operation (008C.3):
  - a renunciation is acknowledged under the holder's current authentication, status and standing in the kind, without
    the role it ended;
  - an issuance, a cancellation or a revocation by a steward also needs the caller's current effective stewardship of
    the kind;
  - [008D.2] a restriction or a lift needs the caller's current credential, active and unrestricted in the kind, and
    its current effective stewardship there; a suspension or a reinstatement needs the operator's secret to
    authenticate now. Their expected-state and record checks do not apply to the acknowledgement;
  - [008D.2] a permanent self-revocation is never acknowledged: the identical request after a commit is
    `identity_revoked`, with no authentication exception (L16);
  - [008E.1b] a project role-code issuance, a cancellation or a revocation by a steward needs the caller's current
    effective stewardship of the project's kind; a redemption and a renunciation only the holder's current credential,
    active and unrestricted in the kind. An issuance replay never returns the code text;
  - [008D.3] a rotation is never acknowledged either: the identical request after a commit presents the superseded
    credential and is `credential_outdated`, with no authentication exception (L16). Its lost answer comes back only
    through rotation recovery (§9.4), a separate read with its own proof;
  - a refused acknowledgement does not establish that an earlier request failed to commit (above).
- **Exact record targeting [POLICY, 2026-12-12].** A destructive operation names the exact record it changes by its
  immutable id, never a record found by name:
  - role revocation and renunciation require a `grant_id`, and it is part of the request fingerprint (its parameters);
  - inside the authoritative transaction the guard requires that exact grant to exist and be live, to be of the
    request's kind and role, and to belong to the named identity (for a revocation) or to the authenticated caller (for
    a renunciation, whose grant must also be effective). Every other check (authority, identity, restriction, schema,
    last effective steward) is kept;
  - a missing or malformed grant id is `bad_request`; a grant id that names no grant, an ended grant, or a grant of
    another identity, role or kind is `grant_not_found`. Nothing falls back to another grant;
  - re-appointment creates a distinct grant. So a request whose outcome is unresolved cannot end a replacement grant.
    Sent again with its nonce after its grant ended and a replacement was made, it is `grant_not_found` if it never
    committed, and acknowledged from its event, naming the original grant, if it did. The same nonce with another grant
    id is `request_reused` once the original committed;
  - carried forward: 008D, 008E and 008F apply the same rule wherever an operation targets a versioned or replaceable
    record. This records the requirement only; nothing there is implemented. [008D.2] Applied locally to the lift
    (`restriction_id`, `restriction_not_found`) and the reinstatement (`suspension_id`, `suspension_not_found`): each
    names its exact live record, bound into the fingerprint, and never falls back to the live one.
- **Expected prior state [POLICY, 008D review (L6 revised), 2026-12-12; infrastructure 008D.1].** A lift or a
  reinstatement names its exact record (`restriction_id`, `suspension_id`). A change that creates a lifecycle record
  names the state it was built against, as a parameter of its fingerprint, and its guard compares it inside the
  authoritative transaction:
  - a suspension or a permanent self-revocation names the identity's lifecycle generation;
  - a restriction names the identity's restriction revision in the kind: the number of its restrictions and lifts
    there, 0 before the first.

  Both only rise and neither is a time. A rotation leaves the generation alone, so no credential holder can make a
  pending suspension stale. So:
  - a request left unresolved across a restriction and lift, or a suspension and reinstatement, never applies;
  - a request built against the current state meets the operation's ordinary refusals;
  - a committed request sent again is acknowledged from its event, naming its own record, and never affects a newer
    one.

  Before the endpoints are exposed, authorized reads must give these: the identity's generation, the restriction
  revision and record ids, and, for the operator, the generation and the live suspension's id.

  [008D.1 final review, 2026-12-12] The identity-wide generation and the kind-scoped restriction revisions are
  separate and approved as such. The request fields `rev` and `gen` are approved for 008D.2. Each operation binds:

  | Operation | Binds, in its fingerprint and checked by its guard inside the authoritative transaction |
  |---|---|
  | restriction | the expected restriction revision in the kind (`rev`) |
  | lift | the exact `restriction_id` |
  | suspension | the expected identity generation (`gen`) |
  | reinstatement | the exact `suspension_id` |
  | permanent self-revocation | the expected credential version (its credential's) and the expected identity generation (`gen`) |
  | rotation (built in 008D.3) | the expected credential version (its credential's) and the expected identity generation (`gen`), §9.4 |
  | membership offer (008E.1a) | the project, the target and the expected membership revision of (project, target) (`rev`: its offers, closed offers, memberships and ended memberships) |
  | offer cancellation, acceptance (008E.1a) | the project and the exact `offer_id` |
  | leaving, removal (008E.1a) | the project and the exact `membership_id` (removal also the member's `rid`) |
  | project role-code issuance (008E.1b) | the project, the target, the role and the expected project-role revision of (project, target, role) (`rev`: its project role codes issued and closed, and its project grants made and ended) |
  | project role-code cancellation (008E.1b) | the project and the exact `code_id` |
  | project role-code redemption (008E.1b) | the project, the role accepted and the code (as its digest) |
  | project role revocation, renunciation (008E.1b) | the project, the role and the exact `grant_id` (revocation also the holder's `rid`); never the holder's current grant |

  - A mismatched expected generation or revision is `state_changed`.
  - [008E.1b final review, deferred endpoint-readiness hardening] Kind role-code issuance (`issueRoleCode`, 008C.3)
    binds no expected revision. Sent again with its nonce after an intervening issuance and cancellation, or
    redemption and revocation, for the same target, an issuance that never committed may still apply, within its
    other guards (`role_held`, `code_outstanding`, the quota). It is recorded for the endpoint-readiness review and is
    not retrofitted now; project role-code issuance binds `rev` (above).
  - The expected-state check applies to a new mutation only, never to the acknowledgement of a committed one. A
    committed request is never refused because its own success moved the generation or revision on. In the runner
    the check is an ordinary guard check and never a `replay` check. Current authentication and authorization still
    apply to the acknowledgement.
  - `rev` and `gen` are safe non-negative integers. A missing, fractional, negative or unsafe value is refused before
    anything is sent: the fingerprint takes safe integers only. The schema bounds a generation, like a credential
    version, at 999,999,999,999,999, which is below 2^53. A transition past it is refused before commit and never
    wraps. The restriction revision is a count of records, not a stored counter.
- **Grant ids in answers [POLICY, 2026-12-12; amends the 008C.3 review's "no grant id"].** A grant id is a record
  reference, not a credential. Authorized callers receive it: the success answer of a role-code redemption, a bootstrap
  redemption, a revocation and a renunciation carries the id of the grant made or ended, and so does each authorized
  replay of those operations, taken from the original committed event and never from a replacement grant. Each is
  given only under the operation's current authentication and authorization, and no unauthenticated lookup exposes
  grant ids.
- **The roles read [POLICY, 2026-12-12].** A caller needs a grant's exact id to end it, so an authorized read of role
  grants must exist before the revocation and renunciation endpoints are exposed. It is not built; who may read which
  grants is decided with it.
- **Strict request fields [POLICY, 008D.2 final review, 2026-12-13].** An operation accepts exactly its own fields,
  all required, and refuses anything else whole as `bad_request`, before any store call:
  - the input is a plain object, as a JSON body parses (its prototype is the plain object prototype, or none), whose
    own properties are exactly the operation's fields, each an enumerable data property;
  - so a missing field, an unexpected one (an unknown name, a symbol key, a hidden property, an own `__proto__`), an
    accessor, an inherited field and any other input (null, a string, an array, a class instance, a map) is refused.
    Nothing is trimmed, so an unexpected field never reaches a fingerprint, a guard or an effect;
  - the refusal is the fixed `bad_request`: it names no field and echoes no value;
  - field-level validation is unchanged and runs after this check;
  - an operation authenticated by a presented secret (the operator's) checks the secret before it looks at the input
    at all.

  Applied to the five 008D.2 operations:

  | Operation | Fields |
  |---|---|
  | `restrictIdentity` | `kind`, `rid`, `reason`, `rev`, `nonce` |
  | `liftRestriction` | `kind`, `rid`, `restriction_id`, `nonce` |
  | `suspendIdentity` | `rid`, `reason`, `gen`, `nonce` |
  | `reinstateIdentity` | `rid`, `suspension_id`, `nonce` |
  | `revokeIdentity` | `tv`, `gen`, `nonce`. It names no target: a request with a `rid`, the caller's own included, is refused, never read as the caller's |
  | `rotateCredential` (008D.3) | `tv`, `gen`, `commitment`, `nonce`. It names no target either |
  | `recoverRotation` (008D.3) | `recovery` |
  | `createProject` (008E.1a) | `kind`, `nonce`. No owner, policy or id field: the kind's domain decides |
  | `offerMembership` (008E.1a) | `kind`, `project_id`, `rid`, `rev`, `nonce` |
  | `cancelOffer`, `acceptOffer` (008E.1a) | `kind`, `project_id`, `offer_id`, `nonce` |
  | `leaveProject` (008E.1a) | `kind`, `project_id`, `membership_id`, `nonce` |
  | `removeMember` (008E.1a) | `kind`, `project_id`, `rid`, `membership_id`, `nonce` |
  | `issueProjectRoleCode` (008E.1b) | `kind`, `project_id`, `rid`, `role`, `rev`, `nonce` |
  | `cancelProjectRoleCode` (008E.1b) | `kind`, `project_id`, `code_id`, `nonce` |
  | `redeemProjectRoleCode` (008E.1b) | `kind`, `project_id`, `role`, `code`, `nonce` |
  | `revokeProjectRole` (008E.1b) | `kind`, `project_id`, `rid`, `role`, `grant_id`, `nonce` |
  | `renounceProjectRole` (008E.1b) | `kind`, `project_id`, `role`, `grant_id`, `nonce` |

  [008D.3] The check is one shared module, `coord-fields.js` (`exactly(input, names)`), which the five 008D.2
  operations and the two of 008D.3 import; the identical local copies are gone, and the behaviour is unchanged (tests
  RS15, SU15, RV14, RO4, RO11, RO17). Every later coordination operation follows the rule. The
  operation libraries built before 008D.2 are not retrofitted, and they ignore fields they do not name: bootstrap
  issuance, cancellation and redemption, enrollment and its recovery, steward and operator code issuance and
  cancellation, role-code issuance and redemption, revocation and renunciation. Before any of them is on a route,
  the endpoint-readiness review checks each against this rule, and either the operation or its endpoint enforces it.
- **Before commit.** Each effect's row count, post-conditions and the database's integrity rules are checked inside
  the transaction, and a failure rolls all of it back. An effect is an INSERT, UPDATE or DELETE: its assertion reads
  `changes()`, the row count of the last such statement, which a SELECT leaves unchanged. The store reports a
  pre-commit abort as a failed call, so it reads as unknown although nothing committed; the identical request then
  resolves it. A failure is never classified by D1's error text, which is undocumented. Checks made only after commit
  are diagnostics: they report `inconsistent` and never claim that the event proves the change.
- **Time.** The guard reads the service clock once (`unixepoch()`) and stores it as the event's `at`; the integrity
  rules compare stored times only. The diagnosis reuses that reading when the change applied. When the guard refused,
  the diagnosis reads the clock again. A guard checks time as an upper bound (an expiry, `expires_at > now`), which a
  later reading cannot turn back into a pass, or (009B, 009A finding M1) as a declared lower bound (`lower: true`: a
  retry time reached, a lease ended, an executor expired out of a quota), which can turn true one second later, as D1
  reads the clock once per statement. The diagnosis reads each lower-bound check also at the clock one second earlier:
  a guard refusal that reading explains answers that check's own refusal; a guard refusal no reading explains is
  `inconsistent`, never a reason the runner makes up and never a pass. Precisely (009B final review): the earlier
  reading is consulted only when the guard wrote no event, no event of this attempt exists, and every check holds at
  the diagnosis's own reading; the first declared lower-bound check that fails one second earlier then gives the
  refusal. It explains one second only (two or more stay `inconsistent`); the guard's own reading decides every
  condition, upper bounds are never read early, and a store failure stays unknown. A diagnosis authorizes nothing. A
  code redeems only strictly before its `expires_at`.
- [VERIFY, P1, P2] The local evidence is node:sqlite. Deployed D1 must confirm: triggers, including a BEFORE INSERT
  rule that runs before conflict resolution; views with INSTEAD OF triggers, and the `changes` D1 reports for an
  INSERT into one (node:sqlite: 0; any other count would read a refused change as `unguarded_effect`); partial
  indexes; foreign-key enforcement; `changes()` across the statements of a batch (node:sqlite: the last INSERT, UPDATE
  or DELETE's own rows, without trigger rows, unchanged by a SELECT, 0 after an INSERT into a view); that an INSERT
  ... SELECT reads the table as it was before the insert; that `unixepoch()` is one reading per statement and never
  decreases between the statements of a batch; that a failed batch leaves nothing; and atomicity under concurrency.

**Digest framing [POLICY, 2026-12-11].** The request key, the recovery commitment (§9.4), the code digest (§8.1) and
the request fingerprint are each SHA-256, as 64 lowercase hex digits, of one framing:

```
ASCII(domain) || 0x00 || for each field, in order: uint32 big-endian (UTF-8 byte length of the field) || UTF-8(field)
```

| Digest | Domain | Fields, in order | Computed by |
|---|---|---|---|
| request key | `coord/v1/request-key` | the request nonce | the relay |
| recovery commitment | `coord/v1/recovery-commitment` | the recovery nonce | the client, for the enrollment request; the relay, to check a recovery |
| code digest | `coord/v1/code` | the whole code text | the relay |
| request fingerprint | `coord/v1/request-fingerprint` | the action; the principal (a research id, `bootstrap`, `enrollment`, `operator` or, since 008F.1, `executor:<id>`); the scope (`identity` or `kind:<kind>`); then, for each parameter in ascending order of name, its name and its typed value | the relay |

- The domain contains no zero byte and carries the version. A change to the framing or to a digest's fields gets a
  new domain and never reuses an old one. The fields fill the rest of the input, so their number needs no prefix,
  and two different field lists never frame to the same bytes.
- Lengths count UTF-8 bytes, never UTF-16 units or characters. A field is well-formed Unicode; a lone surrogate is
  refused, never replaced.
- Inputs are parsed strictly and refused, never normalized: a nonce is exactly 32 lowercase hex digits; a code is
  `plsc1-`, `e`, `r` or `b`, `-` and 32 lowercase hex digits; an action matches `[a-z][a-z_]{0,31}`; a parameter
  name matches `[a-z][a-z0-9_]{0,31}`, so ascending order is byte order, and appears at most once.
- A parameter value is either a safe integer, written `i` and its decimal form (`i-12`; −0 is `i0`), or a string of
  at most 1,024 UTF-8 bytes, written `s` and the string (`s` alone for the empty string). Null, booleans, fractions,
  objects and lists are refused. So an absent parameter (no fields), an empty string and an integer never frame
  alike, and a parameter that may be absent is left out, never sent as null.
- A secret is never a field: a code enters a fingerprint only as its code digest, and the nonces only through the
  request key and the recovery commitment. The client keeps its request nonce and its recovery nonce separate.
- It is not canon-v1 (§13) and serializes no document, which keeps canon-v1's isolation test (G6). Moving these
  digests to canon-v1 would need A4 and its own approval.
- Vectors, computed by an independent implementation and pinned by test U6 (`relay/test/coord-infra.test.js`):

| Input | SHA-256 |
|---|---|
| request key of the nonce `000102030405060708090a0b0c0d0e0f` | `70ef13059ae252c5456ee633e74851262ff772b48e36b62978f537282a6efe72` |
| recovery commitment of the same nonce | `25010263a1bcada21a8d4d282bca429f29e92308135cb83ee314acee7533ff1c` |
| code digest of `plsc1-e-000102030405060708090a0b0c0d0e0f` | `b5cf3b185d5bb835f64e2bb5c805b1230ecdfd1d0829f8ce31be7e84bd1263af` |
| fingerprint of action `code_issue`, principal `r_00112233445566778899aabbccddeeff`, scope `kind:kind_a`, parameters `a` = −12, `b` = the empty string, `c` = U+00E9 U+1F600 | `c64795d669606447470903b9aae8e8183fae4209d86be78a616f4b3ba805d7da` |

[008E.2, local] Scientific subjects and versions (§4.7) follow the same request identity. A subject's fingerprint
holds its project, the relay's content digest and the attributed contributors as one canonical list (ascending, distinct
research ids, the only spelling accepted); a version's adds the subject and its exact parent. The content enters only
through its digest. A version names its exact parent, the expected state, compared with the subject's head inside the
transaction; competing or stale successors are `state_changed`, and the database's uniqueness of (subject, number) and
of parent refuses a second successor whatever the guard said. Numbers, never times, order versions. A replay needs the
runner's checks and the domain's author menu now; the parent, the head and contributor eligibility are consumed by the
change and are not replay checks.

[008E.3, local] Reviews, consents and decisions (§4.8) follow the same request identity, and each binds into its
fingerprint the record or state it was built on:
- a review: the project, the exact version, its digest, the recommendation and the grant;
- a supersession: the same, with the exact current review it replaces;
- a review withdrawal: the project and that exact review;
- a consent: the project, the exact version, its digest, the purpose, the agreement text and the expected consent
  revision of (version, caller), its consents and withdrawals there;
- a consent withdrawal: the project and the exact consent;
- a decision: the project, the exact version, the outcome, the reason, the steward grant, the expected moderation
  revision and, for an acceptance, the exact review and consent evidence as two canonical id lists (ascending,
  distinct).

A stale supersession or withdrawal never replaces or retracts a later record (`review_not_found`, `consent_not_found`).
A stale consent never re-consents after a withdrawal (`state_changed`). A stale or competing decision never applies to
other evidence (`state_changed`, `already_decided`). Counts, never times, so same-second transitions are told apart. A
committed request is acknowledged from its event while its caller is authenticated and, for a review, a supersession or
a decision, its grant still gives it the role over the project; the state the change consumed is never a replay check,
so a decision is acknowledged after its consent was withdrawn.

## 11. What the storage-adapter proposal may rely on [DIRECTION]

- One authoritative transaction per protected mutation, holding the §3.4 checks, the operation's guard, the change and
  its audit event. The proposed form on D1 is a `batch()` whose first statement carries every guard and whose later
  statements are conditioned on it (the pattern from Consolidation 06 and Investigation 03). A read made before the
  batch never decides anything. That deployed D1 keeps such a batch atomic under concurrency is established only by
  P2 (§15); the local evidence is node:sqlite.
- These guards must be atomic in that transaction: the credential version and status, restrictions, effective
  authority, single use of a code, once-only initialization, and the last-steward guard.
- node:sqlite is the only local test store for now (Task 007 decision D6), and its results are labelled as
  node:sqlite evidence. Atomicity in production needs P2 [VERIFY].
- Not yet available to rely on: recovery (§7), and the Gazette and Geroprotectors capabilities (DOMAIN). The version
  interface exists locally since 008E.2 (§4.7), the review, consent and decision interfaces since 008E.3 (§4.8), and
  the static domain integration since 008E.4 (§4.9).
- [008E.2, D-E6] The one exemption from the 1 KiB bound-value limit (D11, O14): a scientific version's validated
  content, at most 16,384 UTF-8 bytes, bound only through the adapter's opaque content value and only as `@content` of
  the content insert. Every other bound string keeps the 1 KiB limit, under any name; the 100-name, 100,000-byte SQL
  and 16-statement limits are unchanged. Large bound values on deployed D1 are P3 [VERIFY]. Request identity and the protected change (§10.1)
  exist locally since 008C.1, and rotation recovery (§9.4) since 008D.3, as an operation library on no route.

## 12. Consolidation 06 identity endpoints, as this contract changes them

Every path and request field below is provisional (OPEN) until the proposal for its endpoint.

| Consolidation 06 (§5.1) | Now |
|---|---|
| `GET /research/join` and `POST /research/issue` (Turnstile, open issuance) | DEFERRED along with open enrollment; replaced by enrollment codes issued by stewards (§8) |
| `POST /research/enroll` (redeems a research or role invite; returns `recovery_code` and `roles[]`) | redeems enrollment codes only and creates an identity with no roles; returns no recovery code; a lost response is handled by §9.4 |
| `GET /coord/whoami` | kept [DIRECTION]; it reports roles with their scopes, and restrictions (fields OPEN) |
| `POST /coord/identity/handle` | DEFERRED |
| `POST /coord/identity/rotate` | kept, with the §9.4 replay [DIRECTION] |
| `POST /coord/identity/revoke` (self → `revoked`; a steward → `suspended` for another identity) | self-revocation only (§9.1). The steward action is replaced by a restriction in one kind; suspension is for the operator only |
| `POST /research/recover` | DEFERRED |
| `POST /coord/roles/invite {project_id, role}`, returning a code bound to no identity | a role code bound to a research id, a scope and a role; issued as in §4.3 and re-verified at redemption (§4.5). The redemption endpoint is OPEN |
| `POST /coord/roles/revoke` (a steward, not on themselves) | revocation by kind stewards; holders may now renounce their own role; the last-steward guard applies |
| `POST /coord/admin/bootstrap {project_id, kind, policy}`, which created the project, returned a steward invite code, was refused once any steward existed, and whose key was deleted after use | per kind; issuance and redemption are distinct (§6); no project is created; the initialization record is the guard |
| — | new: issue an enrollment code, cancel a code, redeem a bootstrap code, restrict an identity and lift the restriction (paths OPEN) |

## 13. canon-v1

[DIRECTION] COORD documents that are hashed (task specs, contribution envelopes, publication manifests, approved
records and validation reports) use canon-v1. It is specified in `contracts/canon-v1/README.md`, with the historical
golden vectors in `contracts/canon-v1/vectors.json`:

- SHA-256 `4c97f66b2dee20bc082fe81863a93e6b7097df6c4f4c42619b9c56531430ff65`;
- 30 vectors, never regenerated.

`relay/public/_worker.js/canon.js` implements it. No identity operation hashes a canon-v1 document: codes, nonces,
request fingerprints (§10.1) and tokens are not canon-v1 documents. [008E.2] Its one user is the scientific content
module, `coord-content.js`, which reads a version's content strictly and computes its digest (§4.7); canon test G6 is
narrowed to that module alone: no other worker module imports canon.js or names it, and neither is on the route graph.

[POLICY] The refinements approved on 2026-12-06 are recorded in that README and tested in
`relay/test/canon.test.js`:

- **A1, bytes:** strict UTF-8 decoding; a byte order mark is refused; the input must match the canonical form byte
  for byte.
- **A2, JSON values only:** JavaScript values that are not JSON are refused; `toJSON` and getters are never called;
  nothing is silently dropped.
- **A3, depth:** containers nest at most 32 deep; anything deeper is refused with a `CanonError`.

[DECIDED, 008E Phase A, 2026-12-13; local since 008E.2]

- **A4, identifier derivation:** not needed by the kernel: every kernel record id is random and relay-minted, never
  derived (D-E5). A domain that derives identifiers of its own decides them in its own review.
- **A5, hash field conventions:** a canonical-content digest is `sha256:` and 64 lowercase hex digits (a version's
  `digest`); a raw file's digest is bare lowercase hex in a field named `bytes_sha256`; the two are never compared
  (D-E6).

[OPEN]

- **Python parity for A1–A3:** the Python prototype predates these refinements, so no parity is claimed. Until a
  conforming Python canon-v1 passes the vectors, the A1–A3 cases and a seeded differential fuzz, no client computes an
  authoritative content digest (D-E7).
- **Workers runtime:** the only evidence so far is from Node.js 22.

canon-v1 does not replace WIRE v4 or PLSI serialization. `files.canonical_json` and `hash_json`, the Mother's
stored-message form and `relay_ref` hashes keep their meaning. A record hashed another way is hashed again with
canon-v1, never carried over.

## 14. Gazette pilot policy (Task 007 decision D5, clarified 2026-12-06) [POLICY]

- A candidate is accepted only after at least one qualifying independent review. A qualifying review has an `ok`
  verdict, comes from an identity with effective reviewer or steward authority in the project's scope, and is bound to
  the exact candidate version.
- Neither the owner nor a current collaborator of the project may provide the qualifying review or the publication
  decision for that project.
- The qualifying reviewer and the publication decider are distinct identities. The decider has effective steward
  authority in the project's scope.
- The Consolidation 06 `decider_may_review` policy therefore cannot be enabled for the Gazette. Accepting a candidate
  needs two distinct identities with authority, neither of them the owner or a current collaborator.
- The owner's consent is bound to one candidate version. A new version needs new consent, and acceptance and
  publication both need consent for that exact version.
- Public attribution is the research handle by default.
- The 30-day `legacy_note` consent bridge (`gazette-migration-plan.md` §4) is **not approved**. Migration is revisited
  after a separately authorized production inventory (gate P0).
- Losing a credential never transfers project ownership automatically. Ownership succession and recovery are
  DEFERRED.
- Detailed conflict-of-interest rules are left to the later Gazette review (DOMAIN).
- [008E.3, local] The shared kernel enforces these rules for every kind (§4.8) whose domain requires consent; since 009B
  (decided 2026-12-18) every publishing domain does, and every publication seals at least one consent; a domain that
  never publishes may require none. A Gazette-shaped synthetic domain
  (one review, live and former members excluded, the owner's consent) shows them; no Gazette domain is registered.
- This contract implements no Gazette capability. Members, membership codes, candidates, the consent flow,
  publication, withdrawal and Drive access are all DOMAIN.

## 15. Platform verification [VERIFY]

No external resource or live test is authorized by this contract.

| Gate | Needed for |
|---|---|
| P1: Pages binds D1 under the real deploy path | any deployment of COORD routes |
| P2: deployed D1 stays atomic under concurrency | relying in production on every transactional guard here (§3.4, §5, §6, §8) |
| P5: Workers limits on `/coord` | default limits |
| P11: Free-plan request budget | cost |
| P3: D1 row and value limits | version payloads (later) |
| P4: Turnstile | no longer needed for enrollment while enrollment is closed; kept for the Gazette confirmation page (DOMAIN) and for any future open enrollment |
| P8: Drive permissions, copies and withdrawal | Gazette membership, snapshots and reconciliation (DOMAIN) |
| P16: the Mother's routine drains the outbox | executor latency (later) |
| P1 (008F.1 items): foreign keys enforced on every insert and update; `coord_events_execution_shape` and the 0009 rules; multi-row `INSERT … SELECT … UNION ALL` outbox statements with `json_each` over stored content and their `changes()`; `plsx1` verification on workerd (WebCrypto HMAC, constant-time comparison) and the secret separation of `COORD_EXECUTOR_SECRET` | relying on the executor isolation and the outbox in production (§4.10) |
| P2 (008F.1 item): concurrent executor creations never exceed the active quota (the guard's count and the insert in one batch transaction) | the executor quota (§4.10) |
| P2 (008F.2 items): concurrent claims of one effect commit at most one; one open attempt per effect under concurrency; a report and an observation racing for one attempt close it once | execution (§4.11) |
| P1 (008F.2 items): the execution reads and the steward report read the primary database (or a session that has seen the last write); `UPDATE … FROM` and the scalar `min()` and `<<` in the claim, report and observe statements on deployed D1 | execution (§4.11) |
| P8 (008F.2 items, before any real adapter): for each provider, whether a client idempotency key is durable and atomic, or how objects are tagged and listed (search lag); the longest time an accepted call can take to land; whether a call can land after the client gave up; the executor's own stale-operation fencing (no call for an attempt after its lease) | provider adapters (§4.11) |
| Endpoint requirements (008F.2 final review), before any execution endpoint: the executor's pre-call check (hold, credential, current attempt, lease by the server's clock), preferably in one primary read; bounded pagination or a fair traversal of every execution view and of the stewards' attention; executor credential custody | execution endpoints (§4.11) |
| P8 (008F.3 items, before any real snapshot adapter): a file's single parent and how a folder's contents are read; metadata without a byte read; one download of a head revision; tagging and lookup by effect id in a dedicated snapshot location (listing lag); upload of exact bytes; the provider's SHA-256, size and head revision on read-back; revision pinning (`keepForever`) and a read-only content restriction, and who can remove them; that ordinary project writers cannot reach the location; native documents and shortcuts told apart; what a removed, trashed or access-denied snapshot looks like; (final review) a least-privilege service account reading only the authorized source folders and writing only the snapshot location, with no broad or link-based file access; provider-level source restrictions that make a file moved out unreadable; parent and folder semantics under moves, second parents and shared drives; the exact head revision read by id and compared with the metadata; relocation, shortcuts and native documents refused; which read-back failures are transient and which definitive (a timeout, an outage, a rate limit against a denial or a missing digest) | the snapshot adapter (§4.12) |
| P1 (008F.3 items): the 0010 rules on deployed D1 (partial unique indexes over a state column, `json_each` and `json_type` over stored content in triggers, the replaced triggers in one migration file); the 13-statement acceptance and subject creation aborting at every position; the snapshot order reading the primary | artifact verification (§4.12) |
| P8 (008F.4 items, before any real share adapter): listing a file's permissions with their ids, type and role; creating one (not idempotent: two calls make two) and deleting one by id; duplicates and partial changes; a lost answer after an applied call; a call landing after the client gave up, and how long it can take; how fast a removal takes effect for readers; that only the executors' service account can change a snapshot's permissions | the share adapter (§4.13) |
| P9 (008F.4 items, before any KV binding or public read): put and get of a key, a pointer's propagation time and stale edge reads; list by prefix for cleanup; no conditional write or compare-and-swap (assumed absent); about one write per second per key; withdrawn listings never served in probe reads | the projection and its read path (§4.13) |
| P1, P2 (008F.4 items): the 0011 rules on deployed D1 (window functions inside `INSERT … SELECT … UNION ALL`, triggers reading `unixepoch()`, the replaced and dropped triggers in one migration file, partial unique indexes over `ended_at` and `generation`); the 13-statement request aborting at every position; concurrent requests, withdrawals and claims of one target committing at most one; the projection reads and the read path reading the primary | publication (§4.13) |
| Endpoint requirements (008F.4): the public read path through the serving check only, reading the primary, never serving a document by itself, passing on `stale` and `complete`; throttling and caching that never serve a withdrawn or ineligible listing beyond the platform's stated propagation; (final review) a steward-facing, bounded and paginated read of live publications not currently eligible (for the corrective ending), and the published version shown apart from the latest accepted one | the read path and steward reads (§4.13) |
| P1, P2 (009B items): the 0012 rules on deployed D1 (five triggers replaced and three added in one migration file; correlated scalar subqueries over `coord_artifact_rechecks` with `ORDER BY … LIMIT 1` inside triggers; the replaced execution shape rule); the reissue (5 statements) and the corrective endings aborting at every position; concurrent reissues of one removal committing at most one; the per-statement clock behind lower-bound checks (§10.1) | removals, integrity eligibility, supersession endings (§4.13) |
| Endpoint requirements (009B): an endpoint for `ineligiblePublications` (primary read, its keyset cursor, throttling) and for `reissueRemoval`; monitoring of open removals and of unresolved uncertain findings | publication safety (§4.13) |
| Operations (009A finding L8, a mandatory private-pilot prerequisite; 009B final authorization, 2026-12-19): executor credential custody; scientific steward credentials and executor credentials held separately; an inventory of every credential holder; revocation and incident procedures, including another steward revoking at once the executors held by a restricted, suspended or revoked steward; removal verification independent of the executor that reports it (an executor's report or observation of a removal does not by itself prove that the provider removed the access) | any private pilot (§4.10, §4.13) |
| Restore rehearsal under the execution hold | production activation of execution (§4.10, F17) |
| P0: production Gazette state (read-only) | Gazette migration; needs separate authorization |
| canon-v1 on workerd or deployed Workers | the first route that uses canon-v1 (§13) |

The accepted P8 plan adds rules for the Cloudflare checks (VC-1…VC-3):

- use a throwaway Cloudflare account, with explicit test account and resource ids;
- reject any configuration that holds production ids (`relay/wrangler.toml` holds them);
- never use the existing unidentified Wrangler login;
- start with a minimal Pages Function and D1 binding test;
- verify environment isolation before deploying the relay or the prototype;
- keep binding, rollback, concurrency and performance tests separate;
- a missed performance target does not trigger an automatic move to Durable Objects.

Each result goes to `contracts/verification/<gate>.md`, with its date, account type, environment and raw output.

[008D.1] Migration 0004 adds these to P1 and P2:
- whether wrangler applies a migration file atomically, the `coord_assert` abort under `wrangler d1 migrations apply`,
  and how a partial application is detected and repaired. Locally, version 4 is recorded last, so a partial
  application fails closed (`coord_schema_mismatch`). Running it again fails, and the repair is manual. No claim is
  made for every partial-application case on D1. D1 migration atomicity and a safe repair procedure both remain
  unverified;
- `ALTER TABLE ADD COLUMN` with a CHECK on STRICT tables, `DROP VIEW` and `DROP TABLE` in a migration;
- views with a CTE and UNION read by triggers;
- partial unique indexes on `coord_events`, and their insert rules before conflict resolution;
- the rules that refuse a grant or an initialization from a voided code, in every insertion form, and the rollback of
  the batch that attempts one;
- per-row trigger visibility within one `INSERT ... SELECT`, which the void count bound relies on;
- the `changes` reported for a multi-row `INSERT ... SELECT`;
- foreign keys to `coord_kind_init`;
- the concurrency of the multi-kind last-steward guards;
- the void statement's time with full quotas (P5).

[008D.2] The five lifecycle operations rely on nothing beyond that list. Their evidence is node:sqlite and Node's
WebCrypto, one call at a time, with competing removals interleaved sequentially; P1, P2 and P5 still apply before any
of them is on a route. Their strict request-field check (§10.1) is plain JavaScript over objects built in Node's
tests; that a Workers request body parses into the same plain objects is checked with the endpoints.

[008D.3] Rotation and its recovery rely on nothing beyond that list either, and their evidence is the same: node:sqlite
and Node's WebCrypto, one call at a time, competing rotations interleaved sequentially. D1 must still confirm, for
them in particular, that a batch aborted at any statement leaves nothing (P1), that two rotations racing from one
credential commit at most one (P2), and that `unixepoch()` in the recovery read is the service clock the window
assumes. [008D.3 final review] The key binding (§3.3) is plain JavaScript (`WeakMap`) and WebCrypto HMAC, shown on
Node only. It needs nothing of the platform beyond what the credential check already needs, but it is not verified
on workerd either.

[008E.1b] Migration 0006 and the project-role operations add these to P1 and P2:
- `ALTER TABLE ... ADD COLUMN ... REFERENCES ... CHECK` on the STRICT `coord_codes`, and `DROP TRIGGER` followed by
  `CREATE TRIGGER` of the same name in one migration file, with the exact version-5 precondition aborting first;
- deployed D1 trigger behaviour: that each BEFORE rule refuses on its own whatever order D1 fires a table's triggers in.
  SQLite documents no firing order, and the runner never reads a rule's message (any failed batch is `unknown`), so
  correctness relies on no order. node:sqlite fires the later-created trigger first; the suite passes with every trigger
  re-created in reverse order as well (a scratch experiment, not a test), but that is not D1 evidence;
- triggers that read views (`coord_effective_roles` in the project-grant rule, `coord_voidable` in the void rules), and
  the rollback of a 7-statement redemption aborted by any rule.
Evidence for 008E.1b is node:sqlite and Node's WebCrypto only, one call at a time.

[008E.2] Migration 0007 and the subject and version operations add these to P1, P2 and P3:
- a bound value of up to 16,384 bytes in one statement of a batch (P3), and the STRICT column storing it;
- JSON functions in a CHECK constraint and in triggers (`json_valid`, `json_type`, `json_array_length`), and
  `json_each` over a bound value in a guard, an effect and a post-condition;
- the `changes` of a multi-row `INSERT ... SELECT ... UNION ALL ... json_each`, and per-row trigger visibility within it,
  which the contributor cap relies on;
- `DROP TRIGGER` and re-creation of the project shape rule in a migration, with the exact version-6 precondition
  aborting first; the rollback of an 11-statement batch aborted at any statement;
- each rule refusing on its own whatever the firing order (the suite also passes with every trigger re-created in
  reverse order: a scratch experiment, not D1 evidence);
- canon-v1 and the content digest on workerd (the first route that uses canon-v1).
Evidence for 008E.2 is node:sqlite and Node's WebCrypto only, one call at a time; competing versions are interleaved
sequentially, never concurrent.

[008E.3] Migration 0008 and the review, consent and decision operations add these to P1, P2 and P3:
- `DROP TRIGGER` and re-creation of the two scientific shape rules in a migration, with the exact version-7
  precondition aborting first;
- triggers reading views over views (`coord_project_authority` over `coord_effective_roles` and
  `coord_effective_project_roles`, `coord_current_reviews`), and `json_each` over bound lists in guards, effects and
  post-conditions;
- the `changes` of the two-part evidence `INSERT ... SELECT ... UNION ALL` over two `json_each` lists, and per-row
  trigger visibility within it; the rollback of a 7-statement decision aborted at any statement;
- two decisions on one version racing: at most one commits (the guard, the partial unique index on `decide` events and
  `coord_decisions.version_id`);
- correlated references to the guard's joined rows inside FROM-clause subqueries (the qualifying and counted evidence
  sets and the required participants of a decision), shown on node:sqlite's SQLite 3.54.1, not on D1's version;
- a rule counting a view of the table it guards (`coord_reviews_capacity` over `coord_current_reviews`; final review);
- each rule refusing on its own whatever the firing order (the suite also passes with every trigger re-created in
  reverse order: a scratch experiment, not D1 evidence).
Evidence for 008E.3 is node:sqlite and Node's WebCrypto only, one call at a time; competing decisions are interleaved
sequentially, never concurrent.

[008E.4] The static domain integration adds no migration. It adds these to P1, P2 and P3:
- a decision of 9 or 11 statements: each domain record an `INSERT ... SELECT` over a comma join of the decision row and
  this attempt's event, with correlated subqueries in its values, its `changes` exactly 1;
- its post-conditions (a count of this event's or decision's rows, and an equality of the values), and the
  requirement and `deny` post-conditions, each a correlated read in the existing post-condition statement;
- the rollback of an 11-statement decision aborted at any statement;
- a missing or malformed domain table aborting the batch before commit.
Each domain's record tables need a reviewed migration of their own before the domain is registered. Evidence for
008E.4 is node:sqlite and Node's WebCrypto only, one call at a time.

## 16. Other superseded parts of the Consolidation 06 proposal

| Consolidation 06 | Now |
|---|---|
| roles `steward` and `reviewer` per project (`roles` table; `COORD-v1-proposed.md` §1) | scoped roles (§4), with an added `executor` role (Task 007 decision D3) |
| `technical-design.md` §5: the kernel tables in `schema.sql` are normative | reference material only (§1.3) |
| outbox leases by stewards; the Mother's "executor-only steward token" | a separate `executor` role, with no endpoints yet (§4.2) |
| security model §3: enrollment needs Turnstile plus a code | closed enrollment with codes issued by stewards; a code is not proof of a person (§3.1, §8) |
| security model §5: a steward credential is revoked by "role revoke by another steward; status suspend"; recovery codes | §4.3, §9 |
| `COORD-v1-proposed.md` §1: the audit row `{at, actor, action, target, detail}` | §10 |
| `COORD-v1-proposed.md` §3: an enrollment replay returns `code_spent` | §9.4 |
| roadmap M2a: P4 is needed for enrollment | not while enrollment is closed (§15) |
| `gazette-migration-plan.md` §4: the 30-day `legacy_note` consent bridge | not approved (§14) |
| ADR-002 revisit: a single-steward pilot with `decider_may_review = 1` | not for the Gazette (§14); at least two stewards per kind before production (§5) |
| backlog SH-06: "a steward cannot revoke own role" | renunciation is allowed, under the guard (§4.3, §5) |
| security model §4, item 2: "the design tolerates one compromised steward identity" | still true for acceptance (the two-person rule); not for role administration, where a compromised kind steward can take over a kind (§5, acknowledged limitation) |
| `lifecycle-and-state-models.md` §6: a Gazette decision by a "steward ≠ owner, ≥ 1 independent ok review" | current collaborators are also excluded, and the reviewer and decider are distinct (§14) |

## 17. Open decisions

**Implementation details [OPEN].** Each is decided in the proposal named. The Blocks column uses these abbreviations:

- **SA:** the local storage adapter;
- **ID:** identity and authentication implementation;
- **BE:** bootstrap or enrollment;
- **CL:** the credential lifecycle;
- **SK:** the shared scientific kernel;
- **GZ:** Gazette integration;
- **PA:** production activation.

No open item blocks the local storage adapter (SA). Its production use still needs P1 and P2 (§15).

| # | Item | Recommendation | Blocks | Decide in |
|---|---|---|---|---|
| O1 | kind identifiers and how a kind is registered | **Decided (D1):** a migration-controlled registry; each kind in its own reviewed migration (§4.1) | GZ (each kind's name) | each domain's migration |
| O2 | storage names, code format, hash function, code ids, HTTP paths, request fields and error codes | **Decided (D9):** storage names (migration 0003), code format, digest and ids (§8.1). Still OPEN: HTTP paths, request fields, status codes | ID, BE, CL | the endpoint proposals |
| O3 | whether the bootstrap mode is fixed at issuance (a mode B code bound to a research id) or chosen at redemption; one bootstrap secret, or one per kind | **Decided (D2):** mode B only, bound at issuance; one `COORD_BOOTSTRAP_SECRET` (§6) | — | — |
| O4 | who may cancel each type of code; how an issuer finds a code whose issuance response was lost | **Decided (D5):** §4.3, §9.5. Listing codes waits for reads; what the listing must show is decided (§9.5, 2026-12-12) | — | — |
| O5 | whether enrollment redemption re-verifies the issuer's authority | **Decided (D4):** yes, through the issuing grant (§8.2) | — | — |
| O6 | an enrollment request carrying an invalid or stale credential | **Decided (D6):** any Authorization header is refused, unvalidated (§8.2) | — | — |
| O7 | a role code for a role already held, or for a restricted or suspended redeemer | **Decided (D4):** refused without spending the code (§4.5) | — | — |
| O8 | who grants the executor role, and the executor endpoints | **Decided (008F Phase A F1–F3, 2026-12-16):** no role; an effective kind steward creates an executor directly, and any revokes it (§4.10). The executor endpoints stay OPEN | PA | the endpoint proposals |
| O9 | which operations a restriction covers, the form of its reason, and its duration | **Decided (D7):** every kind-scoped read and change in the kind (§3.2); a reason code from a fixed list (the lists decided 2026-12-12, §3.2); in force until lifted. Restricting and lifting are 008D, local since 008D.2 | — | — |
| O10 | the operator's mechanism for suspension and reinstatement, and the separately authorized and reviewed recovery procedure | **Mechanism decided (L7, §9.1):** the `OPERATOR` principal and `COORD_OPERATOR_SECRET`, in place since 008D.1; suspension and reinstatement local since 008D.2, on no route. The runbook is still required: authorization and its record, the checks before acting, when the secret is set and removed, finding a suspension's id, and the compromised-credential limitation (L11) | PA | before production activation |
| O11 | the §9.4 replay mechanism: authentication, storage, eligibility conditions (including how restrictions in one kind interact with credential operations on a whole identity) and refusal codes | **Decided for enrollment (D3) and for rotation (L8, L9, L13, L16, 2026-12-12; refined 2026-12-13; §9.4).** Both built locally (008C.2, 008D.3), on no route | — | — |
| O12 | the §9.5 lost responses for code issuance and for mode A bootstrap redemption (an explicit blocker for bootstrap redemption) | **Decided (D2, D5, §9.5)** | — | — |
| O13 | audit: the event id scheme, visibility of events that concern a whole identity, export and retention | **Event ids decided (D10, §10).** Visibility, export and retention stay OPEN | PA (export and retention); audit reads need the visibility policy | before any audit read; before production |
| O14 | limits and quotas on code issuance and on failed redemptions | **Decided (D11):** initial, configurable issuance quotas counted inside the guard; values of at most 1 KiB and batches of at most 16 statements, with one exemption for a scientific version's validated content (16 KiB, §11; 008E.2). Failure throttles stay OPEN for the endpoint stage, and so do version quotas and storage-abuse prevention for scientific records (008E.2 final review) | PA | the endpoint proposal |
| O15 | the shared version, review, decision and transaction interfaces | **Version interface decided (008E Phase A, D-E5 to D-E9; 008E.2, §4.7)** and local. **Review, consent and decision interfaces decided (D-E9 to D-E12; 008E.3, §4.8)** and local. **The static domain integration (D-E13; 008E.4, §4.9)** approved at the 008E.4 final review and local | SK, GZ | 008E.4 |
| O16 | canon-v1: A4, A5, Python parity, the Workers runtime | **A4 and A5 decided (D-E5, D-E6; §13).** Python parity and the Workers runtime stay OPEN | GZ, PA (and any client-side digest) | §13 |
| O17 | whether a project can exist in a kind that is not yet initialized | **Decided (008E Phase A, D-E1):** no; local since 008E.1a (`kind_uninitialized`, and `coord_projects.kind` references `coord_kind_init`) | — | — |

**Clarifications decided on 2026-12-06 (formerly C1–C5).**

| # | Outcome | Recorded in |
|---|---|---|
| C1 | Last-steward protection prevents ordinary lockout but not a malicious takeover by a compromised authorized steward. This is an acknowledged limitation of the initial trusted pilot. Multi-party approval is a possible future safeguard, not a v1 requirement, and is not implemented | §5 |
| C2 | Effective authority is what the system recognizes from stored status, restrictions and roles. It does not prove that the person holds their credential or is available. Lost credentials remain a recovery limitation | §4.4, §5, §9.3 |
| C3 | A lost mode A bootstrap response is an explicit blocker for bootstrap redemption, resolved in the focused enrollment and credential-response security review. It does not block the local storage adapter | §6, §9.5, O12 |
| C4 | Last-steward protection stays transactional. Exceptional operator intervention needs a separately authorized and reviewed out-of-band recovery procedure. Ordinary bootstrap is not reopened, and there is no emergency endpoint | §5, §7, O10 |
| C5 | The owner and current collaborators cannot provide the qualifying review or the publication decision. The reviewer and decider are distinct and both hold the appropriate authority. Detailed conflict-of-interest rules are DOMAIN; ownership succession and recovery are DEFERRED; credential loss never transfers ownership | §14 |

**Readings confirmed or corrected on 2026-12-06.**

- Confirmed: a project's kind is fixed at creation (§4.1).
- Confirmed: the Gazette cannot enable `decider_may_review` (§14).
- Corrected: status `active` is necessary but not sufficient for a replay (§9.4).

**Decisions on the final 008C.1 review (2026-12-11).**

| Decision | Recorded in |
|---|---|
| Request fingerprints and the stored digests use the versioned, length-prefixed framing of fixed fields, not canon-v1, and canon-v1's isolation (test G6) is kept. No other general-purpose serialization is introduced | §10.1, §13 |
| A batch aborted before commit reads as unknown, never as a rollback the store did not confirm; a failure is never classified by D1's error text | §10.1 |
| The migration-controlled action registry (`coord_actions`), as for kinds | §4.1, §10 |
| Code lifetimes are configuration (`relay/public/_worker.js/config.js`), each at most its §8.2 limit, which migration 0003 enforces | §8.2 |
| A kind-scoped change records its scope's kind on its event, and no other | §10.1 |
| Effects run in the order the integrity rules require | §10.1 |
| An ordinary replay returns no credential and has no time window; it needs current authentication and authorization, and its answer is rebuilt only from the event's fields | §10.1 |
| The enrollment recovery window stays exactly 900 seconds and is never extended; no credential recovery is indefinite | §9.4 |
| Correction made in the review: each principal runs only its own actions (the bootstrap secret `bootstrap_issue` and `bootstrap_cancel`, an enrollment `enroll`, a research credential every other action). Without it, an enrollment could redeem a bootstrap code or renounce a grant as the bound identity, and the bootstrap secret could revoke a grant | §10.1 |
| Correction made in the review: an effect is an INSERT, UPDATE or DELETE. A SELECT left `changes()` at the guard's count, so it passed an assertion of one row having changed nothing | §10.1 |
| The view's join to `coord_kind_init` stays. The mutant that drops it, and the one that drops the bootstrap-type check of the initialization rule, change no test outcome. The Phase B explanation rests on foreign-key enforcement (`coord_roles.kind` references `coord_kind_init`), which is unverified on deployed D1. A probe with foreign keys off found that the triggers alone also refuse every path to a grant or role code in an uninitialized kind, since a kind's first grant needs its bootstrap redemption. That too is node:sqlite evidence only | §10.1 [VERIFY], §15 |

**Decisions on the final 008C.2 review (2026-12-11).**

| Decision | Recorded in |
|---|---|
| Issuance quotas count outstanding codes. An expired code stays outstanding: it never redeems, but it consumes its issuer's quota until it is cancelled. Nothing expires or cancels codes automatically. A guard compares the clock only as an upper bound, and a count of unexpired codes is a lower bound | §8, O14; relay/README.md |
| A read that lists an issuer's outstanding codes must exist before any issuance endpoint is exposed. It is not built | §9.5, O4 |
| Enrollment recovery holds while `at <= now < at + 900`. The lower bound does not remove every clock risk: a read stores nothing, so it cannot notice a clock that went back inside the window | §9.4 |
| Recovery finds the enrollment through the presented code's closing event; every ineligible recovery is `recovery_unavailable`, and every code failure in enrollment and redemption is `code_invalid` | §8.1, §9.4 |
| Enrollment and recovery refuse any Authorization header; the credential is minted before the enrollment's transaction; a commitment derived from the request nonce is refused | §8.2, §9.4 |
| The operator's identical issuance request is answered after the kind's initialization with the code id and replay marker only; any effective steward of a kind cancels any steward's code of that kind | §4.3, §6, §9.5 |
| A valid enrollment code's holder can learn whether a handle is taken: a limited disclosure that endpoint throttling must bound before enrollment is exposed | §8.1, O14 |
| The internal error codes and the module placement of relay/README.md; HTTP mappings stay deferred | O2 |

**Decisions on the final 008C.3 review (2026-12-12).**

| Decision | Recorded in |
|---|---|
| Outstanding role codes count towards the issuing grant's quota and the target's limit until they are redeemed or cancelled, expired codes and dead codes (issued through an ended grant) included. No automatic code cleanup | §4.5, §8; relay/README.md |
| At most one outstanding role code per target identity, role and kind is a policy invariant | §4.5 |
| A steward who names itself as a role code's target or a revocation's target is refused as `target_self` | §4.5 |
| Role codes are cancelled through the existing authorized steward cancellation (`code_cancel`) | §4.3, §4.5 |
| A self-renunciation is acknowledged on replay under the holder's current applicable identity authentication, without the role it ended | §10.1 |
| The external answers then approved carried no grant id. Superseded the same day by the exact grant targeting decisions below | §10.1; relay/README.md |
| The explicit code-type, effective-authority and last-steward checks stay in each guard, even where earlier checks imply them | §4.5 |
| The outstanding-code read, required before any issuance endpoint, distinguishes usable, expired and permanently invalid codes and gives the ids an authorized canceller needs | §9.5, O4 |
| A refused retry never establishes that the original request failed to commit and never undoes it. A client that loses the authority to reconcile keeps the outcome unresolved. There is no unauthenticated outcome lookup | §10.1 |

**Decisions on exact grant targeting (008C.3, 2026-12-12).**

| Decision | Recorded in |
|---|---|
| Revocation and renunciation require an immutable grant id, part of the request fingerprint. The guard requires that exact grant: existing, live, of the request's kind and role, and the named identity's (revocation) or the caller's (renunciation). No fallback to another grant; a grant that does not match is `grant_not_found` | §4.3, §10.1; relay/README.md |
| Re-appointment creates a distinct grant, and an unresolved request cannot end a replacement grant | §4.3, §10.1 |
| Grant ids are record references, not credentials. Successful role-code and bootstrap redemptions, revocations and renunciations, and their authorized replays (from the original committed event), return the grant id. No unauthenticated lookup. Amends the "no grant id" decision above | §10.1; relay/README.md |
| An authorized roles read is required before the revocation and renunciation endpoints are exposed. Not built | §10.1; relay/README.md |
| A refused acknowledgement does not establish that an earlier request failed to commit | §10.1 |
| Exact record targeting carries forward to 008D, 008E and 008F wherever an operation targets a versioned or replaceable record. Not implemented there | §10.1; relay/README.md |

**Decisions on the 008D Phase A review (2026-12-12).**

| Decision | Recorded in |
|---|---|
| L1: voids in their own permanent table, one row per code naming the voiding event and its time; the event records the count | §4.5 |
| L2: a change also voids role and bootstrap codes bound to the affected identity (a restriction: role codes of its kind); operator enrollment codes are never voided | §4.5 |
| L3: voided codes count towards quotas until cancelled; no automatic release | §4.5 |
| L4: restrictions are permanent records with immutable ids, replacing 0002's table, which the migration requires empty | §3.2 |
| L5, strengthened: a new identity starts active at version 1; every status, version and generation change is bound to its exact event; fixtures go through events | §3.2; relay/README.md |
| L6, revised: a creating change names its expected prior state (generation or restriction revision), checked in its guard and bound into its fingerprint; never a time | §10.1 |
| L7: the `OPERATOR` principal and `COORD_OPERATOR_SECRET`, for suspension and reinstatement only | §9.1, O10 |
| L8: rotation recovery by commit-reveal, built in 008D.3; a suspension ends any earlier recovery for good, enrollment's too | §9.4 |
| L9: kind restrictions do not affect credential operations on a whole identity | §9.4 |
| L10: a kind already without an effective steward does not block a change elsewhere; nothing restores it | §5 |
| L11: suspension of a compromised credential is containment only; reinstatement restores that credential | §9.1 |
| L12: one migration, 0004, for 008D.1 to 008D.3 | relay/README.md |
| L13: a recovery commitment is used by one event, enrollment or rotation | §9.4 |
| L14: a rotation voids no codes | §4.5 |
| L15: a restriction's target exists and is not revoked; no self-restriction | relay/README.md (008D.2) |
| L16: no authentication exception to acknowledge a revocation or a rotation | §9.4 |
| L17: restriction and suspension ids returned to authorized callers; the reads that give them before exposure | §10.1 |
| L18: expired outstanding codes are voided; codes of ended grants stay permanently dead | §4.5 |
| L19: one constant-time check of a presented secret, for the bootstrap and operator secrets | §9.1 |
| L20: suspension and permanent revocation end no grant | §9.1 |

**Decisions on the 008D.1 final review (2026-12-12).**

| Decision | Recorded in |
|---|---|
| Migration 0004's two further preconditions: every identity active at version 1, and no recovery commitment on two events | relay/README.md |
| Enrollment's `commitment_reused` refusal, told only to a caller with an eligible code | §9.4 |
| `state_changed` for a stale lifecycle request: a mismatched expected generation or restriction revision | §10.1 |
| One identity-wide generation that only rises, and separate kind-scoped restriction revisions | §3.2, §10.1 |
| The request fields `rev` and `gen` for the 008D.2 operations, each bound into the fingerprint and checked inside the transaction; a committed replay is never refused by its own advance | §10.1 |
| `coord_voidable` is the one definition of the codes a change voids | §4.5; relay/README.md |
| `restrictedIn()` lives in `coord-authority.js` | relay/README.md |
| The event-backed fixture changes in the existing suites | relay/README.md |
| A recovery commitment is unique across enrollment and rotation | §9.4 |
| A suspension permanently ends earlier enrollment and rotation recovery; reinstatement never restores it | §9.4 |
| Suspension and reinstatement keep the credential version | §9.1 |
| The database refuses a role grant or kind initialization from a voided code, even when the code is never closed; integrity for application SQL, not a boundary against a privileged operator | §4.5 |
| Required of 008D.3: rotation binds its expected generation, so an unresolved rotation never applies after a suspension and reinstatement | §9.4, §10.1 |
| Reinstatement restores the ordinary credential, a previously compromised one included, while earlier recovery stays invalid | §9.1 |

**Decisions on the 008D.2 final review (2026-12-13).**

| Decision | Recorded in |
|---|---|
| The restriction reasons (`conduct`, `security`, `inactive`, `error`, `other`) and the suspension reasons (`security`, `conduct`, `legal`, `holder_request`, `other`), fixed lists in configuration | §3.2; relay/README.md |
| The internal error codes and their precedence: `target_unknown`, `target_revoked` and `already_suspended` (suspension), `target_ineligible` (restriction, L15), `restriction_not_found`, `suspension_not_found`, beside the approved `state_changed` | relay/README.md (008D.2) |
| A restriction in a kind not yet initialized is `not_steward`: nobody is an effective steward there | relay/README.md (008D.2) |
| A restriction is lifted whatever its subject's status, a permanently revoked identity's included. The lift restores no status, credential, authority, voided code or recovery, and revoked stays final | §3.2; relay/README.md (008D.2) |
| The lift has no explicit `target_self` check: a restricted caller is refused in the kind by the runner (`identity_restricted`), and 0004 refuses a lift by its subject | relay/README.md (008D.2) |
| Expected state and exact targeting as built: a restriction binds `rev`, a suspension `gen`, a self-revocation its credential's `tv` and `gen`; a lift names `restriction_id`, a reinstatement `suspension_id` | §10.1 |
| A committed replay needs current authentication and authorization: for a restriction or a lift, the runner's checks and effective stewardship of the kind now; for a suspension or a reinstatement, the operator's secret now | §10.1 |
| No authentication exception to acknowledge a permanent self-revocation (L16) | §9.4, §10.1 |
| Strict request fields: each of the five operations accepts exactly its fields and refuses a missing or unexpected field, and any other input, as `bad_request` before any store call (the operator's after its authentication). Required of every later operation; the earlier operation libraries are reviewed against it before their endpoints | §10.1; relay/README.md (008D.2) |
| Correction made in the review: `revokeIdentity` ignored an unexpected `rid` and revoked the caller. It now refuses the request | §10.1 |

**Decisions for 008D.3 (task approval, 2026-12-13).** Rotation and its recovery as approved before implementation;
the implementation was approved on its final review (below).

| Decision | Recorded in |
|---|---|
| `rotateCredential(db, env, cred, {tv, gen, commitment, nonce})` with exactly those fields: the caller's own current credential at identity scope, active, the exact schema, `tv` its credential's and the stored version, `gen` the stored generation, an independent commitment on no other event and never the request nonce's; `tv`, `gen` and the commitment in the fingerprint | §9.1, §10.1; relay/README.md (008D.3) |
| The replacement minted for `tv + 1`, from the research secret, before anything is sent; released only when this attempt's event is exactly the rotation intended, a discrepancy being `coord_inconsistent` | §3.3, §9.1 |
| One protected change: the `rotate` event, then the version step tied to it by migration 0004; generation, status, codes, grants and restrictions untouched; the previous credential refused by every ordinary operation from the commit | §9.1 |
| No acknowledgement of a rotation and no authentication exception: the identical request after the commit is `credential_outdated` | §9.4, §10.1 |
| `recoverRotation(db, env, cred, {recovery})` with exactly that field: the superseded credential, read through `credentialOf()` used by recovery alone; one read; the eligibility of §9.4; `{ok, tv, credential}`; `recovery_unavailable` for every ineligible request; nothing written | §3.3, §9.4 |
| A suspension ends an earlier rotation recovery for good, even reinstated inside the window and in the same second; a revocation and a later rotation end it; a kind restriction does not | §9.4 |
| Global commitment uniqueness across enrollment and rotation, and the commitment of the request nonce refused | §9.4 |
| Unknown outcomes: recovery first, then the identical request; never a new nonce; the client keeps both nonces durably before sending | §9.4 |
| The strict-field check consolidated into `coord-fields.js`, behaviour unchanged, and applied to rotation and its recovery | §10.1 |

**Final review of 008D.3 (2026-12-13).** The implementation was approved, subject to two corrections made in the
review.

| Decision | Recorded in |
|---|---|
| Rotation at `TV_MAX` refused as `bad_request`, before the store | §9.1; relay/README.md (008D.3) |
| A `replayed` rotation outcome treated as `coord_inconsistent`, with no credential released | §9.1; relay/README.md (008D.3) |
| The event's action and commitment verified by the pre-commit post-condition, inside the transaction | §9.1; relay/README.md (008D.3) |
| The expected generation checked in both the guard and the post-condition | §9.1, §10.1 |
| The shared `coord-fields.js`, and the existing strict-field semantics | §10.1 |
| The limited disclosure that a commitment is taken (`commitment_reused`), to an authenticated eligible caller only, subject to endpoint throttling (O14) | §9.4 |
| The existing internal error codes, and the status table at the head of this contract | Status; §10.1 |
| Correction: the key that mints a replacement must be the key that authenticated the credential, for rotation and its recovery alike (`successorMinter()`; a private, in-memory signature binding; `unauthorized` otherwise, before any store call) | §3.3, §9.1, §9.4; relay/README.md (008D.3) |
| Correction: the version-moved variants of the suspension, reinstatement and self-revocation tests used an unqualified, ambiguous `tv`, so they failed as SQL and never reached the post-condition. Qualified now, and each asserts the post-condition's own abort. A mutant whose SQL does not compile is not counted as evidence that a rule is tested | relay/README.md (008D.2, 008D.3) |
| Kept: the remaining limitations of §9.4 (bearer credentials without expiry; a stolen current credential acts identity-wide; an intercepted recovery request discloses the replacement; reinstatement restores a stolen credential; no general credential recovery; clock rollback; a restore can resurrect invalidated credentials and codes) | §9.4, §15 |
| Kept: the endpoint readiness items for rotation and recovery, the operator runbook (O10), primary-database reads, endpoint throttling (O14), the restore review and platform verification (P1, P2, P5); the review of the 008C operation libraries against the strict-field rule before their endpoints; the flaky wall-clock rate-limit test deferred | §10.1, §15; relay/README.md |

**Decisions on the 008E Phase A review (2026-12-13).** The 008E architecture and implementation sequence approved,
subject to refinements; Phase B authorized for 008E.1a only. The decisions set direction for later stages and authorize
nothing beyond 008E.1a. The record, with the refinements, is kept beside the proposal
(`plsi-investigations/consolidation-06/008E-phase-a-decisions.md`, outside this repository).

| Decision | Recorded in |
|---|---|
| D-E1: projects only in registered, initialized kinds; random project ids; the creation policy chosen by the kind's domain; transactional creation quotas | §4.1, O17 |
| D-E2: membership offers bound to one existing identity, accepted with that identity's own credential; no bearer membership code | §4.6, §8.2 |
| D-E3: project grants separate from kind grants, with a project-scoped role-code representation; to be verified in 008E.1b, where a project role code must never produce a kind-wide grant (application and database rules), kind role semantics stay unchanged, and project grants respect restrictions, suspension, revocation and permanent code invalidation | — (008E.1b) |
| D-E4: ownership of an owner-led project is immutable in v1; succession deferred; a stranded project is a documented limitation | §4.6, §9.2 |
| D-E5: random record ids, separate from content identity | — (008E.2) |
| D-E6: relay-computed canonical content hashes, distinct from raw-file digests; a content-size exemption limited to validated scientific content (16 KiB); any G6 exception narrowed to the approved content-hashing modules | — (008E.2) |
| D-E7: the relay is the authoritative hasher; Python parity before any client-side hashing | — (008E.2) |
| D-E8: immutable contributor lists per version; attribution is not consent | — (008E.2) |
| D-E9: no acceptance of externally referenced scientific versions until artifact verification exists; artifact integrity never inferred from a mutable reference | — (008E.2, 008F) |
| D-E10: reviewer eligibility and independence re-checked at the authoritative decision | — (008E.3) |
| D-E11: exact-version consent with its wording version, kept as historical evidence, counted only under current eligibility | — (008E.3) |
| D-E12: one final scientific adjudication per version, distinct from withdrawal, retraction and publication eligibility; historical approval never overrides current publication eligibility | — (008E.3) |
| D-E13: static trusted domain registration, constrained guards, effects bound to the protected transaction; no workflow engine, plugin loader or ticket model | §1.2, §4.1 |
| D-E14: the existing event structure extended (new nullable columns per stage), the fingerprint framing and its vectors unchanged | §10, §10.1 |
| D-E15: narrowly scoped compatibility and isolation corrections, each in its own stage | — |
| D-E16: the 16-statement batch budget kept; Geroprotectors acceptance design deferred | §10.1, O14 |

**Decisions for 008E.1a (task approval, 2026-12-13).**

| Decision | Recorded in |
|---|---|
| The project quota: 10 per creator per kind (configuration), every project counted; 008E.1a has no closure, so "active" and "historical" coincide; whether a later closure frees quota is decided with closure | §4.1; relay/README.md (008E.1a) |
| No project closure in 008E.1a (Phase A's `closeProject` deferred) | relay/README.md (008E.1a) |
| The membership offer lifetime: 72 hours, capped by migration 0005 | §4.6 |

**Decisions on the 008E.1a final review (2026-12-14).** The implementation approved subject to the corrections below;
the record is kept outside this repository (`plsi-investigations/consolidation-06/008E-phase-a-decisions.md`).

| Decision | Recorded in |
|---|---|
| Approved: the quota (10 per creator per kind, every historical project counted); no project closure in 008E.1a; 72-hour offers; identity-bound offers; the static domain registry and its fixed menus; owner-led and ownerless communal projects; permanent ownership; self-offers refused; membership confers no scientific role; the generic `offer_invalid`; one ownership policy per kind; communal creator attribution for the quota only; exact schema version 4 as 0005's precondition; an expired or permanently invalid outstanding offer cancelled before a replacement; the existing restriction policy covering every kind-scoped mutation | §4.1, §4.6; relay/README.md (008E.1a) |
| Correction: an offer is permanently invalidated by its recipient's suspension, permanent revocation or restriction in the project's kind, as by its issuer's; never by a rotation or another kind's restriction. Recorded on the offer (`rid_gen`, `rid_rev`, migration 0005), checked in the acceptance guard and by 0005's membership rule | §4.6; relay/README.md (008E.1a) |
| Accepted for now, endpoint-readiness review items: no invitee decline; no per-project offer or member limit; voluntary departure while restricted or suspended; authorized reads and the offer-status representation | §4.6; relay/README.md (008E.1a) |
| Kept: the stranded-project limitation and deferred ownership succession | §4.6, §9.2 |
| Kept for 008E.1b: a project role code never redeems as a kind-wide grant (application and database rules); exact project scope; separate project grant records; kind role semantics unchanged; effective project grants respect restrictions, suspension and revocation; project role codes in the applicable permanent invalidation; exact immutable grant targeting; a review of whether ending a membership affects project authority or outstanding project-role codes; no reviewer or steward authority from ownership or membership | relay/README.md (008E.1a) |

**Decisions for 008E.1b (task approval, 2026-12-14).** The record is kept outside this repository
(`plsi-investigations/consolidation-06/008E-phase-a-decisions.md`, §7).

| Decision | Recorded in |
|---|---|
| D-E3 verified: separate project grant records (`coord_project_roles`) and project role codes as role codes naming their project (`coord_codes.project_id`), with no table rebuild and no placeholder kind | §4.3, §8.2 |
| Only an effective steward of the project's kind administers project-scoped grants; owners acquire no appointment authority; a project steward never appoints stewards, escalates its authority or grants kind roles; membership alone confers no scientific role | §4.3 |
| Project grants need no membership (an external independent reviewer is not made a collaborator); ending a membership ends no project grant and invalidates no project code by itself; grants and codes keep their own authorization and identity lifecycle rules; leaving a project is not evidence of independence (008E.2, 008E.3 decide contributions and conflicts) | §4.3, §4.6 |
| A project code never yields a kind grant (and the converse, and across projects or kinds), refused by the operations, their post-conditions and the database's rules | §4.3; relay/README.md (008E.1b) |
| Project codes in the existing permanent invalidation, unchanged (`coord_voidable`), with no revival; voided outstanding codes count until cancelled | §4.5 |
| The narrow issuer-side membership rule in migration 0006 | §4.6 |
| Taken in the task, for review: distinct project-lane actions; `rev` on project issuance; `role` bound in redemption; the domain required (fail closed); the code text format unchanged; `not_steward` before `project_not_found`; project roles may be given to kind role holders, members or the owner (independence is 008E.3's); grant ids unique across both grant tables; extra code-liveness checks in the grant rule | relay/README.md (008E.1b) |

**Decisions on the 008E.1b final review (2026-12-15).** The implementation approved subject to the verification below;
the record is kept outside this repository (`plsi-investigations/consolidation-06/008E-phase-a-decisions.md`, §8).

| Decision | Recorded in |
|---|---|
| Approved: distinct project-lane audit actions; the expected revision `rev` on project role-code issuance; the role bound in redemption; the registered domain mandatory (fail closed); the existing `plsc1-r-` code format; `not_steward` before `project_not_found`; owners and members may hold separately authorized project roles; grant ids unique across both grant tables; the additional database-level grant eligibility checks; the issuer-side membership rule in migration 0006 | §4.3, §4.6, §10.1; relay/README.md (008E.1b) |
| Correction: the project-grant rule requires the code's issuer to hold effective steward authority in the kind through the exact issuing grant (active, unrestricted in the kind, the kind initialized), not merely an unended grant | §4.5; relay/README.md (008E.1b) |
| `coord_project_authority` keeps both sources and their provenance; one identity may hold a role from both; later independence and quorum checks count distinct research identities, never rows | §4.4 |
| Quotas unchanged: one outstanding project role code per (target, role, project), one kind role code per (target, role, kind), and the issuing grant's `rolePerGrant` counting kind and project role codes together; voided and dead codes count until cancelled | §4.3, §4.5 |
| Deferred endpoint-readiness hardening: an expected revision for kind role-code issuance | §10.1 |
| Platform: deployed D1 trigger behaviour, independent of firing order | §15 |
| Kept for 008E.2 and 008E.3: leaving a project is not independence; contributor history and conflicts of interest | §4.3 |

**Decisions for 008E.2 (task approval and narrow decisions, 2026-12-15).** The record is kept outside this repository
(`plsi-investigations/consolidation-06/008E-phase-a-decisions.md`, §9).

| Decision | Recorded in |
|---|---|
| D-E5 to D-E9 implemented: random subject and version ids separate from content identity; the relay's `sha256:` digest of the stored canon-v1 content; raw-file digests as bare `bytes_sha256`; 16 KiB inline content through one storage exemption; fixed contributor sets, attribution not consent; external references as declarations only | §4.7, §11, §13 |
| Authorship: the domain's `author` menu offers the owner and live members only; no entry for every identity of the kind; roles confer no authorship; any allowed participant may create the next version naming the current head | §4.7, §4.1 |
| At most 20 attributed contributors per version besides its creator (configuration; migration 0007 caps a version at 21 rows) | §4.7 |
| `no_change` only for an exact no-op (same digest, creator and attributed contributors as the parent); a contributor-only correction is a new version | §4.7, §10.1 |
| No subject type in 0007; added by a later migration with the first domain that needs one | §4.7 |
| G6 narrowed to `coord-content.js` alone | §13 |
| Taken in the task, then approved at the final review: no client digest field; the content's top level an object; the `artifacts` reference shape (exactly five fields, at least one entry, unique names, a printable-ASCII locator of at most 512 bytes, a lowercase media type without parameters); `contributor_limit` before the store; one generic `contributor_ineligible`; the version's recorded artifact count; contributor and content rows naming their creating event; the exemption bound to the exact statement form; `not_permitted` before `subject_not_found` | relay/README.md (008E.2) |

**Decisions on the 008E.2 final review (2026-12-15).** The implementation approved subject to the verification below;
the record is kept outside this repository (`plsi-investigations/consolidation-06/008E-phase-a-decisions.md`, §10).

| Decision | Recorded in |
|---|---|
| Approved: the decisions above; linear history with one derived head; random subject and version ids; at most 20 attributed contributors plus the creator; participant-based authoring; immutable attribution, preserved historically; no implied consent or endorsement; no local version quota | §4.7 |
| Correction: the stored body must equal the validated text byte for byte before commit (a post-condition over ordinary bound pieces of the text); the relay is the trusted hashing boundary and the database verifies no hash | §4.7, §11 |
| Verified: the contributor set is exactly the intended one at commit (never a count alone) and sealed after | §4.7 |
| `no_change` refuses only an immediate successor with the parent's digest and whole contributor set; no global digest uniqueness | §4.7, §10.1 |
| Endpoint readiness: version quotas and storage-abuse prevention; P3 for the 16 KiB bound value; Python canon-v1 parity before any client computes an authoritative digest | §13, §15, O14 |

**Decisions for 008E.3 (task approval and narrow decisions, 2026-12-16).** The record is kept outside this repository
(`plsi-investigations/consolidation-06/008E-phase-a-decisions.md`, §11).

| Decision | Recorded in |
|---|---|
| D-E9 to D-E12 implemented: exact-version reviews, consent and decisions; reviewers requalified at the decision; one final adjudication per version, distinct from withdrawal and current publication eligibility; no acceptance of an artifact-bearing version before 008F | §4.8 |
| Consent participants: a domain requires the owner's and/or the version's contributors' consent, or nobody's; only a required identity consents, for itself; consent is required for acceptance only | §4.8, §4.1 |
| Kernel exclusion of every contributor of any version of the subject (besides the owner and the version's own contributors); a domain may exclude live members and/or former members | §4.8, §4.1 |
| A review counts only while the exact grant it was made under is effective; another grant never stands in | §4.8 |
| D7 kept: no consent withdrawal while restricted in the kind or suspended, and no authentication exception; such a consent counts at no decision meanwhile | §4.8 |
| No veto: a current `revise` or `reject` review does not block an acceptance | §4.8 |
| Decision reasons: `scope`, `methods`, `evidence`, `presentation`, `integrity`, `other` (configuration) | §4.8 |
| Consent is given only to the undecided head; whether an accepted version may be re-consented is 008F's | §4.8 |
| A review withdrawal is final for that version | §4.8 |
| Taken in the task, for review: the decision binds its exact evidence lists as well as the moderation revision; a consent grant binds its consent revision; reviews and consents echo the digest; authority before `project_not_found`; the role recorded on a review; a withdrawal needs no grant; reviews frozen at the decision; `no_change` for a supersession; refusals before the store for an unsupported purpose, consent or agreement; the `publication` purpose; at most 25 evidence ids per list; one evidence table (7 statements) | §10.1; relay/README.md (008E.3) |

**Decisions on the 008E.3 final review (2026-12-16).** The implementation approved subject to the verification below;
the record is kept outside this repository (`plsi-investigations/consolidation-06/008E-phase-a-decisions.md`, §12).

| Decision | Recorded in |
|---|---|
| Approved: the decisions above and the thirteen choices taken in the task; one final adjudication per version; accept, revise and reject; independent reviewer and steward authority; the exact authorizing grant kept on each review; current eligibility rechecked at the decision; several grants counted as one identity; historical contributor exclusion; member and former-member exclusions by domain; exact-version consent and exact-record withdrawal; decisions kept after a withdrawal; no acceptance of an artifact-bearing version before 008F; no veto; reviews frozen at the decision or a supersession | §4.8 |
| Correction: at most 25 current reviews per version (`review_limit`; a withdrawal frees its place), so the qualifying set always fits the evidence list; the exact-set binding unchanged; statements unchanged | §4.8 |
| Verified: current-state eligibility (the same evidence eligible again is decided; no global eligibility revision); an ended grant never qualifies through a replacement; any changed qualifying or counted set refuses | §4.8, §10.1 |
| Historical contributor independence is a conservative initial policy; the Geroprotectors domain design may review it for long-lived communal records | §4.8 |
| Supporting evidence apart from the complete moderation history; the history is never copied into the evidence; the same-second ordering limitation for uncounted consent withdrawals | §4.8 |
| Open for 008F: consent withdrawal during a restriction or suspension, before production publication; replacement consent after a historical acceptance; later criticism or retraction needs its own lifecycle | §4.8 |

**Decisions for 008E.4 (task approval and choices taken in the task, 2026-12-16).** The record is kept outside this
repository (`plsi-investigations/consolidation-06/008E-phase-a-decisions.md`, §13).

| Decision | Recorded in |
|---|---|
| Approved with the task: static, trusted, kind-bound domain registration; additional domain guards inside the authoritative transaction, refusal only; constrained transactional domain effects, at most two per decision, within the 16 statements; an explicit `allow`/`deny` policy for successors after a rejection; two contrasting synthetic domains; no migration | §4.9, §4.7 |
| Taken in the task, for review: requirements as a fixed kernel list by name (no domain SQL); `assigned_decider` and `participating_creator` with their refusals; records as kernel-built single-row appends into `dom_<kind>_<table>` with a fixed field list, provenance and scope always written; the post-conditions (one row of the event or decision, values from the request and the version); requirements never replay checks; `after_rejection` reading the exact parent only, refusal `rejection_final`, after the head check | §4.9; relay/README.md (008E.4) |
| Recorded limitations: confinement, not a sandbox (domain migrations are trusted); domain policy has no database rule of its own; a missing record table fails closed as `outcome_unknown`; under `deny` the same content may still start a new subject; the same-second ordering of uncounted consent withdrawals (deferred audit hardening, no global sequence) | §4.9, §4.8 |
| Approved at the final review (2026-12-16): all six choices taken in the task; no migration; no production domain; at most two records per decision; synthetic domain tables as test fixtures only; declarative, trusted, static integration; architectural confinement rather than a sandbox | §4.9 |
| Final review correction: each domain requirement and the `deny` policy also as an independent post-condition of what was stored, in the existing post-condition statement (no statement added: decisions 7, 9, 11; versions 9); a guard that omits one aborts before commit; omitting both rests on the trusted operation; the review list for production domain migrations | §4.9, §4.7 |

**Decisions for 008F.1 (008F Phase A approval with refinements, 2026-12-16).** The record is kept outside this
repository (`plsi-investigations/consolidation-06/008F-phase-a-decisions.md`).

| Decision | Recorded in |
|---|---|
| Approved: the 008F sequence (008F.1 to 008F.4) and the three forward migrations 0009 to 0011, 0009 shared by 008F.1 and 008F.2; F1–F19 as directions, refined in the record; only 008F.1 authorized | §4.10 |
| An executor is a separate principal (`coord_executors`), with `plsx1` credentials under `COORD_EXECUTOR_SECRET`, one kind and explicit effect types; `r_` ids kept disjoint from research ids in both directions; an `executor_id` event column | §4.10 |
| Executor credentials expire 90 days after creation (capped by 0009); rotation and recovery by replacement; revocation by any effective kind steward; no operator action on executors or effects | §4.10 |
| One attempt record per claim, with claim and result fields kept apart; lapsed attempts resolved by an observation | §4.10 |
| 0009 refinements: per-type target uniqueness and `observed_rev` move to 0010 and 0011; `snapshot_share` and `snapshot_unshare` staged until 0011; effects keep their latest transition; no effect from an executor's event; only `drive:file/<id>` locators; producers from a registry filled by migrations, empty in 0009 | §4.10 |
| The effect id is the internal idempotency identity, not assumed to be a native provider key; unknown outcomes reconciled before retry; no exactly-once claim | §4.10 |
| Approved at the final review (2026-12-17): the six choices taken in the task; separate executor identity and credential authority; `plsx1`; a fixed 90-day lifetime; replacement, never in-place rotation; no credential recovery; the exact creator steward grant recorded; executors surviving their creator's grant; cross-table id uniqueness; the `executor_id` event column; the credential disclosed only on creation; an empty production producer registry; the complete 0009 lifecycle schema; share and unshare deferred to 0011 | §4.10 |
| At most 10 active executors per kind (decided 2026-12-17), in the creating transaction; revoked and expired executors stay recorded and hold no place | §4.10 |
| Final review correction: a snapshot effect is bound to the id drawn at its reference's position (it was bound to the drawn set only), in the existing post-condition statement; one outbox result per producing change | §4.10 |

**Decisions for 008F.2 (the 008F.2 task and its questions, 2026-12-17).** The record is kept outside this repository
(`plsi-investigations/consolidation-06/008F-phase-a-decisions.md`).

| Decision | Recorded in |
|---|---|
| Authorized: claim, report, observe, cancel and requeue on the committed 0009, with no new migration; no route, provider call, Drive or KV operation, artifact verification or publication | §4.11 |
| A claim's lease is shortened to its executor's remaining lifetime (approved in the task); no minimum beyond the database's | §4.11 |
| The execution hold refuses claims (their replays included) and requeues; reports, observations and cancellations stay accepted (decided 2026-12-17) | §4.11 |
| Executor reads: three views (claimable, held, unresolved) and one exact effect, of its kind and types; `mine` instead of another executor's id; the first 25 in a fixed order with `more`, no cursor (decided 2026-12-17) | §4.11 |
| Steward report: counts per state and the first 25 effects needing attention; ids only; each attempt's executor id and status (decided 2026-12-17) | §4.11 |
| Taken in the task, for review: the inapplicable claim of Phase A §6.1 as a cancellation (snapshot: no longer the undecided head); share and unshare refused at claim (`effect_unsupported`); F6's fixed failure codes and classes as configuration; requeue and drift reopening refused at the attempt limit; a reopened effect claimable at once; no record-only observation and no `uncertain` record; `detail` only `partial` or `mismatch` with `conflict`; the `external_ref` format; any hold value holds; `effect_not_found` for another type; the claim's answer read back from the immutable attempt | §4.11 |
| Approved at the final review (2026-12-17): the implementation choices taken in the task (above); a 900-second lease shortened to the executor's expiry; 5 attempts under the database's 20; retry after 60, 120, 240 and 480 seconds; late reports of results already obtained while the attempt is unresolved; no blind retry of an unknown outcome and no steward override of it; the hold refusing claims and requeues; scoped reads of 25 items; no new migration; synthetic adapters only | §4.11 |
| Final review: a claim's answer is a historical acknowledgement, never execution authority; the executor checks current authority before any external call (documented; the synthetic executor does it; no operation changed); late reports record results, never start work; bounded pagination or fair traversal required before any production endpoint; the long-lived `projection_sync` budget carried to 008F.4; executor credential custody recorded | §4.11, §15 |

**Decisions for 008F.3 (the 008F.3 task and its questions, 2026-12-17).** The record is kept outside this repository
(`plsi-investigations/consolidation-06/008F-phase-a-decisions.md`).

| Decision | Recorded in |
|---|---|
| Authorized: migration 0010 (forward, at exactly version 9); authorized artifact source scope; the `drive:file/<id>` locator class; at most 25 references; atomic snapshot intent; protected snapshot evidence; exact digest and size verification; historical and current verifications; reviews and acceptance bound to exact artifact evidence; integrity-loss records; synthetic providers only. Not authorized: publication, projection, consent changes, real Drive or KV calls, routes, WIRE changes | §4.12 |
| A project's source scope is assigned and ended only by an effective steward of the kind or project through an exact grant (decided 2026-12-17) | §4.12 |
| The scope is one live Drive folder per project, a folder live for one project at a time; a file in scope when its single parent is that folder; change by end and new assignment; a report naming an ended or replaced scope is refused (decided 2026-12-17) | §4.12 |
| Subject and version creation write one snapshot effect per declared reference in their own batch; `artifact_verify` (authors, or a steward through an exact grant) re-creates effects only for references with no current verification and no live effect (decided 2026-12-17) | §4.12 |
| A snapshot found without its recorded evidence is never `present`: `conflict` (`partial`), `blocked`, a steward's requeue, and a fresh attempt that reuses the copy only when it reads back as the bytes it re-hashed (decided 2026-12-17) | §4.12 |
| Approved in the task: F8 (verification before any verdict; reviews bound to exact verification ids; replaced evidence needs reaffirmation, even with the same digest); F9 (acceptance bound to the exact current set, 0008's blanket refusal replaced forward); the cap of 25; a source changing after a verified snapshot is no loss, the snapshot changing, disappearing or losing its protection is; fail closed where integrity is uncertain | §4.12 |
| Taken in the task, for review: failures as attempt codes (two terminal codes added: `source_unauthorized`, `snapshot_mismatch`), no verification row for a failure; `integrity_unverifiable` as the fail-closed invalidation, transient read failures recorded nowhere; the invalidation as an `effect_observe` event naming `verification_id` (no new executor action); new content with another locator class refused before the store; a snapshot outbox on a change naming no version fails closed; the artifact lists joining a fingerprint only when not empty; no accepted-version re-verification and no compensating effect before 008F.4 | §4.12 |
| Final review (2026-12-17): the implementation choices disclosed for review approved, with `integrity_unverifiable` clarified; one live folder per project, exclusive across projects and kinds, by an exact steward grant; strict `drive:file/<id>`; at most 25 artifacts; atomic snapshot effects; the `artifact_verify` retry; exact verification evidence; reviews bound to the complete current set and reaffirmed after a replacement; artifact-bearing acceptance; permanent historical decisions; no compensating publication effect before 008F.4 | §4.12 |
| A live authorized source is required, inside the transaction, before an artifact-bearing subject or successor is created and before verification is requested (`source_unassigned`, a post-condition, 0010's `coord_effects_snapshot_source`); not for projects, artifact-free versions, reviews or decisions of verified material, or recorded verifications; never a replay check (final review) | §4.12 |
| Accepted versions: rechecking an intact snapshot keeps its verification; a source changing does not invalidate a snapshot; temporary inability to check blocks new publication authorization until resolved; confirmed loss invalidates permanently; a replacement is a new record and never inherits an acceptance; renewed approval on replacement evidence takes a new version and adjudication; no accepted-version snapshot in 008F.3 (final review) | §4.12 |
| `integrity_unverifiable` only on a definitive determination (a denial, or no provider digest); a timeout, transient failure, rate limit or outage records nothing; unresolved integrity fails closed for new publication authorization (008F.4); no pending-integrity record (final review) | §4.12 |
| The source access boundary: the order also refuses a lapsed lease; the executor asks again before its read and checks the file again after it; the provider race is not closed by repeated checks; least-privilege and provider-level source restrictions are production requirements (final review) | §4.12, §15 |

**Decisions for 008F.4 (the 008F.4 task and its questions, 2026-12-18).** The record is kept outside this repository
(`plsi-investigations/consolidation-06/008F-phase-a-decisions.md`).

| Decision | Recorded in |
|---|---|
| Authorized: migration 0011 (forward, at exactly version 10); current publication eligibility; read-only integrity rechecks; exact publication authorization and historical records; F14 and F15; atomic termination with corrective intent; removal-only executor effects; snapshot sharing and unsharing; immutable projection documents and monotonic generations; coalescing and generation-specific budgets; stale-operation safeguards; synthetic providers only. Not authorized: real Drive or KV calls, routes, production resources, Gazette or Geroprotectors, WIRE changes, a commit | §4.13 |
| Integrity freshness for a new publication: 24 hours from the verification or its latest intact recheck (`COORD.publication.fresh`; 0011 caps it) | §4.13 |
| Temporary integrity uncertainty leaves a live publication live and served; only new authorization fails closed; only a definitive finding ends a publication | §4.13 |
| Supersession: the newer accepted version's publication request ends the older live publication; a successor's creation or acceptance ends nothing; an older version is never newly published once a later one is accepted (P2, P7) | §4.13 |
| A projection whose latest generation's sync is exhausted is recovered by a steward's `projection_refresh`, a new generation with its own sync and budget; nothing is reset | §4.13 |
| Final review: all §17 implementation choices approved; supersession at the successor's publication (above), confirmed through the real operations; coord-op.js may exceed the soft 300-line limit; the transaction limit stays 16 | §4.13 |
| Final review: a live record is historical authorization, never current eligibility by itself; serving, the projection and share execution follow current eligibility (standing and the domain now); standing changes end and write nothing (no fanout) | §4.13 |
| Final review: the corrective path is a steward's `publication_withdraw` with reason `ineligible`, accepted only while a sealed consenter is suspended, revoked or restricted (guard, post-condition, 0011 rule); the terminal path for revocation; restoration restores nothing | §4.13 |
| Final review: a share of a live publication temporarily ineligible by standing waits (`publication_ineligible`, nothing written) and runs if eligibility returns while it is live; cancelled once it ends; a standing change during a lease is treated as after completion | §4.13 |
| Final review: known integrity uncertainty is recorded as an `uncertain` finding (reasons `content_unreadable`, `metadata_inconsistent`, `protection_unconfirmed`) that refuses new publication until a later intact finding (`integrity_uncertain`); pure transients record nothing; findings name their expected count; a live publication stays live and served | §4.13 |
| Final review, taken as narrow corrections of approved policy: authoritative serving (exact entries only, `complete`, the document's form); the document leaves ineligible publications out; the pre-call read applies the domain; served entries name the latest accepted version | §4.13 |
| Taken in the task, for review: publication authority by an exact effective steward grant only (the task's rule that ownership gives none; F11's `owner` entry not built); every consent withdrawal and invalidation carries the ending statements (11, writing nothing when no publication counts them); the database refuses a withdrawal or invalidation while a live publication counts it, and a revoked consenter's withdrawal; an unshare removes every public permission of its exact snapshot, applying only when no live publication counts it; one operation per snapshot and one generation's sync per kind in flight (`target_busy`); a share no longer applying before its call fails `inapplicable` (new terminal code; `target_missing` too); a generation's sync succeeds only through `reportProjection`; syncs of LABELLED producers keep no generation; the consent withdrawal's and invalidation's answers name the publication ended | §4.13 |

**Decisions for 009B (the 009A decisions of 2026-12-18 and the final authorization of 2026-12-19).** The record is
kept outside this repository (`plsi-investigations/consolidation-06/009B-audit-corrections-record.md`); the 008F.4
rows above stay as decided then.

| Decision | Recorded in |
|---|---|
| Final authorization: current publication eligibility applies to every new external share call; a claim or an unexpired lease never overrides a later established ineligibility (integrity uncertainty, a sealed consenter's restriction, suspension or revocation, consent withdrawal, termination, unsupported wording, domain or exposure changes). Supersedes the 008F.4 row "a standing change during a lease is treated as after completion" for operations not yet started; an operation already under way may complete, recorded as observed, with the existing corrective path; temporary ineligibility ends no publication | §4.13 (009B corrections) |
| Final authorization: removal recovery as built (explicit predecessors, ordering by ending generation, no branching reissue chains, no reissue while another applicable removal is unresolved, one open removal per snapshot, 5 attempts per effect and 20 structural, the 5-statement reissue, every effect and attempt kept); no automatic indefinite retry | §4.13 (009B corrections) |
| Final authorization: the one-second-earlier refusal diagnostic, only for a confirmed noncommit under its stated conditions; it never changes a mutation's time, weakens expiry, hides an unknown outcome or misclassifies a commit | §10.1 Time; §4.13 (009B corrections) |
| Final authorization: L1, L4, L6 and L8-L11 deferred as documented; L8's operational controls are a mandatory private-pilot prerequisite | §15 |
