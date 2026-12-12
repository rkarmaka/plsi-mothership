# COORD v1: shared coordination contract

This contract covers the shared coordination foundation of the Longevity Mothership: research identity, scopes and
roles, the codes that grant them, the credential lifecycle, and the audit of authoritative changes. COORD is versioned
separately from WIRE v4 (§2). **Nothing here is implemented.** No COORD route, table or secret exists yet, and this
document changes no WIRE route, message, token, KV key or limit.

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
| Legacy invitations | activation of the email invitation workflow is deferred; Gazette collaboration will use membership codes (§8) |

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
interface through which registered domain guards and effects join an authoritative transaction.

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
| Idempotency | natural keys (ADR-023). Enrollment and rotation have no natural key that can return the credential, so §9.4 adds a scoped, bounded replay for those two alone. This is the case ADR-023's revisit condition foresees |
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
| `active` | enrollment, or a mode A bootstrap redemption (§6) | the identity may act within its roles and restrictions | — |
| restricted in kind *k* | an effective steward of kind *k* (§4.3) | no effective authority in kind *k* or its projects; which other protected operations in kind *k* it blocks is OPEN (§17, O9) | yes, by an effective steward of kind *k* |
| `suspended` | the operator, exceptionally (§7, §9.1) | every protected operation is refused; no effective authority anywhere | by the operator only |
| `revoked` | the identity itself (§9.1) | permanent: every protected operation is refused; the id and handle stay reserved; attribution is kept | never |

The storage names for status, restrictions and roles are OPEN.

### 3.3 Credential [DIRECTION]

```
Authorization: Bearer plsr1.<b64url(rid:tv)>.<b64url(sig)>
sig = HMAC-SHA256(RESEARCH_TOKEN_SECRET, "v1r:" + rid + ":" + tv)
```

Here `tv` is the identity's current credential version. A token is valid only while its `tv` equals the stored
version. Rotation increments the version (§9.1), and v1 tokens carry no expiry.

`RESEARCH_TOKEN_SECRET` is a relay secret, separate from `TOKEN_HMAC_SECRET`, `ADMIN_KEY`, `INTAKE_KEY` and the
bootstrap secret. Rotating it invalidates every research credential at once. While no recovery mechanism exists
(§9.3), that also ends every identity's access, so it is a response to compromise only.

### 3.4 The protected-mutation check [POLICY]

Every operation that changes authoritative state verifies the following inside the same authoritative transaction as
the change:

1. the token's signature, and that its `tv` equals the identity's current version;
2. the identity's status (`active`), and every restriction that applies to the operation's scope;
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
  can create a kind. Kind identifiers are OPEN.
- A project belongs to exactly one kind, fixed when the project is created. Authority at `kind:<k>` covers
  `project:<p>` exactly when *p*'s kind is *k*.
- The rules for creating projects in each kind are DOMAIN. Whether a project may exist in a kind that is not yet
  initialized is OPEN. The recommendation is no, because project scopes rely on their kind's authority (§5).

### 4.2 Roles [POLICY]

| Role | Confers | Scopes |
|---|---|---|
| `steward` | scientific administration and decisions in scope; at `kind:` scope, also role administration (§4.3) | kind, project |
| `reviewer` | independent review in scope | kind, project |
| `executor` | operational only. Later, it may lease, complete and fail authorized outbox actions in scope. It never creates actions, reviews, decides or approves, and it confers no reviewer or steward power (Task 007 decision D3) | OPEN. The first slice has no executor endpoints and no Drive access |

A Gazette project's `owner` and `member` are memberships, not roles. They manage research collaboration and confer no
scientific authority (DOMAIN). Which operations each role unlocks beyond §4.3 is defined together with those
operations (§1.3).

### 4.3 Who may administer what in the initial pilot [POLICY]

| Action | Who | Guard |
|---|---|---|
| issue a steward or reviewer role code for `kind:<k>` | an effective steward at `kind:<k>` | §4.5, §8 |
| issue a steward or reviewer role code for `project:<p>` | an effective steward at the kind scope of *p* | §4.5, §8 |
| revoke another identity's role at `kind:<k>`, or at a project of kind *k* | an effective steward at `kind:<k>` | last steward (§5) |
| renounce one's own role | its holder | last steward (§5) |
| restrict an identity in kind *k*, or lift the restriction | an effective steward at `kind:<k>`, never in another kind | last steward (§5) for a restriction |
| issue an enrollment code | an effective steward of any initialized kind | §8 |
| issue a bootstrap code | the operator, with the bootstrap secret | §6 |
| suspend or reinstate an identity globally | the operator, exceptionally | last steward (§5) for a suspension |
| rotate the identity's credential, or revoke the identity permanently | the identity itself | last steward (§5) for a revocation |
| issue a Gazette membership code | DOMAIN | §8 |

Nobody else issues, grants or revokes roles:

- not project-scoped stewards, who also never grant broader authority or appoint other stewards;
- not reviewers or executors, who issue no role codes;
- not project owners, who cannot appoint a reviewer or a steward, even for their own project.

No executor role code is issued until the executor endpoints are specified (OPEN, §17).

### 4.4 Effective authority [POLICY]

An identity has effective authority for role R at scope S exactly when all of the following hold at the time of the
authoritative transaction:

- its status is `active`;
- it holds R at S, or at `kind:<k>` when S is a project of kind *k*, and that role has been neither revoked nor
  renounced;
- it is not restricted in the kind of S;
- that kind is initialized.

A stored role row alone never counts.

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

Redeeming a role code never creates an identity. Two cases are OPEN: a code for a role the redeemer already holds,
and a code bound to a redeemer who is restricted in that kind. The recommendation for both is to refuse without
spending the code (§17).

### 4.6 Membership is separate [POLICY]

Future membership policy, for Gazette project membership and any later kind of membership, is kept separate from
roles. A membership confers no role, and a role confers no membership. The rules for membership are DOMAIN.

## 5. Last-steward protection (ID-2) [POLICY]

- In every initialized kind scope, an ordinary operation is refused if it would leave the kind with no effective
  active steward (§4.4). This covers role revocation, role renunciation, permanent identity revocation, suspension and
  restriction in the kind. An operation on a whole identity (revocation, suspension) is checked against every kind in
  which that identity is an effective steward.
- The guard counts effective authority, not stored rows. Suspended, revoked and restricted stewards do not count, and
  neither do revoked or renounced roles.
- The guard runs in the same authoritative transaction as the change, so two concurrent removals of a kind's last two
  stewards cannot both succeed [VERIFY P2 for production].
- Project scopes have no separate guard, because their kind's authority covers them.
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

## 6. Bootstrap (ID-3) [POLICY]

Bootstrap initializes one explicitly supported kind scope by giving it its first steward. Issuing a bootstrap code
and initializing the scope are distinct events.

| Rule | Detail |
|---|---|
| Supported kinds only | issuance is refused for a kind that code does not register. Bootstrap never creates a kind or a project |
| Issuance | the operator presents the bootstrap secret and names a kind. Issuance is refused once the kind is initialized. Several codes may be outstanding at once; at most one ever initializes the kind |
| Expiry | 24 hours from issuance. An expired or cancelled code that was never redeemed initializes nothing, and the kind stays eligible |
| Redemption | one authoritative transaction spends the code, grants the initial steward role at `kind:<k>`, permanently records the kind's initialization and writes the audit event (§10). If anything fails, nothing changes |
| Once only | an initialized kind never becomes eligible for ordinary bootstrap again, even if every steward becomes unavailable (§7). Concurrent redemptions cannot both initialize it, and an outstanding code cannot initialize a kind that is already initialized |
| Secret | separate from the WIRE credentials (`TOKEN_HMAC_SECRET`, install and professional tokens, `INTAKE_KEY`, `MOTHERSHIP_SENDER_KEY`), from `ADMIN_KEY` and from `RESEARCH_TOKEN_SECRET`. It is never echoed, logged or written to audit. Removing it after use is an extra operational measure; the initialization record is the authoritative one-time guard |
| Status | not implemented |

**Redemption modes.** A bootstrap redemption either creates a new research identity or grants the initial role to an
identity that already exists.

| | Mode A: new identity | Mode B: existing identity |
|---|---|---|
| Request | the code and a handle, with no research credential | the code with the identity's valid research credential |
| Result | a new research identity holding the initial kind steward role, and its first credential | no new identity; the authenticated identity receives the initial kind steward role |
| Duplicate protection | refused if the request carries a valid research credential, so a second identity is never created (an invalid or stale credential: §17, O6) | refused if the credential fails §3.4; never falls back to mode A |
| Lost response | the kind is initialized and its only credential is lost. Unresolved, and an explicit blocker for implementing bootstrap redemption (§9.5) | visible to the identity through `whoami`; nothing is lost |

It is OPEN whether the mode is fixed when the code is issued (with a mode B code bound to a named research id, as a
role code is) or chosen at redemption. The recommendation is to bind at issuance and to prefer mode B in the pilot
(§17).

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
- Codes are stored only as a one-way hash, never as plaintext. The hash function and the code format are OPEN.
- A code is single use, enforced in the redemption transaction, so concurrent redemptions cannot both succeed.
- Each code's expiry is fixed at issuance (§8.2) and checked on the service clock inside the redemption transaction.
  An authorized party may cancel a code before it is redeemed (who: OPEN, §17). A cancelled or expired code never
  redeems.
- The raw code appears only in the issuance response to the authorized issuer. It never appears in logs, audit,
  public responses, refusals or other reads.
- Interception risk: every code is a bearer secret until it is spent. Whoever intercepts it in transit (in email,
  chat or on a shared screen) can redeem it in the intended holder's place. Issuers send codes over a channel they
  trust, and cancel any code they believe was exposed. Role codes limit the damage, because they also need the bound
  identity's credential; enrollment codes and mode A bootstrap codes do not.

### 8.2 Code types [POLICY]

| | Enrollment code | Role code | Bootstrap code | Gazette membership code |
|---|---|---|---|---|
| Issued by | an effective kind steward | as in §4.3 | the operator, with the bootstrap secret | DOMAIN |
| Effect | creates a new research identity with no roles | grants one role at one scope to one existing identity | initializes one kind (§6) | a membership (DOMAIN) |
| Bound to | nothing (a bearer code) | a research id, a scope and a role, fixed at issuance | a kind | DOMAIN (target binding deferred) |
| The redeemer presents | the code and a handle, with no research credential | the code and the bound identity's valid credential | as in §6 | the valid credential of a research identity |
| Expiry | 7 days | 72 hours | 24 hours | DOMAIN |
| Creates an identity | yes, exactly one | never | in mode A only | never |

**Enrollment.** A request that carries a valid research credential is refused and the code stays unspent, so an
enrolled identity never creates a second one by accident. Two points are OPEN:

- a request that carries an invalid or stale credential (recommendation: refuse it too);
- whether redemption also re-verifies the issuer's current authority, as role-code redemption must (recommendation:
  yes).

**Gazette membership.** The rules for membership, target binding and Drive access are deferred to the Gazette
integration.

## 9. Credential lifecycle (ID-6) and lost responses (ID-7)

### 9.1 Operations [POLICY]

| Operation | Who | Effect | Guard |
|---|---|---|---|
| Rotation | the identity, with its current credential | `tv + 1` in one transaction; the previous credential is invalid from that commit | §3.4 |
| Scoped restriction, and its removal | an effective steward of kind *k* | as in §3.2, in kind *k* only | last steward (§5) for a restriction |
| Permanent revocation | the identity itself, with its current credential | status `revoked`: every credential stops working; the research id and handle stay reserved forever; past authorship and attribution are kept | last steward (§5) |
| Global suspension, and reinstatement | the operator, exceptionally | status `suspended`, or back to `active` | last steward (§5) for a suspension |
| Credential recovery | — | DEFERRED | — |

What revocation or suspension does to domain state (live assignments, memberships, ownership) is DOMAIN. The
operator's mechanism for suspension is OPEN. It is neither `ADMIN_KEY` nor a standing application administrator (§7).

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

### 9.4 Bounded nonce-bound replay for enrollment and rotation [DIRECTION; mechanism OPEN]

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

**Invalidated-credential exception.** A rotation replay authenticates with the credential that the rotation
invalidated (version current − 1). This exception covers the replay of a rotation response only. It never authorizes
a normal protected operation.

**Risks.**

| Risk | Consequence |
|---|---|
| the original credential is compromised and the nonce intercepted | within the window, the attacker obtains the new credential. Rotating because of a compromise is therefore only as strong as the nonce's secrecy during those 15 minutes. A further rotation after the window supersedes the stolen credential |
| the enrollment code and the nonce are intercepted | within the window, the attacker obtains the new identity's credential, just as if they had intercepted the response |
| repeated rotations | only the latest committed rotation can be replayed, and only while its version is current |
| replay after a state change | any intervening change that invalidates eligibility (for example a suspension, a revocation or a later rotation) makes the replay fail. How restrictions in one kind interact with credential operations on a whole identity is OPEN for the focused replay review (O11) |
| nonce reuse | a nonce binds to a single operation; reusing it for another operation must be refused |

**Status.** Not validated: no test or review has exercised this mechanism. A focused security review must settle the
exact replay authentication, what is stored, the eligibility conditions (including the interaction with scoped
restrictions) and the refusal codes before implementation. This contract gives no executable replay design.

### 9.5 Unresolved lost responses [OPEN]

The §9.4 replay covers enrollment and rotation only. It does not extend to:

- **Issuance of any code.** The raw code is not stored, so a lost issuance response cannot be repeated. The code
  stays live until it expires unless someone cancels it. How an issuer identifies and cancels a code it never received
  is open.
- **Bootstrap redemption in mode A.** The kind is permanently initialized and the new steward's only credential is
  lost. Ordinary bootstrap cannot run again (§6), so the outcome is §7. Mode B has no such loss. This case is an
  explicit blocker for implementing bootstrap redemption. It is resolved in the focused enrollment and
  credential-response security review, and it does not block the local storage adapter. This contract specifies no
  recovery mechanism for it.
- **Redemption of a role code or a Gazette membership code.** The authenticated redeemer can see the result
  (`whoami`; DOMAIN for membership), and no credential is lost.

## 10. Audit (ID-8) [POLICY]

Every committed authoritative state change appends exactly one audit event, in the same authoritative transaction as
the change: both commit, or neither does.

| Field | Content |
|---|---|
| event id | unique; the scheme is OPEN |
| at | the service timestamp |
| actor | the research id, or an explicit `bootstrap` or `operator` marker |
| action | for example `enroll`, `rotate`, `role_grant`, `role_revoke`, `role_renounce`, `restrict`, `unrestrict`, `revoke_self`, `suspend`, `reinstate`, `code_issue`, `code_cancel`, `bootstrap_issue`, `bootstrap_redeem` (names OPEN) |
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
  online. The details are OPEN.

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
- Not yet available to rely on: the version, review, decision and shared transaction interfaces (§1.3), replay
  storage (§9.4), recovery (§7), and the Gazette and Geroprotectors capabilities (DOMAIN).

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

`relay/public/_worker.js/canon.js` implements it. No identity operation hashes a canon-v1 document: codes, nonces
and tokens are not canon-v1 documents.

[POLICY] The refinements approved on 2026-12-06 are recorded in that README and tested in
`relay/test/canon.test.js`:

- **A1, bytes:** strict UTF-8 decoding; a byte order mark is refused; the input must match the canonical form byte
  for byte.
- **A2, JSON values only:** JavaScript values that are not JSON are refused; `toJSON` and getters are never called;
  nothing is silently dropped.
- **A3, depth:** containers nest at most 32 deep; anything deeper is refused with a `CanonError`.

[OPEN]

- **A4, identifier derivation:** the lineage, version and entity ids and their vectors, needed before the first
  endpoint that derives an id.
- **A5, hash field conventions:** which fields carry `sha256:`-prefixed canonical-content hashes and which carry bare
  hex hashes of raw files.
- **Python parity for A1–A3:** the Python prototype predates these refinements, so no parity is claimed.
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
| O1 | kind identifiers and how a kind is registered | names fixed with each domain module | BE, GZ | the storage-adapter or first domain proposal |
| O2 | storage names, code format, hash function, code ids, HTTP paths, request fields and error codes | — | ID, BE, CL | the storage-adapter and endpoint proposals |
| O3 | whether the bootstrap mode is fixed at issuance (a mode B code bound to a research id) or chosen at redemption; one bootstrap secret, or one per kind | bind at issuance; prefer mode B in the pilot | BE | the bootstrap proposal |
| O4 | who may cancel each type of code; how an issuer finds a code whose issuance response was lost | the issuer or any effective steward of the same kind; the operator for bootstrap codes; list outstanding codes by id, never by code | ID, BE | the identity endpoint proposal |
| O5 | whether enrollment redemption re-verifies the issuer's authority | yes | BE | the identity endpoint proposal |
| O6 | an enrollment request carrying an invalid or stale credential | refuse, leaving the code unspent | BE | the identity endpoint proposal |
| O7 | a role code for a role already held, or for a restricted or suspended redeemer | refuse without spending the code | ID | the identity endpoint proposal |
| O8 | who grants the executor role, and the executor endpoints | kind stewards, decided with the executor endpoints | none of the above (the executor endpoints only) | the executor proposal |
| O9 | which operations a restriction covers, the form of its reason, and its duration | every protected operation in the kind; a reason code, never free text; in force until lifted | ID | the identity endpoint proposal |
| O10 | the operator's mechanism for suspension and reinstatement, and the separately authorized and reviewed recovery procedure | a runbook reviewed on its own, never `ADMIN_KEY` | CL, PA | before production activation |
| O11 | the §9.4 replay mechanism: authentication, storage, eligibility conditions (including how restrictions in one kind interact with credential operations on a whole identity) and refusal codes | — | BE, CL | the focused enrollment and credential-response security review |
| O12 | the §9.5 lost responses for code issuance and for mode A bootstrap redemption (an explicit blocker for bootstrap redemption) | — | BE, ID | the focused enrollment and credential-response security review, with O3 and O4 |
| O13 | audit: the event id scheme, visibility of events that concern a whole identity, export and retention | — | ID (event ids; audit reads need the visibility policy), PA (export and retention) | before the first audited operation; visibility before any audit read |
| O14 | limits and quotas on code issuance and on failed redemptions | strict D1 counters for issuance; soft throttles for failures | PA | the identity endpoint proposal |
| O15 | the shared version, review, decision and transaction interfaces | — | SK, GZ | a focused review (§1.3) |
| O16 | canon-v1: A4, A5, Python parity, the Workers runtime | — | SK, GZ, PA | §13 |
| O17 | whether a project can exist in a kind that is not yet initialized | no | GZ | the first project-creation proposal |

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
