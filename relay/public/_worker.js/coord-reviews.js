// Independent scientific reviews (contracts/COORD.md §4.8, §10.1; 008E.3; 008E Phase A D-E10). No route uses it yet.
// Internal records only: a review is a recommendation on one exact version, not a decision, a text workflow or a
// message to anyone.
// - reviewVersion: a reviewer's first assessment of a version. supersedeReview: a new assessment replacing the
//   reviewer's current one, named by its exact id. withdrawReview: the reviewer retracts its current assessment, named
//   by its exact id; that ends its reviewing of the version for good (decided 2026-12-16). Nothing is updated or
//   deleted: each is a new record of migration 0008's coord_reviews, and the chain keeps every earlier assessment.
// - Only the undecided head version of a subject is reviewed (Phase A): no review record after a later version or a
//   decision exists.
// - A recommendation is 'ok', 'revise' or 'reject'. Only 'ok' can support an acceptance, and none of them decides
//   anything (coord-decisions.js); a negative review vetoes nothing (decided 2026-12-16).
// - Authority. The reviewer names the exact grant it reviews under (grant_id): an effective reviewer or steward grant
//   of its own, of the project's kind or of the project itself (coord_project_authority). The grant is recorded on the
//   review, which counts towards a decision only while that grant stays effective (coord-eligibility.js). Membership,
//   ownership, authorship and a role elsewhere confer nothing.
// - Independence (coord-eligibility.js): never the project's owner or a contributor of any version of the subject, nor
//   an identity the domain's conflicts exclude (live or former members), checked at each review and supersession and
//   again at the decision. One identity has one chain per version, so its several grants make one reviewer.
// - The request echoes the version's digest (Phase A §8.1), compared inside the transaction: digest_mismatch.
// - Artifacts (008F.3, F8; decided 2026-12-17). A review or supersession names `artifacts`: the exact verification ids
//   it assessed, strictly ascending; [] for a version declaring none. Of a version that declares artifacts it is
//   refused until every reference has a current verification (artifacts_unverified), and the list must be exactly
//   the current set (state_changed), so a reviewer never silently assesses another snapshot than the one recorded.
//   Its own event writes one binding row per id before the record, which seals them (migration 0010). When a bound
//   verification is later invalidated and replaced, the record stays as history and stops qualifying
//   (coord-eligibility.js) until its reviewer supersedes it with the new set: a reaffirmation, needed even when the
//   replacement snapshot has the same digest. A supersession with the same recommendation and grant but another
//   artifact set is not no_change. Artifact-free versions are reviewed exactly as before (5 statements).
// - Capacity (decided 2026-12-16): a version has at most COORD.limits.reviews (25) current reviews, of any
//   recommendation; a first review beyond them is review_limit, checked inside the transaction, and migration 0008
//   refuses it too. A supersession replaces a current review and a withdrawal ends one, so neither is limited, and a
//   withdrawal frees its place. Every qualifying review is a current one, so an acceptance, which names them all, always
//   fits its evidence list (coord-decisions.js).
// Exact state (§10.1). A first review is refused once the caller has any record on the version (review_exists); a
// supersession or withdrawal names the caller's current review by immutable id and is review_not_found when that is no
// longer current (superseded or withdrawn), so a stale request never replaces or retracts a newer assessment. A
// supersession identical to the current review (same recommendation and grant) is no_change.
// Each operation is one protected change (coord-op.js) in the kind's scope: the runner checks the exact schema, the
// registered kind and the caller's current credential, active and unrestricted there; the kind's domain must be
// registered. Statements: 5 each (one effect); 7 for a review or supersession binding artifacts.
// Replays (§10.1): the identical request after a commit is answered from its event, naming its own record, while the
// runner's checks hold and, for a review or supersession, the grant it names still gives the caller reviewer or steward
// authority over the project. The version's state, the caller's earlier records and its independence were consumed by
// the change and are never replay checks. A replay writes nothing.
import { COORD } from './config.js';
import { CURRENT, answered, protectedChange } from './coord-op.js';
import { parseNonce } from './coord-codes.js';
import { exactly } from './coord-fields.js';
import { idList, isId, newId } from './coord-ids.js';
import { domainFor } from './coord-domains.js';
import { HEAD, UNDECIDED, VERIFIED, currentVerifications, independent, sameSet, versionOf }
  from './coord-eligibility.js';
import { actorCheck } from './research-auth.js';

const KIND = /^[a-z][a-z0-9_]{0,31}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const VERDICTS = Object.freeze(['ok', 'revise', 'reject']);
const refusal = (error) => answered({ ok: false, outcome: 'refused', error });

// Each request's fields, all required (§10.1).
const FIELDS = Object.freeze({
  review: Object.freeze(['kind', 'project_id', 'version_id', 'digest', 'verdict', 'grant_id', 'artifacts', 'nonce']),
  supersede: Object.freeze(['kind', 'project_id', 'review_id', 'digest', 'verdict', 'grant_id', 'artifacts', 'nonce']),
  withdraw: Object.freeze(['kind', 'project_id', 'review_id', 'nonce']),
});
const assessed = (i) => typeof i.digest === 'string' && DIGEST.test(i.digest) && VERDICTS.includes(i.verdict)
  && isId('g', i.grant_id) && idList(i.artifacts, 'h', COORD.limits.artifacts) !== null;

// The request's form, then the kind's domain: [refusal] or [null, domain]. Nothing is sent before this holds.
function begun(domains, input, names, valid) {
  if (!exactly(input, names)) return [refusal('bad_request')];
  if (typeof input.kind !== 'string' || !KIND.test(input.kind) || !isId('p', input.project_id)
    || parseNonce(input.nonce) === null || !valid(input)) return [refusal('bad_request')];
  const domain = domainFor(domains, input.kind);
  return domain ? [null, domain] : [refusal('kind_unsupported')];
}

// The project, of the scope's kind; the grant the caller names, as its reviewer or steward authority over the named
// project of the scope's kind (one row at most: a kind grant has one row per project of its kind, a project grant one).
// The authority is checked first, so a caller without it learns nothing about projects (as 008E.1b's not_steward).
const PROJECT = 'LEFT JOIN coord_projects AS p ON p.id = @project_id AND p.kind = @scope_kind';
const FOUND = { error: 'project_not_found', sql: 'p.id IS NOT NULL' };
const AUTHORITY = 'LEFT JOIN coord_project_authority AS a ON a.grant_id = @grant_id AND a.rid = @actor_rid '
  + "AND a.project_id = @project_id AND a.kind = @scope_kind AND a.role IN ('reviewer', 'steward')";
const REVIEWER = { error: 'not_reviewer', sql: 'a.grant_id IS NOT NULL', replay: true };
// The caller's record @prior_id (named; the runner's diagnosis already uses `prior`) and its version, of a subject of
// the project; it must be a review (not a withdrawal) that nothing follows yet.
const PRIOR = 'LEFT JOIN coord_reviews AS named ON named.id = @prior_id AND named.reviewer = @actor_rid';
const CURRENT_PRIOR = { error: 'review_not_found', sql: 'named.id IS NOT NULL AND v.id IS NOT NULL '
  + 'AND named.verdict IS NOT NULL AND NOT EXISTS (SELECT 1 FROM coord_reviews AS nx WHERE nx.supersedes = named.id)' };
const OPEN = [{ error: 'already_decided', sql: UNDECIDED }, { error: 'version_superseded', sql: HEAD }];
const COLLISION = { error: 'id_collision', sql: 'NOT EXISTS (SELECT 1 FROM coord_reviews WHERE id = @review_id)' };
// (008F.3) Every declared reference has its current verification, and the named list is exactly that set.
const MATERIAL = [{ error: 'artifacts_unverified', sql: VERIFIED },
  { error: 'state_changed', sql: sameSet('@artifacts', currentVerifications('v.id')) }];
// The verifications the record binds, from this attempt's event, before the record (none for an empty list); and,
// before commit, exactly the named ones.
const bindsRows = (list) => (list.length ? [{ rows: list.length, sql: 'INSERT INTO coord_review_artifacts '
  + `(review_event, verification_id) SELECT ev.id, j.value FROM json_each(@artifacts) AS j, ${CURRENT}` }] : []);
const BOUND = [`(SELECT count(*) FROM coord_review_artifacts AS ra, ${CURRENT} AND ra.review_event = ev.id) `
  + '= (SELECT count(*) FROM json_each(@artifacts))', 'NOT EXISTS (SELECT 1 FROM json_each(@artifacts) AS j '
  + `WHERE NOT EXISTS (SELECT 1 FROM coord_review_artifacts AS ra, ${CURRENT} AND ra.review_event = ev.id `
  + 'AND ra.verification_id = j.value))'];
// The request's fingerprint and bound values for its list: nothing for an empty list, so an artifact-free review's
// fingerprint is as before.
const listed = (list) => (list.length ? { artifacts: JSON.stringify(list) } : {});

// The record, from this attempt's event: a review or supersession with the request's recommendation, a withdrawal
// with none; supersedes as each operation gives it.
const record = (verdict, supersedes) => ({ rows: 1, sql: 'INSERT INTO coord_reviews (id, version_id, reviewer, '
  + 'verdict, grant_id, role, supersedes, created_at, create_event) SELECT ev.review_id, ev.version_id, ev.actor, '
  + `${verdict}, ev.grant_id, ev.role, ${supersedes}, ev.at, ev.id FROM ${CURRENT}` });
// Before commit: this event's record is the caller's, of the version, with the recommendation, grant and predecessor
// given, at the event's time. A supersession or withdrawal is of its predecessor's version.
const PRIOR_VERSION = '(SELECT pv.version_id FROM coord_reviews AS pv WHERE pv.id = @prior_id)';
const written = (version, verdict, grant, supersedes) => 'EXISTS (SELECT 1 FROM coord_reviews AS r '
  + 'JOIN coord_events AS ev ON r.create_event = ev.id WHERE ev.key = @key AND ev.attempt = @attempt '
  + `AND r.id = @review_id AND r.version_id = ${version} AND r.reviewer = @actor_rid AND r.verdict IS ${verdict} `
  + `AND r.grant_id IS ${grant} AND r.role IS ev.role AND r.supersedes IS ${supersedes} AND r.created_at = ev.at)`;

const done = (result) => answered(result, result.ok ? { replay: result.outcome === 'replayed',
  kind: result.event.kind, project_id: result.event.project_id, version_id: result.event.version_id,
  review_id: result.event.review_id } : {});

// A first review of a version. input: {kind, project_id, version_id, digest, verdict, grant_id, artifacts, nonce},
// exactly. Before any store call: bad_request (form, a malformed field, a recommendation other than ok, revise, reject,
// an artifact list that is not ascending distinct verification ids, at most COORD.limits.artifacts), then
// kind_unsupported. Then the runner's refusals, then, in order: not_reviewer (the grant is not the caller's effective
// reviewer or steward grant over the project, also when there is no such project; also on a replay);
// project_not_found; version_not_found (unknown, or not of the project); not_independent; already_decided;
// version_superseded; digest_mismatch; artifacts_unverified; state_changed (the list is not the current verification
// set); review_exists (the caller already has a record on the version: supersede it or, once withdrawn, nothing);
// review_limit (the version has COORD.limits.reviews current reviews); id_collision.
// External on success: {ok, replay, kind, project_id, version_id, review_id}.
export async function reviewVersion(binding, domains, cred, input) {
  const [stop, domain] = begun(domains, input, FIELDS.review, (i) => isId('v', i.version_id) && assessed(i));
  if (stop) return stop;
  const { kind, project_id: projectId, version_id: versionId, digest, verdict, grant_id: grantId, nonce } = input;
  const list = idList(input.artifacts, 'h', COORD.limits.artifacts);
  const result = await protectedChange(binding, {
    action: 'review', by: actorCheck(cred, { scope: 'kind', kind }), nonce,
    params: { project_id: projectId, version_id: versionId, digest, verdict, grant_id: grantId, ...listed(list) },
    values: { project_id: projectId, version_id: versionId, digest, verdict, grant_id: grantId,
      review_id: newId('w'), capacity: COORD.limits.reviews, artifacts: JSON.stringify(list) },
    from: [PROJECT, AUTHORITY, versionOf('@version_id')],
    event: { project_id: 'p.id', version_id: 'v.id', review_id: '@review_id', digest: 'v.digest',
      grant_id: 'a.grant_id', role: 'a.role' },
    checks: [REVIEWER, FOUND, { error: 'version_not_found', sql: 'v.id IS NOT NULL' },
      { error: 'not_independent', sql: independent(domain, '@actor_rid') }, ...OPEN,
      { error: 'digest_mismatch', sql: 'v.digest = @digest' }, ...MATERIAL,
      { error: 'review_exists', sql: 'NOT EXISTS (SELECT 1 FROM coord_reviews AS mine WHERE mine.version_id = v.id '
        + 'AND mine.reviewer = @actor_rid)' },
      { error: 'review_limit', sql: '(SELECT count(*) FROM coord_current_reviews AS cr WHERE cr.version_id = v.id) '
        + '< @capacity' },
      COLLISION],
    effects: [...bindsRows(list), record('@verdict', 'NULL')],
    post: [written('@version_id', '@verdict', '@grant_id', 'NULL'), ...BOUND],
  });
  return done(result);
}

// A new assessment replacing the caller's current review. input: {kind, project_id, review_id, digest, verdict,
// grant_id, artifacts, nonce}, exactly; review_id names the current review it replaces, and the new record gets its own
// id. Refusals before any store call as for reviewVersion. Then the runner's refusals, then, in order: not_reviewer
// (also on a replay); project_not_found; review_not_found (unknown, another's, of another project, a withdrawal, or no
// longer current); not_independent; already_decided; version_superseded; digest_mismatch; artifacts_unverified;
// state_changed; no_change (the same recommendation under the same grant, binding the same verifications);
// id_collision. External on success: {ok, replay, kind, project_id, version_id, review_id} with the new record's id.
export async function supersedeReview(binding, domains, cred, input) {
  const [stop, domain] = begun(domains, input, FIELDS.supersede, (i) => isId('w', i.review_id) && assessed(i));
  if (stop) return stop;
  const { kind, project_id: projectId, review_id: priorId, digest, verdict, grant_id: grantId, nonce } = input;
  const list = idList(input.artifacts, 'h', COORD.limits.artifacts);
  const result = await protectedChange(binding, {
    action: 'review_supersede', by: actorCheck(cred, { scope: 'kind', kind }), nonce,
    params: { project_id: projectId, review_id: priorId, digest, verdict, grant_id: grantId, ...listed(list) },
    values: { project_id: projectId, prior_id: priorId, digest, verdict, grant_id: grantId, review_id: newId('w'),
      artifacts: JSON.stringify(list) },
    from: [PROJECT, AUTHORITY, PRIOR, versionOf('named.version_id')],
    event: { project_id: 'p.id', version_id: 'v.id', review_id: '@review_id', digest: 'v.digest',
      grant_id: 'a.grant_id', role: 'a.role' },
    checks: [REVIEWER, FOUND, CURRENT_PRIOR, { error: 'not_independent', sql: independent(domain, '@actor_rid') },
      ...OPEN, { error: 'digest_mismatch', sql: 'v.digest = @digest' }, ...MATERIAL,
      { error: 'no_change', sql: 'NOT (named.verdict = @verdict AND named.grant_id = @grant_id AND '
        + `${sameSet('@artifacts', 'SELECT nb.verification_id AS id FROM coord_review_artifacts AS nb '
          + 'WHERE nb.review_event = named.create_event')})` }, COLLISION],
    effects: [...bindsRows(list), record('@verdict', '@prior_id')],
    post: [written(PRIOR_VERSION, '@verdict', '@grant_id', '@prior_id'), ...BOUND],
  });
  return done(result);
}

// Retracts the caller's current review, for good on that version. input: {kind, project_id, review_id, nonce},
// exactly; review_id names the current review. No grant is needed: a reviewer may always retract its own assessment
// while the version is open. Before any store call: bad_request, kind_unsupported. Then the runner's refusals, then,
// in order: project_not_found; review_not_found; already_decided; version_superseded; id_collision. External on
// success: {ok, replay, kind, project_id, version_id, review_id} with the withdrawal record's id.
export async function withdrawReview(binding, domains, cred, input) {
  const [stop] = begun(domains, input, FIELDS.withdraw, (i) => isId('w', i.review_id));
  if (stop) return stop;
  const { kind, project_id: projectId, review_id: priorId, nonce } = input;
  const result = await protectedChange(binding, {
    action: 'review_withdraw', by: actorCheck(cred, { scope: 'kind', kind }), nonce,
    params: { project_id: projectId, review_id: priorId },
    values: { project_id: projectId, prior_id: priorId, review_id: newId('w') },
    from: [PROJECT, PRIOR, versionOf('named.version_id')],
    event: { project_id: 'p.id', version_id: 'v.id', review_id: '@review_id' },
    checks: [FOUND, CURRENT_PRIOR, ...OPEN, COLLISION],
    effects: [record('NULL', '@prior_id')],
    post: [written(PRIOR_VERSION, 'NULL', 'NULL', '@prior_id')],
  });
  return done(result);
}
