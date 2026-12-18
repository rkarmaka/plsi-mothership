// Artifact verification requests (contracts/COORD.md §4.12; 008F Phase A F8; 008F.3, decided 2026-12-17). No route uses
// it yet. A version that declares external artifacts gets one artifact_snapshot effect per reference when it is created
// (coord-subjects.js). requestVerification (artifact_verify) is the one path to retry or replace a verification without
// changing the immutable declaration: after a definite failure, a cancellation, an inapplicable claim or the
// invalidation of a snapshot, it writes a new effect for each reference of the version that has neither a current
// verification nor a live snapshot effect, in one outbox statement (coord-effects.js; migration 0010 registers it as a
// producer). It never rewrites a declared digest, size or locator, never reuses another version's verification, and a
// new snapshot means a new verification, which every review and acceptance must bind afresh (coord-eligibility.js).
// - Who (Phase A F8): an identity the kind's domain lets author in the project (coord-domains.js `author`), with no
//   grant named; or an identity acting under an effective steward grant covering the project, named exactly
//   (grant_id), recorded on the event.
// - Only the undecided head version (Phase A §4.2): an accepted, revised, rejected or superseded version gets no new
//   snapshot here. Renewed integrity evidence for an accepted version is a separate lifecycle, left to 008F.4.
// - A version created before 0010 with more than 25 references or another locator class is refused (artifact_limit,
//   locator_unsupported): it can never be verified, so never reviewed or accepted; its declaration is not rewritten.
// - The project's live authorized source is required, in the transaction (source_unassigned; 008F.3 final review,
//   coord-sources.js), and never a replay check. It authorizes no file: the executor checks each before reading it.
// One protected change (coord-op.js) in the kind's scope by a research credential: 5 statements. Exact state (§10.1):
// the version by immutable id, its state read in the transaction; a request with nothing to verify is no_change, so a
// repeated or stale request writes nothing. Replays: answered from the event while the runner's checks hold and the
// caller still may author in the project, or the named grant still gives it steward authority there.
import { answered, protectedChange } from './coord-op.js';
import { parseNonce } from './coord-codes.js';
import { exactly } from './coord-fields.js';
import { isId } from './coord-ids.js';
import { allowed, domainFor } from './coord-domains.js';
import { outbox } from './coord-effects.js';
import { driveFileSql } from './coord-locators.js';
import { HEAD, UNDECIDED, versionOf } from './coord-eligibility.js';
import { SOURCE_HELD, SOURCE_LIVE } from './coord-sources.js';
import { actorCheck } from './research-auth.js';

const KIND = /^[a-z][a-z0-9_]{0,31}$/;
const refusal = (error) => answered({ ok: false, outcome: 'refused', error });
const FIELDS = Object.freeze(['kind', 'project_id', 'version_id', 'grant_id', 'nonce']);
const FOUND = { error: 'project_not_found', sql: 'p.id IS NOT NULL' };

// The declared references of v, as a; their name and locator.
const DECLARED = 'FROM coord_version_content AS dc, json_each(dc.body, \'$.artifacts\') AS a '
  + 'WHERE dc.version_id = v.id';
const NAME = "json_extract(a.value, '$.name')";
// A reference needing an effect: no current verification and no live snapshot effect (coord-effects.js, before the
// outbox writes).
const NEEDED = `EXISTS (SELECT 1 ${DECLARED} AND NOT EXISTS (SELECT 1 FROM coord_artifact_verifications AS h `
  + `WHERE h.version_id = v.id AND h.artifact = ${NAME} AND h.invalidated_at IS NULL) AND NOT EXISTS (SELECT 1 `
  + `FROM coord_effects AS e WHERE e.type = 'artifact_snapshot' AND e.version_id = v.id AND e.artifact = ${NAME} `
  + "AND e.state IN ('pending', 'claimed', 'unknown', 'blocked')))";

// Requests verification of a version's unverified references again. domains: a registry (coord-domains.js). input:
// {kind, project_id, version_id, grant_id, nonce}, exactly; grant_id null (as an author) or a steward grant's id.
// Before any store call: bad_request, kind_unsupported. Then the runner's refusals, then, in order: with a grant,
// not_steward (also on a replay; also when there is no such project), project_not_found; without, project_not_found,
// not_permitted (the author menu; also on a replay); then version_not_found (unknown, or not of the project);
// already_decided; version_superseded; artifacts_none (the version declares none); artifact_limit; locator_unsupported;
// no_change (each reference has a current verification or a live snapshot effect); source_unassigned (the project has
// no live source); id_collision. External on success: {ok, replay, kind, project_id, version_id}.
export async function requestVerification(binding, domains, cred, input) {
  if (!exactly(input, FIELDS) || typeof input.kind !== 'string' || !KIND.test(input.kind)
    || !isId('p', input.project_id) || !isId('v', input.version_id)
    || !(input.grant_id === null || isId('g', input.grant_id)) || parseNonce(input.nonce) === null) {
    return refusal('bad_request');
  }
  const domain = domainFor(domains, input.kind);
  if (!domain) return refusal('kind_unsupported');
  const { kind, project_id: projectId, version_id: versionId, grant_id: grantId, nonce } = input;
  const steward = grantId !== null;
  const box = outbox(['artifact_snapshot']);
  const result = await protectedChange(binding, {
    action: 'artifact_verify', by: actorCheck(cred, { scope: 'kind', kind }), nonce,
    params: { project_id: projectId, version_id: versionId, ...(steward ? { grant_id: grantId } : {}) },
    values: { project_id: projectId, version_id: versionId, ...(steward ? { grant_id: grantId } : {}),
      ...box.values },
    from: ['LEFT JOIN coord_projects AS p ON p.id = @project_id AND p.kind = @scope_kind', versionOf('@version_id'),
      ...(steward ? ['LEFT JOIN coord_project_authority AS a ON a.grant_id = @grant_id AND a.rid = @actor_rid '
        + "AND a.project_id = @project_id AND a.kind = @scope_kind AND a.role = 'steward'"] : [])],
    event: { project_id: 'p.id', version_id: 'v.id', ...(steward ? { grant_id: 'a.grant_id', role: 'a.role' } : {}) },
    checks: [...(steward ? [{ error: 'not_steward', sql: 'a.grant_id IS NOT NULL', replay: true }, FOUND]
      : [FOUND, { error: 'not_permitted', sql: allowed(domain, 'author'), replay: true }]),
    { error: 'version_not_found', sql: 'v.id IS NOT NULL' },
    { error: 'already_decided', sql: UNDECIDED },
    { error: 'version_superseded', sql: HEAD },
    { error: 'artifacts_none', sql: 'v.artifacts > 0' },
    { error: 'artifact_limit', sql: 'v.artifacts <= 25' },
    { error: 'locator_unsupported', sql: `NOT EXISTS (SELECT 1 ${DECLARED} AND NOT ${driveFileSql('a.value')})` },
    { error: 'no_change', sql: NEEDED }, SOURCE_LIVE, ...box.checks],
    effects: [box.effect],
    post: [SOURCE_HELD, ...box.post],
  });
  return answered(result, result.ok ? { replay: result.outcome === 'replayed', kind: result.event.kind,
    project_id: result.event.project_id, version_id: result.event.version_id } : {});
}
