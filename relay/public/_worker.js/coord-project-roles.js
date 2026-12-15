// Project-scoped scientific authority (contracts/COORD.md §4.2 to §4.6, §8, §10.1; 008E.1b; D-E3). No route uses it
// yet. A project role is a steward or reviewer role in one project of a kind, recorded as a project grant
// (coord_project_roles, migration 0006), never as a kind grant: it confers no authority in the kind or in another
// project, never counts as a kind steward, and no kind operation (coord-issue.js, coord-roles.js) reads or ends it.
// - Only an effective steward of the project's kind issues a project role code (issueProjectRoleCode), cancels one
//   (cancelProjectRoleCode) and revokes a project grant (revokeProjectRole). A project steward or reviewer, the
//   project's owner and its members have no such authority: ownership and membership confer no scientific role, and a
//   project steward never appoints another steward, raises its own authority or grants a kind role (COORD §4.3).
// - A project role code is a role code bound to one existing identity, one role and one project of the kind, for 72
//   hours (coord_codes with project_id set). Only that identity redeems it, with its own current credential, naming the
//   project and the role it accepts (redeemProjectRoleCode): one change writes the event, the grant, then closes the
//   code, the order 0006's rules require. A kind code never redeems here and a project code never redeems as a kind
//   grant (coord-roles.js), each refused by the operation, its post-condition and 0006's rules.
// - A holder renounces its own project grant (renounceProjectRole). Neither renunciation nor revocation has a
//   last-steward guard: a project's kind stewards keep authority over it (COORD §5).
// - No membership is needed for a project role, and none is conferred: an external reviewer needs no membership, and
//   ending a membership ends no grant and invalidates no code. Whether a holder is independent enough to review a given
//   version is decided at review and decision (008E.3), never here: leaving a project is no evidence of independence.
// Codes follow the kind role-code policy (COORD §4.5, §8): their text is drawn once and returned only by the change
// that stored its digest; one outstanding per (identity, role, project), expired or voided or not, until cancelled
// (rolePerTarget); the issuing grant's quota counts kind and project role codes together (rolePerGrant); a code redeems
// only while its issuing kind steward grant is still effective; a void is permanent (coord-voids.js: a restriction in
// the kind, suspension or permanent revocation of the issuer or of the bound identity); a code issued through a grant
// that ended stays dead after its issuer is appointed again. A rotation and a membership change invalidate nothing.
// Exact targeting and expected state (§10.1). Revocation and renunciation name the exact grant by its immutable id,
// cancellation the exact code, redemption its code (by digest); re-appointment is a new grant with a new id. An
// issuance names the project-role revision of (project, identity, role) it was built against (`rev`: every project role
// code issued and closed, and every project grant made and ended, for that identity, role and project; it only rises
// and is not a time), so an unresolved issuance never applies after an intervening issuance, cancellation, redemption
// or revocation. Each is in the fingerprint and compared inside the transaction.
// Each operation is one protected change (coord-op.js) in the kind's scope: the runner checks the exact schema, the
// registered kind and the caller's current credential, active and unrestricted there, and the kind's static domain
// must be registered (coord-domains.js), or the request is kind_unsupported before anything is sent. Statements: 5
// each, 7 for a redemption (two effects).
// Replays (§10.1): the identical request after a commit is answered from its event, naming its own code or grant,
// while the runner's checks hold and, for an issuance, a cancellation or a revocation, the caller is still an
// effective steward of the kind. The expected revision, the code and the grant a change consumed are never replay
// checks. A replay creates, grants and ends nothing, and an issuance replay never returns the code.
import { COORD } from './config.js';
import { CURRENT, answered, protectedChange } from './coord-op.js';
import { codeDigest, parseCode, parseNonce } from './coord-codes.js';
import { exactly } from './coord-fields.js';
import { isId, newId } from './coord-ids.js';
import { grantEffective } from './coord-authority.js';
import { domainFor } from './coord-domains.js';
import { IS_STEWARD, STEWARD, TARGET, TARGET_ELIGIBLE, issue } from './coord-issue.js';
import { notVoided } from './coord-voids.js';
import { actorCheck } from './research-auth.js';

const KIND = /^[a-z][a-z0-9_]{0,31}$/;
// The project roles. No executor role in a project (COORD §4.2; O8).
const ROLES = Object.freeze(['steward', 'reviewer']);
const revision = (n) => Number.isSafeInteger(n) && n >= 0; // §10.1: a safe non-negative integer
const refusal = (error) => answered({ ok: false, outcome: 'refused', error });

// Each request's fields, all required (§10.1).
const FIELDS = Object.freeze({
  issue: Object.freeze(['kind', 'project_id', 'rid', 'role', 'rev', 'nonce']),
  cancel: Object.freeze(['kind', 'project_id', 'code_id', 'nonce']),
  redeem: Object.freeze(['kind', 'project_id', 'role', 'code', 'nonce']),
  revoke: Object.freeze(['kind', 'project_id', 'rid', 'role', 'grant_id', 'nonce']),
  renounce: Object.freeze(['kind', 'project_id', 'role', 'grant_id', 'nonce']),
});

// The request's form, its role, then the kind's domain: a refusal, or null. Nothing is sent before this holds.
function stopped(domains, input, names, valid) {
  if (!exactly(input, names)) return refusal('bad_request');
  if (typeof input.kind !== 'string' || !KIND.test(input.kind) || !isId('p', input.project_id)
    || parseNonce(input.nonce) === null || !valid(input)) return refusal('bad_request');
  if (names.includes('role') && !ROLES.includes(input.role)) return refusal('role_unsupported');
  return domainFor(domains, input.kind) ? null : refusal('kind_unsupported');
}

// The external answer: on success, replay, the kind and project, and the fields the operation takes from the event.
const scoped = (ev) => ({ kind: ev.kind, project_id: ev.project_id });
const done = (result, fields) => answered(result,
  result.ok ? { replay: result.outcome === 'replayed', ...scoped(result.event), ...fields(result.event) } : {});

// The project, of the scope's kind (ids are unique: at most one row). A project of another kind is not found.
const PROJECT = 'LEFT JOIN coord_projects AS p ON p.id = @project_id AND p.kind = @scope_kind';

// The project-role revision of (project, rid, role): see the header.
const REVISION = '((SELECT count(*) + count(closed_at) FROM coord_codes '
  + "WHERE type = 'role' AND project_id = @project_id AND rid = @rid AND role = @role) "
  + '+ (SELECT count(*) + count(ended_at) FROM coord_project_roles '
  + 'WHERE project_id = @project_id AND rid = @rid AND role = @role))';
const outstanding = (where) => `(SELECT count(*) FROM coord_codes WHERE ${where} AND state = 'outstanding')`;

// An effective steward of the project's kind issues a project role code through their steward grant, bound to one
// existing identity (rid), one role and the project, for 72 hours. input: {kind, project_id, rid, role, rev, nonce},
// exactly. Before any store call: bad_request (form, a malformed field, a negative or unsafe rev), role_unsupported
// (anything but steward and reviewer), kind_unsupported (no domain). After the runner's refusals, in order: not_steward
// (also on a replay); project_not_found (unknown, or of another kind); target_self; target_ineligible (unknown, not
// active, or restricted in the kind); state_changed (rev); role_held (a live project grant of the role in the project);
// code_outstanding (a project role code for the same identity, role and project is outstanding, from any issuer,
// expired or voided or not; a kind role code does not count); code_quota (rolePerGrant outstanding role codes, kind and
// project, through this grant); id_collision. External on success: {ok, replay, kind, project_id, code_id} and, the
// first time only, code and expires_at.
export async function issueProjectRoleCode(binding, domains, cred, input) {
  const stop = stopped(domains, input, FIELDS.issue, (i) => isId('r', i.rid) && revision(i.rev));
  if (stop) return stop;
  const { kind, project_id: projectId, rid, role, rev, nonce } = input;
  return issue(binding, {
    action: 'project_code_issue', by: actorCheck(cred, { scope: 'kind', kind }), type: 'role', nonce,
    params: { project_id: projectId, rid, role, rev },
    values: { project_id: projectId, rid, role, rev, quota: COORD.quota.rolePerGrant,
      per_target: COORD.quota.rolePerTarget },
    from: [STEWARD, PROJECT, TARGET],
    event: { subject: 'target.rid', role: '@role', grant_id: 'issuer.grant_id', project_id: 'p.id' },
    checks: [IS_STEWARD,
      { error: 'project_not_found', sql: 'p.id IS NOT NULL' },
      { error: 'target_self', sql: '@rid IS NOT @actor_rid' },
      TARGET_ELIGIBLE,
      { error: 'state_changed', sql: `${REVISION} = @rev` },
      { error: 'role_held', sql: 'NOT EXISTS (SELECT 1 FROM coord_project_roles WHERE rid = @rid AND role = @role '
        + 'AND project_id = @project_id AND ended_at IS NULL)' },
      { error: 'code_outstanding', sql: `${outstanding("type = 'role' AND rid = @rid AND role = @role "
        + 'AND project_id = @project_id')} < @per_target` },
      { error: 'code_quota', sql: `${outstanding("issuer_grant = issuer.grant_id AND type = 'role'")} < @quota` }],
    // Before commit: the stored code is bound to the requested identity, role and project of the kind, through the
    // caller's effective kind steward grant; the revision moved on by exactly one.
    post: ['EXISTS (SELECT 1 FROM coord_codes AS c JOIN coord_events AS ev ON c.issue_event = ev.id '
      + 'JOIN coord_effective_roles AS steward ON steward.grant_id = c.issuer_grant '
      + 'JOIN coord_projects AS p ON p.id = c.project_id '
      + 'WHERE ev.key = @key AND ev.attempt = @attempt AND c.rid = @rid AND c.role = @role AND c.kind = @scope_kind '
      + 'AND c.project_id = @project_id AND p.kind = @scope_kind AND c.rid IS NOT @actor_rid '
      + "AND steward.rid = @actor_rid AND steward.role = 'steward' AND steward.kind = @scope_kind)",
    `${REVISION} = @rev + 1`],
    fields: scoped,
  });
}

// An effective steward of the project's kind cancels an outstanding project role code of the project, expired or
// voided or not, from any issuer. input: {kind, project_id, code_id, nonce}, exactly. Refusals after the runner's, in
// order: not_steward (also on a replay); code_not_found (unknown, a kind code, or a code of another project or kind);
// code_closed (redeemed or cancelled). External on success: {ok, replay, kind, project_id, code_id}.
export async function cancelProjectRoleCode(binding, domains, cred, input) {
  const stop = stopped(domains, input, FIELDS.cancel, (i) => isId('c', i.code_id));
  if (stop) return stop;
  const { kind, project_id: projectId, code_id: codeId, nonce } = input;
  const result = await protectedChange(binding, {
    action: 'project_code_cancel', by: actorCheck(cred, { scope: 'kind', kind }), nonce,
    params: { project_id: projectId, code_id: codeId }, values: { project_id: projectId, code_id: codeId },
    from: [STEWARD, "LEFT JOIN coord_codes AS c ON c.id = @code_id AND c.type = 'role' AND c.kind = @scope_kind "
      + 'AND c.project_id = @project_id'],
    event: { code_id: 'c.id', project_id: 'c.project_id' },
    checks: [IS_STEWARD, { error: 'code_not_found', sql: 'c.id IS NOT NULL' },
      { error: 'code_closed', sql: "c.state = 'outstanding'" }],
    effects: [{ rows: 1, sql: "UPDATE coord_codes SET state = 'cancelled', closed_at = ev.at, close_event = ev.id "
      + `FROM ${CURRENT} AND coord_codes.id = ev.code_id AND coord_codes.state = 'outstanding'` }],
    post: ['EXISTS (SELECT 1 FROM coord_codes AS c JOIN coord_events AS ev ON c.close_event = ev.id '
      + 'WHERE ev.key = @key AND ev.attempt = @attempt AND c.id = ev.code_id AND c.id = @code_id '
      + "AND c.project_id = @project_id AND c.kind = @scope_kind AND c.state = 'cancelled')"],
  });
  return done(result, (ev) => ({ code_id: ev.code_id }));
}

// The project role code of the project, joined by its digest (unique): a kind code or a code of another project or kind
// is never found.
const CODE = "LEFT JOIN coord_codes AS c ON c.digest = @digest AND c.type = 'role' AND c.kind = @scope_kind "
  + 'AND c.project_id = @project_id';
// The code redeems for the caller as the role it accepts: bound to it, of that role, outstanding, before its expiry,
// never voided, and issued through a kind steward grant still effective. Every failure is one refusal, code_invalid.
const CODE_LIVE = "c.id IS NOT NULL AND c.rid = @actor_rid AND c.role = @role AND c.state = 'outstanding' "
  + `AND c.expires_at > clock.now AND ${notVoided('c.id')} AND ${grantEffective('c.issuer_grant', 'steward')}`;
const REDEEM = Object.freeze([
  { rows: 1, sql: 'INSERT INTO coord_project_roles (id, rid, role, project_id, kind, code_id, granted_at, grant_event) '
    + `SELECT ev.grant_id, ev.subject, ev.role, ev.project_id, ev.kind, ev.code_id, ev.at, ev.id FROM ${CURRENT}` },
  { rows: 1, sql: "UPDATE coord_codes SET state = 'redeemed', closed_at = ev.at, close_event = ev.id "
    + `FROM ${CURRENT} AND coord_codes.id = ev.code_id AND coord_codes.state = 'outstanding'` },
]);
// Before commit: this event's grant is the caller's live grant of the role in the project, from the presented code, and
// counts as effective project authority; this event closed that code, a project code of the project, as redeemed; and
// no kind grant came from it.
const REDEEMED = Object.freeze([
  'EXISTS (SELECT 1 FROM coord_events AS ev '
    + 'JOIN coord_project_roles AS g ON g.id = ev.grant_id AND g.grant_event = ev.id AND g.code_id = ev.code_id '
    + 'JOIN coord_codes AS c ON c.id = ev.code_id AND c.close_event = ev.id '
    + 'JOIN coord_effective_project_roles AS r ON r.grant_id = g.id '
    + 'WHERE ev.key = @key AND ev.attempt = @attempt AND ev.kind = @scope_kind AND ev.subject = @actor_rid '
    + 'AND g.rid = @actor_rid AND g.kind = @scope_kind AND g.project_id = @project_id AND g.role = @role '
    + "AND g.ended_at IS NULL AND c.state = 'redeemed' AND c.type = 'role' AND c.digest = @digest "
    + 'AND c.rid = @actor_rid AND c.role = @role AND c.project_id = @project_id)',
  'NOT EXISTS (SELECT 1 FROM coord_roles AS k JOIN coord_events AS ev ON k.code_id = ev.code_id '
    + 'WHERE ev.key = @key AND ev.attempt = @attempt)',
]);

// The bound identity redeems a project role code and receives the role in the project. input: {kind, project_id, role,
// code, nonce}, exactly; role: the role the caller accepts. Before any store call: bad_request, role_unsupported,
// kind_unsupported, then code_invalid for a malformed code or one of another type. Refusals after the runner's (an
// outdated, suspended, revoked or restricted caller is refused there, and the code stays outstanding), in order:
// code_invalid (unknown, a kind code, of another project or kind, bound to another identity, of another role, closed,
// expired, void, or its issuing grant no longer effective); role_held (the caller already holds the role in the
// project; the code stays outstanding); id_collision (the drawn id is already a kind or a project grant's). External on
// success:
// {ok, replay, kind, project_id, role, grant_id}, the grant this redemption created.
export async function redeemProjectRoleCode(binding, domains, cred, input) {
  const stop = stopped(domains, input, FIELDS.redeem, () => true);
  if (stop) return stop;
  const { kind, project_id: projectId, role, code, nonce } = input;
  const by = actorCheck(cred, { scope: 'kind', kind });
  if (parseCode(code) !== 'role') return refusal('code_invalid');
  let digest;
  try { digest = await codeDigest(code); } catch { return answered({ ok: false, outcome: 'unavailable' }); }
  const result = await protectedChange(binding, {
    action: 'project_role_grant', by, nonce, params: { project_id: projectId, role, code_digest: digest },
    values: { project_id: projectId, role, digest, grant_id: newId('g') },
    from: [CODE],
    event: { subject: '@actor_rid', role: 'c.role', code_id: 'c.id', grant_id: '@grant_id',
      project_id: 'c.project_id' },
    checks: [
      { error: 'code_invalid', sql: CODE_LIVE },
      { error: 'role_held', sql: 'NOT EXISTS (SELECT 1 FROM coord_project_roles '
        + 'WHERE rid = @actor_rid AND role = c.role AND project_id = @project_id AND ended_at IS NULL)' },
      { error: 'id_collision', sql: 'NOT EXISTS (SELECT 1 FROM coord_project_roles WHERE id = @grant_id) '
        + 'AND NOT EXISTS (SELECT 1 FROM coord_roles WHERE id = @grant_id)' },
    ],
    effects: REDEEM, post: REDEEMED,
  });
  return done(result, (ev) => ({ role: ev.role, grant_id: ev.grant_id }));
}

// Ending the project grant @grant_id: from ends with `held`, the LEFT JOIN that finds that exact grant (at most one
// row: ids are unique) while it may still end; grant_not_found unless it is the holder's grant of @role in the project
// and kind. No other grant is ever looked up, and the event records @grant_id, so the effect can end no other grant.
async function end(binding, { action, by, nonce, holder, params, values, from, checks = [], fields }) {
  const result = await protectedChange(binding, {
    action, by, nonce, params, values, from,
    event: { subject: holder, role: '@role', grant_id: '@grant_id', project_id: 'held.project_id' },
    checks: [...checks, { error: 'grant_not_found', sql: `held.rid = ${holder} AND held.role = @role `
      + 'AND held.project_id = @project_id AND held.kind = @scope_kind' }],
    effects: [{ rows: 1, sql: 'UPDATE coord_project_roles SET ended_at = ev.at, end_event = ev.id '
      + `FROM ${CURRENT} AND coord_project_roles.id = ev.grant_id AND coord_project_roles.ended_at IS NULL` }],
    post: ['EXISTS (SELECT 1 FROM coord_events AS ev JOIN coord_project_roles AS g ON g.id = ev.grant_id '
      + 'AND g.end_event = ev.id WHERE ev.key = @key AND ev.attempt = @attempt AND g.id = @grant_id '
      + `AND g.rid = ${holder} AND g.role = @role AND g.project_id = @project_id AND g.kind = @scope_kind `
      + 'AND g.ended_at = ev.at)'],
  });
  return done(result, fields);
}

// An effective steward of the project's kind revokes another identity's live project grant. The grant need not be
// effective: a suspended, restricted or revoked holder's grant is revoked like any other. input: {kind, project_id,
// rid, role, grant_id, nonce}, exactly. Refusals after the runner's, in order: not_steward (also on a replay);
// target_self (a holder ends its own role by renouncing it); grant_not_found (not a live project grant of rid's, of the
// role, in the project and kind; a kind grant's id is never found). External on success: {ok, replay, kind,
// project_id, rid, role, grant_id}, the grant ended.
export async function revokeProjectRole(binding, domains, cred, input) {
  const stop = stopped(domains, input, FIELDS.revoke, (i) => isId('r', i.rid) && isId('g', i.grant_id));
  if (stop) return stop;
  const { kind, project_id: projectId, rid, role, grant_id: grantId, nonce } = input;
  return end(binding, {
    action: 'project_role_revoke', by: actorCheck(cred, { scope: 'kind', kind }), nonce, holder: '@rid',
    params: { project_id: projectId, rid, role, grant_id: grantId },
    values: { project_id: projectId, rid, role, grant_id: grantId },
    from: [STEWARD, 'LEFT JOIN coord_project_roles AS held ON held.id = @grant_id AND held.ended_at IS NULL'],
    checks: [IS_STEWARD, { error: 'target_self', sql: '@rid IS NOT @actor_rid' }],
    fields: (ev) => ({ rid: ev.subject, role: ev.role, grant_id: ev.grant_id }),
  });
}

// The caller renounces its own project grant, which must be effective; the runner has already required the caller
// active and unrestricted in the kind (D7). input: {kind, project_id, role, grant_id, nonce}, exactly. Refusals after
// the runner's: grant_not_found (not the caller's own effective project grant of the role in the project and kind).
// External on success: {ok, replay, kind, project_id, role, grant_id}, the grant ended.
export async function renounceProjectRole(binding, domains, cred, input) {
  const stop = stopped(domains, input, FIELDS.renounce, (i) => isId('g', i.grant_id));
  if (stop) return stop;
  const { kind, project_id: projectId, role, grant_id: grantId, nonce } = input;
  return end(binding, {
    action: 'project_role_renounce', by: actorCheck(cred, { scope: 'kind', kind }), nonce, holder: '@actor_rid',
    params: { project_id: projectId, role, grant_id: grantId },
    values: { project_id: projectId, role, grant_id: grantId },
    from: ['LEFT JOIN coord_effective_project_roles AS held ON held.grant_id = @grant_id'],
    fields: (ev) => ({ role: ev.role, grant_id: ev.grant_id }),
  });
}
