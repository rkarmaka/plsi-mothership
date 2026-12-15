// Issuing and cancelling codes (contracts/COORD.md §4.3, §6, §8, §9.5; D2, D4, D5, D11). No route uses it yet.
// - The operator, authenticated by the bootstrap secret (coord-bootstrap.js) before it acts as BOOTSTRAP, issues
//   enrollment codes and bootstrap codes bound to an existing identity, for a registered kind not yet initialized, and
//   cancels operator codes at any time, including after the kind is initialized.
// - An effective steward of an initialized kind issues enrollment codes and role codes through their steward grant,
//   and cancels any steward's code in that kind, a kind role code included. A role code is bound to one existing
//   identity other than the issuer, one role (steward or reviewer) and the kind; coord-roles.js redeems it.
// - Project role codes (008E.1b) are role codes whose project_id names one project of the kind. coord-project-roles.js
//   issues them through issue() below, cancels and redeems them; nothing here does. The kind operations here act on
//   kind codes only (project_id NULL): a kind issuance never writes a project, the per-target limit of a kind role code
//   counts kind codes only, and a steward's cancellation never closes a project code (migration 0006 refuses both too).
//   The per-grant quota of role codes counts both, as 008E Phase A D-E3 decided.
// A code's text is drawn here and appears only in the answer of the change that stored its digest. The identical
// request after a commit (a lost response) is answered with the original code's id, while the issuer is still
// authenticated and authorized, and never with the code, which is not stored and is never drawn again (D5).
// Replacing a code is two operations: cancel it, then issue another with a new request.
// Quotas count outstanding codes, expired or not. A refusing guard stores no clock, so a check may compare the clock
// only as an upper bound (coord-op.js); a count of unexpired codes is a lower bound, since it falls as time passes. An
// issuer frees quota by cancelling.
import { COORD } from './config.js';
import { BOOTSTRAP, CURRENT, answered, protectedChange } from './coord-op.js';
import { newCode, parseNonce } from './coord-codes.js';
import { isId, newId } from './coord-ids.js';
import { kindInitialized, restrictedIn } from './coord-authority.js';
import { actorCheck } from './research-auth.js';
import { bootstrapRefusal } from './coord-bootstrap.js';

const KIND = /^[a-z][a-z0-9_]{0,31}$/;
const validKind = (k) => typeof k === 'string' && KIND.test(k);
const refusal = (error) => answered({ ok: false, outcome: 'refused', error });
const unavailable = () => answered({ ok: false, outcome: 'unavailable' });

// The operator's authentication, then the request's form: a refusal, or null.
async function operator(env, secret, input, valid) {
  const why = await bootstrapRefusal(env, secret);
  if (why === 'coord_unavailable') return unavailable();
  if (why) return refusal(why);
  return valid(input ?? {}) ? null : refusal('bad_request');
}

// The caller's effective steward grant in the scope's kind: at most one row (one live grant per identity, role and
// kind), read through coord_effective_roles, so a stored row alone never counts. A project grant is never in that view.
// Exported with IS_STEWARD, TARGET and TARGET_ELIGIBLE for coord-project-roles.js.
export const STEWARD = 'LEFT JOIN coord_effective_roles AS issuer ON issuer.rid = @actor_rid '
  + "AND issuer.role = 'steward' AND issuer.kind = @scope_kind";
export const IS_STEWARD = { error: 'not_steward', sql: 'issuer.grant_id IS NOT NULL', replay: true };
const outstanding = (where) => `(SELECT count(*) FROM coord_codes WHERE ${where} AND state = 'outstanding')`;
const UNINITIALIZED = { error: 'kind_initialized', sql: `NOT ${kindInitialized('@scope_kind')}` };

// The identity a bootstrap or role code is bound to (@rid): it exists, is active and is not restricted in the scope's
// kind.
export const TARGET = 'LEFT JOIN coord_identities AS target ON target.rid = @rid';
export const TARGET_ELIGIBLE = { error: 'target_ineligible',
  sql: `target.status = 'active' AND NOT ${restrictedIn('target.rid', '@scope_kind')}` };

// The roles a role code may grant (COORD §4.3). No executor code until the executor endpoints are specified (O8).
const CODE_ROLES = Object.freeze(['steward', 'reviewer']);

// One issuance: a fresh code and id, then one protected change whose event names the code; its effect inserts the code
// row from the event (its project too: none unless the event names one), and a post-condition ties the stored row to
// this event, digest, type and lifetime, with any further post-conditions the issuance adds. fields: the further answer
// fields the issuance takes from the event, if any (coord-project-roles.js).
export async function issue(binding, spec) {
  const { action, by, scope, type, nonce, params = {}, values = {}, from = [], event = {}, checks, post = [],
    fields = () => ({}) } = spec;
  let code;
  try { code = await newCode(type); } catch { return unavailable(); }
  const codeId = newId('c');
  const ttl = COORD.ttl[type];
  const result = await protectedChange(binding, {
    action, by, scope, nonce, params: { type, ...params },
    values: { ...values, code_id: codeId, digest: code.digest, ttl },
    from, event: { ...event, code_id: '@code_id' },
    checks: [...checks,
      { error: 'id_collision', sql: 'NOT EXISTS (SELECT 1 FROM coord_codes WHERE id = @code_id OR digest = @digest)' }],
    effects: [{ rows: 1, sql: 'INSERT INTO coord_codes (id, digest, type, kind, role, rid, issuer_grant, issue_event, '
      + `issued_at, expires_at, state, project_id) SELECT ev.code_id, @digest, '${type}', ev.kind, ev.role, `
      + `ev.subject, ev.grant_id, ev.id, ev.at, ev.at + @ttl, 'outstanding', ev.project_id FROM ${CURRENT}` }],
    post: ['EXISTS (SELECT 1 FROM coord_codes AS c JOIN coord_events AS ev ON c.issue_event = ev.id '
      + 'WHERE ev.key = @key AND ev.attempt = @attempt AND c.id = ev.code_id AND c.digest = @digest '
      + `AND c.type = '${type}' AND c.state = 'outstanding' AND c.expires_at = ev.at + @ttl)`, ...post],
  });
  if (result.outcome === 'replayed') {
    return answered(result, { replay: true, ...fields(result.event), code_id: result.event.code_id });
  }
  if (result.outcome !== 'applied') return answered(result);
  // The text goes out only with the change that stored its digest under this id.
  if (result.event.code_id !== codeId) return answered({ ok: false, outcome: 'inconsistent', violation: 'bad_event' });
  return answered(result, { replay: false, ...fields(result.event), code: code.text, code_id: codeId,
    expires_at: result.event.at + ttl });
}

// The operator issues an enrollment code for a registered kind not yet initialized (§6, D2). Redeeming it creates one
// identity with no role, and it never redeems once the kind is initialized. input: {kind, nonce}. External on success:
// {ok, replay, code_id} and, the first time only, code and expires_at.
export async function issueOperatorEnrollmentCode(binding, env, secret, input) {
  const stop = await operator(env, secret, input, (i) => validKind(i.kind) && parseNonce(i.nonce) !== null);
  if (stop) return stop;
  return issue(binding, {
    action: 'bootstrap_issue', by: BOOTSTRAP, scope: { scope: 'kind', kind: input.kind }, type: 'enrollment',
    nonce: input.nonce, values: { quota: COORD.quota.operatorEnrollmentPerKind },
    checks: [UNINITIALIZED, { error: 'code_quota',
      sql: `${outstanding("kind = @scope_kind AND type = 'enrollment' AND issuer_grant IS NULL")} < @quota` }],
  });
}

// The operator issues a bootstrap code bound to one existing identity, active and not restricted in the kind, for a
// registered kind not yet initialized (§6, mode B). input: {kind, rid, nonce}. External as above.
export async function issueBootstrapCode(binding, env, secret, input) {
  const stop = await operator(env, secret, input,
    (i) => validKind(i.kind) && isId('r', i.rid) && parseNonce(i.nonce) !== null);
  if (stop) return stop;
  return issue(binding, {
    action: 'bootstrap_issue', by: BOOTSTRAP, scope: { scope: 'kind', kind: input.kind }, type: 'bootstrap',
    nonce: input.nonce, params: { rid: input.rid }, values: { rid: input.rid, quota: COORD.quota.bootstrapPerKind },
    from: [TARGET],
    event: { subject: 'target.rid', role: "'steward'" },
    checks: [UNINITIALIZED, TARGET_ELIGIBLE,
      { error: 'code_quota', sql: `${outstanding("kind = @scope_kind AND type = 'bootstrap'")} < @quota` }],
  });
}

// An effective steward of an initialized kind issues an enrollment code through their steward grant (§4.3, D4): the
// code records the grant, and redemption re-checks that it is still effective. cred: from credential(). input: {kind,
// nonce}. External as above.
export async function issueStewardEnrollmentCode(binding, cred, input) {
  const { kind, nonce } = input ?? {};
  if (!validKind(kind) || parseNonce(nonce) === null) return refusal('bad_request');
  return issue(binding, {
    action: 'code_issue', by: actorCheck(cred, { scope: 'kind', kind }), type: 'enrollment', nonce,
    values: { quota: COORD.quota.enrollmentPerGrant },
    from: [STEWARD], event: { grant_id: 'issuer.grant_id' },
    checks: [IS_STEWARD, { error: 'code_quota',
      sql: `${outstanding("issuer_grant = issuer.grant_id AND type = 'enrollment'")} < @quota` }],
  });
}

// An effective steward of an initialized kind issues a role code through their steward grant (§4.3, §4.5, §8.2; D4,
// D11), bound to one existing identity (rid), one role and the kind, for 72 hours. Refusals after the runner's, in
// order: not_steward (also on a replay); target_self (never to oneself); target_ineligible (unknown, not active, or
// restricted in the kind); role_held (a live grant of the role in the kind); code_outstanding (a role code for the same
// identity, role and kind is outstanding, from any issuer, expired or not: COORD §4.5 allows one, rolePerTarget; a
// project role code does not count); code_quota (rolePerGrant outstanding role codes through this grant, expired or
// not, project role codes included); id_collision. The code is a kind code: its event names no project. Before the
// store: bad_request, then role_unsupported (anything but steward and reviewer). cred: from credential(). input: {kind,
// rid, role, nonce}. External on success: {ok, replay, code_id} and, the first time only, code and expires_at.
export async function issueRoleCode(binding, cred, input) {
  const { kind, rid, role, nonce } = input ?? {};
  if (!validKind(kind) || !isId('r', rid) || parseNonce(nonce) === null) return refusal('bad_request');
  if (!CODE_ROLES.includes(role)) return refusal('role_unsupported');
  return issue(binding, {
    action: 'code_issue', by: actorCheck(cred, { scope: 'kind', kind }), type: 'role', nonce,
    params: { rid, role },
    values: { rid, role, quota: COORD.quota.rolePerGrant, per_target: COORD.quota.rolePerTarget },
    from: [STEWARD, TARGET], event: { subject: 'target.rid', role: '@role', grant_id: 'issuer.grant_id' },
    checks: [IS_STEWARD,
      { error: 'target_self', sql: '@rid IS NOT @actor_rid' },
      TARGET_ELIGIBLE,
      { error: 'role_held', sql: 'NOT EXISTS (SELECT 1 FROM coord_roles WHERE rid = @rid AND role = @role '
        + 'AND kind = @scope_kind AND ended_at IS NULL)' },
      { error: 'code_outstanding',
        sql: `${outstanding("type = 'role' AND rid = @rid AND role = @role AND kind = @scope_kind "
          + 'AND project_id IS NULL')} < @per_target` },
      { error: 'code_quota', sql: `${outstanding("issuer_grant = issuer.grant_id AND type = 'role'")} < @quota` }],
    // The stored code is bound to the requested identity, role and kind, and no project, through the caller's effective
    // steward grant.
    post: ['EXISTS (SELECT 1 FROM coord_codes AS c JOIN coord_events AS ev ON c.issue_event = ev.id '
      + 'JOIN coord_effective_roles AS steward ON steward.grant_id = c.issuer_grant '
      + 'WHERE ev.key = @key AND ev.attempt = @attempt AND c.rid = @rid AND c.role = @role AND c.kind = @scope_kind '
      + 'AND c.project_id IS NULL '
      + "AND c.rid IS NOT @actor_rid AND steward.rid = @actor_rid AND steward.role = 'steward' "
      + 'AND steward.kind = @scope_kind)'],
  });
}

// One cancellation: the code, in the scope's kind and of the issuer class given, closes as cancelled by this event. An
// operator code and a kind code have no project, which the post-condition checks again.
async function cancel(binding, { action, by, scope, nonce, codeId, issuer, from = [], checks = [] }) {
  const result = await protectedChange(binding, {
    action, by, scope, nonce, params: { code_id: codeId }, values: { code_id: codeId },
    from: [...from, 'LEFT JOIN coord_codes AS c ON c.id = @code_id AND c.kind = @scope_kind '
      + `AND c.issuer_grant IS ${issuer}`],
    event: { code_id: 'c.id' },
    checks: [...checks, { error: 'code_not_found', sql: 'c.id IS NOT NULL' },
      { error: 'code_closed', sql: "c.state = 'outstanding'" }],
    effects: [{ rows: 1, sql: "UPDATE coord_codes SET state = 'cancelled', closed_at = ev.at, close_event = ev.id "
      + `FROM ${CURRENT} AND coord_codes.id = ev.code_id AND coord_codes.state = 'outstanding'` }],
    post: ['EXISTS (SELECT 1 FROM coord_codes AS c JOIN coord_events AS ev ON c.close_event = ev.id '
      + "WHERE ev.key = @key AND ev.attempt = @attempt AND c.id = ev.code_id AND c.id = @code_id "
      + "AND c.state = 'cancelled' AND c.project_id IS NULL)"],
  });
  return answered(result, { replay: result.outcome === 'replayed', code_id: codeId });
}

// The operator cancels an operator code (enrollment or bootstrap) of the kind, outstanding, expired or not (D5). It
// may do so after the kind is initialized. input: {kind, code_id, nonce}. External on success: {ok, replay, code_id}.
export async function cancelOperatorCode(binding, env, secret, input) {
  const stop = await operator(env, secret, input,
    (i) => validKind(i.kind) && isId('c', i.code_id) && parseNonce(i.nonce) !== null);
  if (stop) return stop;
  return cancel(binding, { action: 'bootstrap_cancel', by: BOOTSTRAP, scope: { scope: 'kind', kind: input.kind },
    nonce: input.nonce, codeId: input.code_id, issuer: 'NULL' });
}

// An effective steward of the kind cancels any steward's code of the kind, enrollment or kind role, outstanding,
// expired or not (§4.3, D5); a project role code is cancelled by cancelProjectRoleCode (coord-project-roles.js) and is
// code_not_found here. Nothing cancels codes automatically: a code issued through a grant that has since ended, or one
// voided by a restriction, suspension or permanent revocation (coord-voids.js), stays outstanding, never redeems, and
// still counts towards its quotas and its target's code_outstanding until it is cancelled (008D L3).
// cred: from credential(). input: {kind, code_id, nonce}. External as above.
export async function cancelStewardCode(binding, cred, input) {
  const { kind, code_id: codeId, nonce } = input ?? {};
  if (!validKind(kind) || !isId('c', codeId) || parseNonce(nonce) === null) return refusal('bad_request');
  return cancel(binding, { action: 'code_cancel', by: actorCheck(cred, { scope: 'kind', kind }), nonce, codeId,
    issuer: 'NOT NULL AND c.project_id IS NULL', from: [STEWARD], checks: [IS_STEWARD] });
}
