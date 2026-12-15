// Role administration in one kind (contracts/COORD.md §4.3 to §4.5, §5, §10.1; D4, D7). No route uses it yet.
// - The identity a role code is bound to redeems it (coord-issue.js issues it) with its own current credential: one
//   change writes the event, the grant, then closes the code, the order migration 0003's rules require.
// - An effective steward of the kind revokes another identity's live role there, and a holder renounces its own. Either
//   ends exactly one grant, which stays recorded, and never leaves the kind without an effective steward (§5).
// - Exact targeting (§10.1). A revocation or renunciation names the grant it ends by its immutable id, and that id is
//   part of the request's fingerprint. Re-appointment creates a distinct grant, so a request meant for an ended grant
//   is grant_not_found: it never falls back to the holder's current grant, and an unresolved request sent again with
//   its nonce cannot end a replacement.
// - Kind grants only (008E.1b). A project role code (project_id set) never redeems here, and the grant ids taken here
//   are coord_roles ids: a project grant (coord-project-roles.js) is never found, revoked or renounced by these
//   operations. Migration 0006 refuses a kind grant from a project code in every insertion form as well.
// Each is one protected change (coord-op.js) in the kind's scope, so the runner checks the exact schema, the kind and
// the caller's current credential, status and restriction there. Authority and the last-steward count read
// coord_effective_roles (coord-authority.js): a stored grant alone never counts.
//
// Replays (§10.1). The identical request after a commit is answered from its event, and never applied again. What a
// change needs differs from what its acknowledgement needs:
// - to apply, every check below;
// - to be acknowledged, the runner's checks (the same identity, since the fingerprint names it, with its current
//   credential, active and unrestricted in the kind) and, for a revocation, that the caller is still an effective
//   steward of the kind.
// A change's own preconditions are consumed by it: a redemption closes its code, and a renunciation ends the grant that
// entitled the holder to it. Requiring them again would refuse to acknowledge a change that committed, so they are not
// replay checks. An acknowledgement grants, restores and ends nothing: it reports the event's own fields, so its
// grant_id is always the grant the original change made or ended, never a later one.
import { CURRENT, answered, protectedChange } from './coord-op.js';
import { codeDigest, parseCode, parseNonce } from './coord-codes.js';
import { isId, newId } from './coord-ids.js';
import { grantEffective, holdsRole, stewardRemains } from './coord-authority.js';
import { notVoided } from './coord-voids.js';
import { actorCheck } from './research-auth.js';

const KIND = /^[a-z][a-z0-9_]{0,31}$/;
const validKind = (k) => typeof k === 'string' && KIND.test(k);
// The roles granted and ended here. No executor grant until the executor endpoints are specified (O8).
const ROLES = Object.freeze(['steward', 'reviewer']);
const refusal = (error) => answered({ ok: false, outcome: 'refused', error });

// The external answer: on success, replay and the fields the operation takes from the event; else the fixed error.
const done = (result, fields) => answered(result,
  result.ok ? { replay: result.outcome === 'replayed', ...fields(result.event) } : {});

// The kind role code of this kind, joined by its digest (unique): a project role code is never found.
const CODE = "LEFT JOIN coord_codes AS c ON c.digest = @digest AND c.type = 'role' AND c.kind = @scope_kind "
  + 'AND c.project_id IS NULL';

// The code redeems for the caller: bound to it, outstanding, before its expiry, never voided, and issued through a
// steward grant still effective (§4.5, D4). A grant that ended never becomes effective again, so codes issued through
// it stay dead after their issuer is appointed again with a new grant; a void is permanent too, so a lift or a
// reinstatement never revives a code (coord-voids.js). Every failure is one refusal, code_invalid.
const CODE_LIVE = "c.id IS NOT NULL AND c.rid = @actor_rid AND c.state = 'outstanding' AND c.expires_at > clock.now "
  + `AND ${notVoided('c.id')} AND ${grantEffective('c.issuer_grant', 'steward')}`;

// The grant, then the code's closing. Each copies this attempt's event and changes exactly one row.
const REDEEM = Object.freeze([
  { rows: 1, sql: 'INSERT INTO coord_roles (id, rid, role, kind, code_id, granted_at, grant_event) '
    + `SELECT ev.grant_id, ev.subject, ev.role, ev.kind, ev.code_id, ev.at, ev.id FROM ${CURRENT}` },
  { rows: 1, sql: "UPDATE coord_codes SET state = 'redeemed', closed_at = ev.at, close_event = ev.id "
    + `FROM ${CURRENT} AND coord_codes.id = ev.code_id AND coord_codes.state = 'outstanding'` },
]);

// Before commit: this event's grant is the caller's live grant of the code's role in the kind, from the presented code,
// and counts as effective authority (its row in the view, which carries the grant's own identity, role and kind); this
// event closed that code, a kind code, as redeemed.
const REDEEMED = Object.freeze([
  'EXISTS (SELECT 1 FROM coord_events AS ev '
    + 'JOIN coord_roles AS g ON g.id = ev.grant_id AND g.grant_event = ev.id AND g.code_id = ev.code_id '
    + 'JOIN coord_codes AS c ON c.id = ev.code_id AND c.close_event = ev.id '
    + 'JOIN coord_effective_roles AS r ON r.grant_id = g.id '
    + 'WHERE ev.key = @key AND ev.attempt = @attempt AND ev.kind = @scope_kind AND ev.subject = @actor_rid '
    + 'AND g.rid = @actor_rid AND g.kind = @scope_kind AND g.role = c.role AND g.ended_at IS NULL '
    + "AND c.state = 'redeemed' AND c.type = 'role' AND c.digest = @digest AND c.rid = @actor_rid "
    + 'AND c.project_id IS NULL)',
]);

// Redeems a role code: the bound identity, with its own current credential, receives the code's role in the kind.
// cred: from credential(). input: {kind, code, nonce}. Refusals after the runner's (an outdated, suspended, revoked or
// restricted caller is refused there, and the code stays outstanding), in order: code_invalid (malformed, of another
// type, unknown, of another kind, a project role code, bound to another identity, closed, expired, void, or its issuing
// grant no longer effective); role_held (the caller already holds the role in the kind; the code stays outstanding);
// id_collision (the drawn grant id is already a kind or a project grant's).
// Returns {internal, external} (coord-op.js answered()); external on success: {ok, replay, kind, role, grant_id}, the
// grant this redemption created.
export async function redeemRoleCode(binding, cred, input) {
  const { kind, code, nonce } = input ?? {};
  if (!validKind(kind) || parseNonce(nonce) === null) return refusal('bad_request');
  const by = actorCheck(cred, { scope: 'kind', kind });
  if (parseCode(code) !== 'role') return refusal('code_invalid');
  let digest;
  try { digest = await codeDigest(code); } catch { return answered({ ok: false, outcome: 'unavailable' }); }
  const result = await protectedChange(binding, {
    action: 'role_grant', by, nonce, params: { code_digest: digest },
    values: { digest, grant_id: newId('g') },
    from: [CODE],
    event: { subject: '@actor_rid', role: 'c.role', code_id: 'c.id', grant_id: '@grant_id' },
    checks: [
      { error: 'code_invalid', sql: CODE_LIVE },
      { error: 'role_held', sql: 'NOT EXISTS (SELECT 1 FROM coord_roles WHERE rid = @actor_rid AND role = c.role '
        + 'AND kind = @scope_kind AND ended_at IS NULL)' },
      { error: 'id_collision', sql: 'NOT EXISTS (SELECT 1 FROM coord_roles WHERE id = @grant_id) '
        + 'AND NOT EXISTS (SELECT 1 FROM coord_project_roles WHERE id = @grant_id)' },
    ],
    effects: REDEEM, post: REDEEMED,
  });
  return done(result, (ev) => ({ kind: ev.kind, role: ev.role, grant_id: ev.grant_id }));
}

// Ending a grant: the event names the grant the request targets, and the effect ends exactly that grant, still live.
const END = Object.freeze({ rows: 1, sql: 'UPDATE coord_roles SET ended_at = ev.at, end_event = ev.id '
  + `FROM ${CURRENT} AND coord_roles.id = ev.grant_id AND coord_roles.ended_at IS NULL` });

// One ending of the grant @grant_id. holder: the bound name of the identity whose grant it must be (@rid or
// @actor_rid). held: the LEFT JOIN that finds, as `held`, that exact grant (at most one row: ids are unique) while it
// may still end: live for a revocation, effective for a renunciation. grant_not_found unless it is the holder's grant
// of @role in the kind; no other grant is ever looked up. The event records @grant_id, so the effect can end no other
// grant. The last-steward guard (§5) counts effective stewards other than the holder, through the view; the
// post-condition counts them again after the change.
async function end(binding, { action, by, nonce, holder, params, values, held, checks = [], fields }) {
  const result = await protectedChange(binding, {
    action, by, nonce, params, values, from: [held],
    event: { subject: holder, role: '@role', grant_id: '@grant_id' },
    checks: [...checks,
      { error: 'grant_not_found', sql: `held.rid = ${holder} AND held.role = @role AND held.kind = @scope_kind` },
      { error: 'last_steward', sql: `@role IS NOT 'steward' OR ${stewardRemains('@scope_kind', holder)}` }],
    effects: [END],
    post: [
      'EXISTS (SELECT 1 FROM coord_events AS ev JOIN coord_roles AS g ON g.id = ev.grant_id AND g.end_event = ev.id '
        + `WHERE ev.key = @key AND ev.attempt = @attempt AND g.rid = ${holder} AND g.role = @role `
        + 'AND g.kind = @scope_kind AND g.ended_at = ev.at)',
      "@role IS NOT 'steward' OR EXISTS (SELECT 1 FROM coord_effective_roles WHERE kind = @scope_kind "
        + "AND role = 'steward')",
    ],
  });
  return done(result, fields);
}

// An effective steward of the kind revokes another identity's live role there (§4.3). The grant need not be effective:
// a suspended, restricted or revoked holder's grant is revoked like any other. cred: from credential(). input: {kind,
// rid, role, grant_id, nonce}, grant_id the exact grant to end. Refusals after the runner's, in order: not_steward
// (also on a replay); target_self (a holder ends its own role by renouncing it); grant_not_found (grant_id is not a
// live grant of rid's, of the role, in the kind); last_steward, which the two before it already imply: the caller is
// an effective steward other than the holder, and stays one. Before the store: bad_request (also a missing or
// malformed grant_id), then role_unsupported. External on success: {ok, replay, kind, rid, role, grant_id}, the grant
// ended.
export async function revokeRole(binding, cred, input) {
  const { kind, rid, role, grant_id: grantId, nonce } = input ?? {};
  if (!validKind(kind) || !isId('r', rid) || !isId('g', grantId) || parseNonce(nonce) === null) {
    return refusal('bad_request');
  }
  if (!ROLES.includes(role)) return refusal('role_unsupported');
  return end(binding, {
    action: 'role_revoke', by: actorCheck(cred, { scope: 'kind', kind }), nonce, holder: '@rid',
    params: { rid, role, grant_id: grantId }, values: { rid, role, grant_id: grantId },
    held: 'LEFT JOIN coord_roles AS held ON held.id = @grant_id AND held.ended_at IS NULL',
    checks: [
      { error: 'not_steward', sql: holdsRole('@actor_rid', 'steward', '@scope_kind'), replay: true },
      { error: 'target_self', sql: '@rid IS NOT @actor_rid' },
    ],
    fields: (ev) => ({ kind: ev.kind, rid: ev.subject, role: ev.role, grant_id: ev.grant_id }),
  });
}

// The caller renounces its own role in the kind (§4.3): its grant must be effective, and the runner has already
// required the caller active and unrestricted there (D7: a restricted holder renounces nothing in that kind).
// cred: from credential(). input: {kind, role, grant_id, nonce}, grant_id the exact grant to end. Refusals after the
// runner's, in order: grant_not_found (grant_id is not the caller's own effective grant of the role in the kind);
// last_steward. Before the store: bad_request (also a missing or malformed grant_id), then role_unsupported. External
// on success: {ok, replay, kind, role, grant_id}, the grant ended.
export async function renounceRole(binding, cred, input) {
  const { kind, role, grant_id: grantId, nonce } = input ?? {};
  if (!validKind(kind) || !isId('g', grantId) || parseNonce(nonce) === null) return refusal('bad_request');
  if (!ROLES.includes(role)) return refusal('role_unsupported');
  return end(binding, {
    action: 'role_renounce', by: actorCheck(cred, { scope: 'kind', kind }), nonce, holder: '@actor_rid',
    params: { role, grant_id: grantId }, values: { role, grant_id: grantId },
    held: 'LEFT JOIN coord_effective_roles AS held ON held.grant_id = @grant_id',
    fields: (ev) => ({ kind: ev.kind, role: ev.role, grant_id: ev.grant_id }),
  });
}
