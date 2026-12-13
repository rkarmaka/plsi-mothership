// Kind restrictions and their lifting (contracts/COORD.md §3.2, §4.5, §5, §10.1; D7; 008D L1, L2, L6, L9, L15, L17).
// No route uses it yet.
// - An effective steward of an initialized kind restricts another identity there (restrictIdentity). One change writes
//   the event with the number of codes it voids, voids exactly those codes (coord-voids.js: the target's codes in the
//   kind), then records the restriction: the order migration 0004's rules require. While it is live the identity holds
//   no authority in the kind, and every kind-scoped read and change of its there is refused (D7). Nothing outside the
//   kind changes, and operations on the whole identity (self-revocation, rotation, enrollment recovery) are unaffected
//   (L9).
// - An effective steward of the kind lifts one restriction, named by its id (liftRestriction). The record is kept,
//   lifted by its own event. Its voids stay, so no code revives.
// Expected state and exact targeting (§10.1). A restriction names the restriction revision it was built against
// (`rev`: the target's restrictions and lifts in the kind, coord-authority.js). It is part of the fingerprint and is
// compared inside the transaction, so a request left unresolved across a restriction and a lift never applies. A lift
// names its record by id and never falls back to the live one, so an unresolved lift cannot end a replacement.
// Each is one protected change (coord-op.js) in the kind's scope: the runner checks the exact schema, the registered
// kind and the caller's current credential, active and unrestricted there. Authority and the last-steward count read
// coord_effective_roles, which counts only initialized kinds: in a kind not yet initialized nobody is a steward.
//
// Replays (§10.1). The identical request after a commit is answered from its event, naming its own record, while the
// runner's checks hold and the caller is still an effective steward of the kind. The expected revision and the record's
// liveness are ordinary guard checks, never replay ones: the change's own success moved them on. A replay restores,
// voids and lifts nothing, and a refused one undoes nothing.
import { COORD } from './config.js';
import { CURRENT, answered, protectedChange } from './coord-op.js';
import { parseNonce } from './coord-codes.js';
import { isId, newId } from './coord-ids.js';
import { holdsRole, restrictedIn, restrictionRevision, stewardRemains } from './coord-authority.js';
import { VOID_CODES, allVoided, voidCount } from './coord-voids.js';
import { actorCheck } from './research-auth.js';

const KIND = /^[a-z][a-z0-9_]{0,31}$/;
const REASON = /^[a-z_]{1,32}$/; // migration 0004's format of a reason code
const validKind = (k) => typeof k === 'string' && KIND.test(k);
const revision = (n) => Number.isSafeInteger(n) && n >= 0; // §10.1: a safe non-negative integer
const refusal = (error) => answered({ ok: false, outcome: 'refused', error });

// Each request's fields, all required (§10.1).
const FIELDS = Object.freeze({ restrict: Object.freeze(['kind', 'rid', 'reason', 'rev', 'nonce']),
  lift: Object.freeze(['kind', 'rid', 'restriction_id', 'nonce']) });
// Strict fields (§10.1): a plain object whose own properties are exactly `names`, each an enumerable data property. A
// missing or extra field, a symbol key, an accessor or another form refuses the whole request before a value is read.
const exactly = (input, names) => input !== null && typeof input === 'object'
  && [Object.prototype, null].includes(Object.getPrototypeOf(input)) && Reflect.ownKeys(input).length === names.length
  && names.every((n) => {
    const d = Object.getOwnPropertyDescriptor(input, n);
    return d?.enumerable === true && 'value' in d;
  });

// The external answer: on success, replay and the record the event names (a replay's is the original); else the error.
const done = (result) => answered(result, result.ok ? { replay: result.outcome === 'replayed', kind: result.event.kind,
  rid: result.event.subject, restriction_id: result.event.restriction_id } : {});

// The caller is an effective steward of the kind, to apply and to be answered a replay.
const STEWARD = { error: 'not_steward', sql: holdsRole('@actor_rid', 'steward', '@scope_kind'), replay: true };

const TARGET = 'LEFT JOIN coord_identities AS target ON target.rid = @rid';

// After the voids: the record, copied from this attempt's event, with the request's reason.
const RECORD = { rows: 1, sql: 'INSERT INTO coord_kind_restrictions (id, rid, kind, reason, restricted_at, restrict_event) '
  + `SELECT ev.restriction_id, ev.subject, ev.kind, @reason, ev.at, ev.id FROM ${CURRENT}` };

// Before commit: this event's record is live, of the target in the kind, with the reason, at the event's time; the
// revision moved on by exactly one; no code of the target's set in the kind is left unvoided; the target holds no
// effective role there; and another effective steward of the kind remains.
const RESTRICTED = Object.freeze([
  'EXISTS (SELECT 1 FROM coord_events AS ev JOIN coord_kind_restrictions AS x ON x.id = ev.restriction_id '
    + 'AND x.restrict_event = ev.id WHERE ev.key = @key AND ev.attempt = @attempt AND x.rid = @rid '
    + 'AND x.kind = @scope_kind AND x.reason = @reason AND x.restricted_at = ev.at AND x.lifted_at IS NULL)',
  `${restrictionRevision('@rid', '@scope_kind')} = @rev + 1`,
  allVoided('@rid', '@scope_kind'),
  'NOT EXISTS (SELECT 1 FROM coord_effective_roles WHERE rid = @rid AND kind = @scope_kind)',
  stewardRemains('@scope_kind', '@rid'),
]);

// An effective steward of the kind restricts another identity there. cred: from credential(). input: {kind, rid,
// reason, rev, nonce}, exactly: rev is the target's restriction revision in the kind that the request was built
// against. Before any store call: bad_request (a field missing or extra, an input of another form, or a malformed
// kind, rid, reason, rev or nonce), then reason_unsupported (a reason not in COORD.reasons.restriction). Refusals
// after the runner's, in order: not_steward (also on a replay; also in a kind not initialized); target_self;
// target_ineligible (no such identity, or permanently revoked: L15; a suspended one may be restricted); state_changed
// (the revision is not rev); already_restricted; last_steward, which the checks before it already imply but which
// stays explicit; id_collision. External on success: {ok, replay, kind, rid, restriction_id}.
export async function restrictIdentity(binding, cred, input) {
  if (!exactly(input, FIELDS.restrict)) return refusal('bad_request');
  const { kind, rid, reason, rev, nonce } = input;
  if (!validKind(kind) || !isId('r', rid) || typeof reason !== 'string' || !REASON.test(reason) || !revision(rev)
    || parseNonce(nonce) === null) return refusal('bad_request');
  if (!COORD.reasons.restriction.includes(reason)) return refusal('reason_unsupported');
  const result = await protectedChange(binding, {
    action: 'restrict', by: actorCheck(cred, { scope: 'kind', kind }), nonce,
    params: { rid, reason, rev }, values: { rid, reason, rev, restriction_id: newId('x') },
    from: [TARGET],
    event: { subject: 'target.rid', restriction_id: '@restriction_id', voided: voidCount('@rid', '@scope_kind') },
    checks: [
      STEWARD,
      { error: 'target_self', sql: '@rid IS NOT @actor_rid' },
      { error: 'target_ineligible', sql: "target.status IN ('active', 'suspended')" },
      { error: 'state_changed', sql: `${restrictionRevision('@rid', '@scope_kind')} = @rev` },
      { error: 'already_restricted', sql: `NOT ${restrictedIn('@rid', '@scope_kind')}` },
      { error: 'last_steward', sql: stewardRemains('@scope_kind', '@rid') },
      { error: 'id_collision', sql: 'NOT EXISTS (SELECT 1 FROM coord_kind_restrictions WHERE id = @restriction_id)' },
    ],
    effects: [VOID_CODES, RECORD], post: RESTRICTED,
  });
  return done(result);
}

// The exact record the lift names, while it is live (ids are unique: at most one row). No other record is looked up.
const HELD = 'LEFT JOIN coord_kind_restrictions AS held ON held.id = @restriction_id AND held.lifted_at IS NULL';

// Lifting: exactly the record the event names, still live, by this event at its time.
const LIFT = { rows: 1, sql: 'UPDATE coord_kind_restrictions SET lifted_at = ev.at, lift_event = ev.id '
  + `FROM ${CURRENT} AND coord_kind_restrictions.id = ev.restriction_id AND coord_kind_restrictions.lifted_at IS NULL` };

// Before commit: this event lifted the named record, of the target in the kind, at its time; no live restriction of
// the target is left in the kind. The voids are not touched (migration 0004 makes them permanent).
const LIFTED = Object.freeze([
  'EXISTS (SELECT 1 FROM coord_events AS ev JOIN coord_kind_restrictions AS x ON x.id = ev.restriction_id '
    + 'AND x.lift_event = ev.id WHERE ev.key = @key AND ev.attempt = @attempt AND x.id = @restriction_id '
    + 'AND x.rid = @rid AND x.kind = @scope_kind AND x.lifted_at = ev.at)',
  `NOT ${restrictedIn('@rid', '@scope_kind')}`,
]);

// An effective steward of the kind lifts one restriction there. The caller cannot be its subject: a restricted caller
// is refused in the kind by the runner (identity_restricted), and migration 0004 refuses a lift by its subject. cred:
// from credential(). input: {kind, rid, restriction_id, nonce}, exactly. Before any store call: bad_request (a field
// missing or extra, an input of another form, or a malformed field, restriction_id among them). Refusals after the
// runner's, in order: not_steward (also on a replay); restriction_not_found (restriction_id is not a live restriction
// of rid's in the kind: unknown, already lifted, of another identity or of another kind). External on success: {ok,
// replay, kind, rid, restriction_id}, the record lifted.
export async function liftRestriction(binding, cred, input) {
  if (!exactly(input, FIELDS.lift)) return refusal('bad_request');
  const { kind, rid, restriction_id: restrictionId, nonce } = input;
  if (!validKind(kind) || !isId('r', rid) || !isId('x', restrictionId) || parseNonce(nonce) === null) {
    return refusal('bad_request');
  }
  const result = await protectedChange(binding, {
    action: 'unrestrict', by: actorCheck(cred, { scope: 'kind', kind }), nonce,
    params: { rid, restriction_id: restrictionId }, values: { rid, restriction_id: restrictionId },
    from: [HELD],
    event: { subject: '@rid', restriction_id: '@restriction_id' },
    checks: [STEWARD, { error: 'restriction_not_found', sql: 'held.rid = @rid AND held.kind = @scope_kind' }],
    effects: [LIFT], post: LIFTED,
  });
  return done(result);
}
