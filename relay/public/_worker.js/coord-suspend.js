// Global suspension and reinstatement by the operator (contracts/COORD.md §3.2, §5, §7, §9.1, §9.4, §10.1; 008D L6,
// L7, L11, L19, L20). No route uses it yet; no endpoint presents the operator's secret.
// The operator authenticates with COORD_OPERATOR_SECRET, through the one constant-time check of a presented secret
// (coord-keys.js), before the OPERATOR principal (coord-op.js) is used. That principal runs `suspend` and `reinstate`
// only, at identity scope only. It holds no role, issues no code, bootstraps nothing, rotates or recovers no credential,
// reads nothing and runs no SQL of its own. The operator's secret is not the bootstrap secret: neither authenticates as
// the other, and a secret that shares key material with another makes both refuse every call (coord_not_configured).
// - A suspension (suspendIdentity) names the identity's lifecycle generation it was built against (`gen`). One change
//   writes the event with the number of codes it voids, voids exactly those codes in every kind (coord-voids.js),
//   records the suspension, and moves the identity to `suspended` at the next generation, keeping its credential
//   version: the order migration 0004's rules require. It is refused whole if any kind where the identity is an
//   effective steward would be left without one (§5); a kind that already has none blocks nothing (L10). Since enrollment
//   recovery requires generation 0, a suspension ends every earlier recovery for good (§9.4).
// - A reinstatement (reinstateIdentity) ends one suspension, named by its id, and moves the identity back to `active` at
//   the next generation, keeping its credential version. The identity's own grants that were never ended count again
//   (L20). It restores no ended grant, no voided code and no recovery, transfers no authority, and never touches a
//   revoked identity, which has no live suspension.
// Reinstatement is not credential recovery: the identity's current ordinary credential works again, a previously stolen
// one included. It rotates nothing and does not make a compromised identity safe (L11; the runbook, O10, says so).
// Expected state and exact targeting (§10.1). A rotation leaves the generation, so a credential holder cannot make a
// pending suspension stale by rotating. A reinstatement never falls back to the live suspension: an unresolved one
// cannot end a replacement.
// Replays: the identical request after a commit is answered from its event, naming its own record, while the operator's
// secret authenticates now and the schema is exact. The expected generation and the record's liveness are ordinary guard
// checks, never replay ones.
import { COORD } from './config.js';
import { presentedRefusal } from './coord-keys.js';
import { CURRENT, OPERATOR, answered, protectedChange } from './coord-op.js';
import { parseNonce } from './coord-codes.js';
import { isId, newId } from './coord-ids.js';
import { everyKindKeepsSteward, stewardsKeptAfter } from './coord-authority.js';
import { VOID_CODES, allVoided, voidCount } from './coord-voids.js';

const REASON = /^[a-z_]{1,32}$/; // migration 0004's format of a reason code
const generation = (n) => Number.isSafeInteger(n) && n >= 0; // §10.1: a safe non-negative integer
const IDENTITY = Object.freeze({ scope: 'identity' });
const refusal = (error) => answered({ ok: false, outcome: 'refused', error });
const unavailable = () => answered({ ok: false, outcome: 'unavailable' });

// Each request's fields, all required (§10.1).
const FIELDS = Object.freeze({ suspend: Object.freeze(['rid', 'reason', 'gen', 'nonce']),
  reinstate: Object.freeze(['rid', 'suspension_id', 'nonce']) });
// Strict fields (§10.1): a plain object whose own properties are exactly `names`, each an enumerable data property. A
// missing or extra field, a symbol key, an accessor or another form refuses the whole request before a value is read.
const exactly = (input, names) => input !== null && typeof input === 'object'
  && [Object.prototype, null].includes(Object.getPrototypeOf(input)) && Reflect.ownKeys(input).length === names.length
  && names.every((n) => {
    const d = Object.getOwnPropertyDescriptor(input, n);
    return d?.enumerable === true && 'value' in d;
  });

// Why the presented text is not the operator's secret, or null when it is: 'coord_not_configured'
// (COORD_OPERATOR_SECRET missing, malformed or sharing key material with another secret), 'coord_unavailable' (the
// crypto implementation failed) or 'unauthorized', from the shared constant-time check (coord-keys.js). Fails closed.
export const operatorRefusal = (env, presented) => presentedRefusal(env, 'COORD_OPERATOR_SECRET', presented);

// The operator's authentication, before anything else is read: a refusal, or null.
async function authenticated(env, secret) {
  const why = await operatorRefusal(env, secret);
  if (why === 'coord_unavailable') return unavailable();
  return why ? refusal(why) : null;
}

// The external answer: on success, replay and the record the event names (a replay's is the original); else the error.
const done = (result) => answered(result, result.ok ? { replay: result.outcome === 'replayed', rid: result.event.subject,
  suspension_id: result.event.suspension_id } : {});

const TARGET = 'LEFT JOIN coord_identities AS target ON target.rid = @rid';

// The identity's transition to this event's generation, from the status it leaves. The credential version is not
// written, so it is kept.
const transition = (from, to) => ({ rows: 1, sql: `UPDATE coord_identities SET status = '${to}', gen = ev.gen `
  + `FROM ${CURRENT} AND coord_identities.rid = ev.subject AND coord_identities.status = '${from}' `
  + 'AND coord_identities.gen + 1 = ev.gen' });

// After the voids: the record, copied from this attempt's event, with the request's reason; then the status.
const SUSPEND = Object.freeze([VOID_CODES,
  { rows: 1, sql: 'INSERT INTO coord_suspensions (id, rid, reason, suspended_at, suspend_event) '
    + `SELECT ev.suspension_id, ev.subject, @reason, ev.at, ev.id FROM ${CURRENT}` },
  transition('active', 'suspended')]);

// Before commit: this event's suspension is live, of the identity, with the reason, at the event's time; the identity is
// suspended at exactly the generation after the expected one, at the event's credential version; no code of its set is
// left unvoided in any kind; and every kind where it held an effective steward grant keeps an effective steward.
const SUSPENDED = Object.freeze([
  'EXISTS (SELECT 1 FROM coord_events AS ev JOIN coord_suspensions AS s ON s.id = ev.suspension_id '
    + 'AND s.suspend_event = ev.id JOIN coord_identities AS i ON i.rid = ev.subject '
    + 'WHERE ev.key = @key AND ev.attempt = @attempt AND s.rid = @rid AND s.reason = @reason '
    + "AND s.suspended_at = ev.at AND s.reinstated_at IS NULL AND i.status = 'suspended' AND i.gen = ev.gen "
    + 'AND i.gen = @gen + 1 AND i.tv = ev.tv)',
  allVoided('@rid'),
  stewardsKeptAfter('@rid'),
]);

// The operator suspends an identity. secret: the presented operator secret. input: {rid, reason, gen, nonce}, exactly:
// gen is the identity's lifecycle generation the request was built against. Refusals, in order: the operator's
// authentication (coord_not_configured, unauthorized; coord_unavailable when the crypto fails), checked before the input
// is read; before any store call, bad_request (a field missing or extra, an input of another form, or a malformed rid,
// reason, gen or nonce), then reason_unsupported (a reason not in COORD.reasons.suspension); then the runner's
// (coord_schema_mismatch, request_reused); then target_unknown, target_revoked, state_changed (the generation is not
// gen), already_suspended, last_steward, id_collision. External on success: {ok, replay, rid, suspension_id}.
export async function suspendIdentity(binding, env, secret, input) {
  const stop = await authenticated(env, secret);
  if (stop) return stop;
  if (!exactly(input, FIELDS.suspend)) return refusal('bad_request');
  const { rid, reason, gen, nonce } = input;
  if (!isId('r', rid) || typeof reason !== 'string' || !REASON.test(reason) || !generation(gen)
    || parseNonce(nonce) === null) return refusal('bad_request');
  if (!COORD.reasons.suspension.includes(reason)) return refusal('reason_unsupported');
  const result = await protectedChange(binding, {
    action: 'suspend', by: OPERATOR, scope: IDENTITY, nonce,
    params: { rid, reason, gen }, values: { rid, reason, gen, suspension_id: newId('s') },
    from: [TARGET],
    event: { subject: 'target.rid', suspension_id: '@suspension_id', gen: 'target.gen + 1', tv: 'target.tv',
      voided: voidCount('@rid') },
    checks: [
      { error: 'target_unknown', sql: 'target.rid IS NOT NULL' },
      { error: 'target_revoked', sql: "target.status IS NOT 'revoked'" },
      { error: 'state_changed', sql: 'target.gen = @gen' },
      { error: 'already_suspended', sql: "target.status = 'active'" },
      { error: 'last_steward', sql: everyKindKeepsSteward('@rid') },
      { error: 'id_collision', sql: 'NOT EXISTS (SELECT 1 FROM coord_suspensions WHERE id = @suspension_id)' },
    ],
    effects: SUSPEND, post: SUSPENDED,
  });
  return done(result);
}

// The exact suspension the reinstatement names, while it is live (ids are unique: at most one row).
const HELD = 'LEFT JOIN coord_suspensions AS held ON held.id = @suspension_id AND held.reinstated_at IS NULL';

// Ending exactly the record the event names, still live; then the status.
const REINSTATE = Object.freeze([
  { rows: 1, sql: 'UPDATE coord_suspensions SET reinstated_at = ev.at, reinstate_event = ev.id '
    + `FROM ${CURRENT} AND coord_suspensions.id = ev.suspension_id AND coord_suspensions.reinstated_at IS NULL` },
  transition('suspended', 'active')]);

// Before commit: this event ended the named suspension of the identity at its time, one generation after the event
// that began it; the identity is active at the event's generation and credential version; no suspension of it is live.
const REINSTATED = Object.freeze([
  'EXISTS (SELECT 1 FROM coord_events AS ev JOIN coord_suspensions AS s ON s.id = ev.suspension_id '
    + 'AND s.reinstate_event = ev.id JOIN coord_events AS began ON began.id = s.suspend_event '
    + 'JOIN coord_identities AS i ON i.rid = ev.subject '
    + 'WHERE ev.key = @key AND ev.attempt = @attempt AND s.id = @suspension_id AND s.rid = @rid '
    + "AND s.reinstated_at = ev.at AND ev.gen = began.gen + 1 AND i.status = 'active' AND i.gen = ev.gen "
    + 'AND i.tv = ev.tv)',
  'NOT EXISTS (SELECT 1 FROM coord_suspensions WHERE rid = @rid AND reinstated_at IS NULL)',
]);

// The operator reinstates an identity by ending one suspension. secret: the presented operator secret. input: {rid,
// suspension_id, nonce}, exactly. Refusals, in order: the operator's authentication, as above; bad_request (a field
// missing or extra, an input of another form, or a malformed field, suspension_id among them); the runner's;
// suspension_not_found (suspension_id is not a live suspension of rid's: unknown, already ended, or another
// identity's). External on success: {ok, replay, rid, suspension_id}, the record ended.
export async function reinstateIdentity(binding, env, secret, input) {
  const stop = await authenticated(env, secret);
  if (stop) return stop;
  if (!exactly(input, FIELDS.reinstate)) return refusal('bad_request');
  const { rid, suspension_id: suspensionId, nonce } = input;
  if (!isId('r', rid) || !isId('s', suspensionId) || parseNonce(nonce) === null) return refusal('bad_request');
  const result = await protectedChange(binding, {
    action: 'reinstate', by: OPERATOR, scope: IDENTITY, nonce,
    params: { rid, suspension_id: suspensionId }, values: { rid, suspension_id: suspensionId },
    from: [HELD, TARGET],
    event: { subject: '@rid', suspension_id: '@suspension_id', gen: 'target.gen + 1', tv: 'target.tv' },
    checks: [{ error: 'suspension_not_found', sql: 'held.rid = @rid' }],
    effects: REINSTATE, post: REINSTATED,
  });
  return done(result);
}
