// Steward controls of effects (contracts/COORD.md §4.11; 008F Phase A F6, F17; 008F.2): an effective steward of an
// effect's kind cancels it or requeues it. No route uses it yet.
// - Cancel: a pending or blocked effect becomes cancelled ('cancelled'), for good. Neither state has an attempt open or
//   an outcome unknown: a claimed effect (its lease running or ended) and an unknown one are never cancelled, since an
//   external operation may be under way or done; they are reconciled by an observation first (coord-execution.js).
//   Cancelling records that the intent will not be executed. It undoes nothing outside: an external object a blocked
//   effect left behind (a duplicate, a partial write) is removed out of band, never by this change.
// - Requeue: a blocked effect becomes pending again, claimable at once, keeping its identity, its attempt count and
//   every earlier attempt and observation: a person found and resolved what the observation reported, and
//   re-authorizes the same intent. A blocked effect always had its latest attempt closed by that observation, so
//   requeueing never skips observe-first. The attempt bound stays: an effect that has had COORD.execution.attempts is
//   not requeued (attempts_exhausted), and claims are refused there too, so a requeue never makes an effect that can
//   never be claimed; a steward cancels it instead. No requeue while the deployment holds execution (decided
//   2026-12-17): requeueing re-authorizes execution, which resumes only once the hold is lifted.
// - Neither fabricates an observation, an attempt or an external result, and an executor runs neither.
// Each is one protected change in the kind's scope by a research credential: the runner checks the exact schema, the
// registered kind and the caller's current credential, active and unrestricted there; the caller must hold an
// effective steward grant of the kind (recorded on the event, checked again by migration 0009). The request names the
// effect's expected state (cancel) and attempt count (both), compared inside the transaction, so a stale request never
// applies to a later state. Replays: answered from the event while the runner's checks hold and the caller is still a
// steward; the effect's state was consumed and is not checked again. Statements: 5 each (one effect).
import { COORD } from './config.js';
import { CURRENT, answered, protectedChange } from './coord-op.js';
import { parseNonce } from './coord-codes.js';
import { exactly } from './coord-fields.js';
import { isId } from './coord-ids.js';
import { IS_STEWARD, STEWARD } from './coord-issue.js';
import { held } from './coord-execution.js';
import { actorCheck } from './research-auth.js';

const KIND = /^[a-z][a-z0-9_]{0,31}$/;
const refusal = (error) => answered({ ok: false, outcome: 'refused', error });
const FIELDS = Object.freeze({
  cancel: Object.freeze(['kind', 'effect_id', 'state', 'attempts', 'nonce']),
  requeue: Object.freeze(['kind', 'effect_id', 'attempts', 'nonce']),
});
const formed = (input, names, valid) => exactly(input, names) && typeof input.kind === 'string'
  && KIND.test(input.kind) && isId('f', input.effect_id) && Number.isSafeInteger(input.attempts)
  && input.attempts >= 0 && input.attempts <= 20 && parseNonce(input.nonce) !== null && valid(input);

const EFFECT = 'LEFT JOIN coord_effects AS f ON f.id = @effect_id AND f.kind = @scope_kind';
const FOUND = { error: 'effect_not_found', sql: 'f.id IS NOT NULL' };
// Before commit: the change moved exactly the effect named, to the state given, its attempts as expected, and no
// attempt of it is open.
const moved = (cond) => [`(SELECT count(*) FROM coord_effects AS m, ${CURRENT} AND m.last_event = ev.id) = 1`,
  `EXISTS (SELECT 1 FROM coord_effects AS f, ${CURRENT} AND f.id = @effect_id AND f.id = ev.effect_id `
    + `AND f.last_event = ev.id AND f.updated_at = ev.at AND f.attempts = @attempts AND ${cond} `
    + 'AND NOT EXISTS (SELECT 1 FROM coord_effect_attempts AS o WHERE o.effect_id = f.id AND o.outcome IS NULL))'];
const change = (action, cred, kind, nonce, params, { checks, set, from, to }) => ({
  action, by: actorCheck(cred, { scope: 'kind', kind }), nonce, params,
  values: { ...params, max_attempts: COORD.execution.attempts },
  from: [STEWARD, EFFECT],
  event: { effect_id: 'f.id', grant_id: 'issuer.grant_id', role: "'steward'" },
  checks: [IS_STEWARD, FOUND, ...checks],
  effects: [{ rows: 1, sql: `UPDATE coord_effects SET ${set}, updated_at = ev.at, last_event = ev.id FROM ${CURRENT} `
    + `AND coord_effects.id = ev.effect_id AND coord_effects.state IN (${from})` }],
  post: moved(to),
});
const done = (result, state) => answered(result, result.ok ? { replay: result.outcome === 'replayed',
  kind: result.event.kind, effect_id: result.event.effect_id, state } : {});

// Cancels a pending or blocked effect. cred: from credential() (research-auth.js). input: {kind, effect_id, state,
// attempts, nonce}, exactly: state 'pending' or 'blocked', the state the caller expects; attempts the count it expects.
// Before any store call: bad_request (also for any other state: a claimed or unknown effect is never cancelled). Then
// the runner's refusals, then, in order: not_steward (also on a replay); effect_not_found (none of that id in the
// kind); state_changed (not in the state named with the attempt count named). External on success: {ok, replay, kind,
// effect_id, state: 'cancelled'}.
export async function cancelEffect(binding, cred, input) {
  if (!formed(input, FIELDS.cancel, (i) => ['pending', 'blocked'].includes(i.state))) return refusal('bad_request');
  const { kind, effect_id: effectId, state, attempts, nonce } = input;
  const result = await protectedChange(binding, change('effect_cancel', cred, kind, nonce,
    { effect_id: effectId, state, attempts }, {
      checks: [{ error: 'state_changed', sql: 'f.state = @state AND f.attempts = @attempts' }],
      set: "state = 'cancelled', result = 'cancelled'", from: "'pending', 'blocked'",
      to: "f.state = 'cancelled' AND f.result = 'cancelled'" }));
  return done(result, 'cancelled');
}

// Requeues a blocked effect. env: the deployment's environment (the hold). input: {kind, effect_id, attempts, nonce},
// exactly. Before any store call: bad_request, then execution_held. Then the runner's refusals, then, in order:
// not_steward (also on a replay); effect_not_found; state_changed (not blocked with the attempt count named);
// attempts_exhausted (COORD.execution.attempts reached: cancel it instead). External on success: {ok, replay, kind,
// effect_id, state: 'pending'}.
export async function requeueEffect(binding, env, cred, input) {
  if (!formed(input, FIELDS.requeue, () => true)) return refusal('bad_request');
  if (held(env)) return refusal('execution_held');
  const { kind, effect_id: effectId, attempts, nonce } = input;
  const result = await protectedChange(binding, change('effect_requeue', cred, kind, nonce,
    { effect_id: effectId, attempts }, {
      checks: [{ error: 'state_changed', sql: "f.state = 'blocked' AND f.attempts = @attempts" },
        { error: 'attempts_exhausted', sql: 'f.attempts < @max_attempts' }],
      set: 'state = \'pending\', result = NULL, not_before = ev.at', from: "'blocked'",
      to: "f.state = 'pending' AND f.result IS NULL AND f.not_before = ev.at" }));
  return done(result, 'pending');
}
