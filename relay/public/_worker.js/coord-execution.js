// Execution (contracts/COORD.md §4.10, §4.11; 008F Phase A F5, F6 and F17; 008F.2): an executor's claim of an effect,
// its report of the attempt it holds, and its observation of external state. No route uses it yet.
// Each is one protected change (coord-op.js) by an executor credential (executor-auth.js), in the executor's one kind,
// on an effect of that kind and of a type it holds, through migration 0009's rules, which bind every transition below
// on their own. Nothing here calls a provider: the executor runs the external operation between its claim and its
// report, and its provider adapter (relay/test/fake-provider.js, synthetic) decides what it found.
// - Claim: an exact pending effect, by its expected attempt count. One new attempt (a_, random), numbered attempts + 1,
//   open, with a lease ending at the earlier of COORD.execution.lease after the claim and the executor's own expiry
//   (approved 2026-12-17): the lease is the database's execution authority and never outlives the executor that holds
//   it (no minimum but the database's). The answer gives the exact expiry, read back from the attempt. An effect no
//   longer applicable (coord-effects.js APPLICABLE: a snapshot not of the undecided head or already verified; a share
//   of an ended publication; an unshare while a live publication exposes the snapshot; a superseded generation's sync)
//   is cancelled ('inapplicable'), starting no attempt; an ineligible share or a busy target waits (WAITS).
// - Report: the outcome of the caller's own current, open attempt: succeeded (done; a snapshot and a sync of a
//   generation only with their evidence: coord-snapshots.js, coord-projection.js), unknown (unknown, never retried
//   before an observation), failed with a code from the fixed list (config.js): a terminal code, or a retryable one on
//   the last allowed attempt, fails the effect with that code; a retryable one before it makes the effect pending again
//   after a backoff of COORD.execution.backoff doubled per attempt, capped at backoffMax. The class comes from the
//   code, never from a provider's own text. A report after the lease ended is accepted while the attempt is still
//   current and open (Phase A §6.3: the best evidence there is); once an observation lapsed it, or another attempt
//   replaced it, the report is refused. A share landing after its publication ended is recorded; its unshare follows.
// - Observe: what the executor found by the effect's identity, for the effect's current attempt (a_) and its expected
//   state. claimed, once the lease has ended (the attempt closes 'lapsed'), and unknown: present -> done; absent ->
//   pending after the backoff, or failed ('attempts_exhausted') on the last allowed attempt; conflict, duplicate or
//   drift -> blocked, for a steward. done, of a sync, share or unshare while it still applies (008F.4): absent or drift
//   -> pending at once. A snapshot (its evidence: conflict, partial) and a generation's sync (its generation:
//   coord-generations.js) are never present here. An adapter that cannot tell records nothing; absence counts only when
//   no earlier operation can still land (fake-provider.js).
// Exact state (§10.1): a claim names the attempt count it expects, a report and an observation the exact attempt, an
// observation also the state; each is compared inside the transaction, so a request left unresolved never applies to a
// later state. Replays: the identical request after a commit is answered from its event while the runner's checks hold
// and the effect is still in the executor's scope; nothing consumed by the change is checked again, and a replay writes
// nothing. A claim, replays included, is refused while execution is held (held()). Statements: claim 7, report 7,
// observe 9 (a lapse) or 7.
import { COORD } from './config.js';
import { CURRENT, answered, protectedChange } from './coord-op.js';
import { parseNonce } from './coord-codes.js';
import { exactly } from './coord-fields.js';
import { isId, newId } from './coord-ids.js';
import { CommittedViolation, StoreError, stmt, store } from './coord-store.js';
import { APPLICABLE, REOPENABLE, WAITS } from './coord-effects.js';
import { executorCheck, scopedTo } from './executor-auth.js';

const KIND = /^[a-z][a-z0-9_]{0,31}$/;
const X = COORD.execution;
const refusal = (error) => answered({ ok: false, outcome: 'refused', error });

// The deployment-level execution hold (F17, decided 2026-12-17): a variable outside the database, so that it survives
// a database restore. Any value holds, and only its absence releases; so does an environment that is not an object
// (fail closed). While held, no claim is answered (its replays included) and no effect is requeued
// (coord-effect-controls.js); reports, observations and cancellations stay accepted. It stops no external operation
// already running. Only the deployment's operator sets or removes it.
export const HOLD = 'COORD_EXECUTION_HOLD';
export const held = (env) => env === null || typeof env !== 'object' || env[HOLD] !== undefined;

// The types with an execution definition (all four since 008F.4), and those a done-effect observation reopens; those
// whose success needs its own report (a snapshot's evidence, a generation's sync's generation).
export const EXECUTABLE = Object.freeze(['artifact_snapshot', 'projection_sync', 'snapshot_share', 'snapshot_unshare']);
const REOPENS = "('projection_sync', 'snapshot_share', 'snapshot_unshare')";
const EVIDENCED = "(f.type = 'artifact_snapshot' OR (f.type = 'projection_sync' AND f.generation IS NOT NULL))";
const FAILURES = Object.freeze([...X.retryable, ...X.terminal]);
// What an observation may say besides its result: conflict's kind, the only detail (partial: some steps applied;
// mismatch: an object inconsistent with the effect's parameters). A reference names what was found; it is the
// executor's report, never a credential, a URL or a provider's body.
const DETAILS = Object.freeze(['partial', 'mismatch']);
const RESULTS = Object.freeze(['present', 'absent', 'conflict', 'duplicate', 'drift']);
const REF = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$/;
export const isRef = (r) => typeof r === 'string' && REF.test(r) && !r.includes('//');

const FIELDS = Object.freeze({
  claim: Object.freeze(['kind', 'effect_id', 'attempts', 'nonce']),
  report: Object.freeze(['kind', 'effect_id', 'attempt_id', 'outcome', 'failure', 'external_ref', 'nonce']),
  observe: Object.freeze(['kind', 'effect_id', 'attempt_id', 'state', 'result', 'external_ref', 'detail', 'nonce']),
});
const formed = (input, names, valid) => exactly(input, names) && typeof input.kind === 'string'
  && KIND.test(input.kind) && isId('f', input.effect_id) && parseNonce(input.nonce) !== null && valid(input);

// The effect, of the executor's kind; the attempt the request names, of that effect.
const EFFECT = 'LEFT JOIN coord_effects AS f ON f.id = @effect_id AND f.kind = @scope_kind';
const ATTEMPT = 'LEFT JOIN coord_effect_attempts AS a ON a.id = @attempt_id AND a.effect_id = @effect_id';
// Of the kind and of a type the executor holds; an effect outside that scope is not found, so an executor learns
// nothing of another kind's or another type's effects.
const FOUND = { error: 'effect_not_found', sql: `f.id IS NOT NULL AND ${scopedTo('f')}`, replay: true };
// Before commit, the change moved exactly one effect: the one named.
const ONE_MOVED = `(SELECT count(*) FROM coord_effects AS m, ${CURRENT} AND m.last_event = ev.id) = 1`;
const MOVED = (cond) => `EXISTS (SELECT 1 FROM coord_effects AS f, ${CURRENT} AND f.id = @effect_id `
  + `AND f.id = ev.effect_id AND f.last_event = ev.id AND f.updated_at = ev.at AND ${cond})`;
const CLOSED_BY_EVENT = `(SELECT count(*) FROM coord_effect_attempts AS c, ${CURRENT} AND c.close_event = ev.id)`;
// The next try's earliest time after attempt n failed or was found absent: base << (n - 1), capped (F6).
const backoff = (n) => `ev.at + min(@backoff << (${n} - 1), @backoff_max)`;
const POLICY = Object.freeze({ max_attempts: X.attempts, backoff: X.backoff, backoff_max: X.backoffMax });

const by = (cred, kind) => executorCheck(cred, { scope: 'kind', kind });

// Claims an exact pending effect. cred: from executorCredential(). env: the deployment's environment (the hold). input:
// {kind, effect_id, attempts, nonce}, exactly; attempts: the count the caller expects the effect to have. Before any
// store call: bad_request, then execution_held. Then the runner's refusals (the executor credential's included), then,
// in order: effect_not_found (also on a replay); effect_unsupported (a type without an execution definition);
// state_changed (not pending with exactly the expected attempts and no open attempt: claimed, lease expired or not,
// unknown, blocked, done, failed, cancelled, or another count); attempts_exhausted (COORD.execution.attempts reached);
// effect_not_due (its retry time has not arrived); publication_ineligible (an applicable share whose publication's
// sealed consenter is not in good standing: it waits); target_busy (applicable, and another operation on its target is
// in flight: try later); id_collision. External on success: {ok, replay, kind, effect_id, state, attempt}: state
// 'claimed' with attempt {attempt_id, n, claimed_at, expires_at}, or 'cancelled' with attempt null when the effect was
// no longer applicable. outcome_unknown also when the change committed but the attempt could not be read back: send the
// identical request again. The answer, fresh or replayed, acknowledges the committed claim (state: what that claim set,
// not the effect's state now); it is never execution authority. Before any external call the executor confirms current
// authority: the identical request again (the hold, its credential), then a fresh read (the effect claimed, this
// attempt current, its own, open, its lease running): narrowing the race (COORD.md §4.11).
export async function claimEffect(binding, env, cred, input) {
  if (!formed(input, FIELDS.claim, (i) => Number.isSafeInteger(i.attempts) && i.attempts >= 0 && i.attempts < 20)) {
    return refusal('bad_request');
  }
  if (held(env)) return refusal('execution_held');
  const { kind, effect_id: effectId, attempts, nonce } = input;
  const result = await protectedChange(binding, {
    action: 'effect_claim', by: by(cred, kind), nonce, params: { effect_id: effectId, attempts },
    values: { effect_id: effectId, attempts, attempt_id: newId('a'), lease: X.lease, max_attempts: X.attempts },
    from: [EFFECT],
    event: { executor_id: '@actor_xid', effect_id: 'f.id', attempt_id: `CASE WHEN ${APPLICABLE} THEN @attempt_id END` },
    checks: [FOUND,
      { error: 'effect_unsupported', sql: `f.type IN (${EXECUTABLE.map((t) => `'${t}'`).join(', ')})` },
      { error: 'state_changed', sql: "f.state = 'pending' AND f.attempts = @attempts AND NOT EXISTS (SELECT 1 "
        + 'FROM coord_effect_attempts AS o WHERE o.effect_id = f.id AND o.outcome IS NULL)' },
      { error: 'attempts_exhausted', sql: 'f.attempts < @max_attempts' },
      { error: 'effect_not_due', sql: 'f.not_before <= clock.now', lower: true },
      ...WAITS,
      { error: 'id_collision', sql: 'NOT EXISTS (SELECT 1 FROM coord_effect_attempts WHERE id = @attempt_id)' }],
    effects: [
      { rows: `(SELECT ev.attempt_id IS NOT NULL FROM ${CURRENT})`,
        sql: 'INSERT INTO coord_effect_attempts (id, effect_id, n, executor, claimed_at, expires_at, claim_event) '
          + 'SELECT ev.attempt_id, ev.effect_id, f.attempts + 1, ev.actor, ev.at, min(ev.at + @lease, x.expires_at), '
          + `ev.id FROM coord_effects AS f, coord_executors AS x, ${CURRENT} AND ev.attempt_id IS NOT NULL `
          + 'AND f.id = ev.effect_id AND x.id = ev.actor' },
      { rows: 1, sql: "UPDATE coord_effects SET state = CASE WHEN ev.attempt_id IS NULL THEN 'cancelled' "
        + "ELSE 'claimed' END, attempts = coord_effects.attempts + (ev.attempt_id IS NOT NULL), "
        + 'attempt = coalesce(ev.attempt_id, coord_effects.attempt), '
        + "result = CASE WHEN ev.attempt_id IS NULL THEN 'inapplicable' END, updated_at = ev.at, last_event = ev.id "
        + `FROM ${CURRENT} AND coord_effects.id = ev.effect_id AND coord_effects.state = 'pending'` }],
    post: [ONE_MOVED,
      // the effect: claimed by this attempt when applicable, else cancelled as inapplicable, with no attempt
      MOVED(`(ev.attempt_id IS NOT NULL) = ${APPLICABLE} AND CASE WHEN ev.attempt_id IS NULL `
        + "THEN f.state = 'cancelled' AND f.result = 'inapplicable' AND f.attempts = @attempts "
        + "ELSE f.state = 'claimed' AND f.result IS NULL AND f.attempts = @attempts + 1 AND f.attempt = ev.attempt_id "
        + 'AND ev.attempt_id = @attempt_id END'),
      // the attempts this event started: exactly that one, open, the caller's, numbered next, its lease exact
      `(SELECT count(*) FROM coord_effect_attempts AS s, ${CURRENT} AND s.claim_event = ev.id) `
        + `= (SELECT ev.attempt_id IS NOT NULL FROM ${CURRENT})`,
      `NOT EXISTS (SELECT 1 FROM coord_effect_attempts AS s, ${CURRENT} AND s.claim_event = ev.id AND NOT (`
        + 's.id = @attempt_id AND s.effect_id = @effect_id AND s.n = @attempts + 1 AND s.executor = @actor_xid '
        + 'AND s.claimed_at = ev.at AND s.outcome IS NULL AND s.expires_at = min(ev.at + @lease, '
        + '(SELECT sx.expires_at FROM coord_executors AS sx WHERE sx.id = @actor_xid))))'],
  });
  if (!result.ok) return answered(result);
  const ev = result.event;
  const fields = { replay: result.outcome === 'replayed', kind: ev.kind, effect_id: ev.effect_id };
  if (ev.attempt_id === null) return answered(result, { ...fields, state: 'cancelled', attempt: null });
  // The attempt's claim fields are immutable, so this read gives exactly what the change wrote. It decides nothing.
  let rows;
  try {
    rows = await store(binding).all(stmt('SELECT n, claimed_at, expires_at FROM coord_effect_attempts '
      + 'WHERE id = @id AND effect_id = @effect_id AND executor = @xid AND claim_event = @claim', { id: ev.attempt_id,
      effect_id: ev.effect_id, xid: ev.actor, claim: ev.id }));
  } catch (e) {
    if (e instanceof StoreError || e instanceof CommittedViolation) return answered({ ok: false, outcome: 'unknown' });
    throw e;
  }
  const [a] = rows;
  if (rows.length !== 1 || !Number.isSafeInteger(a?.n) || !Number.isSafeInteger(a.expires_at)) {
    return answered({ ok: false, outcome: 'inconsistent', violation: 'bad_event' });
  }
  return answered(result, { ...fields, state: 'claimed', attempt: { attempt_id: ev.attempt_id, n: a.n,
    claimed_at: a.claimed_at, expires_at: a.expires_at } });
}

// Reports the outcome of the caller's own current attempt. input: {kind, effect_id, attempt_id, outcome, failure,
// external_ref, nonce}, exactly: outcome 'succeeded', 'failed' or 'unknown'; failure a code of COORD.execution's lists
// exactly when failed, else null; external_ref the provider object's reference (isRef) or null, and only when
// succeeded. Before any store call: bad_request. Then the runner's refusals, then, in order: effect_not_found (also on
// a replay); attempt_stale (not the effect's current attempt: replaced, or unknown); not_attempt_owner (another
// executor's attempt: a replacement never reports for the original); attempt_closed (already reported, or lapsed by an
// observation); evidence_required (an artifact_snapshot or a generation's sync succeeded). External: {ok, replay, kind,
// effect_id, attempt_id, outcome}.
export async function reportAttempt(binding, cred, input) {
  if (!formed(input, FIELDS.report, (i) => isId('a', i.attempt_id)
    && ['succeeded', 'failed', 'unknown'].includes(i.outcome)
    && (i.outcome === 'failed' ? FAILURES.includes(i.failure) : i.failure === null)
    && (i.external_ref === null || (i.outcome === 'succeeded' && isRef(i.external_ref))))) {
    return refusal('bad_request');
  }
  const { kind, effect_id: effectId, attempt_id: attemptId, outcome, failure, external_ref: ref, nonce } = input;
  const retry = 'coord_effects.attempts < @max_attempts AND @retry = 1';
  const result = await protectedChange(binding, {
    action: 'effect_report', by: by(cred, kind), nonce,
    params: { effect_id: effectId, attempt_id: attemptId, outcome, ...(failure ? { failure } : {}),
      ...(ref ? { external_ref: ref } : {}) },
    values: { effect_id: effectId, attempt_id: attemptId, outcome, failure, external_ref: ref,
      retry: X.retryable.includes(failure) ? 1 : 0, ...POLICY },
    from: [EFFECT, ATTEMPT],
    event: { executor_id: '@actor_xid', effect_id: 'f.id', attempt_id: 'a.id' },
    checks: [FOUND,
      { error: 'attempt_stale', sql: 'f.attempt = @attempt_id AND a.id IS NOT NULL' },
      { error: 'not_attempt_owner', sql: 'a.executor = @actor_xid' },
      { error: 'attempt_closed', sql: "a.outcome IS NULL AND f.state = 'claimed'" },
      { error: 'evidence_required', sql: `NOT ${EVIDENCED} OR @outcome <> 'succeeded'` }],
    effects: [
      { rows: 1, sql: 'UPDATE coord_effect_attempts SET outcome = @outcome, failure = @failure, '
        + 'external_ref = @external_ref, closed_at = ev.at, close_event = ev.id '
        + `FROM ${CURRENT} AND coord_effect_attempts.id = ev.attempt_id AND coord_effect_attempts.outcome IS NULL` },
      { rows: 1, sql: "UPDATE coord_effects SET state = CASE @outcome WHEN 'succeeded' THEN 'done' "
        + `WHEN 'unknown' THEN 'unknown' ELSE CASE WHEN ${retry} THEN 'pending' ELSE 'failed' END END, `
        + `result = CASE WHEN @outcome = 'failed' AND NOT (${retry}) THEN @failure END, `
        + `not_before = CASE WHEN @outcome = 'failed' AND ${retry} THEN ${backoff('coord_effects.attempts')} `
        + 'ELSE coord_effects.not_before END, updated_at = ev.at, last_event = ev.id '
        + `FROM ${CURRENT} AND coord_effects.id = ev.effect_id AND coord_effects.state = 'claimed'` }],
    post: [ONE_MOVED, `${CLOSED_BY_EVENT} = 1`,
      `EXISTS (SELECT 1 FROM coord_effect_attempts AS c, ${CURRENT} AND c.id = @attempt_id AND c.id = ev.attempt_id `
        + 'AND c.effect_id = @effect_id AND c.executor = @actor_xid AND c.outcome = @outcome AND c.failure IS @failure '
        + 'AND c.external_ref IS @external_ref AND c.closed_at = ev.at AND c.close_event = ev.id)',
      MOVED('f.attempt = @attempt_id AND f.attempts = (SELECT c.n FROM coord_effect_attempts AS c '
        + "WHERE c.id = @attempt_id) AND CASE @outcome WHEN 'succeeded' THEN f.state = 'done' AND f.result IS NULL "
        + "WHEN 'unknown' THEN f.state = 'unknown' AND f.result IS NULL "
        + "ELSE CASE WHEN f.attempts < @max_attempts AND @retry = 1 THEN f.state = 'pending' AND f.result IS NULL "
        + `AND f.not_before = ${backoff('f.attempts')} ELSE f.state = 'failed' AND f.result = @failure END END`)],
  });
  return answered(result, result.ok ? { replay: result.outcome === 'replayed', kind: result.event.kind,
    effect_id: result.event.effect_id, attempt_id: result.event.attempt_id, outcome } : {});
}

// The effect's new lifecycle fields after an observation, by the state observed and the result (each a fixed text).
function observed(state, result) {
  if (state === 'done') return "state = 'pending', result = NULL, not_before = ev.at";
  if (result === 'present') return "state = 'done', result = NULL";
  if (result !== 'absent') return "state = 'blocked', result = @result";
  const left = 'coord_effects.attempts < @max_attempts';
  return `state = CASE WHEN ${left} THEN 'pending' ELSE 'failed' END, `
    + `result = CASE WHEN ${left} THEN NULL ELSE 'attempts_exhausted' END, `
    + `not_before = CASE WHEN ${left} THEN ${backoff('coord_effects.attempts')} ELSE coord_effects.not_before END`;
}
const EXPECTED = "CASE WHEN @state = 'done' THEN f.state = 'pending' AND f.result IS NULL AND f.not_before = ev.at "
  + "WHEN @result = 'present' THEN f.state = 'done' AND f.result IS NULL "
  + "WHEN @result <> 'absent' THEN f.state = 'blocked' AND f.result = @result "
  + "WHEN f.attempts < @max_attempts THEN f.state = 'pending' AND f.result IS NULL "
  + `AND f.not_before = ${backoff('f.attempts')} ELSE f.state = 'failed' AND f.result = 'attempts_exhausted' END`;

// Records what the caller found about an effect's external state, and moves the effect accordingly. input: {kind,
// effect_id, attempt_id, state, result, external_ref, detail, nonce}, exactly: attempt_id the effect's current attempt;
// state the effect's current state, 'claimed', 'unknown' or 'done'; result 'present', 'absent', 'conflict',
// 'duplicate' or 'drift'; external_ref what was found (isRef) or null, never with absent; detail 'partial' or
// 'mismatch' with conflict only, else null. Before any store call: bad_request. Then the runner's refusals, then, in
// order: effect_not_found (also on a replay); attempt_stale (not the effect's current attempt); state_changed (the
// effect is not in the state named); lease_active (claimed, and its lease has not ended); observation_unsupported (a
// done snapshot, a done effect that no longer applies or a share waiting on eligibility, or found present, in conflict
// or duplicated; a snapshot or a generation's sync found present); attempts_exhausted (reopening a done effect that has
// had COORD.execution.attempts). External on success: {ok, replay, kind, effect_id, attempt_id, result}.
export async function observeEffect(binding, cred, input) {
  if (!formed(input, FIELDS.observe, (i) => isId('a', i.attempt_id) && ['claimed', 'unknown', 'done'].includes(i.state)
    && RESULTS.includes(i.result) && (i.external_ref === null || (i.result !== 'absent' && isRef(i.external_ref)))
    && (i.detail === null || (i.result === 'conflict' && DETAILS.includes(i.detail))))) {
    return refusal('bad_request');
  }
  const { kind, effect_id: effectId, attempt_id: attemptId, state, result: found, external_ref: ref, detail,
    nonce } = input;
  const lapse = state === 'claimed';
  const result = await protectedChange(binding, {
    action: 'effect_observe', by: by(cred, kind), nonce,
    params: { effect_id: effectId, attempt_id: attemptId, state, result: found, ...(ref ? { external_ref: ref } : {}),
      ...(detail ? { detail } : {}) },
    values: { effect_id: effectId, attempt_id: attemptId, state, result: found, external_ref: ref, detail, ...POLICY },
    from: [EFFECT, ATTEMPT],
    event: { executor_id: '@actor_xid', effect_id: 'f.id', attempt_id: 'a.id' },
    checks: [FOUND,
      { error: 'attempt_stale', sql: 'f.attempt = @attempt_id AND a.id IS NOT NULL' },
      { error: 'state_changed', sql: 'f.state = @state' },
      { error: 'lease_active', sql: "@state <> 'claimed' OR (a.outcome IS NULL AND a.expires_at <= clock.now)",
        lower: true },
      { error: 'observation_unsupported', sql: `(@state <> 'done' OR (f.type IN ${REOPENS} `
        + `AND @result IN ('absent', 'drift') AND ${REOPENABLE})) AND NOT (${EVIDENCED} AND @result = 'present')` },
      { error: 'attempts_exhausted', sql: "@state <> 'done' OR f.attempts < @max_attempts" }],
    effects: [
      { rows: 1, sql: 'INSERT INTO coord_effect_observations (event, effect_id, attempt_id, executor, result, '
        + 'external_ref, detail, observed_at) SELECT ev.id, ev.effect_id, ev.attempt_id, ev.actor, @result, '
        + `@external_ref, @detail, ev.at FROM ${CURRENT}` },
      ...(lapse ? [{ rows: 1, sql: "UPDATE coord_effect_attempts SET outcome = 'lapsed', closed_at = ev.at, "
        + `close_event = ev.id FROM ${CURRENT} AND coord_effect_attempts.id = ev.attempt_id `
        + 'AND coord_effect_attempts.outcome IS NULL' }] : []),
      { rows: 1, sql: `UPDATE coord_effects SET ${observed(state, found)}, updated_at = ev.at, last_event = ev.id `
        + `FROM ${CURRENT} AND coord_effects.id = ev.effect_id AND coord_effects.state = @state` }],
    post: [ONE_MOVED, `${CLOSED_BY_EVENT} = ${lapse ? 1 : 0}`,
      `(SELECT count(*) FROM coord_effect_observations AS o, ${CURRENT} AND o.event = ev.id `
        + 'AND o.effect_id = @effect_id AND o.attempt_id = @attempt_id AND o.executor = @actor_xid '
        + 'AND o.result = @result AND o.external_ref IS @external_ref AND o.detail IS @detail '
        + 'AND o.observed_at = ev.at) = 1',
      ...(lapse ? [`EXISTS (SELECT 1 FROM coord_effect_attempts AS c, ${CURRENT} AND c.id = @attempt_id `
        + "AND c.close_event = ev.id AND c.outcome = 'lapsed' AND c.closed_at = ev.at AND c.closed_at >= c.expires_at)"]
        : []),
      MOVED(`f.attempt = @attempt_id AND ${EXPECTED}`)],
  });
  return answered(result, result.ok ? { replay: result.outcome === 'replayed', kind: result.event.kind,
    effect_id: result.event.effect_id, attempt_id: result.event.attempt_id, result: found } : {});
}
