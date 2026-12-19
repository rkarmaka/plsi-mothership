// Projection generations (contracts/COORD.md §4.13; 008F Phase A F16; 008F.2 review finding; 008F.4, decided
// 2026-12-18). No route uses it yet. Each kind's public projection has a desired generation (migration 0011): a count
// that rises by one with each event that opens or ends a publication of the kind, or refreshes it. Each such event
// writes its generation's own projection_sync effect, so each generation has its own five attempts
// (COORD.execution.attempts; 20 structural) and no effect lives for the projection's whole life. Redundant syncs
// coalesce at claim: a sync whose generation is no longer the latest is cancelled ('inapplicable') without an attempt
// or an external call (coord-effects.js APPLICABLE), and only one generation's sync is in flight per kind at a time
// (FREE). A newer generation is never dropped: it has its own effect, waiting while an older one is in flight.
// - refreshProjection: an effective steward of the kind advances the generation without changing any publication
//   (decided 2026-12-18), so a projection whose latest generation's sync failed, was exhausted or cancelled, or can no
//   longer be reopened, converges again with a fresh effect and budget. Nothing is reset: every earlier attempt stays.
// - reportProjection: the relay-side sync (coord-projection.js writeProjection) built and wrote the document of a
//   generation at least the effect's own and at most the kind's latest; the caller's own current attempt closes
//   succeeded with that observed generation and the document's digest, and the effect is done.
// - observeProjection: an expired or unknown attempt of a generation's sync resolved by finding the kind's pointer at
//   that generation or a later one (present). Absence, drift and conflicts go through observeEffect
//   (coord-execution.js), which never records a sync of a generation present.
// A stale generation is never treated as current because an external write succeeded: an attempt records the
// generation it wrote, the claim cancels a superseded one, a done one is reopened only while it is the latest, and the
// read path (coord-projection.js servedProjection) checks the pointer against the database's latest generation and
// current eligibility. Exact state (§10.1): ids, the expected generation (refresh) and state (observation) are in the
// fingerprint and compared inside the transaction. Replays write nothing. Statements: refresh 7, report 7,
// observation 9 (a lapse) or 7.
import { CURRENT, answered, protectedChange } from './coord-op.js';
import { parseNonce } from './coord-codes.js';
import { exactly } from './coord-fields.js';
import { isId } from './coord-ids.js';
import { domainFor } from './coord-domains.js';
import { publicationOutbox } from './coord-effects.js';
import { IS_STEWARD, STEWARD } from './coord-issue.js';
import { generated, generation } from './coord-publications.js';
import { executorCheck, scopedTo } from './executor-auth.js';
import { actorCheck } from './research-auth.js';

const KIND = /^[a-z][a-z0-9_]{0,31}$/;
const DOCUMENT = /^sha256:[0-9a-f]{64}$/;
const refusal = (error) => answered({ ok: false, outcome: 'refused', error });
const gen = (n) => Number.isSafeInteger(n) && n >= 0;
const FIELDS = Object.freeze({
  refresh: Object.freeze(['kind', 'generation', 'nonce']),
  report: Object.freeze(['kind', 'effect_id', 'attempt_id', 'generation', 'document', 'nonce']),
  observe: Object.freeze(['kind', 'effect_id', 'attempt_id', 'state', 'generation', 'document', 'nonce']),
});
const LATEST = '(SELECT coalesce(max(lg.generation), 0) FROM coord_projection_generations AS lg '
  + 'WHERE lg.kind = @scope_kind)';
const SYNC = "LEFT JOIN coord_effects AS f ON f.id = @effect_id AND f.kind = @scope_kind AND f.type = 'projection_sync' "
  + 'AND f.generation IS NOT NULL';
const ATTEMPT = 'LEFT JOIN coord_effect_attempts AS a ON a.id = @attempt_id AND a.effect_id = @effect_id';
const FOUND = { error: 'effect_not_found', sql: `f.id IS NOT NULL AND ${scopedTo('f')}`, replay: true };
const IN_RANGE = { error: 'evidence_mismatch', sql: `@generation >= f.generation AND @generation <= ${LATEST}` };
const MOVED = (state) => [`(SELECT count(*) FROM coord_effects AS m, ${CURRENT} AND m.last_event = ev.id) = 1`,
  `EXISTS (SELECT 1 FROM coord_effects AS f, ${CURRENT} AND f.id = @effect_id AND f.id = ev.effect_id `
    + `AND f.last_event = ev.id AND f.updated_at = ev.at AND f.state = '${state}' AND f.result IS NULL `
    + 'AND f.attempt = @attempt_id)'];
const by = (cred, kind) => executorCheck(cred, { scope: 'kind', kind });

// Advances a kind's projection generation. cred: from credential(). input: {kind, generation, nonce}, exactly;
// generation: the kind's latest generation the caller expects (0 before the first). Before any store call:
// bad_request, kind_unsupported, publication_unsupported. Then the runner's refusals, then, in order: not_steward (also
// on a replay); state_changed (another latest generation); no_change (a sync of a generation of the kind is pending,
// claimed, unknown or blocked: it converges, or needs a steward's requeue, first); id_collision. External on success:
// {ok, replay, kind, generation}: the new one.
export async function refreshProjection(binding, domains, cred, input) {
  if (!exactly(input, FIELDS.refresh) || typeof input.kind !== 'string' || !KIND.test(input.kind)
    || !gen(input.generation) || parseNonce(input.nonce) === null) return refusal('bad_request');
  const domain = domainFor(domains, input.kind);
  if (!domain) return refusal('kind_unsupported');
  if (domain.publication === 'none') return refusal('publication_unsupported');
  const { kind, generation: expected, nonce } = input;
  const box = publicationOutbox({ opens: false });
  const result = await protectedChange(binding, {
    action: 'projection_refresh', by: actorCheck(cred, { scope: 'kind', kind }), nonce,
    params: { generation: expected }, values: { generation: expected, ...box.values },
    from: [STEWARD], event: { grant_id: 'issuer.grant_id', role: "'steward'" },
    checks: [IS_STEWARD, { error: 'state_changed', sql: `${LATEST} = @generation` },
      { error: 'no_change', sql: 'NOT EXISTS (SELECT 1 FROM coord_effects AS lf WHERE lf.kind = @scope_kind '
        + "AND lf.type = 'projection_sync' AND lf.generation IS NOT NULL "
        + "AND lf.state IN ('pending', 'claimed', 'unknown', 'blocked'))" }, ...box.checks],
    effects: [generation(null), box.effect],
    post: [...generated(1), `(SELECT g.generation FROM coord_projection_generations AS g, ${CURRENT} `
      + 'AND g.create_event = ev.id) = @generation + 1', ...box.post],
  });
  return answered(result, result.ok ? { replay: result.outcome === 'replayed', kind: result.event.kind,
    generation: expected + 1 } : {});
}

// Reports the caller's own current attempt of a generation's sync as succeeded. cred: from executorCredential().
// input: exactly FIELDS.report: generation the one the relay built and wrote; document its 'sha256:<hex>' digest.
// Before any store call: bad_request. Then the runner's refusals, then, in order: effect_not_found (not a sync of a
// generation in the caller's scope; also on a replay); attempt_stale; not_attempt_owner; attempt_closed;
// evidence_mismatch (below the effect's generation or above the kind's latest). External on success: {ok, replay, kind,
// effect_id, attempt_id, generation}.
export async function reportProjection(binding, cred, input) {
  if (!exactly(input, FIELDS.report) || typeof input.kind !== 'string' || !KIND.test(input.kind)
    || !isId('f', input.effect_id) || !isId('a', input.attempt_id) || !gen(input.generation) || input.generation < 1
    || typeof input.document !== 'string' || !DOCUMENT.test(input.document) || parseNonce(input.nonce) === null) {
    return refusal('bad_request');
  }
  const { kind, nonce, ...rest } = input;
  const result = await protectedChange(binding, {
    action: 'effect_report', by: by(cred, kind), nonce, params: { outcome: 'synced', ...rest }, values: { ...rest },
    from: [SYNC, ATTEMPT], event: { executor_id: '@actor_xid', effect_id: 'f.id', attempt_id: 'a.id' },
    checks: [FOUND,
      { error: 'attempt_stale', sql: 'f.attempt = @attempt_id AND a.id IS NOT NULL' },
      { error: 'not_attempt_owner', sql: 'a.executor = @actor_xid' },
      { error: 'attempt_closed', sql: "a.outcome IS NULL AND f.state = 'claimed'" }, IN_RANGE],
    effects: [
      { rows: 1, sql: "UPDATE coord_effect_attempts SET outcome = 'succeeded', external_ref = @document, "
        + `observed_generation = @generation, closed_at = ev.at, close_event = ev.id FROM ${CURRENT} `
        + 'AND coord_effect_attempts.id = ev.attempt_id AND coord_effect_attempts.outcome IS NULL' },
      { rows: 1, sql: "UPDATE coord_effects SET state = 'done', updated_at = ev.at, last_event = ev.id "
        + `FROM ${CURRENT} AND coord_effects.id = ev.effect_id AND coord_effects.state = 'claimed'` }],
    post: [...MOVED('done'),
      `(SELECT count(*) FROM coord_effect_attempts AS c, ${CURRENT} AND c.close_event = ev.id) = 1`,
      `EXISTS (SELECT 1 FROM coord_effect_attempts AS c, ${CURRENT} AND c.id = @attempt_id AND c.id = ev.attempt_id `
        + "AND c.executor = @actor_xid AND c.outcome = 'succeeded' AND c.failure IS NULL "
        + 'AND c.external_ref = @document AND c.observed_generation = @generation AND c.closed_at = ev.at)'],
  });
  return answered(result, result.ok ? { replay: result.outcome === 'replayed', kind: result.event.kind,
    effect_id: result.event.effect_id, attempt_id: result.event.attempt_id, generation: input.generation } : {});
}

// Resolves an expired ('claimed') or unknown attempt of a generation's sync by finding the kind's pointer at
// `generation`, at least the effect's own, naming `document`. input: exactly FIELDS.observe. Before any store call:
// bad_request. Then the runner's refusals, then, in order: effect_not_found (also on a replay); attempt_stale;
// state_changed; lease_active; evidence_mismatch. External on success: {ok, replay, kind, effect_id, attempt_id,
// generation}.
export async function observeProjection(binding, cred, input) {
  if (!exactly(input, FIELDS.observe) || typeof input.kind !== 'string' || !KIND.test(input.kind)
    || !isId('f', input.effect_id) || !isId('a', input.attempt_id) || !['claimed', 'unknown'].includes(input.state)
    || !gen(input.generation) || input.generation < 1 || typeof input.document !== 'string'
    || !DOCUMENT.test(input.document) || parseNonce(input.nonce) === null) return refusal('bad_request');
  const { kind, nonce, ...rest } = input;
  const lapse = input.state === 'claimed';
  const result = await protectedChange(binding, {
    action: 'effect_observe', by: by(cred, kind), nonce, params: { result: 'present', ...rest }, values: { ...rest },
    from: [SYNC, ATTEMPT], event: { executor_id: '@actor_xid', effect_id: 'f.id', attempt_id: 'a.id' },
    checks: [FOUND,
      { error: 'attempt_stale', sql: 'f.attempt = @attempt_id AND a.id IS NOT NULL' },
      { error: 'state_changed', sql: 'f.state = @state' },
      { error: 'lease_active', sql: "@state <> 'claimed' OR (a.outcome IS NULL AND a.expires_at <= clock.now)",
        lower: true },
      IN_RANGE],
    effects: [
      { rows: 1, sql: 'INSERT INTO coord_effect_observations (event, effect_id, attempt_id, executor, result, '
        + "external_ref, detail, observed_at, observed_generation) SELECT ev.id, ev.effect_id, ev.attempt_id, ev.actor, "
        + `'present', @document, NULL, ev.at, @generation FROM ${CURRENT}` },
      ...(lapse ? [{ rows: 1, sql: "UPDATE coord_effect_attempts SET outcome = 'lapsed', closed_at = ev.at, "
        + `close_event = ev.id FROM ${CURRENT} AND coord_effect_attempts.id = ev.attempt_id `
        + 'AND coord_effect_attempts.outcome IS NULL' }] : []),
      { rows: 1, sql: "UPDATE coord_effects SET state = 'done', result = NULL, updated_at = ev.at, last_event = ev.id "
        + `FROM ${CURRENT} AND coord_effects.id = ev.effect_id AND coord_effects.state = @state` }],
    post: [...MOVED('done'),
      `(SELECT count(*) FROM coord_effect_attempts AS c, ${CURRENT} AND c.close_event = ev.id) = ${lapse ? 1 : 0}`,
      `(SELECT count(*) FROM coord_effect_observations AS o, ${CURRENT} AND o.event = ev.id `
        + "AND o.effect_id = @effect_id AND o.attempt_id = @attempt_id AND o.executor = @actor_xid AND o.result = 'present' "
        + 'AND o.external_ref = @document AND o.observed_generation = @generation AND o.observed_at = ev.at) = 1'],
  });
  return answered(result, result.ok ? { replay: result.outcome === 'replayed', kind: result.event.kind,
    effect_id: result.event.effect_id, attempt_id: result.event.attempt_id, generation: input.generation } : {});
}
