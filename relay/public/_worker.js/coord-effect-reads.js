// Authorized execution reads (contracts/COORD.md §4.11; 008F.2; decided 2026-12-17). No route uses them yet. Each is
// one batch of reads (one transaction, so every part sees the same state): the schema and the caller's current
// authentication and authority, then the rows, filtered by the same authority in the same statement, so nothing is
// returned that the caller could not read at that moment. They write nothing and decide nothing: every change checks
// again inside its own transaction. They must read the primary database (COORD §15, P1).
// - An executor (its credential live, at its version, of the kind named, unexpired) reads only effects of its kind and
//   of the types it holds: listEffects, in one of three views (claimable; held, its own open attempts; unresolved,
//   claimed past the lease or unknown, waiting for an observation), and readEffect, one exact effect. Each item has the
//   effect's parameters (what to execute), its lifecycle fields and its current attempt; of the attempt's executor only
//   whether it is the caller (mine), never another executor's id.
// - An effective steward of the kind reads executionReport: the count of the kind's effects in each state, and the
//   effects needing a person's attention: blocked, unknown, claimed past the lease, or claimed by an executor since
//   revoked or expired, and (009B, decided 2026-12-18) every open mandatory removal: a failed, cancelled or exhausted
//   unshare whose removal is still required and carried by no later one (coord-effects.js REMOVAL), to reissue. Ids
//   only: never an effect's locator, digest, artifact name, size or media type. Of each current attempt, its
//   executor's id and status (live, revoked, expired).
// A list answers the first COORD.execution.page items in a fixed order and says whether there are more; there is no
// cursor: claims, observations and steward actions move items out of each view. Nothing here returns a credential,
// a secret, an event id, a request key or anything of another kind.
import { COORD } from './config.js';
import { answered } from './coord-op.js';
import { exactly } from './coord-fields.js';
import { isId } from './coord-ids.js';
import { SCHEMA_EXACT } from './coord.js';
import { CommittedViolation, StoreError, stmt, store } from './coord-store.js';
import { EXECUTABLE } from './coord-execution.js';
import { removalOpen } from './coord-effects.js';
import { executorCheck, executorRefusal, scopedTo } from './executor-auth.js';
import { actorCheck, actorRefusal } from './research-auth.js';
import { restrictedIn } from './coord-authority.js';

const KIND = /^[a-z][a-z0-9_]{0,31}$/;
const PAGE = COORD.execution.page;
const refusal = (error) => answered({ ok: false, outcome: 'refused', error });
const unavailable = () => answered({ ok: false, outcome: 'unavailable' });
const CLOCK = '(SELECT unixepoch() AS now) AS clock';
const STATES = Object.freeze(['pending', 'claimed', 'unknown', 'blocked', 'done', 'failed', 'cancelled']);

// One batch of reads, or null when the store failed.
async function read(binding, statements) {
  try {
    return (await store(binding).batch(statements)).map((r) => r.rows);
  } catch (e) {
    if (e instanceof StoreError || e instanceof CommittedViolation) return null;
    throw e;
  }
}
const bool = (v) => v === 1;

// The executor's views: their condition over f (the effect) and a (its current attempt), and their order.
const VIEWS = Object.freeze({
  claimable: [`f.state = 'pending' AND f.not_before <= clock.now AND f.attempts < @max_attempts AND f.type IN (${
    EXECUTABLE.map((t) => `'${t}'`).join(', ')})`, 'f.not_before, f.created_at, f.id'],
  held: ["f.state = 'claimed' AND a.outcome IS NULL AND a.executor = @actor_xid", 'a.expires_at, f.id'],
  unresolved: ["((f.state = 'claimed' AND a.outcome IS NULL AND a.expires_at <= clock.now) OR f.state = 'unknown')",
    'f.updated_at, f.id'],
});
const ITEM = 'f.id, f.type, f.state, f.attempts, f.not_before, f.result, f.created_at, f.updated_at, f.project_id, '
  + 'f.subject_id, f.version_id, f.artifact, f.locator, f.expected_sha256, f.expected_bytes, f.media_type, '
  + 'a.id AS a_id, a.n AS a_n, a.claimed_at AS a_claimed_at, a.expires_at AS a_expires_at, a.outcome AS a_outcome, '
  + 'a.external_ref AS a_external_ref, a.executor = @actor_xid AS a_mine';
const itemOf = (r) => Object.freeze({ effect_id: r.id, type: r.type, state: r.state, attempts: r.attempts,
  not_before: r.not_before, result: r.result, created_at: r.created_at, updated_at: r.updated_at,
  project_id: r.project_id, subject_id: r.subject_id, version_id: r.version_id, artifact: r.artifact,
  locator: r.locator, expected_sha256: r.expected_sha256, expected_bytes: r.expected_bytes, media_type: r.media_type,
  attempt: r.a_id === null ? null : Object.freeze({ attempt_id: r.a_id, n: r.a_n, claimed_at: r.a_claimed_at,
    expires_at: r.a_expires_at, outcome: r.a_outcome, external_ref: r.a_external_ref, mine: bool(r.a_mine) }) });

// The executor's authentication and the rows of `where`, in one batch: [refusal] or [null, rows].
async function executorRead(binding, cred, kind, where, order, limit, extra = {}) {
  const check = executorCheck(cred, { scope: 'kind', kind });
  const values = check.bind({ max_attempts: COORD.execution.attempts, limit, ...extra });
  const pick = (sql) => Object.fromEntries([...new Set([...sql.matchAll(/@(\w+)/g)].map((m) => m[1]))]
    .map((n) => [n, values[n]]));
  const auth = `SELECT ${SCHEMA_EXACT} AS schema_ok, x.tv, x.kind, x.revoked_at IS NOT NULL AS revoked, `
    + `x.expires_at <= clock.now AS expired FROM ${CLOCK} LEFT JOIN coord_executors AS x ON x.id = @actor_xid`;
  const rows = `SELECT ${ITEM} FROM ${CLOCK} JOIN coord_effects AS f ON f.kind = @actor_kind `
    + 'LEFT JOIN coord_effect_attempts AS a ON a.id = f.attempt '
    + `WHERE ${check.sql} AND ${scopedTo('f')} AND ${where} ORDER BY ${order} LIMIT @limit`;
  const out = await read(binding, [stmt(auth, pick(auth)), stmt(rows, pick(rows))]);
  if (!out) return [unavailable()];
  const [[me], found] = out;
  if (me?.schema_ok !== 1) return [me?.schema_ok === 0 ? refusal('coord_schema_mismatch') : unavailable()];
  const why = executorRefusal(me.tv === null ? undefined : { tv: me.tv, kind: me.kind, revoked: me.revoked === 1,
    expired: me.expired === 1 }, check.values.actor_xtv, kind);
  return why ? [refusal(why[0])] : [null, found];
}

// An executor's view of its scope. cred: from executorCredential(). input: {kind, view}, exactly: view 'claimable',
// 'held' or 'unresolved'. Refusals: bad_request (before the store), coord_schema_mismatch, then the executor
// credential's (unauthorized, credential_outdated, executor_revoked, executor_expired, executor_scope). External on
// success: {ok, kind, view, effects, more}: at most COORD.execution.page items (itemOf), more when others match.
export async function listEffects(binding, cred, input) {
  if (!exactly(input, ['kind', 'view']) || typeof input.kind !== 'string' || !KIND.test(input.kind)
    || !Object.hasOwn(VIEWS, input.view)) return refusal('bad_request');
  const [where, order] = VIEWS[input.view];
  const [stop, rows] = await executorRead(binding, cred, input.kind, where, order, PAGE + 1);
  if (stop) return stop;
  return answered({ ok: true, outcome: 'read' }, { kind: input.kind, view: input.view,
    effects: rows.slice(0, PAGE).map(itemOf), more: rows.length > PAGE });
}

// One effect of the executor's scope, in any state. input: {kind, effect_id}, exactly. Refusals as listEffects's, then
// effect_not_found (none of that id in the kind and the executor's types). External on success: {ok, kind, effect}.
export async function readEffect(binding, cred, input) {
  if (!exactly(input, ['kind', 'effect_id']) || typeof input.kind !== 'string' || !KIND.test(input.kind)
    || !isId('f', input.effect_id)) return refusal('bad_request');
  const [stop, rows] = await executorRead(binding, cred, input.kind, 'f.id = @effect_id', 'f.id', 1,
    { effect_id: input.effect_id });
  if (stop) return stop;
  if (!rows.length) return refusal('effect_not_found');
  return answered({ ok: true, outcome: 'read' }, { kind: input.kind, effect: itemOf(rows[0]) });
}

// A steward's execution report of a kind. cred: from credential() (research-auth.js). input: {kind}, exactly.
// Refusals: bad_request (before the store), coord_schema_mismatch, then the research credential's (unauthorized,
// credential_outdated, identity_revoked, identity_suspended, identity_restricted), then not_steward. External on
// success: {ok, kind, counts: {<state>: n} for every state, attention, more}: attention at most COORD.execution.page
// items, oldest change first: {effect_id, type, state, attempts, result, not_before, updated_at, project_id,
// subject_id, version_id, attempt: null or {attempt_id, n, claimed_at, expires_at, outcome, executor_id,
// executor_status: 'live' | 'revoked' | 'expired'}}.
export async function executionReport(binding, cred, input) {
  if (!exactly(input, ['kind']) || typeof input.kind !== 'string' || !KIND.test(input.kind)) {
    return refusal('bad_request');
  }
  const check = actorCheck(cred, { scope: 'kind', kind: input.kind });
  const values = check.bind({ limit: PAGE + 1, max_attempts: COORD.execution.attempts });
  const STEWARD = "EXISTS (SELECT 1 FROM coord_effective_roles WHERE rid = @actor_rid AND role = 'steward' "
    + 'AND kind = @actor_kind)';
  const pick = (sql) => Object.fromEntries([...new Set([...sql.matchAll(/@(\w+)/g)].map((m) => m[1]))]
    .map((n) => [n, values[n]]));
  const auth = `SELECT ${SCHEMA_EXACT} AS schema_ok, i.tv, i.status, `
    + `${restrictedIn('@actor_rid', '@actor_kind')} AS restricted, ${STEWARD} AS steward `
    + `FROM ${CLOCK} LEFT JOIN coord_identities AS i ON i.rid = @actor_rid`;
  const counts = 'SELECT f.state, count(*) AS n FROM coord_effects AS f '
    + `WHERE f.kind = @actor_kind AND ${check.sql} AND ${STEWARD} GROUP BY f.state ORDER BY f.state`;
  const attention = 'SELECT f.id, f.type, f.state, f.attempts, f.result, f.not_before, f.updated_at, f.project_id, '
    + 'f.subject_id, f.version_id, a.id AS a_id, a.n AS a_n, a.claimed_at AS a_claimed_at, '
    + 'a.expires_at AS a_expires_at, a.outcome AS a_outcome, a.executor AS a_executor, '
    + "CASE WHEN x.revoked_at IS NOT NULL THEN 'revoked' WHEN x.expires_at <= clock.now THEN 'expired' "
    + "ELSE 'live' END AS x_status "
    + `FROM ${CLOCK} JOIN coord_effects AS f ON f.kind = @actor_kind `
    + 'LEFT JOIN coord_effect_attempts AS a ON a.id = f.attempt LEFT JOIN coord_executors AS x ON x.id = a.executor '
    + `WHERE ${check.sql} AND ${STEWARD} AND (f.state IN ('blocked', 'unknown') OR (f.state = 'claimed' `
    + 'AND a.outcome IS NULL AND (a.expires_at <= clock.now OR x.revoked_at IS NOT NULL '
    + `OR x.expires_at <= clock.now)) OR ${removalOpen('f')}) `
    + `ORDER BY f.updated_at, f.id LIMIT @limit`;
  const out = await read(binding, [auth, counts, attention].map((s) => stmt(s, pick(s))));
  if (!out) return unavailable();
  const [[me], byState, rows] = out;
  if (me?.schema_ok !== 1) return me?.schema_ok === 0 ? refusal('coord_schema_mismatch') : unavailable();
  const why = actorRefusal(me.tv === null ? undefined : { tv: me.tv, status: me.status }, check.values.actor_tv,
    me.restricted === 1);
  if (why) return refusal(why[0]);
  if (me.steward !== 1) return refusal('not_steward');
  const tally = Object.fromEntries(STATES.map((s) => [s, 0]));
  for (const r of byState) tally[r.state] = r.n;
  return answered({ ok: true, outcome: 'read' }, { kind: input.kind, counts: Object.freeze(tally),
    attention: rows.slice(0, PAGE).map((r) => Object.freeze({ effect_id: r.id, type: r.type, state: r.state,
      attempts: r.attempts, result: r.result, not_before: r.not_before, updated_at: r.updated_at,
      project_id: r.project_id, subject_id: r.subject_id, version_id: r.version_id,
      attempt: r.a_id === null ? null : Object.freeze({ attempt_id: r.a_id, n: r.a_n, claimed_at: r.a_claimed_at,
        expires_at: r.a_expires_at, outcome: r.a_outcome, executor_id: r.a_executor, executor_status: r.x_status }) })),
    more: rows.length > PAGE });
}
