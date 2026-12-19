// Executors (contracts/COORD.md §4.10; 008F Phase A F1 to F3; 008F.1): creation and revocation by a kind's stewards.
// No route uses it yet.
// An executor is operational infrastructure of one kind, never a research identity or a role holder: a
// coord_executors row (migration 0009) scoped to its kind and an explicit, fixed set of effect types, authenticated by
// its own executor credential (executor-auth.js). It may claim, report on and observe effects in that scope (008F.2)
// and nothing else: the runner and the database bind it to those three actions.
// - Creation: an effective steward of the kind, through their exact steward grant (recorded on the event and the row,
//   and checked by the database), names a label and the types. The executor id is drawn in the one namespace research
//   ids also use and must be new there. Its credential (version 1) is minted before the change is sent, so a relay that
//   cannot mint refuses before anything commits, and it leaves once, with the change that created the executor. The
//   identical request after a commit is acknowledged with the executor's id, never the credential: there is no
//   credential recovery, and an executor whose credential was lost is revoked and replaced (F3).
// - Lifetime: COORD.ttl.executor (90 days, decided 2026-12-16) from creation, capped by migration 0009. Rotation is by
//   replacement: create a new executor, install its credential, revoke the old one.
// - Quota: at most COORD.quota.executorsPerKind (10, decided 2026-12-17) active executors per kind, counted inside the
//   creating transaction. A revoked or expired executor keeps its row, its name and its history, but no place.
// - Revocation: any effective steward of the kind, naming the exact executor; final. It survives the end of its
//   creator's grant: kind infrastructure is revocable by any steward of the kind. It changes no effect or attempt:
//   an attempt still open stays open until its lease ends and an executor in scope observes it (008F.2).
// The credential is a bearer secret: whoever holds it acts as the executor until it is revoked or expires, within its
// kind and types only. It is kept only in the executor host's environment, never in Drive, a bot, a log or a
// repository.
import { COORD } from './config.js';
import { CURRENT, answered, protectedChange } from './coord-op.js';
import { parseNonce } from './coord-codes.js';
import { exactly } from './coord-fields.js';
import { isId, newId } from './coord-ids.js';
import { IS_STEWARD, STEWARD } from './coord-issue.js';
import { EFFECT_TYPES } from './coord-effects.js';
import { actorCheck } from './research-auth.js';
import { executorMinter } from './executor-auth.js';

const KIND = /^[a-z][a-z0-9_]{0,31}$/;
const NAME = /^[a-z0-9_-]{3,32}$/; // a label for people (migration 0009), never a credential
const VERSION = 1; // an executor's credential version: rotation is by replacement (F3; migration 0009)
const refusal = (error) => answered({ ok: false, outcome: 'refused', error });
const unavailable = () => answered({ ok: false, outcome: 'unavailable' });

// The types: a non-empty list of distinct effect types, in EFFECT_TYPES order (one spelling of each set).
const typeList = (t) => Array.isArray(t) && t.length > 0 && t.every((x) => EFFECT_TYPES.includes(x))
  && t.every((x, i) => i === 0 || EFFECT_TYPES.indexOf(t[i - 1]) < EFFECT_TYPES.indexOf(x));

const CREATE_FIELDS = Object.freeze(['kind', 'name', 'types', 'nonce']);
const REVOKE_FIELDS = Object.freeze(['kind', 'executor_id', 'nonce']);

// The executor row, then its types: the order migration 0009's rules require. Each copies the event.
const CREATED = Object.freeze([
  'EXISTS (SELECT 1 FROM coord_executors AS x JOIN coord_events AS ev ON x.create_event = ev.id '
    + 'WHERE ev.key = @key AND ev.attempt = @attempt AND x.id = @new_xid AND ev.executor_id = @new_xid '
    + `AND x.kind = @scope_kind AND x.name = @name AND x.tv = ${VERSION} AND x.types = @type_count `
    + 'AND x.created_by = @actor_rid AND x.issuer_grant = ev.grant_id AND x.created_at = ev.at '
    + 'AND x.expires_at = ev.at + @ttl AND x.revoked_at IS NULL)',
  '(SELECT count(*) FROM coord_executor_types WHERE executor = @new_xid) = @type_count',
  'NOT EXISTS (SELECT 1 FROM json_each(@types) AS t WHERE NOT EXISTS (SELECT 1 FROM coord_executor_types '
    + 'WHERE executor = @new_xid AND type = t.value))',
  'NOT EXISTS (SELECT 1 FROM coord_identities WHERE rid = @new_xid)',
  // and the kind is within its active-executor quota, the new one included
  `(SELECT count(*) FROM coord_executors AS q, ${CURRENT} AND q.kind = ev.kind AND q.revoked_at IS NULL `
    + 'AND q.expires_at > ev.at) <= @quota',
]);
// The active executors of the scope's kind: neither revoked nor expired by the guard's clock (an executor expires at
// its expires_at, as executor-auth.js and migration 0009 read it).
const ACTIVE = '(SELECT count(*) FROM coord_executors WHERE kind = @scope_kind AND revoked_at IS NULL '
  + 'AND expires_at > clock.now)';

// An effective steward of the kind creates an executor of that kind for the types named. env: the relay's environment
// (the executor secret). cred: from credential() (research-auth.js). input: {kind, name, types, nonce}, exactly. Before
// any store call: bad_request (form; a malformed kind, name or nonce; types not a non-empty list of distinct effect
// types in order), coord_not_configured (no usable executor secret). Then the runner's refusals, then, in order:
// not_steward (also on a replay); executor_quota (the kind already has COORD.quota.executorsPerKind active executors;
// not on a replay, which creates nothing); name_taken (in the kind, for good); id_collision (the drawn id is an
// executor's or a research identity's). External on success: {ok, replay: false, kind, executor_id, name, types,
// expires_at, credential} when this request created it; {ok, replay: true, kind, executor_id} when the identical request
// committed earlier; else {ok: false, error}.
export async function createExecutor(binding, env, cred, input) {
  if (!exactly(input, CREATE_FIELDS)) return refusal('bad_request');
  const { kind, name, types, nonce } = input;
  if (typeof kind !== 'string' || !KIND.test(kind) || typeof name !== 'string' || !NAME.test(name)
    || !typeList(types) || parseNonce(nonce) === null) return refusal('bad_request');
  const xid = newId('r');
  let mint;
  let credential;
  try {
    mint = await executorMinter(env);
    credential = mint && await mint(xid, VERSION);
  } catch {
    return unavailable();
  }
  if (!mint) return refusal('coord_not_configured');
  const list = JSON.stringify(types);
  const ttl = COORD.ttl.executor;
  const result = await protectedChange(binding, {
    action: 'executor_create', by: actorCheck(cred, { scope: 'kind', kind }), nonce,
    params: { name, types: list },
    values: { name, types: list, type_count: types.length, new_xid: xid, ttl, quota: COORD.quota.executorsPerKind },
    from: [STEWARD],
    event: { executor_id: '@new_xid', grant_id: 'issuer.grant_id', role: "'steward'" },
    checks: [IS_STEWARD,
      { error: 'executor_quota', sql: `${ACTIVE} < @quota`, lower: true },
      { error: 'name_taken',
        sql: 'NOT EXISTS (SELECT 1 FROM coord_executors WHERE kind = @scope_kind AND name = @name)' },
      { error: 'id_collision', sql: 'NOT EXISTS (SELECT 1 FROM coord_executors WHERE id = @new_xid) '
        + 'AND NOT EXISTS (SELECT 1 FROM coord_identities WHERE rid = @new_xid)' }],
    effects: [
      { rows: 1, sql: 'INSERT INTO coord_executors (id, kind, name, tv, types, created_by, issuer_grant, created_at, '
        + `expires_at, create_event) SELECT ev.executor_id, ev.kind, @name, ${VERSION}, @type_count, ev.actor, `
        + `ev.grant_id, ev.at, ev.at + @ttl, ev.id FROM ${CURRENT}` },
      { rows: types.length, sql: 'INSERT INTO coord_executor_types (executor, type, create_event) '
        + `SELECT ev.executor_id, t.value, ev.id FROM json_each(@types) AS t, ${CURRENT}` }],
    post: CREATED,
  });
  if (result.outcome === 'replayed') {
    return answered(result, { replay: true, kind: result.event.kind, executor_id: result.event.executor_id });
  }
  if (result.outcome !== 'applied') return answered(result);
  // The credential was minted for the drawn id: it leaves only if this attempt's event created exactly that executor.
  if (result.event.executor_id !== xid) return answered({ ok: false, outcome: 'inconsistent', violation: 'bad_event' });
  return answered(result, { replay: false, kind: result.event.kind, executor_id: xid, name, types: [...types],
    expires_at: result.event.at + ttl, credential });
}

// An effective steward of the executor's kind revokes it, for good. cred: from credential(). input: {kind,
// executor_id, nonce}, exactly. Before any store call: bad_request. Then the runner's refusals, then, in order:
// not_steward (also on a replay); executor_not_found (no executor of that id in the kind, so a steward learns nothing
// of another kind's executors); already_revoked. An expired executor may still be revoked. External
// on success: {ok, replay, kind, executor_id}.
export async function revokeExecutor(binding, cred, input) {
  if (!exactly(input, REVOKE_FIELDS)) return refusal('bad_request');
  const { kind, executor_id: xid, nonce } = input;
  if (typeof kind !== 'string' || !KIND.test(kind) || !isId('r', xid) || parseNonce(nonce) === null) {
    return refusal('bad_request');
  }
  const result = await protectedChange(binding, {
    action: 'executor_revoke', by: actorCheck(cred, { scope: 'kind', kind }), nonce,
    params: { executor_id: xid },
    values: { executor_id: xid },
    from: [STEWARD, 'LEFT JOIN coord_executors AS x ON x.id = @executor_id AND x.kind = @scope_kind'],
    event: { executor_id: 'x.id', grant_id: 'issuer.grant_id', role: "'steward'" },
    checks: [IS_STEWARD,
      { error: 'executor_not_found', sql: 'x.id IS NOT NULL' },
      { error: 'already_revoked', sql: 'x.revoked_at IS NULL' }],
    effects: [{ rows: 1, sql: 'UPDATE coord_executors SET revoked_at = ev.at, revoke_event = ev.id '
      + `FROM ${CURRENT} AND coord_executors.id = ev.executor_id AND coord_executors.revoked_at IS NULL` }],
    post: ['EXISTS (SELECT 1 FROM coord_executors AS x JOIN coord_events AS ev ON x.revoke_event = ev.id '
      + 'WHERE ev.key = @key AND ev.attempt = @attempt AND x.id = @executor_id AND ev.executor_id = @executor_id '
      + 'AND x.kind = @scope_kind AND x.revoked_at = ev.at)'],
  });
  return answered(result, result.ok ? { replay: result.outcome === 'replayed', kind: result.event.kind,
    executor_id: result.event.executor_id } : {});
}
