// Protected changes (contracts/COORD.md §3.4, §10, §10.1): one change, one guarded batch, one audit event. No route
// uses it yet. The batch, in order:
//   0. the guard: an INSERT of the audit event that adds its row only when every check holds;
//   1. the diagnosis: a SELECT of each check and of any event already holding this request key. It explains the
//      outcome and decides nothing;
//   then each effect, which reads this attempt's event and copies its values, followed by an assertion that it
//   changed exactly its declared rows (none when the guard refused); then the post-conditions, if any.
// A failing assertion aborts the whole batch before it commits. Nothing read before the batch decides anything.
import { CommittedViolation, StoreError, stmt, store } from './coord-store.js';
import { SCHEMA_EXACT } from './coord.js';
import { requestFingerprint, requestKey } from './coord-codes.js';
import { newId } from './coord-ids.js';
import { restrictedIn } from './coord-authority.js';
import { actorRefusal, isActorCheck, isWithdrawalCheck, withdrawalRefusal } from './research-auth.js';
import { executorRefusal, isExecutorCheck } from './executor-auth.js';

// For effects: `FROM ${CURRENT}` reads this attempt's event as ev, and no row when the guard refused. Reading the
// event by its key alone would also find an earlier attempt's event.
export const CURRENT = 'coord_events AS ev WHERE ev.key = @key AND ev.attempt = @attempt';
const MINE = 'EXISTS (SELECT 1 FROM coord_events WHERE key = @key AND attempt = @attempt)';

// The principals besides a research or executor credential (actorCheck(), executorCheck()). Before calling, the
// caller verified the bootstrap secret (BOOTSTRAP) or the operator's secret (OPERATOR) with presentedRefusal()
// (coord-keys.js), or refused any Authorization header for an enrollment (ENROLLMENT).
export const BOOTSTRAP = Object.freeze({ principal: 'bootstrap' });
export const ENROLLMENT = Object.freeze({ principal: 'enrollment' });
export const OPERATOR = Object.freeze({ principal: 'operator' });

// The actions of the principals without a research credential, and theirs alone (COORD §6, §7, §8.2, §9.1; D2, D6;
// 008D L7): the bootstrap secret issues and cancels operator codes and nothing else; an enrollment only enrolls; the
// operator's secret only suspends and reinstates, at identity scope, and holds no role, code, credential or read. A
// credential runs any other registered action; its operation adds the role authority (§3.4 step 3). The database's
// rules read an event's actor as authenticated, so this keeps a change without a credential from acting as its
// subject. Migration 0004 also refuses the actor 'operator' on any other action, and any other actor on these two; 0009
// binds the executor's three (008F.1, COORD §4.10) to executor actors alike, and refuses its creating an effect.
// (008F.4, F14) A withdrawal check (withdrawalCheck(), research-auth.js) runs consent_withdraw and nothing else.
const OWN_ACTIONS = Object.freeze({ bootstrap: Object.freeze(['bootstrap_issue', 'bootstrap_cancel']),
  enrollment: Object.freeze(['enroll']), operator: Object.freeze(['suspend', 'reinstate']),
  executor: Object.freeze(['effect_claim', 'effect_report', 'effect_observe']) });
const NOT_FOR_CREDENTIALS = Object.freeze(Object.values(OWN_ACTIONS).flat());
const NOT_FOR_EXECUTORS = new RegExp('^\\s*(INSERT|REPLACE)\\b[^(]*?\\bINTO\\s+'
  + 'coord_(effects|effect_producers|executors|executor_types)\\b', 'i');
// (008F.4, F10) The one exception: an observation's corrective outbox statement, branded by removalOnly() below,
// which only coord-effects.js calls (removalOutbox: unshares and a sync, never a share). Migration 0011 refuses every
// other effect of an executor's event, so the brand is a check of trusted code, not the boundary.
const REMOVAL_ONLY = new WeakSet();
export function removalOnly(effect) {
  const frozen = Object.freeze({ ...effect });
  REMOVAL_ONLY.add(frozen);
  return frozen;
}

const MAX_STATEMENTS = 16; // coord-store.js
const RESERVED = /^(key|attempt|event_id|fingerprint|action|scope_kind|actor_\w*)$/;
const ERROR = /^[a-z][a-z0-9_]{0,63}$/;
const KIND = /^[a-z][a-z0-9_]{0,31}$/;
// The event's columns an operation fills (migrations 0003 to 0011). The runner fills the others.
const EVENT_FIELDS = Object.freeze(['subject', 'kind', 'role', 'code_id', 'grant_id', 'commitment', 'restriction_id',
  'suspension_id', 'gen', 'tv', 'voided', 'project_id', 'offer_id', 'membership_id', 'subject_id', 'version_id',
  'digest', 'review_id', 'consent_id', 'decision_id', 'executor_id', 'effect_id', 'attempt_id', 'source_id',
  'verification_id', 'publication_id']);
// Those the runner reports back on the event, as stored: every field but the commitment, which no answer needs.
const REPORTED = Object.freeze(EVENT_FIELDS.filter((f) => f !== 'commitment'));
// The target of an effect's INSERT, UPDATE or DELETE: never the events or the assertion view.
const WRITES_GUARDS = new RegExp('^\\s*(INSERT\\s+(OR\\s+\\w+\\s+)?INTO|UPDATE(\\s+OR\\s+\\w+)?'
  + '|DELETE\\s+FROM|REPLACE\\s+INTO)\\s+coord_(events|assert)\\b', 'i');
// An effect is an INSERT, UPDATE or DELETE. changes() is the row count of the last such statement to complete, so
// after a SELECT or WITH ... SELECT it still holds an earlier one's (for the first effect, the guard's 1), and the
// effect's assertion would count rows it never changed.
const DML = /^\s*(INSERT|UPDATE|DELETE)\b/i;

const plain = (o) => o !== null && typeof o === 'object'
  && [Object.prototype, null].includes(Object.getPrototypeOf(o));
// (009B; 009A finding L3) Every SQL text of a spec names its tables bare: a double-quoted identifier or a schema prefix
// (main., temp.) would pass the textual checks above (NOT_FOR_EXECUTORS, WRITES_GUARDS) while naming the same table.
// coord-store.js refuses the other quotings (` and [).
const QUOTED = /"|\b(main|temp)\s*\./i;
const sqlText = (s) => typeof s === 'string' && s.length > 0 && !QUOTED.test(s);

function scopeKind(s) {
  const keys = plain(s) ? Object.keys(s).sort().join() : '';
  if (keys === 'scope' && s.scope === 'identity') return null;
  if (keys === 'kind,scope' && s.scope === 'kind' && typeof s.kind === 'string' && KIND.test(s.kind)) return s.kind;
  throw new TypeError('an explicit scope is required');
}

function principalOf(by, scope, event) {
  if (isActorCheck(by)) {
    if (scope !== undefined) throw new TypeError('a credential carries its own scope');
    const kind = by.values.actor_kind ?? null;
    return { name: by.values.actor_rid, kind, actor: '@actor_rid', check: by,
      may: (action) => !NOT_FOR_CREDENTIALS.includes(action),
      row: 'LEFT JOIN coord_identities AS actor_row ON actor_row.rid = @actor_rid',
      columns: 'actor_row.tv AS actor_tv, actor_row.status AS actor_status, '
        + `${kind ? restrictedIn('@actor_rid', '@actor_kind') : '0'} AS actor_restricted`,
      refusal: (d) => actorRefusal(d.actor_tv === null ? undefined : { tv: d.actor_tv, status: d.actor_status },
        by.values.actor_tv, d.actor_restricted === 1) };
  }
  // (008F.4, F14) The withdrawal check: the same identity, current credential, active or suspended, restricted or not,
  // for consent_withdraw alone.
  if (isWithdrawalCheck(by)) {
    if (scope !== undefined) throw new TypeError('a credential carries its own scope');
    return { name: by.values.actor_rid, kind: by.values.actor_kind, actor: '@actor_rid', check: by,
      may: (action) => action === 'consent_withdraw',
      row: 'LEFT JOIN coord_identities AS actor_row ON actor_row.rid = @actor_rid',
      columns: 'actor_row.tv AS actor_tv, actor_row.status AS actor_status',
      refusal: (d) => withdrawalRefusal(d.actor_tv === null ? undefined : { tv: d.actor_tv, status: d.actor_status },
        by.values.actor_tv) };
  }
  // An executor (008F.1): an executor marker in its fingerprint principal, and the one kind its check names.
  if (isExecutorCheck(by)) {
    if (scope !== undefined) throw new TypeError('a credential carries its own scope');
    return { name: `executor:${by.values.actor_xid}`, kind: by.values.actor_kind, actor: '@actor_xid', check: by,
      executor: true, may: (action) => OWN_ACTIONS.executor.includes(action),
      row: 'LEFT JOIN coord_executors AS actor_row ON actor_row.id = @actor_xid',
      columns: 'actor_row.tv AS actor_tv, actor_row.kind AS actor_xkind, '
        + 'actor_row.revoked_at IS NOT NULL AS actor_revoked, actor_row.expires_at <= clock.now AS actor_expired',
      refusal: (d) => executorRefusal(d.actor_tv === null ? undefined : { tv: d.actor_tv, kind: d.actor_xkind,
        revoked: d.actor_revoked === 1, expired: d.actor_expired === 1 }, by.values.actor_xtv, by.values.actor_kind) };
  }
  if (by === BOOTSTRAP) {
    return { name: 'bootstrap', kind: scopeKind(scope), actor: "'bootstrap'", check: null,
      may: (action) => OWN_ACTIONS.bootstrap.includes(action) };
  }
  if (by === ENROLLMENT) {
    if (!sqlText(event.subject)) throw new TypeError('an enrollment acts as its new subject');
    return { name: 'enrollment', kind: scopeKind(scope), actor: `(${event.subject})`, check: null,
      may: (action) => OWN_ACTIONS.enrollment.includes(action) };
  }
  if (by === OPERATOR) {
    if (scopeKind(scope) !== null) throw new TypeError('the operator acts on a whole identity only');
    return { name: 'operator', kind: null, actor: "'operator'", check: null,
      may: (action) => OWN_ACTIONS.operator.includes(action) };
  }
  throw new TypeError('a principal: actorCheck(), withdrawalCheck(), executorCheck(), BOOTSTRAP, ENROLLMENT or '
    + 'OPERATOR');
}

// The values a statement names, from all the change's values.
function pick(sql, values) {
  const out = {};
  for (const [, name] of sql.matchAll(/@([A-Za-z_][A-Za-z0-9_]*)/g)) {
    if (!Object.hasOwn(values, name)) throw new TypeError('a statement names a value the change does not have');
    out[name] = values[name];
  }
  return out;
}

function validated(spec) {
  if (!plain(spec)) throw new TypeError('a change spec');
  const { action, by, scope, nonce, params = {}, values = {}, from = [], event = {}, checks = [], effects,
    post = [] } = spec;
  if (typeof action !== 'string' || !plain(values) || !plain(event) || !Array.isArray(from)
    || !Array.isArray(checks) || !Array.isArray(effects) || !effects.length || !Array.isArray(post)) {
    throw new TypeError('a change spec');
  }
  if (Object.keys(values).some((k) => RESERVED.test(k))) throw new TypeError('reserved value name');
  if (Object.keys(event).some((k) => !EVENT_FIELDS.includes(k) || !sqlText(event[k]))) {
    throw new TypeError('event field');
  }
  if (!from.every((j) => sqlText(j) && /^LEFT JOIN\s/.test(j))) throw new TypeError('each join is a LEFT JOIN');
  const checkOk = (c) => plain(c) && ERROR.test(c.error) && sqlText(c.sql) && [undefined, true].includes(c.replay)
    && [undefined, true].includes(c.lower) && (!c.lower || c.sql.includes('clock.now'));
  if (!checks.every(checkOk)) throw new TypeError('a check is {error, sql, replay?, lower?}');
  for (const e of effects) {
    const rowsOk = (Number.isSafeInteger(e?.rows) && e.rows >= 0) || sqlText(e?.rows);
    if (!plain(e) || !sqlText(e.sql) || !rowsOk || !DML.test(e.sql) || !e.sql.includes(CURRENT)
      || WRITES_GUARDS.test(e.sql)) {
      throw new TypeError('an effect is {sql, rows}: an INSERT, UPDATE or DELETE that reads CURRENT and writes no '
        + 'event or assertion');
    }
  }
  if (!post.every(sqlText)) throw new TypeError('a post-condition is SQL');
  if (2 + 2 * effects.length + (post.length ? 1 : 0) > MAX_STATEMENTS) throw new TypeError('too many statements');
  return { action, by, scope, nonce, params, values, from, event, checks, effects, post };
}

const refused = (error) => ({ ok: false, outcome: 'refused', error });
const inconsistent = (violation) => ({ ok: false, outcome: 'inconsistent', violation });

// The fixed error of each outcome that applied nothing the caller can rely on. unknown: send the identical request
// again, never with a new nonce. inconsistent: never retried. unavailable: nothing was sent.
const NOT_APPLIED = Object.freeze({ unknown: 'outcome_unknown', inconsistent: 'coord_inconsistent',
  unavailable: 'coord_unavailable' });

// An operation's result in two parts that never mix (coord-issue.js, coord-enroll.js, coord-bootstrap.js). internal:
// the outcome as the runner or the operation found it, with its event (ids, actor, subject), for the relay alone; it
// never holds a code, nonce or credential. external: what the caller may be told: {ok: true, ...fields} on success,
// with only the fields the operation names, or {ok: false, error} with a fixed code. No event id, request key,
// fingerprint, attempt, violation or store text is ever external.
export function answered(internal, fields = {}) {
  const error = internal.outcome === 'refused' ? internal.error : NOT_APPLIED[internal.outcome];
  if (!internal.ok && !ERROR.test(error ?? '')) throw new TypeError('an outcome');
  return Object.freeze({ internal: Object.freeze({ ...internal }),
    external: Object.freeze(internal.ok ? { ok: true, ...fields } : { ok: false, error }) });
}

const badDiagnosis = () => new CommittedViolation('bad_diagnosis');
const eventOf = (d) => Object.freeze({ id: d.ev_id, at: d.ev_at, actor: d.ev_actor,
  ...Object.fromEntries(REPORTED.map((f) => [f, d[`ev_${f}`]])) });

// The outcome from the guard's row count and the diagnosis. The guard decided; the diagnosis must agree with it.
function explain({ applied, results }, checks, who) {
  const rows = results[1].rows;
  if (rows.length !== 1) throw badDiagnosis();
  const d = rows[0];
  const holds = checks.map((_, i) => d[`c${i}`]);
  if (!holds.every((v) => v === 0 || v === 1)) throw badDiagnosis();
  if (applied) {
    if (d.ev_mine !== 1 || holds.includes(0)) throw badDiagnosis();
    return { ok: true, outcome: 'applied', event: eventOf(d) };
  }
  if (d.ev_mine === 1) throw badDiagnosis();
  const early = checks.map((c, i) => (c.lower ? d[`e${i}`] : 1));
  if (!early.every((v) => v === 0 || v === 1)) throw badDiagnosis();
  for (const [i, c] of checks.entries()) {
    if (c.key) {
      if ((holds[i] === 0) !== (d.ev_id !== null)) throw badDiagnosis();
      if (d.ev_id === null) continue;
      // The same request committed earlier: answered from its event, but only while every check of current
      // authentication and authority still holds. A historical event grants nothing now.
      if (d.ev_same !== 1) return refused('request_reused');
      const lapsed = checks.findIndex((x, j) => j > i && x.replay && holds[j] !== 1);
      return lapsed < 0 ? { ok: true, outcome: 'replayed', event: eventOf(d) } : refused(checks[lapsed].error);
    }
    if (holds[i] === 1) continue;
    if (!c.actor) return refused(c.error);
    const why = who.refusal(d);
    if (!why) throw badDiagnosis();
    return refused(why[0]);
  }
  // (009B; 009A finding M1) Every check holds now. A lower-bound check (one that turns true as time passes: a retry
  // time reached, a lease ended, an executor expired out of a quota) may have failed at the guard's reading of the
  // clock one second earlier, as D1 reads it once per statement: then the guard refused for it, and its refusal is the
  // answer. Otherwise the guard refused although every check holds.
  const flipped = checks.findIndex((c, i) => c.lower && early[i] === 0);
  if (flipped >= 0) return refused(checks[flipped].error);
  throw badDiagnosis();
}

// The guard, the diagnosis and the effects with their assertions, as SQL with @names.
function statementsOf(s, who, checks) {
  const joins = s.from.join(' ');
  // A kind-scoped change records its scope's kind; an identity-scoped one, what the operation gives.
  const sources = { ...s.event, ...(who.kind ? { kind: '@scope_kind' } : {}) };
  const columns = EVENT_FIELDS.map((f) => (sources[f] ? `(${sources[f]})` : 'NULL')).join(', ');
  const guard = 'INSERT INTO coord_events (id, key, fingerprint, attempt, at, actor, action, '
    + `${EVENT_FIELDS.join(', ')}) SELECT @event_id, @key, @fingerprint, @attempt, clock.now, ${who.actor}, @action, `
    + `${columns} FROM (SELECT unixepoch() AS now) AS clock ${joins} `
    + `WHERE ${checks.map((c) => `(${c.sql})`).join(' AND ')}`;
  // The diagnosis reads the clock the guard used when it applied, so a time check cannot flip between the two.
  const actorColumns = who.check ? `, ${who.columns}` : '';
  // A lower-bound check is also read at the clock one second earlier (e<i>): what the guard read if a second ended
  // between the two statements.
  const earlier = (c, i) => (c.lower ? `, coalesce((SELECT (${c.sql.replaceAll('clock.now', 'early.now')}) `
    + `FROM (SELECT clock.now - 1 AS now) AS early), 0) AS e${i}` : '');
  const diagnosis = `SELECT ${checks.map((c, i) => `coalesce((${c.sql}), 0) AS c${i}${earlier(c, i)}`).join(', ')}, `
    + 'prior.id AS ev_id, prior.attempt IS @attempt AS ev_mine, '
    + '(prior.fingerprint IS @fingerprint AND prior.action IS @action) AS ev_same, prior.at AS ev_at, '
    + `prior.actor AS ev_actor, ${REPORTED.map((f) => `prior.${f} AS ev_${f}`).join(', ')}${actorColumns} `
    + 'FROM (SELECT coalesce((SELECT at FROM coord_events WHERE key = @key AND attempt = @attempt), unixepoch()) '
    + 'AS now) AS clock LEFT JOIN coord_events AS prior ON prior.key = @key'
    + (who.check ? ` ${who.row}` : '')
    + ` ${joins}`;
  const post = s.post.length ? [postAssertion(s.post)] : [];
  return [guard, diagnosis, ...s.effects.flatMap((e) => [e.sql, countedAssertion(e.rows)]), ...post];
}

// After each effect: it changed exactly its declared rows when this attempt's event exists, none otherwise; last: every
// post-condition holds when it exists. Exported for the 008F.1 tests' labelled synthetic producer only.
export const countedAssertion = (rows) => 'INSERT INTO coord_assert (ok) SELECT changes() = '
  + `CASE WHEN ${MINE} THEN (${rows}) ELSE 0 END`;
export const postAssertion = (conditions) => 'INSERT INTO coord_assert (ok) SELECT NOT '
  + `${MINE} OR (${conditions.map((p) => `(${p})`).join(' AND ')})`;

// Runs one protected change on the COORD_DB binding. spec:
//   action   a registered action (coord_actions)
//   by       actorCheck(), withdrawalCheck() or executorCheck() (each carries its scope), or BOOTSTRAP, ENROLLMENT or
//            OPERATOR with scope
//            ({scope: 'identity'} or {scope: 'kind', kind}; identity only for OPERATOR). Each runs only its own actions
//            (OWN_ACTIONS); a research credential runs every other; a withdrawal check consent_withdraw only
//   nonce    the request nonce (parseNonce); params: the request's parameters for its fingerprint (secrets as digests),
//            including the prior state a lifecycle change expects (coord-authority.js)
//   values   the change's own bound values; from: LEFT JOINs, each matching at most one row
//   event    SQL for the event's subject, role, code_id, grant_id, commitment, restriction_id, suspension_id, gen, tv,
//            voided, project_id, offer_id, membership_id, subject_id, version_id, digest, review_id, consent_id,
//            decision_id, executor_id, effect_id, attempt_id, source_id, verification_id and publication_id, and its
//            kind when identity-scoped
//   checks   [{error, sql, replay?, lower?}] in precedence order; replay: also required to answer a replay; lower
//            (009B): the check compares clock.now as a lower bound, so it can turn true as time passes
//   effects  [{sql, rows}]: sql reads FROM ${CURRENT}; rows: the exact count when applied (a number or SQL)
//   post     SQL conditions that must hold after the effects when the change applied
// Returns {ok: true, outcome: 'applied' | 'replayed', event} (event: its id, at, actor and every field above but the
// commitment, as stored), or {ok: false, outcome} with outcome 'refused' (error:
// nothing changed), 'unavailable' (nothing was sent), 'unknown' (the store failed; the change may have committed:
// send the identical request again, never a new nonce) or 'inconsistent' (violation: the batch committed and broke
// an invariant; it is not retried). A defective spec or statement throws before anything is sent.
export async function protectedChange(binding, spec) {
  const s = validated(spec);
  const who = principalOf(s.by, s.scope, s.event);
  if (!who.may(s.action)) throw new TypeError('the principal may not run this action');
  if (who.executor && s.effects.some((e) => NOT_FOR_EXECUTORS.test(e.sql)
    && !(s.action === 'effect_observe' && REMOVAL_ONLY.has(e)))) {
    throw new TypeError('an executor creates no effect and no executor');
  }
  if (who.kind && s.event.kind !== undefined) throw new TypeError('a kind-scoped change records its scope kind');
  const pending = [requestKey(s.nonce), requestFingerprint({ action: s.action, principal: who.name,
    scope: who.kind ? `kind:${who.kind}` : 'identity', params: s.params })];
  let key;
  let fingerprint;
  try {
    [key, fingerprint] = await Promise.all(pending);
  } catch {
    return { ok: false, outcome: 'unavailable' };
  }
  const checks = [
    { error: 'coord_schema_mismatch', sql: SCHEMA_EXACT, replay: true },
    ...(who.kind ? [{ error: 'kind_unsupported', replay: true,
      sql: 'EXISTS (SELECT 1 FROM coord_kinds WHERE kind = @scope_kind)' }] : []),
    ...(who.check ? [{ error: 'actor', sql: who.check.sql, replay: true, actor: true }] : []),
    { error: 'request_reused', key: true,
      sql: 'NOT EXISTS (SELECT 1 FROM coord_events WHERE key = @key AND attempt IS NOT @attempt)' },
    ...s.checks.map((c) => ({ error: c.error, sql: c.sql, replay: c.replay === true, lower: c.lower === true })),
  ];
  const own = who.check ? who.check.bind(s.values) : { ...s.values };
  const all = { ...own, key, event_id: newId('e'), fingerprint, action: s.action,
    ...(who.kind ? { scope_kind: who.kind } : {}) };
  const sql = statementsOf(s, who, checks);
  const build = (attempt) => sql.map((text) => stmt(text, pick(text, { ...all, attempt })));
  let result;
  try {
    result = await store(binding).guarded(key, build);
  } catch (e) {
    if (e instanceof CommittedViolation) return inconsistent(e.code);
    if (e instanceof StoreError && e.code === 'store_failed') return { ok: false, outcome: 'unknown' };
    throw e;
  }
  try {
    return explain(result, checks, who);
  } catch (e) {
    if (e instanceof CommittedViolation) return inconsistent(e.code);
    throw e;
  }
}
