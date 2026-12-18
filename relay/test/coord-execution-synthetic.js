// LABELLED SYNTHETIC SUPPORT for the 008F.1 and 008F.2 tests only (executor-auth, coord-executors, coord-effects,
// coord-execution-rules; coord-execution, coord-reconcile, coord-effect-controls, coord-effect-reads). Nothing here is a
// production producer or a provider adapter (fake-provider.js holds the synthetic adapters): migration 0009 registers no
// effect producer, so every effect these tests create exists because a test registered a producer (registerProducer,
// outboxWorld) in its own node:sqlite store. The execution helpers below call the real operations. Secrets, ids, names
// and content are synthetic. Evidence: node:sqlite and Node's WebCrypto, one call at a time.
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { A, B, ENV, K, applied, count, cred, doc, get, nonce, project, sha, subjectS, world } from './coord-synthetic.js';
import { executorCredential } from '../public/_worker.js/executor-auth.js';
import { createExecutor, revokeExecutor } from '../public/_worker.js/coord-executors.js';
import { countedAssertion, postAssertion, protectedChange } from '../public/_worker.js/coord-op.js';
import { stmt } from '../public/_worker.js/coord-store.js';
import { newId } from '../public/_worker.js/coord-ids.js';
import { outbox } from '../public/_worker.js/coord-effects.js';
import { assignSource } from '../public/_worker.js/coord-sources.js';
import { claimEffect, observeEffect, reportAttempt } from '../public/_worker.js/coord-execution.js';
import { cancelEffect, requeueEffect } from '../public/_worker.js/coord-effect-controls.js';
import { executionReport, listEffects, readEffect } from '../public/_worker.js/coord-effect-reads.js';
import { IS_STEWARD, STEWARD } from '../public/_worker.js/coord-issue.js';
import { actorCheck } from '../public/_worker.js/research-auth.js';

export const XS = sha('synthetic executor secret, kernel tests only');
export const XENV = Object.freeze({ ...ENV, COORD_EXECUTOR_SECRET: XS });
export const DAY = 86400;

// An executor token as executor-auth.js defines it, each part replaceable to forge variants.
const b64 = (s) => Buffer.from(s).toString('base64url');
export const xtoken = (xid, tv = 1, { secret = XS, domain = 'v1x:', prefix = 'plsx1' } = {}) => `${prefix}.`
  + `${b64(`${xid}:${tv}`)}.${createHmac('sha256', Buffer.from(secret, 'hex')).update(`${domain}${xid}:${tv}`).digest('base64url')}`;
export const bearerRequest = (token) => new Request('https://relay.test/coord/x', token === undefined ? {}
  : { headers: { authorization: `Bearer ${token}` } });
export async function xcred(xid, tv = 1, env = XENV) {
  const c = await executorCredential(bearerRequest(xtoken(xid, tv)), env);
  assert.ok(!(c instanceof Response), 'an executor credential');
  return c;
}

// The executor operations, each with a fresh nonce unless the options name one, in syn_owned unless they name a kind.
export async function createX(d1, by, { kind = K.owned, name = `x${nonce().slice(0, 8)}`,
  types = ['artifact_snapshot', 'projection_sync'], env = XENV, binding = d1, tv = 1, ...over } = {}) {
  return createExecutor(binding, env, await cred(by, tv), { kind, name, types, nonce: nonce(), ...over });
}
export const revokeX = async (d1, by, xid, { kind = K.owned, binding = d1, tv = 1, ...over } = {}) => revokeExecutor(
  binding, await cred(by, tv), { kind, executor_id: xid, nonce: nonce(), ...over });
// An executor created by A (steward of syn_owned) unless named: its id and credential.
export async function executor(d1, { by = A, ...options } = {}) {
  const out = await applied(createX(d1, by, options));
  return { xid: out.executor_id, token: out.credential, expires_at: out.expires_at };
}

// LABELLED: a producer registration, as a later reviewed migration would make one. Production 0009 makes none.
export const registerProducer = (d1, type, action) => d1.raw
  .prepare('INSERT INTO coord_effect_producers (type, action) VALUES (?1, ?2)').run(type, action);

// LABELLED: the world of coord-synthetic.js plus a test-only action, syn_outbox, registered as the producer of
// projection_sync, for the runner-only synthetic producer below.
export async function outboxWorld(options) {
  const d1 = await world(options);
  d1.raw.exec("INSERT INTO coord_actions (action) VALUES ('syn_outbox')");
  registerProducer(d1, 'projection_sync', 'syn_outbox');
  return d1;
}

// LABELLED SYNTHETIC PRODUCER through the runner alone: an effective steward of the kind runs syn_outbox, whose change is
// exactly the outbox of `types` (its effect, checks and post-conditions, as a producer adds them). syn_outbox carries
// no project or version (the earlier shape rules keep both empty for an unknown action), so only projection_sync can
// apply. spec(s) may rewrite the spec, to model a defective producer.
export async function syntheticProducer(d1, by, { kind = K.owned, types = ['projection_sync'], binding = d1,
  nonce: n = nonce(), spec = (s) => s } = {}) {
  const box = outbox(types);
  return protectedChange(binding, spec({ action: 'syn_outbox', by: actorCheck(await cred(by), { scope: 'kind', kind }),
    nonce: n, params: { types: types.join() }, values: { ...box.values }, from: [STEWARD],
    event: { grant_id: 'issuer.grant_id' }, checks: [IS_STEWARD, ...box.checks], effects: [box.effect],
    post: box.post }));
}

const PREFIX = 'INSERT INTO coord_assert (ok) SELECT ';
const named = (sql, values) => Object.fromEntries([...new Set([...sql.matchAll(/@([A-Za-z_]\w*)/g)].map((m) => m[1]))]
  .map((k) => { assert.ok(Object.hasOwn(values, k), k); return [k, values[k]]; }));
const built = (sql, values) => stmt(sql, named(sql, values));

// LABELLED SYNTHETIC PRODUCER around a real operation: a binding that adds the outbox statements of `parts` (outbox()
// results) to the operation's own batch, as an integrated producer would. Each part's effect goes before the
// operation's post-condition statement, followed by the runner's own count assertion (countedAssertion); the parts'
// post-conditions join the operation's post-condition statement (postAssertion), so the batch keeps one. Key, attempt
// and event id are this attempt's, read from the guard, whose first four bound values the runner binds as @event_id,
// @key, @fingerprint and @attempt. Over 16 statements (COORD's limit, D11) the batch is refused before it reaches the
// store. The parts' guard checks cannot be added to another operation's guard from outside; the database's insert rule
// stands in for id_collision here. seen.count: the statements of the last batch sent. Each outbox() result says, before
// commit, that the change's effects are exactly its own (one outbox statement per change, F18); split() writes one
// result's intent as one counted statement per type instead, for the budget test, with the whole set's conditions
// once.
export function split(box) {
  const at = box.effect.sql.indexOf(' SELECT ');
  const [head, selects, rows] = [box.effect.sql.slice(0, at), box.effect.sql.slice(at + 1).split(' UNION ALL '),
    box.effect.rows.split(' + ')];
  assert.equal(selects.length, rows.length);
  return selects.map((sel, i) => ({ effect: { sql: `${head} ${sel}`, rows: rows[i] }, values: i ? {} : box.values,
    post: i === selects.length - 1 ? box.post : [] }));
}
export function producing(d1, parts, seen = {}) {
  return {
    prepare: (s) => d1.prepare(s),
    async batch(list) {
      const [guard] = list;
      assert.match(guard.sql, /^INSERT INTO coord_events \(id, key, fingerprint, attempt, /);
      assert.match(guard.sql, / SELECT \?1, \?2, \?3, \?4, /);
      const [eventId, key, , attempt] = guard.values;
      const values = Object.assign({ event_id: eventId, key, attempt }, ...parts.map((p) => p.values));
      const post = list.at(-1);
      assert.ok(post.sql.startsWith(`${PREFIX}NOT EXISTS`), 'the operation ends with its post-condition statement');
      const extra = parts.flatMap((p) => [p.effect.sql, countedAssertion(p.effect.rows)])
        .map((sql) => built(sql, values)).map((s) => d1.prepare(s.sql).bind(...s.params));
      const conditions = parts.flatMap((p) => p.post);
      let joined = post;
      if (conditions.length) {
        const more = built(postAssertion(conditions), values);
        const shift = post.values.length;
        joined = d1.prepare(`${PREFIX}(${post.sql.slice(PREFIX.length)}) AND (${more.sql.slice(PREFIX.length)
          .replace(/\?(\d+)/g, (_, k) => `?${Number(k) + shift}`)})`).bind(...post.values, ...more.params);
      }
      const batch = [...list.slice(0, -1), ...extra, joined];
      seen.count = batch.length;
      if (batch.length > 16) throw new Error('over the 16-statement limit');
      const out = await d1.batch(batch);
      return [...out.slice(0, list.length - 1), out.at(-1)];
    },
  };
}

// Raw rows for rule tests.
export const insertRow = (db, table, row, verb = 'INSERT', tail = '') => {
  const names = Object.keys(row);
  db.raw.prepare(`${verb} INTO ${table} (${names.join(', ')}) VALUES (${names.map((_, i) => `?${i + 1}`).join(', ')})${tail}`)
    .run(...Object.values(row));
};
// Whether a change applies (then undone) or is refused, and the refusing rule's message.
export function outcome(db, change) {
  db.raw.exec('SAVEPOINT outcome');
  try { change(); return 'ok'; } catch (e) { return e.message; } finally { db.raw.exec('ROLLBACK TO outcome; RELEASE outcome'); }
}
export const accepts = (db, change, why) => assert.equal(outcome(db, change), 'ok', why);
export const refusedBy = (db, message, change, why) => {
  const got = outcome(db, change);
  assert.ok((Array.isArray(message) ? message : [message]).some((m) => got.includes(m)), `${why}: ${got}`);
};
// The same change with one rule dropped, in a savepoint rolled back afterwards: what that rule alone decided.
export function without(db, triggers, change) {
  db.raw.exec('SAVEPOINT without');
  try {
    for (const t of [].concat(triggers)) db.raw.exec(`DROP TRIGGER ${t}`);
    return outcome(db, change);
  } finally { db.raw.exec('ROLLBACK TO without; RELEASE without'); }
}

// The 008F.2 operations through their real libraries, each with a fresh nonce unless `n` names one, in syn_owned unless a
// kind is named; `over` replaces or adds input fields. An executor acts by its id (its credential is built from it).
export const claimX = async (d1, xid, f, attempts, { kind = K.owned, env = XENV, binding = d1, n = nonce(), tv = 1,
  ...over } = {}) => claimEffect(binding, env, await xcred(xid, tv), { kind, effect_id: f, attempts, nonce: n, ...over });
export const reportX = async (d1, xid, f, a, outcome, { failure = null, ref = null, kind = K.owned, binding = d1,
  n = nonce(), tv = 1, ...over } = {}) => reportAttempt(binding, await xcred(xid, tv), { kind, effect_id: f, attempt_id: a,
  outcome, failure, external_ref: ref, nonce: n, ...over });
export const observeX = async (d1, xid, f, a, state, result, { ref = null, detail = null, kind = K.owned, binding = d1,
  n = nonce(), tv = 1, ...over } = {}) => observeEffect(binding, await xcred(xid, tv), { kind, effect_id: f, attempt_id: a,
  state, result, external_ref: ref, detail, nonce: n, ...over });
export const cancelE = async (d1, by, f, state, attempts, { kind = K.owned, binding = d1, tv = 1, n = nonce(),
  ...over } = {}) => cancelEffect(binding, await cred(by, tv), { kind, effect_id: f, state, attempts, nonce: n, ...over });
export const requeueE = async (d1, by, f, attempts, { kind = K.owned, env = XENV, binding = d1, tv = 1, n = nonce(),
  ...over } = {}) => requeueEffect(binding, env, await cred(by, tv), { kind, effect_id: f, attempts, nonce: n, ...over });
export const listX = async (d1, xid, view, { kind = K.owned, binding = d1, tv = 1, ...over } = {}) => listEffects(binding,
  await xcred(xid, tv), { kind, view, ...over });
export const readX = async (d1, xid, f, { kind = K.owned, binding = d1, tv = 1, ...over } = {}) => readEffect(binding,
  await xcred(xid, tv), { kind, effect_id: f, ...over });
export const reportS = async (d1, by, { kind = K.owned, binding = d1, tv = 1, ...over } = {}) => executionReport(binding,
  await cred(by, tv), { kind, ...over });

// LABELLED: a new pending projection_sync effect of the kind, by the runner-only synthetic producer; its id.
export async function syncEffect(d1, { kind = K.owned, by = A } = {}) {
  const out = await syntheticProducer(d1, by, { kind });
  assert.equal(out.outcome, 'applied', JSON.stringify(out));
  return get(d1, "SELECT id FROM coord_effects WHERE create_event = ?1 AND type = 'projection_sync'", out.event.id).id;
}

// The world of the 008F.2 tests: outboxWorld, an executor X of syn_owned for both built types, Y of syn_owned for
// projection_sync only, Z of syn_shared, and one pending projection_sync effect f of syn_owned.
export async function execWorld(options) {
  const d1 = await outboxWorld(options);
  const X = (await executor(d1, { name: 'x-both' })).xid;
  const Y = (await executor(d1, { name: 'y-sync', types: ['projection_sync'] })).xid;
  const Z = (await executor(d1, { name: 'z-shared', kind: K.shared })).xid;
  const f = await syncEffect(d1);
  return { d1, X, Y, Z, f };
}
export const effectOf = (d1, f) => get(d1, 'SELECT * FROM coord_effects WHERE id = ?1', f);
export const attemptOf = (d1, a) => get(d1, 'SELECT * FROM coord_effect_attempts WHERE id = ?1', a);
// An artifact_snapshot effect of a fresh subject's first version: [effect, project, subject, version]. Since 008F.3
// subject creation is a production producer (migration 0010), so no test registration or added outbox is needed (until
// then, a LABELLED registration and producing() wrapper made it); the project gets its authorized source first, from
// the kind's first steward A (008F.3 final review: no artifact-bearing version without a live source).
export async function snapshotEffect(d1) {
  const p = await project(d1, B);
  await applied(assignSource(d1, await cred(A), { kind: K.owned, project_id: p,
    folder: `drive:folder/${sha(`synthetic source of ${p}`).slice(0, 28)}`, grant_id: d1.grants.owned, nonce: nonce() }));
  const ref = { name: 'a1.csv', locator: `drive:file/${'A'.repeat(20)}`, bytes_sha256: '1'.repeat(64), bytes: 7,
    media_type: 'text/csv' };
  const out = await applied(subjectS(d1, B, p, doc({ title: `t${nonce()}`, artifacts: [ref] })));
  const g = get(d1, "SELECT id FROM coord_effects WHERE type = 'artifact_snapshot' AND version_id = ?1", out.version_id).id;
  return [g, p, out.subject_id, out.version_id];
}

// LABELLED RAW STATE the operations never produce: n claims of effect f by executor x, each reported failed to retry and
// the effect pending again at once, written by hand under 0009's rules (which allow 20 attempts), so a test can show
// what the operations do with an effect past COORD.execution.attempts. Every row matches its event; the clock stays.
export function rawAttempts(d1, x, f, n) {
  const at = get(d1, 'SELECT unixepoch() AS t').t;
  const ev = (fields) => {
    const e = { id: newId('e'), key: nonce() + nonce(), fingerprint: nonce() + nonce(), attempt: crypto.randomUUID(), at,
      actor: x, kind: get(d1, 'SELECT kind FROM coord_effects WHERE id = ?1', f).kind, executor_id: x, effect_id: f, ...fields };
    insertRow(d1, 'coord_events', e);
    return e;
  };
  for (let i = 0; i < n; i += 1) {
    const a = newId('a');
    const ce = ev({ action: 'effect_claim', attempt_id: a });
    insertRow(d1, 'coord_effect_attempts', { id: a, effect_id: f, n: get(d1, 'SELECT attempts FROM coord_effects WHERE id = ?1', f).attempts + 1,
      executor: x, claimed_at: at, expires_at: at + 60, claim_event: ce.id });
    d1.raw.prepare("UPDATE coord_effects SET state = 'claimed', attempts = attempts + 1, attempt = ?2, updated_at = ?3, last_event = ?4 "
      + 'WHERE id = ?1').run(f, a, at, ce.id);
    const re = ev({ action: 'effect_report', attempt_id: a });
    d1.raw.prepare("UPDATE coord_effect_attempts SET outcome = 'failed', failure = 'rate_limited', closed_at = ?2, close_event = ?3 "
      + 'WHERE id = ?1').run(a, at, re.id);
    d1.raw.prepare("UPDATE coord_effects SET state = 'pending', updated_at = ?2, last_event = ?3 WHERE id = ?1").run(f, at, re.id);
  }
}

// A defective change, for the refusal tests: a binding that rewrites every statement's SQL as sent (?N placeholders)
// and records whether the rewrite changed any (seen.rewrote), and the verdict that follows. A rewrite that changed
// nothing means the test's anchor no longer matches the code: marked for the mutation runner as a shape finding, and a
// failure. A defective change that commits is the safety probe: nothing in the transaction stopped it.
export function defective(d1, rewrite) {
  const seen = { rewrote: false };
  return { seen, prepare: (s) => { const t = rewrite(s); if (t !== s) seen.rewrote = true; return d1.prepare(t); },
    batch: (l) => d1.batch(l) };
}
export function verdict(out, seen, why) {
  if (!seen.rewrote) {
    console.log(`${why}: rewrite did not apply (shape)`);
    assert.fail(`${why}: the rewrite applies`);
  }
  if (out.internal.outcome === 'applied') console.log(`${why}: committed (safety probe)`);
}

// A defective change refused before commit at statement `at` (its index in the batch), the whole store unchanged. If it
// stopped elsewhere, the defect was still refused, but by another statement: marked for the mutation runner as a
// position finding, and a failure. Returns the stopping message.
export async function stopsAt(d1, run, rewrite, at, why) {
  const seen = { rewrote: false, at: null, msg: '' };
  const binding = { prepare: (s) => { const t = rewrite(s); if (t !== s) seen.rewrote = true; return d1.prepare(t); },
    batch: async (l) => {
      let last = 0;
      d1.control.between = (i) => { last = i; };
      try { return await d1.batch(l); } catch (e) { Object.assign(seen, { at: last, msg: e.message }); throw e; } finally {
        d1.control.between = null;
      }
    } };
  const before = d1.dump();
  const out = await run(binding);
  verdict(out, seen, why);
  assert.deepEqual(out.external, { ok: false, error: 'outcome_unknown' }, why);
  assert.equal(d1.dump(), before, why);
  if (seen.at !== at) {
    console.log(`${why}: refused at statement ${seen.at}, not ${at} (position)`);
    assert.fail(`${why}: stopped at ${seen.at} (${seen.msg}), not ${at}`);
  }
  return seen.msg;
}

// LABELLED SYNTHETIC EXECUTOR (008F.2 final review): what an executor does between its claim and an external call. A
// claim's answer, fresh or replayed, is an acknowledgement of the committed claim: the attempt it started and that
// attempt's lease as written then. It is never execution authority. Immediately before it begins an external operation
// the executor checks current authority, and sends nothing when any part fails:
// - the hold and its credential: it sends the identical claim request again, the one hold-aware interface an executor
//   has in 008F.2: refused (execution_held) while held, refused once its credential is revoked, expired or outdated or
//   the effect has left its scope, and otherwise answered from the record, writing nothing;
// - its attempt: a fresh read (readEffect) shows the effect claimed, this attempt still its current one, the caller's
//   (mine), open, and its lease not ended by the clock given (the service clock here; a deployed executor would keep a
//   margin for skew).
// Two calls, not one transaction, and nothing binds the external call to them: a hold, a revocation or the lease's end
// after the check (or while the call runs) is not prevented. The lease bounds that window and observe-first resolves
// whatever lands after it (fake-provider.js). Returns {ok: true, effect, attempt} or {ok: false, why}.
export async function authority(d1, xid, request, { env = XENV, clock = () => get(d1, 'SELECT unixepoch() AS t').t,
  margin = 0 } = {}) {
  const again = (await claimEffect(d1, env, await xcred(xid), request)).external;
  if (!again.ok) return { ok: false, why: again.error };
  if (!again.attempt) return { ok: false, why: 'no_attempt' };
  const read = (await readEffect(d1, await xcred(xid), { kind: request.kind, effect_id: request.effect_id })).external;
  if (!read.ok) return { ok: false, why: read.error };
  const { effect: e } = read;
  const a = e.attempt;
  if (e.state !== 'claimed') return { ok: false, why: `effect_${e.state}` };
  if (a?.attempt_id !== again.attempt.attempt_id) return { ok: false, why: 'attempt_replaced' };
  if (!a.mine) return { ok: false, why: 'not_mine' };
  if (a.outcome !== null) return { ok: false, why: 'attempt_closed' };
  if (!(clock() < a.expires_at - margin)) return { ok: false, why: 'lease_ended' };
  return { ok: true, effect: e, attempt: a };
}

// LABELLED: the executor's claim, keeping the exact request so that it can be sent again. Returns {request, out}.
export async function claimFor(d1, xid, f, attempts, { kind = K.owned, env = XENV, n = nonce(), binding = d1 } = {}) {
  const request = { kind, effect_id: f, attempts, nonce: n };
  return { request, out: await claimEffect(binding, env, await xcred(xid), request) };
}

// LABELLED: the external call, begun only after authority() holds; the adapter is given the effect's parameters from
// that fresh read, never from the claim's answer. Returns {started: false, why} or {started: true, attempt, result}.
export async function guardedExecute(d1, xid, request, ad, options) {
  const ok = await authority(d1, xid, request, options);
  if (!ok.ok) return { started: false, why: ok.why };
  return { started: true, attempt: ok.attempt.attempt_id, result: ad.execute(ok.effect, ok.attempt) };
}
