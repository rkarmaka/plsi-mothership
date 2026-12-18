// 008F.2 claims and reports (coord-execution.js) over the node:sqlite D1 fake, through the real operation libraries:
// a claim's exact rows and lease (XC1); competing, duplicate and stale claims (XC2); scope (XC3); eligibility (XC4); the
// lease against the executor's expiry (XC5); lost responses and replays (XC6); the execution hold (XC7); every report
// outcome, the retry classes and the backoff (XC8); refused reports (XC9); report replays and lost responses (XC10);
// failure at every statement position and statement counts (XC11); defective statements, each refused before commit at
// its own condition, with the database's rules and with them dropped (XC12); forms (XC13); direct SQL against the rows
// the operations wrote (XC14); a committed claim replayed in every later state, never execution authority, and the
// synthetic executor's check before any external call (XC15); the five-attempt limit on every route back to pending
// (XC16); the hold against new external calls (XC17), and no module able to release it (XC18, sources).
// LABELLED SYNTHETIC: effects exist only because each test store registers a producer (coord-execution-synthetic.js).
// Concurrency is simulated by serialized node:sqlite transactions (a competitor committed between a request's building
// and its batch), never deployed D1 (P2). Evidence: node:sqlite and Node WebCrypto only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { A, B, K, T0, UNKNOWN, applied, count, cred, decideD, doc, get, late, losing, nonce, otherForms, refused, refusedWhole,
  rewriting, rows, unchanged, versionS, withDraw, withoutCheck } from './coord-synthetic.js';
import { XENV, attemptOf, authority, claimFor, claimX, effectOf, execWorld, executor, guardedExecute, insertRow, observeX,
  outboxWorld, refusedBy, registerProducer, rawAttempts, reportX, requeueE, revokeX, snapshotEffect, syncEffect, syntheticProducer,
  verdict, xcred } from './coord-execution-synthetic.js';
import { FakeProvider, adapter } from './fake-provider.js';
import { newId } from '../public/_worker.js/coord-ids.js';
import { COORD } from '../public/_worker.js/config.js';
import { HOLD, claimEffect, held, observeEffect, reportAttempt } from '../public/_worker.js/coord-execution.js';
import { cancelEffect, requeueEffect } from '../public/_worker.js/coord-effect-controls.js';
import { executionReport, listEffects, readEffect } from '../public/_worker.js/coord-effect-reads.js';

const LEASE = COORD.execution.lease;
const HELD = Object.freeze({ ...XENV, COORD_EXECUTION_HOLD: '1' });
const now = (d1) => get(d1, 'SELECT unixepoch() AS t').t;
const events = (d1, f) => rows(d1, 'SELECT action, actor, kind, executor_id, effect_id, attempt_id, subject, role, grant_id '
  + 'FROM coord_events WHERE effect_id = ?1 ORDER BY rowid', f);

// A binding that records the batch's size and where it stopped ({at, msg}, the index of the statement that threw),
// with an optional rewrite of every statement's SQL (as sent: ?N placeholders).
function tracing(d1, rewrite = (s) => s) {
  const seen = { count: 0, at: null, msg: null, rewrote: false };
  return { seen, prepare: (s) => { const t = rewrite(s); if (t !== s) seen.rewrote = true; return d1.prepare(t); }, batch: async (l) => {
    let last = 0;
    seen.count = l.length;
    seen.at = null;
    d1.control.between = (i) => { last = i; };
    try { return await d1.batch(l); } catch (e) { Object.assign(seen, { at: last, msg: e.message }); throw e; } finally {
      d1.control.between = null;
    }
  } };
}
// A claimed effect: [effect, attempt id], X's claim in syn_owned at the current clock.
async function claimed(w, x = w.X, f = w.f) {
  const out = await applied(claimX(w.d1, x, f, effectOf(w.d1, f).attempts));
  return out.attempt.attempt_id;
}
test('XC1 a claim: one open attempt, numbered next, its lease from the service clock, the effect claimed, one executor event; 7 statements', async () => {
  const w = await execWorld();
  const { d1, X, f } = w;
  const t = tracing(d1);
  const before = { effects: count(d1, 'coord_effects'), events: count(d1, 'coord_events') };
  const out = await claimX(d1, X, f, 0, { binding: t });
  assert.equal(out.internal.outcome, 'applied');
  assert.equal(t.seen.count, 7);
  const a = out.external.attempt.attempt_id;
  assert.match(a, /^a_[0-9a-f]{32}$/);
  assert.deepEqual(out.external, { ok: true, replay: false, kind: K.owned, effect_id: f, state: 'claimed',
    attempt: { attempt_id: a, n: 1, claimed_at: T0, expires_at: T0 + LEASE } });
  const ev = get(d1, "SELECT id FROM coord_events WHERE action = 'effect_claim'").id;
  assert.deepEqual(attemptOf(d1, a), { id: a, effect_id: f, n: 1, executor: X, claimed_at: T0, expires_at: T0 + LEASE,
    claim_event: ev, outcome: null, failure: null, external_ref: null, closed_at: null, close_event: null });
  const e = effectOf(d1, f);
  assert.deepEqual([e.state, e.attempts, e.attempt, e.result, e.not_before, e.updated_at, e.last_event],
    ['claimed', 1, a, null, T0, T0, ev]);
  assert.deepEqual(events(d1, f), [{ action: 'effect_claim', actor: X, kind: K.owned, executor_id: X, effect_id: f,
    attempt_id: a, subject: null, role: null, grant_id: null }]);
  // Exactly one event, one attempt, no effect created, nothing closed.
  assert.deepEqual([count(d1, 'coord_events'), count(d1, 'coord_effects'), count(d1, 'coord_effect_attempts'),
    count(d1, 'coord_effect_observations')], [before.events + 1, before.effects, 1, 0]);
  // Nothing in the answer names an event, key, credential or secret.
  assert.doesNotMatch(JSON.stringify(out.external), /e_[0-9a-f]{32}|plsx1|plsr1|key|secret/);
});

test('XC2 competing, repeated and stale claims: one commits; the others change nothing; the database alone refuses a second open attempt', async () => {
  const w = await execWorld();
  const { d1, X, Y, f } = w;
  const n = nonce();
  const first = await applied(claimX(d1, X, f, 0, { n }));
  // A competitor (Y), the same executor with a new nonce, and a stale request built for the earlier count: refused whole.
  await unchanged(d1, () => claimX(d1, Y, f, 0), refused('state_changed'), undefined, 'a competing claim');
  await unchanged(d1, () => claimX(d1, X, f, 0), refused('state_changed'), undefined, 'the same claim, a new nonce');
  await unchanged(d1, () => claimX(d1, Y, f, 1), refused('state_changed'), undefined, 'a claim of the claimed effect');
  // The identical request: the original claim, answered again; nothing new.
  const before = d1.dump();
  const replay = await claimX(d1, X, f, 0, { n });
  assert.deepEqual(replay.external, { ...first, replay: true });
  assert.equal(d1.dump(), before);
  // The same nonce with another expected count: request_reused.
  await unchanged(d1, () => claimX(d1, X, f, 1, { n }), refused('request_reused'));
  // Serialized competition: two claims built for the same state; the second's competitor commits before its batch.
  const g = await syncEffect(d1);
  const raced = await claimX(d1, Y, g, 0, { binding: late(d1, () => claimX(d1, X, g, 0)) });
  assert.deepEqual(raced.external, refused('state_changed'));
  assert.equal(attemptOf(d1, effectOf(d1, g).attempt).executor, X);
  assert.equal(count(d1, 'coord_effect_attempts', `effect_id = '${g}'`), 1);
  // A drawn attempt id already taken (the claim's first random draw forced): id_collision, nothing written.
  const q1 = await syncEffect(d1);
  const q2 = await syncEffect(d1);
  await withDraw(1, () => applied(claimX(d1, X, q1, 0)));
  assert.equal(effectOf(d1, q1).attempt, `a_${'07'.repeat(16)}`);
  await unchanged(d1, () => withDraw(1, () => claimX(d1, X, q2, 0)), refused('id_collision'));
  // With the guard's state check made true, the database refuses the second attempt (one open attempt, the transition).
  const h = await syncEffect(d1);
  await applied(claimX(d1, X, h, 0));
  await unchanged(d1, () => claimX(d1, Y, h, 0, { binding: rewriting(d1, withoutCheck(/f\.state = 'pending'/)) }), UNKNOWN,
    undefined, 'the database alone');
  assert.ok(first.attempt.attempt_id);
});

test('XC3 scope: another kind, another type, an unknown effect and a research credential claim nothing', async () => {
  const w = await execWorld();
  const { d1, Y, Z, f } = w;
  const snapOnly = (await executor(d1, { name: 'snap-only', types: ['artifact_snapshot'] })).xid;
  // Z (syn_shared): its credential in syn_owned is outside its scope; in its own kind the effect does not exist.
  await unchanged(d1, () => claimX(d1, Z, f, 0), refused('executor_scope'), undefined, 'another kind named');
  await unchanged(d1, () => claimX(d1, Z, f, 0, { kind: K.shared }), refused('effect_not_found'), undefined, 'another kind\'s effect');
  await unchanged(d1, () => claimX(d1, snapOnly, f, 0), refused('effect_not_found'), undefined, 'a type it does not hold');
  await unchanged(d1, () => claimX(d1, Y, newId('f'), 0), refused('effect_not_found'), undefined, 'no such effect');
  // With the scope check made true, the database refuses the attempt (scope) for the type and the kind.
  for (const [x, kind] of [[snapOnly, K.owned], [Z, K.shared]]) {
    await unchanged(d1, () => claimX(d1, x, f, 0, { kind, binding: rewriting(d1, withoutCheck(/f\.id IS NOT NULL/)) }),
      [K.shared].includes(kind) ? refused('effect_not_found') : UNKNOWN, undefined, `${kind}, the database alone`);
  }
  // A research credential is never an executor's: refused before anything is sent.
  await assert.rejects(async () => claimEffect(d1, XENV, await cred(A), { kind: K.owned, effect_id: f, attempts: 0,
    nonce: nonce() }), /a credential from executorCredential\(\) is required/);
  assert.equal(count(d1, 'coord_effect_attempts'), 0);
});

test('XC4 eligibility: only a pending effect, due, under its attempt limit, applicable, of a type with an execution definition', async () => {
  const w = await execWorld();
  const { d1, X, Y, f } = w;
  const a = await claimed(w);
  await unchanged(d1, () => claimX(d1, Y, f, 1), refused('state_changed'), undefined, 'claimed, lease running');
  d1.control.now = T0 + LEASE;
  await unchanged(d1, () => claimX(d1, Y, f, 1), refused('state_changed'), undefined, 'claimed, lease ended: observe first');
  // A retryable failure: pending again, not before the backoff.
  await applied(reportX(d1, X, f, a, 'failed', { failure: 'rate_limited' }));
  assert.equal(effectOf(d1, f).not_before, T0 + LEASE + 60);
  await unchanged(d1, () => claimX(d1, Y, f, 1), refused('effect_not_due'), undefined, 'before its retry time');
  d1.control.now = T0 + LEASE + 59;
  await unchanged(d1, () => claimX(d1, Y, f, 1), refused('effect_not_due'), undefined, 'one second before');
  d1.control.now = T0 + LEASE + 60;
  await unchanged(d1, () => claimX(d1, Y, f, 0), refused('state_changed'), undefined, 'pending, but built for the earlier count');
  const b = (await applied(claimX(d1, Y, f, 1))).attempt.attempt_id;
  await applied(reportX(d1, Y, f, b, 'unknown'));
  await unchanged(d1, () => claimX(d1, X, f, 2), refused('state_changed'), undefined, 'unknown: never retried blindly');
  // done, failed and cancelled are final for a claim.
  const g = await syncEffect(d1);
  const c = await claimed(w, X, g);
  await applied(reportX(d1, X, g, c, 'succeeded'));
  await unchanged(d1, () => claimX(d1, X, g, 1), refused('state_changed'), undefined, 'done');
  const h = await syncEffect(d1);
  await applied(reportX(d1, X, h, await claimed(w, X, h), 'failed', { failure: 'source_missing' }));
  await unchanged(d1, () => claimX(d1, X, h, 1), refused('state_changed'), undefined, 'failed');
  // Attempt limit: LABELLED raw state the operations never produce (they fail the effect at its fifth attempt; 0009
  // allows 20): a pending effect that has had five attempts is not claimed.
  const k = await syncEffect(d1);
  rawAttempts(d1, X, k, 5);
  await unchanged(d1, () => claimX(d1, X, k, 5), refused('attempts_exhausted'), undefined, 'five attempts');
  // Inapplicable: a snapshot whose version is no longer its subject's undecided head is cancelled by the claim, with no
  // attempt; an applicable one is claimed.
  const [s1, p1, o1, v1] = await snapshotEffect(d1);
  await applied(versionS(d1, B, p1, o1, v1, doc({ title: 'later' })));
  const t = tracing(d1);
  const gone = await claimX(d1, X, s1, 0, { binding: t });
  assert.equal(t.seen.count, 7);
  assert.deepEqual(gone.external, { ok: true, replay: false, kind: K.owned, effect_id: s1, state: 'cancelled', attempt: null });
  assert.deepEqual([effectOf(d1, s1).state, effectOf(d1, s1).result, effectOf(d1, s1).attempts, effectOf(d1, s1).attempt],
    ['cancelled', 'inapplicable', 0, null]);
  assert.equal(get(d1, "SELECT attempt_id FROM coord_events WHERE action = 'effect_claim' AND effect_id = ?1", s1).attempt_id, null);
  const [s2, p2, , v2] = await snapshotEffect(d1);
  await applied(decideD(d1, A, p2, v2, d1.grants.owned, { outcome: 'revise' }));
  assert.equal((await applied(claimX(d1, X, s2, 0))).state, 'cancelled', 'a decided version');
  const [s3] = await snapshotEffect(d1);
  assert.equal((await applied(claimX(d1, X, s3, 0))).state, 'claimed', 'the undecided head');
  // A type without an execution definition (LABELLED: 0009's staged refusal dropped in this store only): refused, never
  // cancelled.
  const shareX = (await executor(d1, { name: 'share-x', types: ['snapshot_share'] })).xid;
  registerProducer(d1, 'snapshot_share', 'syn_outbox');
  d1.raw.exec('DROP TRIGGER coord_effects_staged');
  const pe = await syntheticProducer(d1, A);
  const share = newId('f');
  insertRow(d1, 'coord_effects', { id: share, type: 'snapshot_share', kind: K.owned, created_at: pe.event.at, create_event: pe.event.id,
    state: 'pending', attempts: 0, not_before: pe.event.at, updated_at: pe.event.at, last_event: pe.event.id });
  await unchanged(d1, () => claimX(d1, shareX, share, 0), refused('effect_unsupported'), undefined, 'snapshot_share');
  assert.ok(Y);
});

test('XC5 the lease ends no later than the executor: shortened to its remaining lifetime; refused once it expired; the database refuses a longer one only with the cap', async () => {
  const d1 = await outboxWorld();
  const { xid: V, expires_at: vExp } = await executor(d1, { name: 'v-ending' });
  const f = await syncEffect(d1);
  d1.control.now = vExp - 300;
  const out = await applied(claimX(d1, V, f, 0));
  assert.deepEqual(out.attempt, { attempt_id: out.attempt.attempt_id, n: 1, claimed_at: vExp - 300, expires_at: vExp });
  assert.equal(attemptOf(d1, out.attempt.attempt_id).expires_at, vExp);
  // One second before expiry: a one-second lease (the database's floor: it ends after the claim).
  const g = await syncEffect(d1);
  d1.control.now = vExp - 1;
  const one = await applied(claimX(d1, V, g, 0));
  assert.equal(one.attempt.expires_at - one.attempt.claimed_at, 1);
  // At its expiry: no claim, nothing changes.
  const h = await syncEffect(d1);
  d1.control.now = vExp;
  await unchanged(d1, () => claimX(d1, V, h, 0), refused('executor_expired'));
  // A full lease when the executor outlives it.
  const { xid: W } = await executor(d1, { name: 'w-long' });
  const full = await applied(claimX(d1, W, h, 0));
  assert.equal(full.attempt.expires_at - full.attempt.claimed_at, LEASE);
  // A statement that does not shorten the lease: the database's cap (3,600 s) allows it; the post-condition refuses it.
  const { xid: U, expires_at: uExp } = await executor(d1, { name: 'u-ending' });
  const k = await syncEffect(d1);
  d1.control.now = uExp - 100;
  const unshortened = tracing(d1, (s) => s.replace(/min\(ev\.at \+ (\?\d+), x\.expires_at\)/, 'ev.at + $1'));
  const before = d1.dump();
  const long = await claimX(d1, U, k, 0, { binding: unshortened });
  // Safety probe: the database knows the one-hour cap, never the executor's expiry; only the post-condition stops this.
  verdict(long, unshortened.seen, 'a lease past its executor');
  assert.deepEqual(long.external, UNKNOWN);
  assert.equal(d1.dump(), before);
  assert.equal(unshortened.seen.at, unshortened.seen.count - 1, unshortened.seen.msg);
  assert.match(unshortened.seen.msg, /coord_assert/);
});

test('XC6 lost claim responses: the identical request is answered from its event with the exact attempt; a refused acknowledgement leaves the claim committed', async () => {
  const w = await execWorld();
  const { d1, X, Y, f } = w;
  const n = nonce();
  const lost = await claimX(d1, X, f, 0, { n, binding: losing(d1) });
  assert.deepEqual(lost.external, UNKNOWN);
  const a = effectOf(d1, f).attempt;
  assert.equal(attemptOf(d1, a).executor, X, 'the claim committed although its answer was lost');
  const before = d1.dump();
  const replay = await claimX(d1, X, f, 0, { n });
  assert.deepEqual(replay.external, { ok: true, replay: true, kind: K.owned, effect_id: f, state: 'claimed',
    attempt: { attempt_id: a, n: 1, claimed_at: T0, expires_at: T0 + LEASE } });
  assert.equal(d1.dump(), before, 'a replay writes nothing');
  // After the attempt moved on, the replay is still the original claim (its state was consumed, not checked again).
  await applied(reportX(d1, X, f, a, 'unknown'));
  assert.deepEqual((await claimX(d1, X, f, 0, { n })).external, replay.external);
  // A read-back failure after commit: outcome_unknown, and the identical request answers it.
  const g = await syncEffect(d1);
  const m = nonce();
  let reads = 0;
  const failingRead = { prepare: (s) => { if (/^SELECT n, claimed_at/.test(s)) { reads += 1; throw new Error('lost'); } return d1.prepare(s); },
    batch: (l) => d1.batch(l) };
  assert.deepEqual((await claimX(d1, Y, g, 0, { n: m, binding: failingRead })).external, UNKNOWN);
  assert.equal(reads, 1);
  const answered = await claimX(d1, Y, g, 0, { n: m });
  assert.deepEqual([answered.internal.outcome, answered.external.attempt.attempt_id], ['replayed', effectOf(d1, g).attempt]);
  // Lost, then the executor revoked: the acknowledgement is refused, yet the claim stands; it is resolved by an
  // observation after its lease, never by a second claim.
  const h = await syncEffect(d1);
  const k = nonce();
  assert.deepEqual((await claimX(d1, Y, h, 0, { n: k, binding: losing(d1) })).external, UNKNOWN);
  await applied(revokeX(d1, A, Y));
  await unchanged(d1, () => claimX(d1, Y, h, 0, { n: k }), refused('executor_revoked'));
  assert.equal(effectOf(d1, h).state, 'claimed');
  await unchanged(d1, () => claimX(d1, X, h, 0), refused('state_changed'));
});

test('XC7 the execution hold: any value refuses every claim and claim replay before the store; reports and observations still apply', async () => {
  const w = await execWorld();
  const { d1, X, Y, f } = w;
  for (const value of ['1', '', '0', 'false', 'off']) {
    await unchanged(d1, () => claimX(d1, X, f, 0, { env: { ...XENV, COORD_EXECUTION_HOLD: value } }), refused('execution_held'), 0, value);
  }
  for (const env of [null, undefined, 'x']) {
    await unchanged(d1, () => claimEffect(d1, env, null, { kind: K.owned, effect_id: f, attempts: 0, nonce: nonce() }),
      refused('execution_held'), 0, `an environment ${env}`);
  }
  // A form error comes first.
  await unchanged(d1, () => claimX(d1, X, f, -1, { env: HELD }), refused('bad_request'), 0);
  // A claim committed before the hold: its replay is refused too (an acknowledgement would let execution start).
  const n = nonce();
  const a = (await applied(claimX(d1, X, f, 0, { n }))).attempt.attempt_id;
  await unchanged(d1, () => claimX(d1, X, f, 0, { n, env: HELD }), refused('execution_held'), 0);
  // Under the hold, the attempt's report is accepted (it records a result, issuing no authority) ...
  await applied(reportX(d1, X, f, a, 'unknown'));
  // ... and so is the observation that resolves it.
  await applied(observeX(d1, Y, f, a, 'unknown', 'present'));
  assert.equal(effectOf(d1, f).state, 'done');
  // Lifted (the variable removed), claims resume.
  const g = await syncEffect(d1);
  assert.equal((await applied(claimX(d1, X, g, 0, { env: { ...XENV } }))).state, 'claimed');
});

test('XC8 report outcomes: succeeded is done; unknown is unknown; a terminal code fails the effect; a retryable code retries after 60 s doubled per attempt until the fifth fails it', async () => {
  const w = await execWorld();
  const { d1, X, f } = w;
  const t = tracing(d1);
  const a = await claimed(w);
  const ok = await reportX(d1, X, f, a, 'succeeded', { ref: 'obj:1', binding: t });
  assert.equal(t.seen.count, 7);
  assert.deepEqual(ok.external, { ok: true, replay: false, kind: K.owned, effect_id: f, attempt_id: a, outcome: 'succeeded' });
  const ev = get(d1, "SELECT id, at FROM coord_events WHERE action = 'effect_report'");
  assert.deepEqual(attemptOf(d1, a), { ...attemptOf(d1, a), outcome: 'succeeded', failure: null, external_ref: 'obj:1',
    closed_at: ev.at, close_event: ev.id });
  assert.deepEqual([effectOf(d1, f).state, effectOf(d1, f).result, effectOf(d1, f).last_event], ['done', null, ev.id]);
  assert.deepEqual(events(d1, f).map((e) => [e.action, e.actor, e.executor_id, e.attempt_id]),
    [['effect_claim', X, X, a], ['effect_report', X, X, a]]);
  // unknown
  const g = await syncEffect(d1);
  await applied(reportX(d1, X, g, await claimed(w, X, g), 'unknown'));
  assert.deepEqual([effectOf(d1, g).state, effectOf(d1, g).result], ['unknown', null]);
  // Each terminal code fails the effect at once, with that code.
  for (const code of COORD.execution.terminal) {
    const h = await syncEffect(d1);
    await applied(reportX(d1, X, h, await claimed(w, X, h), 'failed', { failure: code }));
    assert.deepEqual([effectOf(d1, h).state, effectOf(d1, h).result, effectOf(d1, h).not_before], ['failed', code, now(d1)], code);
  }
  // A retryable code: pending after 60, 120, 240 and 480 seconds; the fifth attempt's failure fails it with the code.
  for (const code of COORD.execution.retryable) {
    const k = await syncEffect(d1);
    const waits = [];
    for (let i = 1; i <= 5; i += 1) {
      d1.control.now = Math.max(now(d1), effectOf(d1, k).not_before);
      const c = (await applied(claimX(d1, X, k, i - 1))).attempt.attempt_id;
      const at = now(d1);
      await applied(reportX(d1, X, k, c, 'failed', { failure: code }));
      waits.push(effectOf(d1, k).state === 'pending' ? effectOf(d1, k).not_before - at : effectOf(d1, k).state);
    }
    assert.deepEqual(waits, [60, 120, 240, 480, 'failed'], code);
    assert.equal(effectOf(d1, k).result, code);
    assert.equal(count(d1, 'coord_effect_attempts', `effect_id = '${k}'`), 5);
  }
});

test('XC9 refused reports change nothing: another attempt, another executor, a closed attempt, a late report after a lapse or a replacement, a revoked or expired executor', async () => {
  const w = await execWorld();
  const { d1, X, Y, Z, f } = w;
  const a = await claimed(w);
  await unchanged(d1, () => reportX(d1, X, f, newId('a'), 'succeeded'), refused('attempt_stale'), undefined, 'an unknown attempt');
  await unchanged(d1, () => reportX(d1, Y, f, a, 'succeeded'), refused('not_attempt_owner'), undefined, 'another executor');
  await unchanged(d1, () => reportX(d1, Z, f, a, 'succeeded', { kind: K.shared }), refused('effect_not_found'), undefined, 'another kind');
  // With the guard's owner check made true, the database refuses a report by another executor.
  await unchanged(d1, () => reportX(d1, Y, f, a, 'succeeded', { binding: rewriting(d1, withoutCheck(/a\.executor = /)) }),
    UNKNOWN, undefined, 'the database alone');
  // A late report on the current attempt after its lease ended: accepted (no observation has resolved it).
  d1.control.now = T0 + LEASE + 30;
  await applied(reportX(d1, X, f, a, 'failed', { failure: 'provider_unavailable' }));
  await unchanged(d1, () => reportX(d1, X, f, a, 'succeeded'), refused('attempt_closed'), undefined, 'reported already');
  await unchanged(d1, () => observeX(d1, Y, f, a, 'claimed', 'absent'), refused('state_changed'), undefined,
    'an observation built before the late report');
  // A replacement attempt: the earlier attempt's report is stale, and the database alone refuses it too.
  d1.control.now = effectOf(d1, f).not_before;
  const b = (await applied(claimX(d1, Y, f, 1))).attempt.attempt_id;
  await unchanged(d1, () => reportX(d1, X, f, a, 'succeeded'), refused('attempt_stale'), undefined, 'a stale attempt');
  // A stale attempt is always closed (a claim needs its predecessor closed): with both checks made true, the closing
  // statement finds no open attempt and its count assertion refuses.
  await unchanged(d1, () => reportX(d1, X, f, a, 'succeeded', { binding: rewriting(d1, withoutCheck(/f\.attempt = |a\.outcome IS NULL/)) }),
    UNKNOWN, undefined, 'stale, without the guard');
  // Lapsed by an observation: the late report is refused and never overrides it.
  d1.control.now = attemptOf(d1, b).expires_at;
  await applied(observeX(d1, X, f, b, 'claimed', 'absent'));
  await unchanged(d1, () => reportX(d1, Y, f, b, 'succeeded'), refused('attempt_closed'), undefined, 'after the lapse');
  assert.equal(attemptOf(d1, b).outcome, 'lapsed');
  // Revoked and expired executors: their credentials are refused; the attempt stays open.
  const g = await syncEffect(d1);
  const c = await claimed(w, Y, g);
  await applied(revokeX(d1, A, Y));
  await unchanged(d1, () => reportX(d1, Y, g, c, 'succeeded'), refused('executor_revoked'));
  const h = await syncEffect(d1);
  const xExp = get(d1, 'SELECT expires_at FROM coord_executors WHERE id = ?1', X).expires_at;
  d1.control.now = xExp - 10;
  const e = await claimed(w, X, h);
  d1.control.now = xExp;
  await unchanged(d1, () => reportX(d1, X, h, e, 'succeeded'), refused('executor_expired'));
  assert.deepEqual([effectOf(d1, h).state, attemptOf(d1, e).outcome], ['claimed', null]);
});

test('XC10 report replays and lost responses: answered from the event; a new nonce is attempt_closed; a refused acknowledgement leaves the report committed', async () => {
  const w = await execWorld();
  const { d1, X, f } = w;
  const a = await claimed(w);
  const n = nonce();
  assert.deepEqual((await reportX(d1, X, f, a, 'succeeded', { n, ref: 'obj:7', binding: losing(d1) })).external, UNKNOWN);
  assert.equal(effectOf(d1, f).state, 'done');
  const before = d1.dump();
  const replay = await reportX(d1, X, f, a, 'succeeded', { n, ref: 'obj:7' });
  assert.deepEqual(replay.external, { ok: true, replay: true, kind: K.owned, effect_id: f, attempt_id: a, outcome: 'succeeded' });
  assert.equal(d1.dump(), before);
  await unchanged(d1, () => reportX(d1, X, f, a, 'succeeded', { ref: 'obj:7' }), refused('attempt_closed'), undefined, 'a new nonce');
  await unchanged(d1, () => reportX(d1, X, f, a, 'unknown', { n }), refused('request_reused'), undefined, 'the nonce, another outcome');
  await unchanged(d1, () => reportX(d1, X, f, a, 'succeeded', { n, ref: 'obj:8' }), refused('request_reused'), undefined, 'another ref');
  await applied(revokeX(d1, A, X));
  await unchanged(d1, () => reportX(d1, X, f, a, 'succeeded', { n, ref: 'obj:7' }), refused('executor_revoked'));
  assert.equal(effectOf(d1, f).state, 'done', 'the refused acknowledgement does not undo the report');
});

test('XC11 a failure between any two statements undoes the whole claim or report; the batches are 7 statements', async () => {
  const w = await execWorld();
  const { d1, X } = w;
  for (let at = 1; at < 7; at += 1) {
    const f = await syncEffect(d1);
    d1.control.between = (i) => { if (i === at) throw new Error('fail'); };
    try { await unchanged(d1, () => claimX(d1, X, f, 0), UNKNOWN, undefined, `claim ${at}`); } finally { d1.control.between = null; }
    const a = await claimed(w, X, f);
    for (const [outcome, failure] of [['succeeded', null], ['failed', 'rate_limited'], ['failed', 'too_large'], ['unknown', null]]) {
      d1.control.between = (i) => { if (i === at) throw new Error('fail'); };
      try {
        await unchanged(d1, () => reportX(d1, X, f, a, outcome, { failure }), UNKNOWN, undefined, `report ${outcome} ${at}`);
      } finally { d1.control.between = null; }
    }
  }
  // The inapplicable claim is the same 7 statements and is undone the same way.
  const d2 = (await execWorld()).d1;
  const X2 = get(d2, "SELECT id FROM coord_executors WHERE name = 'x-both'").id;
  const [s, p, o, v] = await snapshotEffect(d2);
  await applied(versionS(d2, B, p, o, v, doc({ title: 'later' })));
  for (let at = 1; at < 7; at += 1) {
    d2.control.between = (i) => { if (i === at) throw new Error('fail'); };
    try { await unchanged(d2, () => claimX(d2, X2, s, 0), UNKNOWN, undefined, `inapplicable ${at}`); } finally { d2.control.between = null; }
  }
});

test('XC12 defective claim and report statements are refused before commit: the count assertions, the database rules, and with those rules dropped (LABELLED store) the post-conditions', async () => {
  const w = await execWorld();
  const { d1, X } = w;
  // Where a defective batch stopped: its statement index and whether an assertion (count or post) stopped it.
  const stop = async (run, rewrite, why) => {
    const t = tracing(d1, rewrite);
    const before = d1.dump();
    const out = await run(t);
    verdict(out, t.seen, why);
    assert.deepEqual(out.external, UNKNOWN, why);
    assert.equal(d1.dump(), before, why);
    return [t.seen.at, /coord_assert/.test(t.seen.msg) ? 'assert' : t.seen.msg.replace(/^.*?(coord_\w+: )/, '$1')];
  };
  // Claim: guard 0, diagnosis 1, attempt 2, count 3, effect 4, count 5, post 6.
  const f = await syncEffect(d1);
  assert.deepEqual(await stop((b) => claimX(d1, X, f, 0, { binding: b }), (s) => s.replace('AND ev.attempt_id IS NOT NULL AND f.id', 'AND 0 AND f.id'),
    'no attempt'), [3, 'assert']);
  assert.deepEqual(await stop((b) => claimX(d1, X, f, 0, { binding: b }), (s) => s.replace('SELECT ev.attempt_id, ev.effect_id, f.attempts + 1,',
    'SELECT ev.attempt_id, ev.effect_id, f.attempts + 2,'), 'the attempt misnumbered'), [2, 'coord_effect_attempts: a new attempt is open, matches its claim and is the effect\'s next']);
  assert.deepEqual(await stop((b) => claimX(d1, X, f, 0, { binding: b }), (s) => s.replace(/min\(ev\.at \+ (\?\d+), x\.expires_at\)/, 'ev.at + $1 + 1'),
    'a longer lease'), [6, 'assert']);
  assert.deepEqual(await stop((b) => claimX(d1, X, f, 0, { binding: b }), (s) => s.replace("ELSE 'claimed' END, attempts", "ELSE 'done' END, attempts"),
    'the effect done'), [4, 'coord_effects: a change is one allowed transition, by its own event']);
  const other = await syncEffect(d1);
  assert.deepEqual(await stop((b) => claimX(d1, X, f, 0, { binding: b }), (s) => s.replace('SELECT ev.attempt_id, ev.effect_id, f.attempts + 1,',
    `SELECT ev.attempt_id, '${other}', f.attempts + 1,`).replace('AND f.id = ev.effect_id AND x.id = ev.actor', `AND f.id = '${other}' AND x.id = ev.actor`),
  'the attempt for another effect'), [2, 'coord_effect_attempts: a new attempt is open, matches its claim and is the effect\'s next']);
  assert.deepEqual(await stop((b) => claimX(d1, X, f, 0, { binding: b }), (s) => s.replace('AND coord_effects.id = ev.effect_id',
    `AND coord_effects.id = '${other}'`), 'another effect moved'), [4, 'coord_effects: a change is one allowed transition, by its own event']);
  // Report: guard 0, diagnosis 1, attempt 2, count 3, effect 4, count 5, post 6.
  const a = await claimed(w, X, f);
  assert.deepEqual(await stop((b) => reportX(d1, X, f, a, 'failed', { failure: 'rate_limited', binding: b }),
    (s) => s.replace(/ev\.at \+ min\((\?\d+) << \(coord_effects\.attempts - 1\), (\?\d+)\)/, 'ev.at'), 'no backoff'), [6, 'assert']);
  assert.deepEqual(await stop((b) => reportX(d1, X, f, a, 'failed', { failure: 'too_large', binding: b }),
    (s) => s.replace("ELSE 'failed' END END", "ELSE 'done' END END"), 'a failure recorded as done'), [4, 'coord_effects: a change is one allowed transition, by its own event']);
  assert.deepEqual(await stop((b) => reportX(d1, X, f, a, 'succeeded', { binding: b }),
    (s) => s.replace('close_event = ev.id FROM coord_events AS ev WHERE ev.key = ?', "close_event = ev.id, outcome = 'unknown' FROM coord_events AS ev WHERE ev.key = ?"),
    'another outcome'), [4, 'coord_effects: a change is one allowed transition, by its own event']);
  // LABELLED store with the transition, close and attempt-insert rules dropped: the post-conditions alone refuse.
  const w2 = await execWorld();
  const d2 = w2.d1;
  d2.raw.exec('DROP TRIGGER coord_effects_transition; DROP TRIGGER coord_effect_attempts_close_matches; '
    + 'DROP TRIGGER coord_effect_attempts_insert_matches; DROP TRIGGER coord_effect_attempts_insert_fresh');
  const stop2 = async (run, rewrite, why, at = 6) => {
    const t = tracing(d2, rewrite);
    const before = d2.dump();
    const out = await run(t);
    verdict(out, t.seen, why);
    assert.deepEqual(out.external, UNKNOWN, why);
    assert.equal(d2.dump(), before, why);
    if (t.seen.at !== at) console.log(`${why}: refused at statement ${t.seen.at}, not ${at} (position)`);
    assert.equal(t.seen.at, at, `${why}: ${t.seen.msg}`);
    assert.match(t.seen.msg, /coord_assert/, why);
  };
  const g = await syncEffect(d2);
  const o2 = await syncEffect(d2);
  await stop2((b) => claimX(d2, w2.X, g, 0, { binding: b }), (s) => s.replace('SELECT ev.attempt_id, ev.effect_id, f.attempts + 1,',
    'SELECT ev.attempt_id, ev.effect_id, f.attempts + 2,'), 'misnumbered, rules dropped');
  await stop2((b) => claimX(d2, w2.X, g, 0, { binding: b }), (s) => s.replace("ELSE 'claimed' END, attempts", "ELSE 'done' END, attempts"),
    'done, rules dropped');
  await stop2((b) => claimX(d2, w2.X, g, 0, { binding: b }), (s) => s.replace('AND coord_effects.id = ev.effect_id',
    `AND coord_effects.id = '${o2}'`), 'another effect, rules dropped');
  // Same-count substitution: the one attempt written for another effect; excess: a second effect moved.
  await stop2((b) => claimX(d2, w2.X, g, 0, { binding: b }), (s) => s.replace('SELECT ev.attempt_id, ev.effect_id, f.attempts + 1,',
    `SELECT ev.attempt_id, '${o2}', f.attempts + 1,`).replace('AND f.id = ev.effect_id AND x.id = ev.actor', `AND f.id = '${o2}' AND x.id = ev.actor`),
  'the attempt for another effect, rules dropped');
  await stop2((b) => claimX(d2, w2.X, g, 0, { binding: b }), (s) => s.replace('AND coord_effects.id = ev.effect_id',
    `AND coord_effects.id IN (ev.effect_id, '${o2}')`), 'two effects moved, rules dropped', 5);
  // Applicability is the kernel's alone (the database does not know it): a guard that starts an attempt for a snapshot no
  // longer applicable, or cancels an applicable sync, is refused by the post-condition only.
  const [s2, p2, o2v, v2] = await snapshotEffect(d2);
  await applied(versionS(d2, B, p2, o2v, v2, doc({ title: 'later' })));
  await stop2((b) => claimX(d2, w2.X, s2, 0, { binding: b }), (s) => s.replace(/CASE WHEN \(CASE f\.type WHEN 'projection_sync' THEN 1 WHEN 'artifact_snapshot' THEN EXISTS \(SELECT 1 FROM coord_versions AS av WHERE av\.id = f\.version_id AND NOT EXISTS \(SELECT 1 FROM coord_versions AS al WHERE al\.subject_id = av\.subject_id AND al\.n > av\.n\) AND NOT EXISTS \(SELECT 1 FROM coord_decisions AS ad WHERE ad\.version_id = av\.id\) AND NOT EXISTS \(SELECT 1 FROM coord_artifact_verifications AS ah WHERE ah\.version_id = av\.id AND ah\.artifact = f\.artifact AND ah\.invalidated_at IS NULL\)\) ELSE 0 END\) THEN (\?\d+) END/, '($1)'),
  'an attempt for an inapplicable snapshot');
  const s3 = await syncEffect(d2);
  await stop2((b) => claimX(d2, w2.X, s3, 0, { binding: b }), (s) => s.replace(/CASE WHEN \(CASE f\.type WHEN 'projection_sync' THEN 1 WHEN 'artifact_snapshot' THEN EXISTS \(SELECT 1 FROM coord_versions AS av WHERE av\.id = f\.version_id AND NOT EXISTS \(SELECT 1 FROM coord_versions AS al WHERE al\.subject_id = av\.subject_id AND al\.n > av\.n\) AND NOT EXISTS \(SELECT 1 FROM coord_decisions AS ad WHERE ad\.version_id = av\.id\) AND NOT EXISTS \(SELECT 1 FROM coord_artifact_verifications AS ah WHERE ah\.version_id = av\.id AND ah\.artifact = f\.artifact AND ah\.invalidated_at IS NULL\)\) ELSE 0 END\) THEN (\?\d+) END/, '(NULL)'),
  'an applicable sync cancelled');
  const c = (await applied(claimX(d2, w2.X, g, 0))).attempt.attempt_id;
  await stop2((b) => reportX(d2, w2.X, g, c, 'succeeded', { binding: b }),
    (s) => s.replace("WHEN 'succeeded' THEN 'done'", "WHEN 'succeeded' THEN 'unknown'"), 'unknown for a success, rules dropped');
  await stop2((b) => reportX(d2, w2.X, g, c, 'failed', { failure: 'rate_limited', binding: b }),
    (s) => s.replace(/ev\.at \+ min\((\?\d+) << \(coord_effects\.attempts - 1\), (\?\d+)\)/, 'ev.at + 1'), 'another backoff, rules dropped');
  await stop2((b) => reportX(d2, w2.X, g, c, 'failed', { failure: 'too_large', binding: b }),
    (s) => s.replace(/THEN (\?\d+) END, not_before/, "THEN $1 || '_x' END, not_before"), 'another failure code, rules dropped');
  const o3 = await syncEffect(d2);
  await applied(claimX(d2, w2.Y, o3, 0));
  await stop2((b) => reportX(d2, w2.X, g, c, 'succeeded', { binding: b }), (s) => s.replace("AND coord_effects.id = ev.effect_id AND coord_effects.state = 'claimed'",
    `AND coord_effects.id IN (ev.effect_id, '${o3}') AND coord_effects.state = 'claimed'`), 'two effects reported, rules dropped', 5);
  await stop2((b) => reportX(d2, w2.X, g, c, 'succeeded', { binding: b }),
    (s) => s.replace('close_event = ev.id FROM coord_events AS ev WHERE ev.key = ?', "close_event = ev.id, outcome = 'unknown' FROM coord_events AS ev WHERE ev.key = ?"),
    'another outcome, rules dropped');
});

test('XC13 forms: every malformed claim or report is refused whole before the store, echoing nothing', async () => {
  const w = await execWorld();
  const { d1, X, f } = w;
  const xc = await xcred(X);
  const claim = { kind: K.owned, effect_id: f, attempts: 0, nonce: nonce() };
  const cf = otherForms(claim, { attempt_id: newId('a') });
  for (const [why, input] of cf.forms) await refusedWhole(d1, () => claimEffect(d1, XENV, xc, input), why);
  assert.equal(cf.reads.n, 0);
  for (const [why, over] of [['attempts -1', { attempts: -1 }], ['attempts 21', { attempts: 21 }], ['attempts text', { attempts: '0' }],
    ['attempts 1.5', { attempts: 1.5 }], ['an attempt id as effect', { effect_id: newId('a') }], ['a bad kind', { kind: 'Syn' }],
    ['a bad nonce', { nonce: 'x' }]]) {
    await refusedWhole(d1, () => claimEffect(d1, XENV, xc, { ...claim, ...over }), why);
  }
  const a = await claimed(w);
  const report = { kind: K.owned, effect_id: f, attempt_id: a, outcome: 'succeeded', failure: null, external_ref: null, nonce: nonce() };
  const rf = otherForms(report, { state: 'claimed' });
  for (const [why, input] of rf.forms) await refusedWhole(d1, () => reportAttempt(d1, xc, input), why);
  assert.equal(rf.reads.n, 0);
  for (const [why, over] of [['another outcome', { outcome: 'lapsed' }], ['failed without a code', { outcome: 'failed' }],
    ['a code not on the lists', { outcome: 'failed', failure: 'timeout' }], ['a provider\'s text', { outcome: 'failed', failure: 'Rate limit exceeded' }],
    ['a code with success', { failure: 'rate_limited' }], ['a ref with a failure', { outcome: 'failed', failure: 'rate_limited', external_ref: 'obj:1' }],
    ['a ref with unknown', { outcome: 'unknown', external_ref: 'obj:1' }], ['a URL', { external_ref: 'https://example.test/x' }],
    ['a query', { external_ref: 'obj?token=abc' }], ['an email', { external_ref: 'a@b.test' }], ['spaces', { external_ref: 'obj 1' }],
    ['padding', { external_ref: 'abc==' }], ['too long', { external_ref: `o${'x'.repeat(256)}` }], ['empty', { external_ref: '' }],
    ['an effect id as attempt', { attempt_id: f }]]) {
    await refusedWhole(d1, () => reportAttempt(d1, xc, { ...report, ...over }), why);
  }
  assert.equal(effectOf(d1, f).state, 'claimed');
});

test('XC14 direct SQL against rows the operations wrote: no second open attempt, no changed identity, owner, effect, lease or outcome, no deletion, no replacing form', async () => {
  const w = await execWorld();
  const { d1, X, Y, f } = w;
  const a = await claimed(w);
  const raw = (sql, ...v) => () => d1.raw.prepare(sql).run(...v);
  const event = (fields) => { const e = { id: newId('e'), key: nonce() + nonce(), fingerprint: nonce() + nonce(), attempt: crypto.randomUUID(),
    at: now(d1), kind: K.owned, effect_id: f, ...fields }; insertRow(d1, 'coord_events', e); return e; };
  const second = () => { const b = newId('a'); const e = event({ actor: Y, action: 'effect_claim', executor_id: Y, attempt_id: b });
    insertRow(d1, 'coord_effect_attempts', { id: b, effect_id: f, n: 2, executor: Y, claimed_at: e.at, expires_at: e.at + 60, claim_event: e.id }); };
  refusedBy(d1, ['coord_effect_attempts: id, claim or number taken, or an attempt is open', 'coord_effect_attempts: a new attempt is open'],
    second, 'a second open attempt');
  for (const [col, v] of [['id', newId('a')], ['executor', Y], ['effect_id', (await syncEffect(d1))], ['expires_at', T0 + 5], ['n', 2],
    ['claimed_at', T0 + 1]]) {
    // (each attempt rule alone is shown by XR9; here every refusal message an update of a claim field can meet)
    refusedBy(d1, ['coord_effect_attempts: only the result fields', 'coord_effect_attempts: a closed attempt', 'coord_effect_attempts: an update closes',
      'FOREIGN KEY', 'CHECK'], raw(`UPDATE coord_effect_attempts SET ${col} = ?2 WHERE id = ?1`, a, v), col);
  }
  refusedBy(d1, ['coord_effect_attempts: a closed attempt is the current', 'coord_effect_attempts: an update closes'],
    raw("UPDATE coord_effect_attempts SET outcome = 'succeeded', closed_at = ?2, close_event = ?3 WHERE id = ?1", a, now(d1),
      get(d1, "SELECT id FROM coord_events WHERE action = 'effect_claim'").id), 'closed by its claim event');
  refusedBy(d1, 'coord_effect_attempts: never deleted', raw('DELETE FROM coord_effect_attempts WHERE id = ?1', a));
  refusedBy(d1, 'coord_effects: never deleted', raw('DELETE FROM coord_effects WHERE id = ?1', f));
  for (const [col, v] of [['kind', K.shared], ['type', 'artifact_snapshot'], ['create_event', get(d1, 'SELECT id FROM coord_events LIMIT 1').id]]) {
    refusedBy(d1, ['coord_effects: only the lifecycle fields', 'coord_effects: a change is one allowed transition', 'CHECK', 'FOREIGN KEY'],
      raw(`UPDATE coord_effects SET ${col} = ?2 WHERE id = ?1`, f, v), col);
  }
  refusedBy(d1, 'coord_effects: a change is one allowed transition', raw("UPDATE coord_effects SET state = 'pending' WHERE id = ?1", f), 'no event');
  // After the report: closed once; its outcome fixed; no observation replaced.
  await applied(reportX(d1, X, f, a, 'unknown'));
  refusedBy(d1, ['coord_effect_attempts: an update closes an open attempt, once', 'coord_effect_attempts: a closed attempt'],
    raw("UPDATE coord_effect_attempts SET outcome = 'succeeded' WHERE id = ?1", a), 'the outcome rewritten');
  await applied(observeX(d1, Y, f, a, 'unknown', 'present'));
  const o = get(d1, 'SELECT * FROM coord_effect_observations').event;
  for (const verb of ['INSERT OR REPLACE', 'INSERT OR IGNORE', 'REPLACE']) {
    refusedBy(d1, 'coord_effect_observations: the event already recorded', () => insertRow(d1, 'coord_effect_observations', { event: o, effect_id: f,
      attempt_id: a, executor: Y, result: 'absent', observed_at: now(d1) }, verb), verb);
  }
  refusedBy(d1, 'coord_effect_observations: append-only', raw('DELETE FROM coord_effect_observations'));
  assert.equal(effectOf(d1, f).state, 'done');
});

test('XC15 a committed claim replayed in every later state: the original acknowledgement, never fresh authority; no lease extended, no attempt made, reassigned or reopened; no external call without current authority', async () => {
  const w = await execWorld();
  const { d1, X, Y } = w;
  const p = new FakeProvider(() => now(d1), { mode: 'keyed' });
  const ad = adapter(p);
  // One fixed claim request per case, committed once; later, in the case's state, the identical request again.
  const fixed = async (x = X) => {
    const f = await syncEffect(d1);
    const c = await claimFor(d1, x, f, effectOf(d1, f).attempts);
    return { f, request: c.request, first: await applied(c.out) };
  };
  const acks = [];
  const states = [];
  // The replay answers the original acknowledgement (or its refusal); the executor's check refuses; nothing is written
  // and nothing is sent.
  const replayed = async (why, x, { f, request, first }, expected, refusal, env = XENV) => {
    const before = d1.dump();
    const attempt = attemptOf(d1, first.attempt.attempt_id);
    const calls = p.calls;
    const again = await claimEffect(d1, env, await xcred(x), request);
    if (refusal) assert.deepEqual(again.external, refused(refusal), why);
    else {
      assert.deepEqual([again.internal.outcome, again.external], ['replayed', { ...first, replay: true }], why);
      acks.push(again.external);
      states.push(effectOf(d1, f).state);
    }
    const g = await guardedExecute(d1, x, request, ad, { env });
    assert.deepEqual([g.started, g.why], [false, expected], why);
    assert.equal(p.calls, calls, `${why}: no external call`);
    assert.equal(d1.dump(), before, `${why}: the replay and the check wrote nothing`);
    assert.deepEqual(attemptOf(d1, first.attempt.attempt_id), attempt, `${why}: lease, owner and outcome as they were`);
    assert.equal(attempt.expires_at, first.attempt.expires_at, `${why}: the lease never extended`);
    assert.equal(count(d1, 'coord_effect_attempts', `effect_id = '${f}'`), effectOf(d1, f).attempts, why);
  };
  // 1. Its lease running (the first answer lost, say): the replay is the record; authority comes from the current read.
  const c1 = await fixed();
  const lost = await claimFor(d1, X, await syncEffect(d1), 0, { binding: losing(d1) });
  assert.deepEqual(lost.out.external, UNKNOWN);
  for (const c of [c1, { f: lost.request.effect_id, request: lost.request }]) {
    const before = d1.dump();
    const again = await claimEffect(d1, XENV, await xcred(X), c.request);
    assert.equal(again.internal.outcome, 'replayed');
    const ok = await authority(d1, X, c.request);
    assert.deepEqual([ok.ok, ok.attempt.attempt_id, ok.attempt.expires_at, ok.attempt.mine, ok.attempt.outcome],
      [true, again.external.attempt.attempt_id, again.external.attempt.expires_at, true, null]);
    assert.equal(d1.dump(), before);
  }
  const g1 = await guardedExecute(d1, X, c1.request, ad);
  assert.deepEqual([g1.started, g1.attempt, p.calls], [true, c1.first.attempt.attempt_id, 1]);
  await applied(reportX(d1, X, c1.f, g1.attempt, g1.result.outcome, { ref: g1.result.ref }));
  assert.equal(effectOf(d1, c1.f).attempts, 1, 'the replays consumed no attempt');
  // 2. Its lease ended, nothing reported or observed: still the original lease; no call begins under it.
  const c2 = await fixed();
  d1.control.now = c2.first.attempt.expires_at;
  await replayed('the lease ended', X, c2, 'lease_ended');
  // 3. Reported succeeded.
  const c3 = await fixed();
  await applied(reportX(d1, X, c3.f, c3.first.attempt.attempt_id, 'succeeded'));
  await replayed('after success', X, c3, 'effect_done');
  // 4. Reported failed: retryable (pending, then due again: the replay still claims nothing), and terminal.
  const c4 = await fixed();
  await applied(reportX(d1, X, c4.f, c4.first.attempt.attempt_id, 'failed', { failure: 'rate_limited' }));
  await replayed('after a retryable failure', X, c4, 'effect_pending');
  d1.control.now = effectOf(d1, c4.f).not_before;
  await replayed('due again', X, c4, 'effect_pending');
  const c5 = await fixed();
  await applied(reportX(d1, X, c5.f, c5.first.attempt.attempt_id, 'failed', { failure: 'too_large' }));
  await replayed('after a terminal failure', X, c5, 'effect_failed');
  // 5. Lapsed by an observation: the closed attempt stays closed.
  const c6 = await fixed();
  d1.control.now = c6.first.attempt.expires_at;
  await applied(observeX(d1, Y, c6.f, c6.first.attempt.attempt_id, 'claimed', 'absent'));
  await replayed('after a lapse', X, c6, 'effect_pending');
  assert.equal(attemptOf(d1, c6.first.attempt.attempt_id).outcome, 'lapsed');
  // 6. Replaced: by another executor's attempt, and by the same executor's own later attempt.
  d1.control.now = effectOf(d1, c6.f).not_before;
  const b = (await applied(claimX(d1, Y, c6.f, 1))).attempt.attempt_id;
  await replayed('replaced by another executor', X, c6, 'attempt_replaced');
  assert.deepEqual([effectOf(d1, c6.f).attempt, attemptOf(d1, b).executor, effectOf(d1, c6.f).attempts], [b, Y, 2]);
  const c7 = await fixed();
  await applied(reportX(d1, X, c7.f, c7.first.attempt.attempt_id, 'failed', { failure: 'provider_unavailable' }));
  d1.control.now = effectOf(d1, c7.f).not_before;
  await applied(claimX(d1, X, c7.f, 1));
  await replayed('replaced by its own later attempt', X, c7, 'attempt_replaced');
  // 7. While the deployment holds execution: refused, before the store; lifted, the check passes again.
  const c8 = await fixed();
  await replayed('held', X, c8, 'execution_held', 'execution_held', HELD);
  assert.equal((await authority(d1, X, c8.request)).ok, true, 'lifted');
  // 8. Revoked, and expired: the acknowledgement is refused, the attempt stays open for an observation.
  const { xid: V } = await executor(d1, { name: 'v-revoked' });
  const c9 = await fixed(V);
  await applied(revokeX(d1, A, V));
  await replayed('revoked', V, c9, 'executor_revoked', 'executor_revoked');
  const { xid: U, expires_at: uExp } = await executor(d1, { name: 'u-expiring' });
  d1.control.now = uExp - 100;
  const c10 = await fixed(U);
  d1.control.now = uExp;
  await replayed('expired', U, c10, 'executor_expired', 'executor_expired');
  assert.deepEqual([effectOf(d1, c9.f).state, effectOf(d1, c10.f).state], ['claimed', 'claimed']);
  // Every acknowledgement said 'claimed', with its original attempt and lease, whatever the effect's state now: it is
  // history, and the executor's current check decided.
  assert.deepEqual(acks.map((x) => [x.replay, x.state]), acks.map(() => [true, 'claimed']));
  assert.deepEqual(states, ['claimed', 'done', 'pending', 'pending', 'failed', 'pending', 'claimed', 'claimed']);
  assert.equal(p.calls, 1);
});

test('XC16 the five-attempt limit on every route back to pending: a retry, unknown then absent, a lapse then absent, blocked then requeued, done then reopened; no route resets the count and replays consume none', async () => {
  const w = await execWorld();
  const { d1, X, Y } = w;
  const MAX = COORD.execution.attempts;
  assert.equal(MAX, 5);
  // Each route takes the effect's open attempt and answers its last operation: pending again before the limit.
  const routes = {
    retry: (f, a) => reportX(d1, X, f, a, 'failed', { failure: 'rate_limited' }),
    unknown: async (f, a) => { await applied(reportX(d1, X, f, a, 'unknown')); return observeX(d1, Y, f, a, 'unknown', 'absent'); },
    lapse: (f, a) => { d1.control.now = attemptOf(d1, a).expires_at; return observeX(d1, Y, f, a, 'claimed', 'absent'); },
    blocked: async (f, a) => {
      d1.control.now = attemptOf(d1, a).expires_at;
      await applied(observeX(d1, Y, f, a, 'claimed', 'duplicate'));
      return requeueE(d1, A, f, effectOf(d1, f).attempts);
    },
    reopen: async (f, a) => { await applied(reportX(d1, X, f, a, 'succeeded')); return observeX(d1, Y, f, a, 'done', 'drift'); },
  };
  // At the fifth attempt: [state, result, the last operation's answer].
  const end = { retry: ['failed', 'rate_limited', null], unknown: ['failed', 'attempts_exhausted', null],
    lapse: ['failed', 'attempts_exhausted', null], blocked: ['blocked', 'duplicate', 'attempts_exhausted'],
    reopen: ['done', null, 'attempts_exhausted'] };
  const names = Object.keys(routes);
  for (const [i, last] of names.entries()) {
    const f = await syncEffect(d1);
    let first;
    for (let n = 1; n <= MAX; n += 1) {
      d1.control.now = Math.max(now(d1), effectOf(d1, f).not_before);
      const c = await claimFor(d1, X, f, n - 1);
      const a = (await applied(c.out)).attempt;
      first ??= c.request;
      assert.equal(a.n, n);
      assert.equal((await claimEffect(d1, XENV, await xcred(X), c.request)).internal.outcome, 'replayed');
      assert.equal(effectOf(d1, f).attempts, n, `${last}: the replay consumed nothing`);
      const route = n < MAX ? names[(i + n) % names.length] : last;
      const out = await routes[route](f, a.attempt_id);
      if (n < MAX) {
        assert.equal(out.internal.outcome, 'applied', `${last} ${n} ${route}`);
        assert.deepEqual([effectOf(d1, f).state, effectOf(d1, f).attempts], ['pending', n], `${last} ${n} ${route}: the count kept`);
      } else {
        const [state, result, refusal] = end[last];
        assert.deepEqual(out.external.ok ? null : out.external.error, refusal, last);
        assert.deepEqual([effectOf(d1, f).state, effectOf(d1, f).result, effectOf(d1, f).attempts], [state, result, MAX], last);
      }
    }
    // Nothing brings it back: no claim, no requeue, no reopening; the first request replayed is still the first claim.
    assert.equal(count(d1, 'coord_effect_attempts', `effect_id = '${f}'`), MAX);
    await unchanged(d1, () => claimX(d1, X, f, MAX), refused('state_changed'), undefined, `${last}: claim`);
    if (last === 'blocked') await unchanged(d1, () => requeueE(d1, A, f, MAX), refused('attempts_exhausted'));
    if (last === 'reopen') {
      await unchanged(d1, () => observeX(d1, Y, f, effectOf(d1, f).attempt, 'done', 'absent'), refused('attempts_exhausted'));
    }
    const replay = await claimEffect(d1, XENV, await xcred(X), first);
    assert.deepEqual([replay.internal.outcome, replay.external.attempt.n, effectOf(d1, f).attempts], ['replayed', 1, MAX]);
  }
});

test('XC17 the hold: no new external call begins while held; one already begun is not stopped; reports, observations, cancellations and reads continue; only the claim and the requeue read it', async () => {
  const w = await execWorld();
  const { d1, X, Y, f } = w;
  const p = new FakeProvider(() => now(d1), { mode: 'keyed' });
  const ad = adapter(p);
  // Claimed before the hold, checked under it: nothing is sent, whatever the value; nothing is written.
  const c = await claimFor(d1, X, f, 0);
  const a = (await applied(c.out)).attempt.attempt_id;
  for (const value of ['1', '', '0', 'restore']) {
    const before = d1.dump();
    const g = await guardedExecute(d1, X, c.request, ad, { env: { ...XENV, [HOLD]: value } });
    assert.deepEqual([g.started, g.why, p.calls], [false, 'execution_held', 0], value);
    assert.equal(d1.dump(), before, value);
  }
  // Begun before the hold: the hold does not reach it; its report, the record of what happened, is accepted under it.
  const g2 = await syncEffect(d1);
  const c2 = await claimFor(d1, X, g2, 0);
  await applied(c2.out);
  const begun = await guardedExecute(d1, X, c2.request, ad);
  assert.deepEqual([begun.started, p.calls], [true, 1]);
  const later = await syncEffect(d1);
  await unchanged(d1, () => claimX(d1, X, later, 0, { env: HELD }), refused('execution_held'), 0, 'held now');
  await applied(reportX(d1, X, g2, begun.attempt, begun.result.outcome, { ref: begun.result.ref }));
  // Under the hold: the open attempt is reported or observed, a pending effect cancelled, and every read answers.
  await applied(reportX(d1, X, f, a, 'unknown'));
  await applied(observeX(d1, Y, f, a, 'unknown', 'absent'));
  assert.equal(effectOf(d1, f).state, 'pending');
  await unchanged(d1, () => claimX(d1, X, f, 1, { env: HELD }), refused('execution_held'), 0, 'pending again, still held');
  for (const read of [() => readEffect(d1, null, null), () => listEffects(d1, null, null), () => executionReport(d1, null, null)]) {
    assert.deepEqual((await read()).external, refused('bad_request'), 'a read takes no environment: the hold never reaches it');
  }
  const h = await syncEffect(d1);
  await applied(cancelEffect(d1, await cred(A), { kind: K.owned, effect_id: h, state: 'pending', attempts: 0, nonce: nonce() }));
  // Exactly the claim and the requeue take the environment; held() reads it and nothing writes it.
  assert.deepEqual([claimEffect, requeueEffect, reportAttempt, observeEffect, cancelEffect, listEffects, readEffect, executionReport]
    .map((fn) => fn.length), [4, 4, 3, 3, 3, 3, 3, 3]);
  assert.deepEqual([held(XENV), held({ ...XENV, [HOLD]: '' }), held(Object.freeze({ [HOLD]: undefined }))], [false, true, false]);
  // No request can carry it: a field naming the hold is refused whole.
  await refusedWhole(d1, () => claimEffect(d1, XENV, null, { ...c.request, [HOLD]: undefined }), 'a hold field');
});

test('XC18 sources: no worker module writes the environment, only coord-execution.js names the hold, and no migration stores one', () => {
  const dir = new URL('../public/_worker.js/', import.meta.url);
  for (const file of readdirSync(dir).filter((x) => x.endsWith('.js'))) {
    const text = readFileSync(new URL(file, dir), 'utf8');
    assert.doesNotMatch(text, /\benv(\[[^\]]+\]|\.\w+)\s*=[^=]|delete\s+env\b|Object\.(assign|defineProperty)\(\s*env\b/, file);
    if (file !== 'coord-execution.js') assert.doesNotMatch(text, /COORD_EXECUTION_HOLD/, file);
  }
  const migrations = new URL('../migrations/', import.meta.url);
  for (const m of readdirSync(migrations)) assert.doesNotMatch(readFileSync(new URL(m, migrations), 'utf8'), /COORD_EXECUTION_HOLD|execution_hold/i, m);
});
