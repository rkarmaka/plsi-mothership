// 008F.2 observation and reconciliation (coord-execution.js observeEffect) over the node:sqlite D1 fake, through the real
// operation libraries and the labelled synthetic provider adapters (fake-provider.js): a lapsed attempt resolved (XO1);
// an unknown outcome resolved (XO2); a done projection_sync reopened (XO3); refused observations (XO4); replays and lost
// responses (XO5); failure at every statement position and defective statements (XO6); then the adapters: success with
// the response lost (XO7, XO8), an operation not applied (XO9), an earlier operation landing after its lease, within and
// beyond the provider's assumed in-flight time (XO10, XO11), partial and duplicated external state (XO12), a conflicting
// external object (XO13), outstanding attempts of revoked and expired executors (XO14), and no uncertain finding ever
// recorded as a definite one (XO15); with the observation, lapse and transition rules dropped, the post-conditions alone
// (XO16); late reports against lapses, replacements, revocation and a racing observation (XO17); unknown outcomes that
// time alone never makes retryable, and no steward operation that stands in for evidence (XO18).
// LABELLED SYNTHETIC: effects come from test-registered producers; providers are in-memory models whose guarantees are
// assumptions stated in fake-provider.js, never evidence about Drive, KV or any real provider (P8). Evidence: node:sqlite
// and Node WebCrypto only, one call at a time.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { A, K, T0, UNKNOWN, applied, count, cred, get, late, losing, nonce, refused, refusedWhole, rewriting, unchanged,
  withoutCheck } from './coord-synthetic.js';
import { XENV, attemptOf, cancelE, claimFor, claimX, effectOf, execWorld, executor, guardedExecute, listX, observeX, readX,
  reportS, reportX, requeueE, revokeX, snapshotEffect, stopsAt, syncEffect, verdict, defective, xcred } from './coord-execution-synthetic.js';
import { evidenceFor, liveSource, snapX } from './coord-artifact-synthetic.js';
import { FakeProvider, adapter } from './fake-provider.js';
import { newId } from '../public/_worker.js/coord-ids.js';
import { COORD } from '../public/_worker.js/config.js';
import { observeEffect, reportAttempt } from '../public/_worker.js/coord-execution.js';

const LEASE = COORD.execution.lease;
const now = (d1) => get(d1, 'SELECT unixepoch() AS t').t;
const observation = (d1, ev) => get(d1, 'SELECT * FROM coord_effect_observations WHERE event = ?1', ev);
const sized = (d1) => { const seen = {}; return { seen, prepare: (s) => d1.prepare(s), batch: (l) => { seen.count = l.length; return d1.batch(l); } }; };
async function claimed(d1, x, f) {
  return (await applied(claimX(d1, x, f, effectOf(d1, f).attempts))).attempt.attempt_id;
}
// A read's answer (its internal outcome is 'read').
const got = async (p) => { const o = await p; assert.equal(o.internal.outcome, 'read', JSON.stringify(o.external)); return o.external; };
const lastEvent = (d1, f) => get(d1, 'SELECT id, at FROM coord_events WHERE effect_id = ?1 ORDER BY rowid DESC LIMIT 1', f);

// The executor's loop for one effect, through the real operations: read it, claim it, check its current authority
// immediately before the external call (coord-execution-synthetic.js guardedExecute: the hold and its credential by the
// identical claim request, then a fresh read: the attempt still current, its own, open, its lease running), run the
// adapter only then, and report (unless it crashed). Returns {attempt, outcome}.
async function run(d1, x, ad, f, { crash = false } = {}) {
  const e = (await got(readX(d1, x, f))).effect;
  const c = await claimFor(d1, x, f, e.attempts);
  const a = (await applied(c.out)).attempt;
  const g = await guardedExecute(d1, x, c.request, ad);
  assert.deepEqual([g.started, g.attempt], [true, a.attempt_id], g.why);
  const r = g.result;
  if (!crash) {
    await applied(reportX(d1, x, f, a.attempt_id, r.outcome, { failure: r.failure ?? null, ref: r.ref ?? null }));
  }
  return { attempt: a.attempt_id, outcome: r.outcome };
}
// One reconciliation of an effect: the adapter observes; an uncertain finding records nothing. Returns the result.
async function reconcile(d1, x, ad, f) {
  const e = (await got(readX(d1, x, f))).effect;
  const seen = ad.observe(e, e.attempt);
  if (seen.uncertain) return 'uncertain';
  await applied(observeX(d1, x, f, e.attempt.attempt_id, e.state, seen.result, { ref: seen.ref ?? null, detail: seen.detail ?? null }));
  return seen.result;
}

test('XO1 a lapsed attempt: after its lease, an observation closes it lapsed and moves the effect by what was found; 9 statements', async () => {
  const w = await execWorld();
  const { d1, X, Y } = w;
  const cases = [['present', 'done', null], ['absent', 'pending', null], ['duplicate', 'blocked', 'duplicate'],
    ['conflict', 'blocked', 'conflict'], ['drift', 'blocked', 'drift']];
  for (const [result, state, why] of cases) {
    const f = await syncEffect(d1);
    const a = await claimed(d1, X, f);
    d1.control.now = attemptOf(d1, a).expires_at;
    const t = sized(d1);
    const out = await observeX(d1, Y, f, a, 'claimed', result, { binding: t, ref: result === 'absent' ? null : 'obj:9',
      detail: result === 'conflict' ? 'partial' : null });
    assert.deepEqual(out.external, { ok: true, replay: false, kind: K.owned, effect_id: f, attempt_id: a, result }, result);
    assert.equal(t.seen.count, 9);
    const ev = lastEvent(d1, f);
    assert.deepEqual(observation(d1, ev.id), { event: ev.id, effect_id: f, attempt_id: a, executor: Y, result,
      external_ref: result === 'absent' ? null : 'obj:9', detail: result === 'conflict' ? 'partial' : null, observed_at: ev.at,
      observed_generation: null });
    assert.deepEqual([attemptOf(d1, a).executor, attemptOf(d1, a).outcome, attemptOf(d1, a).close_event], [X, 'lapsed', ev.id]);
    const e = effectOf(d1, f);
    assert.deepEqual([e.state, e.result, e.attempts, e.attempt, e.last_event], [state, why, 1, a, ev.id], result);
    assert.equal(e.not_before, result === 'absent' ? ev.at + 60 : e.created_at, result);
    assert.deepEqual(get(d1, 'SELECT action, actor, executor_id, attempt_id FROM coord_events WHERE id = ?1', ev.id),
      { action: 'effect_observe', actor: Y, executor_id: Y, attempt_id: a });
  }
  // Found absent on the fifth attempt: failed, attempts_exhausted, never retried.
  const g = await syncEffect(d1);
  for (let i = 0; i < 5; i += 1) {
    d1.control.now = Math.max(now(d1), effectOf(d1, g).not_before);
    const a = await claimed(d1, X, g);
    d1.control.now = attemptOf(d1, a).expires_at;
    await applied(observeX(d1, Y, g, a, 'claimed', 'absent'));
  }
  assert.deepEqual([effectOf(d1, g).state, effectOf(d1, g).result, effectOf(d1, g).attempts], ['failed', 'attempts_exhausted', 5]);
});

test('XO2 an unknown outcome is resolved only by an observation of its attempt: present, absent or blocked; 7 statements', async () => {
  const w = await execWorld();
  const { d1, X, Y } = w;
  for (const [result, state] of [['present', 'done'], ['absent', 'pending'], ['conflict', 'blocked']]) {
    const f = await syncEffect(d1);
    const a = await claimed(d1, X, f);
    await applied(reportX(d1, X, f, a, 'unknown'));
    const t = sized(d1);
    await applied(observeX(d1, Y, f, a, 'unknown', result, { binding: t, detail: result === 'conflict' ? 'mismatch' : null }));
    assert.equal(t.seen.count, 7);
    assert.equal(effectOf(d1, f).state, state, result);
    assert.equal(attemptOf(d1, a).outcome, 'unknown', 'the attempt keeps its reported outcome');
  }
});

test('XO3 a done projection_sync found absent or drifted is pending again at once; a done snapshot, a present finding and an exhausted effect are not reopened', async () => {
  const w = await execWorld();
  const { d1, X, Y, f } = w;
  const a = await claimed(d1, X, f);
  await applied(reportX(d1, X, f, a, 'succeeded', { ref: 'obj:1' }));
  await unchanged(d1, () => observeX(d1, Y, f, a, 'done', 'present'), refused('observation_unsupported'));
  await unchanged(d1, () => observeX(d1, Y, f, a, 'done', 'duplicate'), refused('observation_unsupported'));
  d1.control.now = T0 + 5000;
  const t = sized(d1);
  await applied(observeX(d1, Y, f, a, 'done', 'drift', { binding: t, ref: 'obj:2' }));
  assert.equal(t.seen.count, 7);
  assert.deepEqual([effectOf(d1, f).state, effectOf(d1, f).not_before, effectOf(d1, f).attempts], ['pending', T0 + 5000, 1]);
  assert.equal((await applied(claimX(d1, X, f, 1))).state, 'claimed', 'claimable at once');
  // A done snapshot is final here (its drift is 008F.3's verification matter).
  const [s, sp] = await snapshotEffect(d1);
  const sa = await claimed(d1, X, s);
  await applied(snapX(d1, X, s, sa, evidenceFor(d1, s, liveSource(d1, sp)))); // 008F.3: done only when verified
  for (const result of ['drift', 'absent']) {
    await unchanged(d1, () => observeX(d1, X, s, sa, 'done', result), refused('observation_unsupported'), undefined, `snapshot ${result}`);
  }
  // With the guard's check made true, the database alone refuses reopening a done snapshot.
  await unchanged(d1, () => observeX(d1, X, s, sa, 'done', 'drift', { binding: rewriting(d1, withoutCheck(/f\.type = 'projection_sync'/)) }),
    UNKNOWN, undefined, 'snapshot drift, the database alone');
  const g = await syncEffect(d1);
  await applied(reportX(d1, X, g, await claimed(d1, X, g), 'succeeded'));
  // A projection_sync done after five attempts is not reopened (it could never be claimed again).
  for (let i = 0; i < 4; i += 1) {
    const e = effectOf(d1, g);
    const b = e.attempt;
    await applied(observeX(d1, Y, g, b, 'done', 'absent'));
    await applied(reportX(d1, X, g, await claimed(d1, X, g), 'succeeded'));
  }
  assert.equal(effectOf(d1, g).attempts, 5);
  await unchanged(d1, () => observeX(d1, Y, g, effectOf(d1, g).attempt, 'done', 'absent'), refused('attempts_exhausted'));
});

test('XO4 refused observations change nothing: a running lease, a stale attempt, another state, another scope, a revoked or expired executor; the database alone refuses an early lapse', async () => {
  const w = await execWorld();
  const { d1, X, Y, Z, f } = w;
  const a = await claimed(d1, X, f);
  await unchanged(d1, () => observeX(d1, Y, f, a, 'claimed', 'absent'), refused('lease_active'), undefined, 'at the claim');
  d1.control.now = attemptOf(d1, a).expires_at - 1;
  await unchanged(d1, () => observeX(d1, Y, f, a, 'claimed', 'absent'), refused('lease_active'), undefined, 'one second before');
  await unchanged(d1, () => observeX(d1, Y, f, a, 'claimed', 'absent', { binding: rewriting(d1, withoutCheck(/a\.expires_at <= /)) }),
    UNKNOWN, undefined, 'the database alone');
  await unchanged(d1, () => observeX(d1, Y, f, a, 'unknown', 'absent'), refused('state_changed'), undefined, 'another state');
  await unchanged(d1, () => observeX(d1, Y, f, newId('a'), 'claimed', 'absent'), refused('attempt_stale'), undefined, 'an unknown attempt');
  await unchanged(d1, () => observeX(d1, Z, f, a, 'claimed', 'absent', { kind: K.shared }), refused('effect_not_found'));
  const snapOnly = (await executor(d1, { name: 'snap-only', types: ['artifact_snapshot'] })).xid;
  await unchanged(d1, () => observeX(d1, snapOnly, f, a, 'claimed', 'absent'), refused('effect_not_found'), undefined, 'another type');
  d1.control.now = attemptOf(d1, a).expires_at;
  await applied(observeX(d1, Y, f, a, 'claimed', 'absent'));
  // After a new claim, the earlier attempt is stale; a pending effect is not observed.
  await unchanged(d1, () => observeX(d1, Y, f, a, 'claimed', 'absent'), refused('state_changed'), undefined, 'pending');
  d1.control.now = effectOf(d1, f).not_before;
  const b = await claimed(d1, X, f);
  d1.control.now = attemptOf(d1, b).expires_at;
  await unchanged(d1, () => observeX(d1, Y, f, a, 'claimed', 'present'), refused('attempt_stale'), undefined, 'the replaced attempt');
  // Revoked and expired observers.
  await applied(revokeX(d1, A, Y));
  await unchanged(d1, () => observeX(d1, Y, f, b, 'claimed', 'present'), refused('executor_revoked'));
  const xExp = get(d1, 'SELECT expires_at FROM coord_executors WHERE id = ?1', X).expires_at;
  d1.control.now = xExp;
  await unchanged(d1, () => observeX(d1, X, f, b, 'claimed', 'present'), refused('executor_expired'));
  // Forms.
  const xc = await xcred(X);
  const valid = { kind: K.owned, effect_id: f, attempt_id: b, state: 'claimed', result: 'present', external_ref: null, detail: null, nonce: nonce() };
  for (const [why, over] of [['pending', { state: 'pending' }], ['uncertain', { result: 'uncertain' }], ['failed', { result: 'failed' }],
    ['absent with a ref', { result: 'absent', external_ref: 'obj:1' }], ['a detail without conflict', { detail: 'partial' }],
    ['another detail', { result: 'conflict', detail: 'timeout' }], ['a URL', { external_ref: 'http://x.test/y' }],
    ['no attempt', { attempt_id: null }]]) {
    await refusedWhole(d1, () => observeEffect(d1, xc, { ...valid, ...over }), why);
  }
});

test('XO5 observation replays and lost responses: answered from the event; a second finding is a new state, refused when stale', async () => {
  const w = await execWorld();
  const { d1, X, Y, f } = w;
  const a = await claimed(d1, X, f);
  await applied(reportX(d1, X, f, a, 'unknown'));
  const n = nonce();
  assert.deepEqual((await observeX(d1, Y, f, a, 'unknown', 'present', { n, ref: 'obj:3', binding: losing(d1) })).external, UNKNOWN);
  assert.equal(effectOf(d1, f).state, 'done');
  const before = d1.dump();
  const replay = await observeX(d1, Y, f, a, 'unknown', 'present', { n, ref: 'obj:3' });
  assert.deepEqual(replay.external, { ok: true, replay: true, kind: K.owned, effect_id: f, attempt_id: a, result: 'present' });
  assert.equal(d1.dump(), before);
  await unchanged(d1, () => observeX(d1, Y, f, a, 'unknown', 'absent'), refused('state_changed'), undefined, 'a later, stale finding');
  await unchanged(d1, () => observeX(d1, Y, f, a, 'unknown', 'absent', { n }), refused('request_reused'));
  await applied(revokeX(d1, A, Y));
  await unchanged(d1, () => observeX(d1, Y, f, a, 'unknown', 'present', { n, ref: 'obj:3' }), refused('executor_revoked'));
  assert.equal(count(d1, 'coord_effect_observations'), 1);
});

test('XO6 a failure between any two statements undoes the whole observation; defective statements are refused before commit', async () => {
  const w = await execWorld();
  const { d1, X, Y } = w;
  for (const [state, size] of [['claimed', 9], ['unknown', 7], ['done', 7]]) {
    const f = await syncEffect(d1);
    const a = await claimed(d1, X, f);
    if (state === 'unknown') await applied(reportX(d1, X, f, a, 'unknown'));
    if (state === 'done') await applied(reportX(d1, X, f, a, 'succeeded'));
    d1.control.now = Math.max(now(d1), attemptOf(d1, a).expires_at);
    const result = state === 'done' ? 'drift' : 'absent';
    for (let at = 1; at < size; at += 1) {
      d1.control.between = (i) => { if (i === at) throw new Error('fail'); };
      try { await unchanged(d1, () => observeX(d1, Y, f, a, state, result), UNKNOWN, undefined, `${state} ${at}`); } finally {
        d1.control.between = null;
      }
    }
  }
  // Defective statements: each stops the batch; nothing commits.
  const f = await syncEffect(d1);
  const a = await claimed(d1, X, f);
  d1.control.now = attemptOf(d1, a).expires_at;
  for (const [why, rewrite] of [
    ['the observation recorded as another result', (s) => s.replace(/ev\.actor, \?\d+, (\?\d+), (\?\d+), ev\.at FROM/, "ev.actor, 'present', $1, $2, ev.at FROM")],
    ['no lapse', (s) => s.replace("SET outcome = 'lapsed', closed_at = ev.at, close_event = ev.id FROM coord_events AS ev WHERE", "SET outcome = 'lapsed', closed_at = ev.at, close_event = ev.id FROM coord_events AS ev WHERE 0 AND")],
    ['done for an absence', (s) => s.replace("THEN 'pending' ELSE 'failed' END", "THEN 'done' ELSE 'failed' END")],
    ['no backoff', (s) => s.replace(/ev\.at \+ min\((\?\d+) << \(coord_effects\.attempts - 1\), (\?\d+)\)/, 'ev.at')]]) {
    const before = d1.dump();
    const b = defective(d1, rewrite);
    const out = await observeX(d1, Y, f, a, 'claimed', 'absent', { binding: b });
    verdict(out, b.seen, why);
    assert.deepEqual(out.external, UNKNOWN, why);
    assert.equal(d1.dump(), before, why);
  }
});

test('XO16 with the observation, lapse and transition rules dropped (LABELLED store), the post-conditions alone refuse a misrecorded observation or lapse before commit', async () => {
  const w = await execWorld();
  const { d1, X, Y } = w;
  d1.raw.exec('DROP TRIGGER coord_effect_observations_insert_matches; DROP TRIGGER coord_effect_attempts_close_matches; '
    + 'DROP TRIGGER coord_effects_transition');
  const f = await syncEffect(d1);
  const a = await claimed(d1, X, f);
  d1.control.now = attemptOf(d1, a).expires_at;
  const observe = (binding) => observeX(d1, Y, f, a, 'claimed', 'absent', { binding });
  // 9 statements: guard 0, diagnosis 1, observation 2 and its count 3, lapse 4 and its count 5, effect 6 and its count 7,
  // post-conditions 8.
  await stopsAt(d1, observe, (s) => s.replace(/ev\.actor, \?\d+, (\?\d+), (\?\d+), ev\.at FROM/, "ev.actor, 'present', $1, $2, ev.at FROM"), 8,
    'recorded as another result');
  await stopsAt(d1, observe, (s) => s.replace(/SELECT ev\.id, ev\.effect_id, ev\.attempt_id, ev\.actor,/, `SELECT ev.id, ev.effect_id, ev.attempt_id, '${X}',`), 8,
    'recorded as another executor\'s');
  await stopsAt(d1, observe, (s) => s.replace("SET outcome = 'lapsed', closed_at = ev.at", "SET outcome = 'unknown', closed_at = ev.at"), 8,
    'the attempt closed as unknown');
  await stopsAt(d1, observe, (s) => s.replace("THEN 'pending' ELSE 'failed' END", "THEN 'blocked' ELSE 'failed' END")
    .replace("THEN NULL ELSE 'attempts_exhausted' END", "THEN 'absent' ELSE 'attempts_exhausted' END"), 8, 'blocked for an absence');
  await applied(observe(d1));
  assert.equal(effectOf(d1, f).state, 'pending');
});

test('XO7 keyed provider: success with its response lost is found present and done at once; a repeat with the same key gives the same object; in progress stays uncertain', async () => {
  const w = await execWorld();
  const { d1, X, Y, f } = w;
  const p = new FakeProvider(() => now(d1), { mode: 'keyed' });
  const ad = adapter(p);
  p.fault({ lose: true });
  const r = await run(d1, X, ad, f);
  assert.equal(r.outcome, 'unknown');
  await unchanged(d1, () => claimX(d1, Y, f, 1), refused('state_changed'), undefined, 'unknown is never claimed');
  assert.equal(await reconcile(d1, Y, ad, f), 'present');
  assert.deepEqual([effectOf(d1, f).state, p.objects.size], ['done', 1]);
  assert.equal(ad.execute({ ...effectOf(d1, f), effect_id: f }).ref, 'obj:obj1', 'the provider answers the key with its object');
  assert.equal(p.objects.size, 1);
  // Accepted, landing later: in progress under its key, so uncertain, and nothing is recorded until it lands.
  const g = await syncEffect(d1);
  p.fault({ delay: 600 });
  const c = await run(d1, X, ad, g);
  assert.equal(c.outcome, 'unknown');
  const observed = count(d1, 'coord_effect_observations');
  assert.equal(await reconcile(d1, Y, ad, g), 'uncertain');
  assert.equal(count(d1, 'coord_effect_observations'), observed);
  d1.control.now += 600;
  assert.equal(await reconcile(d1, Y, ad, g), 'present');
  assert.equal(p.list(g).length, 1);
});

test('XO8 tagged provider: success with its response lost is found by its tag; a listing lag keeps absence uncertain until the window ends', async () => {
  const w = await execWorld();
  const { d1, X, Y, f } = w;
  const p = new FakeProvider(() => now(d1), { mode: 'tagged', lag: 30 });
  const ad = adapter(p);
  p.fault({ lose: true });
  const r = await run(d1, X, ad, f);
  assert.equal(r.outcome, 'unknown');
  assert.equal(await reconcile(d1, Y, ad, f), 'uncertain', 'landed, not yet listed');
  d1.control.now += 30;
  assert.equal(await reconcile(d1, Y, ad, f), 'present');
  assert.deepEqual([effectOf(d1, f).state, p.objects.size], ['done', 1]);
});

test('XO9 an operation not applied: a definite refusal retries after its backoff; a silent timeout stays unknown until absence is conclusive; one object in the end', async () => {
  const w = await execWorld();
  const { d1, X, Y, f } = w;
  const p = new FakeProvider(() => now(d1), { mode: 'tagged', maxInFlight: 120 });
  const ad = adapter(p);
  p.fault({ reject: 'provider_unavailable' });
  const r = await run(d1, X, ad, f);
  assert.equal(r.outcome, 'failed');
  assert.deepEqual([effectOf(d1, f).state, attemptOf(d1, r.attempt).failure], ['pending', 'provider_unavailable']);
  await unchanged(d1, () => claimX(d1, X, f, 1), refused('effect_not_due'));
  d1.control.now = effectOf(d1, f).not_before;
  assert.equal((await run(d1, X, ad, f)).outcome, 'succeeded');
  assert.deepEqual([effectOf(d1, f).state, p.objects.size], ['done', 1]);
  // A timeout with nothing applied: unknown; absence is uncertain until lease + maxInFlight; then pending, then done.
  const g = await syncEffect(d1);
  p.fault({ timeout: true });
  const c = await run(d1, X, ad, g);
  assert.equal(c.outcome, 'unknown');
  assert.equal(await reconcile(d1, Y, ad, g), 'uncertain');
  d1.control.now = attemptOf(d1, c.attempt).expires_at + 119;
  assert.equal(await reconcile(d1, Y, ad, g), 'uncertain');
  await unchanged(d1, () => claimX(d1, X, g, 1), refused('state_changed'), undefined, 'still no retry');
  d1.control.now += 1;
  assert.equal(await reconcile(d1, Y, ad, g), 'absent');
  assert.equal(effectOf(d1, g).state, 'pending');
  d1.control.now = effectOf(d1, g).not_before;
  assert.equal((await run(d1, X, ad, g)).outcome, 'succeeded');
  assert.equal(p.list(g).length, 1);
});

test('XO10 an earlier operation landing after its lease, within the assumed in-flight time: the effect stays unresolved and unclaimable until it can be known, then done with one object', async () => {
  const w = await execWorld();
  const { d1, X, Y, f } = w;
  for (const mode of ['tagged', 'keyed']) {
    const g = mode === 'tagged' ? f : await syncEffect(d1);
    const p = new FakeProvider(() => now(d1), { mode, maxInFlight: 1200 });
    const ad = adapter(p);
    p.fault({ delay: 1000 }); // sent within the lease, lands 100 s after it ends
    const r = await run(d1, X, ad, g, { crash: true });
    const exp = attemptOf(d1, r.attempt).expires_at;
    d1.control.now = exp;
    assert.equal(await reconcile(d1, Y, ad, g), 'uncertain', mode);
    assert.equal(effectOf(d1, g).state, 'claimed');
    await unchanged(d1, () => claimX(d1, Y, g, 1), refused('state_changed'), undefined, `${mode}: no second claim`);
    d1.control.now = mode === 'tagged' ? exp + 1200 : exp + 100;
    assert.equal(await reconcile(d1, Y, ad, g), 'present', mode);
    assert.deepEqual([effectOf(d1, g).state, attemptOf(d1, r.attempt).outcome, p.list(g).length], ['done', 'lapsed', 1], mode);
  }
});

test('XO11 a provider breaking its in-flight assumption: a second attempt runs, the late copy is found as drift, then duplicate, blocked for a steward; one object after the steward\'s cleanup', async () => {
  const w = await execWorld();
  const { d1, X, Y, f } = w;
  const p = new FakeProvider(() => now(d1), { mode: 'tagged', maxInFlight: 1200 });
  const ad = adapter(p);
  p.fault({ delay: 2500 }); // later than the 1,200 s the adapter assumes
  const r = await run(d1, X, ad, f, { crash: true });
  d1.control.now = attemptOf(d1, r.attempt).expires_at + 1200;
  assert.equal(await reconcile(d1, Y, ad, f), 'absent', 'wrongly conclusive: the provider broke its assumption');
  d1.control.now = effectOf(d1, f).not_before;
  assert.equal((await run(d1, X, ad, f)).outcome, 'succeeded');
  assert.equal(effectOf(d1, f).state, 'done');
  d1.control.now = get(d1, 'SELECT claimed_at FROM coord_effect_attempts WHERE id = ?1', r.attempt).claimed_at + 2500;
  assert.equal(p.list(f).length, 2, 'the late copy landed');
  assert.equal(await reconcile(d1, Y, ad, f), 'drift', 'a done effect with a second copy');
  assert.equal((await run(d1, X, ad, f)).outcome, 'unknown', 'two copies: the adapter claims no success');
  assert.equal(await reconcile(d1, Y, ad, f), 'duplicate');
  assert.deepEqual([effectOf(d1, f).state, effectOf(d1, f).result], ['blocked', 'duplicate']);
  const report = await got(reportS(d1, A));
  assert.deepEqual(report.attention.map((x) => [x.effect_id, x.state]), [[f, 'blocked']]);
  // The steward removes the extra copy out of band, then requeues: the next attempt reuses the one left.
  p.remove(p.list(f)[1].id);
  await applied(requeueE(d1, A, f, effectOf(d1, f).attempts));
  assert.equal((await run(d1, X, ad, f)).outcome, 'succeeded');
  assert.deepEqual([effectOf(d1, f).state, effectOf(d1, f).attempts, p.list(f).length], ['done', 4, 1]);
});

test('XO12 partial and duplicated external state: conflict or duplicate, blocked; a steward\'s requeue after cleanup completes it once', async () => {
  const w = await execWorld();
  const { d1, X, Y, f } = w;
  const p = new FakeProvider(() => now(d1), { mode: 'keyed' });
  const ad = adapter(p);
  p.fault({ partial: true, lose: true });
  assert.equal((await run(d1, X, ad, f)).outcome, 'unknown');
  assert.equal(await reconcile(d1, Y, ad, f), 'conflict');
  assert.deepEqual([effectOf(d1, f).state, effectOf(d1, f).result,
    get(d1, 'SELECT detail FROM coord_effect_observations WHERE effect_id = ?1', f).detail], ['blocked', 'conflict', 'partial']);
  await unchanged(d1, () => claimX(d1, X, f, 1), refused('state_changed'), undefined, 'blocked: no claim');
  p.remove(p.list(f)[0].id);
  p.keys.delete(f); // out of band: the partial object and its key record removed
  await applied(requeueE(d1, A, f, 1));
  assert.equal((await run(d1, X, ad, f)).outcome, 'succeeded');
  assert.deepEqual([effectOf(d1, f).state, p.list(f).length, p.list(f)[0].partial], ['done', 1, false]);
  // A provider defect applying one call twice (tagged): duplicate, blocked; one copy removed; requeued; reused.
  const g = await syncEffect(d1);
  const q = new FakeProvider(() => now(d1), { mode: 'tagged', maxInFlight: 60 });
  const bd = adapter(q);
  q.fault({ twice: true, lose: true });
  assert.equal((await run(d1, X, bd, g)).outcome, 'unknown');
  assert.equal(await reconcile(d1, Y, bd, g), 'duplicate');
  q.remove(q.list(g)[1].id);
  await applied(requeueE(d1, A, g, 1));
  assert.equal((await run(d1, X, bd, g)).outcome, 'succeeded');
  assert.deepEqual([effectOf(d1, g).state, q.list(g).length, q.calls], ['done', 1, 1]);
});

test('XO13 a conflicting external object: never overwritten, blocked; a steward\'s cancellation stops the intent and undoes nothing outside', async () => {
  const w = await execWorld();
  const { d1, X, Y, f } = w;
  const p = new FakeProvider(() => now(d1), { mode: 'tagged', maxInFlight: 60 });
  const ad = adapter(p);
  const stray = p.stray(f, 'written by something else');
  assert.equal((await run(d1, X, ad, f)).outcome, 'unknown', 'the adapter finds an object it did not intend');
  assert.equal(p.calls, 0, 'and creates nothing beside it');
  assert.equal(await reconcile(d1, Y, ad, f), 'conflict');
  assert.equal(get(d1, 'SELECT detail FROM coord_effect_observations WHERE effect_id = ?1', f).detail, 'mismatch');
  await applied(cancelE(d1, A, f, 'blocked', 1));
  assert.deepEqual([effectOf(d1, f).state, effectOf(d1, f).result], ['cancelled', 'cancelled']);
  assert.equal(p.objects.get(stray).body, 'written by something else', 'the external object is left as it was');
  await unchanged(d1, () => claimX(d1, X, f, 1), refused('state_changed'));
});

test('XO14 outstanding attempts of revoked and expired executors: never failed by the revocation or expiry; resolved by another executor\'s observation; the attempt keeps its executor', async () => {
  const w = await execWorld();
  const { d1, X, Y, f } = w;
  const p = new FakeProvider(() => now(d1), { mode: 'tagged', maxInFlight: 300 });
  const ad = adapter(p);
  p.fault({ delay: 100 });
  const r = await run(d1, X, ad, f, { crash: true });
  await applied(revokeX(d1, A, X));
  assert.deepEqual([effectOf(d1, f).state, attemptOf(d1, r.attempt).outcome], ['claimed', null], 'revocation fails nothing');
  await unchanged(d1, () => reportX(d1, X, f, r.attempt, 'succeeded'), refused('executor_revoked'));
  d1.control.now = attemptOf(d1, r.attempt).expires_at + 300;
  assert.equal(await reconcile(d1, Y, ad, f), 'present');
  assert.deepEqual([attemptOf(d1, r.attempt).executor, attemptOf(d1, r.attempt).outcome, effectOf(d1, f).state], [X, 'lapsed', 'done']);
  assert.equal(get(d1, 'SELECT executor FROM coord_effect_observations WHERE attempt_id = ?1', r.attempt).executor, Y);
  // An executor expiring with its attempt open: its lease ended with it, so the observation may resolve it at once.
  const { xid: V, expires_at: vExp } = await executor(d1, { name: 'v-ending' });
  const g = await syncEffect(d1);
  const k = new FakeProvider(() => now(d1), { mode: 'keyed' });
  const kd = adapter(k);
  d1.control.now = vExp - 250;
  const U = (await executor(d1, { name: 'u-observer' })).xid; // Y has expired by now
  d1.control.now = vExp - 200;
  k.fault({ lose: true });
  const s = await run(d1, V, kd, g, { crash: true });
  assert.equal(attemptOf(d1, s.attempt).expires_at, vExp);
  d1.control.now = vExp;
  await unchanged(d1, () => reportX(d1, V, g, s.attempt, 'succeeded'), refused('executor_expired'));
  assert.equal(effectOf(d1, g).state, 'claimed', 'expiry fails nothing');
  assert.equal(await reconcile(d1, U, kd, g), 'present');
  assert.deepEqual([attemptOf(d1, s.attempt).executor, attemptOf(d1, s.attempt).outcome, effectOf(d1, g).state], [V, 'lapsed', 'done']);
});

test('XO15 uncertainty is never recorded as a finding: there is no uncertain or failed observation; nothing changes until the adapter can tell', async () => {
  const w = await execWorld();
  const { d1, X, Y, f } = w;
  const p = new FakeProvider(() => now(d1), { mode: 'tagged', maxInFlight: 100000 });
  const ad = adapter(p);
  p.fault({ delay: 90000 });
  const r = await run(d1, X, ad, f);
  assert.equal(r.outcome, 'unknown');
  const before = d1.dump();
  for (const at of [0, 1000, 50000]) {
    d1.control.now = T0 + LEASE + at;
    assert.equal(await reconcile(d1, Y, ad, f), 'uncertain');
  }
  assert.equal(d1.dump(), before, 'no observation, no transition, no retry');
  const xc = await xcred(Y);
  for (const result of ['uncertain', 'failed', 'unknown']) {
    await refusedWhole(d1, () => observeEffect(d1, xc, { kind: K.owned, effect_id: f, attempt_id: r.attempt, state: 'unknown',
      result, external_ref: null, detail: null, nonce: nonce() }), result);
  }
  assert.equal(XENV.COORD_EXECUTION_HOLD, undefined);
});

test('XO17 late reports: no call begins after the lease; a result its executor already has is recorded after it until an observation closes the attempt; never against a replacement or by a revoked or expired executor; a report racing an observation makes one transition', async () => {
  const w = await execWorld();
  const { d1, X, Y } = w;
  const p = new FakeProvider(() => now(d1), { mode: 'tagged', maxInFlight: 120 });
  const ad = adapter(p);
  const begin = async (x, f) => {
    const c = await claimFor(d1, x, f, effectOf(d1, f).attempts);
    const a = (await applied(c.out)).attempt;
    return { a, request: c.request };
  };
  // 1. Claimed, but not begun before its lease ended: the check refuses and nothing is sent; an observation after the
  // in-flight window finds it absent, and the next attempt makes the one object.
  const f1 = await syncEffect(d1);
  const b1 = await begin(X, f1);
  d1.control.now = b1.a.expires_at;
  const g1 = await guardedExecute(d1, X, b1.request, ad);
  assert.deepEqual([g1.started, g1.why, p.calls], [false, 'lease_ended', 0]);
  assert.equal(await reconcile(d1, Y, ad, f1), 'uncertain', 'within the window, absence proves nothing');
  d1.control.now = b1.a.expires_at + 120;
  assert.equal(await reconcile(d1, Y, ad, f1), 'absent');
  d1.control.now = effectOf(d1, f1).not_before;
  assert.equal((await run(d1, X, ad, f1)).outcome, 'succeeded');
  assert.deepEqual([p.list(f1).length, p.calls], [1, 1]);
  // 2. Begun within its lease, its result in hand only after the lease ended: recorded late, as it was; no new call.
  for (const [fault, outcome, state] of [[{}, 'succeeded', 'done'], [{ reject: 'rate_limited' }, 'failed', 'pending']]) {
    const f = await syncEffect(d1);
    const b = await begin(X, f);
    p.fault(fault);
    const g = await guardedExecute(d1, X, b.request, ad);
    assert.deepEqual([g.started, g.result.outcome], [true, outcome]);
    const calls = p.calls;
    d1.control.now = b.a.expires_at + 30;
    await applied(reportX(d1, X, f, b.a.attempt_id, outcome, { failure: g.result.failure ?? null, ref: g.result.ref ?? null }));
    assert.deepEqual([effectOf(d1, f).state, attemptOf(d1, b.a.attempt_id).outcome, attemptOf(d1, b.a.attempt_id).closed_at, p.calls],
      [state, outcome, b.a.expires_at + 30, calls], outcome);
    if (state === 'pending') assert.equal(effectOf(d1, f).not_before, b.a.expires_at + 30 + 60, 'the backoff from the report');
  }
  // 3. An observation closed the attempt first: the executor's late report is refused and changes nothing.
  const f3 = await syncEffect(d1);
  const b3 = await begin(X, f3);
  const g3 = await guardedExecute(d1, X, b3.request, ad);
  d1.control.now = b3.a.expires_at;
  assert.equal(await reconcile(d1, Y, ad, f3), 'present', 'what landed is found at once');
  await unchanged(d1, () => reportX(d1, X, f3, b3.a.attempt_id, 'succeeded', { ref: g3.result.ref }), refused('attempt_closed'));
  assert.deepEqual([attemptOf(d1, b3.a.attempt_id).outcome, effectOf(d1, f3).state], ['lapsed', 'done']);
  // 4. A replacement: a report on its predecessor is stale, and on the replacement it is not the reporter's.
  const f4 = await syncEffect(d1);
  const b4 = await begin(X, f4);
  p.fault({ timeout: true });
  assert.equal((await guardedExecute(d1, X, b4.request, ad)).result.outcome, 'unknown');
  d1.control.now = b4.a.expires_at + 120;
  assert.equal(await reconcile(d1, Y, ad, f4), 'absent');
  d1.control.now = effectOf(d1, f4).not_before;
  const r4 = await begin(Y, f4);
  for (const [a, error] of [[b4.a.attempt_id, 'attempt_stale'], [r4.a.attempt_id, 'not_attempt_owner']]) {
    for (const outcome of ['succeeded', 'unknown']) {
      await unchanged(d1, () => reportX(d1, X, f4, a, outcome), refused(error), undefined, `${error} ${outcome}`);
    }
  }
  assert.deepEqual([effectOf(d1, f4).attempt, attemptOf(d1, r4.a.attempt_id).executor, attemptOf(d1, r4.a.attempt_id).outcome],
    [r4.a.attempt_id, Y, null], 'the replacement untouched');
  // 5. Revoked or expired: its ordinary credential reports nothing; the attempt stays open for an observation.
  const { xid: V } = await executor(d1, { name: 'v-revoked' });
  const f5 = await syncEffect(d1);
  const b5 = await begin(V, f5);
  const g5 = await guardedExecute(d1, V, b5.request, ad);
  await applied(revokeX(d1, A, V));
  await unchanged(d1, () => reportX(d1, V, f5, b5.a.attempt_id, 'succeeded', { ref: g5.result.ref }), refused('executor_revoked'));
  const { xid: U, expires_at: uExp } = await executor(d1, { name: 'u-expiring' });
  const f6 = await syncEffect(d1);
  d1.control.now = uExp - 60;
  const W = (await executor(d1, { name: 'w-observer' })).xid;
  const b6 = await begin(U, f6);
  const g6 = await guardedExecute(d1, U, b6.request, ad);
  d1.control.now = uExp;
  await unchanged(d1, () => reportX(d1, U, f6, b6.a.attempt_id, 'succeeded', { ref: g6.result.ref }), refused('executor_expired'));
  assert.deepEqual([attemptOf(d1, b5.a.attempt_id).outcome, attemptOf(d1, b6.a.attempt_id).outcome], [null, null]);
  for (const f of [f5, f6]) assert.equal(await reconcile(d1, W, ad, f), 'present');
  // 6. A report and an observation of the same attempt, each built before the other committed: whichever commits first
  // is the one transition; the other is refused and writes nothing.
  for (const first of ['report', 'observation']) {
    const f = await syncEffect(d1);
    const b = await begin(W, f);
    const g = await guardedExecute(d1, W, b.request, ad);
    d1.control.now += COORD.execution.lease;
    const report = (binding = d1) => reportX(d1, W, f, b.a.attempt_id, 'succeeded', { ref: g.result.ref, binding });
    const observe = (binding = d1) => observeX(d1, W, f, b.a.attempt_id, 'claimed', 'present', { ref: g.result.ref, binding });
    const lost = first === 'report' ? await observe(late(d1, () => applied(report()))) : await report(late(d1, () => applied(observe())));
    assert.deepEqual(lost.external, refused(first === 'report' ? 'state_changed' : 'attempt_closed'), first);
    assert.deepEqual([effectOf(d1, f).state, attemptOf(d1, b.a.attempt_id).outcome], ['done', first === 'report' ? 'succeeded' : 'lapsed'], first);
    assert.deepEqual(get(d1, "SELECT count(*) AS n, group_concat(action) AS actions FROM coord_events WHERE effect_id = ?1 AND action <> 'effect_claim'", f),
      { n: 1, actions: first === 'report' ? 'effect_report' : 'effect_observe' }, first);
    assert.equal(count(d1, 'coord_effect_observations', `effect_id = '${f}'`), first === 'report' ? 0 : 1, first);
  }
});

test('XO18 an unknown outcome stays unresolved however long it lasts: never claimable, always listed and reported; no steward operation stands in for an observation', async () => {
  const w = await execWorld();
  const { d1, X, Y, f } = w;
  const DAY = 86400;
  const p = new FakeProvider(() => now(d1), { mode: 'keyed' });
  const ad = adapter(p);
  p.fault({ delay: 3650 * DAY }); // accepted and still in progress under its key for the whole test
  const r = await run(d1, X, ad, f);
  assert.equal(r.outcome, 'unknown');
  const before = d1.dump();
  for (const later of [LEASE, DAY, 30 * DAY, 89 * DAY]) {
    d1.control.now = T0 + later;
    assert.equal(await reconcile(d1, Y, ad, f), 'uncertain', `${later}`);
    await unchanged(d1, () => claimX(d1, Y, f, 1), refused('state_changed'), undefined, `${later}: no claim`);
    assert.ok(!(await got(listX(d1, Y, 'claimable'))).effects.length, `${later}: never claimable`);
    assert.deepEqual((await got(listX(d1, Y, 'unresolved'))).effects.map((e) => e.effect_id), [f], `${later}: listed`);
    assert.deepEqual((await got(reportS(d1, A))).attention.map((x) => [x.effect_id, x.state]), [[f, 'unknown']], `${later}: reported`);
  }
  assert.equal(d1.dump(), before, 'time alone wrote nothing');
  // A steward cancels or requeues nothing unknown, and a research credential neither reports nor observes.
  await refusedWhole(d1, () => cancelE(d1, A, f, 'unknown', 1), 'cancel naming unknown');
  await unchanged(d1, () => cancelE(d1, A, f, 'blocked', 1), refused('state_changed'), undefined, 'cancel naming blocked');
  await unchanged(d1, () => requeueE(d1, A, f, 1), refused('state_changed'), undefined, 'requeue');
  const steward = await cred(A);
  await assert.rejects(() => observeEffect(d1, steward, { kind: K.owned, effect_id: f, attempt_id: r.attempt, state: 'unknown',
    result: 'present', external_ref: null, detail: null, nonce: nonce() }), TypeError);
  await assert.rejects(() => reportAttempt(d1, steward, { kind: K.owned, effect_id: f, attempt_id: r.attempt, outcome: 'succeeded',
    failure: null, external_ref: null, nonce: nonce() }), TypeError);
  assert.equal(d1.dump(), before);
  // An observation is an executor's attestation: recorded as that executor's, whose creating steward is on its creation.
  p.inflight[0].at = now(d1);
  assert.equal(await reconcile(d1, Y, ad, f), 'present');
  assert.equal(get(d1, 'SELECT executor FROM coord_effect_observations WHERE attempt_id = ?1', r.attempt).executor, Y);
  assert.equal(get(d1, "SELECT actor FROM coord_events WHERE action = 'executor_create' AND executor_id = ?1", Y).actor, A);
});
