// 008F.2 steward controls (coord-effect-controls.js) over the node:sqlite D1 fake, through the real operation libraries:
// cancellation of pending and blocked effects (XS1); cancellation refused while an external operation may be under way
// or unknown, and by the database alone (XS2); requeue (XS3); requeue refused, held and exhausted (XS4); authority:
// another kind, no steward grant, a restricted steward, an executor (XS5); stale requests, replays and lost responses
// (XS6); failure at every statement position and defective statements (XS7); forms (XS8); with the transition rule
// dropped, the post-conditions alone (XS9).
// LABELLED SYNTHETIC: effects come from test-registered producers. Evidence: node:sqlite and Node WebCrypto only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { A, B, C, D, K, UNKNOWN, appoint, applied, count, cred, get, losing, nonce, otherForms, refused, refusedWhole,
  rewriting, unchanged, withoutCheck } from './coord-synthetic.js';
import { XENV, attemptOf, cancelE, claimX, defective, effectOf, execWorld, observeX, reportX, requeueE, stopsAt, syncEffect,
  verdict, xcred } from './coord-execution-synthetic.js';
import { restrictIdentity } from '../public/_worker.js/coord-restrict.js';
import { cancelEffect, requeueEffect } from '../public/_worker.js/coord-effect-controls.js';

const now = (d1) => get(d1, 'SELECT unixepoch() AS t').t;
const sized = (d1) => { const seen = {}; return { seen, prepare: (s) => d1.prepare(s), batch: (l) => { seen.count = l.length; return d1.batch(l); } }; };
// An effect blocked by a duplicate found after its nth attempt lapsed (n claims, the earlier ones failed to retry).
async function blocked(w, n = 1) {
  const { d1, X, Y } = w;
  const f = await syncEffect(d1);
  for (let i = 1; i <= n; i += 1) {
    d1.control.now = Math.max(now(d1), effectOf(d1, f).not_before);
    const a = (await applied(claimX(d1, X, f, i - 1))).attempt.attempt_id;
    if (i < n) await applied(reportX(d1, X, f, a, 'failed', { failure: 'rate_limited' }));
    else {
      d1.control.now = attemptOf(d1, a).expires_at;
      await applied(observeX(d1, Y, f, a, 'claimed', 'duplicate'));
    }
  }
  assert.deepEqual([effectOf(d1, f).state, effectOf(d1, f).attempts], ['blocked', n]);
  return f;
}

test('XS1 a steward cancels a pending or blocked effect: cancelled, its attempts and history kept, one steward event; 5 statements', async () => {
  const w = await execWorld();
  const { d1, f } = w;
  const t = sized(d1);
  const out = await cancelE(d1, A, f, 'pending', 0, { binding: t });
  assert.deepEqual(out.external, { ok: true, replay: false, kind: K.owned, effect_id: f, state: 'cancelled' });
  assert.equal(t.seen.count, 5);
  const ev = get(d1, "SELECT * FROM coord_events WHERE action = 'effect_cancel'");
  assert.deepEqual([ev.actor, ev.kind, ev.role, ev.grant_id, ev.effect_id, ev.executor_id, ev.attempt_id],
    [A, K.owned, 'steward', d1.grants.owned, f, null, null]);
  const e = effectOf(d1, f);
  assert.deepEqual([e.state, e.result, e.attempts, e.attempt, e.last_event, e.updated_at], ['cancelled', 'cancelled', 0, null, ev.id, ev.at]);
  const g = await blocked(w, 2);
  const before = { attempts: count(d1, 'coord_effect_attempts', `effect_id = '${g}'`), observations: count(d1, 'coord_effect_observations') };
  await applied(cancelE(d1, A, g, 'blocked', 2));
  assert.deepEqual([effectOf(d1, g).state, effectOf(d1, g).attempts], ['cancelled', 2]);
  assert.deepEqual([count(d1, 'coord_effect_attempts', `effect_id = '${g}'`), count(d1, 'coord_effect_observations')],
    [before.attempts, before.observations], 'nothing removed');
  // Cancelled is final: no claim, no second cancellation.
  await unchanged(d1, () => claimX(d1, w.X, g, 2), refused('state_changed'));
  await unchanged(d1, () => cancelE(d1, A, g, 'blocked', 2), refused('state_changed'));
});

test('XS2 no cancellation while an external operation may be under way or its outcome is unknown: refused by the guard and by the database alone', async () => {
  const w = await execWorld();
  const { d1, X, f } = w;
  const a = (await applied(claimX(d1, X, f, 0))).attempt.attempt_id;
  for (const state of ['claimed', 'unknown', 'done', 'failed', 'cancelled']) {
    await refusedWhole(d1, () => cancelE(d1, A, f, state, 1), `naming ${state}`);
  }
  await unchanged(d1, () => cancelE(d1, A, f, 'pending', 1), refused('state_changed'), undefined, 'claimed, lease running');
  await unchanged(d1, () => cancelE(d1, A, f, 'pending', 1, { binding: rewriting(d1, withoutCheck(/f\.state = @state|f\.state = \?/)) }),
    UNKNOWN, undefined, 'claimed, the database alone');
  d1.control.now = attemptOf(d1, a).expires_at;
  await unchanged(d1, () => cancelE(d1, A, f, 'pending', 1), refused('state_changed'), undefined, 'claimed, lease ended');
  await applied(reportX(d1, X, f, a, 'unknown'));
  await unchanged(d1, () => cancelE(d1, A, f, 'blocked', 1), refused('state_changed'), undefined, 'unknown');
  await unchanged(d1, () => cancelE(d1, A, f, 'blocked', 1, { binding: rewriting(d1, withoutCheck(/f\.state = /)) }),
    UNKNOWN, undefined, 'unknown, the database alone');
  assert.equal(effectOf(d1, f).state, 'unknown');
});

test('XS3 a steward requeues a blocked effect: pending at once, the same effect with its attempts and history; the next claim is the next attempt', async () => {
  const w = await execWorld();
  const { d1, X } = w;
  const f = await blocked(w, 2);
  const blockedAt = effectOf(d1, f);
  d1.control.now += 77;
  const t = sized(d1);
  const out = await requeueE(d1, A, f, 2, { binding: t });
  assert.deepEqual(out.external, { ok: true, replay: false, kind: K.owned, effect_id: f, state: 'pending' });
  assert.equal(t.seen.count, 5);
  const e = effectOf(d1, f);
  assert.deepEqual([e.id, e.state, e.result, e.attempts, e.attempt, e.not_before, e.create_event],
    [f, 'pending', null, 2, blockedAt.attempt, now(d1), blockedAt.create_event]);
  const c = await applied(claimX(d1, X, f, 2));
  assert.equal(c.attempt.n, 3);
});

test('XS4 requeue refused: not blocked, the attempt limit reached, or while the deployment holds execution (before any store call)', async () => {
  const w = await execWorld();
  const { d1, X, f } = w;
  await unchanged(d1, () => requeueE(d1, A, f, 0), refused('state_changed'), undefined, 'pending');
  const a = (await applied(claimX(d1, X, f, 0))).attempt.attempt_id;
  await unchanged(d1, () => requeueE(d1, A, f, 1), refused('state_changed'), undefined, 'claimed');
  await applied(reportX(d1, X, f, a, 'unknown'));
  await unchanged(d1, () => requeueE(d1, A, f, 1), refused('state_changed'), undefined, 'unknown: observe first');
  await unchanged(d1, () => requeueE(d1, A, f, 1, { binding: rewriting(d1, withoutCheck(/f\.state = 'blocked'/)) }), UNKNOWN,
    undefined, 'unknown, the database alone');
  // Blocked after the fifth attempt: never requeued (it could never be claimed); a steward cancels it instead.
  const g = await blocked(w, 5);
  await unchanged(d1, () => requeueE(d1, A, g, 5), refused('attempts_exhausted'));
  await applied(cancelE(d1, A, g, 'blocked', 5));
  // Held: refused before the store; cancellation is still accepted under the hold.
  const h = await blocked(w, 1);
  for (const value of ['1', '', 'restore']) {
    await unchanged(d1, () => requeueE(d1, A, h, 1, { env: { ...XENV, COORD_EXECUTION_HOLD: value } }), refused('execution_held'), 0, value);
  }
  await unchanged(d1, () => requeueEffect(d1, null, null, { kind: K.owned, effect_id: h, attempts: 1, nonce: nonce() }),
    refused('execution_held'), 0, 'no environment');
  await applied(cancelE(d1, A, h, 'blocked', 1));
  assert.equal(effectOf(d1, h).state, 'cancelled');
});

test('XS5 authority: only an effective steward of the effect\'s kind, unrestricted, through a research credential', async () => {
  const w = await execWorld();
  const { d1, X } = w;
  const f = await blocked(w);
  await unchanged(d1, () => cancelE(d1, B, f, 'blocked', 1), refused('not_steward'), undefined, 'no grant');
  await appoint(d1, A, C, 'reviewer', K.owned);
  await unchanged(d1, () => requeueE(d1, C, f, 1), refused('not_steward'), undefined, 'a reviewer');
  await unchanged(d1, () => cancelE(d1, A, f, 'blocked', 1, { kind: K.shared }), refused('effect_not_found'), undefined, 'another kind');
  // A second steward restricts A in the kind: A's credential is refused there.
  await appoint(d1, A, D, 'steward', K.owned);
  await applied(restrictIdentity(d1, await cred(D), { kind: K.owned, rid: A, reason: 'security', rev: 0, nonce: nonce() }));
  await unchanged(d1, () => cancelE(d1, A, f, 'blocked', 1), refused('identity_restricted'));
  await applied(requeueE(d1, D, f, 1));
  // An executor credential is never a steward's.
  await assert.rejects(async () => cancelEffect(d1, await xcred(X), { kind: K.owned, effect_id: f, state: 'pending', attempts: 1,
    nonce: nonce() }), TypeError);
});

test('XS6 stale requests, replays and lost responses: a request for a state that has changed changes nothing; the identical request is answered from its event', async () => {
  const w = await execWorld();
  const { d1, X } = w;
  const f = await blocked(w);
  // Requeue lost after commit: replayed, never applied twice.
  const n = nonce();
  assert.deepEqual((await requeueE(d1, A, f, 1, { n, binding: losing(d1) })).external, UNKNOWN);
  assert.equal(effectOf(d1, f).state, 'pending');
  const before = d1.dump();
  assert.deepEqual((await requeueE(d1, A, f, 1, { n })).external, { ok: true, replay: true, kind: K.owned, effect_id: f, state: 'pending' });
  assert.equal(d1.dump(), before);
  // A stale cancellation (built when the effect was blocked) after the requeue: refused.
  await unchanged(d1, () => cancelE(d1, A, f, 'blocked', 1), refused('state_changed'));
  // Claimed again and blocked again: a stale requeue for the earlier count is refused.
  const a = (await applied(claimX(d1, X, f, 1))).attempt.attempt_id;
  d1.control.now = attemptOf(d1, a).expires_at;
  await applied(observeX(d1, w.Y, f, a, 'claimed', 'conflict'));
  await unchanged(d1, () => requeueE(d1, A, f, 1), refused('state_changed'), undefined, 'another attempt count');
  await unchanged(d1, () => cancelE(d1, A, f, 'blocked', 1), refused('state_changed'), undefined, 'blocked again, another count');
  // Cancel replay; the same nonce for another request is request_reused; a replay after the grant ended is not_steward.
  const m = nonce();
  await applied(cancelE(d1, A, f, 'blocked', 2, { n: m }));
  assert.equal((await cancelE(d1, A, f, 'blocked', 2, { n: m })).internal.outcome, 'replayed');
  await unchanged(d1, () => cancelE(d1, A, f, 'pending', 2, { n: m }), refused('request_reused'));
  const g = await syncEffect(d1);
  const k = nonce();
  await applied(cancelE(d1, A, g, 'pending', 0, { n: k }));
  const { renounceRole } = await import('../public/_worker.js/coord-roles.js');
  await appoint(d1, A, C, 'steward', K.owned); // so A is not the last steward
  await applied(renounceRole(d1, await cred(A), { kind: K.owned, role: 'steward', grant_id: d1.grants.owned, nonce: nonce() }));
  await unchanged(d1, () => cancelE(d1, A, g, 'pending', 0, { n: k }), refused('not_steward'));
});

test('XS7 a failure between any two statements undoes a cancellation or requeue; defective statements are refused before commit', async () => {
  const w = await execWorld();
  const { d1 } = w;
  for (let at = 1; at < 5; at += 1) {
    const f = await blocked(w);
    for (const run of [() => cancelE(d1, A, f, 'blocked', 1), () => requeueE(d1, A, f, 1)]) {
      d1.control.between = (i) => { if (i === at) throw new Error('fail'); };
      try { await unchanged(d1, run, UNKNOWN, undefined, `at ${at}`); } finally { d1.control.between = null; }
    }
  }
  const f = await blocked(w);
  const other = await blocked(w);
  const cancel = (binding) => cancelE(d1, A, f, 'blocked', 1, { binding });
  const requeue = (binding) => requeueE(d1, A, f, 1, { binding });
  for (const [why, run, rewrite] of [
    ['another effect cancelled', cancel, (s) => s.replace('AND coord_effects.id = ev.effect_id', `AND coord_effects.id = '${other}'`)],
    ['cancelled as blocked', cancel, (s) => s.replace("SET state = 'cancelled', result = 'cancelled'", "SET state = 'blocked', result = 'cancelled'")],
    ['another effect requeued', requeue, (s) => s.replace('AND coord_effects.id = ev.effect_id', `AND coord_effects.id = '${other}'`)],
    ['requeued for later', requeue, (s) => s.replace('not_before = ev.at,', 'not_before = ev.at + 60,')],
    ['requeued with a result', requeue, (s) => s.replace('result = NULL, not_before', "result = 'duplicate', not_before")]]) {
    const before = d1.dump();
    const b = defective(d1, rewrite);
    const res = await run(b);
    verdict(res, b.seen, why);
    assert.deepEqual(res.external, UNKNOWN, why);
    assert.equal(d1.dump(), before, why);
  }
  // Each rewrite applies to the statement it names.
  assert.ok(effectOf(d1, other).state === 'blocked' && effectOf(d1, f).state === 'blocked');
});

test('XS9 with the transition rule dropped (LABELLED store), the post-conditions alone refuse a defective cancellation or requeue before commit', async () => {
  const w = await execWorld();
  const { d1 } = w;
  d1.raw.exec('DROP TRIGGER coord_effects_transition');
  const f = await blocked(w);
  const cancel = (binding) => cancelE(d1, A, f, 'blocked', 1, { binding });
  const requeue = (binding) => requeueE(d1, A, f, 1, { binding });
  // 5 statements: guard 0, diagnosis 1, effect 2 and its count 3, post-conditions 4.
  await stopsAt(d1, cancel, (s) => s.replace("SET state = 'cancelled', result = 'cancelled'", "SET state = 'blocked', result = 'cancelled'"), 4, 'blocked, not cancelled');
  await stopsAt(d1, cancel, (s) => s.replace("SET state = 'cancelled', result = 'cancelled'",
    "SET state = 'cancelled', result = 'cancelled', attempts = coord_effects.attempts + 1"), 4, 'its attempts raised');
  await stopsAt(d1, requeue, (s) => s.replace('not_before = ev.at,', 'not_before = ev.at + 60,'), 4, 'requeued for later');
  await stopsAt(d1, requeue, (s) => s.replace("SET state = 'pending', result = NULL", "SET state = 'cancelled', result = 'cancelled'"), 4, 'cancelled, not requeued');
  await applied(requeue(d1));
  assert.equal(effectOf(d1, f).state, 'pending');
});

test('XS8 forms: every malformed cancellation or requeue is refused whole before the store', async () => {
  const w = await execWorld();
  const { d1, f } = w;
  const c = await cred(A);
  const cancel = { kind: K.owned, effect_id: f, state: 'pending', attempts: 0, nonce: nonce() };
  const cf = otherForms(cancel, { result: 'cancelled' });
  for (const [why, input] of cf.forms) await refusedWhole(d1, () => cancelEffect(d1, c, input), why);
  const requeue = { kind: K.owned, effect_id: f, attempts: 0, nonce: nonce() };
  const rf = otherForms(requeue, { state: 'blocked' });
  for (const [why, input] of rf.forms) await refusedWhole(d1, () => requeueEffect(d1, XENV, c, input), why);
  for (const [why, over] of [['attempts -1', { attempts: -1 }], ['attempts 21', { attempts: 21 }], ['an attempt id', { effect_id: 'a_' + '1'.repeat(32) }]]) {
    await refusedWhole(d1, () => cancelEffect(d1, c, { ...cancel, ...over }), why);
    await refusedWhole(d1, () => requeueEffect(d1, XENV, c, { ...requeue, ...over }), why);
  }
  assert.equal(cf.reads.n + rf.reads.n, 0);
});
