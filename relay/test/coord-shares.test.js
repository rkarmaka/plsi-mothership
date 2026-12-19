// 008F.4 snapshot sharing (contracts/COORD.md §4.13; coord-shares.js, coord-effects.js APPLICABLE and FREE, coord-execution.js,
// migration 0011) through the real operations and a LABELLED synthetic Drive permission model (fake-shares.js): a share
// and an unshare run (SH1); already shared and already unshared (SH2); duplicate claims and replays (SH3); lost answers
// and unknown outcomes resolved by observation first (SH4, SH5); partial permission changes (SH6); stale sharing after a
// withdrawal (SH7); stale unsharing after a replacement publication (SH8); external completion after the authorization
// ended, and drift (SH9); one target, one operation in flight, at the runner and in the database (SH10); every snapshot
// of a 25-artifact publication (SH11); current eligibility by standing at the claim, at serving and before the call
// (SH12-SH16: since the 009B final authorization, 2026-12-19, a claim or a lease never overrides it). No real Drive
// call: every provider behaviour here is an assumption (P8).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as states from './coord-states.js';
import { A, B, C, DOMAINS, K, PUB, applied, count, cred, get, nonce, refused, rows, unchanged, withdrawC }
  from './coord-synthetic.js';
import { claimX, effectOf, observeX, outcome, refusedBy, reportX, without, xcred } from './coord-execution-synthetic.js';
import { PUB_TEXT, accepted, effectsOf, generationOf, observeShare, publicationOf, publishP, pubWorld, runShare, runSync,
  served, sharedScene, syncOf, withdrawP }
  from './coord-publication-synthetic.js';
import { FakeShares, shareAdapter } from './fake-shares.js';
import { defineDomain, registry } from '../public/_worker.js/coord-domains.js';
import { consentC } from './coord-synthetic.js';

// A published syn_pub version with n artifacts, its share effects and a permission model holding their snapshots.
async function published(n = 1, over = {}) {
  const d1 = await pubWorld();
  const s = await accepted(d1, { n, ...over });
  const out = await applied(publishP(d1, s));
  const shares = new FakeShares();
  const fx = effectsOf(d1, "type = 'snapshot_share' AND publication_id = ?1", out.publication_id);
  for (const f of fx) shares.file(f.locator);
  return { d1, s, l: out.publication_id, shares, ad: shareAdapter(shares), fx };
}
const unsharesOf = (d1, l) => effectsOf(d1, "type = 'snapshot_unshare' AND publication_id = ?1", l);

test('SH1 a share makes its snapshot publicly readable once, reported with the permission it made; an unshare of the ended publication removes it; each claim and report 7 statements', async () => {
  const { d1, l, shares, ad, fx: [f] } = await published();
  const run = await runShare(d1, ad, f.id);
  assert.equal(run.claim.state, 'claimed');
  assert.deepEqual([run.order.type, run.order.snapshot, run.order.publication_id, run.order.applicable],
    ['snapshot_share', f.locator, l, true]);
  assert.equal(run.report.outcome, 'succeeded');
  assert.deepEqual(shares.perms(f.locator).map((p) => [p.type, p.role]), [['anyone', 'reader']]);
  assert.equal(effectOf(d1, f.id).state, 'done');
  assert.equal(get(d1, 'SELECT external_ref FROM coord_effect_attempts WHERE id = ?1', run.attempt).external_ref,
    shares.perms(f.locator)[0].id);
  await applied(withdrawP(d1, l));
  const [u] = unsharesOf(d1, l);
  assert.equal(u.locator, f.locator);
  const off = await runShare(d1, ad, u.id);
  assert.deepEqual([off.order.type, off.order.applicable, off.report.outcome], ['snapshot_unshare', true, 'succeeded']);
  assert.equal(shares.exposed(f.locator), 0);
  assert.equal(effectOf(d1, u.id).state, 'done');
  // Measured: a share's and an unshare's claim and report, 7 statements each.
  const t = await published();
  const sizes = [];
  const counting = { prepare: (q) => t.d1.prepare(q), batch: (b) => { sizes.push(b.length); return t.d1.batch(b); } };
  const { reportX } = await import('./coord-execution-synthetic.js');
  const c = await applied(claimX(t.d1, t.d1.x.W, t.fx[0].id, 0, { kind: K.pub, binding: counting }));
  await applied(reportX(t.d1, t.d1.x.W, t.fx[0].id, c.attempt.attempt_id, 'succeeded', { kind: K.pub, binding: counting }));
  await applied(withdrawP(t.d1, t.l));
  const [tu] = unsharesOf(t.d1, t.l);
  const cu = await applied(claimX(t.d1, t.d1.x.W, tu.id, 0, { kind: K.pub, binding: counting }));
  await applied(reportX(t.d1, t.d1.x.W, tu.id, cu.attempt.attempt_id, 'succeeded', { kind: K.pub, binding: counting }));
  assert.deepEqual(sizes, [7, 7, 7, 7]);
});

test('SH2 never assumed idempotent: a share that finds a public reader reports it and creates none; an unshare that finds none succeeds as already withdrawn; a missing snapshot is never shared', async () => {
  const { d1, l, shares, ad, fx: [f] } = await published();
  shares.add(f.locator, { type: 'anyone', role: 'reader' });
  const run = await runShare(d1, ad, f.id);
  assert.equal(run.report.outcome, 'succeeded');
  assert.equal(shares.calls('create'), 0);
  assert.equal(shares.exposed(f.locator), 1);
  await applied(withdrawP(d1, l));
  shares.remove(f.locator, shares.perms(f.locator)[0].id); // removed out of band
  const [u] = unsharesOf(d1, l);
  assert.equal((await runShare(d1, ad, u.id)).report.outcome, 'succeeded');
  assert.equal(shares.calls('delete'), 1); // the out-of-band removal only
  // A snapshot gone: the share fails terminally (its integrity is the snapshot executor's to record), nothing made.
  const t = await published();
  t.shares.vanish(t.fx[0].locator);
  const gone = await runShare(t.d1, t.ad, t.fx[0].id);
  assert.deepEqual([gone.report.outcome, effectOf(t.d1, t.fx[0].id).state, effectOf(t.d1, t.fx[0].id).result],
    ['failed', 'failed', 'target_missing']);
});

test('SH3 duplicate requests: a second claim of a claimed share is refused; the identical claim replayed starts nothing; a second report is refused; one permission', async () => {
  const { d1, shares, ad, fx: [f] } = await published();
  const c = await claimX(d1, d1.x.W, f.id, 0, { kind: K.pub, n: 'a'.repeat(32) });
  assert.equal(c.external.state, 'claimed');
  await unchanged(d1, () => claimX(d1, d1.x.W, f.id, 0, { kind: K.pub }), refused('state_changed'));
  const before = d1.dump();
  assert.equal((await claimX(d1, d1.x.W, f.id, 0, { kind: K.pub, n: 'a'.repeat(32) })).external.replay, true);
  assert.equal(d1.dump(), before);
  const id = shares.create(f.locator, { type: 'anyone', role: 'reader' });
  const a = c.external.attempt.attempt_id;
  const { reportX } = await import('./coord-execution-synthetic.js');
  await applied(reportX(d1, d1.x.W, f.id, a, 'succeeded', { kind: K.pub, ref: id }));
  await unchanged(d1, () => reportX(d1, d1.x.W, f.id, a, 'succeeded', { kind: K.pub, ref: id }), refused('attempt_closed'));
  assert.equal(shares.exposed(f.locator), 1);
  assert.ok(ad);
});

test('SH4 a lost answer after the permission was made: unknown, never retried blindly; an observation finds it present and the effect is done; one permission', async () => {
  const { d1, shares, ad, fx: [f] } = await published();
  shares.fault('create_lost');
  const run = await runShare(d1, ad, f.id);
  assert.equal(run.report.outcome, 'unknown');
  assert.equal(effectOf(d1, f.id).state, 'unknown');
  await unchanged(d1, () => claimX(d1, d1.x.W, f.id, 1, { kind: K.pub }), refused('state_changed'));
  assert.equal((await observeShare(d1, ad, f.id, 'unknown')).internal.outcome, 'applied');
  assert.equal(effectOf(d1, f.id).state, 'done');
  assert.equal(shares.exposed(f.locator), 1);
  assert.equal(shares.calls('create'), 1);
});

test('SH5 unknown outcomes that are not clean: two permissions made (duplicate) or a public writer (conflict) block the effect for a steward; absence after a refused call makes it pending again', async () => {
  const { d1, shares, ad, fx: [f] } = await published();
  shares.fault('create_twice').fault('create_lost');
  assert.equal((await runShare(d1, ad, f.id)).report.outcome, 'unknown');
  await applied(observeShare(d1, ad, f.id, 'unknown'));
  assert.deepEqual([effectOf(d1, f.id).state, effectOf(d1, f.id).result], ['blocked', 'duplicate']);
  const t = await published();
  t.shares.add(t.fx[0].locator, { type: 'anyone', role: 'writer' });
  assert.equal((await runShare(t.d1, t.ad, t.fx[0].id)).report.outcome, 'unknown');
  await applied(observeShare(t.d1, t.ad, t.fx[0].id, 'unknown'));
  assert.deepEqual([effectOf(t.d1, t.fx[0].id).state, effectOf(t.d1, t.fx[0].id).result], ['blocked', 'conflict']);
  const u = await published();
  u.shares.fault('create_error');
  assert.equal((await runShare(u.d1, u.ad, u.fx[0].id)).report.outcome, 'unknown');
  await applied(observeShare(u.d1, u.ad, u.fx[0].id, 'unknown'));
  assert.equal(effectOf(u.d1, u.fx[0].id).state, 'pending');
});

test('SH6 partial permission changes: an unshare that removed one of two public permissions before failing is unknown; observed still exposed it is retried, and the retry removes the rest', async () => {
  const { d1, l, shares, ad, fx: [f] } = await published();
  await runShare(d1, ad, f.id);
  shares.add(f.locator, { type: 'anyone', role: 'reader' }); // a second public permission, out of band
  await applied(withdrawP(d1, l));
  const [u] = unsharesOf(d1, l);
  shares.fault('nothing'); // no-op marker
  const orig = shares.remove.bind(shares);
  let n = 0;
  shares.remove = (ref, id) => { n += 1; if (n === 2) throw new Error('refused'); return orig(ref, id); };
  assert.equal((await runShare(d1, ad, u.id)).report.outcome, 'unknown');
  assert.equal(shares.exposed(f.locator), 1);
  shares.remove = orig;
  await applied(observeShare(d1, ad, u.id, 'unknown'));
  assert.equal(effectOf(d1, u.id).state, 'pending');
  d1.control.now = effectOf(d1, u.id).not_before;
  assert.equal((await runShare(d1, ad, u.id)).report.outcome, 'succeeded');
  assert.equal(shares.exposed(f.locator), 0);
});

test('SH7 stale sharing after a withdrawal: a pending share is cancelled at its claim; a claimed one whose publication ended before the call makes no call and fails inapplicable; its unshare follows', async () => {
  const { d1, l, shares, ad, fx } = await published(2);
  await applied(withdrawP(d1, l));
  const gone = await runShare(d1, ad, fx[0].id);
  assert.deepEqual([gone.claim.state, effectOf(d1, fx[0].id).result], ['cancelled', 'inapplicable']);
  assert.equal(count(d1, 'coord_effect_attempts', `effect_id = '${fx[0].id}'`), 0);
  // Claimed while live, the publication ended before the provider call: the pre-call read says it no longer applies.
  const t = await published();
  const c = await applied(claimX(t.d1, t.d1.x.W, t.fx[0].id, 0, { kind: K.pub }));
  await applied(withdrawP(t.d1, t.l));
  const { shareOrder } = await import('../public/_worker.js/coord-shares.js');
  const { xcred, reportX } = await import('./coord-execution-synthetic.js');
  const order = await shareOrder(t.d1, DOMAINS, await xcred(t.d1.x.W), { kind: K.pub, effect_id: t.fx[0].id,
    attempt_id: c.attempt.attempt_id });
  assert.equal(order.external.applicable, false);
  const did = t.ad.share(order.external);
  assert.deepEqual(did, { outcome: 'failed', failure: 'inapplicable' });
  await applied(reportX(t.d1, t.d1.x.W, t.fx[0].id, c.attempt.attempt_id, 'failed', { kind: K.pub, failure: 'inapplicable' }));
  assert.deepEqual([t.shares.calls('create'), effectOf(t.d1, t.fx[0].id).state], [0, 'failed']);
  const [u] = unsharesOf(t.d1, t.l);
  assert.equal((await runShare(t.d1, t.ad, u.id)).report.outcome, 'succeeded');
  assert.ok(shares && ad);
});

test('SH8 stale unsharing after a replacement publication: the old publication\'s unshare is cancelled while the replacement exposes the snapshot; the replacement\'s access stays; the replacement\'s own unshare removes it later', async () => {
  const { d1, s, l, shares, ad, fx: [f] } = await published();
  await runShare(d1, ad, f.id);
  await applied(withdrawC(d1, B, s.p, s.consents[0], { kind: K.pub }));
  const [u1] = unsharesOf(d1, l);
  await applied(consentC(d1, B, s.p, s.v, { kind: K.pub, agreement: PUB_TEXT }));
  const l2 = (await applied(publishP(d1, s))).publication_id;
  const [f2] = effectsOf(d1, "type = 'snapshot_share' AND publication_id = ?1", l2);
  assert.equal(f2.locator, f.locator);
  // The stale unshare: cancelled at its claim, no call.
  const stale = await runShare(d1, ad, u1.id);
  assert.deepEqual([stale.claim.state, effectOf(d1, u1.id).result], ['cancelled', 'inapplicable']);
  assert.equal(shares.exposed(f.locator), 1);
  // The replacement's share finds the permission already there and reports it.
  assert.equal((await runShare(d1, ad, f2.id)).report.outcome, 'succeeded');
  assert.equal(shares.calls('create'), 1);
  await applied(withdrawP(d1, l2));
  const [u2] = unsharesOf(d1, l2);
  assert.equal((await runShare(d1, ad, u2.id)).report.outcome, 'succeeded');
  assert.equal(shares.exposed(f.locator), 0);
  assert.equal(publicationOf(d1, l).end_reason, 'consent_withdrawn');
});

test('SH9 external completion after the authorization ended: a share still in flight when its publication ended keeps its unshare waiting; one landing after it was observed absent is found by reconciliation, and the done unshare reopens and removes it', async () => {
  const { d1, l, shares, ad, fx: [f] } = await published();
  shares.fault('late');
  assert.equal((await runShare(d1, ad, f.id)).report.outcome, 'unknown');
  await applied(withdrawP(d1, l));
  const [u] = unsharesOf(d1, l);
  // While the share's outcome is unknown, the unshare waits (target_busy): it never runs before the share resolves.
  await unchanged(d1, () => claimX(d1, d1.x.W, u.id, 0, { kind: K.pub }), refused('target_busy'));
  // Observed absent (the late call has not landed), the share is pending again, then cancelled as inapplicable.
  await applied(observeShare(d1, ad, f.id, 'unknown'));
  d1.control.now = effectOf(d1, f.id).not_before;
  assert.equal((await runShare(d1, ad, f.id)).claim.state, 'cancelled');
  assert.equal((await runShare(d1, ad, u.id)).report.outcome, 'succeeded');
  // The late call lands after all: the snapshot is public again with no live publication. Reconciliation finds it.
  shares.land();
  assert.equal(shares.exposed(f.locator), 1);
  assert.equal((await observeShare(d1, ad, u.id, 'done')).internal.outcome, 'applied'); // drift: reopened
  assert.equal(effectOf(d1, u.id).state, 'pending');
  assert.equal((await runShare(d1, ad, u.id)).report.outcome, 'succeeded');
  assert.equal(shares.exposed(f.locator), 0);
});

test('SH10 one operation per target in flight: a share waits for an unshare in flight or blocked on its snapshot, an unshare for a share in flight; the database refuses each attempt alone; a done share reopens only while its publication is live', async () => {
  const { d1, s, l, shares, ad, fx: [f] } = await published();
  await runShare(d1, ad, f.id);
  await applied(withdrawC(d1, B, s.p, s.consents[0], { kind: K.pub }));
  const [u] = unsharesOf(d1, l);
  const cu = await applied(claimX(d1, d1.x.W, u.id, 0, { kind: K.pub })); // the unshare in flight
  await applied(consentC(d1, B, s.p, s.v, { kind: K.pub, agreement: PUB_TEXT }));
  const l2 = (await applied(publishP(d1, s))).publication_id;
  const [f2] = effectsOf(d1, "type = 'snapshot_share' AND publication_id = ?1", l2);
  await unchanged(d1, () => claimX(d1, d1.x.W, f2.id, 0, { kind: K.pub }), refused('target_busy'));
  // The database alone: with the runner's check bypassed (a raw attempt), its rule refuses the attempt.
  const raw = () => d1.raw.prepare('INSERT INTO coord_effect_attempts (id, effect_id, n, executor, claimed_at, expires_at, '
    + 'claim_event) VALUES (?1, ?2, 1, ?3, ?4, ?5, ?6)').run(`a_${'9'.repeat(32)}`, f2.id, d1.x.W, d1.control.now,
    d1.control.now + 60, get(d1, "SELECT id FROM coord_events WHERE action = 'effect_claim' LIMIT 1").id);
  refusedBy(d1, ['a publication effect is applicable and its target is free', 'coord_effect_attempts:'], raw, 'busy');
  // The unshare ran (removal first) and reports; then the replacement's share runs and makes the access again.
  shares.remove(f.locator, shares.perms(f.locator)[0].id);
  const { reportX } = await import('./coord-execution-synthetic.js');
  await applied(reportX(d1, d1.x.W, u.id, cu.attempt.attempt_id, 'succeeded', { kind: K.pub }));
  assert.equal((await runShare(d1, ad, f2.id)).report.outcome, 'succeeded');
  assert.equal(shares.exposed(f.locator), 1);
  // A done share whose publication is live reopens on drift; once ended, never.
  shares.remove(f.locator, shares.perms(f.locator)[0].id);
  await applied(observeShare(d1, ad, f2.id, 'done'));
  assert.equal(effectOf(d1, f2.id).state, 'pending');
  assert.equal((await runShare(d1, ad, f2.id)).report.outcome, 'succeeded');
  await applied(withdrawP(d1, l2));
  shares.remove(f.locator, shares.perms(f.locator)[0].id);
  const e = effectOf(d1, f2.id);
  await unchanged(d1, () => observeX(d1, d1.x.W, f2.id, e.attempt, 'done', 'absent', { kind: K.pub }),
    refused('observation_unsupported'));
  assert.throws(() => d1.raw.prepare("UPDATE coord_effects SET state = 'pending' WHERE id = ?1").run(f2.id),
    /a done effect reopens only while it applies|a change is one allowed transition/);
});

test('SH11 every counted snapshot of a 25-artifact publication: 25 shares in the request\'s one outbox statement, each run once; the withdrawal\'s 25 unshares remove them all', async () => {
  const { d1, l, shares, ad, fx } = await published(25);
  assert.equal(fx.length, 25);
  assert.equal(new Set(fx.map((f) => f.locator)).size, 25);
  for (const f of fx) assert.equal((await runShare(d1, ad, f.id)).report.outcome, 'succeeded');
  assert.equal(fx.reduce((n, f) => n + shares.exposed(f.locator), 0), 25);
  const sizes = [];
  const out = await withdrawP(d1, l, { binding: { prepare: (q) => d1.prepare(q), batch: (b) => { sizes.push(b.length);
    return d1.batch(b); } } });
  assert.equal(out.internal.outcome, 'applied');
  assert.deepEqual(sizes, [9]);
  const us = unsharesOf(d1, l);
  assert.equal(us.length, 25);
  for (const u of us) assert.equal((await runShare(d1, ad, u.id)).report.outcome, 'succeeded');
  assert.equal(fx.reduce((n, f) => n + shares.exposed(f.locator), 0), 0);
  assert.ok(A);
});

// 008F.4 final review (decided 2026-12-18). A raw attempt of an effect, as a defective runner would write it (with the
// other attempt rules dropped, any event no attempt claims will do as its claim).
const rawAttempt = (d1, f) => () => d1.raw.prepare('INSERT INTO coord_effect_attempts (id, effect_id, n, executor, '
  + 'claimed_at, expires_at, claim_event) VALUES (?1, ?2, 1, ?3, ?4, ?5, ?6)').run(`a_${'8'.repeat(32)}`, f.id, d1.x.W,
  d1.control.now, d1.control.now + 60, get(d1, "SELECT id FROM coord_events WHERE action = 'publication_request' LIMIT 1").id);
const rawReopen = (d1, f) => () => d1.raw.prepare("UPDATE coord_effects SET state = 'pending' WHERE id = ?1").run(f.id);
const ATTEMPT_OTHERS = ['coord_effect_attempts_insert_fresh', 'coord_effect_attempts_insert_matches',
  'coord_effect_attempts_scope'];
const EFFECT_OTHERS = ['coord_effects_transition', 'coord_effects_fixed'];

test('SH12 a share waits while its publication is ineligible by standing: its claim is refused writing nothing, the database refuses its attempt alone, a done share does not reopen; once eligible again while live it runs; a standing change during its lease stops it before the provider call, and the corrective ending cancels it and removes the rest', async () => {
  const { d1, l, shares, ad, fx } = await published(3);
  await runShare(d1, ad, fx[0].id);
  for (const [why, apply, undo] of [['restricted', () => states.restrict(d1, B, K.pub), () => states.lift(d1, B, K.pub)],
    ['suspended', () => states.suspend(d1, B), () => states.reinstate(d1, B)]]) {
    apply();
    await unchanged(d1, () => claimX(d1, d1.x.W, fx[1].id, 0, { kind: K.pub }), refused('publication_ineligible'),
      undefined, why);
    assert.match(without(d1, ATTEMPT_OTHERS, rawAttempt(d1, fx[1])), /a publication effect is applicable and its target/, why);
    // A done share observed absent does not reopen: the runner, and the database's reopening rule alone.
    shares.remove(fx[0].locator, shares.perms(fx[0].locator)[0].id);
    const e0 = effectOf(d1, fx[0].id);
    await unchanged(d1, () => observeX(d1, d1.x.W, fx[0].id, e0.attempt, 'done', 'absent', { kind: K.pub }),
      refused('observation_unsupported'), undefined, why);
    assert.match(without(d1, EFFECT_OTHERS, rawReopen(d1, fx[0])), /a done effect reopens only while it applies/, why);
    undo();
    // Controls: the same raw attempt and reopening, eligible again, pass these rules.
    assert.equal(without(d1, ATTEMPT_OTHERS, rawAttempt(d1, fx[1])), 'ok', `${why}: control`);
    assert.equal(without(d1, EFFECT_OTHERS, rawReopen(d1, fx[0])), 'ok', `${why}: control`);
    await applied(observeShare(d1, ad, fx[0].id, 'done')); // the live publication's own drift repair
    assert.equal((await runShare(d1, ad, fx[0].id)).report.outcome, 'succeeded', why);
  }
  // Eligible again while live: the waiting share runs (its own authorization; nothing removed is recreated).
  assert.equal((await runShare(d1, ad, fx[1].id)).report.outcome, 'succeeded');
  // A standing change during a claimed share's lease (009B final authorization, 2026-12-19, superseding 008F.4's rule
  // here): the lease is no authority; the pre-call read refuses (publication_ineligible), writing nothing, so the
  // executor makes no provider call and sends no report.
  const c = await applied(claimX(d1, d1.x.W, fx[2].id, 0, { kind: K.pub }));
  states.restrict(d1, B, K.pub);
  const { shareOrder } = await import('../public/_worker.js/coord-shares.js');
  const [before, creates] = [[d1.dump(), shares.log.length], shares.calls('create')];
  const order = await shareOrder(d1, DOMAINS, await xcred(d1.x.W), { kind: K.pub, effect_id: fx[2].id,
    attempt_id: c.attempt.attempt_id });
  assert.deepEqual(order.external, { ok: false, error: 'publication_ineligible' });
  assert.deepEqual([d1.dump(), shares.log.length], before);
  assert.deepEqual(fx.map((f) => shares.exposed(f.locator)), [1, 1, 0]);
  // The corrective ending writes an unshare for each snapshot. The stopped share is observed absent once its lease has
  // ended and is cancelled at its next claim (its publication ended); the unshares remove every public permission.
  const ev = (await withdrawP(d1, l, { reason: 'ineligible' })).internal.event.id;
  d1.control.now = c.attempt.expires_at;
  await applied(observeShare(d1, ad, fx[2].id, 'claimed'));
  d1.control.now = effectOf(d1, fx[2].id).not_before;
  assert.equal((await runShare(d1, ad, fx[2].id)).claim.state, 'cancelled');
  assert.equal(shares.calls('create'), creates, 'the stopped share never reached the provider');
  for (const u of effectsOf(d1, "type = 'snapshot_unshare' AND create_event = ?1", ev)) {
    assert.equal((await runShare(d1, ad, u.id)).report.outcome, 'succeeded');
  }
  assert.deepEqual(fx.map((f) => shares.exposed(f.locator)), [0, 0, 0]);
  assert.equal(outcome(d1, rawReopen(d1, fx[0])).includes('reopens only while it applies')
    || outcome(d1, rawReopen(d1, fx[0])).includes('one allowed transition'), true);
});

test('SH13 a published, shared snapshot whose publication becomes ineligible without an ending: serving leaves it out at once while its public permission stays; the steward\'s corrective ending rechecks eligibility and writes only that publication\'s unshares and sync; it removes only its snapshots; nothing is shared, published or restored; an executor cannot run it', async () => {
  const d1 = await pubWorld();
  const a = await sharedScene(d1, { n: 2 });
  const o = await sharedScene(d1, { n: 1, owner: C, kv: a.kv }); // unrelated and valid: C's
  await runSync(d1, a.kv, syncOf(d1, generationOf(d1)).id);
  const listed = async () => (await served(d1, a.kv)).external.publications.map((e) => e.publication_id).sort();
  assert.deepEqual(await listed(), [a.l, o.l].sort());
  states.restrict(d1, B, K.pub);
  assert.deepEqual(await listed(), [o.l]);
  assert.equal((await served(d1, a.kv)).external.complete, false);
  assert.deepEqual([a.shares.exposed(a.fx[0].locator), o.shares.exposed(o.fx[0].locator)], [1, 1]); // the discrepancy
  // Who may correct it: no identity without a steward grant covering the project (B, its owner, is restricted now
  // anyway), and no executor (no research credential).
  await unchanged(d1, () => withdrawP(d1, a.l, { by: C, reason: 'ineligible' }), refused('not_steward'));
  const { withdrawPublication } = await import('../public/_worker.js/coord-publications.js');
  await assert.rejects(withdrawPublication(d1, DOMAINS, await xcred(d1.x.W), { kind: K.pub, publication_id: a.l,
    grant_id: d1.grants.pub, reason: 'ineligible', nonce: nonce() }), TypeError);
  // The unrelated publication is eligible: the corrective ending refuses it.
  await unchanged(d1, () => withdrawP(d1, o.l, { reason: 'ineligible' }), refused('publication_eligible'));
  const before = { pubs: rows(d1, 'SELECT * FROM coord_publications WHERE id <> ?1 ORDER BY id', a.l),
    decisions: rows(d1, 'SELECT * FROM coord_decisions ORDER BY id'), evidence: count(d1, 'coord_publication_evidence'),
    shares: count(d1, 'coord_effects', "type = 'snapshot_share'") };
  const ev = (await applied(withdrawP(d1, a.l, { reason: 'ineligible' })), get(d1,
    'SELECT end_event FROM coord_publications WHERE id = ?1', a.l).end_event);
  const written = effectsOf(d1, 'create_event = ?1', ev);
  assert.deepEqual(written.map((e) => `${e.type}:${e.publication_id ?? ''}:${e.locator ?? ''}`).sort(),
    ['projection_sync::', ...a.fx.map((f) => `snapshot_unshare:${a.l}:${f.locator}`)].sort());
  assert.deepEqual({ pubs: rows(d1, 'SELECT * FROM coord_publications WHERE id <> ?1 ORDER BY id', a.l),
    decisions: rows(d1, 'SELECT * FROM coord_decisions ORDER BY id'), evidence: count(d1, 'coord_publication_evidence'),
    shares: count(d1, 'coord_effects', "type = 'snapshot_share'") }, before);
  for (const u of written.filter((e) => e.type === 'snapshot_unshare')) {
    assert.equal((await runShare(d1, a.ad, u.id)).report.outcome, 'succeeded');
  }
  assert.deepEqual([a.fx.map((f) => a.shares.exposed(f.locator)), o.shares.exposed(o.fx[0].locator)], [[0, 0], 1]);
  // Restoring the standing recreates nothing; the ended publication is not served again; a stale correction is refused.
  states.lift(d1, B, K.pub);
  await runSync(d1, a.kv, syncOf(d1, generationOf(d1)).id);
  assert.deepEqual([await listed(), (await served(d1, a.kv)).external.complete], [[o.l], true]);
  assert.deepEqual(a.fx.map((f) => a.shares.exposed(f.locator)), [0, 0]);
  await unchanged(d1, () => withdrawP(d1, a.l, { reason: 'ineligible' }), refused('publication_ended'));
  assert.ok(A);
});

// 009B final authorization (2026-12-19): current eligibility applies to every new provider call. A claim or an
// unexpired lease never overrides a later loss of eligibility: the pre-call read applies the claim's own wait
// (coord-effects.js ELIGIBLE: standing and integrity), after the publication's end and the domain, which stay terminal.
const preCall = async (d1, f, a, domains = DOMAINS) => (await import('../public/_worker.js/coord-shares.js'))
  .shareOrder(d1, domains, await xcred(d1.x.W), { kind: K.pub, effect_id: f, attempt_id: a });

test('SH14 a share claimed while eligible makes no provider call once a sealed consenter is restricted, suspended or permanently revoked: its pre-call read refuses (publication_ineligible) writing nothing; the lease is reconciled as before and the share waits at its claim; the standing change ends no publication; restored while live it runs under its own authorization, creating nothing; revoked, the corrective ending cancels it', async () => {
  for (const [why, apply, undo] of [
    ['restricted', (d1) => states.restrict(d1, B, K.pub), (d1) => states.lift(d1, B, K.pub)],
    ['suspended', (d1) => states.suspend(d1, B), (d1) => states.reinstate(d1, B)],
    ['revoked', (d1) => states.revoke(d1, B), null]]) {
    const { d1, l, shares, ad, fx: [f] } = await published();
    const c = await applied(claimX(d1, d1.x.W, f.id, 0, { kind: K.pub }));
    const a = c.attempt.attempt_id;
    apply(d1);
    const calls = shares.log.length;
    await unchanged(d1, () => preCall(d1, f.id, a), refused('publication_ineligible'), undefined, why);
    assert.equal(shares.log.length, calls, `${why}: no provider call`);
    assert.deepEqual([effectOf(d1, f.id).state, publicationOf(d1, l).ended_at], ['claimed', null], why);
    // Lease reconciliation as before: neither an observation nor a second claim while the lease lasts; afterwards an
    // observation finds nothing made (pending after the backoff) and the claim waits while the standing holds.
    await unchanged(d1, () => observeShare(d1, ad, f.id, 'claimed'), refused('lease_active'), undefined, why);
    await unchanged(d1, () => claimX(d1, d1.x.W, f.id, 1, { kind: K.pub }), refused('state_changed'), undefined, why);
    d1.control.now = c.attempt.expires_at;
    await applied(observeShare(d1, ad, f.id, 'claimed'));
    const e = effectOf(d1, f.id);
    assert.deepEqual([e.state, get(d1, 'SELECT outcome FROM coord_effect_attempts WHERE id = ?1', a).outcome],
      ['pending', 'lapsed'], why);
    d1.control.now = e.not_before;
    await unchanged(d1, () => claimX(d1, d1.x.W, f.id, 1, { kind: K.pub }), refused('publication_ineligible'),
      undefined, why);
    const effects = count(d1, 'coord_effects');
    if (undo) {
      undo(d1);
      assert.equal((await runShare(d1, ad, f.id)).report.outcome, 'succeeded', why);
      assert.deepEqual([shares.exposed(f.locator), shares.calls('create'), count(d1, 'coord_effects')], [1, 1, effects],
        why);
      continue;
    }
    // Permanent: no restoration; the terminal path is the steward's corrective ending, which cancels the waiting share.
    await applied(withdrawP(d1, l, { reason: 'ineligible' }));
    assert.equal((await runShare(d1, ad, f.id)).claim.state, 'cancelled', why);
    for (const u of effectsOf(d1, "type = 'snapshot_unshare' AND create_event = ?1", publicationOf(d1, l).end_event)) {
      assert.equal((await runShare(d1, ad, u.id)).report.outcome, 'succeeded', why);
    }
    assert.deepEqual([shares.calls('create'), shares.exposed(f.locator), publicationOf(d1, l).end_reason],
      [0, 0, 'ineligible'], why);
  }
});

test('SH15 share calls already under way when a sealed consenter is restricted complete and are recorded as they happened, a lost answer still resolved by observation first; the publication is left out of serving and listed for its steward; the corrective ending\'s unshares remove the access; lifting the restriction then reopens no ended publication and recreates no removed permission', async () => {
  const d1 = await pubWorld();
  const { l, fx, shares, ad, kv } = await sharedScene(d1, { n: 3 });
  const c1 = await applied(claimX(d1, d1.x.W, fx[1].id, 0, { kind: K.pub }));
  const c2 = await applied(claimX(d1, d1.x.W, fx[2].id, 0, { kind: K.pub }));
  const o1 = await preCall(d1, fx[1].id, c1.attempt.attempt_id);
  const o2 = await preCall(d1, fx[2].id, c2.attempt.attempt_id);
  assert.deepEqual([o1.external.applicable, o2.external.applicable], [true, true], 'both calls begin while eligible');
  const did = ad.share(o1.external);
  shares.fault('late');
  assert.deepEqual(ad.share(o2.external), { outcome: 'unknown' }, 'in flight, its answer lost');
  states.restrict(d1, B, K.pub);
  shares.land();
  await applied(reportX(d1, d1.x.W, fx[1].id, c1.attempt.attempt_id, did.outcome, { kind: K.pub, ref: did.ref }));
  await applied(reportX(d1, d1.x.W, fx[2].id, c2.attempt.attempt_id, 'unknown', { kind: K.pub }));
  await unchanged(d1, () => claimX(d1, d1.x.W, fx[2].id, 1, { kind: K.pub }), refused('state_changed'));
  await applied(observeShare(d1, ad, fx[2].id, 'unknown'));
  assert.deepEqual(fx.map((f) => [effectOf(d1, f.id).state, shares.exposed(f.locator)]),
    [['done', 1], ['done', 1], ['done', 1]], 'recorded as they happened');
  assert.equal((await served(d1, kv)).external.publications.length, 0);
  const { ineligiblePublications } = await import('../public/_worker.js/coord-publication-reads.js');
  const listed = (await ineligiblePublications(d1, DOMAINS, await cred(A), { kind: K.pub, grant_id: d1.grants.pub,
    after: null })).external.publications;
  assert.deepEqual(listed.map((x) => [x.publication_id, x.reasons, x.end_reason]), [[l, ['standing'], 'ineligible']]);
  await applied(withdrawP(d1, l, { reason: 'ineligible' }));
  const ended = publicationOf(d1, l);
  for (const u of effectsOf(d1, "type = 'snapshot_unshare' AND create_event = ?1", ended.end_event)) {
    assert.equal((await runShare(d1, ad, u.id)).report.outcome, 'succeeded');
  }
  assert.deepEqual(fx.map((f) => shares.exposed(f.locator)), [0, 0, 0]);
  // Restoration restores nothing: the ending stands, nothing is written or shared, no done share reopens.
  const [effects, creates] = [count(d1, 'coord_effects'), shares.calls('create')];
  states.lift(d1, B, K.pub);
  assert.deepEqual(publicationOf(d1, l), ended);
  for (const f of fx) {
    await unchanged(d1, () => observeX(d1, d1.x.W, f.id, effectOf(d1, f.id).attempt, 'done', 'absent', { kind: K.pub }),
      refused('observation_unsupported'));
  }
  assert.equal((await runSync(d1, kv, syncOf(d1, generationOf(d1)).id)).report.ok, true);
  const after = (await served(d1, kv)).external;
  assert.deepEqual([after.publications.length, after.complete, count(d1, 'coord_effects'), shares.calls('create'),
    fx.map((f) => shares.exposed(f.locator))], [0, true, effects, creates, [0, 0, 0]]);
});

test('SH16 an ending or a domain change outranks the standing wait at the pre-call read: a claimed share whose consenter is restricted, its publication ended by a consent withdrawal or run under a deployment no longer accepting its wording or exposure, is answered inapplicable, a terminal failure, and never reaches the provider; a domain change ends no publication', async () => {
  const t = await published();
  const c = await applied(claimX(t.d1, t.d1.x.W, t.fx[0].id, 0, { kind: K.pub }));
  await applied(withdrawC(t.d1, B, t.s.p, t.s.consents[0], { kind: K.pub }));
  states.restrict(t.d1, B, K.pub);
  const cases = [['consent withdrawn', t, c, DOMAINS]];
  for (const [why, over] of [['wording', { agreements: ['syn_pub/1'] }], ['exposure', { publication: 'listing' }]]) {
    const u = await published();
    const cu = await applied(claimX(u.d1, u.d1.x.W, u.fx[0].id, 0, { kind: K.pub }));
    states.restrict(u.d1, B, K.pub);
    cases.push([why, u, cu, registry(defineDomain({ ...PUB, ...over }))]);
  }
  for (const [why, w, cw, domains] of cases) {
    const [f, a] = [w.fx[0], cw.attempt.attempt_id];
    const order = await preCall(w.d1, f.id, a, domains);
    assert.deepEqual([order.external.ok, order.external.applicable], [true, false], why);
    const did = w.ad.share(order.external);
    assert.deepEqual(did, { outcome: 'failed', failure: 'inapplicable' }, why);
    await applied(reportX(w.d1, w.d1.x.W, f.id, a, 'failed', { kind: K.pub, failure: 'inapplicable' }));
    assert.deepEqual([effectOf(w.d1, f.id).state, w.shares.calls('create'), w.shares.exposed(f.locator)],
      ['failed', 0, 0], why);
    assert.equal(publicationOf(w.d1, w.l).ended_at === null, why !== 'consent withdrawn', why);
  }
});
