// Mandatory removals (009B; 009A findings C1 and H1, decided 2026-12-18): an ended publication's unshares remove public
// access unless a live publication exposing files still needs it (RM1, RM2); a removal is never cancelled by a steward
// and the database allows only the kernel's inapplicability (RM3); a failed or exhausted removal stays an open
// obligation, shown to stewards and reissued by one, as a new effect with its own attempts, the old one kept as history
// (RM4, RM5); the database restates the reissue rules (RM6). Which unshare carries the one obligation of a snapshot is
// decided by structure, never by creation times (009B final review): a same-second done unshare of an earlier ending is
// no proof (RM10); one open removal per snapshot, the head of the latest ending's chain, with competing reissues giving
// one (RM11); an earlier unresolved removal is observed first (RM12); a late outcome of an earlier attempt changes
// nothing (RM13); the database restates each structural rule alone (RM14). Evidence: node:sqlite through the real
// libraries, with the labelled synthetic permission model (fake-shares.js).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { A, B, K, LIST, applied, count, cred, get, nonce, refused, rewriting, rows, unchanged, withoutCheck }
  from './coord-synthetic.js';
import { XENV, cancelE, claimX, effectOf, insertRow, observeX, reportS, reportX, requeueE, without, outcome }
  from './coord-execution-synthetic.js';
import { effectsOf, observeShare, publicationOf, publishP, pubWorld, runShare, sharedScene, withdrawP }
  from './coord-publication-synthetic.js';
import { defineDomain, registry } from '../public/_worker.js/coord-domains.js';
import * as controls from '../public/_worker.js/coord-effect-controls.js';

// The syn_pub domain after a deployment narrowed its exposure to a listing (COORD §4.13 domain-narrowing runbook).
const NARROW = registry(defineDomain({ kind: 'syn_pub', ownership: 'owner_led', create: ['any'], offer: ['owner'],
  remove: ['owner', 'kind_steward'], author: ['owner', 'member'], attribution: 'participants', artifacts: 'referenced',
  reviews: 1, conflicts: ['members', 'former_members'], consent: ['owner', 'contributors'],
  agreements: ['syn_pub/2', 'syn_pub/1'], after_rejection: 'allow', requires: [], records: [],
  publication: 'listing', listing: ['title', 'summary'] }), LIST);

// A guard with the checks matching `pattern` made always true (withoutCheck), recording that the rewrite applied: a
// rewrite that matched nothing would fail inside the binding and pass for the wrong reason.
function forcing(d1, pattern) {
  const hit = { n: 0 };
  const force = withoutCheck(pattern);
  return { hit, binding: rewriting(d1, (sql) => {
    if (!sql.startsWith('INSERT INTO coord_events')) return sql;
    const out = force(sql);
    hit.n += 1;
    return out;
  }) };
}
const reissue = async (d1, f, { by = A, env = XENV, binding = d1, n = nonce(), kind = K.pub, ...over } = {}) =>
  controls.reissueRemoval(binding, env, await cred(by), { kind, effect_id: f, nonce: n, ...over });
const unsharesOf = (d1, l) => effectsOf(d1, "type = 'snapshot_unshare' AND publication_id = ?1", l);
// Five retryable failures of effect f by executor W, each claim at the effect's retry time: it ends failed.
async function exhaust(d1, f) {
  for (let i = 0; i < 5; i += 1) {
    const e = effectOf(d1, f);
    d1.control.now = Math.max(d1.control.now, e.not_before);
    const c = await applied(claimX(d1, d1.x.W, f, e.attempts, { kind: K.pub }));
    await applied(reportX(d1, d1.x.W, f, c.attempt.attempt_id, 'failed', { kind: K.pub, failure: 'provider_unavailable' }));
  }
  assert.deepEqual([effectOf(d1, f).state, effectOf(d1, f).attempts], ['failed', 5]);
}
// A shared scene with both shares run, then the publication withdrawn: its unshares pending.
async function withdrawnScene(n = 1) {
  const d1 = await pubWorld();
  const scene = await sharedScene(d1, { n });
  for (const f of scene.fx.slice(1)) await runShare(d1, scene.ad, f.id);
  await applied(withdrawP(d1, scene.l));
  return { d1, ...scene, us: unsharesOf(d1, scene.l) };
}

test('RM1 (C1) exposure narrowed: republished as a listing, the earlier publication\'s unshares are claimed and remove public access', async () => {
  const { d1, s, fx, shares, ad, us } = await withdrawnScene(2);
  assert.deepEqual(fx.map((f) => shares.exposed(f.locator)), [1, 1]);
  const l2 = (await applied(publishP(d1, s, { domains: NARROW }))).publication_id;
  assert.equal(publicationOf(d1, l2).exposure, 'listing');
  assert.equal(effectsOf(d1, "type = 'snapshot_share' AND publication_id = ?1", l2).length, 0);
  for (const u of us) {
    const r = await runShare(d1, ad, u.id);
    assert.equal(r.claim.state, 'claimed', 'a listing-only publication needs no file access');
    assert.equal(r.report.outcome, 'succeeded');
  }
  assert.deepEqual(fx.map((f) => shares.exposed(f.locator)), [0, 0]);
});

test('RM2 legitimately authorized access is kept: republished with files, the earlier unshares are inapplicable; the replacement\'s own ending removes it', async () => {
  const { d1, s, fx, shares, ad, us } = await withdrawnScene(1);
  const l2 = (await applied(publishP(d1, s))).publication_id;
  const [u] = us;
  const r = await runShare(d1, ad, u.id);
  assert.deepEqual([r.claim.state, effectOf(d1, u.id).result], ['cancelled', 'inapplicable']);
  const [sh2] = effectsOf(d1, "type = 'snapshot_share' AND publication_id = ?1", l2);
  assert.equal((await runShare(d1, ad, sh2.id)).report.outcome, 'succeeded');
  assert.equal(shares.exposed(fx[0].locator), 1);
  await applied(withdrawP(d1, l2));
  // The cancelled one is carried by the replacement's own unshare, of a later ending (its closed_gen), not by its
  // creation in the same second: not open.
  await unchanged(d1, () => reissue(d1, u.id), refused('removal_outstanding'));
  for (const x of unsharesOf(d1, l2)) assert.equal((await runShare(d1, ad, x.id)).report.outcome, 'succeeded');
  assert.equal(shares.exposed(fx[0].locator), 0);
  // ... and once that one is done, it has met the obligation: still not open, and not in the stewards' report.
  await unchanged(d1, () => reissue(d1, u.id), refused('removal_outstanding'));
  assert.ok(!(await reportS(d1, A, { kind: K.pub })).external.attention.some((x) => x.effect_id === u.id));
});

test('RM3 (H1) a mandatory removal is never cancelled by a steward; the database allows only the kernel\'s inapplicability, and only while a live publication exposing files counts the verification', async () => {
  const { d1, s, us } = await withdrawnScene(1);
  const [u] = us;
  await unchanged(d1, () => cancelE(d1, A, u.id, 'pending', 0, { kind: K.pub }), refused('removal_mandatory'));
  // A blocked one too (an observation found a partial change).
  const c = await applied(claimX(d1, d1.x.W, u.id, 0, { kind: K.pub }));
  await applied(reportX(d1, d1.x.W, u.id, c.attempt.attempt_id, 'unknown', { kind: K.pub }));
  await applied(observeX(d1, d1.x.W, u.id, c.attempt.attempt_id, 'unknown', 'conflict', { kind: K.pub, detail: 'partial' }));
  assert.equal(effectOf(d1, u.id).state, 'blocked');
  await unchanged(d1, () => cancelE(d1, A, u.id, 'blocked', 1, { kind: K.pub }), refused('removal_mandatory'));
  // With the guard's check made always true, the database refuses the cancellation itself: nothing written.
  const before = d1.dump();
  const fc = forcing(d1, /snapshot_unshare/);
  const forced = await cancelE(d1, A, u.id, 'blocked', 1, { kind: K.pub, binding: fc.binding });
  assert.equal(fc.hit.n, 1, 'the mandatory-removal check was rewritten');
  assert.equal(forced.internal.outcome, 'unknown', JSON.stringify(forced.external));
  assert.equal(d1.dump(), before);
  // The rule alone (the transition rule dropped): a steward's 'cancelled' never; 'inapplicable' only with a live
  // publication exposing files counting the verification.
  const cancel = (result) => () => d1.raw.prepare("UPDATE coord_effects SET state = 'cancelled', result = ?1 WHERE id = ?2")
    .run(result, u.id);
  assert.match(without(d1, 'coord_effects_transition', cancel('cancelled')), /mandatory removal/);
  assert.match(without(d1, 'coord_effects_transition', cancel('inapplicable')), /mandatory removal/);
  await applied(publishP(d1, s));
  assert.equal(without(d1, 'coord_effects_transition', cancel('inapplicable')), 'ok');
  assert.match(without(d1, 'coord_effects_transition', cancel('cancelled')), /mandatory removal/);
});

test('RM4 (H1) an exhausted removal stays an open obligation: shown in the steward report, reissued as a new effect with its own five attempts, the old one kept; the reissue runs and removes access', async () => {
  const { d1, fx, shares, ad, us } = await withdrawnScene(1);
  const [u] = us;
  await exhaust(d1, u.id);
  assert.equal(shares.exposed(fx[0].locator), 1);
  const report = (await reportS(d1, A, { kind: K.pub })).external;
  assert.ok(report.attention.some((x) => x.effect_id === u.id && x.state === 'failed'), JSON.stringify(report.attention));
  const old = JSON.stringify(effectOf(d1, u.id));
  const attempts = count(d1, 'coord_effect_attempts', `effect_id = '${u.id}'`);
  const sizes = [];
  const out = await applied(reissue(d1, u.id, { binding: { prepare: (q) => d1.prepare(q),
    batch: (l) => { sizes.push(l.length); return d1.batch(l); } } }));
  assert.deepEqual(sizes, [5]);
  assert.equal(out.effect_id, u.id);
  const f2 = effectOf(d1, out.reissued);
  assert.deepEqual([f2.type, f2.state, f2.attempts, f2.publication_id, f2.verification_id, f2.locator, f2.expected_sha256,
    f2.expected_bytes, f2.kind, f2.project_id, f2.subject_id, f2.version_id, f2.artifact],
  ['snapshot_unshare', 'pending', 0, u.publication_id, u.verification_id, u.locator, u.expected_sha256, u.expected_bytes,
    u.kind, u.project_id, u.subject_id, u.version_id, u.artifact]);
  assert.equal(JSON.stringify(effectOf(d1, u.id)), old, 'the exhausted effect is history, unchanged');
  assert.equal(count(d1, 'coord_effect_attempts', `effect_id = '${u.id}'`), attempts);
  const after = (await reportS(d1, A, { kind: K.pub })).external;
  assert.ok(!after.attention.some((x) => x.effect_id === u.id), 'a reissued obligation is no longer open');
  assert.equal((await runShare(d1, ad, f2.id)).report.outcome, 'succeeded');
  assert.equal(shares.exposed(fx[0].locator), 0);
  // Replay: the same answer, nothing written.
  const n = nonce();
  const d2 = await withdrawnScene(1);
  await exhaust(d2.d1, d2.us[0].id);
  const first = await applied(reissue(d2.d1, d2.us[0].id, { n }));
  const dump = d2.d1.dump();
  const again = (await reissue(d2.d1, d2.us[0].id, { n })).external;
  assert.deepEqual(again, { ...first, replay: true });
  assert.equal(d2.d1.dump(), dump);
});

test('RM5 reissue refusals: not a removal, an unresolved outcome, satisfied, no longer required, already carried, no steward, the hold', async () => {
  const { d1, s, fx, ad, us } = await withdrawnScene(1);
  const [u] = us;
  await unchanged(d1, () => reissue(d1, fx[0].id), refused('removal_unsupported'));
  await unchanged(d1, () => reissue(d1, u.id), refused('removal_unresolved'), undefined, 'pending');
  const c = await applied(claimX(d1, d1.x.W, u.id, 0, { kind: K.pub }));
  await unchanged(d1, () => reissue(d1, u.id), refused('removal_unresolved'), undefined, 'claimed');
  await applied(reportX(d1, d1.x.W, u.id, c.attempt.attempt_id, 'unknown', { kind: K.pub }));
  await unchanged(d1, () => reissue(d1, u.id), refused('removal_unresolved'), undefined, 'unknown');
  await unchanged(d1, () => reissue(d1, u.id, { by: B }), refused('not_steward'));
  await unchanged(d1, () => reissue(d1, u.id, { env: { ...XENV, COORD_EXECUTION_HOLD: '1' } }), refused('execution_held'), 0);
  // Resolved by observation: present -> done -> satisfied.
  await applied(observeX(d1, d1.x.W, u.id, c.attempt.attempt_id, 'unknown', 'present', { kind: K.pub }));
  await unchanged(d1, () => reissue(d1, u.id), refused('removal_satisfied'));
  // Another scene: exhausted, then a republication with files makes removal unnecessary (authorized access).
  const w = await withdrawnScene(1);
  await exhaust(w.d1, w.us[0].id);
  const l2 = (await applied(publishP(w.d1, w.s))).publication_id;
  await unchanged(w.d1, () => reissue(w.d1, w.us[0].id), refused('removal_not_required'));
  // That replacement withdrawn: its own unshare carries the obligation (created later, pending).
  await applied(withdrawP(w.d1, l2));
  await unchanged(w.d1, () => reissue(w.d1, w.us[0].id), refused('removal_outstanding'));
  // A third: reissued once, the original is carried by the reissue; the reissue itself is unresolved while pending.
  const x = await withdrawnScene(1);
  await exhaust(x.d1, x.us[0].id);
  const r = await applied(reissue(x.d1, x.us[0].id));
  await unchanged(x.d1, () => reissue(x.d1, x.us[0].id), refused('removal_outstanding'));
  await unchanged(x.d1, () => reissue(x.d1, r.reissued), refused('removal_unresolved'));
  assert.ok(s && ad);
});

test('RM6 the database restates the reissue rules: with a guard check made always true, the reissue of a removal no longer required or already carried aborts before commit', async () => {
  const w = await withdrawnScene(1);
  await exhaust(w.d1, w.us[0].id);
  await applied(publishP(w.d1, w.s));
  const before = w.d1.dump();
  const f1 = forcing(w.d1, /listing_with_files/);
  const forced = await reissue(w.d1, w.us[0].id, { binding: f1.binding });
  assert.equal(f1.hit.n, 1, 'the required-removal check was rewritten');
  assert.equal(forced.internal.outcome, 'unknown', JSON.stringify(forced.external));
  assert.equal(w.d1.dump(), before);
  const x = await withdrawnScene(1);
  await exhaust(x.d1, x.us[0].id);
  await applied(reissue(x.d1, x.us[0].id));
  const b2 = x.d1.dump();
  const f2 = forcing(x.d1, /closed_gen/);
  const again = await reissue(x.d1, x.us[0].id, { binding: f2.binding });
  assert.equal(f2.hit.n, 1, 'the outstanding-removal check was rewritten');
  assert.equal(again.internal.outcome, 'unknown', JSON.stringify(again.external));
  assert.equal(x.d1.dump(), b2);
  const y = await withdrawnScene(1);
  const b3 = y.d1.dump();
  const f3 = forcing(y.d1, /'failed', 'cancelled'/);
  const pending = await reissue(y.d1, y.us[0].id, { binding: f3.binding });
  assert.equal(f3.hit.n, 1, 'the resolved-outcome check was rewritten');
  assert.equal(pending.internal.outcome, 'unknown', JSON.stringify(pending.external));
  assert.equal(y.d1.dump(), b3);
  assert.ok(rows && get && outcome);
});

test('RM7 a blocked removal with attempts left is requeued, not reissued; once its attempts are spent it is reissued', async () => {
  const { d1, us } = await withdrawnScene(1);
  const [u] = us;
  const block = async () => {
    const e = effectOf(d1, u.id);
    d1.control.now = Math.max(d1.control.now, e.not_before);
    const c = await applied(claimX(d1, d1.x.W, u.id, e.attempts, { kind: K.pub }));
    await applied(reportX(d1, d1.x.W, u.id, c.attempt.attempt_id, 'unknown', { kind: K.pub }));
    await applied(observeX(d1, d1.x.W, u.id, c.attempt.attempt_id, 'unknown', 'conflict', { kind: K.pub, detail: 'partial' }));
  };
  await block();
  await unchanged(d1, () => reissue(d1, u.id), refused('removal_unresolved'));
  for (let i = 1; i < 5; i += 1) {
    await applied(requeueE(d1, A, u.id, i, { kind: K.pub }));
    await block();
  }
  assert.deepEqual([effectOf(d1, u.id).state, effectOf(d1, u.id).attempts], ['blocked', 5]);
  assert.ok((await reportS(d1, A, { kind: K.pub })).external.attention.some((x) => x.effect_id === u.id));
  assert.equal(effectOf(d1, (await applied(reissue(d1, u.id))).reissued).state, 'pending');
});

test('RM8 a done unshare reopens on drift while only a listing-only publication counts its verification (the database agrees)', async () => {
  const { d1, s, ad, us } = await withdrawnScene(1);
  const [u] = us;
  assert.equal((await runShare(d1, ad, u.id)).report.outcome, 'succeeded');
  await applied(publishP(d1, s, { domains: NARROW }));
  const done = effectOf(d1, u.id);
  await applied(observeX(d1, d1.x.W, u.id, done.attempt, 'done', 'absent', { kind: K.pub }));
  assert.equal(effectOf(d1, u.id).state, 'pending');
});

test('RM9 the database alone refuses a reissued removal whose event is not by an effective steward of the kind (a raw event and effect)', async () => {
  const { d1, us } = await withdrawnScene(1);
  const [u] = us;
  await exhaust(d1, u.id);
  const { createHash, randomUUID } = await import('node:crypto');
  const { newId } = await import('../public/_worker.js/coord-ids.js');
  const hex = () => createHash('sha256').update(randomUUID()).digest('hex');
  const attempt = (actor, grant) => () => {
    const ev = { id: newId('e'), key: hex(), fingerprint: hex(), attempt: randomUUID(), at: d1.control.now, actor,
      action: 'removal_reissue', kind: K.pub, role: 'steward', grant_id: grant, effect_id: u.id };
    insertRow(d1, 'coord_events', ev);
    const f = effectOf(d1, u.id);
    insertRow(d1, 'coord_effects', { ...f, id: newId('f'), state: 'pending', attempts: 0, attempt: null, result: null,
      created_at: ev.at, create_event: ev.id, not_before: ev.at, updated_at: ev.at, last_event: ev.id });
  };
  assert.match(outcome(d1, attempt(B, d1.reviewer.pub)), /a reissued removal names an open removal/);
  assert.equal(outcome(d1, attempt(A, d1.grants.pub)), 'ok');
});

// The snapshot's open removals as the stewards' report shows them: its unshares listed failed or cancelled (blocked
// and unknown ones are listed for their own reasons and are left out here).
async function openRemovals(d1, h) {
  const ids = effectsOf(d1, "type = 'snapshot_unshare' AND verification_id = ?1", h).map((u) => u.id);
  return (await reportS(d1, A, { kind: K.pub })).external.attention
    .filter((x) => ids.includes(x.effect_id) && ['failed', 'cancelled'].includes(x.state))
    .map((x) => x.effect_id).sort();
}
// The version published again with files, its shares run.
async function republish(d1, s, ad) {
  const l = (await applied(publishP(d1, s))).publication_id;
  for (const f of effectsOf(d1, "type = 'snapshot_share' AND publication_id = ?1", l)) await runShare(d1, ad, f.id);
  return l;
}

test('RM10 a removal of the same second is no proof: an earlier ending\'s done unshare does not carry a later ending\'s exhausted one created in that second; it is open, reissued, and its reissue removes the access', async () => {
  const { d1, s, fx, shares, ad, us } = await withdrawnScene(1);
  const [u1] = us;
  const h = u1.verification_id;
  assert.equal((await runShare(d1, ad, u1.id)).report.outcome, 'succeeded');
  assert.equal(shares.exposed(fx[0].locator), 0);
  const l2 = await republish(d1, s, ad);
  assert.equal(shares.exposed(fx[0].locator), 1, 'exposed again by the replacement');
  await applied(withdrawP(d1, l2));
  const [u2] = unsharesOf(d1, l2);
  assert.equal(u2.created_at, u1.created_at, 'both endings in one second');
  await exhaust(d1, u2.id);
  assert.equal(shares.exposed(fx[0].locator), 1);
  assert.deepEqual(await openRemovals(d1, h), [u2.id]);
  await unchanged(d1, () => reissue(d1, u1.id), refused('removal_satisfied'));
  const r = (await applied(reissue(d1, u2.id))).reissued;
  assert.equal((await runShare(d1, ad, r)).report.outcome, 'succeeded');
  assert.equal(shares.exposed(fx[0].locator), 0);
  assert.deepEqual(await openRemovals(d1, h), []);
});

test('RM11 one open removal per snapshot, the head of the latest ending\'s chain: an earlier ending\'s failed unshare and a reissued one are history; competing reissues give one; a reissue that also exhausts is reissued in turn; once done, nothing is open', async () => {
  const { d1, s, fx, shares, ad, us } = await withdrawnScene(1);
  const [u1] = us;
  const h = u1.verification_id;
  await exhaust(d1, u1.id);
  const l2 = await republish(d1, s, ad);
  await applied(withdrawP(d1, l2));
  const [u2] = unsharesOf(d1, l2);
  await exhaust(d1, u2.id);
  assert.deepEqual(await openRemovals(d1, h), [u2.id], 'the later ending heads the obligation');
  await unchanged(d1, () => reissue(d1, u1.id), refused('removal_outstanding'));
  // Competing requests for the open one, each built for the same state: one reissue.
  const both = await Promise.all([reissue(d1, u2.id), reissue(d1, u2.id)]);
  assert.deepEqual(both.map((x) => x.internal.outcome).sort(), ['applied', 'refused']);
  assert.equal(both.find((x) => !x.internal.ok).external.error, 'removal_outstanding');
  const r2 = both.find((x) => x.internal.ok).external.reissued;
  assert.equal(count(d1, 'coord_events', "action = 'removal_reissue'"), 1);
  // The reissue exhausts as well: it heads the obligation; the one it replaced stays history and is not reissued again.
  await exhaust(d1, r2);
  assert.deepEqual(await openRemovals(d1, h), [r2]);
  for (const f of [u1.id, u2.id]) await unchanged(d1, () => reissue(d1, f), refused('removal_outstanding'));
  const r3 = (await applied(reissue(d1, r2))).reissued;
  assert.equal((await runShare(d1, ad, r3)).report.outcome, 'succeeded');
  assert.equal(shares.exposed(fx[0].locator), 0);
  assert.deepEqual(await openRemovals(d1, h), []);
  await unchanged(d1, () => reissue(d1, r3), refused('removal_satisfied'));
  for (const f of [u1.id, u2.id, r2]) await unchanged(d1, () => reissue(d1, f), refused('removal_outstanding'));
  assert.deepEqual([u1.id, u2.id, r2].map((f) => [effectOf(d1, f).state, effectOf(d1, f).attempts]),
    [['failed', 5], ['failed', 5], ['failed', 5]], 'history kept');
});

test('RM12 an earlier unresolved removal is never taken as resolved: while an earlier ending\'s unshare is unknown, then blocked with attempts left, a later failed one is carried and its reissue refused (observe or requeue first); once that one runs, the later one is open again and its reissue finds nothing left', async () => {
  const { d1, s, fx, shares, ad, us } = await withdrawnScene(1);
  const [u1] = us;
  const h = u1.verification_id;
  const c = await applied(claimX(d1, d1.x.W, u1.id, 0, { kind: K.pub }));
  await applied(reportX(d1, d1.x.W, u1.id, c.attempt.attempt_id, 'unknown', { kind: K.pub }));
  d1.control.now += 5; // the replacement and its ending strictly later
  const l2 = (await applied(publishP(d1, s))).publication_id;
  const [sh2] = effectsOf(d1, "type = 'snapshot_share' AND publication_id = ?1", l2);
  await unchanged(d1, () => claimX(d1, d1.x.W, sh2.id, 0, { kind: K.pub }), refused('target_busy'));
  await applied(withdrawP(d1, l2));
  const [u2] = unsharesOf(d1, l2);
  assert.ok(u2.created_at > u1.created_at);
  await exhaust(d1, u2.id);
  assert.equal(shares.exposed(fx[0].locator), 1);
  const listed = (await reportS(d1, A, { kind: K.pub })).external.attention.map((x) => [x.effect_id, x.state]);
  assert.ok(listed.some(([id, st]) => id === u1.id && st === 'unknown'), 'the unresolved one is shown');
  assert.deepEqual(await openRemovals(d1, h), [], 'the later one is carried while the earlier is unresolved');
  await unchanged(d1, () => reissue(d1, u2.id), refused('removal_outstanding'));
  // Observed as a partial change: blocked with attempts left, still carrying; a steward requeues it, and it runs.
  await applied(observeX(d1, d1.x.W, u1.id, c.attempt.attempt_id, 'unknown', 'conflict',
    { kind: K.pub, detail: 'partial' }));
  assert.deepEqual([effectOf(d1, u1.id).state, effectOf(d1, u1.id).attempts], ['blocked', 1]);
  assert.deepEqual(await openRemovals(d1, h), []);
  await unchanged(d1, () => reissue(d1, u2.id), refused('removal_outstanding'));
  await applied(requeueE(d1, A, u1.id, 1, { kind: K.pub }));
  assert.equal((await runShare(d1, ad, u1.id)).report.outcome, 'succeeded');
  assert.equal(shares.exposed(fx[0].locator), 0);
  // An earlier ending's success proves nothing structural for the later one: open, reissued, nothing left to remove.
  assert.deepEqual(await openRemovals(d1, h), [u2.id]);
  const r = (await applied(reissue(d1, u2.id))).reissued;
  assert.equal((await runShare(d1, ad, r)).report.outcome, 'succeeded');
  assert.deepEqual(await openRemovals(d1, h), []);
});

test('RM13 a late outcome from an earlier attempt: an attempt lapsed and observed absent cannot report, nor can the closed last one; the first attempt\'s removal lands late; the reissue finds nothing left and succeeds; nothing is open', async () => {
  const { d1, fx, shares, ad, us } = await withdrawnScene(1);
  const [u] = us;
  const h = u.verification_id;
  const c1 = await applied(claimX(d1, d1.x.W, u.id, 0, { kind: K.pub }));
  const a1 = c1.attempt.attempt_id;
  d1.control.now = c1.attempt.expires_at; // its executor silent, its call still under way
  await applied(observeShare(d1, ad, u.id, 'claimed'));
  let last;
  for (let i = 1; i < 5; i += 1) {
    const e = effectOf(d1, u.id);
    d1.control.now = Math.max(d1.control.now, e.not_before);
    last = (await applied(claimX(d1, d1.x.W, u.id, e.attempts, { kind: K.pub }))).attempt.attempt_id;
    await applied(reportX(d1, d1.x.W, u.id, last, 'failed', { kind: K.pub, failure: 'provider_unavailable' }));
  }
  assert.deepEqual([effectOf(d1, u.id).state, effectOf(d1, u.id).attempts], ['failed', 5]);
  const r = (await applied(reissue(d1, u.id))).reissued;
  const [perm] = shares.perms(fx[0].locator);
  shares.remove(fx[0].locator, perm.id); // the first attempt's removal lands now
  const history = JSON.stringify(effectOf(d1, u.id));
  await unchanged(d1, () => reportX(d1, d1.x.W, u.id, a1, 'succeeded', { kind: K.pub }), refused('attempt_stale'));
  await unchanged(d1, () => reportX(d1, d1.x.W, u.id, last, 'succeeded', { kind: K.pub }), refused('attempt_closed'));
  assert.equal(JSON.stringify(effectOf(d1, u.id)), history);
  assert.equal((await runShare(d1, ad, r)).report.outcome, 'succeeded', 'nothing left: already withdrawn');
  assert.deepEqual([shares.exposed(fx[0].locator), await openRemovals(d1, h)], [0, []]);
});

test('RM14 the database restates each structural carrying rule alone: with the guard\'s check made always true, a reissue of a removal already reissued, of an earlier ending\'s, or while another unshare of the snapshot is unresolved aborts before commit; each control applies', async () => {
  const forced = async (d1, f) => {
    const before = d1.dump();
    const fc = forcing(d1, /closed_gen/);
    const out = await reissue(d1, f, { binding: fc.binding });
    assert.equal(fc.hit.n, 1, 'the carried check was rewritten');
    assert.equal(out.internal.outcome, 'unknown', JSON.stringify(out.external));
    assert.equal(d1.dump(), before);
  };
  // Already reissued, the reissue failed too (nothing outstanding, no later ending).
  const a = await withdrawnScene(1);
  await exhaust(a.d1, a.us[0].id);
  const r = (await applied(reissue(a.d1, a.us[0].id))).reissued;
  await exhaust(a.d1, r);
  await forced(a.d1, a.us[0].id);
  await applied(reissue(a.d1, r));
  // An earlier ending's, a later ending having written its own (failed) unshare.
  const b = await withdrawnScene(1);
  await exhaust(b.d1, b.us[0].id);
  const l2 = await republish(b.d1, b.s, b.ad);
  await applied(withdrawP(b.d1, l2));
  const [u2] = unsharesOf(b.d1, l2);
  await exhaust(b.d1, u2.id);
  await forced(b.d1, b.us[0].id);
  await applied(reissue(b.d1, u2.id));
  // Another unshare of the snapshot unresolved, created earlier.
  const c = await withdrawnScene(1);
  const [u1] = c.us;
  const k = await applied(claimX(c.d1, c.d1.x.W, u1.id, 0, { kind: K.pub }));
  await applied(reportX(c.d1, c.d1.x.W, u1.id, k.attempt.attempt_id, 'unknown', { kind: K.pub }));
  c.d1.control.now += 5;
  const l3 = (await applied(publishP(c.d1, c.s))).publication_id;
  await applied(withdrawP(c.d1, l3));
  const [u3] = unsharesOf(c.d1, l3);
  await exhaust(c.d1, u3.id);
  await forced(c.d1, u3.id);
  await applied(observeShare(c.d1, c.ad, u1.id, 'unknown'));
  c.d1.control.now = Math.max(c.d1.control.now, effectOf(c.d1, u1.id).not_before);
  assert.equal((await runShare(c.d1, c.ad, u1.id)).report.outcome, 'succeeded');
  await applied(reissue(c.d1, u3.id));
});
