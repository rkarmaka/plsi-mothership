// Explicit integrity uncertainty (009B; 009A finding H2 and release gate B, decided 2026-12-18, reversing 008F.4 §13.3):
// while a counted verification's latest finding is 'uncertain', its live publication is not served and not in a new
// projection document (UC1), its pending shares wait and its done shares are not reopened (UC2), the database refuses a
// share attempt (UC3); a later intact finding restores serving and lets waiting shares run, creating nothing (UC4); the
// steward's corrective 'ineligible' ending removes existing access (UC5). A claim or a running lease never overrides
// that: a share claimed before the finding makes no provider call (UC7), while a call already under way lands, is
// recorded and is removed by the corrective ending, and nothing returns afterwards (UC8); an ending outranks the wait
// (UC9); the read applies standing too, since the 009B final authorization (2026-12-19), and both must clear (UC10).
// The historical verification, the acceptance and the publication record are untouched throughout. Evidence:
// node:sqlite through the real libraries; synthetic KV and permission models.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as states from './coord-states.js';
import { A, B, DOMAINS, K, applied, count, cred, get, refused, rewriting, unchanged, withoutCheck }
  from './coord-synthetic.js';
import { claimX, effectOf, observeX, reportX, xcred } from './coord-execution-synthetic.js';
import { doubtX, effectsOf, observeShare, publicationOf, recheckX, refreshP, runShare, runSync, served, sharedScene,
  syncOf, generationOf, withdrawP } from './coord-publication-synthetic.js';
import { pubWorld } from './coord-publication-synthetic.js';
import { shareOrder } from '../public/_worker.js/coord-shares.js';
import { ineligiblePublications } from '../public/_worker.js/coord-publication-reads.js';

// A shared scene (two files, the first shared, the sync run and served), then the second verification doubted.
async function doubtedScene() {
  const d1 = await pubWorld();
  const scene = await sharedScene(d1, { n: 2 });
  const h = scene.s.verifications[1];
  const history = JSON.stringify([get(d1, 'SELECT * FROM coord_artifact_verifications WHERE id = ?1', h),
    get(d1, 'SELECT * FROM coord_decisions WHERE id = ?1', scene.s.k)]);
  assert.equal((await served(d1, scene.kv)).external.publications.length, 1);
  await applied(doubtX(d1, d1.x.V, h, { reason: 'content_unreadable' }));
  return { d1, ...scene, h, history };
}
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
const historyOf = (d1, s, h) => JSON.stringify([get(d1, 'SELECT * FROM coord_artifact_verifications WHERE id = ?1', h),
  get(d1, 'SELECT * FROM coord_decisions WHERE id = ?1', s.k)]);

test('UC1 an uncertain finding: the live publication is no longer served, and a new document leaves it out; record, verification and acceptance unchanged', async () => {
  const { d1, s, l, kv, h, history } = await doubtedScene();
  const now = (await served(d1, kv)).external;
  assert.deepEqual([now.publications.length, now.complete], [0, false]);
  assert.equal(publicationOf(d1, l).ended_at, null);
  assert.equal(historyOf(d1, s, h), history);
  await applied(refreshP(d1));
  await runSync(d1, kv, syncOf(d1, generationOf(d1)).id);
  const fresh = (await served(d1, kv)).external;
  assert.deepEqual([fresh.publications.length, fresh.complete, fresh.stale], [0, true, false]);
});

test('UC2 an uncertain finding: a pending share waits and a done share is not reopened', async () => {
  const { d1, fx } = await doubtedScene();
  await unchanged(d1, () => claimX(d1, d1.x.W, fx[1].id, 0, { kind: K.pub }), refused('publication_ineligible'));
  const done = effectOf(d1, fx[0].id);
  assert.equal(done.state, 'done');
  await unchanged(d1, () => observeX(d1, d1.x.W, fx[0].id, done.attempt, 'done', 'absent', { kind: K.pub }),
    refused('observation_unsupported'));
});

test('UC3 the database refuses a share attempt while a counted verification is doubted, the guard\'s wait made always true', async () => {
  const { d1, fx } = await doubtedScene();
  const before = d1.dump();
  const f = forcing(d1, /coord_artifact_rechecks/);
  const forced = await claimX(d1, d1.x.W, fx[1].id, 0, { kind: K.pub, binding: f.binding });
  assert.equal(f.hit.n, 1, 'the wait was rewritten');
  assert.equal(forced.internal.outcome, 'unknown', JSON.stringify(forced.external));
  assert.equal(d1.dump(), before);
});

test('UC4 a later intact finding resolves it: served again after a new generation, the waiting share runs, nothing is created', async () => {
  const { d1, s, fx, ad, kv, h, history } = await doubtedScene();
  // The pointed document predates the doubt: once resolved, its entry is served again as it is.
  const a = await doubtedScene();
  await applied(recheckX(a.d1, a.d1.x.V, a.h));
  const again = (await served(a.d1, a.kv)).external;
  assert.deepEqual([again.publications.length, again.complete], [1, true]);
  // A document written during the doubt leaves the entry out; once resolved, serving says it is incomplete until the
  // next generation's document.
  await applied(refreshP(d1));
  await runSync(d1, kv, syncOf(d1, generationOf(d1)).id);
  const effects = count(d1, 'coord_effects');
  await applied(recheckX(d1, d1.x.V, h));
  assert.equal(count(d1, 'coord_effects'), effects, 'clearing creates no effect');
  const pointed = (await served(d1, kv)).external;
  assert.deepEqual([pointed.publications.length, pointed.complete], [0, false]);
  await applied(refreshP(d1));
  await runSync(d1, kv, syncOf(d1, generationOf(d1)).id);
  const back = (await served(d1, kv)).external;
  assert.deepEqual([back.publications.length, back.complete], [1, true]);
  assert.equal((await runShare(d1, ad, fx[1].id)).report.outcome, 'succeeded');
  assert.equal(historyOf(d1, s, h), history);
});

test('UC5 the steward\'s corrective ending accepts an unresolved uncertain finding, ending the publication with its unshares; refused once resolved', async () => {
  const a = await doubtedScene();
  const out = await applied(withdrawP(a.d1, a.l, { reason: 'ineligible' }));
  assert.equal(out.reason, 'ineligible');
  assert.equal(publicationOf(a.d1, a.l).end_reason, 'ineligible');
  assert.equal(effectsOf(a.d1, "type = 'snapshot_unshare' AND publication_id = ?1", a.l).length, 2);
  const b = await doubtedScene();
  await applied(recheckX(b.d1, b.d1.x.V, b.h));
  await unchanged(b.d1, () => withdrawP(b.d1, b.l, { reason: 'ineligible' }), refused('publication_eligible'));
  assert.ok(A);
});

test('UC6 the database refuses to reopen a done share while a counted verification is doubted, the guard\'s check made always true', async () => {
  const { d1, fx } = await doubtedScene();
  const done = effectOf(d1, fx[0].id);
  const before = d1.dump();
  const f = forcing(d1, /coord_artifact_rechecks/);
  const forced = await observeX(d1, d1.x.W, fx[0].id, done.attempt, 'done', 'absent', { kind: K.pub, binding: f.binding });
  assert.equal(f.hit.n, 1, 'the reopening check was rewritten');
  assert.equal(forced.internal.outcome, 'unknown', JSON.stringify(forced.external));
  assert.equal(d1.dump(), before);
});

test('UC7 a share claimed before an uncertain finding makes no provider call: its pre-call read refuses (publication_ineligible) and writes nothing; after its lease an observation finds nothing made and the share waits; resolved, it runs', async () => {
  const d1 = await pubWorld();
  const { s, fx, shares, ad } = await sharedScene(d1, { n: 2 });
  const [h, f] = [s.verifications[1], fx[1]];
  const c = await applied(claimX(d1, d1.x.W, f.id, 0, { kind: K.pub }));
  const a = c.attempt.attempt_id;
  await applied(doubtX(d1, d1.x.V, h, { reason: 'metadata_inconsistent' }));
  const [calls, creates] = [shares.log.length, shares.calls('create')];
  const before = d1.dump();
  const order = await shareOrder(d1, DOMAINS, await xcred(d1.x.W), { kind: K.pub, effect_id: f.id, attempt_id: a });
  assert.deepEqual(order.external, { ok: false, error: 'publication_ineligible' }, 'the lease is no authority');
  assert.equal(d1.dump(), before, 'the pre-call read writes nothing');
  // The executor stops: its adapter is never reached, so no provider call, and it sends no report.
  assert.deepEqual([shares.log.length, shares.exposed(f.locator), effectOf(d1, f.id).state], [calls, 0, 'claimed']);
  // Its lease ends: an observation finds nothing made; pending after the backoff, then waiting while the finding
  // stands.
  d1.control.now = c.attempt.expires_at;
  await applied(observeShare(d1, ad, f.id, 'claimed'));
  const e = effectOf(d1, f.id);
  assert.deepEqual([e.state, e.attempts, get(d1, 'SELECT outcome FROM coord_effect_attempts WHERE id = ?1', a).outcome],
    ['pending', 1, 'lapsed']);
  d1.control.now = e.not_before;
  await unchanged(d1, () => claimX(d1, d1.x.W, f.id, 1, { kind: K.pub }), refused('publication_ineligible'));
  assert.equal(shares.calls('create'), creates);
  // A later intact finding resolves it: the same share runs under its own authorization, and nothing is created.
  const effects = count(d1, 'coord_effects');
  await applied(recheckX(d1, d1.x.V, h));
  assert.equal((await runShare(d1, ad, f.id)).report.outcome, 'succeeded');
  assert.deepEqual([shares.exposed(f.locator), shares.calls('create'), count(d1, 'coord_effects')],
    [1, creates + 1, effects]);
});

test('UC8 a share call already under way when the finding is recorded lands and is recorded as it happened; the publication is not served and is listed for stewards; its ineligible ending writes the unshares that remove it; a later intact finding restores and recreates nothing', async () => {
  const d1 = await pubWorld();
  const { s, l, fx, shares, ad, kv } = await sharedScene(d1, { n: 2 });
  const [h, f] = [s.verifications[1], fx[1]];
  const c = await applied(claimX(d1, d1.x.W, f.id, 0, { kind: K.pub }));
  const a = c.attempt.attempt_id;
  const order = await shareOrder(d1, DOMAINS, await xcred(d1.x.W), { kind: K.pub, effect_id: f.id, attempt_id: a });
  assert.equal(order.external.applicable, true, 'the pre-call read passed: the call begins');
  shares.fault('late');
  assert.deepEqual(ad.share(order.external), { outcome: 'unknown' }, 'in flight, its answer lost');
  await applied(doubtX(d1, d1.x.V, h));
  shares.land();
  assert.equal(shares.exposed(f.locator), 1, 'the call landed after the finding');
  await applied(reportX(d1, d1.x.W, f.id, a, 'unknown', { kind: K.pub }));
  await applied(observeShare(d1, ad, f.id, 'unknown'));
  assert.equal(effectOf(d1, f.id).state, 'done', 'recorded as it happened');
  // Not served, left out of a new document, and discoverable by the kind's steward with its category.
  assert.equal((await served(d1, kv)).external.publications.length, 0);
  const listed = (await ineligiblePublications(d1, DOMAINS, await cred(A), { kind: K.pub, grant_id: d1.grants.pub,
    after: null })).external.publications;
  assert.deepEqual(listed.map((x) => [x.publication_id, x.reasons, x.end_reason]),
    [[l, ['integrity_uncertain'], 'ineligible']]);
  // The authorized corrective ending writes an unshare per shared snapshot; they remove every public permission.
  await applied(withdrawP(d1, l, { reason: 'ineligible' }));
  const ev = get(d1, 'SELECT end_event FROM coord_publications WHERE id = ?1', l).end_event;
  const us = effectsOf(d1, "type = 'snapshot_unshare' AND create_event = ?1", ev);
  assert.deepEqual(us.map((u) => u.locator).sort(), fx.map((x) => x.locator).sort());
  for (const u of us) assert.equal((await runShare(d1, ad, u.id)).report.outcome, 'succeeded');
  assert.deepEqual(fx.map((x) => shares.exposed(x.locator)), [0, 0]);
  // A later intact finding: the ending stands, nothing is shared or written, and the done share never reopens.
  const [effects, creates] = [count(d1, 'coord_effects'), shares.calls('create')];
  await applied(recheckX(d1, d1.x.V, h));
  const p = publicationOf(d1, l);
  assert.deepEqual([p.ended_at !== null, p.end_reason, count(d1, 'coord_effects'), shares.calls('create')],
    [true, 'ineligible', effects, creates]);
  const done = effectOf(d1, f.id);
  await unchanged(d1, () => observeX(d1, d1.x.W, f.id, done.attempt, 'done', 'absent', { kind: K.pub }),
    refused('observation_unsupported'));
  const sync = await runSync(d1, kv, syncOf(d1, generationOf(d1)).id);
  assert.equal(sync.report.ok, true, 'the ending\'s own generation');
  const after = (await served(d1, kv)).external;
  assert.deepEqual([after.publications.length, after.complete, fx.map((x) => shares.exposed(x.locator))],
    [0, true, [0, 0]]);
});

test('UC9 a share whose publication ended while doubted is answered inapplicable by its pre-call read, a terminal failure, not the integrity wait: an ending outranks a doubt', async () => {
  const d1 = await pubWorld();
  const { s, l, fx, shares, ad } = await sharedScene(d1, { n: 2 });
  const f = fx[1];
  const c = await applied(claimX(d1, d1.x.W, f.id, 0, { kind: K.pub }));
  await applied(doubtX(d1, d1.x.V, s.verifications[1]));
  await applied(withdrawP(d1, l, { reason: 'ineligible' }));
  const order = await shareOrder(d1, DOMAINS, await xcred(d1.x.W), { kind: K.pub, effect_id: f.id,
    attempt_id: c.attempt.attempt_id });
  assert.deepEqual([order.external.ok, order.external.applicable], [true, false]);
  const did = ad.share(order.external);
  assert.deepEqual(did, { outcome: 'failed', failure: 'inapplicable' });
  await applied(reportX(d1, d1.x.W, f.id, c.attempt.attempt_id, 'failed', { kind: K.pub, failure: 'inapplicable' }));
  assert.deepEqual([effectOf(d1, f.id).state, shares.calls('create'), shares.exposed(f.locator)], ['failed', 1, 0]);
});

test('UC10 the pre-call read applies integrity and standing together: a share claimed while eligible, then doubted and its consenter restricted, is stopped; clearing either alone keeps it stopped, each refusal writing nothing; cleared both while its lease lasts, the same attempt\'s read passes and the call runs once', async () => {
  const d1 = await pubWorld();
  const { s, fx, shares, ad } = await sharedScene(d1, { n: 2 });
  const [h, f] = [s.verifications[1], fx[1]];
  const c = await applied(claimX(d1, d1.x.W, f.id, 0, { kind: K.pub }));
  const a = c.attempt.attempt_id;
  const read = async () => shareOrder(d1, DOMAINS, await xcred(d1.x.W), { kind: K.pub, effect_id: f.id,
    attempt_id: a });
  const creates = shares.calls('create');
  await applied(doubtX(d1, d1.x.V, h));
  states.restrict(d1, B, K.pub);
  await unchanged(d1, read, refused('publication_ineligible'), undefined, 'doubted and restricted');
  await applied(recheckX(d1, d1.x.V, h));
  await unchanged(d1, read, refused('publication_ineligible'), undefined, 'restricted alone');
  await applied(doubtX(d1, d1.x.V, h));
  states.lift(d1, B, K.pub);
  await unchanged(d1, read, refused('publication_ineligible'), undefined, 'doubted alone');
  assert.equal(shares.calls('create'), creates, 'no provider call while either holds');
  await applied(recheckX(d1, d1.x.V, h));
  const order = await read();
  assert.deepEqual([order.external.ok, order.external.applicable], [true, true]);
  const did = ad.share(order.external);
  await applied(reportX(d1, d1.x.W, f.id, a, did.outcome, { kind: K.pub, ref: did.ref }));
  assert.deepEqual([effectOf(d1, f.id).state, shares.exposed(f.locator), shares.calls('create')],
    ['done', 1, creates + 1]);
});
