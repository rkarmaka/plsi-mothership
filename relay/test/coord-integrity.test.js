// 008F.4 integrity and the removal-only exception (contracts/COORD.md §4.12, §4.13; coord-rechecks.js, coord-snapshots.js,
// coord-op.js, migration 0011): an intact read-only recheck renews current integrity without new evidence (IG1) and is
// exact (IG2); a transient failure records nothing, and age blocks new publication while the live one stays live and
// served (IG3); a confirmed loss ends the live publication counting it with its corrective intent, atomically (IG4), a
// definitive inability to verify too (IG5); the executor's one way to write effects, removal only, at the runner and in
// the database (IG6); atomicity of an ending invalidation (IG7); the exact freshness boundary (IG8). 008F.4 final review
// (decided 2026-12-18): known uncertainty recorded and never ignored, apart from transient failures and loss (IG9); the
// database's finding and freshness rules, forms and replays of a doubt (IG10). Synthetic evidence; node:sqlite and
// Node's WebCrypto.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { B, K, UNKNOWN, applied, count, get, nonce, refused, refusedWhole, rewriting, rows, unchanged, withoutCheck }
  from './coord-synthetic.js';
import { accepts, claimX, insertRow, outcome, refusedBy, stopsAt, without, xcred } from './coord-execution-synthetic.js';
import { invalidateX } from './coord-artifact-synthetic.js';
import { accepted, doubtX, effectsOf, findingsOf, generationOf, publicationOf, publishP, pubWorld, recheckX, runSync,
  served, syncOf } from './coord-publication-synthetic.js';
import { FakeKV } from './fake-kv.js';
import { doubtVerification, recheckVerification } from '../public/_worker.js/coord-rechecks.js';
import { removalOutbox, publicationOutbox } from '../public/_worker.js/coord-effects.js';
import { CURRENT, protectedChange } from '../public/_worker.js/coord-op.js';
import { executorCheck } from '../public/_worker.js/executor-auth.js';
import { newId } from '../public/_worker.js/coord-ids.js';
import { COORD } from '../public/_worker.js/config.js';

const counting = (d1, sizes) => ({ prepare: (s) => d1.prepare(s), batch: (l) => { sizes.push(l.length); return d1.batch(l); } });
const verification = (d1, h) => get(d1, 'SELECT * FROM coord_artifact_verifications WHERE id = ?1', h);
const recheckRows = (d1, h) => rows(d1, 'SELECT * FROM coord_artifact_rechecks WHERE verification_id = ?1 ORDER BY checked_at', h);

test('IG1 an intact recheck: one observation event of the snapshot effect records the same file, revision, digest and size; no verification, review, decision or evidence changes; 5 statements; it renews current integrity', async () => {
  const d1 = await pubWorld();
  const s = await accepted(d1, { n: 1 });
  const [h] = s.verifications;
  const before = { v: verification(d1, h), decisions: count(d1, 'coord_decisions'), reviews: count(d1, 'coord_reviews'),
    verifications: count(d1, 'coord_artifact_verifications') };
  d1.control.now += COORD.publication.fresh + 60;
  await unchanged(d1, () => publishP(d1, s), refused('integrity_stale'));
  const sizes = [];
  const out = await recheckX(d1, d1.x.V, h, { binding: counting(d1, sizes) });
  assert.equal(out.internal.outcome, 'applied');
  assert.deepEqual(sizes, [5]);
  assert.deepEqual(out.external, { ok: true, replay: false, kind: K.pub, verification_id: h, outcome: 'intact' });
  const ev = out.internal.event;
  assert.deepEqual([get(d1, 'SELECT action FROM coord_events WHERE id = ?1', ev.id).action, ev.actor, ev.executor_id,
    ev.effect_id, ev.attempt_id, ev.verification_id, ev.publication_id],
    ['effect_observe', d1.x.V, d1.x.V, before.v.effect_id, null, null, null]);
  assert.deepEqual(recheckRows(d1, h), [{ event: ev.id, verification_id: h, n: 1, executor: d1.x.V, outcome: 'intact',
    reason: null, snapshot_ref: before.v.snapshot_ref,
    snapshot_revision: before.v.snapshot_revision, snapshot_sha256: before.v.expected_sha256,
    snapshot_bytes: before.v.expected_bytes, checked_at: d1.control.now }]);
  assert.deepEqual({ v: verification(d1, h), decisions: count(d1, 'coord_decisions'), reviews: count(d1, 'coord_reviews'),
    verifications: count(d1, 'coord_artifact_verifications') }, before);
  assert.equal((await publishP(d1, s)).internal.outcome, 'applied'); // no new review was needed
  // Rechecked again and again: each a new row, numbered next; never consuming the verification's one invalidation.
  await applied(recheckX(d1, d1.x.V, h));
  assert.deepEqual(recheckRows(d1, h).map((r) => r.n), [1, 2]);
});

test('IG2 a recheck is exact: another file, revision, digest or size is no recheck (record the invalidation); an invalidated verification, another kind\'s executor or one without artifact_snapshot is refused; forms refused whole; replays write nothing', async () => {
  const d1 = await pubWorld();
  const s = await accepted(d1, { n: 1 });
  const [h] = s.verifications;
  const v = verification(d1, h);
  for (const [why, over] of [['another file', { snapshot_ref: `drive:file/${'Z'.repeat(30)}` }],
    ['another revision', { snapshot_revision: 'rev-other' }], ['another digest', { snapshot_sha256: 'e'.repeat(64) }],
    ['another size', { snapshot_bytes: v.expected_bytes + 1 }]]) {
    await unchanged(d1, () => recheckX(d1, d1.x.V, h, over), refused('evidence_mismatch'), undefined, why);
  }
  await unchanged(d1, () => recheckX(d1, d1.x.W, h), refused('verification_not_found'), undefined, 'no artifact_snapshot');
  await unchanged(d1, () => recheckX(d1, d1.x.Q, h, { kind: K.list }), refused('verification_not_found'), undefined,
    'another kind');
  const valid = { kind: K.pub, verification_id: h, rev: 0, snapshot_ref: v.snapshot_ref,
    snapshot_revision: v.snapshot_revision, snapshot_sha256: v.expected_sha256, snapshot_bytes: v.expected_bytes,
    nonce: nonce() };
  for (const over of [{ snapshot_ref: 'https://x' }, { snapshot_bytes: -1 }, { snapshot_sha256: 'AB'.repeat(32) },
    { verification_id: `v_${'0'.repeat(32)}` }, { rev: -1 }, { rev: 1.5 }, { rev: null }, { reason: null }]) {
    await refusedWhole(d1, async () => recheckVerification(d1, await xcred(d1.x.V), { ...valid, ...over }), JSON.stringify(over));
  }
  const n = nonce();
  await applied(recheckX(d1, d1.x.V, h, { n }));
  const before = d1.dump();
  assert.equal((await recheckX(d1, d1.x.V, h, { n, rev: 0 })).external.replay, true); // the identical request
  assert.equal(d1.dump(), before);
  await applied(invalidateX(d1, d1.x.V, h, 'snapshot_missing', { kind: K.pub }));
  await unchanged(d1, () => recheckX(d1, d1.x.V, h), refused('verification_invalidated'));
  // The database alone: a recheck row of an invalidated verification, or naming another revision, is refused.
  const e = { id: newId('e'), key: nonce() + nonce(), fingerprint: nonce() + nonce(), attempt: randomUUID(), at: d1.control.now,
    actor: d1.x.V, action: 'effect_observe', kind: K.pub, executor_id: d1.x.V, effect_id: v.effect_id };
  insertRow(d1, 'coord_events', e);
  refusedBy(d1, 'coord_artifact_rechecks: a finding on a current verification', () => insertRow(d1,
    'coord_artifact_rechecks', { event: e.id, verification_id: h, n: 2, executor: d1.x.V, outcome: 'intact',
      snapshot_ref: v.snapshot_ref, snapshot_revision: v.snapshot_revision, snapshot_sha256: v.expected_sha256,
      snapshot_bytes: v.expected_bytes, checked_at: e.at }), 'invalidated');
});

test('IG3 transient failures record nothing; past 24 hours a new publication fails closed; the live publication stays live and is still served (decided 2026-12-18)', async () => {
  const d1 = await pubWorld();
  const s = await accepted(d1, { n: 1 });
  const l = (await applied(publishP(d1, s))).publication_id;
  const kv = new FakeKV();
  await runSync(d1, kv, syncOf(d1, 1).id);
  const t = await accepted(d1, { n: 1 });
  const before = count(d1, 'coord_events');
  d1.control.now += 3 * COORD.publication.fresh; // three days of transient failures: nothing recorded
  assert.equal(count(d1, 'coord_events'), before);
  await unchanged(d1, () => publishP(d1, t), refused('integrity_stale'));
  assert.equal(publicationOf(d1, l).ended_at, null);
  assert.deepEqual((await served(d1, kv)).external.publications.map((e) => e.publication_id), [l]);
});

test('IG4 a confirmed loss ends the live publication counting the verification, in the invalidation\'s own batch: its generation, sync and unshares, written by the executor\'s event; 11 statements; the decision stays; never republished on the old acceptance', async () => {
  const d1 = await pubWorld();
  const s = await accepted(d1, { n: 3 });
  const l = (await applied(publishP(d1, s))).publication_id;
  const decision = get(d1, 'SELECT * FROM coord_decisions WHERE id = ?1', s.k);
  const sizes = [];
  const out = await invalidateX(d1, d1.x.V, s.verifications[1], 'snapshot_changed', { kind: K.pub,
    binding: counting(d1, sizes) });
  assert.equal(out.internal.outcome, 'applied', JSON.stringify(out.external));
  assert.deepEqual(sizes, [11]);
  assert.deepEqual(out.external, { ok: true, replay: false, kind: K.pub, verification_id: s.verifications[1],
    reason: 'snapshot_changed', publication_id: l });
  const ev = out.internal.event;
  const pub = publicationOf(d1, l);
  assert.deepEqual([pub.end_event, pub.end_reason, pub.closed_gen], [ev.id, 'integrity', 2]);
  const effects = effectsOf(d1, 'create_event = ?1', ev.id);
  assert.deepEqual(effects.map((e) => e.type).sort(), ['projection_sync', 'snapshot_unshare', 'snapshot_unshare',
    'snapshot_unshare']);
  assert.deepEqual(effects.filter((e) => e.type === 'snapshot_unshare').map((e) => e.verification_id).sort(), s.verifications);
  assert.equal(effects.find((e) => e.type === 'projection_sync').generation, 2);
  assert.deepEqual(get(d1, 'SELECT * FROM coord_decisions WHERE id = ?1', s.k), decision);
  await unchanged(d1, () => publishP(d1, s), refused('integrity_lost'));
  // The other verifications stay current; a stale invalidation of the same one ends nothing more.
  await unchanged(d1, () => invalidateX(d1, d1.x.V, s.verifications[1], 'snapshot_missing', { kind: K.pub }),
    refused('verification_invalidated'));
  assert.equal(verification(d1, s.verifications[0]).invalidated_at, null);
  assert.ok(B);
});

test('IG5 a definitive inability to verify ends it too; a verification no live publication counts invalidates with 11 statements writing no effect', async () => {
  const d1 = await pubWorld();
  const s = await accepted(d1, { n: 1 });
  const l = (await applied(publishP(d1, s))).publication_id;
  await applied(invalidateX(d1, d1.x.V, s.verifications[0], 'integrity_unverifiable', { kind: K.pub }));
  assert.equal(publicationOf(d1, l).end_reason, 'integrity');
  const t = await accepted(d1, { n: 1 });
  const effects = count(d1, 'coord_effects');
  const sizes = [];
  await applied(invalidateX(d1, d1.x.V, t.verifications[0], 'protection_lost', { kind: K.pub, binding: counting(d1, sizes) }));
  assert.deepEqual([sizes, count(d1, 'coord_effects')], [[11], effects]);
});

test('IG6 removal only: the runner admits an executor\'s effect statement only as the branded removal outbox of an observation; the database refuses an executor\'s share, another publication\'s unshare, another generation\'s sync, and any effect of a recheck or a lapse', async () => {
  const d1 = await pubWorld();
  const by = executorCheck(await xcred(d1.x.V), { scope: 'kind', kind: K.pub });
  const spec = (action, effect) => ({ action, by, nonce: nonce(), values: { ...publicationOutbox({ opens: true }).values },
    event: { executor_id: '@actor_xid', effect_id: "'f_" + '0'.repeat(32) + "'" }, effects: [effect] });
  // An unbranded outbox, with or without shares, by an executor: refused before anything is sent.
  for (const box of [publicationOutbox({ opens: true }), publicationOutbox({ opens: false })]) {
    await assert.rejects(protectedChange(d1, spec('effect_observe', box.effect)), TypeError);
  }
  // The branded removal outbox under another executor action, or a copy of its text: refused too.
  const removal = removalOutbox();
  await assert.rejects(protectedChange(d1, spec('effect_claim', removal.effect)), TypeError);
  await assert.rejects(protectedChange(d1, spec('effect_observe', { ...removal.effect })), TypeError);
  // The database: a published version, then raw effects from executor events.
  const s = await accepted(d1, { n: 1 });
  const l = (await applied(publishP(d1, s))).publication_id;
  const [share] = effectsOf(d1, "type = 'snapshot_share' AND publication_id = ?1", l);
  const MSG = { exec: 'coord_effects: an executor creates no effect',
    shape: 'coord_effects: a publication or generation field outside', scope: 'coord_effects: a share or unshare matches',
    match: 'coord_effects: a new effect matches a producing event' };
  const xev = (fields) => {
    const e = { id: newId('e'), key: nonce() + nonce(), fingerprint: nonce() + nonce(), attempt: randomUUID(),
      at: d1.control.now, actor: d1.x.V, action: 'effect_observe', kind: K.pub, executor_id: d1.x.V,
      effect_id: share.id, ...fields };
    insertRow(d1, 'coord_events', e);
    return e;
  };
  const effectFrom = (e, over) => ({ ...share, id: newId('f'), create_event: e.id, last_event: e.id, created_at: e.at,
    updated_at: e.at, not_before: e.at, state: 'pending', attempts: 0, attempt: null, result: null, ...over });
  // A recheck's event (no verification): neither a share nor an unshare nor a sync.
  const recheckEv = xev({});
  for (const type of ['snapshot_share', 'snapshot_unshare']) {
    refusedBy(d1, [MSG.exec, MSG.scope, MSG.match], () => insertRow(d1, 'coord_effects', effectFrom(recheckEv, { type })), type);
  }
  refusedBy(d1, [MSG.exec, MSG.shape, MSG.match], () => insertRow(d1, 'coord_effects', effectFrom(recheckEv, {
    type: 'projection_sync', project_id: null, subject_id: null, version_id: null, artifact: null, locator: null,
    expected_sha256: null, expected_bytes: null, publication_id: null, verification_id: null, generation: 2 })), 'sync');
  // The integrity ending itself (through the operation): then its own event cannot add a share, nor an unshare of
  // another publication, by direct SQL.
  const t = await accepted(d1, { n: 1 });
  const lt = (await applied(publishP(d1, t))).publication_id;
  const out = await applied(invalidateX(d1, d1.x.V, s.verifications[0], 'snapshot_missing', { kind: K.pub }));
  const ending = get(d1, 'SELECT end_event FROM coord_publications WHERE id = ?1', l).end_event;
  assert.equal(out.publication_id, l);
  refusedBy(d1, [MSG.exec, MSG.scope, MSG.match], () => insertRow(d1, 'coord_effects', effectFrom({ id: ending,
    at: d1.control.now }, { type: 'snapshot_share' })), 'a share from the ending');
  const [tShare] = effectsOf(d1, "type = 'snapshot_share' AND publication_id = ?1", lt);
  refusedBy(d1, [MSG.exec, MSG.scope], () => insertRow(d1, 'coord_effects', { ...effectFrom({ id: ending, at: d1.control.now },
    { type: 'snapshot_unshare' }), publication_id: lt, verification_id: tShare.verification_id, locator: tShare.locator,
  version_id: tShare.version_id, subject_id: tShare.subject_id, project_id: tShare.project_id, artifact: tShare.artifact,
  expected_sha256: tShare.expected_sha256, expected_bytes: tShare.expected_bytes }), 'another publication\'s unshare');
});

test('IG7 atomicity: a failure at every statement of an invalidation that ends a publication undoes it whole: the verification current, the publication live, no generation and no effect', async () => {
  const d1 = await pubWorld();
  const s = await accepted(d1, { n: 2 });
  const l = (await applied(publishP(d1, s))).publication_id;
  for (let at = 1; at < 11; at += 1) {
    d1.control.between = (i) => { if (i === at) throw new Error('fail'); };
    try {
      await unchanged(d1, () => invalidateX(d1, d1.x.V, s.verifications[0], 'snapshot_missing', { kind: K.pub }), UNKNOWN,
        undefined, `invalidation at ${at}`);
    } finally { d1.control.between = null; }
  }
  assert.equal(publicationOf(d1, l).ended_at, null);
  assert.equal(verification(d1, s.verifications[0]).invalidated_at, null);
  assert.ok(CURRENT);
});

test('IG8 the freshness boundary: a new publication counts a verification observed intact exactly 24 hours ago, never one second older; the age is configuration, capped by the database', async () => {
  assert.equal(COORD.publication.fresh, 86400);
  const d1 = await pubWorld();
  const s = await accepted(d1, { n: 1 });
  const at = verification(d1, s.verifications[0]).verified_at;
  d1.control.now = at + COORD.publication.fresh + 1;
  await unchanged(d1, () => publishP(d1, s), refused('integrity_stale'));
  d1.control.now = at + COORD.publication.fresh;
  assert.equal((await publishP(d1, s)).internal.outcome, 'applied');
  // The database alone (LABELLED: the guard's check made always true): one second past the cap is refused before commit.
  const t = await accepted(d1, { n: 1 });
  d1.control.now = verification(d1, t.verifications[0]).verified_at + 86401;
  const loose = rewriting(d1, withoutCheck(/fh\.verified_at/));
  const before = d1.dump();
  const out = await publishP(d1, t, { binding: loose });
  assert.deepEqual(out.external, UNKNOWN);
  assert.equal(d1.dump(), before);
});

test('IG9 known uncertainty is never ignored: after an intact observation a transient failure records nothing and a new publication still counts it; an uncertain finding refuses one within 24 hours (integrity_uncertain), ends or invalidates nothing, and (009B) is no longer served; a later intact finding resolves it; a stale finding never clears a newer doubt; loss still invalidates; an artifact-free publication is unaffected', async () => {
  const d1 = await pubWorld();
  const kv = new FakeKV();
  const s = await accepted(d1, { n: 1 });
  const [h] = s.verifications;
  const l = (await applied(publishP(d1, s))).publication_id; // fresh: permitted
  await runSync(d1, kv, syncOf(d1, 1).id);
  // An intact observation, then a transient read failure (nothing recorded): still counted within 24 hours.
  const t = await accepted(d1, { n: 1 });
  const [ht] = t.verifications;
  const events = count(d1, 'coord_events');
  d1.control.now += 3600;
  assert.equal(count(d1, 'coord_events'), events);
  // Known uncertainty: one finding, 5 statements; it refuses a new publication despite the fresh verification.
  const sizes = [];
  const doubt = await doubtX(d1, d1.x.V, ht, { binding: counting(d1, sizes) });
  assert.equal(doubt.internal.outcome, 'applied', JSON.stringify(doubt.external));
  assert.deepEqual([sizes, doubt.external], [[5], { ok: true, replay: false, kind: K.pub, verification_id: ht,
    outcome: 'uncertain' }]);
  assert.deepEqual(recheckRows(d1, ht).map((r) => [r.n, r.outcome, r.reason, r.snapshot_ref, r.snapshot_sha256]),
    [[1, 'uncertain', 'content_unreadable', null, null]]);
  await unchanged(d1, () => publishP(d1, t), refused('integrity_uncertain'));
  // On the live publication's verification: it stays live, with no generation, effect or invalidation, but (009B,
  // decided 2026-12-18, reversing 008F.4 §13.3) it is no longer served while the finding is unresolved.
  const [generations, effects] = [generationOf(d1), count(d1, 'coord_effects')];
  await applied(doubtX(d1, d1.x.V, h, { reason: 'protection_unconfirmed' }));
  assert.deepEqual([publicationOf(d1, l).ended_at, verification(d1, h).invalidated_at, generationOf(d1),
    count(d1, 'coord_effects')], [null, null, generations, effects]);
  assert.deepEqual((await served(d1, kv)).external.publications.map((e) => e.publication_id), []);
  // Stale findings (built before the doubt landed): refused; a late intact read never clears it.
  await unchanged(d1, () => recheckX(d1, d1.x.V, ht, { rev: 0 }), refused('state_changed'));
  await unchanged(d1, () => doubtX(d1, d1.x.V, ht, { rev: 0 }), refused('state_changed'));
  await unchanged(d1, () => publishP(d1, t), refused('integrity_uncertain'));
  // A later intact finding resolves it.
  await applied(recheckX(d1, d1.x.V, ht));
  assert.deepEqual(recheckRows(d1, ht).map((r) => r.outcome), ['uncertain', 'intact']);
  assert.equal((await publishP(d1, t)).internal.outcome, 'applied');
  // Past 24 hours, a doubted one is reported as uncertain first, then (resolved) as stale.
  const u = await accepted(d1, { n: 1 });
  await applied(doubtX(d1, d1.x.V, u.verifications[0], { reason: 'metadata_inconsistent' }));
  d1.control.now += COORD.publication.fresh + 1;
  await unchanged(d1, () => publishP(d1, u), refused('integrity_uncertain'));
  // Confirmed loss after a doubt still invalidates and ends the live publication; findings stop there.
  await applied(invalidateX(d1, d1.x.V, h, 'snapshot_changed', { kind: K.pub }));
  assert.equal(publicationOf(d1, l).end_reason, 'integrity');
  await unchanged(d1, () => doubtX(d1, d1.x.V, h), refused('verification_invalidated'));
  await unchanged(d1, () => invalidateX(d1, d1.x.V, h, 'snapshot_missing', { kind: K.pub }),
    refused('verification_invalidated'));
  // An artifact-free publication: no verification, so no finding and no age applies.
  const f = await accepted(d1, { kind: K.list });
  d1.control.now += 3 * COORD.publication.fresh;
  assert.equal((await publishP(d1, f, { kind: K.list })).internal.outcome, 'applied');
  assert.ok(B);
});

test('IG10 the database: a finding is numbered next; an intact one carries exactly the verification\'s evidence and an uncertain one a reason and none; never on an invalidated verification; the freshness rule alone refuses a publication counting a doubted verification; forms and replays of a doubt', async () => {
  const d1 = await pubWorld();
  const s = await accepted(d1, { n: 1 });
  const [h] = s.verifications;
  const v = verification(d1, h);
  const ev = () => {
    const e = { id: newId('e'), key: nonce() + nonce(), fingerprint: nonce() + nonce(), attempt: randomUUID(),
      at: d1.control.now, actor: d1.x.V, action: 'effect_observe', kind: K.pub, executor_id: d1.x.V, effect_id: v.effect_id };
    insertRow(d1, 'coord_events', e);
    return e;
  };
  const evidence = { snapshot_ref: v.snapshot_ref, snapshot_revision: v.snapshot_revision,
    snapshot_sha256: v.expected_sha256, snapshot_bytes: v.expected_bytes };
  const finding = (over) => () => {
    const e = ev();
    insertRow(d1, 'coord_artifact_rechecks', { event: e.id, verification_id: h, n: 1, executor: d1.x.V,
      outcome: 'uncertain', reason: 'content_unreadable', checked_at: e.at, ...over });
  };
  accepts(d1, finding({}), 'an uncertain finding (control)');
  accepts(d1, finding({ outcome: 'intact', reason: null, ...evidence }), 'an intact finding (control)');
  for (const [why, over, msg] of [
    ['uncertain with evidence', evidence, 'CHECK constraint failed'],
    ['intact without evidence', { outcome: 'intact', reason: null },
      ['CHECK constraint failed', 'coord_artifact_rechecks: a finding on a current verification, next in order']],
    ['intact with a reason', { outcome: 'intact', ...evidence }, 'CHECK constraint failed'],
    ['a malformed reason', { reason: 'Not-A-Code' }, 'CHECK constraint failed'],
    ['intact with another digest', { outcome: 'intact', reason: null, ...evidence, snapshot_sha256: 'e'.repeat(64) },
      'coord_artifact_rechecks: a finding on a current verification, next in order'],
    ['out of order', { n: 2 }, 'coord_artifact_rechecks: a finding on a current verification, next in order']]) {
    refusedBy(d1, msg, finding(over), why);
  }
  assert.match(without(d1, 'coord_artifact_rechecks_insert_matches', finding({ outcome: 'intact', reason: null })),
    /CHECK constraint failed/, 'intact without evidence: the table alone');
  const twice = () => { finding({})(); finding({})(); };
  refusedBy(d1, ['coord_artifact_rechecks: a finding on a current verification, next in order',
    'coord_artifact_rechecks: the event or the finding number'], twice, 'a number taken');
  assert.match(without(d1, 'coord_artifact_rechecks_insert_matches', twice),
    /coord_artifact_rechecks: the event or the finding number|UNIQUE/, 'a number taken: the freshness rule alone');
  // Forms of a doubt, refused whole; a replay writes nothing.
  const valid = { kind: K.pub, verification_id: h, rev: 0, reason: 'content_unreadable', nonce: nonce() };
  for (const over of [{ reason: 'timeout' }, { reason: null }, { rev: -1 }, { snapshot_ref: v.snapshot_ref },
    { verification_id: 'h_x' }]) {
    await refusedWhole(d1, async () => doubtVerification(d1, await xcred(d1.x.V), { ...valid, ...over }),
      JSON.stringify(over));
  }
  for (let at = 1; at < 5; at += 1) { // a failure at every statement undoes it whole
    d1.control.between = (i) => { if (i === at) throw new Error('fail'); };
    try { await unchanged(d1, () => doubtX(d1, d1.x.V, h), UNKNOWN, undefined, `doubt at ${at}`); } finally {
      d1.control.between = null;
    }
  }
  // A defective finding statement recording another reason than the request's: no database rule knows the request, so
  // the post-condition alone refuses it before commit.
  assert.match(await stopsAt(d1, (b) => doubtX(d1, d1.x.V, h, { binding: b }), (q) => q.replace(
    /'uncertain', \?\d+, NULL/, "'uncertain', 'metadata_inconsistent', NULL"), 4, 'another reason'), /coord_assert/);
  const n = nonce();
  await applied(doubtX(d1, d1.x.V, h, { n }));
  const before = d1.dump();
  assert.equal((await doubtX(d1, d1.x.V, h, { n, rev: 0 })).external.replay, true);
  assert.equal(d1.dump(), before);
  assert.equal(findingsOf(d1, h), 1);
  await unchanged(d1, () => doubtX(d1, d1.x.W, h), refused('verification_not_found'), undefined, 'no artifact_snapshot');
  // The freshness rule alone: the guard's uncertainty check made always true, the publication is refused before commit.
  assert.match(await stopsAt(d1, (b) => publishP(d1, s, { binding: b }), withoutCheck(/rd\.outcome/), 8, 'doubted'),
    /coord_publications: each counted verification was observed intact within 24 hours/);
  await applied(recheckX(d1, d1.x.V, h));
  assert.equal((await publishP(d1, s)).internal.outcome, 'applied');
});

test('IG11 removal only, every other way tried: an executor\'s event never writes a snapshot effect, a share, an unshare of a snapshot outside the ended publication\'s evidence or of another kind, a sync of another generation, or any effect from a lapse; it never restores an ended publication; an executor holding only shares cannot end one for integrity', async () => {
  const d1 = await pubWorld();
  const s = await accepted(d1, { n: 2 });
  const l = (await applied(publishP(d1, s))).publication_id;
  const t = await accepted(d1, { n: 1 });
  const lt = (await applied(publishP(d1, t))).publication_id;
  const [share] = effectsOf(d1, "type = 'snapshot_share' AND publication_id = ?1", l);
  const out = await applied(invalidateX(d1, d1.x.V, s.verifications[0], 'snapshot_missing', { kind: K.pub }));
  assert.equal(out.publication_id, l);
  const ending = get(d1, 'SELECT * FROM coord_events WHERE id = (SELECT end_event FROM coord_publications WHERE id = ?1)', l);
  const [unshare] = effectsOf(d1, "type = 'snapshot_unshare' AND create_event = ?1", ending.id);
  const from = (e, over) => ({ ...unshare, id: newId('f'), create_event: e.id, last_event: e.id, created_at: e.at,
    updated_at: e.at, not_before: e.at, ...over });
  // Each defective row, refused; and refused by its own rule with every other insert rule on effects dropped (so in any
  // trigger order).
  const others = (rule) => rows(d1, "SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'coord_effects' "
    + "AND sql LIKE '%BEFORE INSERT%' AND name <> ?1", rule).map((r) => r.name);
  const [tShare] = effectsOf(d1, "type = 'snapshot_share' AND publication_id = ?1", lt);
  const g = get(d1, 'SELECT generation FROM coord_projection_generations WHERE create_event = ?1', ending.id).generation;
  const c = await applied(claimX(d1, d1.x.W, tShare.id, 0, { kind: K.pub }));
  const lapse = { id: newId('e'), key: nonce() + nonce(), fingerprint: nonce() + nonce(), attempt: randomUUID(),
    at: d1.control.now, actor: d1.x.W, action: 'effect_observe', kind: K.pub, executor_id: d1.x.W, effect_id: tShare.id,
    attempt_id: c.attempt.attempt_id };
  insertRow(d1, 'coord_events', lapse);
  for (const [why, e, over, rule, msg] of [
    ['a snapshot effect', ending, { type: 'artifact_snapshot', publication_id: null, verification_id: null,
      media_type: 'text/plain' }, 'coord_effects_not_by_executor', /an executor creates no effect/],
    ['a share of its own snapshot', ending, { type: 'snapshot_share' }, 'coord_effects_not_by_executor',
      /an executor creates no effect/],
    ['an unshare of a snapshot outside its evidence', ending, { locator: tShare.locator,
      verification_id: tShare.verification_id, artifact: tShare.artifact, expected_sha256: tShare.expected_sha256,
      expected_bytes: tShare.expected_bytes }, 'coord_effects_publication_scope', /a share or unshare matches/],
    ['an unshare in another kind', ending, { kind: K.list }, 'coord_effects_insert_matches',
      /a new effect matches a producing event/],
    ['a sync of another generation', ending, { type: 'projection_sync', project_id: null, subject_id: null,
      version_id: null, artifact: null, locator: null, expected_sha256: null, expected_bytes: null, publication_id: null,
      verification_id: null, generation: g - 1 }, 'coord_effects_publication_shape', /a publication or generation field/],
    ['an unshare from a lapse', lapse, {}, 'coord_effects_not_by_executor', /an executor creates no effect/]]) {
    const change = () => insertRow(d1, 'coord_effects', from(e, over));
    assert.notEqual(outcome(d1, change), 'ok', why);
    assert.match(without(d1, others(rule), change), msg, `${why}: ${rule} alone`);
  }
  // The ended publication is never restored, by an executor's event or any other.
  const restore = () => d1.raw.prepare('UPDATE coord_publications SET ended_at = NULL, end_event = NULL, end_reason = NULL, '
    + 'closed_gen = NULL WHERE id = ?1').run(l);
  refusedBy(d1, ['coord_publications: an update ends a live publication, once', 'coord_publications: an end matches'],
    restore, 'restored');
  assert.match(without(d1, 'coord_publications_end_matches', restore), /an update ends a live publication, once/);
  // An executor holding only shares and unshares cannot record an invalidation, so cannot end a publication.
  await unchanged(d1, () => invalidateX(d1, d1.x.W, t.verifications[0], 'snapshot_missing', { kind: K.pub }),
    refused('verification_not_found'));
  assert.equal(publicationOf(d1, lt).ended_at, null);
});
