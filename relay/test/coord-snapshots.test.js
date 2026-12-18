// Snapshot verification (008F.3; coord-snapshots.js, coord-sources.js; contracts/COORD.md §4.12) through the real
// operations and a LABELLED synthetic Drive (fake-drive.js): source authorization before any byte is read (SN1, SN2);
// scope changed around the execution (SN3); the protected procedure and each integrity failure (SN4, SN5); what the
// kernel checks of a reported verification, and what it can only trust (SN6, SN7); unknown outcomes resolved by
// observation first, never by a blind repeat (SN8); applicability (SN9); integrity loss and its records (SN10, SN11);
// transaction integrity, replays and statement counts (SN12). 008F.3 final review: the source access boundary and its
// races (SN13), every substituted value of a verification refused before commit (SN14), temporary uncertainty against
// permanent invalidation (SN15). Every verification here is an executor's attestation over a synthetic Drive whose
// guarantees are assumptions (P8). Evidence: node:sqlite and Node's WebCrypto, one call at a time.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { A, B, K, S, UNKNOWN, applied, count, doc, get, nonce, project, refused, rewriting, rows, subjectS, unchanged, versionS,
  withoutCheck, world } from './coord-synthetic.js';
import { attemptOf, authority, claimFor, claimX, effectOf, executor, observeX, reportX, requeueE, cancelE, stopsAt } from
  './coord-execution-synthetic.js';
import { assignS, bytesOf, endS, evidenceFor, folderOf, invalidateX, liveSource, orderX, ref, snapX, snapshotter, verifyR, withRefs }
  from './coord-artifact-synthetic.js';
import { FakeDrive, snapshotAdapter } from './fake-drive.js';
import { COORD } from '../public/_worker.js/config.js';
import { newId } from '../public/_worker.js/coord-ids.js';
import { APPLICABLE } from '../public/_worker.js/coord-effects.js';

const fileId = (locator) => locator.slice('drive:file/'.length);
const folderId = (folder) => folder.slice('drive:folder/'.length);
const verifications = (d1, where = '1') => rows(d1, `SELECT * FROM coord_artifact_verifications WHERE ${where} ORDER BY id`);
const sized = (d1) => { const seen = {}; return { seen, prepare: (s) => d1.prepare(s), batch: (l) => { seen.count = l.length; return d1.batch(l); } }; };

// A world: executor V (syn_owned, artifact_snapshot only), project P of B's with its authorized folder, a synthetic Drive.
async function snapWorld() {
  const d1 = await world();
  const V = await snapshotter(d1);
  const p = await project(d1, B);
  const folder = folderOf('P');
  const src = (await applied(assignS(d1, A, p, folder, d1.grants.owned))).source_id;
  return { d1, V, p, folder, src, drive: new FakeDrive() };
}
// A subject of P declaring n references (ref(1)..ref(n)); its files placed in `parent` (P's folder unless named).
async function declare(w, n, { parent = folderId(w.folder), place = true } = {}) {
  const s = await applied(subjectS(w.d1, B, w.p, withRefs(n, { title: `t${nonce()}` })));
  if (place) for (let i = 1; i <= n; i += 1) w.drive.file(fileId(ref(i).locator), { parent, bytes: bytesOf(i) });
  return s;
}
const snapshotsOf = (d1, v) => rows(d1, "SELECT * FROM coord_effects WHERE type = 'artifact_snapshot' AND version_id = ?1 "
  + 'ORDER BY artifact', v);
// One attempt of effect f, end to end through the kernel: claim, the order (snapshotOrder), the adapter, then the report
// the adapter's result calls for. Returns what each step answered. The adapter asks the kernel again immediately before
// its byte read (the order still held, naming the same live source); before(): a change made at that moment.
async function attempt(w, f, adapter = snapshotAdapter(w.drive), { xid = w.V, before = null } = {}) {
  const claim = (await claimX(w.d1, xid, f, effectOf(w.d1, f).attempts)).external;
  if (!claim.ok || !claim.attempt) return { claim };
  const a = claim.attempt.attempt_id;
  const order = (await orderX(w.d1, xid, f, a)).external;
  const recheck = async () => {
    if (before) await before();
    const again = (await orderX(w.d1, xid, f, a)).external;
    return again.ok && again.source?.source_id === order.source.source_id && again.source.folder === order.source.folder;
  };
  const result = await adapter.execute({ ...order, effect_id: f }, { recheck });
  const report = result.outcome === 'verified' ? await snapX(w.d1, xid, f, a, result.evidence)
    : await reportX(w.d1, xid, f, a, result.outcome, { failure: result.failure ?? null });
  return { claim, a, order, result, report: report.external };
}

test('SN1 an authorized source: authorization from metadata first, one read, the hashed bytes stored, read back, recorded once', async () => {
  const w = await snapWorld();
  const { d1, V, p, src, drive } = w;
  const s = await declare(w, 2);
  const [f1, f2] = snapshotsOf(d1, s.version_id).map((e) => e.id);
  const out = await attempt(w, f1);
  // The order: the declaration and the project's live source, for the caller's own attempt.
  assert.deepEqual(out.order, { ok: true, kind: K.owned, effect_id: f1, attempt_id: out.a, expires_at: out.claim.attempt.expires_at,
    version_id: s.version_id, artifact: 'a1.csv', locator: ref(1).locator, expected_sha256: ref(1).bytes_sha256,
    expected_bytes: ref(1).bytes, media_type: 'text/csv', source: { source_id: src, folder: w.folder } });
  assert.equal(out.result.outcome, 'verified');
  assert.deepEqual(out.report, { ok: true, replay: false, kind: K.owned, effect_id: f1, attempt_id: out.a,
    verification_id: out.report.verification_id });
  // The adapter's steps, in order: metadata, (the kernel asked again,) one download, metadata again, look by tag, one
  // upload, one read-back; the stored snapshot holds exactly the bytes read.
  assert.deepEqual(drive.log.map(([op]) => op), ['meta', 'download', 'meta', 'list', 'upload', 'readback']);
  const [snap] = drive.list(f1);
  assert.ok(snap.bytes.equals(bytesOf(1)));
  // The verification: the exact reference, effect, attempt, executor and source; declared, observed and snapshot digest
  // and size alike; current.
  const [h] = verifications(d1);
  const e = effectOf(d1, f1);
  const ev = get(d1, 'SELECT * FROM coord_events WHERE verification_id = ?1', h.id);
  assert.deepEqual(h, { id: out.report.verification_id, kind: K.owned, project_id: p, subject_id: s.subject_id,
    version_id: s.version_id, artifact: 'a1.csv', expected_sha256: ref(1).bytes_sha256, expected_bytes: ref(1).bytes,
    effect_id: f1, attempt_id: out.a, executor: V, source_id: src, source_revision: drive.files.get(fileId(ref(1).locator)).revision,
    observed_sha256: ref(1).bytes_sha256, observed_bytes: ref(1).bytes, snapshot_ref: `drive:file/${snap.id}`,
    snapshot_revision: snap.revision, snapshot_sha256: ref(1).bytes_sha256, snapshot_bytes: ref(1).bytes,
    verified_at: ev.at, verify_event: ev.id, invalidated_at: null, invalidate_event: null, invalidation: null });
  assert.deepEqual([ev.action, ev.actor, ev.executor_id, ev.effect_id, ev.attempt_id], ['effect_report', V, V, f1, out.a]);
  assert.deepEqual([e.state, e.result, attemptOf(d1, out.a).outcome, attemptOf(d1, out.a).external_ref],
    ['done', null, 'succeeded', `drive:file/${snap.id}`]);
  // The second reference: its own effect, snapshot and verification.
  await attempt(w, f2);
  assert.equal(verifications(d1).length, 2);
  assert.equal(new Set(verifications(d1).map((x) => x.snapshot_ref)).size, 2);
});

test('SN2 no byte is read outside the authorized scope: another folder, another project, another kind, no source, a native file', async () => {
  const w = await snapWorld();
  const { d1, drive } = w;
  // Q, another project of the kind with its own folder; R, a project of syn_shared with its own.
  const q = await project(d1, B);
  await applied(assignS(d1, A, q, folderOf('Q'), d1.grants.owned));
  const r = await project(d1, A, K.shared);
  await applied(assignS(d1, A, r, folderOf('R'), d1.grants.shared, { kind: K.shared }));
  for (const [why, parent] of [['a valid file in no authorized folder', 'unrelatedFolder00000000000'],
    ['a file of another project\'s folder', folderId(folderOf('Q'))], ['a file of another kind\'s project', folderId(folderOf('R'))]]) {
    const s = await declare(w, 1, { parent });
    const [f] = snapshotsOf(d1, s.version_id);
    const reads = drive.downloads();
    const out = await attempt(w, f.id);
    assert.deepEqual([out.result, out.report.ok], [{ outcome: 'failed', failure: 'source_unauthorized' }, true], why);
    assert.equal(drive.downloads(), reads, `${why}: no byte read`);
    assert.deepEqual([effectOf(d1, f.id).state, effectOf(d1, f.id).result], ['failed', 'source_unauthorized'], why);
  }
  // A native document or a shortcut is never a file to hash (and never read).
  const s = await declare(w, 1, { place: false });
  drive.file(fileId(ref(1).locator), { parent: folderId(w.folder), bytes: bytesOf(1), kind: 'native' });
  const [f] = snapshotsOf(d1, s.version_id);
  const reads = drive.downloads();
  assert.deepEqual((await attempt(w, f.id)).result, { outcome: 'failed', failure: 'not_binary' });
  assert.equal(drive.downloads(), reads);
  // A file missing at its locator: source_missing, terminal, nothing read.
  const s2 = await declare(w, 1, { place: false });
  drive.files.delete(fileId(ref(1).locator));
  assert.deepEqual((await attempt(w, snapshotsOf(d1, s2.version_id)[0].id)).result, { outcome: 'failed', failure: 'source_missing' });
  assert.equal(drive.downloads(), reads);
  assert.equal(verifications(d1).length, 0);
  // The service account could read every one of those files; none was authorized. (A defective adapter that skips the
  // check reads and hashes anyway: the kernel cannot see where bytes came from, so scope is the executor's attestation.)
  const s3 = await declare(w, 1, { parent: folderId(folderOf('Q')) });
  const skipping = await attempt(w, snapshotsOf(d1, s3.version_id)[0].id, snapshotAdapter(drive, { defect: 'skip_scope' }));
  assert.equal(skipping.report.ok, true, 'LABELLED: a lying executor is trusted (COORD §4.12 trust boundary)');
});

test('SN3 a scope ended or replaced before execution, or after the executor read it, never establishes a verification', async () => {
  const w = await snapWorld();
  const { d1, V, p, src, drive } = w;
  const gA = d1.grants.owned;
  // Ended before the claim: the order names no source; the executor reports source_unauthorized and reads nothing.
  const s1 = await declare(w, 1);
  await applied(endS(d1, A, p, src, gA));
  const f1 = snapshotsOf(d1, s1.version_id)[0].id;
  const out1 = await attempt(w, f1);
  assert.equal(out1.order.source, null);
  assert.deepEqual(out1.result, { outcome: 'failed', failure: 'source_unauthorized' });
  assert.equal(drive.log.length, 0, 'no provider call at all');
  // Replaced by another folder before the claim: the file is in the old folder, so outside the new scope.
  const src2 = (await applied(assignS(d1, A, p, folderOf('P2'), gA))).source_id;
  const s2 = await declare(w, 1, { parent: folderId(w.folder) });
  const out2 = await attempt(w, snapshotsOf(d1, s2.version_id)[0].id);
  assert.deepEqual([out2.order.source.source_id, out2.result.failure], [src2, 'source_unauthorized']);
  // Replaced after the executor read its order and checked the file: its report names a source no longer live.
  w.folder = folderOf('P2');
  const s3 = await declare(w, 1);
  const f3 = snapshotsOf(d1, s3.version_id)[0].id;
  const a3 = (await applied(claimX(d1, V, f3, 0))).attempt.attempt_id;
  const order = (await orderX(d1, V, f3, a3)).external;
  const result = await snapshotAdapter(drive).execute({ ...order, effect_id: f3 });
  assert.equal(result.outcome, 'verified');
  await applied(endS(d1, A, p, src2, gA));
  await applied(assignS(d1, A, p, folderOf('P3'), gA));
  await unchanged(d1, () => snapX(d1, V, f3, a3, result.evidence), refused('source_changed'));
  // A client naming a source of its own choosing: another project's live source, or a source id that does not exist.
  const q = await project(d1, B);
  const srcQ = (await applied(assignS(d1, A, q, folderOf('Q'), gA))).source_id;
  for (const source of [srcQ, `d_${'0'.repeat(32)}`, src]) {
    await unchanged(d1, () => snapX(d1, V, f3, a3, { ...result.evidence, source_id: source }), refused('source_changed'), undefined, source);
  }
  // It reports the failure instead: terminal; the verification never existed.
  await applied(reportX(d1, V, f3, a3, 'failed', { failure: 'source_unauthorized' }));
  assert.equal(verifications(d1).length, 0);
  assert.deepEqual([effectOf(d1, f3).state, effectOf(d1, f3).result], ['failed', 'source_unauthorized']);
});

test('SN4 the bytes hashed are the bytes compared and stored: digest and size mismatches, a source changed before its read', async () => {
  const w = await snapWorld();
  const { d1, drive } = w;
  // The file's bytes differ from the declaration: digest_mismatch, terminal, nothing stored.
  const s1 = await declare(w, 1, { place: false });
  drive.file(fileId(ref(1).locator), { parent: folderId(w.folder), bytes: Buffer.from('other bytes') });
  const f1 = snapshotsOf(d1, s1.version_id)[0].id;
  assert.deepEqual((await attempt(w, f1)).result, { outcome: 'failed', failure: 'digest_mismatch' });
  assert.deepEqual([effectOf(d1, f1).state, effectOf(d1, f1).result], ['failed', 'digest_mismatch']);
  // The declared digest right but its size wrong: size_mismatch.
  const wrongSize = { ...ref(1), name: 'b.csv', bytes: ref(1).bytes + 1 };
  const s2 = await applied(subjectS(d1, B, w.p, doc({ artifacts: [wrongSize], title: 'size' })));
  drive.file(fileId(wrongSize.locator), { parent: folderId(w.folder), bytes: bytesOf(1) });
  const f2 = snapshotsOf(d1, s2.version_id)[0].id;
  assert.deepEqual((await attempt(w, f2)).result, { outcome: 'failed', failure: 'size_mismatch' });
  // The source changes between its metadata and its one download: the bytes read are hashed, and mismatch.
  const s3 = await declare(w, 1);
  drive.fault('change_before_download');
  const f3 = snapshotsOf(d1, s3.version_id)[0].id;
  assert.deepEqual((await attempt(w, f3)).result, { outcome: 'failed', failure: 'digest_mismatch' });
  assert.equal(drive.snapshots.size, 0, 'nothing stored after a mismatch');
  // Declarations are never rewritten after the bytes were seen.
  assert.deepEqual(rows(d1, 'SELECT expected_sha256, expected_bytes FROM coord_effects WHERE id IN (?1, ?2)', f1, f2)
    .map((x) => x.expected_bytes).sort(), [ref(1).bytes, ref(1).bytes + 1].sort());
  // The kernel refuses a verified report whose evidence disagrees with the declaration (report the failure code).
  const s4 = await declare(w, 1);
  const f4 = snapshotsOf(d1, s4.version_id)[0].id;
  const a4 = (await applied(claimX(d1, w.V, f4, 0))).attempt.attempt_id;
  const good = evidenceFor(d1, f4, w.src);
  for (const [why, over] of [['observed digest', { observed_sha256: '0'.repeat(64) }], ['observed size', { observed_bytes: 1 }],
    ['snapshot digest', { snapshot_sha256: '0'.repeat(64) }], ['snapshot size', { snapshot_bytes: 1 }],
    ['the snapshot is the source file', { snapshot_ref: ref(1).locator }]]) {
    await unchanged(d1, () => snapX(d1, w.V, f4, a4, { ...good, ...over }), refused('evidence_mismatch'), undefined, why);
  }
  assert.equal(verifications(d1).length, 0);
  // A success without evidence is never one: the generic report refuses it for a snapshot.
  await unchanged(d1, () => reportX(d1, w.V, f4, a4, 'succeeded', { ref: 'drive:file/x' }), refused('evidence_required'));
});

test('SN5 the stored copy is checked independently: a wrong read-back, other bytes uploaded, a write refused', async () => {
  const w = await snapWorld();
  const { d1, drive } = w;
  // The provider's read-back disagrees with the bytes hashed: snapshot_mismatch, terminal.
  const s1 = await declare(w, 1);
  drive.fault('readback_wrong');
  const f1 = snapshotsOf(d1, s1.version_id)[0].id;
  assert.deepEqual((await attempt(w, f1)).result, { outcome: 'failed', failure: 'snapshot_mismatch' });
  // Stored without its protection (no pin, no read-only restriction): the read-back finds it, snapshot_mismatch.
  const s0 = await declare(w, 1);
  drive.fault('upload_unprotected');
  assert.deepEqual((await attempt(w, snapshotsOf(d1, s0.version_id)[0].id)).result, { outcome: 'failed', failure: 'snapshot_mismatch' });
  // An adapter that uploads other bytes than it hashed: its own read-back catches it.
  const s2 = await declare(w, 1);
  const f2 = snapshotsOf(d1, s2.version_id)[0].id;
  assert.deepEqual((await attempt(w, f2, snapshotAdapter(drive, { defect: 'upload_other' }))).result,
    { outcome: 'failed', failure: 'snapshot_mismatch' });
  // A write refused: snapshot_write_failed, retryable after the backoff.
  const s3 = await declare(w, 1);
  drive.fault('upload_reject');
  const f3 = snapshotsOf(d1, s3.version_id)[0].id;
  assert.deepEqual((await attempt(w, f3)).result, { outcome: 'failed', failure: 'snapshot_write_failed' });
  assert.deepEqual([effectOf(d1, f3).state, effectOf(d1, f3).not_before], ['pending', d1.control.now + COORD.execution.backoff]);
  assert.equal(verifications(d1).length, 0);
  // LABELLED BOUNDARY, not a guarantee: an adapter that uploads other bytes, skips its read-back and attests the hashed
  // digest is recorded: the kernel cannot see Drive (the verification is the executor's attestation). An honest re-read
  // of the snapshot finds it changed, and the verification is invalidated (SN10): detected after the fact, never
  // prevented by the database.
  const s4 = await declare(w, 1);
  const f4 = snapshotsOf(d1, s4.version_id)[0].id;
  const lying = await attempt(w, f4, snapshotAdapter(drive, { defect: 'lie' }));
  assert.equal(lying.report.ok, true, 'recorded on the executor\'s word');
  const [h4] = verifications(d1, `effect_id = '${f4}'`);
  assert.ok(!drive.snapshots.get(fileId(h4.snapshot_ref)).bytes.equals(bytesOf(1)), 'its snapshot holds other bytes');
  assert.equal(snapshotAdapter(drive).check(h4), 'snapshot_changed');
  await applied(invalidateX(d1, w.V, h4.id, 'snapshot_changed'));
});

test('SN6 one snapshot, one verification, one reference: a reused snapshot, a second verification and other attempts are refused', async () => {
  const w = await snapWorld();
  const { d1, V, drive } = w;
  const s = await declare(w, 2);
  const [f1, f2] = snapshotsOf(d1, s.version_id).map((e) => e.id);
  const done1 = await attempt(w, f1);
  const a2 = (await applied(claimX(d1, V, f2, 0))).attempt.attempt_id;
  // Another reference's snapshot named as this one's: snapshot_reused.
  await unchanged(d1, () => snapX(d1, V, f2, a2, { ...evidenceFor(d1, f2, w.src), snapshot_ref: done1.result.evidence.snapshot_ref }),
    refused('snapshot_reused'));
  // A report on another attempt, on a closed one, by another executor, of another kind.
  const W = await snapshotter(d1, { name: 'other-snap' });
  const Z = await snapshotter(d1, { kind: K.shared, name: 'shared-snap' });
  await unchanged(d1, () => snapX(d1, V, f2, done1.a, evidenceFor(d1, f2, w.src)), refused('attempt_stale'));
  await unchanged(d1, () => snapX(d1, V, f1, done1.a, evidenceFor(d1, f1, w.src, { snapshot: 'drive:file/AAAAAAAAAAAAAAAAAAAAAAAAA' })),
    refused('attempt_closed'));
  await unchanged(d1, () => snapX(d1, W, f2, a2, evidenceFor(d1, f2, w.src)), refused('not_attempt_owner'));
  await unchanged(d1, () => snapX(d1, Z, f2, a2, evidenceFor(d1, f2, w.src), { kind: K.shared }), refused('effect_not_found'));
  // An executor without artifact_snapshot learns nothing of the effect, and its order is not held.
  const { xid: Y } = await executor(d1, { name: 'sync-only', types: ['projection_sync'] });
  await unchanged(d1, () => snapX(d1, Y, f2, a2, evidenceFor(d1, f2, w.src)), refused('effect_not_found'));
  assert.deepEqual((await orderX(d1, Y, f2, a2)).external, refused('attempt_not_held'));
  assert.deepEqual((await orderX(d1, W, f2, a2)).external, refused('attempt_not_held'));
  assert.deepEqual((await orderX(d1, V, f1, done1.a)).external, refused('attempt_not_held'), 'a closed attempt');
  // The honest report of f2 applies; the reference then has one current verification each.
  await applied(snapX(d1, V, f2, a2, evidenceFor(d1, f2, w.src)));
  assert.deepEqual(rows(d1, 'SELECT artifact, count(*) AS n FROM coord_artifact_verifications WHERE invalidated_at IS NULL '
    + 'GROUP BY artifact ORDER BY artifact'), [{ artifact: 'a1.csv', n: 1 }, { artifact: 'a2.csv', n: 1 }]);
  assert.ok(drive);
});

test('SN7 the kernel\'s exact verification set: defective report statements are refused before commit, the database and the post-conditions each', async () => {
  const w = await snapWorld();
  const { d1, V } = w;
  const s = await declare(w, 2);
  const [f1, f2] = snapshotsOf(d1, s.version_id).map((e) => e.id);
  const a1 = (await applied(claimX(d1, V, f1, 0))).attempt.attempt_id;
  const ev1 = evidenceFor(d1, f1, w.src);
  const INSERT = /^INSERT INTO coord_artifact_verifications /;
  // Each defective verification statement (index 2 of the 9) is refused there by a database rule, the whole store
  // unchanged (stopsAt also checks that the rewrite applied).
  const bad = (why, change, over = {}, stop = 2) => stopsAt(d1, (b) => snapX(d1, V, f1, a1, { ...ev1, ...over }, { binding: b }),
    (q) => (INSERT.test(q) ? change(q) : q), /revision|snapshot\b/.test(why) && !/taken/.test(why) ? 8 : stop, why);
  // Another reference, another expected digest, another source: the database refuses each (match, CHECK, source).
  assert.match(await bad('another reference', (q) => q.replace('f.artifact, f.expected_sha256', "'a2.csv', f.expected_sha256")),
    /coord_artifact_verifications: a verification matches|coord_artifact_verifications: id, attempt/);
  assert.match(await bad('another expected digest', (q) => q.replace('f.artifact, f.expected_sha256,',
    "f.artifact, '0' || substr(f.expected_sha256, 2),")), /a verification matches|CHECK constraint failed/);
  assert.match(await bad('another source', (q) => q.replace(/(ev\.actor, )\?\d+/, `$1'd_${'0'.repeat(32)}'`)),
    /read from the project's live source|FOREIGN KEY/);
  // Fields the database cannot know (the revisions read and written, the snapshot named): a statement recording others
  // than reported is refused by the post-condition alone (8).
  for (const [why, change] of [['another source revision', (q) => q.replace(/(@?\?\d+), (\?\d+), (\?\d+), (\?\d+), (\?\d+), (\?\d+), (\?\d+), (\?\d+), ev\.at, ev\.id/,
    "$1, 'rev-other', $3, $4, $5, $6, $7, $8, ev.at, ev.id")],
  ['another snapshot revision', (q) => q.replace(/(\?\d+), (\?\d+), (\?\d+), (\?\d+), ev\.at, ev\.id/, "$1, 'rev-other', $3, $4, ev.at, ev.id")],
  ['another snapshot', (q) => q.replace(/(\?\d+), (\?\d+), (\?\d+), (\?\d+), (\?\d+), ev\.at, ev\.id/, `$1, 'drive:file/${'Q'.repeat(24)}', $3, $4, $5, ev.at, ev.id`)]]) {
    assert.match(await bad(why, change), /pre-commit invariant/, why);
  }
  // A guard whose evidence check was removed: the database's CHECK alone refuses each evidence value unequal to the
  // declaration.
  for (const over of [{ observed_bytes: 1 }, { observed_sha256: '0'.repeat(64) }, { snapshot_sha256: '0'.repeat(64) }, { snapshot_bytes: 1 }]) {
    assert.match(await stopsAt(d1, (b) => snapX(d1, V, f1, a1, { ...ev1, ...over }, { binding: b }),
      withoutCheck(/\?\d+ = f\.expected_sha256 AND \?\d+ = f\.expected_bytes/), 2, `evidence check removed: ${Object.keys(over)}`),
    /CHECK constraint failed/);
  }
  // The second reference reported under the first's verification id is refused (one verification per attempt and event).
  const a2 = (await applied(claimX(d1, V, f2, 0))).attempt.attempt_id;
  await applied(snapX(d1, V, f1, a1, ev1));
  const h1 = verifications(d1)[0].id;
  assert.match(await stopsAt(d1, (b) => snapX(d1, V, f2, a2, evidenceFor(d1, f2, w.src), { binding: b }),
    (q) => q.replace(/^(INSERT INTO coord_artifact_verifications .*? SELECT )ev\.verification_id/, `$1'${h1}'`), 2,
    'a taken verification id'), /id, attempt, event or snapshot taken|a verification matches the report/); // two rules, either first
});

test('SN8 an unknown outcome is observed first: a lost write is found, blocked as partial and completed by a fresh attempt that reuses it; a duplicate is never accepted', async () => {
  const w = await snapWorld();
  const { d1, V, drive } = w;
  const ad = snapshotAdapter(drive);
  // The write applied, its answer lost: unknown, never retried blindly (unknown is not claimable).
  const s = await declare(w, 1);
  const [f] = snapshotsOf(d1, s.version_id).map((e) => e.id);
  drive.fault('upload_lost');
  const first = await attempt(w, f);
  assert.deepEqual([first.result.outcome, effectOf(d1, f).state], ['unknown', 'unknown']);
  await unchanged(d1, () => claimX(d1, V, f, 1), refused('state_changed'));
  // Found present without its evidence: never done; recorded as conflict (partial), blocked for a steward.
  await unchanged(d1, () => observeX(d1, V, f, first.a, 'unknown', 'present', { ref: ad.observe(f).ref }), refused('observation_unsupported'));
  const seen = ad.observe(f);
  assert.deepEqual(seen.result, 'conflict');
  await applied(observeX(d1, V, f, first.a, 'unknown', 'conflict', { ref: seen.ref, detail: 'partial' }));
  assert.deepEqual([effectOf(d1, f).state, effectOf(d1, f).result], ['blocked', 'conflict']);
  // The steward requeues; a fresh attempt checks the scope, reads and hashes the source again, and reuses the tagged
  // snapshot because it reads back as those bytes: one upload in all.
  await applied(requeueE(d1, A, f, 1));
  const uploads = () => drive.log.filter(([op]) => op === 'upload').length;
  assert.equal(uploads(), 1);
  const second = await attempt(w, f);
  assert.equal(second.report.ok, true);
  assert.equal(uploads(), 1, 'no second write');
  assert.equal(drive.list(f).length, 1);
  assert.equal(verifications(d1)[0].snapshot_ref, seen.ref);
  // The write never applied (no answer): absent, retried after the backoff.
  const s2 = await declare(w, 1);
  const [g] = snapshotsOf(d1, s2.version_id).map((e) => e.id);
  drive.fault('upload_timeout');
  const g1 = await attempt(w, g);
  assert.deepEqual(ad.observe(g), { result: 'absent' });
  await applied(observeX(d1, V, g, g1.a, 'unknown', 'absent'));
  assert.equal(effectOf(d1, g).state, 'pending');
  d1.control.now += COORD.execution.backoff;
  assert.equal((await attempt(w, g)).report.ok, true);
  // Two copies written: duplicate, blocked; never reused (the adapter refuses to choose), never verified.
  const s3 = await declare(w, 1);
  const [k] = snapshotsOf(d1, s3.version_id).map((e) => e.id);
  drive.fault('upload_twice').fault('upload_lost');
  const k1 = await attempt(w, k);
  const dup = ad.observe(k);
  assert.equal(dup.result, 'duplicate');
  await applied(observeX(d1, V, k, k1.a, 'unknown', 'duplicate', { ref: dup.ref }));
  await applied(requeueE(d1, A, k, 1));
  assert.deepEqual((await attempt(w, k)).result, { outcome: 'unknown' });
  assert.equal(verifications(d1, `effect_id = '${k}'`).length, 0);
  // An expired lease is never execution authority: the executor's check before any call stops it.
  const s4 = await declare(w, 1);
  const [m] = snapshotsOf(d1, s4.version_id).map((e) => e.id);
  const { request } = await claimFor(d1, V, m, 0);
  d1.control.now += COORD.execution.lease;
  const calls = drive.log.length;
  assert.deepEqual(await authority(d1, V, request), { ok: false, why: 'lease_ended' });
  assert.equal(drive.log.length, calls, 'no provider call');
});

test('SN9 applicability: a snapshot of a superseded or decided version, or of a reference already verified, is cancelled at its claim; a stale effect never replaces a current verification', async () => {
  const w = await snapWorld();
  const { d1, V } = w;
  const s = await declare(w, 1);
  const [f] = snapshotsOf(d1, s.version_id).map((e) => e.id);
  await applied(versionS(d1, B, w.p, s.subject_id, s.version_id, withRefs(1, { title: 'next' })));
  const out = await applied(claimX(d1, V, f, 0));
  assert.deepEqual([out.state, effectOf(d1, f).state, effectOf(d1, f).result], ['cancelled', 'cancelled', 'inapplicable']);
  // LABELLED store with 0010's per-reference rules dropped: a second live effect of a reference already verified.
  const t = await declare(w, 1);
  const [g] = snapshotsOf(d1, t.version_id).map((e) => e.id);
  await attempt(w, g);
  d1.raw.exec('DROP TRIGGER coord_effects_snapshot_fresh; DROP INDEX coord_effects_snapshot_live');
  assert.equal(effectOf(d1, g).state, 'done');
  // A stale effect of the verified reference, from a LABELLED raw artifact_verify event (a 0010 producer) of its own.
  const staleFrom = (c) => {
    const e = { id: `e_${c.repeat(32)}`, key: nonce() + nonce(), fingerprint: nonce() + nonce(), attempt: crypto.randomUUID(),
      at: d1.control.now, actor: B, action: 'artifact_verify', kind: K.owned, project_id: w.p, version_id: t.version_id };
    d1.raw.prepare(`INSERT INTO coord_events (${Object.keys(e).join(', ')}) VALUES (${Object.keys(e).map((_, i) => `?${i + 1}`).join(', ')})`)
      .run(...Object.values(e));
    const f = `f_${c.repeat(32)}`;
    d1.raw.prepare('INSERT INTO coord_effects (id, type, kind, project_id, subject_id, version_id, artifact, locator, expected_sha256, '
      + 'expected_bytes, media_type, created_at, create_event, state, attempts, not_before, updated_at, last_event) SELECT ?1, type, kind, '
      + 'project_id, subject_id, version_id, artifact, locator, expected_sha256, expected_bytes, media_type, ?3, ?4, '
      + "'pending', 0, ?3, ?3, ?4 FROM coord_effects WHERE id = ?2").run(f, g, e.at, e.id);
    return f;
  };
  // Its claim is cancelled as inapplicable (the reference has a current verification), starting no attempt.
  const stale = staleFrom('e');
  const c = await applied(claimX(d1, V, stale, 0));
  assert.deepEqual([c.state, effectOf(d1, stale).result, count(d1, 'coord_effect_attempts', `effect_id = '${stale}'`)],
    ['cancelled', 'inapplicable', 0]);
  // With the claim's applicability forced true (its attempt started), the claim's post-condition alone refuses it: the
  // database does not know applicability.
  const stale2 = staleFrom('d');
  // (008F.4 moved the condition to coord-effects.js APPLICABLE: matched by its own text.)
  const FORCED = new RegExp(`CASE WHEN ${APPLICABLE.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')} THEN (\\?\\d+) END`);
  assert.match(await stopsAt(d1, (b) => claimX(d1, V, stale2, 0, { binding: b }), (q) => q.replace(FORCED, '($1)'), 6,
    'an attempt for a verified reference'), /coord_assert: a pre-commit invariant failed/);
  assert.equal(verifications(d1, "invalidated_at IS NULL AND artifact = 'a1.csv'").length, 1);
});

test('SN10 integrity loss: a snapshot changed, missing, moved, unprotected or unreadable invalidates its verification once; a transient failure records nothing; a changed source records nothing', async () => {
  const w = await snapWorld();
  const { d1, V, drive } = w;
  const ad = snapshotAdapter(drive);
  const cases = [['snapshot_changed', (id) => drive.alterSnapshot(id, Buffer.from('tampered'))], ['snapshot_missing', (id) => drive.removeSnapshot(id)],
    ['revision_moved', (id) => drive.reviseSnapshot(id)], ['protection_lost', (id) => drive.unprotect(id)],
    ['integrity_unverifiable', (id) => drive.deny(id)]];
  for (const [reason, harm] of cases) {
    const s = await declare(w, 1);
    const [f] = snapshotsOf(d1, s.version_id).map((e) => e.id);
    await attempt(w, f);
    const [h] = verifications(d1, `effect_id = '${f}'`);
    // The source changing after the snapshot is no loss: the snapshot is the material.
    drive.change(fileId(ref(1).locator), Buffer.from('a new revision of the source'));
    assert.equal(ad.check(h), null, `${reason}: the source changed`);
    // A transient read failure is no finding.
    drive.fault('readback_error');
    assert.equal(ad.check(h), null, `${reason}: transient`);
    drive.change(fileId(ref(1).locator), bytesOf(1));
    harm(fileId(h.snapshot_ref));
    assert.equal(ad.check(h), reason);
    const t = sized(d1);
    const out = await applied(invalidateX(d1, V, h.id, reason, { binding: t }));
    assert.equal(t.seen.count, 11, reason); // (008F.4) with the publication ending's statements, writing nothing here
    assert.deepEqual(out, { ok: true, replay: false, kind: K.owned, verification_id: h.id, reason, publication_id: null });
    const after = verifications(d1, `id = '${h.id}'`)[0];
    const ev = get(d1, 'SELECT * FROM coord_events WHERE id = ?1', after.invalidate_event);
    assert.deepEqual([ev.action, ev.actor, ev.executor_id, ev.effect_id, ev.attempt_id, ev.verification_id],
      ['effect_observe', V, V, f, null, h.id], reason);
    assert.deepEqual({ ...after, invalidated_at: undefined, invalidate_event: undefined, invalidation: undefined },
      { ...h, invalidated_at: undefined, invalidate_event: undefined, invalidation: undefined }, `${reason}: the evidence unchanged`);
    assert.deepEqual([after.invalidated_at, after.invalidation], [ev.at, reason]);
    // Once: the first finding stands; the effect stays done.
    await unchanged(d1, () => invalidateX(d1, V, h.id, 'snapshot_missing'), refused('verification_invalidated'));
    assert.equal(effectOf(d1, f).state, 'done');
  }
  // Scope of the invalidation: only an executor of the kind holding artifact_snapshot; never a research identity.
  const s = await declare(w, 1);
  const [f] = snapshotsOf(d1, s.version_id).map((e) => e.id);
  await attempt(w, f);
  const [h] = verifications(d1, `effect_id = '${f}'`);
  const { xid: Y } = await executor(d1, { name: 'sync-only', types: ['projection_sync'] });
  const Z = await snapshotter(d1, { kind: K.shared, name: 'shared-snap' });
  await unchanged(d1, () => invalidateX(d1, Y, h.id, 'snapshot_missing'), refused('verification_not_found'));
  await unchanged(d1, () => invalidateX(d1, Z, h.id, 'snapshot_missing', { kind: K.shared }), refused('verification_not_found'));
  for (const reason of ['tampered', 'present', '', null]) {
    await unchanged(d1, () => invalidateX(d1, V, h.id, reason), refused('bad_request'), 0, String(reason));
  }
  // A new effect for the reference (the retry path), a new snapshot, a new verification: the old one stays history.
  await applied(invalidateX(d1, V, h.id, 'snapshot_missing'));
  await applied(verifyR(d1, B, w.p, s.version_id));
  const [g] = snapshotsOf(d1, s.version_id).filter((e) => e.state === 'pending').map((e) => e.id);
  await attempt(w, g);
  const hs = verifications(d1, `version_id = '${s.version_id}'`);
  assert.equal(hs.length, 2);
  assert.deepEqual(hs.map((x) => x.invalidated_at === null).sort(), [false, true]);
  assert.notEqual(hs[0].snapshot_ref, hs[1].snapshot_ref);
});

test('SN11 replays, lost answers and statement counts: report 9, invalidation 11, each undone whole at every statement', async () => {
  const w = await snapWorld();
  const { d1, V } = w;
  const s = await declare(w, 1);
  const [f] = snapshotsOf(d1, s.version_id).map((e) => e.id);
  const a = (await applied(claimX(d1, V, f, 0))).attempt.attempt_id;
  const ev = evidenceFor(d1, f, w.src);
  for (let at = 1; at < 9; at += 1) {
    d1.control.between = (i) => { if (i === at) throw new Error('fail'); };
    try { await unchanged(d1, () => snapX(d1, V, f, a, ev), UNKNOWN, undefined, `report at ${at}`); } finally { d1.control.between = null; }
  }
  const n = nonce();
  const t = sized(d1);
  const lost = await snapX(d1, V, f, a, ev, { n, binding: { prepare: t.prepare, batch: async (l) => { await t.batch(l); throw new Error('lost'); } } });
  assert.deepEqual([lost.external, t.seen.count], [UNKNOWN, 9]);
  const h = verifications(d1)[0].id;
  const before = d1.dump();
  const replay = await snapX(d1, V, f, a, ev, { n });
  assert.deepEqual(replay.external, { ok: true, replay: true, kind: K.owned, effect_id: f, attempt_id: a, verification_id: h });
  assert.equal(d1.dump(), before);
  await unchanged(d1, () => snapX(d1, V, f, a, { ...ev, source_revision: 'other' }, { n }), refused('request_reused'));
  // The invalidation: 11 statements since 008F.4 (the generation, the publication's end and the outbox, writing nothing
  // here, before the verification), undone whole at each; its replay writes nothing.
  for (let at = 1; at < 11; at += 1) {
    d1.control.between = (i) => { if (i === at) throw new Error('fail'); };
    try { await unchanged(d1, () => invalidateX(d1, V, h, 'snapshot_missing'), UNKNOWN, undefined, `invalidation at ${at}`); }
    finally { d1.control.between = null; }
  }
  // The reason recorded is the one reported: a statement writing another is refused by the post-condition alone (10).
  assert.match(await stopsAt(d1, (b) => invalidateX(d1, V, h, 'snapshot_missing', { binding: b }),
    (q) => q.replace(/invalidation = \?\d+ FROM/, "invalidation = 'protection_lost' FROM"), 10, 'another reason'), /pre-commit invariant/);
  const m = nonce();
  await applied(invalidateX(d1, V, h, 'snapshot_missing', { n: m }));
  const after = d1.dump();
  assert.equal((await invalidateX(d1, V, h, 'snapshot_missing', { n: m })).external.replay, true);
  assert.equal(d1.dump(), after);
  // Strict fields: a report's every other form, refused whole before the store.
  for (const over of [{ observed_bytes: -1 }, { observed_bytes: 1.5 }, { observed_sha256: 'AB'.repeat(32) }, { snapshot_ref: 'https://x/y' },
    { snapshot_ref: `drive:folder/${'a'.repeat(20)}` }, { source_revision: 'a b' }, { source_revision: '' }, { snapshot_revision: 'x'.repeat(129) },
    { source_id: `p_${'0'.repeat(32)}` }, { verified: true }]) {
    await unchanged(d1, () => snapX(d1, V, f, a, { ...ev, ...over }), refused('bad_request'), 0, JSON.stringify(over));
  }
});

test('SN12 the effect lifecycle of a snapshot: done only through its verification, never present by observation; a failed reference retried only by a new effect', async () => {
  const w = await snapWorld();
  const { d1, V, drive } = w;
  const s = await declare(w, 1, { place: false });
  drive.file(fileId(ref(1).locator), { parent: folderId(w.folder), bytes: Buffer.from('wrong') });
  const [f] = snapshotsOf(d1, s.version_id).map((e) => e.id);
  await attempt(w, f);
  assert.deepEqual([effectOf(d1, f).state, effectOf(d1, f).result], ['failed', 'digest_mismatch']);
  // The author fixes the file (same id, the declared bytes) and asks again: a new effect for the reference, verified.
  drive.change(fileId(ref(1).locator), bytesOf(1));
  await applied(verifyR(d1, B, w.p, s.version_id));
  const g = snapshotsOf(d1, s.version_id).find((e) => e.state === 'pending').id;
  assert.notEqual(g, f);
  assert.equal((await attempt(w, g)).report.ok, true);
  // Nothing left to ask: no_change.
  await unchanged(d1, () => verifyR(d1, B, w.p, s.version_id), refused('no_change'));
  // A blocked effect cancelled by the steward, then a new request.
  const t = await declare(w, 1);
  const [k] = snapshotsOf(d1, t.version_id).map((e) => e.id);
  drive.fault('upload_lost');
  const k1 = await attempt(w, k);
  await applied(observeX(d1, V, k, k1.a, 'unknown', 'conflict', { ref: snapshotAdapter(drive).observe(k).ref, detail: 'partial' }));
  await unchanged(d1, () => verifyR(d1, B, w.p, t.version_id), refused('no_change'), undefined, 'a blocked effect is live');
  await applied(cancelE(d1, A, k, 'blocked', 1));
  await applied(verifyR(d1, B, w.p, t.version_id));
  assert.equal(snapshotsOf(d1, t.version_id).filter((e) => e.state === 'pending').length, 1);
  assert.ok(S);
});

// 008F.3 final review (2026-12-17): the source access boundary (SN13), the exact verification record (SN14), temporary
// uncertainty and permanent invalidation (SN15). SN3 already shows a source ended or replaced before the claim.
test('SN13 the source access boundary: the kernel asked again before the read, the file checked again after it; a move, an end or a replacement mid-execution; substituted sources; orders nobody else holds', async () => {
  const w = await snapWorld();
  const { d1, V, p, drive } = w;
  const gA = d1.grants.owned;
  const uploads = () => drive.log.filter(([op]) => op === 'upload').length;
  const lastRead = (d = drive) => d.log.filter(([op]) => op === 'download').at(-1)?.[2];
  const none = (f) => verifications(d1, `effect_id = '${f}'`).length === 0;
  const one = async (wx = w) => snapshotsOf(d1, (await declare(wx, 1)).version_id)[0].id;
  const UNAUTHORIZED = { outcome: 'failed', failure: 'source_unauthorized' };
  // Authorized metadata, one read inside the folder, the metadata again: verified.
  const f1 = await one();
  assert.equal((await attempt(w, f1)).report.ok, true);
  assert.deepEqual(drive.log.slice(0, 3).map(([op, , from]) => [op, from ?? null]),
    [['meta', null], ['download', folderId(w.folder)], ['meta', null]]);
  // Moved out of the folder between the metadata check and the read: the bytes read are discarded (never hashed into
  // evidence, never stored): source_unauthorized, terminal. LABELLED BOUNDARY: with a broadly readable service account the
  // read itself happened, outside the scope; the relay cannot prevent a provider read it does not perform.
  const f2 = await one();
  drive.fault('move_before_download');
  const [reads, ups] = [drive.downloads(), uploads()];
  assert.deepEqual((await attempt(w, f2)).result, UNAUTHORIZED);
  assert.deepEqual([drive.downloads(), uploads(), lastRead()], [reads + 1, ups, drive.elsewhere]);
  assert.deepEqual([effectOf(d1, f2).state, effectOf(d1, f2).result, none(f2)], ['failed', 'source_unauthorized', true]);
  // Moved out for the read only and back before the second check: neither check sees it, and the verification is
  // recorded on the executor's word. LABELLED BOUNDARY: repeated metadata checks narrow the race; they never close it.
  const f3 = await one();
  drive.fault('move_out_and_back');
  assert.equal((await attempt(w, f3)).report.ok, true, 'recorded although read from outside the scope');
  assert.equal(lastRead(), drive.elsewhere);
  // Least privilege at the provider (a production requirement, P8): an account that reads only the authorized folder is
  // refused both reads by the provider itself, before any byte is returned.
  const strict = { ...w, drive: new FakeDrive({ readable: [folderId(w.folder)] }) };
  for (const fault of ['move_before_download', 'move_out_and_back']) {
    const f = await one(strict);
    strict.drive.fault(fault);
    assert.deepEqual((await attempt(strict, f)).result, UNAUTHORIZED, fault);
    assert.equal(strict.drive.downloads(), 0, `${fault}: no byte returned`);
    assert.ok(none(f), fault);
  }
  // The source ended while the execution is underway, after the metadata check and before the read: the kernel, asked
  // again, names no source, and the adapter stops before any byte is read.
  const f4 = await one();
  const before4 = drive.downloads();
  const ended = await attempt(w, f4, undefined, { before: () => applied(endS(d1, A, p, w.src, gA)) });
  assert.deepEqual([ended.result, drive.downloads()], [UNAUTHORIZED, before4]);
  // Replaced at that moment: the kernel names another source, and the adapter stops alike.
  const srcB = (await applied(assignS(d1, A, p, folderOf('PB'), gA))).source_id;
  w.folder = folderOf('PB');
  const f5 = await one();
  const replaced = await attempt(w, f5, undefined, { before: async () => {
    await applied(endS(d1, A, p, srcB, gA));
    await applied(assignS(d1, A, p, folderOf('PC'), gA));
  } });
  assert.deepEqual([replaced.result, drive.downloads()], [UNAUTHORIZED, before4]);
  // Ended after the read, before the report: the kernel refuses the verification (source_changed), and the executor
  // reports the failure instead.
  w.folder = folderOf('PC');
  const srcC = liveSource(d1, p);
  const f6 = await one();
  const a6 = (await applied(claimX(d1, V, f6, 0))).attempt.attempt_id;
  const r6 = await snapshotAdapter(drive).execute({ ...(await orderX(d1, V, f6, a6)).external, effect_id: f6 });
  assert.equal(r6.outcome, 'verified');
  await applied(endS(d1, A, p, srcC, gA));
  await unchanged(d1, () => snapX(d1, V, f6, a6, r6.evidence), refused('source_changed'));
  await applied(reportX(d1, V, f6, a6, 'failed', { failure: 'source_unauthorized' }));
  assert.ok(none(f6));
  // Substituted sources in a report: another project's live source, another kind's project's live source, the project's
  // own ended source. The guard refuses each (source_changed); with its check removed, the database alone.
  const srcD = (await applied(assignS(d1, A, p, folderOf('PD'), gA))).source_id;
  w.folder = folderOf('PD');
  const q = await project(d1, B);
  const srcQ = (await applied(assignS(d1, A, q, folderOf('Q'), gA))).source_id;
  const r = await project(d1, A, K.shared);
  const srcR = (await applied(assignS(d1, A, r, folderOf('R'), d1.grants.shared, { kind: K.shared }))).source_id;
  const f7 = await one();
  const a7 = (await applied(claimX(d1, V, f7, 0))).attempt.attempt_id;
  const good = evidenceFor(d1, f7, srcD);
  const SOURCE_CHECK = /^\(EXISTS \(SELECT 1 FROM coord_artifact_sources AS s WHERE s\.id = \?\d+ AND s\.project_id = f\.project_id/;
  for (const [why, source] of [['another project\'s live source', srcQ], ['another kind\'s live source', srcR],
    ['the project\'s ended source', srcC]]) {
    await unchanged(d1, () => snapX(d1, V, f7, a7, { ...good, source_id: source }), refused('source_changed'), undefined, why);
    assert.match(await stopsAt(d1, (b) => snapX(d1, V, f7, a7, { ...good, source_id: source }, { binding: b }),
      withoutCheck(SOURCE_CHECK), 2, `${why}, the guard's check removed`), /read from the project's live source/, why);
  }
  await applied(snapX(d1, V, f7, a7, good));
  // Orders nobody else holds: another executor of the kind, another kind's executor, the caller's own attempt once
  // replaced, and its attempt after the lease lapsed; an executor asking again before its read then stops.
  const W = await snapshotter(d1, { name: 'other-snap' });
  const Z = await snapshotter(d1, { kind: K.shared, name: 'shared-snap' });
  const f8 = await one();
  const a8 = (await applied(claimX(d1, V, f8, 0))).attempt.attempt_id;
  assert.deepEqual((await orderX(d1, W, f8, a8)).external, refused('attempt_not_held'), 'another executor');
  assert.deepEqual((await orderX(d1, Z, f8, a8, { kind: K.shared })).external, refused('attempt_not_held'), 'another kind');
  await applied(reportX(d1, V, f8, a8, 'failed', { failure: 'rate_limited' }));
  d1.control.now += COORD.execution.backoff;
  const a8b = (await applied(claimX(d1, V, f8, 1))).attempt.attempt_id;
  assert.deepEqual((await orderX(d1, V, f8, a8)).external, refused('attempt_not_held'), 'a replaced attempt');
  assert.equal((await orderX(d1, V, f8, a8b)).external.source.source_id, srcD);
  const before9 = drive.downloads();
  const f9 = await one();
  const lapsed = await attempt(w, f9, undefined, { before: () => { d1.control.now += COORD.execution.lease; } });
  assert.deepEqual([lapsed.result, drive.downloads()], [UNAUTHORIZED, before9], 'a lapsed lease');
  assert.deepEqual((await orderX(d1, V, f9, lapsed.a)).external, refused('attempt_not_held'));
});

test('SN14 a verification records exactly the intended evidence: every substituted id, source, revision, attempt, effect, event, declaration or value is refused before commit, the store unchanged', async () => {
  const w = await snapWorld();
  const { d1, V, p } = w;
  const gA = d1.grants.owned;
  const s = await declare(w, 3);
  const [f1, f2, f3] = snapshotsOf(d1, s.version_id).map((e) => e.id);
  // f3 verified honestly: an existing verification, its snapshot and its report event.
  await attempt(w, f3);
  const [h3] = verifications(d1, `effect_id = '${f3}'`);
  // f1: a first attempt that failed (retryable), so a closed attempt of the same effect, then its current open attempt;
  // f2's own open attempt. The project's first source ended and replaced; another project's live source.
  const a0 = (await applied(claimX(d1, V, f1, 0))).attempt.attempt_id;
  await applied(reportX(d1, V, f1, a0, 'failed', { failure: 'rate_limited' }));
  d1.control.now += COORD.execution.backoff;
  const a1 = (await applied(claimX(d1, V, f1, 1))).attempt.attempt_id;
  const a2 = (await applied(claimX(d1, V, f2, 0))).attempt.attempt_id;
  const claim1 = get(d1, "SELECT id FROM coord_events WHERE action = 'effect_claim' AND attempt_id = ?1", a1).id;
  await applied(endS(d1, A, p, w.src, gA));
  const src2 = (await applied(assignS(d1, A, p, folderOf('P2'), gA))).source_id;
  const q = await project(d1, B);
  const srcQ = (await applied(assignS(d1, A, q, folderOf('Q'), gA))).source_id;
  const ev1 = evidenceFor(d1, f1, src2);
  // The batch: guard 0, diagnosis 1, verification 2/3, attempt 4/5, effect 6/7, post-conditions 8.
  const [INSERT, ATTEMPT, EFFECT] = [/^INSERT INTO coord_artifact_verifications /, /^UPDATE coord_effect_attempts /, /^UPDATE coord_effects /];
  const only = (re, change) => (q2) => (re.test(q2) ? change(q2) : q2);
  // The eight reported values, in the INSERT's order, each bound once.
  const EVIDENCE = /ev\.actor, (\?\d+), (\?\d+), (\?\d+), (\?\d+), (\?\d+), (\?\d+), (\?\d+), (\?\d+), ev\.at, ev\.id/;
  const NAMES = ['source_id', 'source_revision', 'observed_sha256', 'observed_bytes', 'snapshot_ref', 'snapshot_revision',
    'snapshot_sha256', 'snapshot_bytes'];
  const writing = (map) => (q2) => q2.replace(EVIDENCE, (...m) => {
    const ps = m.slice(1, 9);
    return `ev.actor, ${NAMES.map((n, i) => (typeof map === 'function' ? map(n, i, ps) : map[n] ?? ps[i])).join(', ')}, ev.at, ev.id`;
  });
  const swapped = writing((n, i, ps) => (n === 'source_revision' ? ps[5] : n === 'snapshot_revision' ? ps[1] : ps[i]));
  const any = (...res) => new RegExp(res.map((r) => r.source).join('|'));
  const MATCH = /a verification matches the report of its open snapshot attempt/;
  const TAKEN = /id, attempt, event or snapshot taken/;
  const SOURCE = /read from the project's live source/;
  const CHECK = /CHECK constraint failed/;
  const POST = /coord_assert: a pre-commit invariant failed/;
  const Z64 = `'${'0'.repeat(64)}'`;
  const OTHER_FILE = `'drive:file/${'Q'.repeat(24)}'`;
  const cases = [
    // [why, the statement, its change, where it stops, what refuses it]
    ['a substituted verification id (unused)', INSERT, (x) => x.replace('SELECT ev.verification_id,', `SELECT '${newId('h')}',`), 2, MATCH],
    ['another verification\'s id', INSERT, (x) => x.replace('SELECT ev.verification_id,', `SELECT '${h3.id}',`), 2,
      any(TAKEN, MATCH, /UNIQUE/)],
    ['a substituted snapshot (an unused file)', INSERT, writing({ snapshot_ref: OTHER_FILE }), 8, POST],
    ['another verification\'s snapshot', INSERT, writing({ snapshot_ref: `'${h3.snapshot_ref}'` }), 2, any(TAKEN, /UNIQUE/)],
    ['the source file itself as the snapshot', INSERT, writing({ snapshot_ref: `'${ref(1).locator}'` }), 2, MATCH],
    ['the project\'s ended source', INSERT, writing({ source_id: `'${w.src}'` }), 2, SOURCE],
    ['another project\'s live source', INSERT, writing({ source_id: `'${srcQ}'` }), 2, SOURCE],
    ['another source revision', INSERT, writing({ source_revision: "'rev-other'" }), 8, POST],
    ['another snapshot revision', INSERT, writing({ snapshot_revision: "'rev-other'" }), 8, POST],
    ['the two revisions swapped (same count, each valid)', INSERT, swapped, 8, POST],
    ['another observed digest', INSERT, writing({ observed_sha256: Z64 }), 2, CHECK],
    ['another observed size', INSERT, writing({ observed_bytes: '1' }), 2, CHECK],
    ['another read-back digest', INSERT, writing({ snapshot_sha256: Z64 }), 2, CHECK],
    ['another read-back size', INSERT, writing({ snapshot_bytes: '1' }), 2, CHECK],
    ['a closed attempt of the same effect', INSERT, (x) => x.replace('ev.effect_id, ev.attempt_id,', `ev.effect_id, '${a0}',`), 2, MATCH],
    ['another effect\'s open attempt', INSERT, (x) => x.replace('ev.effect_id, ev.attempt_id,', `ev.effect_id, '${a2}',`), 2, MATCH],
    ['another effect\'s whole evidence (same count, every value valid)', INSERT, (x) => x
      .replace('ev.effect_id, ev.attempt_id,', `'${f2}', '${a2}',`).replace('AND f.id = ev.effect_id', `AND f.id = '${f2}'`), 2, MATCH],
    ['another reference\'s declaration under this effect', INSERT, (x) => x.replace('AND f.id = ev.effect_id', `AND f.id = '${f2}'`), 2,
      any(MATCH, CHECK)],
    ['another declared size', INSERT, (x) => x.replace('f.expected_bytes, ev.effect_id', 'f.expected_bytes + 1, ev.effect_id'), 2,
      any(MATCH, CHECK)],
    ['another reporting event: the attempt\'s claim', INSERT, (x) => x.replace('ev.at, ev.id FROM', `ev.at, '${claim1}' FROM`), 2,
      any(MATCH, /FOREIGN KEY/)],
    ['another reporting event: another verification\'s report', INSERT, (x) => x.replace('ev.at, ev.id FROM', `ev.at, '${h3.verify_event}' FROM`),
      2, any(TAKEN, MATCH, /UNIQUE/)],
    ['the attempt closed under another event', ATTEMPT, (x) => x.replace('close_event = ev.id', `close_event = '${claim1}'`), 4,
      /coord_effect_attempts: /],
    ['another attempt closed succeeded', ATTEMPT, (x) => x.replace('coord_effect_attempts.id = ev.attempt_id', `coord_effect_attempts.id = '${a2}'`),
      4, /coord_effect_attempts: /],
    ['another snapshot as the attempt\'s reference', ATTEMPT, (x) => x.replace(/external_ref = \?\d+/, `external_ref = ${OTHER_FILE}`), 8, POST],
    ['the effect made done under another event', EFFECT, (x) => x.replace('last_event = ev.id', `last_event = '${claim1}'`), 6, /coord_effects: /],
    ['another effect made done', EFFECT, (x) => x.replace('coord_effects.id = ev.effect_id', `coord_effects.id = '${f2}'`), 6, /coord_effects: /],
  ];
  for (const [why, re, change, stop, refusing] of cases) {
    assert.match(await stopsAt(d1, (b) => snapX(d1, V, f1, a1, ev1, { binding: b }), only(re, change), stop, why), refusing, why);
  }
  // The honest report then records exactly the intended row; f2's attempt and h3 are as they were.
  const out = await applied(snapX(d1, V, f1, a1, ev1));
  const ev = get(d1, 'SELECT * FROM coord_events WHERE verification_id = ?1 AND action = \'effect_report\'', out.verification_id);
  assert.deepEqual(verifications(d1, `id = '${out.verification_id}'`)[0], { id: out.verification_id, kind: K.owned, project_id: p,
    subject_id: s.subject_id, version_id: s.version_id, artifact: 'a1.csv', expected_sha256: ref(1).bytes_sha256,
    expected_bytes: ref(1).bytes, effect_id: f1, attempt_id: a1, executor: V, ...ev1, verified_at: ev.at, verify_event: ev.id,
    invalidated_at: null, invalidate_event: null, invalidation: null });
  assert.deepEqual([attemptOf(d1, a2).outcome, effectOf(d1, f2).state], [null, 'claimed']);
  assert.deepEqual(verifications(d1, `id = '${h3.id}'`)[0], h3);
});

test('SN15 temporary uncertainty records nothing; a definitive finding invalidates exactly its verification, once; a stale or replayed invalidation never reaches a replacement', async () => {
  const w = await snapWorld();
  const { d1, V, p, drive } = w;
  const ad = snapshotAdapter(drive);
  const s = await declare(w, 2);
  const [f1, f2] = snapshotsOf(d1, s.version_id).map((e) => e.id);
  await attempt(w, f1);
  await attempt(w, f2);
  const [h1] = verifications(d1, `effect_id = '${f1}'`);
  const [h2] = verifications(d1, `effect_id = '${f2}'`);
  // Transient failures (a timeout, an outage, a rate limit), however many in a row, establish nothing: no finding, no
  // record, the verification current; once readable again it is intact.
  const quiet = d1.dump();
  for (let i = 0; i < 5; i += 1) {
    drive.fault('readback_error');
    assert.equal(ad.check(h1), null, `transient ${i}`);
  }
  assert.equal(d1.dump(), quiet);
  assert.equal(ad.check(h1), null, 'intact');
  // Definitive findings, each invalidating its own verification (SN10 has the others): the provider no longer reports
  // a digest for the snapshot (integrity cannot be established), and the snapshot removed.
  drive.stripDigest(fileId(h2.snapshot_ref));
  assert.equal(ad.check(h2), 'integrity_unverifiable');
  await applied(invalidateX(d1, V, h2.id, 'integrity_unverifiable'));
  drive.removeSnapshot(fileId(h1.snapshot_ref));
  assert.equal(ad.check(h1), 'snapshot_missing');
  // Two executors find h1's loss. The first records it, its answer lost (committed).
  const W = await snapshotter(d1, { name: 'second-snap' });
  const n1 = nonce();
  const lost = await invalidateX(d1, V, h1.id, 'snapshot_missing', { n: n1,
    binding: { prepare: (q) => d1.prepare(q), batch: async (l) => { await d1.batch(l); throw new Error('lost'); } } });
  assert.deepEqual(lost.external, UNKNOWN);
  assert.equal(verifications(d1, `id = '${h1.id}'`)[0].invalidation, 'snapshot_missing');
  // The reference is verified again: a new effect, a new snapshot, a new verification (the replacement).
  await applied(verifyR(d1, B, p, s.version_id));
  const g = snapshotsOf(d1, s.version_id).find((e) => e.state === 'pending' && e.artifact === 'a1.csv').id;
  await attempt(w, g);
  const [r1] = verifications(d1, `effect_id = '${g}'`);
  assert.equal(r1.invalidated_at, null);
  const settled = d1.dump();
  // The first executor's identical request again: answered from its event, writing nothing; the replacement untouched.
  const replay = await invalidateX(d1, V, h1.id, 'snapshot_missing', { n: n1 });
  assert.deepEqual(replay.external, { ok: true, replay: true, kind: K.owned, verification_id: h1.id, reason: 'snapshot_missing',
    publication_id: null });
  assert.equal(d1.dump(), settled);
  // The second executor's request, made before the replacement and sent after it, names h1: refused (the first finding
  // stands), whatever reason it gives; the replacement untouched.
  for (const reason of ['snapshot_missing', 'integrity_unverifiable']) {
    await unchanged(d1, () => invalidateX(d1, W, h1.id, reason), refused('verification_invalidated'), undefined, reason);
  }
  // A defective invalidation statement aimed at the replacement while naming another current verification: the database
  // refuses it (the event names the verification it invalidates), the store unchanged.
  const s2 = await declare(w, 1);
  const [k] = snapshotsOf(d1, s2.version_id).map((e) => e.id);
  await attempt(w, k);
  const [hk] = verifications(d1, `effect_id = '${k}'`);
  assert.match(await stopsAt(d1, (b) => invalidateX(d1, V, hk.id, 'snapshot_changed', { binding: b }),
    (q) => q.replace('coord_artifact_verifications.id = ev.verification_id', `coord_artifact_verifications.id = '${r1.id}'`), 8,
    'aimed at the replacement'), /an invalidation matches an executor's observation of it/); // statement 8 since 008F.4
  // Every record as it was: h1 invalidated once, its evidence intact; r1 and hk current; nothing deleted.
  assert.deepEqual(verifications(d1, `id = '${r1.id}'`)[0], r1);
  assert.deepEqual({ ...verifications(d1, `id = '${h1.id}'`)[0], invalidated_at: 0, invalidate_event: 0, invalidation: 0 },
    { ...h1, invalidated_at: 0, invalidate_event: 0, invalidation: 0 });
  assert.equal(count(d1, 'coord_artifact_verifications'), 4);
});
