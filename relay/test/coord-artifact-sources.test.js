// Artifact source scopes and verification requests (008F.3; coord-sources.js, coord-artifacts.js, coord-subjects.js;
// migration 0010): a steward assigns and ends a project's one folder (AS1), nobody else (AS2), one live per project and
// per folder (AS3), by exact id (AS4), with replays, failures and strict fields (AS5); snapshot intent written with its
// version, atomically, at its drawn ids (AV1), at most 25 (AV2), undone whole at every statement (AV3), never twice on a
// replay (AV4); the verification request: who, which version, which references, and its refusals (AV5); a version
// created before 0010 with another locator class or too many references (AV6); the live source required for new
// artifact-bearing versions and requests (AV7), source changes racing them (AV8), consumed conditions and verified
// material after the source ended (AV9), the guard, the post-condition and 0010 each (AV10). Evidence: node:sqlite and
// Node's WebCrypto, one call at a time; competing changes interleaved sequentially, never concurrent.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { A, B, C, D, E, F, G, K, S, UNKNOWN, applied, appoint, appointP, consentC, count, decideD, get, late, losing, member, nonce,
  project, refused, refusedWhole, reviewR, rows, subjectS, unchanged, versionS, withoutCheck, world } from './coord-synthetic.js';
import { cancelE, claimX, effectOf, reportX, stopsAt } from './coord-execution-synthetic.js';
import { assignS, endS, folderOf, invalidateX, liveSource, orderX, ref, snapshotsOf, snapshotter, sourced, verifyAll, verifyR,
  withRefs } from './coord-artifact-synthetic.js';
import * as states from './coord-states.js';

const sized = (d1) => { const seen = {}; return { seen, prepare: (s) => d1.prepare(s), batch: (l) => { seen.count = l.length; return d1.batch(l); } }; };
// A binding that keeps the statements as sent, with their bound values, so a test can read the drawn effect ids.
const keeping = (d1) => { const sent = []; return { sent, prepare: (s) => d1.prepare(s),
  batch: (l) => { sent.push(...l.map((x) => ({ sql: x.sql, values: x.values }))); return d1.batch(l); } }; };
const sources = (d1, p) => rows(d1, 'SELECT * FROM coord_artifact_sources WHERE project_id = ?1 ORDER BY assigned_at, id', p);

test('AS1 a steward assigns, then ends, a project\'s one authorized folder: one event each, the record tied to it, 5 statements', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  const gA = d1.grants.owned;
  const t = sized(d1);
  const out = await applied(assignS(d1, A, p, folderOf('P'), gA, { binding: t }));
  assert.equal(t.seen.count, 5);
  assert.deepEqual(out, { ok: true, replay: false, kind: K.owned, project_id: p, source_id: out.source_id, folder: folderOf('P') });
  const ev = get(d1, "SELECT * FROM coord_events WHERE action = 'artifact_source_assign'");
  assert.deepEqual([ev.actor, ev.kind, ev.project_id, ev.source_id, ev.grant_id, ev.role, ev.subject, ev.version_id],
    [A, K.owned, p, out.source_id, gA, 'steward', null, null]);
  assert.deepEqual(sources(d1, p), [{ id: out.source_id, kind: K.owned, project_id: p, folder: folderOf('P'), assigned_by: A,
    grant_id: gA, assigned_at: ev.at, assign_event: ev.id, ended_at: null, end_event: null }]);
  d1.control.now += 10;
  const t2 = sized(d1);
  const ended = await applied(endS(d1, A, p, out.source_id, gA, { binding: t2 }));
  assert.equal(t2.seen.count, 5);
  assert.deepEqual(ended, { ok: true, replay: false, kind: K.owned, project_id: p, source_id: out.source_id });
  const ee = get(d1, "SELECT * FROM coord_events WHERE action = 'artifact_source_end'");
  assert.deepEqual([sources(d1, p)[0].ended_at, sources(d1, p)[0].end_event], [ee.at, ee.id]);
  // A project steward (of the project alone) may do the same; the record keeps the grant used.
  const gF = await appointP(d1, A, p, F, 'steward');
  const by = await applied(assignS(d1, F, p, folderOf('P2'), gF));
  assert.equal(sources(d1, p).find((s) => s.id === by.source_id).grant_id, gF);
});

test('AS2 nobody else assigns or ends a source: the owner, a member, an author, reviewers, another kind\'s steward, another\'s grant', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  await member(d1, B, p, C);
  const gD = await appoint(d1, A, D, 'reviewer', K.owned);
  const gE = await appointP(d1, A, p, E, 'reviewer');
  const gS = d1.grants.open;
  const gA = d1.grants.owned;
  // C, a member, is an author: without a source, of artifact-free versions only (008F.3 final review).
  await unchanged(d1, () => subjectS(d1, C, p, withRefs(1)), refused('source_unassigned'));
  await applied(subjectS(d1, C, p, withRefs(0)));
  for (const [who, grant, why] of [[B, gA, 'the owner, naming a steward\'s grant'], [C, gA, 'a member and author'],
    [D, gD, 'a kind reviewer'], [E, gE, 'a project reviewer'], [S, gS, 'a steward of another kind'], [G, gA, 'another\'s grant'],
    [B, `g_${'0'.repeat(32)}`, 'no grant']]) {
    await unchanged(d1, () => assignS(d1, who, p, folderOf('X'), grant), refused('not_steward'), undefined, why);
  }
  const src = await sourced(d1, p);
  for (const [who, grant, why] of [[B, gA, 'the owner'], [D, gD, 'a reviewer'], [S, gS, 'another kind\'s steward']]) {
    await unchanged(d1, () => endS(d1, who, p, src, grant), refused('not_steward'), undefined, why);
  }
  // A steward restricted in the kind, or suspended, is refused by the runner first.
  states.restrict(d1, A, K.owned);
  await unchanged(d1, () => assignS(d1, A, p, folderOf('Y'), gA), refused('identity_restricted'));
  states.liftAll(d1);
  // Of another kind: the project is not found in the scope named.
  const q = await project(d1, A, K.shared);
  await unchanged(d1, () => assignS(d1, A, q, folderOf('Z'), gA), refused('not_steward'));
  await unchanged(d1, () => assignS(d1, A, q, folderOf('Z'), d1.grants.shared), refused('not_steward'), undefined, 'scope syn_owned');
  await applied(assignS(d1, A, q, folderOf('Z'), d1.grants.shared, { kind: K.shared }));
});

test('AS3 one live source per project and a folder live for one project at a time, across kinds; an ended folder may be assigned again', async () => {
  const d1 = await world();
  const gA = d1.grants.owned;
  const p = await project(d1, B);
  const q = await project(d1, B);
  const r = await project(d1, A, K.shared);
  const s1 = await sourced(d1, p, { folder: folderOf('one') });
  await unchanged(d1, () => assignS(d1, A, p, folderOf('two'), gA), refused('source_assigned'));
  await unchanged(d1, () => assignS(d1, A, q, folderOf('one'), gA), refused('folder_taken'));
  await unchanged(d1, () => assignS(d1, A, r, folderOf('one'), d1.grants.shared, { kind: K.shared }), refused('folder_taken'));
  await applied(endS(d1, A, p, s1, gA));
  await applied(assignS(d1, A, q, folderOf('one'), gA));
  await applied(assignS(d1, A, p, folderOf('two'), gA));
  assert.deepEqual(rows(d1, 'SELECT project_id, folder FROM coord_artifact_sources WHERE ended_at IS NULL ORDER BY folder')
    .map((x) => [x.project_id, x.folder]), [[q, folderOf('one')], [p, folderOf('two')]].sort((x, y) => x[1].localeCompare(y[1])));
});

test('AS4 an end names the exact source: an ended or another project\'s source is refused, and a replacement is never ended by a stale request', async () => {
  const d1 = await world();
  const gA = d1.grants.owned;
  const p = await project(d1, B);
  const q = await project(d1, B);
  const s1 = await sourced(d1, p);
  const sq = await sourced(d1, q, { folder: folderOf('q') });
  const stale = { n: nonce() };
  await applied(endS(d1, A, p, s1, gA));
  const s2 = await sourced(d1, p, { folder: folderOf('p2') });
  await unchanged(d1, () => endS(d1, A, p, s1, gA), refused('source_ended'));
  await unchanged(d1, () => endS(d1, A, p, sq, gA), refused('source_not_found'));
  await unchanged(d1, () => endS(d1, A, p, `d_${'0'.repeat(32)}`, gA), refused('source_not_found'));
  await unchanged(d1, () => endS(d1, A, p, s1, gA, stale), refused('source_ended'));
  assert.equal(sources(d1, p).find((s) => s.id === s2).ended_at, null);
});

test('AS5 replays, lost answers, failures at every statement and strict fields', async () => {
  const d1 = await world();
  const gA = d1.grants.owned;
  const p = await project(d1, B);
  for (let at = 1; at < 5; at += 1) {
    d1.control.between = (i) => { if (i === at) throw new Error('fail'); };
    try { await unchanged(d1, () => assignS(d1, A, p, folderOf('P'), gA), UNKNOWN, undefined, `at ${at}`); } finally { d1.control.between = null; }
  }
  const n = nonce();
  assert.deepEqual((await assignS(d1, A, p, folderOf('P'), gA, { n, binding: losing(d1) })).external, UNKNOWN);
  const after = d1.dump();
  const again = await assignS(d1, A, p, folderOf('P'), gA, { n });
  assert.deepEqual([again.external.replay, again.external.source_id, d1.dump()], [true, sources(d1, p)[0].id, after]);
  await unchanged(d1, () => assignS(d1, A, p, folderOf('Q'), gA, { n }), refused('request_reused'));
  for (const folder of [`drive:file/${'a'.repeat(20)}`, 'https://drive.google.com/drive/folders/x', `drive:folder/${'a'.repeat(19)}`,
    `drive:folder/${'a'.repeat(81)}`, `drive:folder/${'a'.repeat(20)}/`, `drive:folder/../${'a'.repeat(20)}`, `Drive:folder/${'a'.repeat(20)}`, '', null]) {
    await refusedWhole(d1, () => assignS(d1, A, p, folder, gA), String(folder).slice(0, 40));
  }
  await refusedWhole(d1, () => assignS(d1, A, p, folderOf('P'), gA, { extra: 1 }), 'an extra field');
  await refusedWhole(d1, () => endS(d1, A, p, `s_${'0'.repeat(32)}`, gA), 'a source id of another prefix');
});

test('AV1 a version and its snapshot intent commit together: one effect per reference at the id drawn for its position; 13 for a subject, 11 for a successor', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  await sourced(d1, p); // 008F.3 final review: artifact-bearing versions need a live source
  const k = keeping(d1);
  const t = sized(k);
  const s = await applied(subjectS(d1, B, p, withRefs(3), { binding: t }));
  assert.equal(t.seen.count, 13);
  const outbox = k.sent.find((x) => x.sql.startsWith('INSERT INTO coord_effects'));
  const drawn = JSON.parse(outbox.values.find((v) => typeof v === 'string' && v.startsWith('["f_')));
  assert.equal(drawn.length, 25);
  const ev = get(d1, "SELECT * FROM coord_events WHERE action = 'subject_create' AND version_id = ?1", s.version_id);
  const effs = snapshotsOf(d1, s.version_id, 'pending');
  assert.deepEqual(effs.map((e) => e.id), [drawn[0], drawn[1], drawn[2]].sort());
  for (const [i, name] of ['a1.csv', 'a2.csv', 'a3.csv'].entries()) {
    const e = effectOf(d1, drawn[i]);
    assert.deepEqual([e.artifact, e.locator, e.expected_sha256, e.expected_bytes, e.media_type, e.create_event, e.kind, e.project_id,
      e.subject_id, e.version_id, e.state], [name, ref(i + 1).locator, ref(i + 1).bytes_sha256, ref(i + 1).bytes, 'text/csv', ev.id,
      K.owned, p, s.subject_id, s.version_id, 'pending'], name);
  }
  const t2 = sized(d1);
  const v2 = await applied(versionS(d1, B, p, s.subject_id, s.version_id, withRefs(2, { title: 'next' }), { binding: t2 }));
  assert.equal(t2.seen.count, 11);
  assert.equal(snapshotsOf(d1, v2.version_id, 'pending').length, 2);
  // An artifact-free version: no outbox statement (11 and 9 as before 008F.3).
  const t3 = sized(d1);
  await applied(subjectS(d1, B, p, withRefs(0), { binding: t3 }));
  assert.equal(t3.seen.count, 11);
});

test('AV2 the cap: 25 references, 25 effects; a 26th refused before anything is sent', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  await sourced(d1, p); // 008F.3 final review: artifact-bearing versions need a live source
  const s = await applied(subjectS(d1, B, p, withRefs(25)));
  assert.equal(snapshotsOf(d1, s.version_id, 'pending').length, 25);
  await unchanged(d1, () => subjectS(d1, B, p, withRefs(26)), refused('artifact_limit'), 0);
  await unchanged(d1, () => versionS(d1, B, p, s.subject_id, s.version_id, withRefs(26)), refused('artifact_limit'), 0);
});

test('AV3 a failure at any of the 13 statements, or a defective outbox statement, leaves no version and no effect', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  await sourced(d1, p); // 008F.3 final review: artifact-bearing versions need a live source
  for (let at = 1; at < 13; at += 1) {
    d1.control.between = (i) => { if (i === at) throw new Error('fail'); };
    try { await unchanged(d1, () => subjectS(d1, B, p, withRefs(2)), UNKNOWN, undefined, `at ${at}`); } finally { d1.control.between = null; }
  }
  const OUT = /^INSERT INTO coord_effects /;
  const broken = (change) => ({ prepare: (q) => d1.prepare(OUT.test(q) ? change(q) : q), batch: (l) => d1.batch(l) });
  for (const [why, change] of [['one reference left out', (q) => q.replace('AND ids.key = a.key', 'AND ids.key = a.key AND a.key > 0')],
    ['two ids swapped', (q) => q.replace('AND ids.key = a.key', 'AND ids.key = 1 - a.key')],
    ['another digest', (q) => q.replace("json_extract(a.value, '$.bytes_sha256')", "'0' || substr(json_extract(a.value, '$.bytes_sha256'), 2)")],
    ['another locator class', (q) => q.replace("json_extract(a.value, '$.locator'),", "'https://x/' || json_extract(a.value, '$.name'),")]]) {
    await unchanged(d1, () => subjectS(d1, B, p, withRefs(2), { binding: broken(change) }), UNKNOWN, undefined, why);
  }
  assert.equal(count(d1, 'coord_effects'), 0);
  assert.equal(count(d1, 'coord_versions'), 0);
});

test('AV4 a lost answer and the identical request: one version, one set of effects', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  await sourced(d1, p); // 008F.3 final review: artifact-bearing versions need a live source
  const n = nonce();
  assert.deepEqual((await subjectS(d1, B, p, withRefs(2), { nonce: n, binding: losing(d1) })).external, UNKNOWN);
  const after = d1.dump();
  const again = await subjectS(d1, B, p, withRefs(2), { nonce: n });
  assert.equal(again.internal.outcome, 'replayed');
  assert.equal(d1.dump(), after);
  assert.equal(count(d1, 'coord_effects'), 2);
});

test('AV5 the verification request: authors or a steward, the undecided head, only references needing an effect, 5 statements', async () => {
  const d1 = await world();
  const V = await snapshotter(d1);
  const p = await project(d1, B);
  await member(d1, B, p, C);
  await sourced(d1, p);
  const gA = d1.grants.owned;
  const gD = await appoint(d1, A, D, 'reviewer', K.owned);
  const s = await applied(subjectS(d1, B, p, withRefs(3)));
  const v = s.version_id;
  // Nothing to ask while every reference has a live effect.
  await unchanged(d1, () => verifyR(d1, B, p, v), refused('no_change'));
  // All three verified (LABELLED synthetic evidence), then a2's and a3's snapshots found lost: a1 alone stays current.
  await verifyAll(d1, v, V);
  const hs = rows(d1, 'SELECT id, artifact FROM coord_artifact_verifications WHERE version_id = ?1 ORDER BY artifact', v);
  await applied(invalidateX(d1, V, hs[1].id, 'snapshot_missing'));
  await applied(invalidateX(d1, V, hs[2].id, 'snapshot_changed'));
  // Who: the domain's authors (owner, member) with no grant; a steward through its exact grant; nobody else.
  await unchanged(d1, () => verifyR(d1, D, p, v), refused('not_permitted'), undefined, 'a reviewer');
  await unchanged(d1, () => verifyR(d1, A, p, v), refused('not_permitted'), undefined, 'a steward without its grant');
  await unchanged(d1, () => verifyR(d1, D, p, v, { grant: gD }), refused('not_steward'), undefined, 'a reviewer\'s grant');
  await unchanged(d1, () => verifyR(d1, B, p, v, { grant: gA }), refused('not_steward'), undefined, 'another\'s grant');
  const t = sized(d1);
  await applied(verifyR(d1, C, p, v, { binding: t }));
  assert.equal(t.seen.count, 5);
  // Exactly a2 and a3 (a1 has a current verification), new ids, from the request's event.
  const ev = get(d1, "SELECT * FROM coord_events WHERE action = 'artifact_verify'");
  const fresh = rows(d1, 'SELECT artifact FROM coord_effects WHERE create_event = ?1 ORDER BY artifact', ev.id).map((r) => r.artifact);
  assert.deepEqual(fresh, ['a2.csv', 'a3.csv']);
  assert.deepEqual([ev.actor, ev.project_id, ev.version_id, ev.grant_id, ev.role], [C, p, v, null, null]);
  await unchanged(d1, () => verifyR(d1, B, p, v), refused('no_change'));
  // A steward through its grant, after the new effects ended (cancelled): the event records the grant.
  for (const e of rows(d1, "SELECT id, attempts FROM coord_effects WHERE create_event = ?1", ev.id)) await applied(cancelE(d1, A, e.id, 'pending', e.attempts));
  await applied(verifyR(d1, A, p, v, { grant: gA }));
  const ev2 = get(d1, "SELECT * FROM coord_events WHERE action = 'artifact_verify' ORDER BY rowid DESC LIMIT 1");
  assert.deepEqual([ev2.grant_id, ev2.role], [gA, 'steward']);
  // Which version: never a superseded or decided one, never one declaring none.
  const v2 = (await applied(versionS(d1, B, p, s.subject_id, v, withRefs(1, { title: 'next' })))).version_id;
  await unchanged(d1, () => verifyR(d1, B, p, v), refused('version_superseded'));
  await applied(decideD(d1, A, p, v2, gA, { outcome: 'revise' }));
  await unchanged(d1, () => verifyR(d1, B, p, v2), refused('already_decided'));
  const bare = (await applied(subjectS(d1, B, p, withRefs(0)))).version_id;
  await unchanged(d1, () => verifyR(d1, B, p, bare), refused('artifacts_none'));
  await unchanged(d1, () => verifyR(d1, B, p, `v_${'0'.repeat(32)}`), refused('version_not_found'));
  // Strict fields; a replay writes nothing.
  await refusedWhole(d1, () => verifyR(d1, B, p, bare, { grant: 'g_1' }), 'a malformed grant');
  await refusedWhole(d1, () => verifyR(d1, B, p, bare, { artifacts: [] }), 'an extra field');
  assert.ok(claimX && reportX);
});

test('AV6 a version created before 0010 (LABELLED raw state) with another locator class, or more than 25 references, is never verified and never rewritten', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  await sourced(d1, p); // 008F.3 final review: artifact-bearing versions need a live source
  const s = await applied(subjectS(d1, B, p, withRefs(1)));
  const v = s.version_id;
  // Its own effect ended; then, as a pre-0010 version could be, its stored declaration names a URL (raw, rules dropped).
  await applied(cancelE(d1, A, snapshotsOf(d1, v, 'pending')[0].id, 'pending', 0));
  d1.raw.exec('DROP TRIGGER coord_version_content_fixed');
  d1.raw.prepare("UPDATE coord_version_content SET body = json_set(body, '$.artifacts[0].locator', 'https://example.test/x') WHERE version_id = ?1").run(v);
  const before = get(d1, 'SELECT body FROM coord_version_content WHERE version_id = ?1', v).body;
  await unchanged(d1, () => verifyR(d1, B, p, v), refused('locator_unsupported'));
  d1.raw.exec('DROP TRIGGER coord_versions_fixed');
  d1.raw.prepare('UPDATE coord_versions SET artifacts = 26 WHERE id = ?1').run(v);
  await unchanged(d1, () => verifyR(d1, B, p, v), refused('artifact_limit'));
  assert.equal(get(d1, 'SELECT body FROM coord_version_content WHERE version_id = ?1', v).body, before, 'never rewritten');
});

// 008F.3 final review (2026-12-17): a live authorized source is required, inside the transaction, before an
// artifact-bearing version is created and before a verification is requested; nothing else needs one (AV7); changes
// racing those, serialized (AV8); consumed conditions and verified material once the source has ended (AV9); the guard,
// the post-condition and the database each (AV10).
test('AV7 a live source is required for new artifact-bearing versions and verification requests; artifact-free versions need none; statement counts unchanged', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  const gA = d1.grants.owned;
  const gD = await appoint(d1, A, D, 'reviewer', K.owned);
  // No source yet: an artifact-bearing subject is refused, nothing written. Authority is checked first: a caller who may
  // not author learns nothing of the source.
  await unchanged(d1, () => subjectS(d1, B, p, withRefs(2)), refused('source_unassigned'));
  await unchanged(d1, () => subjectS(d1, D, p, withRefs(2)), refused('not_permitted'));
  // Artifact-free versions need none: 11 and 9 statements, as before.
  const t0 = sized(d1);
  const bare = await applied(subjectS(d1, B, p, withRefs(0), { binding: t0 }));
  const t1 = sized(d1);
  const bare2 = await applied(versionS(d1, B, p, bare.subject_id, bare.version_id, withRefs(0, { title: 'bare, next' }), { binding: t1 }));
  assert.deepEqual([t0.seen.count, t1.seen.count], [11, 9]);
  // An artifact-bearing successor of an artifact-free version, likewise refused.
  await unchanged(d1, () => versionS(d1, B, p, bare.subject_id, bare2.version_id, withRefs(1, { title: 'with data' })),
    refused('source_unassigned'));
  // With a live source: 13 and 11 statements, as before.
  const src1 = await sourced(d1, p);
  const t2 = sized(d1);
  const s = await applied(subjectS(d1, B, p, withRefs(2), { binding: t2 }));
  const t3 = sized(d1);
  const v2 = await applied(versionS(d1, B, p, bare.subject_id, bare2.version_id, withRefs(1, { title: 'with data' }), { binding: t3 }));
  assert.deepEqual([t2.seen.count, t3.seen.count], [13, 11]);
  // Ended: refused again, for a subject, a successor and a verification request (as an author and as a steward), even
  // where references need an effect; a request with nothing to ask stays no_change.
  await applied(endS(d1, A, p, src1, gA));
  await unchanged(d1, () => verifyR(d1, B, p, s.version_id), refused('no_change'), undefined, 'live effects: nothing to ask');
  for (const e of snapshotsOf(d1, s.version_id)) await applied(cancelE(d1, A, e.id, 'pending', e.attempts));
  await unchanged(d1, () => subjectS(d1, B, p, withRefs(1)), refused('source_unassigned'));
  await unchanged(d1, () => versionS(d1, B, p, s.subject_id, s.version_id, withRefs(2, { title: 'next' })), refused('source_unassigned'));
  await unchanged(d1, () => verifyR(d1, B, p, s.version_id), refused('source_unassigned'));
  await unchanged(d1, () => verifyR(d1, A, p, s.version_id, { grant: gA }), refused('source_unassigned'));
  // Who may not ask learns nothing of the source either.
  await unchanged(d1, () => verifyR(d1, D, p, s.version_id), refused('not_permitted'));
  await unchanged(d1, () => verifyR(d1, D, p, s.version_id, { grant: gD }), refused('not_steward'));
  // Another project's live source does not count for this one.
  const q = await project(d1, B);
  await sourced(d1, q);
  await unchanged(d1, () => subjectS(d1, B, p, withRefs(1)), refused('source_unassigned'));
  // After a replacement (a new assignment): each applies (5 for the request), and the order names the new source.
  const src2 = (await applied(assignS(d1, A, p, folderOf('P2'), gA))).source_id;
  const t4 = sized(d1);
  await applied(verifyR(d1, B, p, s.version_id, { binding: t4 }));
  assert.equal(t4.seen.count, 5);
  const V = await snapshotter(d1);
  const [e] = snapshotsOf(d1, v2.version_id);
  const a = (await applied(claimX(d1, V, e.id, 0))).attempt.attempt_id;
  assert.deepEqual((await orderX(d1, V, e.id, a)).external.source, { source_id: src2, folder: folderOf('P2') });
});

test('AV8 source changes racing a creation or a request, serialized: each change finds the source as its own transaction does', async () => {
  const d1 = await world();
  const V = await snapshotter(d1);
  const p = await project(d1, B);
  const gA = d1.grants.owned;
  // A steward's end commits after the creation's checks before the store and before its batch: the creation's own
  // transaction finds no source and writes nothing; the end stands.
  let src = await sourced(d1, p);
  const ending = (id) => () => applied(endS(d1, A, p, id, gA));
  const before = rows(d1, 'SELECT id FROM coord_versions');
  const out = await subjectS(d1, B, p, withRefs(2), { binding: late(d1, ending(src)) });
  assert.deepEqual(out.external, refused('source_unassigned'));
  assert.deepEqual([rows(d1, 'SELECT id FROM coord_versions'), count(d1, 'coord_effects'), liveSource(d1, p)], [before, 0, undefined]);
  // An assignment committing at that moment: the creation applies against it.
  const assigning = (folder) => async () => { src = (await applied(assignS(d1, A, p, folder, gA))).source_id; };
  const s = await applied(subjectS(d1, B, p, withRefs(1), { binding: late(d1, assigning(folderOf('P1'))) }));
  assert.equal(snapshotsOf(d1, s.version_id).length, 1);
  // A replacement (end, then a new assignment) at that moment: the successor applies; its effect is executed under the
  // new source.
  const old = src;
  const v2 = await applied(versionS(d1, B, p, s.subject_id, s.version_id, withRefs(1, { title: 'next' }),
    { binding: late(d1, async () => { await ending(old)(); await assigning(folderOf('P2'))(); }) }));
  const [e2] = snapshotsOf(d1, v2.version_id);
  const a2 = (await applied(claimX(d1, V, e2.id, 0))).attempt.attempt_id;
  assert.equal((await orderX(d1, V, e2.id, a2)).external.source.source_id, src);
  assert.notEqual(src, old);
  // The request likewise (after that effect failed): an end at that moment leaves it refused.
  await applied(reportX(d1, V, e2.id, a2, 'failed', { failure: 'digest_mismatch' }));
  const r = await verifyR(d1, B, p, v2.version_id, { binding: late(d1, ending(src)) });
  assert.deepEqual(r.external, refused('source_unassigned'));
  assert.equal(snapshotsOf(d1, v2.version_id, 'pending').length, 0);
  // The creation first, then the end: the version and its pending effect stay as they are; the executor's order names
  // no source, so nothing is read (SN3), and no verification can be recorded against an ended source.
  await assigning(folderOf('P3'))();
  const s3 = await applied(subjectS(d1, B, p, withRefs(1, { title: 'third' })));
  await ending(src)();
  const [e3] = snapshotsOf(d1, s3.version_id);
  assert.equal(e3.attempts, 0);
  const a3 = (await applied(claimX(d1, V, e3.id, 0))).attempt.attempt_id;
  assert.equal((await orderX(d1, V, e3.id, a3)).external.source, null);
});

test('AV9 consumed conditions: a committed creation or request is acknowledged after its source ended; verified material needs no source and is unchanged by the end', async () => {
  const d1 = await world();
  const V = await snapshotter(d1);
  const p = await project(d1, B);
  const gA = d1.grants.owned;
  const gD = await appoint(d1, A, D, 'reviewer', K.owned);
  let src = await sourced(d1, p);
  const renew = async (folder) => {
    await applied(endS(d1, A, p, src, gA));
    if (folder) src = (await applied(assignS(d1, A, p, folder, gA))).source_id;
  };
  // A subject whose answer was lost, then the source ended: the identical request is answered from its event.
  const n1 = nonce();
  assert.deepEqual((await subjectS(d1, B, p, withRefs(2), { nonce: n1, binding: losing(d1) })).external, UNKNOWN);
  await renew(null);
  let after = d1.dump();
  const again = await subjectS(d1, B, p, withRefs(2), { nonce: n1 });
  assert.equal(again.internal.outcome, 'replayed');
  assert.equal(d1.dump(), after);
  const { subject_id: o, version_id: v } = again.external;
  // A successor committed, then its source replaced: answered from its event alike.
  src = (await applied(assignS(d1, A, p, folderOf('P1'), gA))).source_id;
  const n2 = nonce();
  const v2 = (await applied(versionS(d1, B, p, o, v, withRefs(2, { title: 'next' }), { nonce: n2 }))).version_id;
  await renew(folderOf('P2'));
  after = d1.dump();
  const again2 = await versionS(d1, B, p, o, v, withRefs(2, { title: 'next' }), { nonce: n2 });
  assert.deepEqual([again2.internal.outcome, again2.external.version_id, d1.dump()], ['replayed', v2, after]);
  // A verification request committed, then the source ended: answered from its event alike.
  for (const e of snapshotsOf(d1, v2)) await applied(cancelE(d1, A, e.id, 'pending', e.attempts));
  const n3 = nonce();
  await applied(verifyR(d1, B, p, v2, { n: n3 }));
  const hs = await verifyAll(d1, v2, V);
  await renew(null);
  after = d1.dump();
  assert.deepEqual([(await verifyR(d1, B, p, v2, { n: n3 })).internal.outcome, d1.dump()], ['replayed', after]);
  // Verified material after the end: the verifications current and unchanged; a review, a consent and an acceptance of
  // it need no source (7 and 9 statements); the sources record the end alone.
  const kept = rows(d1, 'SELECT * FROM coord_artifact_verifications ORDER BY id');
  const tr = sized(d1);
  await applied(reviewR(d1, D, p, v2, gD, { binding: tr }));
  await applied(consentC(d1, B, p, v2));
  const td = sized(d1);
  const k = (await applied(decideD(d1, A, p, v2, gA, { binding: td }))).decision_id;
  assert.deepEqual([tr.seen.count, td.seen.count, liveSource(d1, p)], [7, 9, undefined]);
  assert.deepEqual(rows(d1, 'SELECT verification_id AS id FROM coord_decision_artifacts AS da JOIN coord_decisions AS d '
    + 'ON d.decide_event = da.decide_event WHERE d.id = ?1 ORDER BY 1', k).map((x) => x.id), hs);
  assert.deepEqual(rows(d1, 'SELECT * FROM coord_artifact_verifications ORDER BY id'), kept);
  // A finding about it is still recorded (the executor needs no source); renewed evidence is no longer available here
  // (already_decided before the source: 008F.4).
  await applied(invalidateX(d1, V, hs[0], 'snapshot_missing'));
  await unchanged(d1, () => verifyR(d1, B, p, v2), refused('already_decided'));
});

test('AV10 the source requirement holds three times: the guard, a post-condition written independently, and 0010; each alone refuses before commit', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  const gA = d1.grants.owned;
  const src = await sourced(d1, p);
  const s = await applied(subjectS(d1, B, p, withRefs(2)));
  for (const e of snapshotsOf(d1, s.version_id)) await applied(cancelE(d1, A, e.id, 'pending', e.attempts));
  await applied(endS(d1, A, p, src, gA));
  const GUARD = /coord_artifact_sources AS ls WHERE ls\.project_id = \?\d+ AND ls\.kind = \?\d+ AND ls\.ended_at IS NULL/;
  const RULE = /coord_effects: a snapshot only while its project has a live source/;
  const POST = /coord_assert: a pre-commit invariant failed/;
  // The guard's check removed: the database refuses the snapshot effect (subject 10 of 13, successor 8 of 11, request 2
  // of 5), the store unchanged.
  const subject = (b) => subjectS(d1, B, p, withRefs(1), { binding: b });
  const successor = (b) => versionS(d1, B, p, s.subject_id, s.version_id, withRefs(1, { title: 'next' }), { binding: b });
  const request = (b) => verifyR(d1, B, p, s.version_id, { binding: b });
  for (const [why, run, at] of [['subject', subject, 10], ['successor', successor, 8], ['request', request, 2]]) {
    assert.match(await stopsAt(d1, run, withoutCheck(GUARD), at, why), RULE, why);
  }
  // In a LABELLED store with 0010's source rule dropped: the post-condition alone (the last statement of each).
  d1.raw.exec('DROP TRIGGER coord_effects_snapshot_source');
  for (const [why, run, at] of [['subject', subject, 12], ['successor', successor, 10], ['request', request, 4]]) {
    assert.match(await stopsAt(d1, run, withoutCheck(GUARD), at, `${why}, rule dropped`), POST, why);
  }
  assert.equal(count(d1, 'coord_versions'), 1);
});
