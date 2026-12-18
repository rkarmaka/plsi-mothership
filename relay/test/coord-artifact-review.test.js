// Reviews and acceptances bound to exact verified artifact material (008F.3, F8, F9; coord-reviews.js, coord-decisions.js,
// coord-eligibility.js; migration 0010): verification before any verdict, and the artifact-free path unchanged (AE1);
// the exact evidence set a review binds (AE2); a replaced verification, the history kept and reaffirmation (AE3);
// artifact-bearing acceptance (AE4) and its refusals: missing, invalidated, stale, substituted, foreign (AE5); the cap
// of 25 (AE6) and the maximal decision with two domain records, 13 statements (AE7); defective statements, the database
// and the post-conditions each (AE8, AE9); integrity loss after an acceptance (AE10); negative reviews (AE11, 008F.3
// final review). Verifications are LABELLED synthetic evidence through the real operations
// (coord-artifact-synthetic.js). Evidence: node:sqlite and Node's WebCrypto, one call at a time; competing requests
// interleaved sequentially, never concurrent.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { A, AGREEMENT, B, D, DOMAINS, DOMAIN_TABLES, E, F, G, K, LAB, COLLECTIVE, UNKNOWN, applied, appoint, appointP,
  consentC, count, decideD, get, liveConsents, modRev, nonce, project, refused, refusedWhole, reviewR, rows,
  subjectS, supersedeR, unchanged, verifiedNow, versionS, withdrawR, withoutCheck, world, rewriting, cred, doc } from './coord-synthetic.js';
import { claimX, effectOf, stopsAt } from './coord-execution-synthetic.js';
import { evidenceFor, invalidateX, snapX, snapshotsOf, snapshotter, sourced, verifyAll, verifyR, withRefs } from
  './coord-artifact-synthetic.js';
import { defineDomain, registry } from '../public/_worker.js/coord-domains.js';
import { createSubject } from '../public/_worker.js/coord-subjects.js';
import { decideVersion } from '../public/_worker.js/coord-decisions.js';

const sized = (d1) => { const seen = {}; return { seen, prepare: (s) => d1.prepare(s), batch: (l) => { seen.count = l.length; return d1.batch(l); } }; };
const bound = (d1, w) => rows(d1, 'SELECT ra.verification_id AS id FROM coord_review_artifacts AS ra JOIN coord_reviews AS r '
  + 'ON r.create_event = ra.review_event WHERE r.id = ?1 ORDER BY ra.verification_id', w).map((r) => r.id);
const decided = (d1, k) => rows(d1, 'SELECT da.verification_id AS id FROM coord_decision_artifacts AS da JOIN coord_decisions AS d '
  + 'ON d.decide_event = da.decide_event WHERE d.id = ?1 ORDER BY da.verification_id', k).map((r) => r.id);
const okReviewsBound = (d1, v, decider) => rows(d1, 'SELECT id FROM coord_current_reviews WHERE version_id = ?1 AND verdict = \'ok\' '
  + 'AND reviewer IS NOT ?2 ORDER BY id', v, decider).map((r) => r.id);

// syn_owned: P of B's with its source; executor V; D a reviewer of the kind (gD), E a reviewer of P (gE); a subject of
// B's declaring n references, each verified. A (the kind's first steward, gA) decides; B (the owner) consents.
async function scene(n = 2) {
  const d1 = await world();
  const V = await snapshotter(d1);
  const p = await project(d1, B);
  await sourced(d1, p);
  const gD = await appoint(d1, A, D, 'reviewer', K.owned);
  const gE = await appointP(d1, A, p, E, 'reviewer');
  const s = await applied(subjectS(d1, B, p, withRefs(n)));
  const hs = n ? await verifyAll(d1, s.version_id, V) : [];
  return { d1, V, p, gD, gE, gA: d1.grants.owned, o: s.subject_id, v: s.version_id, hs };
}
// The current verification of the reference named, invalidated by V (LABELLED synthetic finding) and verified again
// through a new effect (the retry path): the new current set.
async function replace(x, artifact = 'a1.csv', reason = 'snapshot_missing') {
  const h = get(x.d1, 'SELECT id FROM coord_artifact_verifications WHERE version_id = ?1 AND artifact = ?2 AND invalidated_at IS NULL',
    x.v, artifact).id;
  await applied(invalidateX(x.d1, x.V, h, reason));
  await applied(verifyR(x.d1, B, x.p, x.v));
  return verifyAll(x.d1, x.v, x.V);
}

test('AE1 a verdict waits for the current verification of every reference; a withdrawal needs none; an artifact-free review is as before', async () => {
  const d1 = await world();
  const V = await snapshotter(d1);
  const p = await project(d1, B);
  await sourced(d1, p);
  const gD = await appoint(d1, A, D, 'reviewer', K.owned);
  const s = await applied(subjectS(d1, B, p, withRefs(2)));
  // None verified, then one of two: artifacts_unverified, for every recommendation, whatever list is named.
  for (const verdict of ['ok', 'revise', 'reject']) {
    await unchanged(d1, () => reviewR(d1, D, p, s.version_id, gD, { verdict }), refused('artifacts_unverified'), undefined, verdict);
  }
  const [f1] = snapshotsOf(d1, s.version_id);
  const a1 = (await applied(claimX(d1, V, f1.id, 0))).attempt.attempt_id;
  await applied(snapX(d1, V, f1.id, a1, evidenceFor(d1, f1.id, get(d1, 'SELECT id FROM coord_artifact_sources').id)));
  assert.equal(verifiedNow(d1, s.version_id).length, 1);
  await unchanged(d1, () => reviewR(d1, D, p, s.version_id, gD), refused('artifacts_unverified'));
  // Complete: the review binds both (7 statements).
  const hs = await verifyAll(d1, s.version_id, V);
  const t = sized(d1);
  const w = (await applied(reviewR(d1, D, p, s.version_id, gD, { binding: t }))).review_id;
  assert.equal(t.seen.count, 7);
  assert.deepEqual(bound(d1, w), hs);
  // A withdrawal binds nothing and needs nothing (5 statements).
  const t2 = sized(d1);
  await applied(withdrawR(d1, D, p, w, { binding: t2 }));
  assert.equal(t2.seen.count, 5);
  // An artifact-free version: reviewed exactly as before 008F.3, 5 statements, no binding, fingerprint unchanged.
  const bare = (await applied(subjectS(d1, B, p, withRefs(0)))).version_id;
  const t3 = sized(d1);
  const wb = (await applied(reviewR(d1, D, p, bare, gD, { binding: t3 }))).review_id;
  assert.deepEqual([t3.seen.count, bound(d1, wb)], [5, []]);
  assert.equal(count(d1, 'coord_review_artifacts'), 2);
});

test('AE2 a review binds exactly the current set: one missing, one extra, a duplicate, another version\'s, another project\'s or kind\'s is refused', async () => {
  const x = await scene(2);
  const { d1, p, gD, v, hs } = x;
  // Another version's verifications (same project), another project's, another kind's.
  const other = await applied(versionS(d1, B, p, x.o, v, withRefs(2, { title: 'next' })));
  await unchanged(d1, () => reviewR(d1, D, p, v, gD), refused('version_superseded'));
  const y = await scene(2);
  // Back to a version under review: a fresh subject in x's world.
  const s2 = await applied(subjectS(d1, B, p, withRefs(2, { title: 'second' })));
  const own = await verifyAll(d1, s2.version_id, x.V);
  const otherHs = await verifyAll(d1, other.version_id, x.V);
  for (const [why, list] of [['one missing', own.slice(1)], ['none', []], ['another version\'s, same count', otherHs],
    ['one substituted, same count', [own[0], otherHs[0]].sort()], ['one extra', [...own, hs[0]].sort()],
    ['another world\'s ids', y.hs]]) {
    await unchanged(d1, () => reviewR(d1, D, p, s2.version_id, gD, { artifacts: list }), refused('state_changed'), undefined, why);
  }
  await refusedWhole(d1, () => reviewR(d1, D, p, s2.version_id, gD, { artifacts: [own[0], own[0]] }), 'a duplicate');
  await refusedWhole(d1, () => reviewR(d1, D, p, s2.version_id, gD, { artifacts: [...own].reverse() }), 'not ascending');
  await refusedWhole(d1, () => reviewR(d1, D, p, s2.version_id, gD, { artifacts: [x.v] }), 'not a verification id');
  const w = (await applied(reviewR(d1, D, p, s2.version_id, gD, { artifacts: own }))).review_id;
  assert.deepEqual(bound(d1, w), own);
  // The review's event, its binding rows and its record: written together, nothing else.
  const ev = get(d1, 'SELECT * FROM coord_events WHERE review_id = ?1', w);
  assert.deepEqual(rows(d1, 'SELECT review_event FROM coord_review_artifacts WHERE verification_id IN (?1, ?2)', ...own)
    .map((r) => r.review_event), [ev.id, ev.id]);
});

test('AE3 a replaced verification ends a review\'s qualification; it stays as history; a supersession binding the new set reaffirms it, even with the same digest', async () => {
  const x = await scene(2);
  const { d1, p, gD, gA, v } = x;
  const w = (await applied(reviewR(d1, D, p, v, gD))).review_id;
  const cB = (await applied(consentC(d1, B, p, v))).consent_id;
  const first = x.hs;
  assert.deepEqual(okReviewsBound(d1, v, A), [w]);
  // The snapshot of a1.csv lost and re-verified: same declared digest, a new snapshot, a new verification.
  const now = await replace(x);
  assert.notDeepEqual(now, first);
  const old = get(d1, "SELECT * FROM coord_artifact_verifications WHERE version_id = ?1 AND artifact = 'a1.csv' AND invalidated_at IS NOT NULL", v);
  const fresh = get(d1, 'SELECT * FROM coord_artifact_verifications WHERE id = ?1', now.find((h) => !first.includes(h)));
  assert.equal(fresh.snapshot_sha256, old.snapshot_sha256, 'the same digest');
  // The review is history: unchanged, still current as a review, but it no longer qualifies; an acceptance naming it is
  // state_changed, and with none named the quorum fails.
  assert.deepEqual(bound(d1, w), first);
  await unchanged(d1, () => decideD(d1, A, p, v, gA, { reviews: [w], consents: [cB] }), refused('state_changed'));
  await unchanged(d1, () => decideD(d1, A, p, v, gA, { reviews: [], consents: [cB] }), refused('reviews_insufficient'));
  // A supersession binding the old set is refused (not the current set); the same recommendation and grant binding the
  // new set is a reaffirmation, not no_change.
  await unchanged(d1, () => supersedeR(d1, D, p, w, gD, { artifacts: first }), refused('state_changed'));
  const w2 = (await applied(supersedeR(d1, D, p, w, gD))).review_id;
  assert.deepEqual(bound(d1, w2), now);
  assert.deepEqual(bound(d1, w), first, 'the earlier record kept');
  // Now identical: no_change. The acceptance names the reaffirmed review and the new set.
  await unchanged(d1, () => supersedeR(d1, D, p, w2, gD), refused('no_change'));
  const k = (await applied(decideD(d1, A, p, v, gA))).decision_id;
  assert.deepEqual(decided(d1, k), now);
  assert.equal(count(d1, 'coord_reviews'), 2);
  // An artifact-free version: the same recommendation under the same grant stays no_change.
  const bare = (await applied(subjectS(d1, B, p, withRefs(0)))).version_id;
  const wb = (await applied(reviewR(d1, D, p, bare, gD))).review_id;
  await unchanged(d1, () => supersedeR(d1, D, p, wb, gD), refused('no_change'));
});

test('AE4 an artifact-bearing acceptance: the exact current set named, its rows written before the decision, 9 statements; every review bound to it', async () => {
  const x = await scene(3);
  const { d1, p, gD, gE, gA, v, hs } = x;
  const wD = (await applied(reviewR(d1, D, p, v, gD))).review_id;
  const wE = (await applied(reviewR(d1, E, p, v, gE))).review_id;
  const cB = (await applied(consentC(d1, B, p, v))).consent_id;
  const t = sized(d1);
  const out = await applied(decideD(d1, A, p, v, gA, { binding: t }));
  assert.equal(t.seen.count, 9); // guard, diagnosis, evidence, artifact evidence, decision, each counted, post-conditions
  assert.deepEqual(decided(d1, out.decision_id), hs);
  const dec = get(d1, 'SELECT * FROM coord_decisions WHERE id = ?1', out.decision_id);
  assert.deepEqual([dec.outcome, dec.reviews, dec.consents], ['accept', 2, 1]);
  assert.deepEqual(rows(d1, 'SELECT review_id, consent_id FROM coord_decision_evidence WHERE decide_event = ?1 ORDER BY review_id, consent_id',
    dec.decide_event).map((r) => r.review_id ?? r.consent_id).sort(), [wD, wE, cB].sort());
  // Historical and sealed: no further artifact evidence, review or verification change touches it.
  assert.equal(count(d1, 'coord_decision_artifacts'), 3);
  assert.equal(count(d1, 'coord_decisions'), 1);
  // An artifact-free acceptance: 7 statements, no artifact row.
  const bare = (await applied(subjectS(d1, B, p, withRefs(0)))).version_id;
  await applied(reviewR(d1, D, p, bare, gD));
  await applied(consentC(d1, B, p, bare));
  const t2 = sized(d1);
  const k2 = (await applied(decideD(d1, A, p, bare, gA, { binding: t2 }))).decision_id;
  assert.deepEqual([t2.seen.count, decided(d1, k2)], [7, []]);
});

test('AE5 acceptance refusals: unverified, invalidated, a review on replaced material, a stale or substituted list, foreign evidence, a list for revise', async () => {
  const x = await scene(2);
  const { d1, p, gD, gA, v, hs } = x;
  const w = (await applied(reviewR(d1, D, p, v, gD))).review_id;
  const cB = (await applied(consentC(d1, B, p, v))).consent_id;
  // A stale request: built on this set, sent after a1.csv was invalidated (artifacts_unverified), then after its
  // re-verification (the list names the replaced verification: state_changed).
  const stale = { reviews: [w], consents: [cB], artifacts: hs, rev: modRev(d1, v), nonce: nonce() };
  const h1 = hs[0];
  await applied(invalidateX(d1, x.V, h1, 'snapshot_changed'));
  await unchanged(d1, () => decideD(d1, A, p, v, gA, stale), refused('artifacts_unverified'));
  await applied(verifyR(d1, B, p, v));
  const now = await verifyAll(d1, v, x.V);
  await unchanged(d1, () => decideD(d1, A, p, v, gA, { ...stale, nonce: nonce() }), refused('state_changed'));
  // The review was made on the replaced material: with the current set named, its list is not the qualifying set.
  await unchanged(d1, () => decideD(d1, A, p, v, gA, { reviews: [w], consents: [cB], artifacts: now }), refused('state_changed'));
  const w2 = (await applied(supersedeR(d1, D, p, w, gD))).review_id;
  // Substituted, same count: another version's verification in place of one.
  const y = await applied(subjectS(d1, B, p, withRefs(2, { title: 'another' })));
  const foreign = await verifyAll(d1, y.version_id, x.V);
  for (const [why, artifacts] of [['same count, one substituted', [now[0], foreign[0]].sort()], ['another version\'s set', foreign],
    ['one missing', now.slice(0, 1)], ['the invalidated one added', [...now, h1].sort()], ['none', []]]) {
    await unchanged(d1, () => decideD(d1, A, p, v, gA, { reviews: [w2], consents: [cB], artifacts }), refused('state_changed'), undefined, why);
  }
  // Another world's ids, and a malformed list.
  const z = await scene(1);
  await unchanged(d1, () => decideD(d1, A, p, v, gA, { reviews: [w2], consents: [cB], artifacts: z.hs }), refused('state_changed'));
  await refusedWhole(d1, () => decideD(d1, A, p, v, gA, { reviews: [w2], consents: [cB], artifacts: [now[0], now[0]] }), 'duplicate');
  await refusedWhole(d1, () => decideD(d1, A, p, v, gA, { outcome: 'revise', artifacts: now }), 'a list for revise');
  // The current set, the reaffirmed review: accepted.
  const k = (await applied(decideD(d1, A, p, v, gA, { reviews: [w2], consents: [cB], artifacts: now }))).decision_id;
  assert.deepEqual(decided(d1, k), now);
});

test('AE6 the cap: 25 references verified, reviewed and accepted, every list whole; a 26th refused at creation', async () => {
  const x = await scene(25);
  const { d1, p, gD, gA, v, hs } = x;
  assert.equal(hs.length, 25);
  assert.ok(Buffer.byteLength(JSON.stringify(hs)) <= 1024, 'one bound list');
  const tr = sized(d1);
  const w = (await applied(reviewR(d1, D, p, v, gD, { binding: tr }))).review_id;
  assert.deepEqual([tr.seen.count, bound(d1, w)], [7, hs]);
  await applied(consentC(d1, B, p, v));
  const td = sized(d1);
  const k = (await applied(decideD(d1, A, p, v, gA, { binding: td }))).decision_id;
  assert.deepEqual([td.seen.count, decided(d1, k)], [9, hs]);
  await unchanged(d1, () => subjectS(d1, B, p, withRefs(26)), refused('artifact_limit'), 0);
});

test('AE7 the maximal decision: an artifact-bearing acceptance with two domain records is 13 statements, undone whole at each; its replay writes nothing', async () => {
  // syn_lab (two records on acceptance, a project steward decides) as a domain that allows references (another registry).
  const LABX = registry(defineDomain({ ...LAB, artifacts: 'referenced' }), COLLECTIVE);
  const d1 = await world({ domains: true });
  const V = await snapshotter(d1, { kind: K.lab });
  const p = await project(d1, B, K.lab);
  await sourced(d1, p, { kind: K.lab });
  const gD = await appoint(d1, A, D, 'reviewer', K.lab);
  const gF = await appointP(d1, A, p, F, 'steward', K.lab);
  const s = await applied(createSubject(d1, LABX, await cred(B), { kind: K.lab, project_id: p, content: withRefs(25),
    contributors: [], nonce: nonce() }));
  const v = s.version_id;
  const hs = await verifyAll(d1, v, V, { kind: K.lab });
  const w = (await applied(reviewR(d1, D, p, v, gD, { kind: K.lab }))).review_id;
  const cB = (await applied(consentC(d1, B, p, v, { kind: K.lab, agreement: 'syn_lab/1' }))).consent_id;
  const input = Object.freeze({ kind: K.lab, project_id: p, version_id: v, outcome: 'accept', reason: '', grant_id: gF,
    rev: modRev(d1, v), reviews: [w], consents: [cB], artifacts: hs, nonce: nonce() });
  const cF = await cred(F);
  for (let at = 1; at < 13; at += 1) {
    d1.control.between = (i) => { if (i === at) throw new Error('fail'); };
    try { await unchanged(d1, () => decideVersion(d1, LABX, cF, input), UNKNOWN, undefined, `at ${at}`); } finally { d1.control.between = null; }
  }
  const t = sized(d1);
  const out = await decideVersion(t, LABX, cF, input);
  assert.equal(out.internal.outcome, 'applied');
  assert.equal(t.seen.count, 13);
  assert.deepEqual([count(d1, 'dom_syn_lab_accepted'), count(d1, 'dom_syn_lab_outcomes'), decided(d1, out.external.decision_id)],
    [1, 1, hs]);
  const after = d1.dump();
  const replay = await decideVersion(d1, LABX, cF, input);
  assert.deepEqual([replay.internal.outcome, d1.dump()], ['replayed', after]);
  assert.ok(DOMAIN_TABLES && DOMAINS && AGREEMENT && G && doc);
});

test('AE8 defective artifact evidence statements abort the whole acceptance: the database and the post-conditions each refuse', async () => {
  const x = await scene(2);
  const { d1, p, gD, gA, v, hs } = x;
  const w = (await applied(reviewR(d1, D, p, v, gD))).review_id;
  const cB = (await applied(consentC(d1, B, p, v))).consent_id;
  const y = await applied(subjectS(d1, B, p, withRefs(2, { title: 'another' })));
  const foreign = await verifyAll(d1, y.version_id, x.V);
  const ART = /^INSERT INTO coord_decision_artifacts /;
  const send = (b) => decideD(d1, A, p, v, gA, { reviews: [w], consents: [cB], artifacts: hs, binding: b });
  const at = (change) => (q) => (ART.test(q) ? change(q) : q);
  // Batch: guard 0, diagnosis 1, evidence 2/3, artifact evidence 4/5, decision 6/7, post-conditions 8.
  // One left out: the count assertion (5).
  await stopsAt(d1, send, at((q) => q.replace(/FROM json_each\((\?\d+)\) AS j,/, "FROM json_each(json_remove($1, '$[0]')) AS j,")), 5, 'one left out');
  // Another version's verification in place of one, same count: the database (current, of the event's version) at 4.
  assert.match(await stopsAt(d1, send, at((q) => q.replace(/SELECT ev\.id, j\.value FROM/, `SELECT ev.id, CASE j.key WHEN 0 THEN '${foreign[0]}' ELSE j.value END FROM`)),
    4, 'substituted'), /a current verification of the decided version/);
  // A duplicate written, count adjusted by hand: the database (already counted) at 4.
  assert.match(await stopsAt(d1, send, at((q) => q.replace(/FROM json_each\((\?\d+)\) AS j,/, "FROM json_each(json_insert($1, '$[#]', json_extract($1, '$[0]'))) AS j,")),
    4, 'a duplicate'), /already counted|UNIQUE/);
  // In a LABELLED store with 0010's artifact-evidence rules dropped, the post-conditions alone refuse a substitution.
  d1.raw.exec('DROP TRIGGER coord_decision_artifacts_current; DROP TRIGGER coord_decisions_artifacts');
  assert.match(await stopsAt(d1, send, at((q) => q.replace(/SELECT ev\.id, j\.value FROM/, `SELECT ev.id, CASE j.key WHEN 0 THEN '${foreign[0]}' ELSE j.value END FROM`)),
    8, 'substituted, rules dropped'), /pre-commit invariant/);
  assert.equal(count(d1, 'coord_decisions'), 0);
});

test('AE9 the database alone: an acceptance without its artifact evidence, or counting a review bound elsewhere, is refused with the guard bypassed', async () => {
  const x = await scene(1);
  const { d1, p, gD, gA, v, hs } = x;
  const w = (await applied(reviewR(d1, D, p, v, gD))).review_id;
  const cB = (await applied(consentC(d1, B, p, v))).consent_id;
  const ARTIFACT_CHECKS = /FROM coord_artifact_verifications AS h WHERE h\.version_id = v\.id/;
  const RULE = /an acceptance and its reviews bind the current verification/;
  // With every artifact check of the guard made true and no list named (7 statements): the decision row's rule (4).
  assert.match(await stopsAt(d1, (b) => decideD(d1, A, p, v, gA, { reviews: [w], consents: [cB], artifacts: [], binding: b }),
    withoutCheck(ARTIFACT_CHECKS), 4, 'no artifact evidence'), RULE);
  // A review bound to the replaced set, counted with the new set named, the equality and quorum checks bypassed (9
  // statements): the decision row's rule (6).
  const now = await replace(x);
  assert.match(await stopsAt(d1, (b) => decideD(d1, A, p, v, gA, { reviews: [w], consents: [cB], artifacts: now, binding: b }),
    withoutCheck(/json_each\(\?\d+\)\) = \(SELECT count|count\(DISTINCT reviewer\)/), 6, 'a review on replaced material'), RULE);
  // A review record without its binding, the guard's checks bypassed (5 statements): the review rule (2).
  assert.match(await stopsAt(d1, (b) => reviewR(d1, E, p, v, x.gE, { artifacts: [], binding: b }), withoutCheck(ARTIFACT_CHECKS), 2,
    'a review without its binding'), /coord_reviews: a review binds the current verification/);
  assert.deepEqual(hs.length, 1);
});

test('AE10 integrity lost after acceptance: the decision and its evidence stay; the loss is its own record; nothing re-verifies an accepted version here', async () => {
  const x = await scene(2);
  const { d1, p, gD, gA, v, hs } = x;
  await applied(reviewR(d1, D, p, v, gD));
  await applied(consentC(d1, B, p, v));
  const k = (await applied(decideD(d1, A, p, v, gA))).decision_id;
  const before = { decision: get(d1, 'SELECT * FROM coord_decisions WHERE id = ?1', k), artifacts: decided(d1, k),
    evidence: rows(d1, 'SELECT * FROM coord_decision_evidence ORDER BY review_id, consent_id') };
  await applied(invalidateX(d1, x.V, hs[0], 'snapshot_changed'));
  assert.deepEqual({ decision: get(d1, 'SELECT * FROM coord_decisions WHERE id = ?1', k), artifacts: decided(d1, k),
    evidence: rows(d1, 'SELECT * FROM coord_decision_evidence ORDER BY review_id, consent_id') }, before);
  const h = get(d1, 'SELECT * FROM coord_artifact_verifications WHERE id = ?1', hs[0]);
  assert.equal(h.invalidation, 'snapshot_changed');
  // The accepted version's current set is now incomplete: what 008F.4's publication must check. No new snapshot here:
  // the request is refused for a decided version (renewed evidence for an accepted version is 008F.4's lifecycle).
  assert.deepEqual(verifiedNow(d1, v), [hs[1]]);
  await unchanged(d1, () => verifyR(d1, B, p, v), refused('already_decided'));
  // The decision's evidence rows and the verification row cannot be rewritten or removed.
  for (const sql of ['UPDATE coord_decision_artifacts SET verification_id = verification_id', 'DELETE FROM coord_decision_artifacts',
    `UPDATE coord_artifact_verifications SET invalidated_at = NULL, invalidate_event = NULL, invalidation = NULL WHERE id = '${hs[0]}'`,
    'DELETE FROM coord_artifact_verifications']) {
    assert.throws(() => d1.raw.exec(sql), /coord_/, sql);
  }
  assert.ok(effectOf && liveConsents && verifiedNow);
});

test('AE11 (008F.3 final review) negative reviews follow the same evidence rules: the exact current set, refused otherwise; history kept; reaffirmed on new material; acceptance unchanged by them', async () => {
  const x = await scene(2);
  const { d1, p, gD, gE, gA, v, hs } = x;
  // Each negative recommendation binds exactly the current set (7 statements); a missing, substituted or extra list is
  // refused, the store unchanged.
  const y = await applied(subjectS(d1, B, p, withRefs(2, { title: 'another' })));
  const foreign = await verifyAll(d1, y.version_id, x.V);
  for (const [why, list] of [['one missing', hs.slice(1)], ['one substituted, same count', [hs[0], foreign[0]].sort()],
    ['one extra', [...hs, foreign[0]].sort()], ['another version\'s', foreign]]) {
    await unchanged(d1, () => reviewR(d1, D, p, v, gD, { verdict: 'reject', artifacts: list }), refused('state_changed'), undefined, why);
  }
  const t = sized(d1);
  const wD = (await applied(reviewR(d1, D, p, v, gD, { verdict: 'reject', binding: t }))).review_id;
  const wE = (await applied(reviewR(d1, E, p, v, gE, { verdict: 'revise' }))).review_id;
  assert.deepEqual([t.seen.count, bound(d1, wD), bound(d1, wE)], [7, hs, hs]);
  // Replaced material: the negative reviews stay as they were; a supersession with the same recommendation binding the
  // old set is refused, binding the new one it is a reaffirmation (not no_change); identical again, no_change.
  const now = await replace(x, 'a2.csv', 'snapshot_changed');
  await unchanged(d1, () => supersedeR(d1, D, p, wD, gD, { verdict: 'reject', artifacts: hs }), refused('state_changed'));
  const wD2 = (await applied(supersedeR(d1, D, p, wD, gD, { verdict: 'reject' }))).review_id;
  assert.deepEqual([bound(d1, wD), bound(d1, wD2)], [hs, now]);
  await unchanged(d1, () => supersedeR(d1, D, p, wD2, gD, { verdict: 'reject' }), refused('no_change'));
  // An invalidated, not yet replaced, reference: no verdict of any recommendation until it is verified again.
  await applied(invalidateX(d1, x.V, now[0], 'snapshot_missing'));
  for (const verdict of ['ok', 'revise', 'reject']) {
    await unchanged(d1, () => supersedeR(d1, E, p, wE, gE, { verdict }), refused('artifacts_unverified'), undefined, verdict);
  }
  // A revise decision names no artifacts and counts no review; it is recorded as before.
  await unchanged(d1, () => decideD(d1, A, p, v, gA, { outcome: 'revise', artifacts: hs }), refused('bad_request'));
  const k = (await applied(decideD(d1, A, p, v, gA, { outcome: 'revise' }))).decision_id;
  assert.deepEqual(decided(d1, k), []);
});
