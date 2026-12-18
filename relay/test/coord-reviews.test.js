// Independent scientific reviews (008E.3, coord-reviews.js) over the node:sqlite D1 fake: a first review and its records
// (WR1); authority from the exact grant named, never from membership, ownership or authorship (WR2); independence, the
// kernel's exclusions and the domain's conflicts (WR3); kind, project, version and digest scope (WR4); one identity,
// one chain, however many grants (WR5); supersession (WR6) and withdrawal (WR7) by exact record, history kept; replays
// and unknown outcomes (WR8); strict request fields (WR9); id collisions (WR10); transaction integrity at every
// statement and with defective effects or a bypassed guard (WR11); the module's sources (WR12); withdrawal needing the
// reviewer's current standing but no grant, and the frozen chain (WR13); at most 25 current reviews of a version
// (WR14). Kinds, identities and documents are synthetic (coord-synthetic.js). Evidence: node:sqlite and Node's WebCrypto, one call at a time;
// competing requests are interleaved sequentially, never concurrent.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { COORD } from '../public/_worker.js/config.js';
import { requestFingerprint, requestKey } from '../public/_worker.js/coord-codes.js';
import { isId } from '../public/_worker.js/coord-ids.js';
import { BOOTSTRAP, ENROLLMENT, OPERATOR } from '../public/_worker.js/coord-op.js';
import { leaveProject } from '../public/_worker.js/coord-membership.js';
import { revokeRole } from '../public/_worker.js/coord-roles.js';
import { reviewVersion, supersedeReview, withdrawReview } from '../public/_worker.js/coord-reviews.js';
import { defineDomain, registry } from '../public/_worker.js/coord-domains.js';
import * as states from './coord-states.js';
import { A, B, C, D, DOMAINS, E, F, G, K, OPEN, OWNED, S, SHARED, T0, UNKNOWN, applied, appoint, appointP, count, cred, decideD, digestOf, doc,
  get, losing, member, modRev, nonce, otherForms, project, refused, refusedWhole, reviewers, reviewR, revokeP, rewriting, rows,
  subjectS, supersedeR, unchanged, unsent, versionS, withDraw, withdrawR, withoutCheck, world } from './coord-synthetic.js';

const ID = (p) => `${p}_${'0'.repeat(32)}`;
const TEXT = doc({ title: 'synthetic finding', values: [1, 2, 3] });
const TEXT2 = doc({ title: 'synthetic finding, corrected', values: [1, 2, 4] });
const tables = (d1) => Object.fromEntries(rows(d1, "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
  .map(({ name }) => [name, rows(d1, `SELECT * FROM "${name}" ORDER BY 1`)]));
const changed = (before, after) => Object.keys(after).filter((t) => JSON.stringify(before[t]) !== JSON.stringify(after[t]));
const counting = (d1, sizes) => ({ prepare: (s) => d1.prepare(s), batch: (l) => { sizes.push(l.length); return d1.batch(l); } });
const reviewOf = (d1, w) => get(d1, 'SELECT * FROM coord_reviews WHERE id = ?1', w);
const current = (d1, v) => rows(d1, 'SELECT id, reviewer, verdict FROM coord_current_reviews WHERE version_id = ?1 ORDER BY id', v);
const leave = async (d1, r, p, m, kind = K.owned) => applied(leaveProject(d1, DOMAINS, await cred(r), { kind, project_id: p,
  membership_id: m, nonce: nonce() }));
const revokeKind = async (d1, by, r, role, grant, kind = K.owned) => applied(revokeRole(d1, await cred(by), { kind, rid: r,
  role, grant_id: grant, nonce: nonce() }));
// syn_owned project P owned by B, with C a member; a subject by B attributing C (version v1); D a reviewer of the kind
// (grant gD), E a reviewer of P only (gE); A, the kind's first steward, holds d1.grants.owned.
async function setup() {
  const d1 = await world();
  const p = await project(d1, B);
  const mC = await member(d1, B, p, C);
  const first = await applied(subjectS(d1, B, p, TEXT, { contributors: [C] }));
  const gD = await appoint(d1, A, D, 'reviewer', K.owned);
  const gE = await appointP(d1, A, p, E, 'reviewer');
  return { d1, p, mC, o: first.subject_id, v1: first.version_id, gD, gE };
}

test('WR1 a first review: one event, one record tied to it, under the exact grant named; reviewers and stewards of the kind or project', async () => {
  const { d1, p, v1, gD, gE } = await setup();
  const before = tables(d1);
  const sizes = [];
  const n = nonce();
  const out = await reviewR(d1, D, p, v1, gD, { binding: counting(d1, sizes), nonce: n });
  assert.equal(out.internal.outcome, 'applied');
  const w = out.external.review_id;
  assert.ok(isId('w', w));
  assert.deepEqual(out.external, { ok: true, replay: false, kind: K.owned, project_id: p, version_id: v1, review_id: w });
  assert.deepEqual(sizes, [5]); // guard, diagnosis, the record and its assertion, post-conditions
  const ev = out.internal.event;
  assert.deepEqual({ ...ev, id: null }, { id: null, at: T0, actor: D, subject: null, kind: K.owned, role: 'reviewer',
    code_id: null, grant_id: gD, restriction_id: null, suspension_id: null, gen: null, tv: null, voided: null, project_id: p,
    offer_id: null, membership_id: null, subject_id: null, version_id: v1, digest: digestOf(d1, v1), review_id: w,
    consent_id: null, decision_id: null, executor_id: null, effect_id: null, attempt_id: null, source_id: null,
    verification_id: null, publication_id: null });
  assert.deepEqual(get(d1, 'SELECT action, key, fingerprint FROM coord_events WHERE id = ?1', ev.id), { action: 'review',
    key: await requestKey(n), fingerprint: await requestFingerprint({ action: 'review', principal: D,
      scope: `kind:${K.owned}`, params: { project_id: p, version_id: v1, digest: digestOf(d1, v1), verdict: 'ok',
        grant_id: gD } }) });
  assert.deepEqual(reviewOf(d1, w), { id: w, version_id: v1, reviewer: D, verdict: 'ok', grant_id: gD, role: 'reviewer',
    supersedes: null, created_at: T0, create_event: ev.id });
  assert.deepEqual(changed(before, tables(d1)), ['coord_events', 'coord_reviews']);
  // A reviewer of the project only, and a steward of the kind, each under its own grant; each recommendation.
  const wE = (await applied(reviewR(d1, E, p, v1, gE, { verdict: 'revise' }))).review_id;
  const wA = (await applied(reviewR(d1, A, p, v1, d1.grants.owned, { verdict: 'reject' }))).review_id;
  assert.deepEqual([reviewOf(d1, wE).role, reviewOf(d1, wE).grant_id, reviewOf(d1, wA).role, reviewOf(d1, wA).grant_id],
    ['reviewer', gE, 'steward', d1.grants.owned]);
  assert.deepEqual(current(d1, v1).map((r) => [r.reviewer, r.verdict]).sort(),
    [[A, 'reject'], [D, 'ok'], [E, 'revise']].sort());
  assert.equal(modRev(d1, v1), 3);
  // A project steward reviews too.
  const gF = await appointP(d1, A, p, F, 'steward');
  assert.equal(reviewOf(d1, (await applied(reviewR(d1, F, p, v1, gF))).review_id).role, 'steward');
});

test('WR2 authority is the exact grant named: effective, the caller\'s, covering the project; never membership, ownership or authorship', async () => {
  const { d1, p, v1, gD, gE } = await setup();
  // No grant, another identity's grant, a grant of another kind or another project, an unknown grant.
  const p2 = await project(d1, G);
  const gF2 = await appointP(d1, A, p2, F, 'reviewer');
  const gS = d1.grants.open;
  for (const [who, grant, why] of [[F, ID('g'), 'unknown'], [F, gD, "another's kind grant"], [F, gE, "another's project grant"],
    [F, gF2, 'a grant of another project'], [S, gS, 'a steward grant of another kind'], [C, gD, 'a member, naming a grant'],
    [B, gE, 'the owner, naming a grant']]) {
    await unchanged(d1, () => reviewR(d1, who, p, v1, grant), refused('not_reviewer'), undefined, why);
  }
  // Membership, ownership and authorship confer nothing: neither the owner nor a member has any grant to name.
  assert.equal(count(d1, 'coord_project_authority', `rid IN ('${B}', '${C}') AND project_id = '${p}'`), 0);
  // An ended grant: the project grant revoked, then a new appointment with its own grant.
  await applied(revokeP(d1, A, p, E, 'reviewer', gE));
  await unchanged(d1, () => reviewR(d1, E, p, v1, gE), refused('not_reviewer'));
  const gE2 = await appointP(d1, A, p, E, 'reviewer');
  await applied(reviewR(d1, E, p, v1, gE2));
  // The runner: restricted in the kind, suspended, an outdated credential, revoked. A restriction elsewhere is nothing.
  states.restrict(d1, D, K.owned);
  await unchanged(d1, () => reviewR(d1, D, p, v1, gD), refused('identity_restricted'));
  states.lift(d1, D, K.owned);
  states.restrict(d1, D, K.shared);
  states.suspend(d1, D);
  await unchanged(d1, () => reviewR(d1, D, p, v1, gD), refused('identity_suspended'));
  states.reinstate(d1, D);
  states.rotate(d1, D);
  await unchanged(d1, () => reviewR(d1, D, p, v1, gD), refused('credential_outdated'));
  await applied(reviewR(d1, D, p, v1, gD, { tv: 2 }));
  states.revoke(d1, E);
  await unchanged(d1, () => supersedeR(d1, E, p, get(d1, 'SELECT id FROM coord_reviews WHERE reviewer = ?1', E).id, gE2,
    { verdict: 'reject' }), refused('identity_revoked'));
  // Only a research credential: thrown before anything is sent.
  for (const principal of [BOOTSTRAP, ENROLLMENT, OPERATOR, null, { rid: D, tv: 2 }]) {
    d1.control.calls = 0;
    await assert.rejects(reviewVersion(d1, DOMAINS, principal, { kind: K.owned, project_id: p, version_id: v1,
      digest: digestOf(d1, v1), verdict: 'ok', grant_id: gD, artifacts: [], nonce: nonce() }), TypeError);
    assert.equal(d1.control.calls, 0);
  }
});

test('WR3 independence: never the owner or a contributor of any version of the subject; members and former members as the domain says', async () => {
  const { d1, p, mC, v1, gD } = await setup();
  // The owner, appointed a reviewer of its own kind, and a contributor of the version, a reviewer of the project.
  const gB = await appoint(d1, A, B, 'reviewer', K.owned);
  await unchanged(d1, () => reviewR(d1, B, p, v1, gB), refused('not_independent'), undefined, 'owner');
  // The owner of a subject it never contributed to (C authored it): still not independent.
  const byC = (await applied(subjectS(d1, C, p, TEXT2))).version_id;
  await unchanged(d1, () => reviewR(d1, B, p, byC, gB), refused('not_independent'), undefined, 'owner, no contributor');
  const gC = await appointP(d1, A, p, C, 'reviewer');
  await unchanged(d1, () => reviewR(d1, C, p, v1, gC), refused('not_independent'), undefined, 'attributed member');
  // syn_owned excludes live and former members: G joins, is appointed, then leaves; departure is not independence.
  const mG = await member(d1, B, p, G);
  const gG = await appoint(d1, A, G, 'reviewer', K.owned);
  await unchanged(d1, () => reviewR(d1, G, p, v1, gG), refused('not_independent'), undefined, 'member');
  await leave(d1, G, p, mG);
  await unchanged(d1, () => reviewR(d1, G, p, v1, gG), refused('not_independent'), undefined, 'former member');
  // The attributed contributor C leaves: still a contributor of the subject.
  await leave(d1, C, p, mC);
  await unchanged(d1, () => reviewR(d1, C, p, v1, gC), refused('not_independent'), undefined, 'former contributor');
  // A member, or a former member, of another project is no conflict here.
  const other = await project(d1, F);
  const mDo = await member(d1, F, other, D);
  const wOther = (await applied(reviewR(d1, D, p, v1, gD))).review_id;
  await leave(d1, D, other, mDo);
  await applied(withdrawR(d1, D, p, wOther));
  const gDp = await appointP(d1, A, p, D, 'reviewer');
  await unchanged(d1, () => reviewR(d1, D, p, v1, gDp), refused('review_exists'));
  // A reviewer who joins after reviewing can neither supersede its review nor review again.
  const gH = await appoint(d1, A, F, 'reviewer', K.owned);
  const w = (await applied(reviewR(d1, F, p, v1, gH))).review_id;
  await member(d1, B, p, F);
  await unchanged(d1, () => supersedeR(d1, F, p, w, gH, { verdict: 'revise' }), refused('not_independent'));

  // syn_open (communal, no member conflict): members may review, but never a contributor of any version of the subject.
  const q = (await applied((await import('../public/_worker.js/coord-projects.js')).createProject(d1, DOMAINS,
    await cred(S), { kind: K.open, nonce: nonce() }))).project_id;
  for (const r of [E, F, G]) await member(d1, S, q, r, K.open);
  const os = await applied(subjectS(d1, E, q, TEXT, { kind: K.open }));
  const v2 = (await applied(versionS(d1, F, q, os.subject_id, os.version_id, TEXT2, { kind: K.open }))).version_id;
  const gEo = await appoint(d1, S, E, 'reviewer', K.open);
  const gFo = await appoint(d1, S, F, 'reviewer', K.open);
  const gGo = await appoint(d1, S, G, 'reviewer', K.open);
  await unchanged(d1, () => reviewR(d1, F, q, v2, gFo, { kind: K.open }), refused('not_independent'), undefined, 'creator');
  await unchanged(d1, () => reviewR(d1, E, q, v2, gEo, { kind: K.open }), refused('not_independent'), undefined,
    'earlier-version contributor');
  await applied(reviewR(d1, G, q, v2, gGo, { kind: K.open })); // a member who contributed nothing

  // syn_shared excludes live members only: a former member who contributed nothing may review, one attributed may not.
  const r = (await applied((await import('../public/_worker.js/coord-projects.js')).createProject(d1, DOMAINS,
    await cred(A), { kind: K.shared, nonce: nonce() }))).project_id;
  const mE = await member(d1, A, r, E, K.shared);
  const mF = await member(d1, A, r, F, K.shared);
  const ss = await applied(subjectS(d1, A, r, TEXT, { kind: K.shared, contributors: [E] }));
  const gEs = await appointP(d1, A, r, E, 'reviewer', K.shared);
  const gFs = await appointP(d1, A, r, F, 'reviewer', K.shared);
  await unchanged(d1, () => reviewR(d1, F, r, ss.version_id, gFs, { kind: K.shared }), refused('not_independent'),
    undefined, 'live member');
  await leave(d1, E, r, mE, K.shared);
  await leave(d1, F, r, mF, K.shared);
  await unchanged(d1, () => reviewR(d1, E, r, ss.version_id, gEs, { kind: K.shared }), refused('not_independent'),
    undefined, 'former member, attributed');
  await applied(reviewR(d1, F, r, ss.version_id, gFs, { kind: K.shared }));

  // A domain excluding former members only (another registry for syn_shared): a live member may review, and once it
  // leaves it may not even supersede its review.
  const FORMER = registry(defineDomain({ ...SHARED, conflicts: ['former_members'] }), OWNED, OPEN);
  const t = (await applied((await import('../public/_worker.js/coord-projects.js')).createProject(d1, FORMER,
    await cred(A), { kind: K.shared, nonce: nonce() }))).project_id;
  const mGt = await member(d1, A, t, G, K.shared);
  const tv = (await applied(subjectS(d1, A, t, TEXT2, { kind: K.shared }))).version_id;
  const gGt = await appointP(d1, A, t, G, 'reviewer', K.shared);
  const wGt = (await applied(reviewVersion(d1, FORMER, await cred(G), { kind: K.shared, project_id: t, version_id: tv,
    digest: digestOf(d1, tv), verdict: 'ok', grant_id: gGt, artifacts: [], nonce: nonce() }))).review_id;
  await leave(d1, G, t, mGt, K.shared);
  await unchanged(d1, async () => supersedeReview(d1, FORMER, await cred(G), { kind: K.shared, project_id: t, review_id: wGt,
    digest: digestOf(d1, tv), verdict: 'revise', grant_id: gGt, artifacts: [], nonce: nonce() }), refused('not_independent'));
});

test('WR4 scope: the project of the scope\'s kind, a version of one of its subjects, the version\'s own digest, the undecided head', async () => {
  const { d1, p, o, v1, gD } = await setup();
  const p2 = await project(d1, G);
  const other = await applied(subjectS(d1, G, p2, TEXT));
  // The authority comes first: a caller without it over the named project learns nothing of projects.
  await unchanged(d1, () => reviewR(d1, D, p, v1, gD, { kind: K.shared }), refused('not_reviewer'), undefined,
    'another kind scope: the grant does not cover it');
  const gShared = await appoint(d1, A, D, 'reviewer', K.shared);
  await unchanged(d1, () => reviewR(d1, D, p, v1, gShared, { kind: K.shared }), refused('not_reviewer'), undefined,
    "a grant of the scope's kind over a project of another kind");
  await unchanged(d1, () => reviewR(d1, D, ID('p'), v1, gD), refused('not_reviewer'), undefined, 'no such project');
  await unchanged(d1, () => reviewR(d1, F, ID('p'), v1, gD), refused('not_reviewer'), undefined, 'no grant, no project');
  await unchanged(d1, () => reviewR(d1, D, p, other.version_id, gD), refused('version_not_found'), undefined,
    "a version of another project's subject");
  await unchanged(d1, () => reviewR(d1, D, p, ID('v'), gD, { digest: digestOf(d1, v1) }), refused('version_not_found'));
  await unchanged(d1, () => reviewR(d1, D, p, v1, gD, { digest: `sha256:${'0'.repeat(64)}` }), refused('digest_mismatch'));
  // Identical content in another version is another record: its digest is equal, its id is not this version's.
  const same = await applied(subjectS(d1, B, p, TEXT));
  assert.equal(digestOf(d1, same.version_id), digestOf(d1, v1));
  await applied(reviewR(d1, D, p, same.version_id, gD));
  assert.equal(count(d1, 'coord_reviews', `version_id = '${v1}'`), 0);
  // A later version supersedes v1 for review; a decided head takes no more.
  const v2 = (await applied(versionS(d1, B, p, o, v1, TEXT2))).version_id;
  await unchanged(d1, () => reviewR(d1, D, p, v1, gD), refused('version_superseded'));
  await applied(decideD(d1, A, p, v2, d1.grants.owned, { outcome: 'reject' }));
  await unchanged(d1, () => reviewR(d1, D, p, v2, gD), refused('already_decided'));
});

test('WR5 one identity, one chain per version: several grants never make several reviews', async () => {
  const { d1, p, v1, gD } = await setup();
  const gDp = await appointP(d1, A, p, D, 'reviewer');
  assert.equal(count(d1, 'coord_project_authority', `rid = '${D}' AND project_id = '${p}'`), 2);
  const w = (await applied(reviewR(d1, D, p, v1, gD))).review_id;
  await unchanged(d1, () => reviewR(d1, D, p, v1, gDp), refused('review_exists'));
  // The same recommendation under the other grant is a real change of basis: a supersession, still one current review.
  const w2 = (await applied(supersedeR(d1, D, p, w, gDp))).review_id;
  assert.deepEqual([reviewOf(d1, w2).grant_id, reviewOf(d1, w2).supersedes], [gDp, w]);
  assert.deepEqual(current(d1, v1).map((r) => r.id), [w2]);
  await unchanged(d1, () => supersedeR(d1, D, p, w2, gDp), refused('no_change'));
});

test('WR6 supersession: the exact current review replaced by a new record; history kept; a stale request replaces nothing', async () => {
  const { d1, p, o, v1, gD, gE } = await setup();
  const w1 = (await applied(reviewR(d1, D, p, v1, gD, { verdict: 'revise' }))).review_id;
  const before = reviewOf(d1, w1);
  const stale = nonce();
  const w2 = (await applied(supersedeR(d1, D, p, w1, gD, { verdict: 'ok' }))).review_id;
  assert.notEqual(w2, w1);
  assert.deepEqual(reviewOf(d1, w1), before); // the earlier assessment, unchanged
  assert.deepEqual(reviewOf(d1, w2).supersedes, w1);
  assert.deepEqual(current(d1, v1).map((r) => [r.id, r.verdict]), [[w2, 'ok']]);
  // A request built on w1 after w2 replaced it: refused, w2 untouched, never chained to w2.
  await unchanged(d1, () => supersedeR(d1, D, p, w1, gD, { verdict: 'reject', nonce: stale }), refused('review_not_found'));
  // Another identity's review, an unknown one, one of another project.
  const wE = (await applied(reviewR(d1, E, p, v1, gE))).review_id;
  await unchanged(d1, () => supersedeR(d1, D, p, wE, gD, { verdict: 'reject' }), refused('review_not_found'));
  await unchanged(d1, () => supersedeR(d1, D, p, ID('w'), gD, { verdict: 'reject' }), refused('review_not_found'));
  const p2 = await project(d1, G); // D's kind grant covers p2 too, but w2 is not a review of p2
  await unchanged(d1, () => supersedeR(d1, D, p2, w2, gD, { verdict: 'reject' }), refused('review_not_found'));
  const gD2 = await appointP(d1, A, p2, D, 'reviewer');
  await unchanged(d1, () => supersedeR(d1, D, p, w2, gD2, { verdict: 'reject' }), refused('not_reviewer'), undefined,
    'a grant over another project');
  await unchanged(d1, () => supersedeR(d1, D, p, w2, gD, { verdict: 'ok' }), refused('no_change'));
  await unchanged(d1, () => supersedeR(d1, D, p, w2, gD, { verdict: 'reject', digest: `sha256:${'1'.repeat(64)}` }),
    refused('digest_mismatch'));
  // After a later version or a decision, the chain is closed.
  const v2 = (await applied(versionS(d1, B, p, o, v1, TEXT2))).version_id;
  await unchanged(d1, () => supersedeR(d1, D, p, w2, gD, { verdict: 'reject' }), refused('version_superseded'));
  const x = (await applied(reviewR(d1, D, p, v2, gD))).review_id;
  await applied(decideD(d1, A, p, v2, d1.grants.owned, { outcome: 'revise' }));
  await unchanged(d1, () => supersedeR(d1, D, p, x, gD, { verdict: 'reject' }), refused('already_decided'));
  assert.equal(count(d1, 'coord_reviews'), 4); // w1, w2, E's review and the review of v2
});

test('WR7 withdrawal: the exact current review retracted by a new record, needing no grant; final for that version', async () => {
  const { d1, p, v1, gD, gE } = await setup();
  const w1 = (await applied(reviewR(d1, E, p, v1, gE))).review_id;
  const w2 = (await applied(supersedeR(d1, E, p, w1, gE, { verdict: 'revise' }))).review_id;
  // A withdrawal built on w1 after w2 replaced it retracts nothing.
  await unchanged(d1, () => withdrawR(d1, E, p, w1), refused('review_not_found'));
  // E's grant ends; E can still retract its own assessment.
  await applied(revokeP(d1, A, p, E, 'reviewer', gE));
  const out = await withdrawR(d1, E, p, w2);
  assert.equal(out.internal.outcome, 'applied');
  const x = out.external.review_id;
  assert.deepEqual(reviewOf(d1, x), { id: x, version_id: v1, reviewer: E, verdict: null, grant_id: null, role: null,
    supersedes: w2, created_at: T0, create_event: out.internal.event.id });
  const ev = out.internal.event;
  assert.deepEqual([ev.grant_id, ev.role, ev.digest, ev.version_id, ev.review_id], [null, null, null, v1, x]);
  assert.deepEqual(current(d1, v1), []);
  // Final: nothing follows a withdrawal; no new chain.
  const gE2 = await appointP(d1, A, p, E, 'reviewer');
  await unchanged(d1, () => supersedeR(d1, E, p, x, gE2), refused('review_not_found'));
  await unchanged(d1, () => withdrawR(d1, E, p, x), refused('review_not_found'));
  await unchanged(d1, () => withdrawR(d1, E, p, w2), refused('review_not_found'));
  await unchanged(d1, () => reviewR(d1, E, p, v1, gE2), refused('review_exists'));
  // Another identity's review is never retracted; after a decision nothing is.
  const wD = (await applied(reviewR(d1, D, p, v1, gD))).review_id;
  await unchanged(d1, () => withdrawR(d1, E, p, wD), refused('review_not_found'));
  await applied(decideD(d1, A, p, v1, d1.grants.owned, { outcome: 'reject' }));
  await unchanged(d1, () => withdrawR(d1, D, p, wD), refused('already_decided'));
  assert.deepEqual(rows(d1, 'SELECT id FROM coord_reviews WHERE version_id = ?1 ORDER BY created_at, id', v1).length, 4);
});

test('WR8 replays: answered from the event under the current grant, naming their own records; unknown outcomes', async () => {
  const { d1, p, v1, gD, gE } = await setup();
  const n = nonce();
  assert.deepEqual((await reviewR(d1, D, p, v1, gD, { nonce: n, binding: losing(d1) })).external, UNKNOWN);
  const first = await reviewR(d1, D, p, v1, gD, { nonce: n });
  assert.equal(first.internal.outcome, 'replayed');
  const w = first.external.review_id;
  assert.equal(count(d1, 'coord_reviews'), 1);
  // A supersession lost, then the chain moves on: its replay names its own record and writes nothing.
  const sn = nonce();
  assert.deepEqual((await supersedeR(d1, D, p, w, gD, { verdict: 'revise', nonce: sn, binding: losing(d1) })).external,
    UNKNOWN);
  const w2 = get(d1, 'SELECT id FROM coord_reviews WHERE supersedes = ?1', w).id;
  await applied(supersedeR(d1, D, p, w2, gD, { verdict: 'reject' }));
  const before = tables(d1);
  const again = await supersedeReview(d1, DOMAINS, await cred(D), { kind: K.owned, project_id: p, review_id: w,
    digest: digestOf(d1, v1), verdict: 'revise', grant_id: gD, artifacts: [], nonce: sn });
  assert.deepEqual(again.external, { ok: true, replay: true, kind: K.owned, project_id: p, version_id: v1, review_id: w2 });
  assert.deepEqual(tables(d1), before);
  await unchanged(d1, async () => supersedeReview(d1, DOMAINS, await cred(D), { kind: K.owned, project_id: p, review_id: w2,
    digest: digestOf(d1, v1), verdict: 'revise', grant_id: gD, artifacts: [], nonce: sn }), refused('request_reused'));
  // The same nonce with anything else is request_reused.
  for (const over of [{ verdict: 'reject' }, { grant_id: gE }, { digest: `sha256:${'0'.repeat(64)}` }]) {
    await unchanged(d1, () => reviewR(d1, D, p, v1, gD, { nonce: n, ...over }), refused('request_reused'), undefined,
      JSON.stringify(over));
  }
  // A replay needs the grant now: after it ends, the committed review is not acknowledged (nor undone). A withdrawal
  // needs none.
  const wE = (await applied(reviewR(d1, E, p, v1, gE))).review_id;
  const wn = nonce();
  await applied(withdrawR(d1, E, p, wE, { nonce: wn }));
  const en = nonce();
  await revokeKind(d1, A, D, 'reviewer', gD);
  await unchanged(d1, () => reviewR(d1, D, p, v1, gD, { nonce: n }), refused('not_reviewer'));
  assert.equal(count(d1, 'coord_reviews', `reviewer = '${D}'`), 3);
  await applied(revokeP(d1, A, p, E, 'reviewer', gE));
  assert.equal((await withdrawR(d1, E, p, wE, { nonce: wn })).internal.outcome, 'replayed');
  // After a decision the state a review consumed is gone, yet its replay is acknowledged while the grant stands.
  const gG = await appoint(d1, A, G, 'reviewer', K.owned);
  const gn = nonce();
  await applied(reviewR(d1, G, p, v1, gG, { nonce: gn }));
  await applied(decideD(d1, A, p, v1, d1.grants.owned, { outcome: 'reject' }));
  assert.equal((await reviewR(d1, G, p, v1, gG, { nonce: gn })).internal.outcome, 'replayed');
  // Never sent: unknown, nothing changed; the identical request then applies once.
  const p2 = await project(d1, B);
  const s2 = await applied(subjectS(d1, B, p2, TEXT));
  await unchanged(d1, () => reviewR(d1, G, p2, s2.version_id, gG, { nonce: en, binding: unsent(d1) }), UNKNOWN);
  assert.equal((await reviewR(d1, G, p2, s2.version_id, gG, { nonce: en })).internal.outcome, 'applied');
});

test('WR9 strict request fields: every other form is refused whole before anything is sent; a fixed recommendation vocabulary', async () => {
  const { d1, p, v1, gD } = await setup();
  const w = (await applied(reviewR(d1, D, p, v1, gD))).review_id;
  const digest = digestOf(d1, v1);
  const extras = { reviewer: D, role: 'reviewer', report: digest, supersedes: w, rid: D, weight: 2, domain: K.open,
    verified: true, decision: 'accept', independent: true };
  for (const [op, valid] of [
    [reviewVersion, { kind: K.owned, project_id: p, version_id: v1, digest, verdict: 'ok', grant_id: gD, artifacts: [], nonce: nonce() }],
    [supersedeReview, { kind: K.owned, project_id: p, review_id: w, digest, verdict: 'revise', grant_id: gD, artifacts: [], nonce: nonce() }],
    [withdrawReview, { kind: K.owned, project_id: p, review_id: w, nonce: nonce() }]]) {
    const { forms, reads } = otherForms(valid, { ...extras, ...(op === reviewVersion ? { review_id: w } : { version_id: v1 }) });
    for (const [why, input] of forms) {
      await refusedWhole(d1, async () => op(d1, DOMAINS, await cred(D), input), `${op.name} ${why}`);
    }
    assert.equal(reads.n, 0);
    const bad = [{ kind: 'Syn_owned' }, { project_id: 'p_1' }, { nonce: 'n' }, { kind: 7 }];
    if (op !== withdrawReview) {
      bad.push(...['OK', 'accept', 'approve', 'withdrawn', 'veto', '', null, 1].map((verdict) => ({ verdict })),
        { digest: digest.slice(7) }, { digest: digest.toUpperCase() }, { digest: `${digest}0` }, { grant_id: ID('c') },
        { grant_id: null });
    }
    if (op === reviewVersion) bad.push({ version_id: ID('o') }, { version_id: w });
    else bad.push({ review_id: v1 }, { review_id: ID('n') });
    for (const over of bad) {
      await refusedWhole(d1, async () => op(d1, DOMAINS, await cred(D), { ...valid, ...over }), `${op.name} ${JSON.stringify(over)}`);
    }
  }
});

test('WR10 a drawn id already taken is id_collision, definite, changing nothing', async () => {
  const { d1, p, v1, gD, gE } = await setup();
  const first = await withDraw(1, async () => applied(reviewR(d1, D, p, v1, gD)));
  assert.equal(first.review_id, `w_${'07'.repeat(16)}`);
  await unchanged(d1, () => withDraw(1, () => reviewR(d1, E, p, v1, gE)), refused('id_collision'));
  await unchanged(d1, () => withDraw(1, () => supersedeR(d1, D, p, first.review_id, gD, { verdict: 'reject' })),
    refused('id_collision'));
  await unchanged(d1, () => withDraw(1, () => withdrawR(d1, D, p, first.review_id)), refused('id_collision'));
});

test('WR11 a failure at any statement, a defective effect or a bypassed guard aborts the whole change; nothing remains', async () => {
  const { d1, p, v1, gD, gE } = await setup();
  const w = (await applied(reviewR(d1, E, p, v1, gE))).review_id;
  for (const [label, run] of [
    ['review', (n) => reviewR(d1, D, p, v1, gD, { nonce: n })],
    ['supersede', (n) => supersedeR(d1, E, p, w, gE, { verdict: 'reject', nonce: n })],
    ['withdraw', (n) => withdrawR(d1, E, p, w, { nonce: n })]]) {
    for (let at = 1; at < 5; at += 1) {
      d1.control.between = (i) => { if (i === at) throw new Error('fail'); };
      try { await unchanged(d1, () => run(nonce()), UNKNOWN, undefined, `${label} ${at}`); } finally { d1.control.between = null; }
    }
  }
  // Effects that do not write what was asked, rewritten in the SQL the operation sends: each aborts the batch. Every
  // bound value stays referenced (coalesce(nullif(x, x), ...)), so the store binds the statement as sent and only the
  // protection under test can refuse it.
  const effect = (from, to) => (s) => (s.startsWith('INSERT INTO coord_reviews') ? s.replace(from, to) : s);
  for (const [why, change] of [
    ['another recommendation', effect(/ev\.actor, (\?\d+), ev\.grant_id/, "ev.actor, coalesce(nullif($1, $1), 'reject'), ev.grant_id")],
    ['another reviewer', effect(/ev\.version_id, ev\.actor,/, `ev.version_id, '${G}',`)],
    ['another grant', effect(/, ev\.grant_id, ev\.role,/, `, '${gE}', ev.role,`)],
    ['no record', effect(/FROM coord_events AS ev WHERE (.*)$/, 'FROM coord_events AS ev WHERE $1 AND 0')],
    ['as a supersession', effect(/ev\.role, NULL, ev\.at/, `ev.role, '${w}', ev.at`)]]) {
    await unchanged(d1, () => reviewR(d1, D, p, v1, gD, { binding: rewriting(d1, change) }), UNKNOWN, undefined, why);
  }
  await unchanged(d1, () => supersedeR(d1, E, p, w, gE, { verdict: 'reject', binding: rewriting(d1,
    effect(/ev\.role, (\?\d+), ev\.at/, 'ev.role, nullif($1, $1), ev.at')) }), UNKNOWN, undefined, 'supersession unchained');
  // The guard's own checks removed (withoutCheck: the guard's top-level checks, by structure, not by their text):
  // migration 0008's rules refuse the owner as reviewer, a grant the reviewer does not hold (the event made to carry
  // D's grant for F), and a review of a decided version, on their own.
  const gB = await appoint(d1, A, B, 'reviewer', K.owned);
  await unchanged(d1, () => reviewR(d1, B, p, v1, gB, { binding: rewriting(d1, withoutCheck(/^\(NOT \(\(p\.owner IS/)) }),
    UNKNOWN, undefined, 'independence rule');
  const asD = (s) => withoutCheck(/^\(a\.grant_id IS NOT NULL\)$/)(s).replace('(a.grant_id)', `('${gD}')`)
    .replace('(a.role)', "('reviewer')");
  await unchanged(d1, () => reviewR(d1, F, p, v1, gD, { binding: rewriting(d1, asD) }), UNKNOWN, undefined, 'authority rule');
  await applied(decideD(d1, A, p, v1, d1.grants.owned, { outcome: 'reject' }));
  await unchanged(d1, () => reviewR(d1, D, p, v1, gD, { binding: rewriting(d1, withoutCheck(/hd\.version_id = v\.id/)) }),
    UNKNOWN, undefined, 'open rule');
  assert.equal(count(d1, 'coord_reviews'), 1);
});

test('WR12 coord-reviews.js and coord-eligibility.js: imports, the one table written, no update or delete, off every route', () => {
  const dir = new URL('../public/_worker.js/', import.meta.url);
  const source = (f) => readFileSync(new URL(f, dir), 'utf8');
  const text = source('coord-reviews.js');
  assert.deepEqual([...text.matchAll(/from\s+['"]\.\/([\w.-]+)['"]/g)].map((m) => m[1]).sort(), ['config.js',
    'coord-codes.js', 'coord-domains.js', 'coord-eligibility.js', 'coord-fields.js', 'coord-ids.js', 'coord-op.js',
    'research-auth.js']);
  assert.deepEqual([...new Set([...text.matchAll(/INSERT INTO (\w+)/g)].map((m) => m[1]))].sort(), ['coord_review_artifacts',
    'coord_reviews']); // 008F.3: the verifications a review binds
  const eligibility = source('coord-eligibility.js');
  assert.deepEqual([...eligibility.matchAll(/from\s+['"]\.\/([\w.-]+)['"]/g)].map((m) => m[1]), ['coord-authority.js']);
  for (const [f, t] of [['coord-reviews.js', text], ['coord-eligibility.js', eligibility]]) {
    assert.doesNotMatch(t, /\b(UPDATE|DELETE|REPLACE|UPSERT)\b|ON CONFLICT|console\.|\bfetch\(|Date\.now|RELAY_KV|\bimport\(/, f);
    assert.doesNotMatch(t, /unixepoch\(\s*[^)\s]|\b(datetime|julianday|strftime)\(|CURRENT_(TIME|DATE|TIMESTAMP)/i, f);
    assert.ok(t.split('\n').length <= 300, f);
  }
  assert.doesNotMatch(eligibility, /\bINSERT\b/);
  const reached = new Set();
  for (const todo = ['index.js']; todo.length;) {
    const f = todo.pop();
    if (reached.has(f)) continue;
    reached.add(f);
    for (const m of source(f).matchAll(/\bfrom\s+['"]\.\/([\w.-]+\.js)['"]/g)) todo.push(m[1]);
  }
  assert.ok(reached.has('relay.js') && reached.has('coord.js'));
  for (const f of ['coord-reviews.js', 'coord-eligibility.js']) assert.ok(!reached.has(f), f);
});

test('WR13 withdrawal needs no grant but the reviewer\'s current standing; a stale one retracts nothing; a decision or later version freezes the chain', async () => {
  const { d1, p, o, v1, gD } = await setup();
  const w = (await applied(reviewR(d1, D, p, v1, gD))).review_id;
  // The runner's checks hold for a withdrawal as for any change (D7 kept): restricted in the kind, suspended, an
  // outdated credential each refuse it, changing nothing; a restriction in another kind is nothing.
  states.restrict(d1, D, K.owned);
  await unchanged(d1, () => withdrawR(d1, D, p, w), refused('identity_restricted'));
  states.lift(d1, D, K.owned);
  states.suspend(d1, D);
  await unchanged(d1, () => withdrawR(d1, D, p, w), refused('identity_suspended'));
  states.reinstate(d1, D);
  states.rotate(d1, D);
  await unchanged(d1, () => withdrawR(d1, D, p, w), refused('credential_outdated'));
  // A stale withdrawal, built on w after a supersession replaced it, never retracts the replacement.
  const w2 = (await applied(supersedeR(d1, D, p, w, gD, { verdict: 'revise', tv: 2 }))).review_id;
  await unchanged(d1, () => withdrawR(d1, D, p, w, { tv: 2 }), refused('review_not_found'));
  assert.deepEqual(current(d1, v1).map((r) => r.id), [w2]);
  // The grant ended: the withdrawal needs none, so it is applied while the reviewer stays in good standing.
  states.restrict(d1, D, K.shared);
  await revokeKind(d1, A, D, 'reviewer', gD);
  const x = (await applied(withdrawR(d1, D, p, w2, { tv: 2 }))).review_id;
  assert.equal(reviewOf(d1, x).supersedes, w2);
  // Frozen after a later version: no record of v1 is written by anyone; after a decision of v2, none of v2.
  const gE = await appoint(d1, A, E, 'reviewer', K.owned);
  const v2 = (await applied(versionS(d1, B, p, o, v1, TEXT2))).version_id;
  await unchanged(d1, () => reviewR(d1, E, p, v1, gE), refused('version_superseded'));
  const wE = (await applied(reviewR(d1, E, p, v2, gE))).review_id;
  await applied(decideD(d1, A, p, v2, d1.grants.owned, { outcome: 'reject' }));
  for (const [why, run] of [['supersede', () => supersedeR(d1, E, p, wE, gE, { verdict: 'reject' })],
    ['withdraw', () => withdrawR(d1, E, p, wE)]]) {
    await unchanged(d1, run, refused('already_decided'), undefined, why);
  }
  assert.equal(count(d1, 'coord_reviews'), 4); // w, w2, the withdrawal and E's review of v2, each as written
});

test('WR14 capacity: at most 25 current reviews of a version; a first review beyond them is review_limit; supersession and withdrawal never; a withdrawal frees a place', async () => {
  const { d1, p, o, v1 } = await setup();
  const many = await reviewers(d1, 27);
  const ws = [];
  for (const [r, g] of many.slice(0, 25)) {
    ws.push((await applied(reviewR(d1, r, p, v1, g, { verdict: ['ok', 'revise', 'reject'][ws.length % 3] }))).review_id);
  }
  assert.equal(current(d1, v1).length, COORD.limits.reviews);
  const [r25, g25] = many[25];
  const [r26, g26] = many[26];
  await unchanged(d1, () => reviewR(d1, r25, p, v1, g25), refused('review_limit'));
  // An identity with a record on the version is review_exists, whatever the count.
  const [r0, g0] = many[0];
  await unchanged(d1, () => reviewR(d1, r0, p, v1, g0), refused('review_exists'));
  // At 25 a supersession is not limited; a withdrawal is not, and frees a place for another identity (the withdrawn
  // reviewer stays out of this version for good).
  const s0 = (await applied(supersedeR(d1, r0, p, ws[0], g0, { verdict: 'revise' }))).review_id;
  await applied(withdrawR(d1, r0, p, s0));
  assert.equal(current(d1, v1).length, 24);
  await unchanged(d1, () => reviewR(d1, r0, p, v1, g0), refused('review_exists'));
  await applied(reviewR(d1, r25, p, v1, g25));
  await unchanged(d1, () => reviewR(d1, r26, p, v1, g26), refused('review_limit'));
  // The guard's check removed, as a defective guard would be: migration 0008 refuses alone, and nothing remains.
  await unchanged(d1, () => reviewR(d1, r26, p, v1, g26, { binding: rewriting(d1, withoutCheck(/coord_current_reviews AS cr/)) }),
    UNKNOWN);
  // Another version has its own places.
  const v2 = (await applied(versionS(d1, B, p, o, v1, TEXT2))).version_id;
  await applied(reviewR(d1, r26, p, v2, g26));
});
