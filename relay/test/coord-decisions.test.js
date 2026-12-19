// Scientific decisions (008E.3, coord-decisions.js) over the node:sqlite D1 fake: an independent acceptance and its
// records (DC1); qualifying reviews, counted by distinct identity, no veto (DC2); reviewer and decider separate (DC3);
// owners, contributors and members never decide (DC4); reviews requalified at the decision through their own grant
// (DC5); the decider's own standing (DC6); exact-version consent at the decision (DC7); stale review and consent state
// (DC8); competing decisions, one per version (DC9); a historical decision against later changes (DC10); external
// artifacts, reviewed and accepted only on verified material since 008F.3 (DC11); revise and reject (DC12); replays and unknown outcomes (DC13); strict request fields (DC14); id
// collisions (DC15); transaction integrity at every statement, with defective effects and with a bypassed guard
// (DC16); the module's sources (DC17); an unresolved acceptance across a reviewer's eligibility changes (DC18), across
// membership changes (DC19) and across a consenter's standing and the accepted agreement texts (DC20); supporting
// evidence apart from the complete moderation history (DC21); evidence capacity (DC22). Kinds, identities and documents
// are synthetic (coord-synthetic.js). Evidence: node:sqlite and Node's WebCrypto, one call at a time; competing
// requests are interleaved sequentially, never concurrent.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { COORD } from '../public/_worker.js/config.js';
import { isId, newId } from '../public/_worker.js/coord-ids.js';
import { requestFingerprint, requestKey } from '../public/_worker.js/coord-codes.js';
import { defineDomain, registry } from '../public/_worker.js/coord-domains.js';
import { createProject } from '../public/_worker.js/coord-projects.js';
import { leaveProject } from '../public/_worker.js/coord-membership.js';
import { revokeRole } from '../public/_worker.js/coord-roles.js';
import { grantConsent } from '../public/_worker.js/coord-consent.js';
import { decideVersion, MAX_EVIDENCE } from '../public/_worker.js/coord-decisions.js';
import * as states from './coord-states.js';
import { snapshotter, sourced, verifyAll, withRefs } from './coord-artifact-synthetic.js';
import { A, AGREEMENT, B, C, D, DOMAINS, E, F, G, K, OLD_AGREEMENT, OPEN, OWNED, S, SHARED, T0, UNKNOWN, applied, appoint, appointP,
  consentC, consentRev, count, cred, decideD, digestOf, doc, get, late, withoutCheck, liveConsents, losing, member, modRev, nonce,
  okReviews, otherForms, project, refused, refusedWhole, renounceP, reviewers, reviewR, revokeP, rewriting, rid, rows, subjectS,
  supersedeR, unchanged, unsent, versionS, withDraw, withdrawC, withdrawR, world } from './coord-synthetic.js';

const ID = (p) => `${p}_${'0'.repeat(32)}`;
const TEXT = doc({ title: 'synthetic finding', values: [1, 2, 3] });
const TEXT2 = doc({ title: 'synthetic finding, corrected', values: [1, 2, 4] });
const tables = (d1) => Object.fromEntries(rows(d1, "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
  .map(({ name }) => [name, rows(d1, `SELECT * FROM "${name}" ORDER BY 1`)]));
const changed = (before, after) => Object.keys(after).filter((t) => JSON.stringify(before[t]) !== JSON.stringify(after[t]));
const counting = (d1, sizes) => ({ prepare: (s) => d1.prepare(s), batch: (l) => { sizes.push(l.length); return d1.batch(l); } });
const decisionOf = (d1, v) => get(d1, 'SELECT * FROM coord_decisions WHERE version_id = ?1', v);
const evidenceOf = (d1, k) => rows(d1, 'SELECT x.review_id, x.consent_id FROM coord_decision_evidence AS x '
  + 'JOIN coord_decisions AS d ON d.decide_event = x.decide_event WHERE d.id = ?1 ORDER BY x.review_id, x.consent_id', k);
const leave = async (d1, r, p, m, kind = K.owned) => applied(leaveProject(d1, DOMAINS, await cred(r), { kind, project_id: p,
  membership_id: m, nonce: nonce() }));
const revokeKind = async (d1, by, r, role, grant, kind = K.owned) => applied(revokeRole(d1, await cred(by), { kind, rid: r,
  role, grant_id: grant, nonce: nonce() }));
// An acceptance naming exactly the evidence given (both ascending), at the current moderation revision unless named.
const accept = (d1, by, p, v, grant, reviews, consents, over = {}) => decideD(d1, by, p, v, grant,
  { reviews: [...reviews].sort(), consents: [...consents].sort(), ...over });
// syn_owned project P owned by B, with C a member; a subject by B attributing C (version v1); D a reviewer of the kind
// (gD), E a reviewer of P only (gE); A, the kind's first steward, holds gA; F a steward of P only (gF).
async function setup() {
  const d1 = await world();
  const p = await project(d1, B);
  const mC = await member(d1, B, p, C);
  const first = await applied(subjectS(d1, B, p, TEXT, { contributors: [C] }));
  const gD = await appoint(d1, A, D, 'reviewer', K.owned);
  const gE = await appointP(d1, A, p, E, 'reviewer');
  const gF = await appointP(d1, A, p, F, 'steward');
  return { d1, p, mC, o: first.subject_id, v1: first.version_id, gA: d1.grants.owned, gD, gE, gF };
}
// v1 reviewed 'ok' by D and consented by its owner B: the evidence of an acceptance. Returns {wD, cB}.
async function ready(x) {
  const wD = (await applied(reviewR(x.d1, D, x.p, x.v1, x.gD))).review_id;
  const cB = (await applied(consentC(x.d1, B, x.p, x.v1))).consent_id;
  return { wD, cB };
}
// An acceptance a steward builds now and sends later unchanged (DC18 to DC20): one input, one nonce, the moderation
// revision now and the evidence lists given, or else the current ok reviews of others and the live consents as an
// authorized read gives them now; sent under the registry given, DOMAINS unless named.
async function built(d1, by, p, v, grant, { kind = K.owned, reviews = okReviews(d1, v, by), consents = liveConsents(d1, v) } = {}) {
  const input = Object.freeze({ kind, project_id: p, version_id: v, outcome: 'accept', reason: '', grant_id: grant,
    rev: modRev(d1, v), reviews: [...reviews].sort(), consents: [...consents].sort(), artifacts: [], nonce: nonce() });
  const by_ = await cred(by);
  return { input, send: (domains = DOMAINS) => decideVersion(d1, domains, by_, input) };
}
// The built request refused as stale: state_changed, every table as it was.
const staleAs = (d1, r, why, domains = DOMAINS) => unchanged(d1, () => r.send(domains), refused('state_changed'), undefined, why);
// The built request decided exactly as built: its revision, and as evidence exactly the reviews and consents it named.
async function decidedAsBuilt(d1, r, domains = DOMAINS) {
  const k = (await applied(r.send(domains))).decision_id;
  assert.deepEqual(get(d1, 'SELECT rev, reviews, consents FROM coord_decisions WHERE id = ?1', k), { rev: r.input.rev,
    reviews: r.input.reviews.length, consents: r.input.consents.length });
  const ev = evidenceOf(d1, k);
  assert.deepEqual([ev.map((e) => e.review_id).filter(Boolean).sort(), ev.map((e) => e.consent_id).filter(Boolean).sort()],
    [r.input.reviews, r.input.consents]);
  return k;
}

test('DC1 an independent acceptance: one event writes the evidence, then the decision; exact records; 7 statements', async () => {
  const x = await setup();
  const { d1, p, v1, gA } = x;
  const { wD, cB } = await ready(x);
  const before = tables(d1);
  const sizes = [];
  const n = nonce();
  const out = await accept(d1, A, p, v1, gA, [wD], [cB], { binding: counting(d1, sizes), nonce: n });
  assert.equal(out.internal.outcome, 'applied');
  const k = out.external.decision_id;
  assert.ok(isId('k', k));
  assert.deepEqual(out.external, { ok: true, replay: false, kind: K.owned, project_id: p, version_id: v1, decision_id: k,
    outcome: 'accept' });
  assert.deepEqual(sizes, [7]); // guard, diagnosis, evidence and decision with their assertions, post-conditions
  const ev = out.internal.event;
  assert.deepEqual({ ...ev, id: null }, { id: null, at: T0, actor: A, subject: null, kind: K.owned, role: 'steward',
    code_id: null, grant_id: gA, restriction_id: null, suspension_id: null, gen: null, tv: null, voided: null, project_id: p,
    offer_id: null, membership_id: null, subject_id: null, version_id: v1, digest: null, review_id: null, consent_id: null,
    decision_id: k, executor_id: null, effect_id: null, attempt_id: null, source_id: null,
    verification_id: null, publication_id: null });
  assert.deepEqual(get(d1, 'SELECT action, key, fingerprint FROM coord_events WHERE id = ?1', ev.id), { action: 'decide',
    key: await requestKey(n), fingerprint: await requestFingerprint({ action: 'decide', principal: A,
      scope: `kind:${K.owned}`, params: { project_id: p, version_id: v1, outcome: 'accept', reason: '', grant_id: gA, rev: 2,
        reviews: JSON.stringify([wD]), consents: JSON.stringify([cB]) } }) });
  assert.deepEqual(decisionOf(d1, v1), { id: k, version_id: v1, decider: A, grant_id: gA, outcome: 'accept', reason: null,
    rev: 2, reviews: 1, consents: 1, decided_at: T0, decide_event: ev.id });
  assert.deepEqual(evidenceOf(d1, k), [{ review_id: null, consent_id: cB }, { review_id: wD, consent_id: null }]);
  assert.deepEqual(changed(before, tables(d1)), ['coord_decision_evidence', 'coord_decisions', 'coord_events']);
  // A steward of the project only decides another version alike; nothing about publication is written anywhere.
  const s2 = await applied(subjectS(d1, B, p, TEXT2));
  await applied(reviewR(d1, E, p, s2.version_id, x.gE));
  await applied(consentC(d1, B, p, s2.version_id));
  const k2 = (await applied(decideD(d1, F, p, s2.version_id, x.gF))).decision_id;
  assert.equal(get(d1, 'SELECT grant_id FROM coord_decisions WHERE id = ?1', k2).grant_id, x.gF);
  // (008F.4) The publication tables exist since 0011; a decision writes none of their rows and no effect.
  for (const t of ['coord_publications', 'coord_publication_evidence', 'coord_projection_generations', 'coord_effects']) {
    assert.equal(count(d1, t), 0, t);
  }
});

test('DC2 acceptance needs the domain\'s number of distinct independent reviewers with a current ok review; a negative review vetoes nothing', async () => {
  const x = await setup();
  const { d1, p, v1, gA, gD, gE } = x;
  const cB = (await applied(consentC(d1, B, p, v1))).consent_id;
  await unchanged(d1, () => accept(d1, A, p, v1, gA, [], [cB]), refused('reviews_insufficient'));
  const wD = (await applied(reviewR(d1, D, p, v1, gD, { verdict: 'revise' }))).review_id;
  await unchanged(d1, () => accept(d1, A, p, v1, gA, [], [cB]), refused('reviews_insufficient'), undefined, 'revise');
  await applied(supersedeR(d1, D, p, wD, gD, { verdict: 'ok' }));
  // An independent 'reject' beside it: the steward adjudicates; the revision proves the decider saw it.
  await applied(reviewR(d1, E, p, v1, gE, { verdict: 'reject' }));
  const k = (await applied(decideD(d1, A, p, v1, gA))).decision_id;
  assert.equal(decisionOf(d1, v1).reviews, 1);
  assert.equal(evidenceOf(d1, k).filter((r) => r.review_id).length, 1);

  // syn_open needs two distinct reviewers: one identity holding a kind and a project reviewer grant is one.
  const q = (await applied(createProject(d1, DOMAINS, await cred(S), { kind: K.open, nonce: nonce() }))).project_id;
  await member(d1, S, q, G, K.open);
  const qv = (await applied(subjectS(d1, G, q, TEXT, { kind: K.open }))).version_id;
  const gDo = await appoint(d1, S, D, 'reviewer', K.open);
  await appointP(d1, S, q, D, 'reviewer', K.open);
  const gEo = await appoint(d1, S, E, 'reviewer', K.open);
  const dq = (await applied(reviewR(d1, D, q, qv, gDo, { kind: K.open }))).review_id;
  assert.equal(count(d1, 'coord_project_authority', `rid = '${D}' AND project_id = '${q}'`), 2);
  await unchanged(d1, () => decideD(d1, S, q, qv, d1.grants.open, { kind: K.open }), refused('reviews_insufficient'));
  await applied(reviewR(d1, E, q, qv, gEo, { kind: K.open }));
  const kq = (await applied(decideD(d1, S, q, qv, d1.grants.open, { kind: K.open }))).decision_id;
  assert.deepEqual(decisionOf(d1, qv).consents, 0); // syn_open requires nobody's consent
  assert.ok(evidenceOf(d1, kq).some((r) => r.review_id === dq));
});

test('DC3 reviewer and decider are distinct identities: the decider\'s own review never counts, under any grant', async () => {
  const x = await setup();
  const { d1, p, v1, gA, gF } = x;
  const cB = (await applied(consentC(d1, B, p, v1))).consent_id;
  const wA = (await applied(reviewR(d1, A, p, v1, gA))).review_id;
  // A's own review is not counted for A, nor can A name it.
  await unchanged(d1, () => accept(d1, A, p, v1, gA, [], [cB]), refused('reviews_insufficient'));
  await unchanged(d1, () => accept(d1, A, p, v1, gA, [wA], [cB]), refused('state_changed'));
  // For another steward, A's review counts: two distinct identities.
  const k = (await applied(accept(d1, F, p, v1, gF, [wA], [cB]))).decision_id;
  assert.deepEqual(evidenceOf(d1, k).map((r) => r.review_id).filter(Boolean), [wA]);
  // A steward that reviewed may still decide on others' reviews; its own stays out of the evidence.
  const s2 = await applied(subjectS(d1, B, p, TEXT2));
  const v2 = s2.version_id;
  await applied(reviewR(d1, F, p, v2, gF));
  const wD = (await applied(reviewR(d1, D, p, v2, x.gD))).review_id;
  const c2 = (await applied(consentC(d1, B, p, v2))).consent_id;
  assert.deepEqual(okReviews(d1, v2, F), [wD]);
  const k2 = (await applied(accept(d1, F, p, v2, gF, [wD], [c2]))).decision_id;
  assert.deepEqual(evidenceOf(d1, k2).map((r) => r.review_id).filter(Boolean), [wD]);
});

test('DC4 never the owner, a contributor of any version of the subject, or a member the domain excludes, whatever its grants', async () => {
  const x = await setup();
  const { d1, p, mC, v1 } = x;
  const { wD, cB } = await ready(x);
  const gB = await appointP(d1, A, p, B, 'steward');
  await unchanged(d1, () => accept(d1, B, p, v1, gB, [wD], [cB]), refused('not_independent'), undefined, 'owner');
  // The owner of a subject it never contributed to (C authored it): still not independent.
  const byC = (await applied(subjectS(d1, C, p, TEXT2))).version_id;
  await unchanged(d1, () => decideD(d1, B, p, byC, gB, { outcome: 'reject' }), refused('not_independent'), undefined,
    'owner, no contributor');
  const gC = await appoint(d1, A, C, 'steward', K.owned);
  await unchanged(d1, () => accept(d1, C, p, v1, gC, [wD], [cB]), refused('not_independent'), undefined, 'contributor');
  await leave(d1, C, p, mC);
  await unchanged(d1, () => accept(d1, C, p, v1, gC, [wD], [cB]), refused('not_independent'), undefined, 'contributor left');
  const mG = await member(d1, B, p, G);
  const gG = await appointP(d1, A, p, G, 'steward');
  await unchanged(d1, () => accept(d1, G, p, v1, gG, [wD], [cB]), refused('not_independent'), undefined, 'member');
  await leave(d1, G, p, mG);
  await unchanged(d1, () => accept(d1, G, p, v1, gG, [wD], [cB]), refused('not_independent'), undefined, 'former member');
  // A contributor of an earlier version only (syn_open: E authored v1, F authored v2; E then made a steward of the kind).
  const q = (await applied(createProject(d1, DOMAINS, await cred(S), { kind: K.open, nonce: nonce() }))).project_id;
  await member(d1, S, q, E, K.open);
  await member(d1, S, q, F, K.open);
  const s = await applied(subjectS(d1, E, q, TEXT, { kind: K.open }));
  const qv2 = (await applied(versionS(d1, F, q, s.subject_id, s.version_id, TEXT2, { kind: K.open }))).version_id;
  const gEo = await appoint(d1, S, E, 'steward', K.open);
  await unchanged(d1, () => decideD(d1, E, q, qv2, gEo, { kind: K.open, outcome: 'reject' }), refused('not_independent'),
    undefined, 'earlier-version contributor');
  // Refused for revise and reject too: independence is not only for acceptance.
  await unchanged(d1, () => decideD(d1, B, p, v1, gB, { outcome: 'reject' }), refused('not_independent'));
  assert.equal(count(d1, 'coord_decisions'), 0);
});

test('DC5 every review is requalified at the decision, through the exact grant it was made under; history is kept', async () => {
  const x = await setup();
  const { d1, p, v1, gA, gD } = x;
  const { wD, cB } = await ready(x);
  const gDp = await appointP(d1, A, p, D, 'reviewer'); // another grant of D's over P
  // The review's own grant revoked: not counted, though D still reviews P through gDp (decided 2026-12-16).
  await revokeKind(d1, A, D, 'reviewer', gD);
  await unchanged(d1, () => accept(d1, A, p, v1, gA, [wD], [cB]), refused('state_changed'));
  await unchanged(d1, () => accept(d1, A, p, v1, gA, [], [cB]), refused('reviews_insufficient'));
  // Re-appointment does not revive it either; a new assessment under the new grant does.
  const gD2 = await appoint(d1, A, D, 'reviewer', K.owned);
  await unchanged(d1, () => accept(d1, A, p, v1, gA, [wD], [cB]), refused('state_changed'));
  const w2 = (await applied(supersedeR(d1, D, p, wD, gD2))).review_id;
  // Restriction or suspension of the reviewer: not counted meanwhile; counted again once its grant is effective again.
  states.restrict(d1, D, K.owned);
  await unchanged(d1, () => accept(d1, A, p, v1, gA, [w2], [cB]), refused('state_changed'));
  states.lift(d1, D, K.owned);
  states.suspend(d1, D);
  await unchanged(d1, () => accept(d1, A, p, v1, gA, [w2], [cB]), refused('state_changed'));
  states.reinstate(d1, D);
  // Joining the project after reviewing: a conflict now; leaving does not end it (former member).
  const mD = await member(d1, B, p, D);
  await unchanged(d1, () => accept(d1, A, p, v1, gA, [w2], [cB]), refused('state_changed'));
  await leave(d1, D, p, mD);
  await unchanged(d1, () => accept(d1, A, p, v1, gA, [w2], [cB]), refused('state_changed'));
  await unchanged(d1, () => accept(d1, A, p, v1, gA, [], [cB]), refused('reviews_insufficient'));
  // A permanently revoked reviewer's review never counts again; E's review, independent and authorized, does.
  const wE = (await applied(reviewR(d1, E, p, v1, x.gE))).review_id;
  states.revoke(d1, E);
  await unchanged(d1, () => accept(d1, A, p, v1, gA, [wE], [cB]), refused('state_changed'));
  const gG = await appoint(d1, A, G, 'reviewer', K.owned);
  const wG = (await applied(reviewR(d1, G, p, v1, gG))).review_id;
  const k = (await applied(accept(d1, A, p, v1, gA, [wG], [cB]))).decision_id;
  assert.deepEqual(evidenceOf(d1, k).map((r) => r.review_id).filter(Boolean), [wG]);
  assert.equal(count(d1, 'coord_reviews', `version_id = '${v1}'`), 4); // every assessment kept
  assert.ok(gDp);
});

test('DC6 the decider: an effective steward grant of its own over the project, a current credential, active and unrestricted', async () => {
  const x = await setup();
  const { d1, p, v1, gA, gD, gF } = x;
  const { wD, cB } = await ready(x);
  // Neither a reviewer grant nor membership, ownership or authorship decides; nor another's grant; nor no grant.
  for (const [who, grant, why] of [[D, gD, 'a reviewer grant'], [G, gA, "another's grant"], [G, ID('g'), 'unknown'],
    [S, d1.grants.open, 'a steward of another kind'], [C, gF, 'a member']]) {
    await unchanged(d1, () => accept(d1, who, p, v1, grant, [wD], [cB]), refused('not_steward'), undefined, why);
  }
  const p2 = await project(d1, G);
  const gF2 = await appointP(d1, A, p2, F, 'steward');
  await unchanged(d1, () => accept(d1, F, p, v1, gF2, [wD], [cB]), refused('not_steward'), undefined, 'another project');
  await unchanged(d1, () => accept(d1, F, ID('p'), v1, gF, [wD], [cB]), refused('not_steward'), undefined, 'no project');
  await unchanged(d1, () => accept(d1, F, p, v1, gF, [wD], [cB], { kind: K.shared }), refused('not_steward'), undefined,
    'another kind scope');
  // The runner's checks, and an ended grant.
  states.restrict(d1, F, K.owned);
  await unchanged(d1, () => accept(d1, F, p, v1, gF, [wD], [cB]), refused('identity_restricted'));
  states.lift(d1, F, K.owned);
  states.suspend(d1, F);
  await unchanged(d1, () => accept(d1, F, p, v1, gF, [wD], [cB]), refused('identity_suspended'));
  states.reinstate(d1, F);
  states.rotate(d1, F);
  await unchanged(d1, () => accept(d1, F, p, v1, gF, [wD], [cB]), refused('credential_outdated'));
  await applied(revokeP(d1, A, p, F, 'steward', gF));
  await unchanged(d1, () => accept(d1, F, p, v1, gF, [wD], [cB], { tv: 2 }), refused('not_steward'));
  states.revoke(d1, G);
  await unchanged(d1, () => accept(d1, G, p, v1, gA, [wD], [cB]), refused('identity_revoked'));
  await unchanged(d1, () => accept(d1, A, p, v1, gA, [wD], [cB], { version_id: ID('v') }), refused('version_not_found'));
  const p3 = await project(d1, B);
  const other = await applied(subjectS(d1, B, p3, TEXT));
  await unchanged(d1, () => accept(d1, A, p, other.version_id, gA, [], []), refused('version_not_found'));
  assert.equal(count(d1, 'coord_decisions'), 0);
});

test('DC7 the consent of every identity the domain requires, live, to this exact version, under a text the domain still accepts', async () => {
  const x = await setup();
  const { d1, p, o, v1, gA, gD } = x;
  const wD = (await applied(reviewR(d1, D, p, v1, gD))).review_id;
  await unchanged(d1, () => accept(d1, A, p, v1, gA, [wD], []), refused('consent_missing'));
  const c1 = (await applied(consentC(d1, B, p, v1, { agreement: OLD_AGREEMENT }))).consent_id;
  // The domain stops accepting the earlier text (another registry, same kind): that consent no longer counts.
  const strict = registry(defineDomain({ ...OWNED, agreements: [AGREEMENT] }), OPEN, SHARED);
  const strictly = async (reviews, consents) => decideVersion(d1, strict, await cred(A), { kind: K.owned, project_id: p,
    version_id: v1, outcome: 'accept', reason: '', grant_id: gA, rev: modRev(d1, v1), reviews, consents, artifacts: [],
    nonce: nonce() });
  await unchanged(d1, () => strictly([wD], [c1]), refused('state_changed'));
  await unchanged(d1, () => strictly([wD], []), refused('consent_missing'));
  // Withdrawn: not counted; a stale list naming it is state_changed; a replacement is a new record.
  await applied(withdrawC(d1, B, p, c1));
  await unchanged(d1, () => accept(d1, A, p, v1, gA, [wD], [c1]), refused('state_changed'));
  await unchanged(d1, () => accept(d1, A, p, v1, gA, [wD], []), refused('consent_missing'));
  const c2 = (await applied(consentC(d1, B, p, v1))).consent_id;
  // The owner restricted in the kind: its consent counts for nothing meanwhile.
  states.restrict(d1, B, K.owned);
  await unchanged(d1, () => accept(d1, A, p, v1, gA, [wD], [c2]), refused('state_changed'));
  states.lift(d1, B, K.owned);
  // A consent to another version with identical content never counts here.
  const v2 = (await applied(versionS(d1, B, p, o, v1, TEXT, { contributors: [] }))).version_id;
  assert.equal(digestOf(d1, v2), digestOf(d1, v1));
  const wD2 = (await applied(reviewR(d1, D, p, v2, gD))).review_id;
  await unchanged(d1, () => accept(d1, A, p, v2, gA, [wD2], [c2]), refused('state_changed'));
  await unchanged(d1, () => accept(d1, A, p, v2, gA, [wD2], []), refused('consent_missing'));
  const c3 = (await applied(consentC(d1, B, p, v2))).consent_id;
  await applied(accept(d1, A, p, v2, gA, [wD2], [c3]));
  // syn_shared needs the owner's and every contributor's: the owner alone is not enough. A revoked contributor's
  // consent never counts again, so that version can then never be accepted.
  const r = (await applied(createProject(d1, DOMAINS, await cred(A), { kind: K.shared, nonce: nonce() }))).project_id;
  await member(d1, A, r, E, K.shared);
  const rv = (await applied(subjectS(d1, A, r, TEXT, { kind: K.shared, contributors: [E] }))).version_id;
  const gG = await appoint(d1, A, G, 'reviewer', K.shared);
  const gS = await appoint(d1, A, S, 'steward', K.shared);
  const wG = (await applied(reviewR(d1, G, r, rv, gG, { kind: K.shared }))).review_id;
  const cA = (await applied(consentC(d1, A, r, rv, { kind: K.shared, agreement: 'syn_shared/1' }))).consent_id;
  await unchanged(d1, () => accept(d1, S, r, rv, gS, [wG], [cA], { kind: K.shared }), refused('consent_missing'));
  const cE = (await applied(consentC(d1, E, r, rv, { kind: K.shared, agreement: 'syn_shared/1' }))).consent_id;
  states.revoke(d1, E);
  await unchanged(d1, () => accept(d1, S, r, rv, gS, [wG], [cA, cE], { kind: K.shared }), refused('state_changed'));
  await unchanged(d1, () => accept(d1, S, r, rv, gS, [wG], [cA], { kind: K.shared }), refused('consent_missing'));
});

test('DC8 a request built on another review or consent state is refused, never decided on evidence its decider did not see', async () => {
  const x = await setup();
  const { d1, p, v1, gA, gD, gE } = x;
  const { wD, cB } = await ready(x);
  const rev = modRev(d1, v1);
  const stale = (why, over = {}) => unchanged(d1, () => accept(d1, A, p, v1, gA, [wD], [cB], { rev, ...over }),
    refused('state_changed'), undefined, why);
  // Each transition moves the moderation revision, in the same second (the clock never moves here).
  const wE = (await applied(reviewR(d1, E, p, v1, gE, { verdict: 'reject' }))).review_id;
  await stale('a new review');
  const after = [];
  const steps = [
    ['a supersession', async () => applied(supersedeR(d1, E, p, wE, gE, { verdict: 'revise' }))],
    ['a withdrawal of a review', async () => applied(withdrawR(d1, E, p, get(d1,
      'SELECT id FROM coord_current_reviews WHERE reviewer = ?1', E).id))],
    ['a withdrawal of consent', async () => applied(withdrawC(d1, B, p, cB))],
    ['a replacement consent', async () => applied(consentC(d1, B, p, v1))]];
  for (const [why, step] of steps) {
    const r = modRev(d1, v1);
    await step();
    after.push(r);
    await unchanged(d1, () => decideD(d1, A, p, v1, gA, { rev: r }), refused('state_changed'), undefined, why);
  }
  assert.deepEqual(after, [rev + 1, rev + 2, rev + 3, rev + 4]);
  // The current revision with evidence that is not the qualifying set: another record of the same count.
  const cB2 = liveConsents(d1, v1)[0];
  const wG = (await applied(reviewR(d1, G, p, v1, await appoint(d1, A, G, 'reviewer', K.owned)))).review_id;
  for (const [why, reviews, consents] of [
    ['one of two qualifying reviews', [wD], [cB2]], ['a non-qualifying review instead', [wD, wE], [cB2]],
    ['a withdrawn consent instead', [wD, wG], [cB]], ['an unknown review', [wD, ID('w')], [cB2]],
    ['no consent named', [wD, wG], []], ['an extra consent', [wD, wG], [cB, cB2]]]) {
    await unchanged(d1, () => accept(d1, A, p, v1, gA, reviews, consents), refused('state_changed'), undefined, why);
  }
  await applied(accept(d1, A, p, v1, gA, [wD, wG], [cB2]));
});

test('DC9 competing decisions: one final adjudication per version; the second is already_decided, never another decision', async () => {
  const x = await setup();
  const { d1, p, o, v1, gA, gF } = x;
  const { wD, cB } = await ready(x);
  await applied(accept(d1, A, p, v1, gA, [wD], [cB]));
  for (const outcome of ['accept', 'revise', 'reject']) {
    await unchanged(d1, () => decideD(d1, F, p, v1, gF, { outcome, ...(outcome === 'accept' ? { reviews: [wD],
      consents: [cB] } : {}) }), refused('already_decided'), undefined, outcome);
  }
  // Interleaved: a competitor commits after the second request's checks, before its batch runs.
  const v2 = (await applied(versionS(d1, B, p, o, v1, TEXT2))).version_id;
  await unchanged(d1, () => decideD(d1, F, p, v1, gF, { outcome: 'reject' }), refused('already_decided'));
  await applied(reviewR(d1, D, p, v2, x.gD));
  await applied(consentC(d1, B, p, v2));
  const second = await decideD(d1, F, p, v2, gF, { outcome: 'reject', binding: late(d1, () => decideD(d1, A, p, v2, gA)) });
  assert.deepEqual(second.external, refused('already_decided'));
  assert.deepEqual([count(d1, 'coord_decisions', `version_id = '${v2}'`), decisionOf(d1, v2).outcome], [1, 'accept']);
  // A version superseded before the decision: version_superseded.
  const v3 = (await applied(versionS(d1, B, p, o, v2, TEXT))).version_id;
  const s = await applied(subjectS(d1, B, p, TEXT2));
  await applied(versionS(d1, B, p, s.subject_id, s.version_id, TEXT));
  await unchanged(d1, () => decideD(d1, A, p, s.version_id, gA, { outcome: 'reject' }), refused('version_superseded'));
  assert.ok(v3);
});

test('DC10 a decision is historical: later withdrawal, lost authority or a new version change nothing; acknowledgement needs authority now', async () => {
  const x = await setup();
  const { d1, p, o, v1, gD, gF } = x;
  const { wD, cB } = await ready(x);
  const n = nonce();
  const k = (await applied(accept(d1, F, p, v1, gF, [wD], [cB], { nonce: n }))).decision_id;
  const decision = decisionOf(d1, v1);
  const evidence = evidenceOf(d1, k);
  const again = async () => decideVersion(d1, DOMAINS, await cred(F), { kind: K.owned, project_id: p, version_id: v1,
    outcome: 'accept', reason: '', grant_id: gF, rev: 2, reviews: [wD], consents: [cB], artifacts: [], nonce: n });
  // Consent withdrawn, the reviewer's grant revoked, a new version: the decision and its evidence stay as they were, and
  // its acknowledgement does not depend on what the decision consumed.
  await applied(withdrawC(d1, B, p, cB));
  await revokeKind(d1, A, D, 'reviewer', gD);
  await applied(versionS(d1, B, p, o, v1, TEXT2));
  assert.deepEqual([decisionOf(d1, v1), evidenceOf(d1, k)], [decision, evidence]);
  const before = tables(d1);
  const out = await again();
  assert.deepEqual(out.external, { ok: true, replay: true, kind: K.owned, project_id: p, version_id: v1, decision_id: k,
    outcome: 'accept' });
  assert.deepEqual(tables(d1), before);
  // The decider's grant ends: the acknowledgement is refused; the decision stands; the refusal tells nothing more.
  await applied(revokeP(d1, A, p, F, 'steward', gF));
  await unchanged(d1, again, refused('not_steward'));
  assert.deepEqual(decisionOf(d1, v1), decision);
  // Nothing updates or deletes a decision or its evidence (the database refuses; DX7, DX8).
  assert.throws(() => d1.raw.prepare("UPDATE coord_decisions SET outcome = 'reject'").run());
  assert.throws(() => d1.raw.prepare('DELETE FROM coord_decision_evidence').run());
});

test('DC11 a version declaring external artifacts is reviewed and accepted only on verified material (008F.3); revise and reject remain', async () => {
  // Before 008F.3 such a version was never accepted (0008), and its URL locator was accepted at creation. Now its one
  // locator class is drive:file, a review verdict and an acceptance wait for the current verification of every
  // reference (coord-artifact-review.test.js shows both once verified), and consent binds the digest alone.
  const x = await setup();
  const { d1, p, gA, gD } = x;
  await sourced(d1, p); // 008F.3 final review: artifact-bearing versions need a live source
  const s = await applied(subjectS(d1, B, p, withRefs(1, { title: 'with data' })));
  const v = s.version_id;
  assert.equal(get(d1, 'SELECT artifacts FROM coord_versions WHERE id = ?1', v).artifacts, 1);
  await unchanged(d1, () => reviewR(d1, D, p, v, gD), refused('artifacts_unverified'));
  const cB = (await applied(consentC(d1, B, p, v))).consent_id;
  await unchanged(d1, () => accept(d1, A, p, v, gA, [], [cB]), refused('artifacts_unverified'));
  // No field claims a verification: an extra one is bad_request (DC14).
  await applied(decideD(d1, A, p, v, gA, { outcome: 'revise' }));
  assert.equal(decisionOf(d1, v).outcome, 'revise');
});

test('DC12 revise and reject: a reason from the fixed list, no evidence; a later version is adjudicated afresh', async () => {
  const x = await setup();
  const { d1, p, o, v1, gA } = x;
  await unchanged(d1, () => decideD(d1, A, p, v1, gA, { outcome: 'reject', reason: 'boring' }), refused('reason_unsupported'), 0);
  for (const [why, over] of [['no reason', { outcome: 'reject', reason: '' }], ['a reason for accept', { reason: 'methods' }],
    ['evidence for reject', { outcome: 'reject', reviews: [ID('w')] }], ['consent for revise', { outcome: 'revise',
      consents: [ID('n')] }], ['a malformed reason', { outcome: 'reject', reason: 'Methods' }]]) {
    await unchanged(d1, () => decideD(d1, A, p, v1, gA, over), refused('bad_request'), 0, why);
  }
  // No review or consent is needed; none is counted.
  const k = (await applied(decideD(d1, A, p, v1, gA, { outcome: 'revise', reason: 'evidence' }))).decision_id;
  assert.deepEqual(decisionOf(d1, v1), { id: k, version_id: v1, decider: A, grant_id: gA, outcome: 'revise',
    reason: 'evidence', rev: 0, reviews: 0, consents: 0, decided_at: T0, decide_event: decisionOf(d1, v1).decide_event });
  assert.deepEqual(evidenceOf(d1, k), []);
  // A request for revision: the next version is reviewed and decided on its own.
  const v2 = (await applied(versionS(d1, B, p, o, v1, TEXT2))).version_id;
  for (const reason of ['scope', 'methods', 'presentation', 'integrity', 'other']) {
    const s = await applied(subjectS(d1, B, p, doc({ reason })));
    await applied(decideD(d1, A, p, s.version_id, gA, { outcome: 'reject', reason }));
  }
  await applied(reviewR(d1, D, p, v2, x.gD));
  await applied(consentC(d1, B, p, v2));
  assert.equal((await applied(decideD(d1, A, p, v2, gA))).outcome, 'accept');
});

test('DC13 replays: answered from the event under current authority, naming their own decision; unknown outcomes', async () => {
  const x = await setup();
  const { d1, p, v1, gA, gF } = x;
  const { wD, cB } = await ready(x);
  const n = nonce();
  assert.deepEqual((await accept(d1, A, p, v1, gA, [wD], [cB], { nonce: n, binding: losing(d1) })).external, UNKNOWN);
  const out = await accept(d1, A, p, v1, gA, [wD], [cB], { nonce: n, rev: 2 });
  assert.equal(out.internal.outcome, 'replayed');
  assert.equal(count(d1, 'coord_decisions'), 1);
  // The same nonce with any other parameter: request_reused, never a second decision.
  for (const over of [{ reviews: [] }, { consents: [] }, { rev: 3 }, { grant_id: gF }, { outcome: 'reject', reason: 'other',
    reviews: [], consents: [] }]) {
    await unchanged(d1, () => accept(d1, A, p, v1, gA, [wD], [cB], { nonce: n, rev: 2, ...over }), refused('request_reused'),
      undefined, JSON.stringify(over).slice(0, 40));
  }
  // Never sent: unknown, nothing changed; the identical request then applies once.
  const s = await applied(subjectS(d1, B, p, TEXT2));
  const m = nonce();
  await unchanged(d1, () => decideD(d1, A, p, s.version_id, gA, { outcome: 'reject', nonce: m, binding: unsent(d1) }), UNKNOWN);
  assert.equal((await decideD(d1, A, p, s.version_id, gA, { outcome: 'reject', nonce: m })).internal.outcome, 'applied');
  assert.equal((await decideD(d1, A, p, s.version_id, gA, { outcome: 'reject', nonce: m })).internal.outcome, 'replayed');
});

test('DC14 strict request fields: every other form is refused whole before anything is sent; evidence lists in one spelling', async () => {
  const x = await setup();
  const { d1, p, v1, gA } = x;
  const { wD, cB } = await ready(x);
  const valid = { kind: K.owned, project_id: p, version_id: v1, outcome: 'accept', reason: '', grant_id: gA, rev: 2,
    reviews: [wD], consents: [cB], artifacts: [], nonce: nonce() };
  const extras = { decider: A, minimum: 0, verified: true, artifacts_verified: true, publish: true, veto: false,
    decider_may_review: true, domain: K.open, review_id: wD, consent_id: cB, decision_id: ID('k') };
  const { forms, reads } = otherForms(valid, extras);
  for (const [why, input] of forms) {
    await refusedWhole(d1, async () => decideVersion(d1, DOMAINS, await cred(A), input), why);
  }
  assert.equal(reads.n, 0);
  const many = (prefix, n) => Array.from({ length: n }, (_, i) => `${prefix}_${String(i).padStart(32, '0')}`);
  for (const over of [{ kind: 'Syn_owned' }, { project_id: 'p_1' }, { version_id: wD }, { outcome: 'approve' },
    { outcome: 'Accept' }, { outcome: null }, { reason: null }, { grant_id: wD }, { rev: -1 }, { rev: 1.5 }, { rev: '2' },
    { reviews: wD }, { reviews: [cB] }, { reviews: [wD, wD] }, { reviews: [ID('w').replace(/0$/, '1'), ID('w')] },
    { consents: [wD] }, { consents: null }, { reviews: many('w', MAX_EVIDENCE + 1) },
    { reviews: Object.assign([wD], { extra: 1 }) }, { reviews: [, wD] }, { nonce: 'n' }, // eslint-disable-line no-sparse-arrays
    // 008F.3: the artifact list, in the same one spelling
    { artifacts: null }, { artifacts: [wD] }, { artifacts: [ID('h'), ID('h')] }, { artifacts: many('h', MAX_EVIDENCE + 1) },
    { artifacts: ID('h') }, { outcome: 'reject', reason: 'other', reviews: [], consents: [], artifacts: [ID('h')] }]) {
    await refusedWhole(d1, async () => decideVersion(d1, DOMAINS, await cred(A), { ...valid, ...over }),
      JSON.stringify(over).slice(0, 60));
  }
  assert.equal(MAX_EVIDENCE, 25);
  assert.ok(JSON.stringify(many('w', MAX_EVIDENCE)).length <= 1024);
});

test('DC15 a drawn id already taken is id_collision, definite, changing nothing', async () => {
  const x = await setup();
  const { d1, p, v1, gA } = x;
  const first = await withDraw(1, async () => applied(decideD(d1, A, p, v1, gA, { outcome: 'reject' })));
  assert.equal(first.decision_id, `k_${'07'.repeat(16)}`);
  const s = await applied(subjectS(d1, B, p, TEXT2));
  await unchanged(d1, () => withDraw(1, () => decideD(d1, A, p, s.version_id, gA, { outcome: 'reject' })),
    refused('id_collision'));
});

test('DC16 a failure at any statement, a defective effect or a bypassed guard aborts the whole decision; nothing remains', async () => {
  const x = await setup();
  const { d1, p, v1, gA, gD, gE } = x;
  const { wD, cB } = await ready(x);
  const wE = (await applied(reviewR(d1, E, p, v1, gE))).review_id;
  const gG = await appoint(d1, A, G, 'reviewer', K.owned);
  const wG = (await applied(reviewR(d1, G, p, v1, gG))).review_id;
  const named = [wD, wE].sort();
  const EQUALITY = withoutCheck(/json_each\(\?\d+\)\) = \(SELECT count/);
  for (let at = 1; at < 7; at += 1) {
    d1.control.between = (i) => { if (i === at) throw new Error('fail'); };
    try { await unchanged(d1, () => accept(d1, A, p, v1, gA, [wD, wE, wG], [cB]), UNKNOWN, undefined, `at ${at}`); }
    finally { d1.control.between = null; }
  }
  const evidenceFx = (from, to) => (s) => (s.startsWith('INSERT INTO coord_decision_evidence') ? s.replace(from, to) : s);
  const decisionFx = (from, to) => (s) => (s.startsWith('INSERT INTO coord_decisions') ? s.replace(from, to) : s);
  // The guard sees the named set; the effects write something else. Every bound value stays referenced, so the store
  // binds each statement as sent and only the protection under test can refuse it.
  const all = [wD, wE, wG].sort();
  for (const [why, change, reviews] of [
    ['a named review dropped', evidenceFx(/FROM json_each\((\?\d+)\) AS j,/, "FROM json_each(json_remove($1, '$[0]')) AS j,"), all],
    ['a review written twice', evidenceFx(/FROM json_each\((\?\d+)\) AS j,/, "FROM json_each(json_insert($1, '$[#]', json_extract($1, '$[0]'))) AS j,"), all],
    ['another qualifying review substituted, same count', evidenceFx(/FROM json_each\((\?\d+)\) AS j,/,
      `FROM json_each(json_set($1, '$[0]', '${all.find((w) => !named.includes(w))}')) AS j,`), named],
    ['the consent dropped', evidenceFx(/FROM json_each\((\?\d+)\) AS k,/, "FROM json_each(json_remove($1, '$[0]')) AS k,"), all],
    ['another outcome recorded', decisionFx(/ev\.grant_id, (\?\d+),/, "ev.grant_id, coalesce(nullif($1, $1), 'reject'),"), all],
    ['a review count one short', decisionFx(/(\?\d+), (\?\d+), (\?\d+), ev\.at/, '$1, $2 - 1, $3, ev.at'), all],
    ['another revision recorded', decisionFx(/(\?\d+), (\?\d+), (\?\d+), ev\.at/, '$1 + 1, $2, $3, ev.at'), all],
    ['no decision row', decisionFx(/FROM coord_events AS ev WHERE (.*)$/, 'FROM coord_events AS ev WHERE $1 AND 0'), all]]) {
    if (why.includes('substituted')) {
      // The decider names two of three qualifying reviews: refused by the guard (the set is not the qualifying set), so
      // the guard's equality is removed too, as a defective guard would.
      await unchanged(d1, () => accept(d1, A, p, v1, gA, reviews, [cB], { binding: rewriting(d1, (s) => change(EQUALITY(s))) }),
        UNKNOWN, undefined, why);
    } else {
      await unchanged(d1, () => accept(d1, A, p, v1, gA, reviews, [cB], { binding: rewriting(d1, change) }), UNKNOWN,
        undefined, why);
    }
  }
  // A rejection recorded with another reason than asked: only the decision's post-condition notices.
  const s0 = await applied(subjectS(d1, B, p, TEXT2));
  await unchanged(d1, () => decideD(d1, A, p, s0.version_id, gA, { outcome: 'reject', binding: rewriting(d1,
    decisionFx(/nullif\((\?\d+), ''\)/, "coalesce(nullif($1, $1), 'other')")) }), UNKNOWN, undefined, 'another reason recorded');
  // A consent substituted at the same count: C, a contributor the domain does not require, consented in raw SQL (a
  // labelled state no operation writes; 0008 lets a contributor consent). Only the named-consents post-condition
  // notices that the evidence is not what was named.
  const cev = { id: newId('e'), key: randomBytes(32).toString('hex'), fingerprint: randomBytes(32).toString('hex'),
    attempt: randomUUID(), at: T0, actor: C, action: 'consent_grant', kind: K.owned, project_id: p, version_id: v1,
    consent_id: newId('n'), digest: digestOf(d1, v1) };
  d1.raw.prepare(`INSERT INTO coord_events (${Object.keys(cev).join(', ')}) VALUES (${Object.keys(cev).map(() => '?').join(', ')})`)
    .run(...Object.values(cev));
  d1.raw.prepare("INSERT INTO coord_consents (id, version_id, rid, purpose, agreement, granted_at, grant_event) "
    + "VALUES (?1, ?2, ?3, 'publication', ?4, ?5, ?6)").run(cev.consent_id, v1, C, AGREEMENT, T0, cev.id);
  await unchanged(d1, () => accept(d1, A, p, v1, gA, all, [cB], { binding: rewriting(d1, evidenceFx(/FROM json_each\((\?\d+)\) AS k,/,
    `FROM json_each(json_set($1, '$[0]', '${cev.consent_id}')) AS k,`)) }), UNKNOWN, undefined,
  'another consent substituted, same count');
  // The guard's own checks removed: migration 0008's rules refuse each on their own.
  const gB = await appointP(d1, A, p, B, 'steward');
  await unchanged(d1, () => accept(d1, B, p, v1, gB, all, [cB], { binding: rewriting(d1, withoutCheck(/^\(NOT \(\(p\.owner IS/)) }),
    UNKNOWN, undefined, 'the owner deciding');
  await unchanged(d1, () => accept(d1, A, p, v1, gA, all, [cB], { rev: 1, binding: rewriting(d1,
    withoutCheck(/FROM coord_reviews WHERE version_id = v\.id\) \+/)) }), UNKNOWN, undefined, 'a stale revision');
  await revokeKind(d1, A, G, 'reviewer', gG);
  await unchanged(d1, () => accept(d1, A, p, v1, gA, all, [cB], { binding: rewriting(d1, EQUALITY) }), UNKNOWN,
    undefined, 'a review whose grant ended');
  await applied(withdrawC(d1, B, p, cB));
  await unchanged(d1, () => accept(d1, A, p, v1, gA, named, [cB], { binding: rewriting(d1,
    (q) => withoutCheck(/AS need WHERE NOT EXISTS/)(EQUALITY(q))) }), UNKNOWN, undefined, 'a withdrawn consent');
  // 008F.3: an artifact-bearing version verified, and reviewed on that material (LABELLED synthetic evidence); with the
  // guard's artifact checks bypassed, an acceptance naming none of its verifications aborts before commit (0010's
  // replacement of 0008's artifact rule, and the post-conditions).
  await sourced(d1, p);
  const V = await snapshotter(d1);
  const s = await applied(subjectS(d1, B, p, withRefs(1)));
  await verifyAll(d1, s.version_id, V);
  const w = (await applied(reviewR(d1, D, p, s.version_id, gD))).review_id;
  const c = (await applied(consentC(d1, B, p, s.version_id))).consent_id;
  await unchanged(d1, () => accept(d1, A, p, s.version_id, gA, [w], [c], { artifacts: [], binding: rewriting(d1,
    withoutCheck(/FROM coord_artifact_verifications AS h WHERE h\.version_id = v\.id/)) }), UNKNOWN, undefined, 'artifacts');
  const bare = (await applied(subjectS(d1, B, p, doc({ title: 'unreviewed' })))).version_id;
  const cBare = (await applied(consentC(d1, B, p, bare))).consent_id;
  await unchanged(d1, () => decideD(d1, A, p, bare, gA, { reviews: [], consents: [cBare], binding: rewriting(d1,
    withoutCheck(/count\(DISTINCT reviewer\)/)) }), UNKNOWN, undefined, 'no review at all');
  assert.equal(count(d1, 'coord_decisions'), 0);
});

test('DC17 coord-decisions.js: its imports, the two tables written, no update or delete, off every route', () => {
  const dir = new URL('../public/_worker.js/', import.meta.url);
  const source = (f) => readFileSync(new URL(f, dir), 'utf8');
  const text = source('coord-decisions.js');
  assert.deepEqual([...text.matchAll(/from\s+['"]\.\/([\w.-]+)['"]/g)].map((m) => m[1]).sort(), ['config.js',
    'coord-codes.js', 'coord-domains.js', 'coord-eligibility.js', 'coord-fields.js', 'coord-ids.js', 'coord-op.js',
    'research-auth.js']);
  assert.deepEqual([...new Set([...text.matchAll(/INSERT INTO (\w+)/g)].map((m) => m[1]))].sort(),
    ['coord_decision_artifacts', 'coord_decision_evidence', 'coord_decisions']);
  assert.doesNotMatch(text, /\b(UPDATE|DELETE|REPLACE|UPSERT)\b|ON CONFLICT|console\.|\bfetch\(|Date\.now|RELAY_KV|\bimport\(/);
  const code = text.split('\n').filter((l) => !l.trimStart().startsWith('//')).join('\n');
  assert.doesNotMatch(code, /publish|outbox|drive|\bfetch\(/i);
  assert.ok(text.split('\n').length <= 300);
  const reached = new Set();
  for (const todo = ['index.js']; todo.length;) {
    const f = todo.pop();
    if (reached.has(f)) continue;
    reached.add(f);
    for (const m of source(f).matchAll(/\bfrom\s+['"]\.\/([\w.-]+\.js)['"]/g)) todo.push(m[1]);
  }
  assert.ok(reached.has('relay.js') && !reached.has('coord-decisions.js'));
});

test('DC18 an unresolved acceptance across a reviewer\'s eligibility: the same evidence eligible again is decided; another set, or an ended grant, never', async () => {
  const x = await setup();
  const { d1, p, gA, gD, gE } = x;
  let i = 0;
  const fresh = async () => { i += 1; return (await applied(subjectS(d1, B, p, doc({ title: 'transition', i })))).version_id; };
  // The reviewer restricted in the kind after the request is built, the restriction lifted before it arrives: no review
  // record or consent moved, the qualifying set is the named one again, so it is decided as built (current state,
  // decided 2026-12-16; no global eligibility revision). While restricted it was refused, changing nothing.
  let v = await fresh();
  await applied(reviewR(d1, D, p, v, gD));
  await applied(consentC(d1, B, p, v));
  let r = await built(d1, A, p, v, gA);
  states.restrict(d1, D, K.owned);
  await staleAs(d1, r, 'reviewer restricted');
  states.lift(d1, D, K.owned);
  await decidedAsBuilt(d1, r);
  // Suspended, then reinstated: alike. Neither ends a grant (008D), so the exact grant is effective again.
  v = await fresh();
  await applied(reviewR(d1, D, p, v, gD));
  await applied(consentC(d1, B, p, v));
  r = await built(d1, A, p, v, gA);
  states.suspend(d1, D);
  await staleAs(d1, r, 'reviewer suspended');
  states.reinstate(d1, D);
  await decidedAsBuilt(d1, r);
  // Intervening changes that leave the qualifying set and the revision as they were: the qualifying reviewer restricted
  // in another kind, the non-qualifying reviewer restricted here, a new grant, a review of another version.
  v = await fresh();
  await applied(reviewR(d1, D, p, v, gD));
  const wE = (await applied(reviewR(d1, E, p, v, gE, { verdict: 'reject' }))).review_id;
  await applied(consentC(d1, B, p, v));
  r = await built(d1, A, p, v, gA);
  assert.equal(r.input.reviews.length, 1);
  states.restrict(d1, D, K.shared);
  states.restrict(d1, E, K.owned);
  const gG = await appoint(d1, A, G, 'reviewer', K.owned);
  await applied(reviewR(d1, G, p, await fresh(), gG));
  await decidedAsBuilt(d1, r);
  states.lift(d1, D, K.shared);
  states.lift(d1, E, K.owned);
  assert.equal(get(d1, 'SELECT verdict FROM coord_current_reviews WHERE id = ?1', wE).verdict, 'reject');
  // Eligibility alone, the revision unchanged: one qualifying review exchanged for another at the same count, then both
  // qualifying. Each is another set than the one named, so refused; the request naming the set now is decided.
  v = await fresh();
  const wD = (await applied(reviewR(d1, D, p, v, gD))).review_id;
  const wG = (await applied(reviewR(d1, G, p, v, gG))).review_id;
  await applied(consentC(d1, B, p, v));
  states.restrict(d1, G, K.owned);
  r = await built(d1, A, p, v, gA, { reviews: [wD] });
  states.restrict(d1, D, K.owned);
  states.lift(d1, G, K.owned);
  await staleAs(d1, r, 'one qualifying review exchanged for another, same count and revision');
  states.lift(d1, D, K.owned);
  await staleAs(d1, r, 'a review qualifying again beside the named one');
  await decidedAsBuilt(d1, await built(d1, A, p, v, gA, { reviews: [wD, wG] }));
  // The exact grant ended and a replacement given, for a kind grant (revoked) and a project grant (renounced): the
  // review never qualifies again through the replacement, whatever the request names.
  v = await fresh();
  const wD6 = (await applied(reviewR(d1, D, p, v, gD))).review_id;
  const wE6 = (await applied(reviewR(d1, E, p, v, gE))).review_id;
  const c6 = (await applied(consentC(d1, B, p, v))).consent_id;
  r = await built(d1, A, p, v, gA);
  assert.deepEqual(r.input.reviews, [wD6, wE6].sort());
  await revokeKind(d1, A, D, 'reviewer', gD);
  const gD2 = await appoint(d1, A, D, 'reviewer', K.owned);
  await staleAs(d1, r, 'kind grant revoked, another given');
  const onlyE = await built(d1, A, p, v, gA, { reviews: [wE6] });
  await applied(renounceP(d1, E, p, 'reviewer', gE));
  const gE2 = await appointP(d1, A, p, E, 'reviewer');
  assert.ok(gE2 !== gE && gD2 !== gD);
  await staleAs(d1, onlyE, 'project grant renounced, another given');
  for (const reviews of [[wD6], [wE6], [wD6, wE6]]) {
    await unchanged(d1, () => accept(d1, A, p, v, gA, reviews, [c6]), refused('state_changed'), undefined, reviews.join());
  }
  await unchanged(d1, () => accept(d1, A, p, v, gA, [], [c6]), refused('reviews_insufficient'));
  // A new assessment under the replacement grant is a new record: the revision moves, so the old request stays stale.
  const wD7 = (await applied(supersedeR(d1, D, p, wD6, gD2))).review_id;
  await staleAs(d1, r, 'superseded under the replacement grant');
  await staleAs(d1, await built(d1, A, p, v, gA), "E's review, current and 'ok' under the renounced grant, named");
  await decidedAsBuilt(d1, await built(d1, A, p, v, gA, { reviews: [wD7] }));
  assert.deepEqual(evidenceOf(d1, decisionOf(d1, v).id).map((e) => e.review_id).filter(Boolean), [wD7]);
});

test('DC19 an unresolved acceptance across membership changes, as the domain\'s conflicts say', async () => {
  const x = await setup();
  const { d1, p, gA, gD } = x;
  // syn_owned excludes live and former members: once the reviewer joins, its review never qualifies again here.
  const v = (await applied(subjectS(d1, B, p, TEXT2))).version_id;
  await applied(reviewR(d1, D, p, v, gD));
  await applied(consentC(d1, B, p, v));
  const r = await built(d1, A, p, v, gA);
  const mD = await member(d1, B, p, D);
  await staleAs(d1, r, 'reviewer joined');
  await leave(d1, D, p, mD);
  await staleAs(d1, r, 'reviewer left: a former member');
  await unchanged(d1, () => accept(d1, A, p, v, gA, [], r.input.consents), refused('reviews_insufficient'));
  // syn_shared excludes live members only. A owns the project; S, a steward of the kind, decides; the owner's consent
  // (the owner is the only contributor) is the one required.
  const gS = await appoint(d1, A, S, 'steward', K.shared);
  const q = (await applied(createProject(d1, DOMAINS, await cred(A), { kind: K.shared, nonce: nonce() }))).project_id;
  const gG = await appoint(d1, A, G, 'reviewer', K.shared);
  const gF = await appoint(d1, A, F, 'reviewer', K.shared);
  const consentA = (w) => consentC(d1, A, q, w, { kind: K.shared, agreement: 'syn_shared/1' });
  let w = (await applied(subjectS(d1, A, q, TEXT, { kind: K.shared }))).version_id;
  await applied(reviewR(d1, G, q, w, gG, { kind: K.shared }));
  await applied(consentA(w));
  let rs = await built(d1, S, q, w, gS, { kind: K.shared });
  const mG = await member(d1, A, q, G, K.shared);
  await staleAs(d1, rs, 'reviewer joined');
  await leave(d1, G, q, mG, K.shared);
  await decidedAsBuilt(d1, rs); // left: the same evidence eligible again, under this domain
  // A reviewer that is a member when the request is built and leaves before it arrives: one more qualifying review,
  // another set than the one named.
  w = (await applied(subjectS(d1, A, q, TEXT2, { kind: K.shared }))).version_id;
  const wG = (await applied(reviewR(d1, G, q, w, gG, { kind: K.shared }))).review_id;
  const wF = (await applied(reviewR(d1, F, q, w, gF, { kind: K.shared }))).review_id;
  await applied(consentA(w));
  const mF = await member(d1, A, q, F, K.shared);
  rs = await built(d1, S, q, w, gS, { kind: K.shared, reviews: [wG] });
  await leave(d1, F, q, mF, K.shared);
  await staleAs(d1, rs, 'a member reviewer left');
  await decidedAsBuilt(d1, await built(d1, S, q, w, gS, { kind: K.shared, reviews: [wG, wF] }));
});

test('DC20 an unresolved acceptance across a consenter\'s standing and the agreement texts the domain accepts', async () => {
  const x = await setup();
  const { d1, p, gA, gD } = x;
  let i = 0;
  const fresh = async () => { i += 1; return (await applied(subjectS(d1, B, p, doc({ title: 'consenter', i })))).version_id; };
  // The owner, whose consent syn_owned requires, temporarily ineligible: its consent counts for nothing meanwhile (D7
  // kept: it cannot withdraw meanwhile either), and once eligible again the same evidence is decided as built.
  for (const [off, on, why] of [
    [() => states.restrict(d1, B, K.owned), () => states.lift(d1, B, K.owned), 'consenter restricted'],
    [() => states.suspend(d1, B), () => states.reinstate(d1, B), 'consenter suspended']]) {
    const v = await fresh();
    await applied(reviewR(d1, D, p, v, gD));
    const c = (await applied(consentC(d1, B, p, v))).consent_id;
    const r = await built(d1, A, p, v, gA);
    off();
    await staleAs(d1, r, why);
    await unchanged(d1, () => accept(d1, A, p, v, gA, r.input.reviews, []), refused('consent_missing'), undefined, why);
    on();
    await decidedAsBuilt(d1, r);
    assert.equal(count(d1, 'coord_decision_evidence', `consent_id = '${c}'`), 1);
  }
  // A restriction of the consenter in another kind is nothing here.
  let v = await fresh();
  await applied(reviewR(d1, D, p, v, gD));
  await applied(consentC(d1, B, p, v));
  let r = await built(d1, A, p, v, gA);
  states.restrict(d1, B, K.shared);
  await decidedAsBuilt(d1, r);
  states.lift(d1, B, K.shared);
  // The domain stops accepting the agreement text the consent was given under (a later deployment, modelled by a
  // registry without it): that consent no longer counts, so the request built before is refused, and so is one that
  // names no consent. The consent record itself is unchanged. Under a registry accepting the text, the same evidence is
  // decided.
  v = await fresh();
  await applied(reviewR(d1, D, p, v, gD));
  const old = (await applied(consentC(d1, B, p, v, { agreement: OLD_AGREEMENT }))).consent_id;
  r = await built(d1, A, p, v, gA);
  const strict = registry(defineDomain({ ...OWNED, agreements: [AGREEMENT] }), OPEN, SHARED);
  await staleAs(d1, r, 'agreement text no longer accepted', strict);
  await unchanged(d1, async () => decideVersion(d1, strict, await cred(A), { ...r.input, consents: [], nonce: nonce() }),
    refused('consent_missing'));
  assert.deepEqual(get(d1, 'SELECT agreement, withdrawn_at FROM coord_consents WHERE id = ?1', old),
    { agreement: OLD_AGREEMENT, withdrawn_at: null });
  await decidedAsBuilt(d1, r);
  // A permanently revoked consenter never counts again: the request built before it is refused for good.
  v = await fresh();
  await applied(reviewR(d1, D, p, v, gD));
  await applied(consentC(d1, B, p, v));
  r = await built(d1, A, p, v, gA);
  states.revoke(d1, B);
  await staleAs(d1, r, 'consenter revoked');
  await unchanged(d1, () => accept(d1, A, p, v, gA, r.input.reviews, []), refused('consent_missing'));
});

test('DC21 supporting evidence apart from the complete moderation history: a current negative review stays, and the revision reconstructs the context', async () => {
  const x = await setup();
  const { d1, p, v1, gA, gD, gE, gF } = x;
  // The history of v1: D revises, then approves (a superseded record); G approves, then withdraws; E rejects; F approves
  // under a grant later revoked (current, 'ok', not qualifying); B consents, withdraws, consents again.
  const wD1 = (await applied(reviewR(d1, D, p, v1, gD, { verdict: 'revise' }))).review_id;
  const wD2 = (await applied(supersedeR(d1, D, p, wD1, gD, { verdict: 'ok' }))).review_id;
  const gG = await appoint(d1, A, G, 'reviewer', K.owned);
  const wG = (await applied(reviewR(d1, G, p, v1, gG))).review_id;
  const wGx = (await applied(withdrawR(d1, G, p, wG))).review_id;
  const wE = (await applied(reviewR(d1, E, p, v1, gE, { verdict: 'reject' }))).review_id;
  const wF = (await applied(reviewR(d1, F, p, v1, gF))).review_id;
  await applied(revokeP(d1, A, p, F, 'steward', gF));
  const c1 = (await applied(consentC(d1, B, p, v1))).consent_id;
  await applied(withdrawC(d1, B, p, c1));
  const c2 = (await applied(consentC(d1, B, p, v1))).consent_id;
  const history = () => rows(d1, 'SELECT * FROM coord_reviews WHERE version_id = ?1 ORDER BY id', v1);
  const records = history();
  assert.equal(records.length, 6);
  // Accepted on the one qualifying review, beside a current 'reject' (no veto) and a current 'ok' that no longer qualifies.
  const k = (await applied(accept(d1, A, p, v1, gA, [wD2], [c2]))).decision_id;
  const decision = decisionOf(d1, v1);
  assert.deepEqual([decision.rev, decision.reviews, decision.consents], [6 + 2 + 1, 1, 1]);
  assert.deepEqual(evidenceOf(d1, k), [{ review_id: null, consent_id: c2 }, { review_id: wD2, consent_id: null }]);
  assert.equal(count(d1, 'coord_decision_evidence'), 2); // the evidence only; the history is not copied
  // Nothing of the history is erased or changed by the decision; the current reviews at the decision stay current.
  assert.deepEqual(history(), records);
  const currentNow = () => rows(d1, 'SELECT id, verdict FROM coord_current_reviews WHERE version_id = ?1 ORDER BY id', v1);
  assert.deepEqual(currentNow(), [{ id: wD2, verdict: 'ok' }, { id: wE, verdict: 'reject' }, { id: wF, verdict: 'ok' }]
    .sort((a, b) => (a.id < b.id ? -1 : 1)));
  assert.deepEqual([wD1, wG, wGx].map((w) => records.some((rec) => rec.id === w)), [true, true, true]);
  // No review record can follow a decision (0008 coord_reviews_open), so every record of the version precedes it and
  // the current reviews now are the current reviews it saw; non-supporting ones are the current reviews not in its evidence.
  const gS = await appoint(d1, A, S, 'reviewer', K.owned);
  await unchanged(d1, () => reviewR(d1, S, p, v1, gS), refused('already_decided'));
  await unchanged(d1, () => supersedeR(d1, E, p, wE, gE, { verdict: 'ok' }), refused('already_decided'));
  await unchanged(d1, () => withdrawR(d1, E, p, wE), refused('already_decided'));
  const nonSupporting = currentNow().filter((c) => !evidenceOf(d1, k).some((e) => e.review_id === c.id)).map((c) => c.id);
  assert.deepEqual(nonSupporting.sort(), [wE, wF].sort());
  // A consent withdrawn after the decision changes neither it nor its evidence; the recorded revision still says how many
  // consent withdrawals preceded it: the revision less the version's review records and consents.
  await applied(withdrawC(d1, B, p, c2));
  assert.deepEqual(decisionOf(d1, v1), decision);
  assert.equal(modRev(d1, v1), decision.rev + 1);
  const before = decision.rev - count(d1, 'coord_reviews', `version_id = '${v1}'`) - count(d1, 'coord_consents', `version_id = '${v1}'`);
  assert.equal(before, 1);
});

test('DC22 evidence capacity: every consent a domain can require and every qualifying review fit one list; duplicates refused', async () => {
  // The most consents a version can require: its contributors (the creator once and at most COORD.limits.contributors
  // attributed, 0007 caps a version at 21 rows) and an owner who is none of them. One live consent per identity and
  // purpose (0008), and only required identities' consents count, so the counted set never exceeds that.
  assert.equal(COORD.limits.contributors, 20);
  assert.ok(COORD.limits.contributors + 2 <= MAX_EVIDENCE);
  const ALL = registry(defineDomain({ ...OWNED, consent: ['owner', 'contributors'] }), OPEN, SHARED);
  const d1 = await world();
  const p = await project(d1, B);
  const people = Array.from({ length: COORD.limits.contributors + 1 }, (_, n) => rid(`capacity ${n}`)).sort();
  people.forEach((r, n) => states.addIdentity(d1, r, `capacity${n}`));
  for (const r of people) await member(d1, B, p, r);
  const [creator, ...attributed] = people;
  const gD = await appoint(d1, A, D, 'reviewer', K.owned);
  const giving = async (by, v) => grantConsent(d1, ALL, await cred(by), { kind: K.owned, project_id: p, version_id: v,
    digest: digestOf(d1, v), purpose: 'publication', agreement: AGREEMENT, rev: consentRev(d1, v, by), nonce: nonce() });
  const give = async (by, v) => (await applied(giving(by, v))).consent_id;
  const decide = async (v, reviews, consents) => decideVersion(d1, ALL, await cred(A), { kind: K.owned, project_id: p,
    version_id: v, outcome: 'accept', reason: '', grant_id: d1.grants.owned, rev: modRev(d1, v), reviews, consents,
    artifacts: [], nonce: nonce() });
  const contributors = (v) => rows(d1, 'SELECT rid, source FROM coord_version_contributors WHERE version_id = ?1', v);
  // The owner not a contributor: 21 contributors (the creator exactly once) and the owner, 22 identities.
  const v = (await applied(subjectS(d1, creator, p, TEXT, { contributors: attributed }))).version_id;
  assert.equal(contributors(v).length, COORD.limits.contributors + 1);
  assert.deepEqual(contributors(v).filter((c) => c.rid === creator), [{ rid: creator, source: 'creator' }]);
  assert.ok(!contributors(v).some((c) => c.rid === B));
  const w = (await applied(reviewR(d1, D, p, v, gD))).review_id;
  const consents = [];
  for (const r of [B, ...people]) consents.push(await give(r, v));
  consents.sort();
  assert.equal(consents.length, 22);
  // A list one short is not the counted set; a duplicate id is refused before anything is sent; all 22 named is decided.
  await unchanged(d1, () => decide(v, [w], consents.slice(1)), refused('state_changed'));
  await refusedWhole(d1, () => decide(v, [w], [consents[0], ...consents.slice(0, 21)]));
  await refusedWhole(d1, () => decide(v, [w, w], consents));
  const k = (await applied(decide(v, [w], consents))).decision_id;
  assert.equal(get(d1, 'SELECT consents FROM coord_decisions WHERE id = ?1', k).consents, 22);
  // The owner also an attributed contributor: required once, one consent; 21 identities.
  const v2 = (await applied(subjectS(d1, creator, p, TEXT2, { contributors: [B, ...attributed.slice(1)].sort() }))).version_id;
  assert.equal(contributors(v2).length, COORD.limits.contributors + 1);
  assert.deepEqual(contributors(v2).filter((c) => c.rid === B), [{ rid: B, source: 'attributed' }]);
  const w2 = (await applied(reviewR(d1, D, p, v2, gD))).review_id;
  const consents2 = [];
  for (const r of [B, creator, ...attributed.slice(1)]) consents2.push(await give(r, v2));
  consents2.sort();
  assert.equal(consents2.length, 21);
  await unchanged(d1, () => giving(B, v2), refused('consent_exists'), undefined, 'the owner and contributor consents once');
  await applied(decide(v2, [w2], consents2));
  assert.equal(decisionOf(d1, v2).consents, 21);
  // Reviews: a version has at most COORD.limits.reviews current reviews (decided 2026-12-16) and every qualifying review
  // is a current one, so the qualifying set always fits one list. At the bound, all qualifying: accepted naming all 25;
  // a 26th first review is refused, so no version reaches a qualifying set no list can name.
  assert.equal(COORD.limits.reviews, MAX_EVIDENCE);
  const v3 = (await applied(subjectS(d1, creator, p, doc({ title: 'capacity' })))).version_id;
  const many = await reviewers(d1, COORD.limits.reviews + 1);
  const named = [];
  for (const [r, g] of many.slice(0, -1)) named.push((await applied(reviewR(d1, r, p, v3, g))).review_id);
  named.sort();
  await unchanged(d1, () => reviewR(d1, many.at(-1)[0], p, v3, many.at(-1)[1]), refused('review_limit'));
  const consents3 = [await give(B, v3), await give(creator, v3)].sort();
  await unchanged(d1, () => decide(v3, named.slice(1), consents3), refused('state_changed'));
  const k3 = (await applied(decide(v3, named, consents3))).decision_id;
  assert.deepEqual([decisionOf(d1, v3).reviews, evidenceOf(d1, k3).filter((e) => e.review_id).length], [25, 25]);
});

// (009B; 009A finding L2) The domain's acceptance policy is stated twice (COORD §4.9): with the guard's consent, review
// minimum or conflict check made always true, the decision's own post-conditions abort an acceptance that breaks it,
// before commit, nothing written.
test('DC23 an acceptance breaking the domain\'s consent requirement, review minimum or conflicts aborts before commit when the guard omits the check', async () => {
  const syn = await import('./coord-synthetic.js');
  const hit = { n: 0 };
  const forcing = (d1, ...patterns) => syn.rewriting(d1, (sql) => {
    if (!sql.startsWith('INSERT INTO coord_events')) return sql;
    hit.n += 1;
    return patterns.reduce((s, p) => syn.withoutCheck(p)(s), sql);
  });
  // syn_owned: the owner's consent; none given.
  const d1 = await syn.world();
  const p = await syn.project(d1, syn.B);
  const v = (await syn.applied(syn.subjectS(d1, syn.B, p, syn.doc({ title: 'dc23 a' })))).version_id;
  const gD = await syn.appoint(d1, syn.A, syn.D, 'reviewer', syn.K.owned);
  await syn.applied(syn.reviewR(d1, syn.D, p, v, gD));
  let before = d1.dump();
  const a = await syn.decideD(d1, syn.A, p, v, d1.grants.owned, { consents: [],
    binding: forcing(d1, /AS need WHERE NOT EXISTS/, /json_each\(\?\d+\)\) = \(SELECT count/) });
  assert.equal(hit.n, 1);
  assert.equal(a.internal.outcome, 'unknown', JSON.stringify(a.external));
  assert.equal(d1.dump(), before);
  // syn_open: two reviewers; one given.
  const p2 = await syn.project(d1, syn.S, syn.K.open);
  await syn.member(d1, syn.S, p2, syn.C, syn.K.open);
  const v2 = (await syn.applied(syn.subjectS(d1, syn.C, p2, syn.doc({ title: 'dc23 b' }), { kind: syn.K.open }))).version_id;
  const gO = await syn.appoint(d1, syn.S, syn.D, 'reviewer', syn.K.open);
  await syn.applied(syn.reviewR(d1, syn.D, p2, v2, gO, { kind: syn.K.open }));
  before = d1.dump();
  hit.n = 0;
  const b = await syn.decideD(d1, syn.S, p2, v2, d1.grants.open, { kind: syn.K.open,
    binding: forcing(d1, /count\(DISTINCT reviewer\)/) });
  assert.equal(hit.n, 1);
  assert.equal(b.internal.outcome, 'unknown', JSON.stringify(b.external));
  assert.equal(d1.dump(), before);
  // syn_owned excludes live members: a member's review counted with the conflict and equality checks omitted.
  const p3 = await syn.project(d1, syn.B);
  await syn.member(d1, syn.B, p3, syn.E);
  const v3 = (await syn.applied(syn.subjectS(d1, syn.B, p3, syn.doc({ title: 'dc23 c' })))).version_id;
  const gE = await syn.appoint(d1, syn.A, syn.E, 'reviewer', syn.K.owned);
  const forcedReview = await syn.reviewR(d1, syn.E, p3, v3, gE, { binding: syn.rewriting(d1, (sql) => (sql.startsWith(
    'INSERT INTO coord_events') ? syn.withoutCheck(/coord_memberships AS xm/)(sql) : sql)) });
  // The forced review commits (the runner then reports the guard and its diagnosis disagreeing, as for any defective
  // guard); it is only this test's setup: the decision that would count it is what is under test.
  assert.equal(forcedReview.internal.outcome, 'inconsistent');
  assert.equal(syn.count(d1, 'coord_reviews', `version_id = '${v3}'`), 1);
  await syn.applied(syn.consentC(d1, syn.B, p3, v3));
  before = d1.dump();
  hit.n = 0;
  const w = syn.get(d1, 'SELECT id FROM coord_reviews WHERE version_id = ?1', v3).id;
  const c = await syn.decideD(d1, syn.A, p3, v3, d1.grants.owned, { reviews: [w],
    binding: forcing(d1, /coord_memberships AS xm/, /json_each\(\?\d+\)\) = \(SELECT count/, /count\(DISTINCT reviewer\)/) });
  assert.equal(hit.n, 1);
  assert.equal(c.internal.outcome, 'unknown', JSON.stringify(c.external));
  assert.equal(d1.dump(), before);
});

// (009B; 009A finding L2) The consent requirement's post-condition also checks the agreement text: a consent given
// under a text the domain no longer accepts, counted only because the guard's consent checks were made always true,
// aborts the acceptance before commit.
test('DC24 an acceptance counting a consent under an agreement text the domain no longer accepts aborts before commit when the guard omits the check', async () => {
  const syn = await import('./coord-synthetic.js');
  const { defineDomain, registry } = await import('../public/_worker.js/coord-domains.js');
  const { decideVersion } = await import('../public/_worker.js/coord-decisions.js');
  const o = syn.OWNED;
  const NARROWED = registry(defineDomain({ kind: o.kind, ownership: o.ownership, create: o.create, offer: o.offer,
    remove: o.remove, author: o.author, attribution: o.attribution, artifacts: o.artifacts, reviews: o.reviews,
    conflicts: o.conflicts, consent: o.consent, agreements: [syn.AGREEMENT], after_rejection: o.after_rejection,
    requires: o.requires, records: o.records, publication: o.publication, listing: o.listing }));
  const d1 = await syn.world();
  const p = await syn.project(d1, syn.B);
  const v = (await syn.applied(syn.subjectS(d1, syn.B, p, syn.doc({ title: 'dc24' })))).version_id;
  const gD = await syn.appoint(d1, syn.A, syn.D, 'reviewer', syn.K.owned);
  await syn.applied(syn.reviewR(d1, syn.D, p, v, gD));
  await syn.applied(syn.consentC(d1, syn.B, p, v, { agreement: syn.OLD_AGREEMENT }));
  const input = { kind: syn.K.owned, project_id: p, version_id: v, outcome: 'accept', reason: '', grant_id: d1.grants.owned,
    rev: syn.modRev(d1, v), reviews: syn.okReviews(d1, v, syn.A), consents: syn.liveConsents(d1, v), artifacts: [],
    nonce: syn.nonce() };
  const honest = await decideVersion(d1, NARROWED, await syn.cred(syn.A), input);
  assert.equal(honest.external.error, 'state_changed', 'the old text is not counted');
  let hit = 0;
  const forced = syn.rewriting(d1, (sql) => {
    if (!sql.startsWith('INSERT INTO coord_events')) return sql;
    hit += 1;
    return [/AS need WHERE NOT EXISTS/, /json_each\(\?\d+\)\) = \(SELECT count/].reduce((s, q) => syn.withoutCheck(q)(s), sql);
  });
  const before = d1.dump();
  const out = await decideVersion(forced, NARROWED, await syn.cred(syn.A), { ...input, nonce: syn.nonce() });
  assert.equal(hit, 1);
  assert.equal(out.internal.outcome, 'unknown', JSON.stringify(out.external));
  assert.equal(d1.dump(), before);
});
