// Static domain integration (008E.4) over the node:sqlite D1 fake: two contrasting synthetic domains on the one shared
// kernel, through the actual operation libraries. syn_lab (owner-led collaboration) and syn_collective (communal) and
// their test-only record tables are defined in coord-synthetic.js. syn_lab end to end (DI1); syn_collective end to end
// (DI2); successors after a rejection under each policy, new requests apart from replays (DI3); one shared
// infrastructure, and the statements of each decision (DI4); the domain requirements inside the transaction (DI5).
// Kinds, identities and documents are synthetic. Evidence: node:sqlite and Node's WebCrypto, one call at a time;
// competing requests are interleaved sequentially, never concurrent.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { recoveryCommitment } from '../public/_worker.js/coord-codes.js';
import { issueStewardEnrollmentCode } from '../public/_worker.js/coord-issue.js';
import { enroll } from '../public/_worker.js/coord-enroll.js';
import { leaveProject } from '../public/_worker.js/coord-membership.js';
import { createVersion } from '../public/_worker.js/coord-subjects.js';
import { decideVersion } from '../public/_worker.js/coord-decisions.js';
import { defineDomain, registry } from '../public/_worker.js/coord-domains.js';
import { A, B, C, COLLECTIVE, D, DOMAINS, E, ENV, F, G, K, LAB, S, UNKNOWN, applied, appoint, appointP, consentC, count, cred,
  decideD, digestOf, doc, get, head, late, liveConsents, losing, member, modRev, nonce, okReviews, project, refused, reviewR, revokeP,
  rows, subjectS, token, unchanged, versionS, withdrawC, world } from './coord-synthetic.js';

const LAB_TEXT = 'syn_lab/1';
const COLLECTIVE_TEXT = 'syn_collective/1';
const lab = { kind: K.lab };
const collective = { kind: K.collective };
const tables = (d1) => Object.fromEntries(rows(d1, "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
  .map(({ name }) => [name, rows(d1, `SELECT * FROM "${name}" ORDER BY 1`)]));
const changed = (before, after) => Object.keys(after).filter((t) => JSON.stringify(before[t]) !== JSON.stringify(after[t]));
// A binding that counts each batch's statements and keeps each SQL text it prepares.
const counting = (d1, sizes, seen = []) => ({ prepare: (s) => { seen.push(s); return d1.prepare(s); },
  batch: (l) => { sizes.push(l.length); return d1.batch(l); } });
const decisionOf = (d1, v) => get(d1, 'SELECT * FROM coord_decisions WHERE version_id = ?1', v);
const leave = async (d1, r, p, m, kind) => applied(leaveProject(d1, DOMAINS, await cred(r), { kind, project_id: p,
  membership_id: m, nonce: nonce() }));
// The scientific history every later step must leave as it was: versions, contents, contributors, reviews, decisions
// and their evidence, and the domains' records.
const HISTORY = ['coord_versions', 'coord_version_content', 'coord_version_contributors', 'coord_reviews', 'coord_decisions',
  'coord_decision_evidence', 'dom_syn_lab_accepted', 'dom_syn_lab_outcomes', 'dom_syn_collective_ledger'];
const history = (d1) => JSON.stringify(HISTORY.map((t) => rows(d1, `SELECT * FROM ${t} ORDER BY 1`)));

// A new research identity, established through the operations: a steward of the kind issues an enrollment code, and the
// newcomer enrolls with it. Its credential is the one the tests mint for it. Returns its research id.
async function enrolled(d1, handle, kind, steward) {
  const code = await applied(issueStewardEnrollmentCode(d1, await cred(steward), { kind, nonce: nonce() }));
  const out = await enroll(d1, ENV, new Headers(), { code: code.code, handle, nonce: nonce(),
    commitment: await recoveryCommitment(nonce()) });
  assert.equal(out.internal.outcome, 'applied', JSON.stringify(out.external));
  assert.equal(out.external.credential, token(out.external.rid));
  return out.external.rid;
}

test('DI1 syn_lab, owner-led collaboration, end to end: identities, project, members, versions, review, consent, an assigned decision, its records', async () => {
  const d1 = await world({ domains: true });
  // Identities and roles through the operations: A, syn_lab's first steward (world() redeemed its bootstrap code),
  // enrolls the owner O and the collaborator M and appoints D a reviewer of the kind; E a reviewer and F a steward of the
  // project once it exists.
  const O = await enrolled(d1, 'lab-owner', K.lab, A);
  const M = await enrolled(d1, 'lab-member', K.lab, A);
  assert.deepEqual([O, M].map((r) => get(d1, 'SELECT status, tv FROM coord_identities WHERE rid = ?1', r)),
    [{ status: 'active', tv: 1 }, { status: 'active', tv: 1 }]);
  const gD = await appoint(d1, A, D, 'reviewer', K.lab);
  // The project: O creates and owns it; O offers M a membership bound to M's identity, and M accepts it.
  const p = await project(d1, O, K.lab);
  assert.deepEqual(get(d1, 'SELECT kind, owner, created_by FROM coord_projects WHERE id = ?1', p),
    { kind: K.lab, owner: O, created_by: O });
  await member(d1, O, p, M, K.lab);
  const gE = await appointP(d1, A, p, E, 'reviewer', K.lab);
  const gF = await appointP(d1, A, p, F, 'steward', K.lab);
  // Versions: O creates the subject attributing M; M, a member, creates its successor attributing O. Both immutable.
  const s1 = await applied(subjectS(d1, O, p, doc({ title: 'lab finding' }), { ...lab, contributors: [M] }));
  const v1 = get(d1, 'SELECT * FROM coord_versions WHERE id = ?1', s1.version_id);
  const v2 = (await applied(versionS(d1, M, p, s1.subject_id, s1.version_id, doc({ title: 'lab finding, revised' }),
    { ...lab, contributors: [O] }))).version_id;
  assert.deepEqual(get(d1, 'SELECT * FROM coord_versions WHERE id = ?1', s1.version_id), v1);
  assert.deepEqual(rows(d1, 'SELECT rid, source FROM coord_version_contributors WHERE version_id = ?1 ORDER BY source', v2),
    [{ rid: O, source: 'attributed' }, { rid: M, source: 'creator' }]);
  // Review: neither the owner nor the member may review (owner, contributors, members: the kernel's and syn_lab's
  // exclusions); D and E, independent, review the exact version, E recommending a revision.
  await unchanged(d1, () => reviewR(d1, M, p, v2, gD, lab), refused('not_reviewer'));
  const wD = (await applied(reviewR(d1, D, p, v2, gD, lab))).review_id;
  const wE = (await applied(reviewR(d1, E, p, v2, gE, { ...lab, verdict: 'revise' }))).review_id;
  // Consent: the owner's and every contributor's (O and M), to v2 exactly, under the text syn_lab accepts.
  await unchanged(d1, () => decideD(d1, F, p, v2, gF, lab), refused('consent_missing'));
  const cO = (await applied(consentC(d1, O, p, v2, { ...lab, agreement: LAB_TEXT }))).consent_id;
  await unchanged(d1, () => decideD(d1, F, p, v2, gF, lab), refused('consent_missing'));
  await applied(consentC(d1, M, p, v2, { ...lab, agreement: LAB_TEXT }));
  // syn_lab's requirement: A, the kind's steward, passes every kernel check but is not assigned to this project.
  await unchanged(d1, () => decideD(d1, A, p, v2, d1.grants.lab, lab), refused('decider_unassigned'));
  // F, a steward of the project, accepts: one batch of 11 statements writes the evidence, the decision and both records.
  const before = tables(d1);
  const sizes = [];
  const seen = [];
  const out = await decideD(d1, F, p, v2, gF, { ...lab, binding: counting(d1, sizes, seen) });
  assert.equal(out.internal.outcome, 'applied', JSON.stringify(out.external));
  const k = out.external.decision_id;
  const ev = out.internal.event;
  assert.deepEqual(sizes, [11]);
  assert.deepEqual(changed(before, tables(d1)), ['coord_decision_evidence', 'coord_decisions', 'coord_events',
    'dom_syn_lab_accepted', 'dom_syn_lab_outcomes']);
  const dec = decisionOf(d1, v2);
  assert.deepEqual([dec.id, dec.outcome, dec.decider, dec.grant_id, dec.reviews, dec.consents, dec.decide_event],
    [k, 'accept', F, gF, 1, 2, ev.id]);
  assert.deepEqual(rows(d1, 'SELECT * FROM dom_syn_lab_accepted'), [{ decide_event: ev.id, decision_id: k, project_id: p,
    version_id: v2, subject_id: s1.subject_id, digest: digestOf(d1, v2) }]);
  assert.deepEqual(rows(d1, 'SELECT * FROM dom_syn_lab_outcomes'), [{ decide_event: ev.id, decision_id: k, project_id: p,
    version_id: v2, outcome: 'accept' }]);
  // The record statements are the kernel's: INSERTs into syn_lab's own tables, reading this attempt's event and decision.
  const inserts = seen.filter((q) => q.startsWith('INSERT INTO dom_'));
  assert.deepEqual(inserts.map((q) => /^INSERT INTO (\w+)/.exec(q)[1]), ['dom_syn_lab_accepted', 'dom_syn_lab_outcomes']);
  for (const q of inserts) {
    assert.match(q, / FROM coord_decisions AS d, coord_events AS ev WHERE ev\.key = \?\d+ AND ev\.attempt = \?\d+ AND d\.decide_event = ev\.id$/);
  }
  // Consent withdrawn after the decision: the history and the domain's records stay exactly as they were.
  const kept = history(d1);
  const beforeWithdrawal = tables(d1);
  await applied(withdrawC(d1, O, p, cO, lab));
  assert.deepEqual(changed(beforeWithdrawal, tables(d1)), ['coord_consents', 'coord_events']);
  assert.equal(history(d1), kept);
  // The negative review stays current and is no evidence; version 1 is unchanged; nothing is reviewed or decided again.
  assert.deepEqual(rows(d1, 'SELECT review_id FROM coord_decision_evidence WHERE review_id IS NOT NULL'), [{ review_id: wD }]);
  assert.equal(get(d1, 'SELECT verdict FROM coord_current_reviews WHERE id = ?1', wE).verdict, 'revise');
  await unchanged(d1, () => decideD(d1, F, p, v2, gF, { ...lab, outcome: 'reject' }), refused('already_decided'));
  assert.equal(count(d1, 'dom_syn_collective_ledger'), 0);
});

test('DI2 syn_collective, communal, end to end: no owner, members, two independent reviews, contributors\' consent, its requirement, its ledger', async () => {
  const d1 = await world({ domains: true });
  const gS = d1.grants.collective;
  // A kind steward creates the project: nobody owns it, its creator included. S offers memberships; B, C and G join.
  const p = await project(d1, S, K.collective);
  assert.deepEqual(get(d1, 'SELECT owner, created_by FROM coord_projects WHERE id = ?1', p), { owner: null, created_by: S });
  const mB = await member(d1, S, p, B, K.collective);
  await member(d1, S, p, C, K.collective);
  await member(d1, S, p, G, K.collective);
  // Reviewers: G, a member (no member conflict here), of the kind; D of the project only.
  const gG = await appoint(d1, S, G, 'reviewer', K.collective);
  const gD = await appointP(d1, S, p, D, 'reviewer', K.collective);
  // B, a member, authors a subject attributing C. The creator S of the project authors nothing: not a member.
  await unchanged(d1, () => subjectS(d1, S, p, doc({ t: 1 }), collective), refused('not_permitted'));
  const s1 = await applied(subjectS(d1, B, p, doc({ title: 'communal finding' }), { ...collective, contributors: [C] }));
  const v1 = s1.version_id;
  // Two distinct independent reviewers are needed; contributors never review.
  await unchanged(d1, () => reviewR(d1, C, p, v1, gG, collective), refused('not_reviewer'));
  await applied(reviewR(d1, G, p, v1, gG, collective));
  await unchanged(d1, () => decideD(d1, S, p, v1, gS, collective), refused('reviews_insufficient'));
  await applied(reviewR(d1, D, p, v1, gD, collective));
  // The contributors' consent (B and C); no owner to consent.
  await unchanged(d1, () => decideD(d1, S, p, v1, gS, collective), refused('consent_missing'));
  await applied(consentC(d1, B, p, v1, { ...collective, agreement: COLLECTIVE_TEXT }));
  const cC = (await applied(consentC(d1, C, p, v1, { ...collective, agreement: COLLECTIVE_TEXT }))).consent_id;
  // syn_collective's requirement: the creator B leaves, so the acceptance is refused; B rejoins, and it is accepted.
  await leave(d1, B, p, mB, K.collective);
  await unchanged(d1, () => decideD(d1, S, p, v1, gS, collective), refused('creator_departed'));
  await member(d1, S, p, B, K.collective);
  const sizes = [];
  const out = await decideD(d1, S, p, v1, gS, { ...collective, binding: counting(d1, sizes) });
  assert.equal(out.internal.outcome, 'applied', JSON.stringify(out.external));
  assert.deepEqual(sizes, [9]);
  const k1 = out.external.decision_id;
  assert.deepEqual([decisionOf(d1, v1).reviews, decisionOf(d1, v1).consents], [2, 2]);
  assert.deepEqual(rows(d1, 'SELECT * FROM dom_syn_collective_ledger'), [{ decide_event: out.internal.event.id,
    decision_id: k1, project_id: p, version_id: v1, subject_id: s1.subject_id, outcome: 'accept' }]);
  assert.deepEqual([count(d1, 'dom_syn_lab_accepted'), count(d1, 'dom_syn_lab_outcomes')], [0, 0]);
  // Consent withdrawn after the decision changes no history and no record.
  const kept = history(d1);
  await applied(withdrawC(d1, C, p, cC, collective));
  assert.equal(history(d1), kept);
  // A rejection, then a successor (syn_collective allows one), adjudicated afresh: one ledger row per decision.
  const s2 = await applied(subjectS(d1, C, p, doc({ title: 'second communal finding' }), collective));
  const kR = (await applied(decideD(d1, S, p, s2.version_id, gS, { ...collective, outcome: 'reject' }))).decision_id;
  const rejected = decisionOf(d1, s2.version_id);
  const v3 = (await applied(versionS(d1, C, p, s2.subject_id, s2.version_id, doc({ title: 'second, improved' }),
    collective))).version_id;
  assert.deepEqual(decisionOf(d1, s2.version_id), rejected);
  await applied(decideD(d1, S, p, v3, gS, { ...collective, outcome: 'revise' }));
  assert.deepEqual(rows(d1, 'SELECT decision_id, version_id, outcome FROM dom_syn_collective_ledger ORDER BY outcome'), [
    { decision_id: k1, version_id: v1, outcome: 'accept' }, { decision_id: kR, version_id: s2.version_id, outcome: 'reject' },
    { decision_id: decisionOf(d1, v3).id, version_id: v3, outcome: 'revise' }]);
});

test('DI3 successors after a rejection: deny refuses and allow permits a new one; a committed successor is acknowledged, never judged again', async () => {
  const d1 = await world({ domains: true });
  // syn_lab: 'deny'. A revision and an acceptance take successors as before; a rejected head takes none.
  const p = await project(d1, B, K.lab);
  const gF = await appointP(d1, A, p, F, 'steward', K.lab);
  const gD = await appoint(d1, A, D, 'reviewer', K.lab);
  const s = await applied(subjectS(d1, B, p, doc({ v: 1 }), lab));
  const o = s.subject_id;
  await applied(decideD(d1, F, p, s.version_id, gF, { ...lab, outcome: 'revise' }));
  const n2 = nonce();
  const v2 = (await applied(versionS(d1, B, p, o, s.version_id, doc({ v: 2 }), { ...lab, nonce: n2 }))).version_id;
  await applied(decideD(d1, F, p, v2, gF, { ...lab, outcome: 'reject' }));
  const rejected = decisionOf(d1, v2);
  for (const [why, over] of [['the owner', {}], ['other contributors', { contributors: [] }]]) {
    await unchanged(d1, () => versionS(d1, B, p, o, v2, doc({ v: 3 }), { ...lab, ...over }), refused('rejection_final'), undefined, why);
  }
  // The head check comes first: a request naming the older version is stale, whatever the policy.
  await unchanged(d1, () => versionS(d1, B, p, o, s.version_id, doc({ v: 3 }), lab), refused('state_changed'));
  // The committed successor v2, sent again unchanged: answered from its event, naming v2, not judged as a new successor.
  const before = d1.dump();
  const again = await versionS(d1, B, p, o, s.version_id, doc({ v: 2 }), { ...lab, nonce: n2 });
  assert.deepEqual([again.internal.outcome, again.external.version_id], ['replayed', v2]);
  assert.equal(d1.dump(), before);
  assert.deepEqual([decisionOf(d1, v2), head(d1, o).id], [rejected, v2]);
  // An accepted head still takes a successor under 'deny' (only a rejection is final).
  const t = await applied(subjectS(d1, B, p, doc({ w: 1 }), lab));
  await applied(reviewR(d1, D, p, t.version_id, gD, lab));
  await applied(consentC(d1, B, p, t.version_id, { ...lab, agreement: LAB_TEXT }));
  await applied(decideD(d1, F, p, t.version_id, gF, lab));
  await applied(versionS(d1, B, p, t.subject_id, t.version_id, doc({ w: 2 }), lab));

  // syn_collective: 'allow'. The successor of a rejected head, its lost response, and its replay.
  const gS = d1.grants.collective;
  const q = await project(d1, S, K.collective);
  await member(d1, S, q, C, K.collective);
  const c1 = await applied(subjectS(d1, C, q, doc({ c: 1 }), collective));
  await applied(decideD(d1, S, q, c1.version_id, gS, { ...collective, outcome: 'reject' }));
  const rejectedC = decisionOf(d1, c1.version_id);
  const m = nonce();
  const input = { kind: K.collective, project_id: q, subject_id: c1.subject_id, parent: c1.version_id, content: doc({ c: 2 }),
    contributors: [], nonce: m };
  assert.deepEqual((await createVersion(losing(d1), DOMAINS, await cred(C), input)).external, UNKNOWN);
  const c2 = head(d1, c1.subject_id).id;
  assert.equal(count(d1, 'coord_versions', `subject_id = '${c1.subject_id}'`), 2);
  const replayed = await createVersion(d1, DOMAINS, await cred(C), input);
  assert.deepEqual([replayed.internal.outcome, replayed.external.version_id], ['replayed', c2]);
  assert.equal(count(d1, 'coord_versions', `subject_id = '${c1.subject_id}'`), 2);
  // The rejection is never erased: its decision is unchanged, and the rejected version takes nothing more.
  assert.deepEqual(decisionOf(d1, c1.version_id), rejectedC);
  await unchanged(d1, () => decideD(d1, S, q, c1.version_id, gS, { ...collective, outcome: 'revise' }), refused('already_decided'));
  // A later deployment denies successors after a rejection (another registry, the same kind): the committed successor is
  // still acknowledged; a request naming the rejected, superseded c1 is stale first; the earlier rejection does not stop
  // a successor of the undecided head c2, only a rejected parent does; once c3 is rejected, none under 'deny', one under
  // 'allow'.
  const DENY = registry(defineDomain({ ...COLLECTIVE, after_rejection: 'deny' }), LAB);
  const underDeny = await createVersion(d1, DENY, await cred(C), input);
  assert.deepEqual([underDeny.internal.outcome, underDeny.external.version_id], ['replayed', c2]);
  await unchanged(d1, async () => createVersion(d1, DENY, await cred(C), { ...input, content: doc({ c: 9 }), nonce: nonce() }),
    refused('state_changed'));
  const c3 = (await applied(createVersion(d1, DENY, await cred(C), { ...input, parent: c2, content: doc({ c: 3 }),
    nonce: nonce() }))).version_id;
  await applied(decideD(d1, S, q, c3, gS, { ...collective, outcome: 'reject' }));
  const next = { ...input, parent: c3, content: doc({ c: 4 }) };
  await unchanged(d1, async () => createVersion(d1, DENY, await cred(C), { ...next, nonce: nonce() }), refused('rejection_final'));
  await applied(createVersion(d1, DOMAINS, await cred(C), { ...next, nonce: nonce() }));
});

test('DI4 one shared kernel: both domains use the same identities, records and operations; only their own tables differ; statements per decision', async () => {
  const d1 = await world({ domains: true });
  // One identity, D, reviews in both kinds under a grant of each; one row in coord_identities.
  const p = await project(d1, B, K.lab);
  const gFp = await appointP(d1, A, p, F, 'steward', K.lab);
  const gDl = await appoint(d1, A, D, 'reviewer', K.lab);
  const gDc = await appoint(d1, S, D, 'reviewer', K.collective);
  const q = await project(d1, S, K.collective);
  await member(d1, S, q, C, K.collective);
  const gG = await appointP(d1, S, q, G, 'reviewer', K.collective);
  const sizes = [];
  const binding = { prepare: (s) => d1.prepare(s), batch: (l) => { sizes.push(l.length); return d1.batch(l); } };
  // syn_lab: an acceptance (two records: 11 statements) and a rejection (one record: 9).
  const l1 = await applied(subjectS(d1, B, p, doc({ l: 1 }), lab));
  await applied(reviewR(d1, D, p, l1.version_id, gDl, lab));
  await applied(consentC(d1, B, p, l1.version_id, { ...lab, agreement: LAB_TEXT }));
  await applied(decideD(d1, F, p, l1.version_id, gFp, { ...lab, binding }));
  const l2 = await applied(subjectS(d1, B, p, doc({ l: 2 }), lab));
  await applied(decideD(d1, F, p, l2.version_id, gFp, { ...lab, outcome: 'reject', binding }));
  // syn_collective: an acceptance and a revision (one record each: 9).
  const c1 = await applied(subjectS(d1, C, q, doc({ c: 1 }), collective));
  await applied(reviewR(d1, D, q, c1.version_id, gDc, collective));
  await applied(reviewR(d1, G, q, c1.version_id, gG, collective));
  await applied(consentC(d1, C, q, c1.version_id, { ...collective, agreement: COLLECTIVE_TEXT }));
  await applied(decideD(d1, S, q, c1.version_id, d1.grants.collective, { ...collective, binding }));
  const c2 = await applied(subjectS(d1, C, q, doc({ c: 2 }), collective));
  await applied(decideD(d1, S, q, c2.version_id, d1.grants.collective, { ...collective, outcome: 'revise', binding }));
  // syn_owned, which keeps no record: 7.
  const po = await project(d1, B);
  const o1 = await applied(subjectS(d1, B, po, doc({ o: 1 })));
  await applied(decideD(d1, A, po, o1.version_id, d1.grants.owned, { outcome: 'reject', binding }));
  assert.deepEqual(sizes, [11, 9, 9, 9, 7]);
  // A successor under syn_lab's 'deny', with its pre-commit post-condition: 9 statements, as under 'allow'.
  const vsizes = [];
  await applied(versionS(d1, B, p, l1.subject_id, l1.version_id, doc({ l: 3 }), { ...lab, binding: counting(d1, vsizes) }));
  assert.deepEqual(vsizes, [9]);
  // The shared records: one identity row for D, both kinds' reviews in coord_reviews, every decision in coord_decisions,
  // every event in coord_events, under one schema.
  assert.equal(count(d1, 'coord_identities', `rid = '${D}'`), 1);
  assert.deepEqual(rows(d1, "SELECT DISTINCT e.kind FROM coord_reviews AS r JOIN coord_events AS e ON e.id = r.create_event "
    + `WHERE r.reviewer = '${D}' ORDER BY 1`).map((r) => r.kind), [K.collective, K.lab]);
  assert.deepEqual(rows(d1, "SELECT e.kind, count(*) AS n FROM coord_decisions AS k JOIN coord_events AS e ON e.id = k.decide_event "
    + 'GROUP BY e.kind ORDER BY 1'), [{ kind: K.collective, n: 2 }, { kind: K.lab, n: 2 }, { kind: K.owned, n: 1 }]);
  // Each domain's table holds only its own kind's decisions, each row naming its decision and event.
  for (const [table, kind, n] of [['dom_syn_lab_accepted', K.lab, 1], ['dom_syn_lab_outcomes', K.lab, 2],
    ['dom_syn_collective_ledger', K.collective, 2]]) {
    assert.deepEqual(rows(d1, `SELECT DISTINCT e.kind, k.id = r.decision_id AS same FROM ${table} AS r JOIN coord_events AS e `
      + 'ON e.id = r.decide_event JOIN coord_decisions AS k ON k.decide_event = e.id'), [{ kind, same: 1 }], table);
    assert.equal(count(d1, table), n, table);
  }
  // No domain-specific code: no worker module names a synthetic kind or its tables, and one set of operation modules
  // serves every kind.
  const dir = new URL('../public/_worker.js/', import.meta.url);
  for (const f of readdirSync(dir).filter((x) => x.endsWith('.js'))) {
    assert.doesNotMatch(readFileSync(new URL(f, dir), 'utf8'), /syn_(lab|collective|owned|open|shared)|dom_syn/, f);
  }
});

test('DI5 domain requirements: checked inside the transaction after every kernel check; they refuse, never admit, and are never replay checks', async () => {
  const d1 = await world({ domains: true });
  const gS = d1.grants.collective;
  const q = await project(d1, S, K.collective);
  const mC = await member(d1, S, q, C, K.collective);
  await member(d1, S, q, G, K.collective);
  const gG = await appoint(d1, S, G, 'reviewer', K.collective);
  const gD = await appoint(d1, S, D, 'reviewer', K.collective);
  const c1 = await applied(subjectS(d1, C, q, doc({ c: 1 }), collective));
  const v = c1.version_id;
  await applied(reviewR(d1, G, q, v, gG, collective));
  await applied(reviewR(d1, D, q, v, gD, collective));
  await applied(consentC(d1, C, q, v, { ...collective, agreement: COLLECTIVE_TEXT }));
  // C is also a live member of another project of the kind: that membership never stands in for this one.
  const q2 = await project(d1, S, K.collective);
  await member(d1, S, q2, C, K.collective);
  // An acceptance built now and sent later unchanged. The creator leaves after it was built and before its batch runs:
  // the requirement, read inside the transaction, refuses it; nothing is written. Back in the project, the identical
  // request is decided as built.
  const input = Object.freeze({ kind: K.collective, project_id: q, version_id: v, outcome: 'accept', reason: '', grant_id: gS,
    rev: modRev(d1, v), reviews: okReviews(d1, v, S), consents: liveConsents(d1, v), artifacts: [], nonce: nonce() });
  const cS = await cred(S);
  const left = late(d1, () => leave(d1, C, q, mC, K.collective));
  const before = history(d1);
  const out = await decideVersion(left, DOMAINS, cS, input);
  assert.deepEqual(out.external, refused('creator_departed'));
  assert.equal(history(d1), before);
  // The requirement concerns an acceptance only: the creator's absence does not stop a revision or a rejection.
  const c2 = await applied(subjectS(d1, G, q, doc({ c: 2 }), collective));
  const mG = get(d1, 'SELECT id FROM coord_memberships WHERE project_id = ?1 AND rid = ?2 AND ended_at IS NULL', q, G).id;
  await leave(d1, G, q, mG, K.collective);
  await applied(decideD(d1, S, q, c2.version_id, gS, { ...collective, outcome: 'revise' }));
  await member(d1, S, q, C, K.collective);
  const k = (await applied(decideVersion(d1, DOMAINS, cS, input))).decision_id;
  // A requirement is never a replay check: the creator leaves again, and the committed acceptance is acknowledged, with no
  // second record.
  const mC2 = get(d1, 'SELECT id FROM coord_memberships WHERE project_id = ?1 AND rid = ?2 AND ended_at IS NULL', q, C).id;
  await leave(d1, C, q, mC2, K.collective);
  const snapshot = d1.dump();
  const replay = await decideVersion(d1, DOMAINS, cS, input);
  assert.deepEqual([replay.internal.outcome, replay.external.decision_id], ['replayed', k]);
  assert.equal(d1.dump(), snapshot);
  assert.equal(count(d1, 'dom_syn_collective_ledger', `decision_id = '${k}'`), 1);

  // An owner-led domain with the same requirement (another registry for syn_lab, both requirements): the owner, who
  // creates as owner and is no member, participates; a member creator who has left does not.
  const BOTH = registry(defineDomain({ ...LAB, requires: ['participating_creator', 'assigned_decider'] }), COLLECTIVE);
  const po = await project(d1, B, K.lab);
  const mGo = await member(d1, B, po, G, K.lab);
  const gFo = await appointP(d1, A, po, F, 'steward', K.lab);
  const gDo = await appoint(d1, A, D, 'reviewer', K.lab);
  const both = async (version) => decideVersion(d1, BOTH, await cred(F), { kind: K.lab, project_id: po, version_id: version,
    outcome: 'accept', reason: '', grant_id: gFo, rev: modRev(d1, version), reviews: okReviews(d1, version, F),
    consents: liveConsents(d1, version), artifacts: [], nonce: nonce() });
  for (const [creator, label] of [[B, 'owner'], [G, 'member']]) {
    const version = (await applied(subjectS(d1, creator, po, doc({ creator: label }), lab))).version_id;
    await applied(reviewR(d1, D, po, version, gDo, lab));
    for (const r of new Set([B, creator])) await applied(consentC(d1, r, po, version, { ...lab, agreement: LAB_TEXT }));
    if (creator === G) {
      await leave(d1, G, po, mGo, K.lab);
      await unchanged(d1, () => both(version), refused('creator_departed'), undefined, 'a member creator who left');
    } else {
      await applied(both(version));
    }
  }
  // syn_lab: the kernel's refusals come first and stand whatever the requirement says. G, a second steward of the kind,
  // assigns A to the project: A then holds a kind-wide and a project steward grant.
  const p = await project(d1, B, K.lab);
  await appoint(d1, A, G, 'steward', K.lab);
  const gAp = await appointP(d1, G, p, A, 'steward', K.lab);
  const gAk = d1.grants.lab;
  const w = (await applied(subjectS(d1, B, p, doc({ l: 1 }), lab))).version_id;
  // Unassigned and failing a kernel check: the kernel's refusal is reported.
  await unchanged(d1, () => decideD(d1, A, p, w, gAk, lab), refused('reviews_insufficient'));
  await applied(reviewR(d1, D, p, w, gDo, lab));
  await unchanged(d1, () => decideD(d1, A, p, w, gAk, { ...lab, rev: 0 }), refused('state_changed'));
  await unchanged(d1, () => decideD(d1, A, p, w, gAk, lab), refused('consent_missing'));
  await applied(consentC(d1, B, p, w, { ...lab, agreement: LAB_TEXT }));
  // Assigned is not independent: the owner, made a steward of the project, is still excluded by the kernel.
  const gB = await appointP(d1, A, p, B, 'steward', K.lab);
  await unchanged(d1, () => decideD(d1, B, p, w, gB, lab), refused('not_independent'));
  // The requirement applies to every outcome, and reads the grant named: under its kind-wide grant A decides nothing.
  for (const outcome of ['accept', 'reject', 'revise']) {
    await unchanged(d1, () => decideD(d1, A, p, w, gAk, { ...lab, outcome }), refused('decider_unassigned'), undefined, outcome);
  }
  const accepted = Object.freeze({ kind: K.lab, project_id: p, version_id: w, outcome: 'accept', reason: '', grant_id: gAp,
    rev: modRev(d1, w), reviews: okReviews(d1, w, A), consents: liveConsents(d1, w), artifacts: [], nonce: nonce() });
  const cA = await cred(A);
  await applied(decideVersion(d1, DOMAINS, cA, accepted));
  // The kernel's replay check stands: once the project grant it named is revoked, the acknowledgement is refused, although
  // A still holds its kind-wide steward grant; nothing is written either way.
  const kept = history(d1);
  assert.equal((await decideVersion(d1, DOMAINS, cA, accepted)).internal.outcome, 'replayed');
  await applied(revokeP(d1, G, p, A, 'steward', gAp, lab));
  await unchanged(d1, () => decideVersion(d1, DOMAINS, cA, accepted), refused('not_steward'));
  assert.equal(history(d1), kept);
});
