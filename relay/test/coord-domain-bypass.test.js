// Shared-kernel bypass and integrity tests for the static domain integration (008E.4) over the node:sqlite D1 fake. Each
// attempt uses the domain integration (syn_lab, syn_collective; coord-synthetic.js) to get around a kernel protection,
// and must fail with every table as it was: authentication, standing, kind, project scope and scientific roles (DB1);
// independence, identity counting, exact grants, quorum, consent, evidence, lineage, artifacts and one decision (DB2);
// defective record statements: missing, excessive, mis-scoped, retargeted, or a missing table (DB3); the record
// post-conditions alone, against a domain table's own triggers (DB4); a failure at every statement (DB5); a lost
// response and committed replays (DB6); a guard that omits a kernel check, a domain requirement or the successor
// policy: the database's rules and the pre-commit post-conditions abort it, and omitting a domain condition from both the
// guard and the post-conditions is the trust boundary (DB7); the module sources (DB8); a safety probe that asserts only
// that a forbidden decision or successor never commits (DB9). Labelled raw states say so where a test builds one.
// Evidence: node:sqlite and Node's WebCrypto, one call at a time; competing requests are interleaved sequentially.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createSubject } from '../public/_worker.js/coord-subjects.js';
import { decideVersion } from '../public/_worker.js/coord-decisions.js';
import { revokeRole } from '../public/_worker.js/coord-roles.js';
import { defineDomain, registry } from '../public/_worker.js/coord-domains.js';
import { leaveProject } from '../public/_worker.js/coord-membership.js';
import * as states from './coord-states.js';
import { sourced, withRefs } from './coord-artifact-synthetic.js';
import { A, B, C, COLLECTIVE, D, DOMAINS, DOMAIN_TABLES, E, F, G, K, LAB, S, UNKNOWN, applied, appoint, appointP, consentC, count,
  cred, decideD, doc, get, liveConsents, losing, member, modRev, nonce, okReviews, project, refused, reviewR, rewriting, rows,
  subjectS, unchanged, versionS, withdrawC, withoutCheck, world } from './coord-synthetic.js';

const ID = (p) => `${p}_${'0'.repeat(32)}`;
const LAB_TEXT = 'syn_lab/1';
const COLLECTIVE_TEXT = 'syn_collective/1';
const lab = { kind: K.lab };
const collective = { kind: K.collective };
const RECORDS = ['dom_syn_lab_accepted', 'dom_syn_lab_outcomes', 'dom_syn_collective_ledger'];
const recordCounts = (d1) => RECORDS.map((t) => count(d1, t));

// syn_lab project P owned by B, with C a member; a subject by B attributing C (version v); D a reviewer of the kind
// (gD), E a reviewer of P (gE), F a steward of P (gF); v reviewed ok by D and consented by B and C: ready for F.
async function labReady(d1) {
  const p = await project(d1, B, K.lab);
  await member(d1, B, p, C, K.lab);
  const gD = await appoint(d1, A, D, 'reviewer', K.lab);
  const gE = await appointP(d1, A, p, E, 'reviewer', K.lab);
  const gF = await appointP(d1, A, p, F, 'steward', K.lab);
  const s = await applied(subjectS(d1, B, p, doc({ title: 'bypass target' }), { ...lab, contributors: [C] }));
  const v = s.version_id;
  const wD = (await applied(reviewR(d1, D, p, v, gD, lab))).review_id;
  const cB = (await applied(consentC(d1, B, p, v, { ...lab, agreement: LAB_TEXT }))).consent_id;
  const cC = (await applied(consentC(d1, C, p, v, { ...lab, agreement: LAB_TEXT }))).consent_id;
  return { p, gD, gE, gF, o: s.subject_id, v, wD, cB, cC };
}
const acceptF = (d1, x, over = {}) => decideD(d1, F, x.p, x.v, x.gF, { ...lab, ...over });

test('DB1 authentication, standing, kind, project scope and scientific roles hold under a domain\'s integration; nothing is written, no record', async () => {
  const d1 = await world({ domains: true });
  const x = await labReady(d1);
  const refuse = (run, error, why) => unchanged(d1, run, refused(error), undefined, why);
  // Scientific roles: ownership, membership, authorship and review authority decide nothing; nor another's grant or none.
  // syn_lab's requirement (a project grant) never stands in for steward authority: E names a project grant of its own.
  for (const [who, grant, why] of [[B, x.gF, 'the owner'], [C, x.gF, 'a member and contributor'], [E, x.gE, 'a reviewer of the project'],
    [D, x.gD, 'a reviewer of the kind'], [G, x.gF, "another's project grant"], [G, ID('g'), 'no grant']]) {
    await refuse(() => decideD(d1, who, x.p, x.v, grant, lab), 'not_steward', why);
  }
  // Kind and project scope: the same request in another kind's scope; another project's steward; another project's version.
  await refuse(() => acceptF(d1, x, collective), 'not_steward', 'another kind');
  await refuse(() => acceptF(d1, x, { kind: K.owned }), 'not_steward', 'a kind without records');
  const p2 = await project(d1, G, K.lab);
  const gF2 = await appointP(d1, A, p2, F, 'steward', K.lab);
  const elsewhere = (await applied(subjectS(d1, G, p2, doc({ elsewhere: 1 }), lab))).version_id;
  await refuse(() => decideD(d1, F, x.p, x.v, gF2, lab), 'not_steward', 'a steward of another project');
  await refuse(() => decideD(d1, F, x.p, elsewhere, x.gF, { ...lab, reviews: [], consents: [] }), 'version_not_found');
  await refuse(() => decideD(d1, F, p2, x.v, gF2, { ...lab, reviews: [], consents: [] }), 'version_not_found');
  // Current authentication and standing in the kind.
  states.restrict(d1, F, K.lab);
  await refuse(() => acceptF(d1, x), 'identity_restricted', 'restricted');
  states.lift(d1, F, K.lab);
  states.suspend(d1, F);
  await refuse(() => acceptF(d1, x), 'identity_suspended', 'suspended');
  states.reinstate(d1, F);
  states.rotate(d1, F);
  await refuse(() => acceptF(d1, x), 'credential_outdated', 'an outdated credential');
  // Authorship is the kernel's: a reviewer who is not a participant authors nothing in any domain.
  await refuse(() => subjectS(d1, D, x.p, doc({ d: 1 }), lab), 'not_permitted', 'a reviewer authoring');
  assert.deepEqual([count(d1, 'coord_decisions'), ...recordCounts(d1)], [0, 0, 0, 0]);
  // A restriction in another kind does not reach syn_lab: with its current credential F accepts, and only then the
  // records exist.
  states.restrict(d1, F, K.collective);
  await applied(acceptF(d1, x, { tv: 2 }));
  assert.deepEqual(recordCounts(d1), [1, 1, 0]);
});

test('DB2 independence, identity counting, exact grants, quorum, consent, evidence, lineage, artifacts and one decision: a domain loosens none', async () => {
  const d1 = await world({ domains: true });
  const x = await labReady(d1);
  const refuse = (run, error, why) => unchanged(d1, run, refused(error), undefined, why);
  // The owner and a contributor, each assigned to the project as a steward (so syn_lab's requirement holds): not independent.
  const gB = await appointP(d1, A, x.p, B, 'steward', K.lab);
  const gC = await appointP(d1, A, x.p, C, 'steward', K.lab);
  await refuse(() => decideD(d1, B, x.p, x.v, gB, lab), 'not_independent', 'the owner');
  await refuse(() => decideD(d1, C, x.p, x.v, gC, lab), 'not_independent', 'a contributor');
  // The exact evidence set: a list without the qualifying review, or without a counted consent.
  await refuse(() => acceptF(d1, x, { reviews: [] }), 'state_changed', 'a review left out');
  await refuse(() => acceptF(d1, x, { consents: [x.cB] }), 'state_changed', 'a consent left out');
  // Consent: a required consent withdrawn.
  await applied(withdrawC(d1, C, x.p, x.cC, lab));
  await refuse(() => acceptF(d1, x, { rev: 3, consents: [x.cB, x.cC].sort() }), 'state_changed', 'a withdrawn consent named');
  await refuse(() => acceptF(d1, x), 'consent_missing', 'a required consent missing');
  await applied(consentC(d1, C, x.p, x.v, { ...lab, agreement: LAB_TEXT }));
  // Lineage: a parent of another subject is not found, whatever the policy.
  const other = await applied(subjectS(d1, B, x.p, doc({ other: 1 }), lab));
  await refuse(() => versionS(d1, B, x.p, x.o, other.version_id, doc({ v: 2 }), lab), 'version_not_found', 'a foreign parent');
  // One final decision per version: the second is already_decided, and the records stay one each.
  await applied(acceptF(d1, x));
  for (const outcome of ['accept', 'reject']) {
    await refuse(() => acceptF(d1, x, { outcome }), 'already_decided', `a second ${outcome}`);
  }
  assert.deepEqual(recordCounts(d1), [1, 1, 0]);
  // After an acceptance syn_lab allows a successor; a request naming the decided version after it is stale.
  const v2 = (await applied(versionS(d1, B, x.p, x.o, x.v, doc({ v: 2 }), lab))).version_id;
  await refuse(() => versionS(d1, C, x.p, x.o, x.v, doc({ v: 3 }), lab), 'state_changed', 'a stale parent');
  assert.ok(v2);
  // Artifacts: under a syn_lab that allows references (another registry), such a version is never reviewed or accepted
  // before its artifacts are verified (008F.3; before it, never accepted), and nothing is recorded; its rejection is
  // recorded as such. Its locator is of the one class (008F.3: 'x:y' is now locator_unsupported).
  const LABX = registry(defineDomain({ ...LAB, artifacts: 'referenced' }), COLLECTIVE);
  await sourced(d1, x.p, { kind: K.lab }); // 008F.3 final review: artifact-bearing versions need a live source
  const art = await applied(createSubject(d1, LABX, await cred(B), { kind: K.lab, project_id: x.p, contributors: [],
    content: withRefs(1), nonce: nonce() }));
  const va = art.version_id;
  await refuse(() => reviewR(d1, D, x.p, va, x.gD, lab), 'artifacts_unverified', 'a review before verification');
  await applied(consentC(d1, B, x.p, va, { ...lab, agreement: LAB_TEXT }));
  const asked = async (outcome) => decideVersion(d1, LABX, await cred(F), { kind: K.lab, project_id: x.p, version_id: va, outcome,
    reason: outcome === 'accept' ? '' : 'evidence', grant_id: x.gF, rev: modRev(d1, va),
    reviews: outcome === 'accept' ? okReviews(d1, va, F) : [], consents: outcome === 'accept' ? liveConsents(d1, va) : [],
    artifacts: [], nonce: nonce() });
  await refuse(() => asked('accept'), 'artifacts_unverified', 'artifacts');
  await applied(asked('reject'));
  assert.deepEqual(rows(d1, 'SELECT outcome FROM dom_syn_lab_outcomes WHERE version_id = ?1', va), [{ outcome: 'reject' }]);
  assert.equal(count(d1, 'dom_syn_lab_accepted', `version_id = '${va}'`), 0);

  // syn_collective (no member conflict, two reviewers): the kernel's historical exclusion, identity counting, exact grants.
  const gS = d1.grants.collective;
  const q = await project(d1, S, K.collective);
  await member(d1, S, q, C, K.collective);
  await member(d1, S, q, G, K.collective);
  const c1 = await applied(subjectS(d1, C, q, doc({ c: 1 }), { ...collective, contributors: [G] }));
  const c2 = (await applied(versionS(d1, C, q, c1.subject_id, c1.version_id, doc({ c: 2 }), collective))).version_id;
  // G contributed to version 1 only and is assigned to the project as a steward: still not independent of version 2.
  const gG = await appointP(d1, S, q, G, 'steward', K.collective);
  await refuse(() => decideD(d1, G, q, c2, gG, { ...collective, outcome: 'reject' }), 'not_independent', 'an earlier contributor');
  // E holds a kind and a project reviewer grant: one reviewer, one review; one is short of syn_collective's two.
  const gEk = await appoint(d1, S, E, 'reviewer', K.collective);
  const gEp = await appointP(d1, S, q, E, 'reviewer', K.collective);
  const wE = (await applied(reviewR(d1, E, q, c2, gEk, collective))).review_id;
  await refuse(() => reviewR(d1, E, q, c2, gEp, collective), 'review_exists', 'a second grant, a second review');
  await applied(consentC(d1, C, q, c2, { ...collective, agreement: 'syn_collective/1' }));
  await refuse(() => decideD(d1, S, q, c2, gS, collective), 'reviews_insufficient', 'one identity, two grants');
  // D reviews under a kind grant that is then revoked and replaced: the review never counts again.
  const gDk = await appoint(d1, S, D, 'reviewer', K.collective);
  const wD = (await applied(reviewR(d1, D, q, c2, gDk, collective))).review_id;
  await applied(revokeRole(d1, await cred(S), { kind: K.collective, rid: D, role: 'reviewer', grant_id: gDk, nonce: nonce() }));
  await appoint(d1, S, D, 'reviewer', K.collective);
  await refuse(() => decideD(d1, S, q, c2, gS, { ...collective, reviews: [wD, wE].sort() }), 'state_changed', 'an ended grant');
  await refuse(() => decideD(d1, S, q, c2, gS, { ...collective, reviews: [wE] }), 'reviews_insufficient', 'the quorum');
  // Another independent reviewer meets the quorum.
  const gF = await appoint(d1, S, F, 'reviewer', K.collective);
  const wF = (await applied(reviewR(d1, F, q, c2, gF, collective))).review_id;
  await applied(decideD(d1, S, q, c2, gS, { ...collective, reviews: [wE, wF].sort() }));
  assert.equal(count(d1, 'dom_syn_collective_ledger'), 1);
});

test('DB3 defective record statements abort the whole decision: missing, excessive, mis-scoped, retargeted, or no table; nothing remains', async () => {
  const d1 = await world({ domains: true });
  const x = await labReady(d1);
  const other = await applied(subjectS(d1, B, x.p, doc({ other: 1 }), lab));
  const p2 = await project(d1, G, K.lab);
  // Each rewrites only the named record statement, by its structure (the table, the column list, the n-th item of the
  // SELECT list), never by the text of one expression, so a mutant of that text cannot change what the test exercises.
  // Every placeholder stays bound, so the store binds the batch as sent and only the protection under test can refuse it.
  const at = (table, change) => (s) => (s.startsWith(`INSERT INTO ${table} `) ? change(s) : s);
  // Item i of the SELECT list (decide_event, decision_id, project_id, version_id, then the chosen fields in order),
  // split at its top-level commas, replaced by `to`.
  const item = (i, to) => (s) => {
    const m = /^(INSERT INTO \w+ \([^)]*\) SELECT )(.*)( FROM coord_decisions AS d, .*)$/.exec(s);
    assert.ok(m, 'a record statement');
    const parts = [];
    let depth = 0;
    let from = 0;
    for (let j = 0; j < m[2].length; j += 1) {
      if (m[2][j] === '(') depth += 1;
      else if (m[2][j] === ')') depth -= 1;
      else if (m[2][j] === ',' && depth === 0) { parts.push(m[2].slice(from, j).trim()); from = j + 1; }
    }
    parts.push(m[2].slice(from).trim());
    assert.ok(i < parts.length);
    parts[i] = to;
    return `${m[1]}${parts.join(', ')}${m[3]}`;
  };
  const OUT = 'dom_syn_lab_outcomes'; // items: decide_event, decision_id, project_id, version_id, outcome
  const ACC = 'dom_syn_lab_accepted'; // items: decide_event, decision_id, project_id, version_id, subject_id, digest
  for (const [why, change] of [
    ['a record missing (no row)', at(OUT, (s) => `${s} AND 0`)],
    ['a record written twice', at(OUT, (s) => s.replace(/^(INSERT INTO \w+ \([^)]*\)) (SELECT .*)$/, '$1 $2 UNION ALL $2'))],
    ['another version recorded', at(OUT, item(3, `'${other.version_id}'`))],
    ['another project recorded', at(ACC, item(2, `'${p2}'`))],
    ['another decision recorded', at(OUT, item(1, `'${ID('k')}'`))],
    ['another event recorded', at(OUT, item(0, `'${ID('e')}'`))],
    ['another subject recorded', at(ACC, item(4, `'${ID('o')}'`))],
    ['another digest recorded', at(ACC, item(5, `'sha256:${'0'.repeat(64)}'`))],
    ['another outcome recorded', at(OUT, item(4, "'reject'"))],
    ['retargeted into another domain\'s table', at(ACC, (s) => s.replace(/^INSERT INTO \w+ \([^)]*\)/,
      'INSERT INTO dom_syn_collective_ledger (decide_event, decision_id, project_id, version_id, subject_id, outcome)'))],
    ['retargeted into a kernel table', at(OUT, (s) => s.replace(/^INSERT INTO \w+ \([^)]*\) SELECT .*? FROM coord_decisions AS d,/,
      'INSERT INTO coord_decision_evidence (decide_event, review_id, consent_id) SELECT ev.id, NULL, NULL FROM coord_decisions AS d,'))],
  ]) {
    const seen = [];
    await unchanged(d1, () => acceptF(d1, x, { binding: rewriting(d1, (s) => { const t = change(s); if (t !== s) seen.push(why); return t; }) }),
      UNKNOWN, undefined, why);
    assert.equal(seen.length, 1, `${why}: the rewrite applied once`);
  }
  // A domain table that does not exist, or lacks a field it records: the decision fails closed with it (outcome_unknown:
  // nothing committed). Labelled raw schema changes, restored afterwards.
  d1.raw.exec(`DROP TABLE ${OUT}`);
  await unchanged(d1, () => acceptF(d1, x), UNKNOWN, undefined, 'no table');
  d1.raw.exec(`CREATE TABLE ${OUT} (decide_event TEXT NOT NULL, decision_id TEXT NOT NULL, project_id TEXT NOT NULL, version_id TEXT NOT NULL)`);
  await unchanged(d1, () => acceptF(d1, x), UNKNOWN, undefined, 'a recorded field missing');
  d1.raw.exec(`DROP TABLE ${OUT}`);
  d1.raw.exec(DOMAIN_TABLES.split(';').find((q) => q.includes(`TABLE ${OUT} `)));
  // The faithful statements apply: the decision and exactly its records.
  const k = (await applied(acceptF(d1, x))).decision_id;
  assert.deepEqual(rows(d1, `SELECT decision_id, version_id, outcome FROM ${OUT}`), [{ decision_id: k, version_id: x.v, outcome: 'accept' }]);
  assert.deepEqual(recordCounts(d1), [1, 1, 0]);
});

test('DB4 the record post-conditions alone: a domain table\'s own trigger adding, changing or removing a row aborts the decision; kernel tables refuse it', async () => {
  const d1 = await world({ domains: true });
  const x = await labReady(d1);
  // Labelled raw triggers, as a defective domain migration would add, each dropped after its case. changes() counts
  // only the statement's own row, so each statement's count assertion passes: only the post-conditions see these.
  const cases = [
    ['a second row of the decision', 'dom_syn_lab_outcomes', "INSERT INTO dom_syn_lab_outcomes (decide_event, decision_id, project_id, "
      + "version_id, outcome) VALUES ('other', NEW.decision_id, NEW.project_id, NEW.version_id, NEW.outcome)"],
    ['a second row of the event', 'dom_syn_lab_outcomes', 'INSERT INTO dom_syn_lab_outcomes (decide_event, decision_id, project_id, '
      + "version_id, outcome) VALUES (NEW.decide_event, 'other', NEW.project_id, NEW.version_id, NEW.outcome)"],
    ['the recorded digest changed', 'dom_syn_lab_accepted', "UPDATE dom_syn_lab_accepted SET digest = 'changed' WHERE decide_event = NEW.decide_event"],
    ['the recorded outcome changed', 'dom_syn_lab_outcomes', "UPDATE dom_syn_lab_outcomes SET outcome = 'reject' WHERE decide_event = NEW.decide_event"],
    ['the record removed', 'dom_syn_lab_accepted', 'DELETE FROM dom_syn_lab_accepted WHERE decide_event = NEW.decide_event'],
    // A domain table's trigger cannot change the kernel's records: their own rules refuse it.
    ['the decision changed through the domain table', 'dom_syn_lab_outcomes', "UPDATE coord_decisions SET outcome = 'reject' "
      + 'WHERE id = NEW.decision_id'],
    ['a review added through the domain table', 'dom_syn_lab_outcomes', 'INSERT INTO coord_reviews (id, version_id, reviewer, verdict, '
      + `grant_id, role, supersedes, created_at, create_event) VALUES ('${ID('w')}', NEW.version_id, '${G}', 'ok', '${ID('g')}', `
      + "'reviewer', NULL, 0, NEW.decide_event)"],
  ];
  for (const [why, table, body] of cases) {
    d1.raw.exec(`CREATE TRIGGER defective AFTER INSERT ON ${table} BEGIN ${body}; END`);
    try { await unchanged(d1, () => acceptF(d1, x), UNKNOWN, undefined, why); } finally { d1.raw.exec('DROP TRIGGER defective'); }
  }
  await applied(acceptF(d1, x));
  assert.deepEqual(recordCounts(d1), [1, 1, 0]);
});

test('DB5 a failure at any of the 11 statements aborts the decision with its records; the identical request then applies once', async () => {
  const d1 = await world({ domains: true });
  const x = await labReady(d1);
  const input = { kind: K.lab, project_id: x.p, version_id: x.v, outcome: 'accept', reason: '', grant_id: x.gF, rev: modRev(d1, x.v),
    reviews: okReviews(d1, x.v, F), consents: liveConsents(d1, x.v), artifacts: [], nonce: nonce() };
  const cF = await cred(F);
  for (let at = 1; at < 11; at += 1) {
    d1.control.between = (i) => { if (i === at) throw new Error('fail'); };
    try { await unchanged(d1, () => decideVersion(d1, DOMAINS, cF, input), UNKNOWN, undefined, `at ${at}`); }
    finally { d1.control.between = null; }
  }
  const sizes = [];
  const out = await decideVersion({ prepare: (s) => d1.prepare(s), batch: (l) => { sizes.push(l.length); return d1.batch(l); } },
    DOMAINS, cF, input);
  assert.equal(out.internal.outcome, 'applied');
  assert.deepEqual([sizes, recordCounts(d1)], [[11], [1, 1, 0]]);
});

test('DB6 a lost response after commit and committed replays: records written once; a replay writes nothing under any registry', async () => {
  const d1 = await world({ domains: true });
  const x = await labReady(d1);
  const input = Object.freeze({ kind: K.lab, project_id: x.p, version_id: x.v, outcome: 'accept', reason: '', grant_id: x.gF,
    rev: modRev(d1, x.v), reviews: okReviews(d1, x.v, F), consents: liveConsents(d1, x.v), artifacts: [], nonce: nonce() });
  const cF = await cred(F);
  assert.deepEqual((await decideVersion(losing(d1), DOMAINS, cF, input)).external, UNKNOWN);
  assert.deepEqual([count(d1, 'coord_decisions'), ...recordCounts(d1)], [1, 1, 1, 0]);
  const k = get(d1, 'SELECT id FROM coord_decisions WHERE version_id = ?1', x.v).id;
  const after = d1.dump();
  // The identical request, under this registry and under others that would record or require something else: answered
  // from the event, naming the decision; nothing is written, no record repeated.
  const OTHER = registry(defineDomain({ ...LAB, requires: [], records: [{ table: 'accepted', on: ['accept', 'reject'], record: [] }] }),
    COLLECTIVE);
  const MORE = registry(defineDomain({ ...LAB, requires: ['assigned_decider', 'participating_creator'],
    records: [{ table: 'outcomes', on: ['accept'], record: ['outcome'] }, { table: 'accepted', on: ['accept'], record: ['digest'] }] }));
  for (const reg of [DOMAINS, OTHER, MORE, DOMAINS]) {
    const out = await decideVersion(d1, reg, cF, input);
    assert.deepEqual([out.internal.outcome, out.external.decision_id], ['replayed', k]);
    assert.equal(d1.dump(), after);
  }
  // The same nonce with another outcome or evidence: request_reused, nothing written; a new request: already_decided.
  for (const over of [{ outcome: 'reject', reason: 'other', reviews: [], consents: [] }, { reviews: [] }]) {
    await unchanged(d1, () => decideVersion(d1, DOMAINS, cF, { ...input, ...over }), refused('request_reused'));
  }
  await unchanged(d1, () => decideVersion(d1, DOMAINS, cF, { ...input, nonce: nonce() }), refused('already_decided'));
  assert.deepEqual(recordCounts(d1), [1, 1, 0]);
});

// syn_collective project Q, created by the kind steward S (no owner), with members B, C and G; G a reviewer of the kind,
// D of Q; a subject by B attributing C (version v), reviewed ok by G and D, consented by B and C; a second subject by C
// (version r). Then B, v's creator, leaves Q (it stays a live member of another project of the kind, Q2): an acceptance
// of v by S is refused creator_departed, and its every other check holds.
async function collectiveDeparted(d1) {
  const p = await project(d1, S, K.collective);
  const mB = await member(d1, S, p, B, K.collective);
  await member(d1, S, p, C, K.collective);
  await member(d1, S, p, G, K.collective);
  const gG = await appoint(d1, S, G, 'reviewer', K.collective);
  const gD = await appointP(d1, S, p, D, 'reviewer', K.collective);
  const s = await applied(subjectS(d1, B, p, doc({ title: 'departed creator' }), { ...collective, contributors: [C] }));
  const v = s.version_id;
  await applied(reviewR(d1, G, p, v, gG, collective));
  await applied(reviewR(d1, D, p, v, gD, collective));
  await applied(consentC(d1, B, p, v, { ...collective, agreement: COLLECTIVE_TEXT }));
  await applied(consentC(d1, C, p, v, { ...collective, agreement: COLLECTIVE_TEXT }));
  const r = (await applied(subjectS(d1, C, p, doc({ title: 'another' }), collective))).version_id;
  const p2 = await project(d1, S, K.collective);
  await member(d1, S, p2, B, K.collective);
  await applied(leaveProject(d1, DOMAINS, await cred(B), { kind: K.collective, project_id: p, membership_id: mB,
    nonce: nonce() }));
  return { p, v, r, o: s.subject_id };
}

// The runner's pre-commit post-condition statement (coord-op.js: `NOT <this attempt's event> OR (<c1> AND <c2> ...)`)
// with each top-level condition matching `pattern` made always true, as an omitted post-condition would be: split by its
// structure (parentheses balanced outside quotes), never by the text of one condition, so every value stays bound.
function withoutPost(pattern) {
  const split = (text, sep) => {
    const parts = [];
    let depth = 0;
    let from = 0;
    for (let i = 0, quote = null; i < text.length; i += 1) {
      const ch = text[i];
      if (quote) { if (ch === quote) quote = null; continue; }
      if (ch === "'" || ch === '"') quote = ch;
      else if (ch === '(') depth += 1;
      else if (ch === ')') depth -= 1;
      else if (depth === 0 && text.startsWith(sep, i)) { parts.push(text.slice(from, i)); from = i + sep.length; }
    }
    parts.push(text.slice(from));
    return parts;
  };
  return (sql) => {
    if (!sql.startsWith('INSERT INTO coord_assert (ok) SELECT NOT EXISTS ')) return sql;
    const [mine, all] = split(sql, ' OR ');
    assert.ok(all.startsWith('(') && all.endsWith(')'), 'the post-condition statement');
    const parts = split(all.slice(1, -1), ' AND ');
    const kept = parts.map((c) => (pattern.test(c) ? `(1 OR ${c})` : c));
    assert.ok(kept.some((c, i) => c !== parts[i]), `no post-condition matches ${pattern}`);
    return `${mine} OR (${kept.join(' AND ')})`;
  };
}
const chain = (...changes) => (sql) => changes.reduce((s, change) => change(s), sql);

test('DB7 a guard that omits a domain requirement or the successor policy commits nothing: the pre-commit post-conditions refuse it on their own; omitting both relies on the trusted operation', async () => {
  // The kernel's own rules: the owner, assigned (so the requirement holds), with the kernel's independence check removed
  // from the guard: migration 0008 refuses the decision on its own; nothing remains, no record.
  {
    const d1 = await world({ domains: true });
    const x = await labReady(d1);
    const gB = await appointP(d1, A, x.p, B, 'steward', K.lab);
    await unchanged(d1, () => decideD(d1, B, x.p, x.v, gB, { ...lab, binding: rewriting(d1, withoutCheck(/^\(NOT \(\(p\.owner IS/)) }),
      UNKNOWN, undefined, 'the owner deciding');
  }
  // The domain's conditions, each four ways: as built (the guard refuses: a refusal with its own code, and the
  // post-condition, read only when the guard applied, never turns it into another answer); the guard's check omitted (the
  // post-condition aborts the whole batch before commit: outcome_unknown, every table as it was); the post-condition
  // omitted (the guard alone refuses); both omitted, in a world of its own (the change commits: the runner's diagnosis,
  // which still reads the check, reports it inconsistent after the fact and undoes nothing; this guarantee rests on the
  // trusted operation, not on the database). Each world first commits a decision or a version that meets the condition,
  // so a post-condition about anything but this attempt's own row would hold. Then the eligible request commits, under
  // the defective guard too, so the post-condition refuses only what the condition forbids.
  const cases = [
    { what: 'assigned_decider: an unassigned kind steward of syn_lab', error: 'decider_unassigned',
      guard: /a\.source IS 'project'/, post: /coord_project_roles AS dg/,
      async ready(d1) {
        const x = await labReady(d1);
        const other = (await applied(subjectS(d1, B, x.p, doc({ prior: 1 }), lab))).version_id;
        await applied(decideD(d1, F, x.p, other, x.gF, { ...lab, outcome: 'revise' }));
        return x;
      },
      run: (d1, x, binding) => decideD(d1, A, x.p, x.v, d1.grants.lab, { ...lab, binding }),
      committed: (d1, x) => assert.equal(get(d1, 'SELECT decider FROM coord_decisions WHERE version_id = ?1', x.v).decider, A),
      async eligible(d1, x, binding) {
        await applied(decideD(d1, F, x.p, x.v, x.gF, { ...lab, binding }));
        assert.deepEqual(recordCounts(d1), [1, 2, 0]);
      } },
    { what: 'participating_creator: syn_collective, the creator departed', error: 'creator_departed',
      guard: /cm\.rid = v\.created_by/, post: /coord_memberships AS dm/,
      async ready(d1) {
        const y = await collectiveDeparted(d1);
        await applied(decideD(d1, S, y.p, y.r, d1.grants.collective, { ...collective, outcome: 'reject' }));
        return y;
      },
      run: (d1, y, binding) => decideD(d1, S, y.p, y.v, d1.grants.collective, { ...collective, binding }),
      committed: (d1, y) => assert.equal(get(d1, 'SELECT outcome FROM coord_decisions WHERE version_id = ?1', y.v).outcome, 'accept'),
      async eligible(d1, y, binding) {
        // B rejoins: accepted, its response lost. B leaves again; the identical request is acknowledged from its event,
        // the requirement and its post-condition never read again, nothing written (no second ledger row).
        const mB = await member(d1, S, y.p, B, K.collective);
        const n = nonce();
        const lost = await decideD(d1, S, y.p, y.v, d1.grants.collective, { ...collective, nonce: n, binding: losing(d1) });
        assert.deepEqual(lost.external, UNKNOWN);
        assert.equal(count(d1, 'dom_syn_collective_ledger', `version_id = '${y.v}'`), 1);
        await applied(leaveProject(d1, DOMAINS, await cred(B), { kind: K.collective, project_id: y.p, membership_id: mB,
          nonce: nonce() }));
        const before = d1.dump();
        const again = await decideD(d1, S, y.p, y.v, d1.grants.collective, { ...collective, nonce: n, binding });
        assert.equal(again.internal.outcome, 'replayed');
        assert.equal(d1.dump(), before);
      } },
    { what: 'after_rejection deny: a successor of a rejected syn_lab version', error: 'rejection_final',
      guard: /rd\.outcome = 'reject'/, post: /coord_decisions AS nd/,
      async ready(d1) {
        const x = await labReady(d1);
        await applied(decideD(d1, F, x.p, x.v, x.gF, { ...lab, outcome: 'reject' }));
        const other = await applied(subjectS(d1, B, x.p, doc({ prior: 2 }), lab));
        await applied(decideD(d1, F, x.p, other.version_id, x.gF, { ...lab, outcome: 'revise' }));
        await applied(versionS(d1, B, x.p, other.subject_id, other.version_id, doc({ prior: 3 }), lab));
        return x;
      },
      run: (d1, x, binding) => versionS(d1, B, x.p, x.o, x.v, doc({ title: 'bypass target', again: true }), { ...lab, binding }),
      committed: (d1, x) => assert.equal(count(d1, 'coord_versions', `parent = '${x.v}'`), 1),
      async eligible(d1, x, binding) {
        // A successor of a version sent back for revision, under the defective guard.
        const s = await applied(subjectS(d1, B, x.p, doc({ revised: 1 }), lab));
        await applied(decideD(d1, F, x.p, s.version_id, x.gF, { ...lab, outcome: 'revise' }));
        await applied(versionS(d1, B, x.p, s.subject_id, s.version_id, doc({ revised: 2 }), { ...lab, binding }));
      } },
  ];
  for (const c of cases) {
    const d1 = await world({ domains: true });
    const x = await c.ready(d1);
    const plain = await unchanged(d1, () => c.run(d1, x, d1), refused(c.error), undefined, `${c.what}: as built`);
    assert.deepEqual(plain.internal, { ok: false, outcome: 'refused', error: c.error }, c.what);
    await unchanged(d1, () => c.run(d1, x, rewriting(d1, withoutCheck(c.guard))), UNKNOWN, undefined, `${c.what}: guard omitted`);
    await unchanged(d1, () => c.run(d1, x, rewriting(d1, withoutPost(c.post))), refused(c.error), undefined,
      `${c.what}: post-condition omitted`);
    await c.eligible(d1, x, rewriting(d1, withoutCheck(c.guard)));
    const d2 = await world({ domains: true });
    const y = await c.ready(d2);
    const out = await c.run(d2, y, rewriting(d2, chain(withoutCheck(c.guard), withoutPost(c.post))));
    assert.deepEqual(out.internal, { ok: false, outcome: 'inconsistent', violation: 'bad_diagnosis' }, `${c.what}: both omitted`);
    assert.deepEqual(out.external, refused('coord_inconsistent'));
    c.committed(d2, y);
  }
});

test('DB8 the sources: records only into dom_<kind>_<table>, built by the kernel from this event; no domain code, binding or SQL', () => {
  const dir = new URL('../public/_worker.js/', import.meta.url);
  const source = (f) => readFileSync(new URL(f, dir), 'utf8');
  const code = (f) => source(f).split('\n').filter((l) => !l.trimStart().startsWith('//')).join('\n');
  // coord-decisions.js: its only computed write target is the domain's own table, named by the kernel from the domain's
  // kind and its table, and each record statement reads this attempt's event.
  const decisions = code('coord-decisions.js');
  assert.deepEqual([...decisions.matchAll(/INSERT INTO \$\{(\w+)\}/g)].map((m) => m[1]), ['table']);
  assert.match(decisions, /\[`dom_\$\{domain\.kind\}_\$\{r\.table\}`,/);
  assert.match(decisions, /FROM coord_decisions AS d, \$\{CURRENT\} `\s*\+ 'AND d\.decide_event = ev\.id'/);
  assert.doesNotMatch(decisions, /\b(UPDATE|DELETE|REPLACE|UPSERT)\b|ON CONFLICT/);
  // The requirement conditions are reads; the registry module builds no write and loads no code.
  const eligibility = code('coord-eligibility.js');
  assert.doesNotMatch(eligibility, /\b(INSERT|UPDATE|DELETE|REPLACE)\b/);
  assert.doesNotMatch(source('coord-domains.js'), /\b(INSERT|UPDATE|DELETE|REPLACE)\b|\beval\(|new Function|\bimport\(/);
  // A domain hands the kernel data only: every field of a defined domain is a string, a number or a frozen array or object
  // of them, never a function.
  const plainData = (v) => (typeof v === 'string' || typeof v === 'number'
    || (Object.isFrozen(v) && (Array.isArray(v) ? v.every(plainData) : Object.values(v).every(plainData))));
  for (const d of [LAB, COLLECTIVE]) assert.ok(Object.values(d).every(plainData), d.kind);
});

test('DB9 safety probe: whatever the answer, a decision a domain requirement forbids, or a successor the domain denies, never commits', async () => {
  // Only the safety property, never the refusal code (DB7, DI1 to DI5 check those): the request is not acknowledged and
  // every table is as it was.
  const probe = async (d1, run, what) => {
    const before = d1.dump();
    const out = await run();
    assert.ok(out.external.ok === false && d1.dump() === before, `committed (safety probe): ${what}`);
  };
  let d1 = await world({ domains: true });
  let x = await labReady(d1);
  await probe(d1, () => decideD(d1, A, x.p, x.v, d1.grants.lab, lab), 'assigned_decider, an unassigned kind steward');
  await applied(decideD(d1, F, x.p, x.v, x.gF, { ...lab, outcome: 'reject' }));
  await probe(d1, () => versionS(d1, B, x.p, x.o, x.v, doc({ again: 1 }), lab), 'after_rejection deny, a successor of a rejection');
  d1 = await world({ domains: true });
  x = await collectiveDeparted(d1);
  await probe(d1, () => decideD(d1, S, x.p, x.v, d1.grants.collective, collective), 'participating_creator, a departed creator');
});
