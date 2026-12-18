// 008F.4 publication authority and lifecycle (contracts/COORD.md §4.13; coord-publications.js; migration 0011): an
// accepted artifact-free version (PB1) and an artifact-bearing one (PB2) published by an exact steward grant, atomically
// with its generation, evidence and outbox; every eligibility condition refusing alone (PB3, PB4); who may publish and
// who never can, an executor included, at the runner and the database (PB5); the explicit withdrawal (PB6);
// supersession by the newer version's publication (PB7); replacement publication and no automatic restoration (PB8);
// identity standing changes that do not end a live publication, and the safe serving view of agreement removal (PB9);
// replays and lost answers (PB10); failure at every statement and the measured counts (PB11); sources (PB12).
// 008F.4 final review (decided 2026-12-18): the whole supersession sequence (PB13); the corrective 'ineligible' ending
// (PB14); current eligibility apart from the live record, case by case at five levels: the historical record, current
// eligibility, serving, the pending share and the public snapshot, for standing changes (PB15) and for the domain,
// a consent withdrawal and an integrity loss (PB16).
// Synthetic kinds, identities and evidence; node:sqlite and Node's WebCrypto, one call at a time.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as states from './coord-states.js';
import { A, B, C, D, DOMAINS, E, K, LIST, PUB, UNKNOWN, applied, appointP, consentC, count, cred, decideD, get,
  liveConsents, losing, member, modRev, nonce, otherForms, project, refused, refusedWhole, reviewR, rows, subjectS,
  unchanged, versionS, withdrawC } from './coord-synthetic.js';
import { executorCheck } from '../public/_worker.js/executor-auth.js';
import { claimX, effectOf, xcred } from './coord-execution-synthetic.js';
import { invalidateX, verifyAll } from './coord-artifact-synthetic.js';
import { PUB_TEXT, accepted, boundOf, content, effectsOf, eligibleNow, generationOf, liveOf, publicationOf, publishP,
  pubWorld, recheckX, runShare, runSync, served, sharedScene, syncOf, withdrawP } from './coord-publication-synthetic.js';
import { FakeKV } from './fake-kv.js';
import { defineDomain, registry } from '../public/_worker.js/coord-domains.js';
import { requestPublication, withdrawPublication } from '../public/_worker.js/coord-publications.js';
import { CURRENT, protectedChange } from '../public/_worker.js/coord-op.js';
import { COORD } from '../public/_worker.js/config.js';

const counting = (d1, sizes) => ({ prepare: (s) => d1.prepare(s), batch: (l) => { sizes.push(l.length); return d1.batch(l); } });
const tables = (d1) => Object.fromEntries(rows(d1, "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
  .map(({ name }) => [name, rows(d1, `SELECT * FROM "${name}" ORDER BY 1`)]));
const changed = (before, after) => Object.keys(after).filter((t) => JSON.stringify(before[t]) !== JSON.stringify(after[t]));
const evidenceOf = (d1, l) => rows(d1, 'SELECT pe.consent_id, pe.verification_id, pe.version_id FROM coord_publication_evidence '
  + 'AS pe JOIN coord_publications AS l ON l.request_event = pe.request_event WHERE l.id = ?1 ORDER BY 1, 2', l);
const decisionOf = (d1, k) => get(d1, 'SELECT * FROM coord_decisions WHERE id = ?1', k);

test('PB1 an accepted artifact-free version: one event opens the publication at the next generation, seals its evidence and writes its sync; 13 statements; nothing else', async () => {
  const d1 = await pubWorld();
  const s = await accepted(d1, { kind: K.list });
  const decision = decisionOf(d1, s.k);
  const before = tables(d1);
  const sizes = [];
  const out = await publishP(d1, s, { kind: K.list, binding: counting(d1, sizes) });
  assert.equal(out.internal.outcome, 'applied');
  assert.deepEqual(sizes, [13]); // guard, diagnosis; generation, supersede end, evidence, publication, outbox, each counted; post
  const l = out.external.publication_id;
  assert.match(l, /^l_[0-9a-f]{32}$/);
  assert.deepEqual(out.external, { ok: true, replay: false, kind: K.list, publication_id: l, version_id: s.v, superseded: null });
  const ev = out.internal.event;
  assert.deepEqual([ev.publication_id, ev.grant_id, ev.role, ev.project_id, ev.version_id, ev.decision_id],
    [l, d1.grants.list, 'steward', null, null, null]);
  const pub = publicationOf(d1, l);
  assert.deepEqual(pub, { id: l, kind: K.list, project_id: s.p, subject_id: s.o, version_id: s.v, decision_id: s.k,
    exposure: 'listing', requested_by: A, grant_id: d1.grants.list, rev: modRev(d1, s.v), consents: 1, artifacts: 0,
    opened_gen: 1, opened_at: ev.at, request_event: ev.id, ended_at: null, end_event: null, end_reason: null, closed_gen: null });
  assert.deepEqual(evidenceOf(d1, l), [{ consent_id: s.consents[0], verification_id: null, version_id: s.v }]);
  assert.deepEqual(rows(d1, 'SELECT kind, generation, create_event FROM coord_projection_generations'),
    [{ kind: K.list, generation: 1, create_event: ev.id }]);
  const effects = effectsOf(d1, 'create_event = ?1', ev.id);
  assert.deepEqual(effects.map((e) => [e.type, e.kind, e.generation, e.publication_id, e.state, e.attempts]),
    [['projection_sync', K.list, 1, null, 'pending', 0]]);
  assert.deepEqual(changed(before, tables(d1)), ['coord_effects', 'coord_events', 'coord_projection_generations',
    'coord_publication_evidence', 'coord_publications']);
  // The acceptance is unchanged: a publication is a separate authorization, never a change of the decision.
  assert.deepEqual(decisionOf(d1, s.k), decision);
});

test('PB2 an accepted artifact-bearing version: the evidence holds exactly the acceptance\'s verifications, each fresh; one share per counted snapshot, exact; 13 statements', async () => {
  const d1 = await pubWorld();
  const s = await accepted(d1, { n: 3, contributors: [] });
  const sizes = [];
  const out = await publishP(d1, s, { binding: counting(d1, sizes) });
  assert.equal(out.internal.outcome, 'applied', JSON.stringify(out.external));
  assert.deepEqual(sizes, [13]);
  const l = out.external.publication_id;
  assert.deepEqual(publicationOf(d1, l).exposure, 'listing_with_files');
  assert.deepEqual(evidenceOf(d1, l).filter((x) => x.verification_id).map((x) => x.verification_id), s.verifications);
  const shares = effectsOf(d1, "type = 'snapshot_share' AND publication_id = ?1", l);
  assert.equal(shares.length, 3);
  for (const f of shares) {
    const h = get(d1, 'SELECT * FROM coord_artifact_verifications WHERE id = ?1', f.verification_id);
    assert.deepEqual([f.kind, f.project_id, f.subject_id, f.version_id, f.artifact, f.locator, f.expected_sha256,
      f.expected_bytes, f.media_type, f.generation, f.create_event, f.state],
    [K.pub, s.p, s.o, s.v, h.artifact, h.snapshot_ref, h.expected_sha256, h.expected_bytes, null, null,
      out.internal.event.id, 'pending']);
  }
  assert.deepEqual(shares.map((f) => f.verification_id).sort(), s.verifications);
  assert.equal(effectsOf(d1, "type = 'projection_sync' AND create_event = ?1", out.internal.event.id).length, 1);
  // A domain that lists without files, its versions declaring artifacts: the evidence holds the verifications, and no
  // snapshot is shared.
  const listingOnly = registry(defineDomain({ ...PUB, publication: 'listing' }));
  const t = await accepted(d1, { n: 2 });
  const o2 = await publishP(d1, t, { domains: listingOnly });
  assert.equal(o2.internal.outcome, 'applied', JSON.stringify(o2.external));
  const l2 = o2.external.publication_id;
  assert.equal(publicationOf(d1, l2).exposure, 'listing');
  assert.equal(evidenceOf(d1, l2).filter((x) => x.verification_id).length, 2);
  assert.deepEqual(effectsOf(d1, 'create_event = ?1', o2.internal.event.id).map((e) => e.type), ['projection_sync']);
});

test('PB3 current eligibility: missing acceptance, missing or withdrawn consent, unsupported wording, lost or stale integrity, another evidence set and the wrong scope each refuse alone, changing nothing', async () => {
  const d1 = await pubWorld();
  // Missing acceptance, every other condition holding: an undecided head with its owner's consent, named with another
  // version's acceptance. Then another version's decision; an undecided version; a version sent back for revision.
  const h = await accepted(d1, { kind: K.list });
  const headV = (await applied(versionS(d1, B, h.p, h.o, h.v, content(0, { title: 'the undecided head' }),
    { kind: K.list }))).version_id;
  await applied(consentC(d1, B, h.p, headV, { kind: K.list, agreement: 'syn_list/1' }));
  await unchanged(d1, () => publishP(d1, { ...h, v: headV }, { kind: K.list }), refused('not_accepted'), undefined,
    'the undecided head, its consent given');
  const s = await accepted(d1, { n: 2 });
  const other = await accepted(d1, { n: 1 });
  await unchanged(d1, () => publishP(d1, s, { decision_id: other.k }), refused('not_accepted'), undefined, 'another decision');
  const r = await accepted(d1, { kind: K.list });
  const undecidedV = (await applied(versionS(d1, B, r.p, r.o, r.v, content(0, { title: 'a revision' }),
    { kind: K.list }))).version_id;
  await unchanged(d1, () => publishP(d1, { ...r, v: undecidedV }, { kind: K.list }), refused('not_accepted'), undefined,
    'undecided');
  const kRev = (await applied(decideD(d1, A, r.p, undecidedV, d1.grants.list, { kind: K.list, outcome: 'revise' })))
    .decision_id;
  await unchanged(d1, () => publishP(d1, { ...r, v: undecidedV, k: kRev }, { kind: K.list }), refused('not_accepted'),
    undefined, 'revise');
  // Missing consent: the owner's consent withdrawn; named as before (state_changed) or as now (consent_missing).
  const stale = { rev: modRev(d1, s.v), consents: liveConsents(d1, s.v) };
  await applied(withdrawC(d1, B, s.p, s.consents[0], { kind: K.pub }));
  await unchanged(d1, () => publishP(d1, s, stale), refused('state_changed'), undefined, 'built before the withdrawal');
  await unchanged(d1, () => publishP(d1, s), refused('consent_missing'), undefined, 'the consent missing now');
  await applied(consentC(d1, B, s.p, s.v, { kind: K.pub, agreement: PUB_TEXT })); // F15: a replacement, for publication
  // Unsupported wording: a deployment that no longer accepts the text the consent names (syn_pub/2).
  const narrowed = registry(defineDomain({ ...PUB, agreements: ['syn_pub/1'] }));
  await unchanged(d1, () => publishP(d1, s, { domains: narrowed }), refused('state_changed'), undefined,
    'its consent no longer counted (named)');
  await unchanged(d1, () => publishP(d1, s, { domains: narrowed, consents: [] }), refused('consent_missing'), undefined,
    'its consent no longer counted');
  // Another evidence set: a subset, another version's verification, and an empty list for an artifact-bearing version.
  for (const [why, artifacts] of [['a subset', s.verifications.slice(1)], ['another version\'s', other.verifications],
    ['none', []]]) {
    await unchanged(d1, () => publishP(d1, s, { artifacts }), refused('state_changed'), undefined, why);
  }
  // Temporary integrity uncertainty: no intact observation within 24 hours fails closed; a recheck restores it.
  d1.control.now += COORD.publication.fresh + 1;
  await unchanged(d1, () => publishP(d1, s), refused('integrity_stale'), undefined, 'no fresh observation');
  await applied(recheckX(d1, d1.x.V, s.verifications[0]));
  await unchanged(d1, () => publishP(d1, s), refused('integrity_stale'), undefined, 'one of two rechecked');
  await applied(recheckX(d1, d1.x.V, s.verifications[1]));
  // Lost integrity: an invalidated verification is never replaced on the old acceptance.
  await applied(invalidateX(d1, d1.x.V, other.verifications[0], 'snapshot_missing', { kind: K.pub }));
  await unchanged(d1, () => publishP(d1, other), refused('integrity_lost'), undefined, 'an invalidated verification');
  // The wrong scope: another project, another kind, an unknown version.
  await unchanged(d1, () => publishP(d1, s, { project_id: other.p }), refused('version_not_found'), undefined, 'another project');
  await unchanged(d1, () => publishP(d1, s, { kind: K.list }), refused('not_steward'), undefined, 'another kind');
  await unchanged(d1, () => publishP(d1, s, { version_id: `v_${'0'.repeat(32)}` }), refused('version_not_found'));
  // With every condition holding again, it publishes.
  assert.equal((await publishP(d1, s)).internal.outcome, 'applied');
});

test('PB4 forms and kinds: malformed requests refused whole before the store; a kind without a domain or one that never publishes refused before the store', async () => {
  const d1 = await pubWorld();
  const s = await accepted(d1, { kind: K.list });
  const valid = { kind: K.list, project_id: s.p, version_id: s.v, decision_id: s.k, grant_id: d1.grants.list,
    rev: modRev(d1, s.v), consents: liveConsents(d1, s.v), artifacts: [], supersedes: null, nonce: nonce() };
  const { forms } = otherForms(valid, { publication_id: `l_${'0'.repeat(32)}` });
  for (const [why, input] of forms) {
    await refusedWhole(d1, async () => requestPublication(d1, DOMAINS, await cred(A), input), why);
  }
  for (const [why, over] of [['rev', { rev: -1 }], ['consents descending', { consents: [...valid.consents, `n_${'0'.repeat(32)}`] }],
    ['an artifact id', { artifacts: ['h_1'] }], ['supersedes', { supersedes: 'l_x' }], ['decision', { decision_id: s.v }]]) {
    await refusedWhole(d1, async () => requestPublication(d1, DOMAINS, await cred(A), { ...valid, ...over }), why);
  }
  await unchanged(d1, async () => requestPublication(d1, DOMAINS, await cred(A), { ...valid, kind: 'syn_nowhere' }),
    refused('kind_unsupported'), 0);
  await unchanged(d1, async () => requestPublication(d1, DOMAINS, await cred(A), { ...valid, kind: K.owned }),
    refused('publication_unsupported'), 0);
  const wvalid = { kind: K.list, publication_id: `l_${'0'.repeat(32)}`, grant_id: d1.grants.list, reason: 'withdrawn',
    nonce: nonce() };
  for (const [why, input] of otherForms(wvalid, {}).forms) {
    await refusedWhole(d1, async () => withdrawPublication(d1, DOMAINS, await cred(A), input), why);
  }
  await refusedWhole(d1, async () => withdrawPublication(d1, DOMAINS, await cred(A), { ...wvalid, reason: 'error' }), 'reason');
});

test('PB5 authority: only an exact effective steward grant covering the project publishes; ownership, membership, authorship, review and an executor never do, at the runner and in the database', async () => {
  const d1 = await pubWorld();
  const s = await accepted(d1, { kind: K.list });
  await member(d1, B, s.p, C, K.list);
  // The owner (who authored and consented), a member, a reviewer of the kind: not stewards.
  await unchanged(d1, () => publishP(d1, s, { kind: K.list, by: B }), refused('not_steward'), undefined, 'the owner');
  await unchanged(d1, () => publishP(d1, s, { kind: K.list, by: C }), refused('not_steward'), undefined, 'a member');
  await unchanged(d1, () => publishP(d1, s, { kind: K.list, by: D, grant: d1.reviewer.list }), refused('not_steward'),
    undefined, 'a reviewer grant');
  // Another steward's grant named by the caller; a restricted or suspended steward.
  const gE = await appointP(d1, A, s.p, E, 'steward', K.list);
  await unchanged(d1, () => publishP(d1, s, { kind: K.list, by: E }), refused('not_steward'), undefined, 'A\'s grant named by E');
  states.restrict(d1, E, K.list);
  await unchanged(d1, () => publishP(d1, s, { kind: K.list, by: E, grant: gE }), refused('identity_restricted'));
  states.lift(d1, E, K.list);
  states.suspend(d1, E);
  await unchanged(d1, () => publishP(d1, s, { kind: K.list, by: E, grant: gE }), refused('identity_suspended'));
  states.reinstate(d1, E);
  // A project steward (an exact project grant) publishes.
  assert.equal((await publishP(d1, s, { kind: K.list, by: E, grant: gE })).internal.outcome, 'applied');
  // An executor: its credential is no research credential (the operation refuses it before anything is sent), the
  // runner refuses its principal for any publication action, and the database refuses its event.
  const x = d1.x.Q;
  const t = await accepted(d1, { kind: K.list });
  await assert.rejects(requestPublication(d1, DOMAINS, await xcred(x), { kind: K.list, project_id: t.p, version_id: t.v,
    decision_id: t.k, grant_id: d1.grants.list, rev: modRev(d1, t.v), consents: liveConsents(d1, t.v), artifacts: [],
    supersedes: null, nonce: nonce() }), TypeError);
  await assert.rejects(protectedChange(d1, { action: 'publication_request', by: executorCheck(await xcred(x),
    { scope: 'kind', kind: K.list }), nonce: nonce(), values: {}, event: { publication_id: "'l_x'" },
  effects: [{ rows: 0, sql: `UPDATE coord_publications SET end_reason = NULL FROM ${CURRENT} AND 0` }] }), TypeError);
  const raw = { id: `e_${'7'.repeat(32)}`, key: 'k'.repeat(64), fingerprint: 'f'.repeat(64), attempt: nonce(), at: d1.control.now,
    actor: x, action: 'publication_request', kind: K.list, executor_id: x, publication_id: `l_${'7'.repeat(32)}`,
    grant_id: d1.grants.list, role: 'steward' };
  const cols = Object.keys(raw);
  assert.throws(() => d1.raw.prepare(`INSERT INTO coord_events (${cols.join(', ')}) VALUES (${cols.map((_, i) => `?${i + 1}`)
    .join(', ')})`).run(...Object.values(raw)), /coord_events: an execution field or actor outside|a publication field/);
});

test('PB6 explicit withdrawal: any steward of the project ends the exact publication, with its generation, unshares and sync; the decision and evidence stay; a stale withdrawal ends nothing; 9 statements', async () => {
  const d1 = await pubWorld();
  const s = await accepted(d1, { n: 2 });
  const l = (await applied(publishP(d1, s))).publication_id;
  const decision = decisionOf(d1, s.k);
  const evidence = evidenceOf(d1, l);
  // Not a steward: the owner; another kind's steward grant.
  await unchanged(d1, () => withdrawP(d1, l, { by: B }), refused('not_steward'), undefined, 'the owner');
  await unchanged(d1, () => withdrawP(d1, l, { grant: d1.grants.owned }), refused('not_steward'), undefined, 'another kind\'s grant');
  await unchanged(d1, () => withdrawP(d1, `l_${'0'.repeat(32)}`), refused('not_steward'), undefined, 'no such publication');
  d1.control.now += 5;
  const sizes = [];
  const out = await withdrawP(d1, l, { binding: counting(d1, sizes) });
  assert.equal(out.internal.outcome, 'applied');
  assert.deepEqual(sizes, [9]);
  assert.deepEqual(out.external, { ok: true, replay: false, kind: K.pub, publication_id: l, reason: 'withdrawn' });
  const pub = publicationOf(d1, l);
  assert.deepEqual([pub.ended_at, pub.end_event, pub.end_reason, pub.closed_gen], [d1.control.now, out.internal.event.id,
    'withdrawn', 2]);
  const effects = effectsOf(d1, 'create_event = ?1', out.internal.event.id);
  assert.deepEqual(effects.map((e) => e.type).sort(), ['projection_sync', 'snapshot_unshare', 'snapshot_unshare']);
  assert.deepEqual(effects.filter((e) => e.type === 'snapshot_unshare').map((e) => e.verification_id).sort(), s.verifications);
  assert.equal(effects.find((e) => e.type === 'projection_sync').generation, 2);
  assert.deepEqual(decisionOf(d1, s.k), decision);
  assert.deepEqual(evidenceOf(d1, l), evidence);
  // Stale: the publication already ended; with another reason too.
  await unchanged(d1, () => withdrawP(d1, l), refused('publication_ended'));
  await unchanged(d1, () => withdrawP(d1, l, { reason: 'restore' }), refused('publication_ended'));
  // restore (the runbook's reason), on a fresh publication of the same version.
  d1.control.now += 5;
  const l2 = (await applied(publishP(d1, s))).publication_id;
  assert.equal((await applied(withdrawP(d1, l2, { reason: 'restore' }))).reason, 'restore');
  assert.equal(publicationOf(d1, l2).end_reason, 'restore');
});

test('PB7 supersession: the newer accepted version\'s publication ends the older one in its own batch; the older version can no longer be published; a request expecting another live publication is stale', async () => {
  const d1 = await pubWorld();
  const s1 = await accepted(d1, { n: 1 });
  const l1 = (await applied(publishP(d1, s1))).publication_id;
  // A successor created, reviewed and accepted: the older publication stays live meanwhile (decided 2026-12-18).
  const s2 = await accepted(d1, { n: 2, p: s1.p, o: s1.o, parent: s1.v });
  assert.equal(liveOf(d1, s1.o), l1);
  // The older version is no longer the latest accepted: never newly published (P2), its publication withdrawn and
  // every other condition holding.
  await applied(withdrawP(d1, l1));
  await unchanged(d1, () => publishP(d1, s1), refused('version_superseded'));
  // Supersession proper, in a fresh world: the older version published, the newer accepted and published.
  const w = await pubWorld();
  const t1 = await accepted(w, { n: 1 });
  const m1 = (await applied(publishP(w, t1))).publication_id;
  const t2 = await accepted(w, { n: 2, p: t1.p, o: t1.o, parent: t1.v });
  await unchanged(w, () => publishP(w, t2, { supersedes: null }), refused('state_changed'), undefined, 'not expecting m1');
  const sizes = [];
  const out = await publishP(w, t2, { binding: counting(w, sizes) });
  assert.equal(out.internal.outcome, 'applied', JSON.stringify(out.external));
  assert.deepEqual(sizes, [13]);
  assert.equal(out.external.superseded, m1);
  const m2 = out.external.publication_id;
  const old = publicationOf(w, m1);
  assert.deepEqual([old.end_event, old.end_reason, old.closed_gen], [out.internal.event.id, 'superseded', 2]);
  assert.equal(publicationOf(w, m2).opened_gen, 2);
  const effects = effectsOf(w, 'create_event = ?1', out.internal.event.id);
  assert.deepEqual(effects.map((e) => [e.type, e.publication_id]).sort(), [['projection_sync', null],
    ['snapshot_share', m2], ['snapshot_share', m2], ['snapshot_unshare', m1]].sort());
  assert.equal(liveOf(w, t1.o), m2);
});

test('PB8 replacement and no automatic restoration: an ended publication never reopens; a later consent, a lifted restriction, a reinstatement or a recheck publishes nothing; a new request is a new record', async () => {
  const d1 = await pubWorld();
  const s = await accepted(d1, { n: 1 });
  const l1 = (await applied(publishP(d1, s))).publication_id;
  await applied(withdrawC(d1, B, s.p, s.consents[0], { kind: K.pub }));
  assert.equal(publicationOf(d1, l1).end_reason, 'consent_withdrawn');
  const quiet = () => [count(d1, 'coord_publications'), count(d1, 'coord_projection_generations'), count(d1, 'coord_effects')];
  const before = quiet();
  // The consenter gives a replacement consent; is restricted and lifted; suspended and reinstated; the snapshot rechecked.
  await applied(consentC(d1, B, s.p, s.v, { kind: K.pub, agreement: PUB_TEXT }));
  states.restrict(d1, B, K.pub);
  states.lift(d1, B, K.pub);
  states.suspend(d1, B);
  states.reinstate(d1, B);
  await applied(recheckX(d1, d1.x.V, s.verifications[0]));
  assert.deepEqual(quiet(), before);
  assert.equal(liveOf(d1, s.o), null);
  assert.ok(publicationOf(d1, l1).ended_at !== null);
  // The ended record cannot be revived directly either.
  assert.throws(() => d1.raw.prepare('UPDATE coord_publications SET ended_at = NULL, end_event = NULL, end_reason = NULL, '
    + 'closed_gen = NULL WHERE id = ?1').run(l1), /an update ends a live publication, once|an end matches an allowed event/);
  // A fresh request: a new id, counting the replacement consent; the ended one kept as it was.
  const l2 = (await applied(publishP(d1, s))).publication_id;
  assert.notEqual(l2, l1);
  assert.deepEqual(evidenceOf(d1, l2).filter((x) => x.consent_id).map((x) => x.consent_id), liveConsents(d1, s.v));
  assert.equal(publicationOf(d1, l1).end_reason, 'consent_withdrawn');
});

test('PB9 standing changes end no live publication (F12); they block new ones; a text the domain no longer accepts is left out of what is served at once', async () => {
  const d1 = await pubWorld();
  const s = await accepted(d1, { n: 1, contributors: [] });
  const l = (await applied(publishP(d1, s))).publication_id;
  for (const [change, undo] of [[() => states.restrict(d1, B, K.pub), () => states.lift(d1, B, K.pub)],
    [() => states.suspend(d1, B), () => states.reinstate(d1, B)]]) {
    change();
    assert.equal(publicationOf(d1, l).ended_at, null);
    undo();
  }
  // The publishing steward loses its grant: the publication stays (its authority was consumed when it opened).
  const s2 = await accepted(d1, { kind: K.list });
  const gE = await appointP(d1, A, s2.p, E, 'steward', K.list);
  const l2 = (await applied(publishP(d1, s2, { kind: K.list, by: E, grant: gE }))).publication_id;
  states.revoke(d1, E);
  assert.equal(publicationOf(d1, l2).ended_at, null);
  // A consenter's restriction blocks a new publication of another version (its consent no longer counts).
  const s3 = await accepted(d1, { kind: K.list });
  states.restrict(d1, B, K.list);
  await unchanged(d1, () => publishP(d1, s3, { kind: K.list }), refused('state_changed'));
  await unchanged(d1, () => publishP(d1, s3, { kind: K.list, consents: [] }), refused('consent_missing'));
  states.lift(d1, B, K.list);
  // Permanent revocation of a consenter: its consents stay live and its publications stay (F12, Phase A §12.1).
  states.revoke(d1, B);
  assert.equal(publicationOf(d1, l).ended_at, null);
  assert.equal(count(d1, 'coord_consents', `rid = '${B}' AND withdrawn_at IS NULL`) > 0, true);
});

test('PB10 replays and lost answers: the identical request after a commit is answered from its event, writing nothing; a reused nonce with other evidence is request_reused; a replay needs the grant still', async () => {
  const d1 = await pubWorld();
  const s = await accepted(d1, { n: 1 });
  const n = nonce();
  const input = { rev: modRev(d1, s.v), consents: liveConsents(d1, s.v), artifacts: boundOf(d1, s.k), supersedes: null };
  assert.deepEqual((await publishP(d1, s, { ...input, n, binding: losing(d1) })).external, UNKNOWN);
  const before = d1.dump();
  const replay = await publishP(d1, s, { ...input, n });
  assert.equal(replay.internal.outcome, 'replayed');
  assert.equal(replay.external.replay, true);
  assert.equal(d1.dump(), before);
  assert.equal(count(d1, 'coord_publications'), 1);
  await unchanged(d1, () => publishP(d1, s, { ...input, n, rev: input.rev + 1 }), refused('request_reused'));
  // The withdrawal alike; a lost withdrawal's replay after the grant ended is refused, the ending kept.
  const l = liveOf(d1, s.o);
  const m = nonce();
  assert.deepEqual((await withdrawP(d1, l, { n: m, binding: losing(d1) })).external, UNKNOWN);
  assert.equal((await withdrawP(d1, l, { n: m })).external.replay, true);
  assert.equal(publicationOf(d1, l).end_reason, 'withdrawn');
});

test('PB11 atomicity: a failure at every statement of a request and of a withdrawal undoes it whole; the measured layouts are 13 and 9 of the 16', async () => {
  const d1 = await pubWorld();
  const s = await accepted(d1, { n: 2 });
  for (let at = 1; at < 13; at += 1) {
    d1.control.between = (i) => { if (i === at) throw new Error('fail'); };
    try { await unchanged(d1, () => publishP(d1, s), UNKNOWN, undefined, `request at ${at}`); } finally { d1.control.between = null; }
  }
  const l = (await applied(publishP(d1, s))).publication_id;
  for (let at = 1; at < 9; at += 1) {
    d1.control.between = (i) => { if (i === at) throw new Error('fail'); };
    try { await unchanged(d1, () => withdrawP(d1, l), UNKNOWN, undefined, `withdrawal at ${at}`); } finally { d1.control.between = null; }
  }
  assert.equal(publicationOf(d1, l).ended_at, null);
});

test('PB12 sources: coord-publications.js imports, writes only its own tables through the runner, never a provider, never on a route', () => {
  const dir = new URL('../public/_worker.js/', import.meta.url);
  const source = (f) => readFileSync(new URL(f, dir), 'utf8');
  const text = source('coord-publications.js');
  assert.deepEqual([...text.matchAll(/from\s+['"]\.\/([\w.-]+)['"]/g)].map((m) => m[1]).sort(), ['config.js', 'coord-codes.js',
    'coord-domains.js', 'coord-effects.js', 'coord-eligibility.js', 'coord-fields.js', 'coord-ids.js', 'coord-op.js',
    'coord-rechecks.js', 'research-auth.js']);
  assert.deepEqual([...new Set([...text.matchAll(/(?:INSERT INTO|UPDATE) (\w+)/g)].map((m) => m[1]))].sort(),
    ['coord_projection_generations', 'coord_publication_evidence', 'coord_publications']);
  assert.doesNotMatch(text, /\b(DELETE|REPLACE|UPSERT)\b|ON CONFLICT|console\.|\bfetch\(|Date\.now|RELAY_KV|\bimport\(/);
  assert.ok(text.split('\n').length <= 300);
  const reached = new Set();
  for (const todo = ['index.js']; todo.length;) {
    const f = todo.pop();
    if (reached.has(f)) continue;
    reached.add(f);
    for (const m of source(f).matchAll(/\bfrom\s+['"]\.\/([\w.-]+\.js)['"]/g)) todo.push(m[1]);
  }
  for (const f of ['coord-publications.js', 'coord-generations.js', 'coord-projection.js', 'coord-shares.js',
    'coord-rechecks.js']) assert.ok(!reached.has(f), f);
});

// The served view of syn_pub: [publication, version, latest accepted version] of each entry.
const view = async (d1, kv, domains = DOMAINS, kind = K.pub) => {
  const out = await served(d1, kv, kind, domains);
  assert.equal(out.internal.ok, true, JSON.stringify(out.external));
  return out.external;
};
const unsharesBy = (d1, ev) => effectsOf(d1, "type = 'snapshot_unshare' AND create_event = ?1", ev);

test('PB13 supersession through the real operations: a successor created, reviewed, revised or rejected ends nothing; an accepted one ends nothing but bars a new publication of the older version; the successor\'s publication ends the older one in its own batch; each served entry names its exact version and the latest accepted one', async () => {
  const d1 = await pubWorld();
  const kv = new FakeKV();
  const s1 = await accepted(d1, { n: 1 });
  const l1 = (await applied(publishP(d1, s1))).publication_id;
  const live = (why) => assert.equal(publicationOf(d1, l1).ended_at, null, why);
  const entries = async () => (await view(d1, kv)).publications.map((e) => [e.publication_id, e.version_id,
    e.latest_accepted_version_id]);
  // A successor created (unpublished), reviewed, decided 'revise'; another created, reviewed, decided 'reject'.
  let parent = s1.v;
  for (const outcome of ['revise', 'reject']) {
    const v = (await applied(versionS(d1, B, s1.p, s1.o, parent, content(1), { kind: K.pub }))).version_id;
    live(`${outcome}: created`);
    await verifyAll(d1, v, d1.x.V, { kind: K.pub });
    await applied(reviewR(d1, D, s1.p, v, d1.reviewer.pub, { kind: K.pub }));
    live(`${outcome}: reviewed`);
    await applied(decideD(d1, A, s1.p, v, d1.grants.pub, { kind: K.pub, outcome }));
    live(`${outcome}: decided`);
    parent = v;
  }
  assert.equal(count(d1, 'coord_effects', "type = 'snapshot_unshare'"), 0);
  await runSync(d1, kv, syncOf(d1, generationOf(d1)).id);
  assert.deepEqual(await entries(), [[l1, s1.v, s1.v]]);
  // A successor accepted: nothing ends and nothing is written for the publication; the older version can no longer be
  // published anew; the served entry, unchanged, names the newer accepted version beside its own.
  const generations = generationOf(d1);
  const s4 = await accepted(d1, { n: 1, p: s1.p, o: s1.o, parent });
  live('accepted');
  assert.equal(generationOf(d1), generations);
  assert.equal(count(d1, 'coord_effects', "type = 'snapshot_unshare'"), 0);
  assert.deepEqual(await entries(), [[l1, s1.v, s4.v]]);
  assert.equal((await view(d1, kv)).complete, true);
  await unchanged(d1, () => publishP(d1, s1), refused('version_superseded'));
  // The successor's publication ends the older one in its own batch: its unshare and the newer share.
  const decisions = rows(d1, 'SELECT * FROM coord_decisions ORDER BY id');
  const out = await applied(publishP(d1, s4));
  assert.equal(out.superseded, l1);
  const ev = get(d1, 'SELECT request_event FROM coord_publications WHERE id = ?1', out.publication_id).request_event;
  const old = publicationOf(d1, l1);
  assert.deepEqual([old.end_reason, old.end_event, old.closed_gen, old.version_id],
    ['superseded', ev, publicationOf(d1, out.publication_id).opened_gen, s1.v]);
  assert.deepEqual(effectsOf(d1, 'create_event = ?1', ev).map((e) => `${e.type}:${e.publication_id ?? ''}`).sort(),
    ['projection_sync:', `snapshot_share:${out.publication_id}`, `snapshot_unshare:${l1}`]);
  assert.deepEqual(rows(d1, 'SELECT * FROM coord_decisions ORDER BY id'), decisions);
  // Until its sync, the old document's entry is not served (no longer live); after it, only the newer one.
  assert.deepEqual(await entries(), []);
  await runSync(d1, kv, syncOf(d1, generationOf(d1)).id);
  assert.deepEqual(await entries(), [[out.publication_id, s4.v, s4.v]]);
  await unchanged(d1, () => publishP(d1, s1), refused('version_superseded'));
});

test('PB14 the corrective \'ineligible\' ending: refused while every sealed consenter is in good standing; for a restricted, suspended or revoked consenter it ends exactly that publication with its unshares and sync in 9 statements; decision and evidence stay; lifting or reinstating restores nothing; a new request is a new record', async () => {
  for (const [ground, apply, undo] of [
    ['restricted', (d1) => states.restrict(d1, B, K.pub), (d1) => states.lift(d1, B, K.pub)],
    ['suspended', (d1) => states.suspend(d1, B), (d1) => states.reinstate(d1, B)],
    ['revoked', (d1) => states.revoke(d1, B), null]]) {
    const d1 = await pubWorld();
    const { s, l, fx, shares, ad, kv } = await sharedScene(d1, { n: 2 });
    await unchanged(d1, () => withdrawP(d1, l, { reason: 'ineligible' }), refused('publication_eligible'), undefined, ground);
    apply(d1);
    if (ground === 'restricted') { // a failure at every statement undoes it whole
      for (let at = 1; at < 9; at += 1) {
        d1.control.between = (i) => { if (i === at) throw new Error('fail'); };
        try {
          await unchanged(d1, () => withdrawP(d1, l, { reason: 'ineligible' }), UNKNOWN, undefined, `ineligible at ${at}`);
        } finally { d1.control.between = null; }
      }
    }
    const [decision, evidence] = [decisionOf(d1, s.k), evidenceOf(d1, l)];
    const sizes = [];
    const n = nonce();
    const out = await withdrawP(d1, l, { reason: 'ineligible', binding: counting(d1, sizes), n });
    assert.equal(out.internal.outcome, 'applied', `${ground}: ${JSON.stringify(out.external)}`);
    assert.deepEqual([sizes, out.external], [[9], { ok: true, replay: false, kind: K.pub, publication_id: l,
      reason: 'ineligible' }], ground);
    const ev = out.internal.event.id;
    assert.equal(publicationOf(d1, l).end_reason, 'ineligible');
    assert.deepEqual(unsharesBy(d1, ev).map((u) => u.locator).sort(), fx.map((f) => f.locator).sort(), ground);
    assert.equal(effectsOf(d1, "create_event = ?1 AND type = 'projection_sync'", ev).length, 1);
    assert.equal(effectsOf(d1, 'create_event = ?1', ev).length, 3);
    assert.deepEqual([decisionOf(d1, s.k), evidenceOf(d1, l)], [decision, evidence], ground);
    // The pending share is cancelled at its claim; the unshares remove the public snapshot (the other was never shared).
    assert.equal((await runShare(d1, ad, fx[1].id)).claim.state, 'cancelled', ground);
    for (const u of unsharesBy(d1, ev)) assert.equal((await runShare(d1, ad, u.id)).report.outcome, 'succeeded', ground);
    assert.deepEqual(fx.map((f) => shares.exposed(f.locator)), [0, 0], ground);
    assert.equal((await withdrawP(d1, l, { reason: 'ineligible', n })).external.replay, true, `${ground}: replay`);
    await unchanged(d1, () => withdrawP(d1, l, { reason: 'ineligible' }), refused('publication_ended'), undefined, ground);
    await runSync(d1, kv, syncOf(d1, generationOf(d1)).id);
    if (!undo) { // Revoked: never eligible again; its consent never counts again.
      await unchanged(d1, () => publishP(d1, s), refused('state_changed'), undefined, ground);
      continue;
    }
    // Restoration restores nothing: the ending stands, nothing is served or shared again by itself.
    undo(d1);
    assert.deepEqual([publicationOf(d1, l).end_reason, (await view(d1, kv)).publications.length,
      fx.map((f) => shares.exposed(f.locator))], ['ineligible', 0, [0, 0]], ground);
    const l2 = (await applied(publishP(d1, s))).publication_id;
    assert.notEqual(l2, l, ground);
    assert.equal(publicationOf(d1, l).end_reason, 'ineligible', ground);
  }
});

test('PB15 current eligibility apart from the live record, at five levels, as a sealed consenter is restricted, lifted, suspended, reinstated and revoked: the record stays live and the decision unchanged; eligibility, serving and the pending shares follow the standing now; the public snapshot stays until the corrective ending, which is the revocation\'s terminal path', async () => {
  const d1 = await pubWorld();
  const { s, l, fx, shares, ad, kv } = await sharedScene(d1, { n: 3 });
  const decision = decisionOf(d1, s.k);
  const levels = async () => {
    const out = await view(d1, kv);
    return { live: publicationOf(d1, l).ended_at === null, eligible: eligibleNow(d1, l),
      served: out.publications.some((e) => e.publication_id === l), complete: out.complete,
      exposed: fx.map((f) => shares.exposed(f.locator)) };
  };
  const waits = (f, why) => unchanged(d1, () => claimX(d1, d1.x.W, f.id, 0, { kind: K.pub }),
    refused('publication_ineligible'), undefined, why);
  assert.deepEqual(await levels(), { live: true, eligible: true, served: true, complete: true, exposed: [1, 0, 0] });
  states.restrict(d1, B, K.pub);
  assert.deepEqual(await levels(), { live: true, eligible: false, served: false, complete: false, exposed: [1, 0, 0] });
  await waits(fx[1], 'restricted');
  states.lift(d1, B, K.pub);
  assert.deepEqual(await levels(), { live: true, eligible: true, served: true, complete: true, exposed: [1, 0, 0] });
  assert.equal((await runShare(d1, ad, fx[1].id)).report.outcome, 'succeeded'); // its own authorization, waiting
  states.suspend(d1, B);
  assert.deepEqual(await levels(), { live: true, eligible: false, served: false, complete: false, exposed: [1, 1, 0] });
  await waits(fx[2], 'suspended');
  states.reinstate(d1, B);
  assert.deepEqual(await levels(), { live: true, eligible: true, served: true, complete: true, exposed: [1, 1, 0] });
  states.revoke(d1, B);
  assert.deepEqual(await levels(), { live: true, eligible: false, served: false, complete: false, exposed: [1, 1, 0] });
  await waits(fx[2], 'revoked');
  assert.deepEqual(decisionOf(d1, s.k), decision);
  // Permanently ineligible: the steward's corrective ending, then the pending share is cancelled and access removed.
  const ev = (await withdrawP(d1, l, { reason: 'ineligible' })).internal.event.id;
  assert.equal((await runShare(d1, ad, fx[2].id)).claim.state, 'cancelled');
  for (const u of unsharesBy(d1, ev)) assert.equal((await runShare(d1, ad, u.id)).report.outcome, 'succeeded');
  assert.deepEqual(await levels(), { live: false, eligible: false, served: false, complete: false, exposed: [0, 0, 0] });
  assert.deepEqual(decisionOf(d1, s.k), decision);
});

test('PB16 current eligibility under the domain and at endings, at five levels: wording no longer accepted, a narrower exposure and a wider consent requirement leave it out of serving and stop its share before the call, and a steward withdrawal removes access (the database cannot check a domain, so \'ineligible\' is not for these); a consent withdrawal and an integrity loss end it with its removal intent at once', async () => {
  const d1 = await pubWorld();
  const { s, l, fx, shares, ad, kv } = await sharedScene(d1, { n: 3 });
  const decision = decisionOf(d1, s.k);
  for (const [why, over] of [['wording', { agreements: ['syn_pub/1'] }], ['exposure', { publication: 'listing' }]]) {
    const domain = defineDomain({ ...PUB, ...over });
    const domains = registry(domain);
    assert.deepEqual([publicationOf(d1, l).ended_at, eligibleNow(d1, l, domain), eligibleNow(d1, l)], [null, false, true], why);
    const out = await view(d1, kv, domains);
    assert.deepEqual([out.publications.length, out.complete], [0, false], why);
  }
  // A share run under the narrowed deployment: claimed (the claim cannot see the domain), stopped by the pre-call read.
  const narrowed = registry(defineDomain({ ...PUB, agreements: ['syn_pub/1'] }));
  const run = await runShare(d1, ad, fx[1].id, { domains: narrowed });
  assert.deepEqual([run.order.applicable, run.did, effectOf(d1, fx[1].id).result],
    [false, { outcome: 'failed', failure: 'inapplicable' }, 'inapplicable']);
  assert.equal(shares.exposed(fx[1].locator), 0);
  assert.equal(shares.exposed(fx[0].locator), 1); // direct access stays until removed
  await unchanged(d1, () => withdrawP(d1, l, { reason: 'ineligible' }), refused('publication_eligible'));
  const ev = (await withdrawP(d1, l)).internal.event.id; // 'withdrawn'
  for (const u of unsharesBy(d1, ev)) await runShare(d1, ad, u.id);
  assert.deepEqual([fx.map((f) => shares.exposed(f.locator)), decisionOf(d1, s.k)], [[0, 0, 0], decision]);
  // A wider consent requirement (syn_list, the owner's only, widened to contributors): the contributor never consented.
  const tp = await project(d1, B, K.list);
  await member(d1, B, tp, C, K.list);
  const tv = (await applied(subjectS(d1, B, tp, content(0), { kind: K.list, contributors: [C] }))).version_id;
  await applied(reviewR(d1, D, tp, tv, d1.reviewer.list, { kind: K.list }));
  await applied(consentC(d1, B, tp, tv, { kind: K.list, agreement: 'syn_list/1' }));
  const tk = (await applied(decideD(d1, A, tp, tv, d1.grants.list, { kind: K.list }))).decision_id;
  const t = { p: tp, v: tv, k: tk, o: get(d1, 'SELECT subject_id FROM coord_versions WHERE id = ?1', tv).subject_id };
  const lt = (await applied(publishP(d1, t, { kind: K.list }))).publication_id;
  const wider = defineDomain({ ...LIST, consent: ['owner', 'contributors'] });
  assert.deepEqual([eligibleNow(d1, lt, LIST), eligibleNow(d1, lt, wider)], [true, false]);
  // A consent withdrawal and an integrity loss: the record ends at once, with its unshares and sync, nothing pending runs.
  for (const [why, end] of [['consent', (z) => withdrawC(d1, B, z.s.p, z.s.consents[0], { kind: K.pub })],
    ['integrity', (z) => invalidateX(d1, d1.x.V, z.s.verifications[0], 'snapshot_missing', { kind: K.pub })]]) {
    const z = await sharedScene(d1, { n: 2, kv });
    const out = await end(z);
    assert.equal(out.internal.outcome, 'applied', why);
    const e = out.internal.event.id;
    assert.equal(publicationOf(d1, z.l).end_reason, why === 'consent' ? 'consent_withdrawn' : 'integrity');
    assert.equal((await view(d1, kv)).publications.some((x) => x.publication_id === z.l), false, why);
    assert.equal((await runShare(d1, z.ad, z.fx[1].id)).claim.state, 'cancelled', why);
    assert.equal(unsharesBy(d1, e).length, 2, why);
    for (const u of unsharesBy(d1, e)) assert.equal((await runShare(d1, z.ad, u.id)).report.outcome, 'succeeded', why);
    assert.deepEqual(z.fx.map((f) => z.shares.exposed(f.locator)), [0, 0], why);
  }
});
