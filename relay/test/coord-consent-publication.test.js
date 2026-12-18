// 008F.4 consent and publication (contracts/COORD.md §4.8, §4.13; coord-consent.js, research-auth.js withdrawalCheck,
// migration 0011): a withdrawal ends the live publication counting it in its own batch (CP1); the F14 exception for a
// restricted (CP2) or suspended (CP3) consenter, its exact limits at the runner (CP4, CP5) and in the database (CP6);
// F15 replacement consent after acceptance (CP7), never after a revision, rejection or later acceptance (CP8), never
// publishing by itself (CP9); stale withdrawals never reach a replacement (CP10); atomicity and statement counts (CP11).
// Synthetic kinds, identities and evidence; node:sqlite and Node's WebCrypto, one call at a time.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import * as states from './coord-states.js';
import { A, B, C, D, DOMAINS, K, UNKNOWN, applied, consentC, count, cred, decideD, get, liveConsents, losing, nonce,
  refused, reviewR, rows, unchanged, versionS, withdrawC } from './coord-synthetic.js';
import { insertRow, outcome, refusedBy } from './coord-execution-synthetic.js';
import { PUB_TEXT, accepted, content, effectsOf, liveOf, publicationOf, publishP, pubWorld, withdrawP }
  from './coord-publication-synthetic.js';
import { grantConsent, withdrawConsent } from '../public/_worker.js/coord-consent.js';
import { CURRENT, protectedChange } from '../public/_worker.js/coord-op.js';
import { actorCheck, withdrawalCheck } from '../public/_worker.js/research-auth.js';
import { newId } from '../public/_worker.js/coord-ids.js';

const counting = (d1, sizes) => ({ prepare: (s) => d1.prepare(s), batch: (l) => { sizes.push(l.length); return d1.batch(l); } });
const consentOf = (d1, n) => get(d1, 'SELECT * FROM coord_consents WHERE id = ?1', n);
const decisionOf = (d1, k) => get(d1, 'SELECT * FROM coord_decisions WHERE id = ?1', k);
const evidence = (d1, k) => rows(d1, 'SELECT * FROM coord_decision_evidence AS e JOIN coord_decisions AS d ON d.decide_event '
  + '= e.decide_event WHERE d.id = ?1 ORDER BY 1, 2, 3', k);
const wC = (d1, by, s, id, { n, ...over } = {}) => withdrawC(d1, by, s.p, id, { kind: K.pub, ...(n ? { nonce: n } : {}),
  ...over });
const gC = (d1, by, s, over = {}) => consentC(d1, by, s.p, s.v, { kind: K.pub, agreement: PUB_TEXT, ...over });

test('CP1 a withdrawal of a counted consent ends the live publication counting it, in its own batch: the next generation, the sync, an unshare per shared snapshot; 11 statements; the decision and its evidence stay', async () => {
  const d1 = await pubWorld();
  const s = await accepted(d1, { n: 2, contributors: [C] });
  const l = (await applied(publishP(d1, s))).publication_id;
  const [decision, kept] = [decisionOf(d1, s.k), evidence(d1, s.k)];
  const cC = get(d1, 'SELECT id FROM coord_consents WHERE version_id = ?1 AND rid = ?2', s.v, C).id;
  const sizes = [];
  const out = await wC(d1, C, s, cC, { binding: counting(d1, sizes) });
  assert.equal(out.internal.outcome, 'applied', JSON.stringify(out.external));
  assert.deepEqual(sizes, [11]);
  assert.deepEqual(out.external, { ok: true, replay: false, kind: K.pub, project_id: s.p, version_id: s.v, consent_id: cC,
    publication_id: l });
  const pub = publicationOf(d1, l);
  assert.deepEqual([pub.end_event, pub.end_reason, pub.closed_gen], [out.internal.event.id, 'consent_withdrawn', 2]);
  assert.equal(consentOf(d1, cC).withdraw_event, out.internal.event.id);
  const effects = effectsOf(d1, 'create_event = ?1', out.internal.event.id);
  assert.deepEqual(effects.map((e) => [e.type, e.publication_id, e.generation]).sort(), [['projection_sync', null, 2],
    ['snapshot_unshare', l, null], ['snapshot_unshare', l, null]]);
  assert.deepEqual([decisionOf(d1, s.k), evidence(d1, s.k)], [decision, kept]);
  // A consent no live publication counts: 11 statements still, writing nothing besides the withdrawal.
  const t = await accepted(d1, { kind: K.list });
  const sizes2 = [];
  const before = count(d1, 'coord_effects');
  await applied(withdrawC(d1, B, t.p, t.consents[0], { kind: K.list, binding: counting(d1, sizes2) }));
  assert.deepEqual([sizes2, count(d1, 'coord_effects'), count(d1, 'coord_projection_generations')], [[11], before, 2]);
});

test('CP2 F14: a consenter restricted in the kind withdraws its own exact consent with its current credential, ending the publication; nothing else is open to it', async () => {
  const d1 = await pubWorld();
  const s = await accepted(d1, { n: 1 });
  const l = (await applied(publishP(d1, s))).publication_id;
  states.restrict(d1, B, K.pub);
  const out = await applied(wC(d1, B, s, s.consents[0]));
  assert.equal(out.publication_id, l);
  assert.equal(publicationOf(d1, l).end_reason, 'consent_withdrawn');
  // Still restricted: no new consent, no other change.
  await unchanged(d1, () => gC(d1, B, s), refused('identity_restricted'));
  await unchanged(d1, () => versionS(d1, B, s.p, s.o, s.v, content(0), { kind: K.pub }), refused('identity_restricted'));
});

test('CP3 F14: a suspended consenter withdraws its own exact consent; nothing else is open to it; reinstatement restores nothing by itself', async () => {
  const d1 = await pubWorld();
  const s = await accepted(d1, { n: 1, contributors: [C] });
  const l = (await applied(publishP(d1, s))).publication_id;
  states.suspend(d1, C);
  const cC = get(d1, 'SELECT id FROM coord_consents WHERE version_id = ?1 AND rid = ?2', s.v, C).id;
  assert.equal((await applied(wC(d1, C, s, cC))).publication_id, l);
  await unchanged(d1, () => gC(d1, C, s), refused('identity_suspended'));
  states.reinstate(d1, C);
  assert.equal(liveOf(d1, s.o), null);
  assert.equal(count(d1, 'coord_publications', 'ended_at IS NULL'), 0);
});

test('CP4 F14 limits at the runner: an outdated credential, a revoked identity and another identity\'s consent refused; the withdrawal check runs consent_withdraw alone, never another action', async () => {
  const d1 = await pubWorld();
  const s = await accepted(d1, { n: 1, contributors: [C] });
  const l = (await applied(publishP(d1, s))).publication_id;
  const cC = get(d1, 'SELECT id FROM coord_consents WHERE version_id = ?1 AND rid = ?2', s.v, C).id;
  // Another identity's consent (B the owner names C's): not found, whatever B's standing.
  await unchanged(d1, () => wC(d1, B, s, cC), refused('consent_not_found'));
  states.suspend(d1, B);
  await unchanged(d1, () => wC(d1, B, s, cC), refused('consent_not_found'));
  states.reinstate(d1, B);
  // An outdated credential (rotated since), suspended or not.
  states.rotate(d1, C);
  await unchanged(d1, () => wC(d1, C, s, cC), refused('credential_outdated'));
  states.suspend(d1, C);
  await unchanged(d1, () => wC(d1, C, s, cC), refused('credential_outdated'));
  states.reinstate(d1, C);
  // Permanently revoked: never, with the current credential either.
  states.revoke(d1, C);
  await unchanged(d1, () => wC(d1, C, s, cC, { tv: 2 }), refused('identity_revoked'));
  assert.equal(publicationOf(d1, l).ended_at, null);
  // The runner: a withdrawal check is no actor check; it runs consent_withdraw and nothing else.
  const check = withdrawalCheck(await cred(B), { scope: 'kind', kind: K.pub });
  for (const action of ['consent_grant', 'review', 'decide', 'publication_request', 'publication_withdraw',
    'projection_refresh', 'member_offer', 'role_revoke', 'rotate', 'effect_cancel']) {
    await assert.rejects(protectedChange(d1, { action, by: check, nonce: nonce(), values: {},
      effects: [{ rows: 0, sql: `UPDATE coord_consents SET agreement = agreement FROM ${CURRENT} AND 0` }] }), TypeError, action);
  }
  const bCred = await cred(B);
  assert.throws(() => withdrawalCheck(bCred, { scope: 'identity' }), TypeError);
  // An actor check still refuses a restricted identity's withdrawal (the exception is the withdrawal check alone).
  states.restrict(d1, B, K.pub);
  const out = await protectedChange(d1, { action: 'consent_withdraw', by: actorCheck(await cred(B), { scope: 'kind',
    kind: K.pub }), nonce: nonce(), values: {}, effects: [{ rows: 0, sql: `UPDATE coord_consents SET agreement = agreement `
    + `FROM ${CURRENT} AND 0` }] });
  assert.deepEqual([out.outcome, out.error], ['refused', 'identity_restricted']);
});

test('CP5 F14 replays: a restricted or suspended consenter\'s committed withdrawal is answered from its event; a revoked one\'s is refused; a stale withdrawal of a withdrawn consent writes nothing', async () => {
  const d1 = await pubWorld();
  const s = await accepted(d1, { n: 1 });
  const l = (await applied(publishP(d1, s))).publication_id;
  states.restrict(d1, B, K.pub);
  const n = nonce();
  assert.deepEqual((await wC(d1, B, s, s.consents[0], { n, binding: losing(d1) })).external, UNKNOWN);
  states.suspend(d1, B);
  const before = d1.dump();
  const replay = await wC(d1, B, s, s.consents[0], { n });
  assert.deepEqual(replay.external, { ok: true, replay: true, kind: K.pub, project_id: s.p, version_id: s.v,
    consent_id: s.consents[0], publication_id: l });
  assert.equal(d1.dump(), before);
  await unchanged(d1, () => wC(d1, B, s, s.consents[0]), refused('consent_not_found'));
  states.reinstate(d1, B);
  states.revoke(d1, B);
  await unchanged(d1, () => wC(d1, B, s, s.consents[0], { n }), refused('identity_revoked'));
});

test('CP6 the database: a withdrawal is the consenter\'s own event; a revoked consenter withdraws nothing; a consent counted by a live publication is withdrawn only after that publication ended in the same change', async () => {
  const d1 = await pubWorld();
  const s = await accepted(d1, { n: 1, contributors: [C] });
  const l = (await applied(publishP(d1, s))).publication_id;
  const cC = get(d1, 'SELECT id FROM coord_consents WHERE version_id = ?1 AND rid = ?2', s.v, C).id;
  const ev = (actor) => {
    const e = { id: newId('e'), key: nonce() + nonce(), fingerprint: nonce() + nonce(), attempt: randomUUID(), at: d1.control.now,
      actor, action: 'consent_withdraw', kind: K.pub, project_id: s.p, version_id: s.v, consent_id: cC };
    insertRow(d1, 'coord_events', e);
    return e;
  };
  // Each attempt writes its raw event and the withdrawal inside one savepoint, rolled back (one withdrawal per consent).
  const attempt = (actor) => () => {
    const e = ev(actor);
    d1.raw.prepare('UPDATE coord_consents SET withdrawn_at = ?1, withdraw_event = ?2 WHERE id = ?3').run(e.at, e.id, cC);
  };
  const MSG = { live: 'coord_consents: a live publication counting the consent ends first',
    own: "coord_consents: a withdrawal matches the consenter's own withdrawal event",
    revoked: 'coord_consents: a revoked identity withdraws nothing' };
  // The consenter's own event, while its publication is live: refused (the change ends the publication first).
  refusedBy(d1, MSG.live, attempt(C), 'live publication');
  // Another identity's event: refused, publication or not.
  refusedBy(d1, [MSG.own, MSG.live], attempt(B), 'another identity');
  await applied(withdrawP(d1, l));
  refusedBy(d1, MSG.own, attempt(B), 'another identity, unpublished');
  // A suspended or restricted consenter's own event is accepted by the database (the runner's check decides standing).
  states.suspend(d1, C);
  assert.equal(outcome(d1, attempt(C)), 'ok', 'suspended');
  states.reinstate(d1, C);
  states.restrict(d1, C, K.pub);
  assert.equal(outcome(d1, attempt(C)), 'ok', 'restricted');
  states.lift(d1, C, K.pub);
  // A revoked one's own event is refused.
  states.revoke(d1, C);
  refusedBy(d1, MSG.revoked, attempt(C), 'revoked');
});

test('CP7 F15: a required participant gives a replacement consent to the latest accepted version, for publication only, as a new record; the withdrawn one, the decision and its evidence stay', async () => {
  const d1 = await pubWorld();
  const s = await accepted(d1, { n: 1 });
  const [decision, kept] = [decisionOf(d1, s.k), evidence(d1, s.k)];
  const old = consentOf(d1, s.consents[0]);
  // While the earlier consent is live: consent_exists.
  await unchanged(d1, () => gC(d1, B, s), refused('consent_exists'));
  await applied(wC(d1, B, s, s.consents[0]));
  // Built before the withdrawal: state_changed (the consent revision moved on).
  await unchanged(d1, () => gC(d1, B, s, { rev: 0 }), refused('state_changed'));
  const sizes = [];
  const out = await applied(gC(d1, B, s, { binding: counting(d1, sizes) }));
  assert.deepEqual(sizes, [5]);
  assert.notEqual(out.consent_id, old.id);
  assert.deepEqual(consentOf(d1, out.consent_id).withdrawn_at, null);
  assert.deepEqual({ ...consentOf(d1, old.id), withdrawn_at: null, withdraw_event: null }, old);
  assert.deepEqual([decisionOf(d1, s.k), evidence(d1, s.k)], [decision, kept]);
  // Only an identity whose consent the domain requires; the current wording only; publication only.
  await unchanged(d1, () => gC(d1, D, s), refused('not_permitted'));
  await unchanged(d1, () => gC(d1, B, s, { agreement: 'syn_publication/2' }), refused('agreement_unsupported'));
  await unchanged(d1, () => gC(d1, B, s, { purpose: 'marketing' }), refused('purpose_unsupported'));
});

test('CP8 F15 limits: never to a version decided revise or reject, nor to a superseded version never accepted, nor to an accepted one whose subject has a later accepted version; the replaced database rule alike', async () => {
  const d1 = await pubWorld();
  const s1 = await accepted(d1, { kind: K.list });
  const v2 = (await applied(versionS(d1, B, s1.p, s1.o, s1.v, content(0, { title: 'v2' }), { kind: K.list }))).version_id;
  // A superseded version never accepted (v2 below v3) and an accepted one superseded by a later acceptance (s1 below v3).
  const v3 = (await applied(versionS(d1, B, s1.p, s1.o, v2, content(0, { title: 'v3' }), { kind: K.list }))).version_id;
  await unchanged(d1, () => consentC(d1, B, s1.p, v2, { kind: K.list, agreement: 'syn_list/1' }), refused('version_superseded'));
  await applied(reviewR(d1, D, s1.p, v3, d1.reviewer.list, { kind: K.list }));
  await applied(consentC(d1, B, s1.p, v3, { kind: K.list, agreement: 'syn_list/1' }));
  await applied(decideD(d1, A, s1.p, v3, d1.grants.list, { kind: K.list }));
  await applied(withdrawC(d1, B, s1.p, s1.consents[0], { kind: K.list }));
  await unchanged(d1, () => consentC(d1, B, s1.p, s1.v, { kind: K.list, agreement: 'syn_list/1' }), refused('version_superseded'));
  // Decided revise, and reject.
  for (const outcome of ['revise', 'reject']) {
    const t = await accepted(d1, { kind: K.list });
    const tv = (await applied(versionS(d1, B, t.p, t.o, t.v, content(0, { title: outcome }), { kind: K.list }))).version_id;
    const c = (await applied(consentC(d1, B, t.p, tv, { kind: K.list, agreement: 'syn_list/1' }))).consent_id;
    await applied(decideD(d1, A, t.p, tv, d1.grants.list, { kind: K.list, outcome }));
    await applied(withdrawC(d1, B, t.p, c, { kind: K.list }));
    await unchanged(d1, () => consentC(d1, B, t.p, tv, { kind: K.list, agreement: 'syn_list/1' }), refused('already_decided'),
      undefined, outcome);
    // The database alone, by direct SQL: the replaced rule refuses it too.
    const e = { id: newId('e'), key: nonce() + nonce(), fingerprint: nonce() + nonce(), attempt: randomUUID(), at: d1.control.now,
      actor: B, action: 'consent_grant', kind: K.list, project_id: t.p, version_id: tv, consent_id: newId('n'),
      digest: get(d1, 'SELECT digest FROM coord_versions WHERE id = ?1', tv).digest };
    insertRow(d1, 'coord_events', e);
    refusedBy(d1, 'coord_consents: consent is given to the undecided head, or to the latest accepted version',
      () => insertRow(d1, 'coord_consents', { id: e.consent_id, version_id: tv, rid: B, purpose: 'publication',
        agreement: 'syn_list/1', granted_at: e.at, grant_event: e.id }), `${outcome}, raw`);
  }
});

test('CP9 re-consent never republishes: after a withdrawal, a replacement consent writes no publication, generation or effect; a fresh request counts it', async () => {
  const d1 = await pubWorld();
  const s = await accepted(d1, { n: 1 });
  const l1 = (await applied(publishP(d1, s))).publication_id;
  await applied(wC(d1, B, s, s.consents[0]));
  const quiet = [count(d1, 'coord_publications'), count(d1, 'coord_projection_generations'), count(d1, 'coord_effects')];
  const n2 = (await applied(gC(d1, B, s))).consent_id;
  assert.deepEqual([count(d1, 'coord_publications'), count(d1, 'coord_projection_generations'), count(d1, 'coord_effects')],
    quiet);
  const l2 = (await applied(publishP(d1, s))).publication_id;
  assert.notEqual(l2, l1);
  assert.deepEqual(rows(d1, 'SELECT pe.consent_id FROM coord_publication_evidence AS pe JOIN coord_publications AS l '
    + 'ON l.request_event = pe.request_event WHERE l.id = ?1 AND pe.consent_id IS NOT NULL', l2).map((r) => r.consent_id), [n2]);
});

test('CP10 a stale withdrawal never reaches a replacement: naming the withdrawn consent is consent_not_found; the replacement\'s withdrawal ends only the publication counting it', async () => {
  const d1 = await pubWorld();
  const s = await accepted(d1, { n: 1 });
  const l1 = (await applied(publishP(d1, s))).publication_id;
  const stale = nonce();
  await applied(wC(d1, B, s, s.consents[0]));
  const n2 = (await applied(gC(d1, B, s))).consent_id;
  const l2 = (await applied(publishP(d1, s))).publication_id;
  await unchanged(d1, () => wC(d1, B, s, s.consents[0], { n: stale }), refused('consent_not_found'));
  assert.equal(publicationOf(d1, l2).ended_at, null);
  const out = await applied(wC(d1, B, s, n2));
  assert.equal(out.publication_id, l2);
  assert.deepEqual([publicationOf(d1, l1).end_reason, publicationOf(d1, l2).end_reason], ['consent_withdrawn',
    'consent_withdrawn']);
  assert.notEqual(publicationOf(d1, l1).end_event, publicationOf(d1, l2).end_event);
});

test('CP11 atomicity: a failure at every statement of a withdrawal that ends a publication undoes it whole: the consent live, the publication live, no generation and no effect', async () => {
  const d1 = await pubWorld();
  const s = await accepted(d1, { n: 2 });
  const l = (await applied(publishP(d1, s))).publication_id;
  for (let at = 1; at < 11; at += 1) {
    d1.control.between = (i) => { if (i === at) throw new Error('fail'); };
    try { await unchanged(d1, () => wC(d1, B, s, s.consents[0]), UNKNOWN, undefined, `withdrawal at ${at}`); }
    finally { d1.control.between = null; }
  }
  assert.equal(publicationOf(d1, l).ended_at, null);
  assert.equal(liveConsents(d1, s.v).length, 1);
  // The grant of a replacement consent at every statement alike.
  await applied(wC(d1, B, s, s.consents[0]));
  for (let at = 1; at < 5; at += 1) {
    d1.control.between = (i) => { if (i === at) throw new Error('fail'); };
    try { await unchanged(d1, () => gC(d1, B, s), UNKNOWN, undefined, `grant at ${at}`); } finally { d1.control.between = null; }
  }
  assert.ok(DOMAINS && grantConsent && withdrawConsent);
});
