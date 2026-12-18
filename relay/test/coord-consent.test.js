// Exact-version scientific consent (008E.3, coord-consent.js) over the node:sqlite D1 fake: a consent and its records
// (CS1); only an identity whose consent the domain requires, for itself, never inferred from attribution (CS2);
// agreement texts, purpose and scope (CS3); one version record, never another with equal content (CS4); exact-record
// withdrawal, re-consent and stale requests (CS5); restriction, suspension and revocation (CS6, COORD D7 kept);
// replays and unknown outcomes (CS7); strict request fields (CS8); id collisions (CS9); transaction integrity at every
// statement and with defective effects or a bypassed guard (CS10); the module's sources (CS11). Kinds, identities and
// documents are synthetic (coord-synthetic.js). Evidence: node:sqlite and Node's WebCrypto, one call at a time;
// competing requests are interleaved sequentially, never concurrent.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { requestFingerprint, requestKey } from '../public/_worker.js/coord-codes.js';
import { isId } from '../public/_worker.js/coord-ids.js';
import { createProject } from '../public/_worker.js/coord-projects.js';
import { grantConsent, withdrawConsent } from '../public/_worker.js/coord-consent.js';
import * as states from './coord-states.js';
import { A, AGREEMENT, B, C, D, DOMAINS, E, F, G, K, OLD_AGREEMENT, S, T0, UNKNOWN, applied, appoint, consentC, consentRev,
  count, cred, decideD, digestOf, doc, get, liveConsents, losing, member, nonce, otherForms, project, refused,
  refusedWhole, rewriting, rows, subjectS, unchanged, unsent, versionS, withDraw, withdrawC, withoutCheck, world }
  from './coord-synthetic.js';

const ID = (p) => `${p}_${'0'.repeat(32)}`;
const TEXT = doc({ title: 'synthetic finding', values: [1, 2, 3] });
const TEXT2 = doc({ title: 'synthetic finding, corrected', values: [1, 2, 4] });
const tables = (d1) => Object.fromEntries(rows(d1, "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
  .map(({ name }) => [name, rows(d1, `SELECT * FROM "${name}" ORDER BY 1`)]));
const changed = (before, after) => Object.keys(after).filter((t) => JSON.stringify(before[t]) !== JSON.stringify(after[t]));
const counting = (d1, sizes) => ({ prepare: (s) => d1.prepare(s), batch: (l) => { sizes.push(l.length); return d1.batch(l); } });
const consentOf = (d1, n) => get(d1, 'SELECT * FROM coord_consents WHERE id = ?1', n);
// syn_owned project P owned by B, with C a member; a subject by B attributing C (version v1). D reviews the kind.
async function setup() {
  const d1 = await world();
  const p = await project(d1, B);
  await member(d1, B, p, C);
  const first = await applied(subjectS(d1, B, p, TEXT, { contributors: [C] }));
  return { d1, p, o: first.subject_id, v1: first.version_id };
}
// syn_shared project R owned by A (a kind steward creates it), with E and F members; a subject by A attributing E.
async function shared(d1) {
  const r = (await applied(createProject(d1, DOMAINS, await cred(A), { kind: K.shared, nonce: nonce() }))).project_id;
  await member(d1, A, r, E, K.shared);
  await member(d1, A, r, F, K.shared);
  const s = await applied(subjectS(d1, A, r, TEXT, { kind: K.shared, contributors: [E] }));
  return { r, rv: s.version_id };
}

test('CS1 a consent: the caller\'s own, to one version, for one purpose under one agreement text; one event, one record', async () => {
  const { d1, p, v1 } = await setup();
  const before = tables(d1);
  const sizes = [];
  const n = nonce();
  const out = await consentC(d1, B, p, v1, { binding: counting(d1, sizes), nonce: n });
  assert.equal(out.internal.outcome, 'applied');
  const c = out.external.consent_id;
  assert.ok(isId('n', c));
  assert.deepEqual(out.external, { ok: true, replay: false, kind: K.owned, project_id: p, version_id: v1, consent_id: c });
  assert.deepEqual(sizes, [5]);
  const ev = out.internal.event;
  assert.deepEqual({ ...ev, id: null }, { id: null, at: T0, actor: B, subject: null, kind: K.owned, role: null,
    code_id: null, grant_id: null, restriction_id: null, suspension_id: null, gen: null, tv: null, voided: null,
    project_id: p, offer_id: null, membership_id: null, subject_id: null, version_id: v1, digest: digestOf(d1, v1),
    review_id: null, consent_id: c, decision_id: null, executor_id: null, effect_id: null, attempt_id: null, source_id: null,
    verification_id: null, publication_id: null });
  assert.deepEqual(get(d1, 'SELECT action, key, fingerprint FROM coord_events WHERE id = ?1', ev.id), { action: 'consent_grant',
    key: await requestKey(n), fingerprint: await requestFingerprint({ action: 'consent_grant', principal: B,
      scope: `kind:${K.owned}`, params: { project_id: p, version_id: v1, digest: digestOf(d1, v1), purpose: 'publication',
        agreement: AGREEMENT, rev: 0 } }) });
  assert.deepEqual(consentOf(d1, c), { id: c, version_id: v1, rid: B, purpose: 'publication', agreement: AGREEMENT,
    granted_at: T0, grant_event: ev.id, withdrawn_at: null, withdraw_event: null });
  assert.deepEqual(changed(before, tables(d1)), ['coord_consents', 'coord_events']);
  assert.equal(consentRev(d1, v1, B), 1);
});

test('CS2 only an identity whose consent the domain requires gives it, for itself; attribution, membership or a role is not consent', async () => {
  const { d1, p, v1 } = await setup();
  // syn_owned requires the owner's consent: the attributed member, a reviewer and a steward of the kind are refused.
  const gD = await appoint(d1, A, D, 'reviewer', K.owned);
  for (const [who, why] of [[C, 'attributed contributor'], [D, 'reviewer'], [A, 'kind steward'], [F, 'no standing']]) {
    await unchanged(d1, () => consentC(d1, who, p, v1), refused('not_permitted'), undefined, why);
  }
  assert.ok(gD);
  assert.equal(count(d1, 'coord_consents'), 0); // attribution created none
  // The owner consents as owner, also to a version it did not contribute to (C authored it); C, its creator, may not.
  const byC = (await applied(subjectS(d1, C, p, TEXT2))).version_id;
  await unchanged(d1, () => consentC(d1, C, p, byC), refused('not_permitted'), undefined, 'the creator, not required');
  await applied(consentC(d1, B, p, byC));
  // syn_shared requires the owner's and every contributor's: the owner A and the attributed E; F, a member who
  // contributed nothing, is refused.
  const { r, rv } = await shared(d1);
  await applied(consentC(d1, A, r, rv, { kind: K.shared, agreement: 'syn_shared/1' }));
  await applied(consentC(d1, E, r, rv, { kind: K.shared, agreement: 'syn_shared/1' }));
  await unchanged(d1, () => consentC(d1, F, r, rv, { kind: K.shared, agreement: 'syn_shared/1' }), refused('not_permitted'));
  // A contributor of another version only (F attributed on another subject): not a contributor of this one.
  await applied(subjectS(d1, A, r, doc({ title: 'other' }), { kind: K.shared, contributors: [F] }));
  await unchanged(d1, () => consentC(d1, F, r, rv, { kind: K.shared, agreement: 'syn_shared/1' }), refused('not_permitted'),
    undefined, 'a contributor of another version');
  // Nobody names whom the consent is for: a consenter field is not a field (CS8), and each record is its caller's.
  assert.deepEqual(rows(d1, "SELECT rid FROM coord_consents WHERE agreement = 'syn_shared/1' ORDER BY rid").map((x) => x.rid),
    [A, E].sort());
  // syn_open requires nobody's consent: refused before anything is sent.
  const q = (await applied(createProject(d1, DOMAINS, await cred(S), { kind: K.open, nonce: nonce() }))).project_id;
  await member(d1, S, q, G, K.open);
  const qs = await applied(subjectS(d1, G, q, TEXT, { kind: K.open }));
  await unchanged(d1, () => consentC(d1, G, q, qs.version_id, { kind: K.open }), refused('consent_unsupported'), 0);
});

test('CS3 the agreement texts the domain accepts, one purpose, the version\'s digest, the undecided head of the project', async () => {
  const { d1, p, o, v1 } = await setup();
  await unchanged(d1, () => consentC(d1, B, p, v1, { agreement: 'syn_publication/3' }), refused('agreement_unsupported'), 0);
  await unchanged(d1, () => consentC(d1, B, p, v1, { agreement: 'syn_shared/1' }), refused('agreement_unsupported'), 0);
  await unchanged(d1, () => consentC(d1, B, p, v1, { purpose: 'marketing' }), refused('purpose_unsupported'), 0);
  await unchanged(d1, () => consentC(d1, B, p, v1, { digest: `sha256:${'0'.repeat(64)}` }), refused('digest_mismatch'));
  await unchanged(d1, () => consentC(d1, B, p, v1, { kind: K.shared, agreement: 'syn_shared/1' }),
    refused('project_not_found'));
  const p2 = await project(d1, G);
  const other = await applied(subjectS(d1, G, p2, TEXT));
  await unchanged(d1, () => consentC(d1, B, p, other.version_id), refused('version_not_found'));
  await unchanged(d1, () => consentC(d1, B, p, ID('v')), refused('version_not_found'));
  // The earlier wording, still accepted by the domain, is recorded as given.
  const old = (await applied(consentC(d1, B, p, v1, { agreement: OLD_AGREEMENT }))).consent_id;
  assert.equal(consentOf(d1, old).agreement, OLD_AGREEMENT);
  // A superseded version, a decided one.
  const v2 = (await applied(versionS(d1, B, p, o, v1, TEXT2))).version_id;
  await applied(withdrawC(d1, B, p, old));
  await unchanged(d1, () => consentC(d1, B, p, v1), refused('version_superseded'));
  await applied(decideD(d1, A, p, v2, d1.grants.owned, { outcome: 'reject' }));
  await unchanged(d1, () => consentC(d1, B, p, v2), refused('already_decided'));
});

test('CS4 a consent names one version record: never another version, equal content included', async () => {
  const { d1, p, o, v1 } = await setup();
  const c1 = (await applied(consentC(d1, B, p, v1))).consent_id;
  // A successor that only corrects its contributors keeps the digest; a second subject has the same content too.
  const v2 = (await applied(versionS(d1, B, p, o, v1, TEXT, { contributors: [] }))).version_id;
  const twin = (await applied(subjectS(d1, B, p, TEXT))).version_id;
  assert.equal(digestOf(d1, v2), digestOf(d1, v1));
  assert.equal(digestOf(d1, twin), digestOf(d1, v1));
  assert.deepEqual([liveConsents(d1, v1), liveConsents(d1, v2), liveConsents(d1, twin)], [[c1], [], []]);
  // Each needs its own consent, a new record.
  const c2 = (await applied(consentC(d1, B, p, v2))).consent_id;
  const c3 = (await applied(consentC(d1, B, p, twin))).consent_id;
  assert.deepEqual(new Set([c1, c2, c3]).size, 3);
  assert.deepEqual(rows(d1, 'SELECT version_id FROM coord_consents ORDER BY version_id').map((x) => x.version_id),
    [v1, v2, twin].sort());
});

test('CS5 withdrawal by exact id; a new consent is a new record; a stale withdrawal or grant never touches a later consent', async () => {
  const { d1, p, o, v1 } = await setup();
  const gn = nonce();
  const c1 = (await applied(consentC(d1, B, p, v1, { nonce: gn }))).consent_id;
  await unchanged(d1, () => consentC(d1, B, p, v1, { rev: 1 }), refused('consent_exists'));
  const wn = nonce();
  const out = await withdrawC(d1, B, p, c1, { nonce: wn });
  assert.equal(out.internal.outcome, 'applied');
  assert.deepEqual(out.external, { ok: true, replay: false, kind: K.owned, project_id: p, version_id: v1, consent_id: c1,
    publication_id: null }); // (008F.4) the publication it ended: none here
  const ev = out.internal.event;
  assert.deepEqual([ev.consent_id, ev.version_id, ev.digest, ev.grant_id], [c1, v1, null, null]);
  assert.deepEqual(consentOf(d1, c1), { id: c1, version_id: v1, rid: B, purpose: 'publication', agreement: AGREEMENT,
    granted_at: T0, grant_event: get(d1, "SELECT id FROM coord_events WHERE action = 'consent_grant'").id,
    withdrawn_at: T0, withdraw_event: ev.id });
  // A grant built before the withdrawal (revision 0 or 1) is stale; the current revision gives a new record.
  await unchanged(d1, () => consentC(d1, B, p, v1, { rev: 0 }), refused('state_changed'));
  await unchanged(d1, () => consentC(d1, B, p, v1, { rev: 1 }), refused('state_changed'));
  const c2 = (await applied(consentC(d1, B, p, v1))).consent_id; // revision 2, the same second
  assert.notEqual(c2, c1);
  assert.equal(consentOf(d1, c1).withdrawn_at, T0); // the earlier withdrawal stands
  // The withdrawal of c1 again, or any withdrawal naming it: c2 is untouched.
  await unchanged(d1, () => withdrawC(d1, B, p, c1), refused('consent_not_found'));
  assert.equal(consentOf(d1, c2).withdrawn_at, null);
  // Another identity's consent, an unknown one, one of another project.
  await unchanged(d1, () => withdrawC(d1, C, p, c2), refused('consent_not_found'));
  await unchanged(d1, () => withdrawC(d1, B, p, ID('n')), refused('consent_not_found'));
  const p2 = await project(d1, B);
  await unchanged(d1, () => withdrawC(d1, B, p2, c2), refused('consent_not_found'));
  // Withdrawal stays possible on a superseded version and after a decision, which it never changes.
  const v2 = (await applied(versionS(d1, B, p, o, v1, TEXT2))).version_id;
  await applied(withdrawC(d1, B, p, c2));
  const c3 = (await applied(consentC(d1, B, p, v2))).consent_id;
  const gD = await appoint(d1, A, D, 'reviewer', K.owned);
  await applied((await import('./coord-synthetic.js')).reviewR(d1, D, p, v2, gD));
  await applied(decideD(d1, A, p, v2, d1.grants.owned));
  const decision = get(d1, 'SELECT * FROM coord_decisions');
  await applied(withdrawC(d1, B, p, c3));
  assert.deepEqual(get(d1, 'SELECT * FROM coord_decisions'), decision);
  assert.equal(count(d1, 'coord_decision_evidence', `consent_id = '${c3}'`), 1); // the evidence it decided on, kept
  assert.equal(count(d1, 'coord_consents'), 3);
});

test('CS6 restriction, suspension and revocation: no consent meanwhile (D7); the own exact withdrawal stays available while restricted or suspended (F14, 008F.4), never once revoked', async () => {
  // Until 008F.4 (D7, decided 2026-12-16) a restricted or suspended consenter could not withdraw either; the F14
  // exception (decided 2026-12-18) admits that one action. Granting stays refused: coord-consent-publication.test.js
  // covers the exception's boundary in full (CP2 to CP6).
  const { d1, p, v1 } = await setup();
  const c = (await applied(consentC(d1, B, p, v1))).consent_id;
  states.restrict(d1, B, K.owned);
  await applied(withdrawC(d1, B, p, c));
  await unchanged(d1, () => consentC(d1, B, p, v1), refused('identity_restricted'));
  states.lift(d1, B, K.owned);
  states.restrict(d1, B, K.shared); // another kind: nothing
  const c2 = (await applied(consentC(d1, B, p, v1))).consent_id;
  states.suspend(d1, B);
  await applied(withdrawC(d1, B, p, c2));
  await unchanged(d1, () => consentC(d1, B, p, v1), refused('identity_suspended'));
  states.reinstate(d1, B);
  const c3 = (await applied(consentC(d1, B, p, v1))).consent_id;
  states.revoke(d1, B);
  await unchanged(d1, () => withdrawC(d1, B, p, c3), refused('identity_revoked'));
  assert.equal(consentOf(d1, c3).withdrawn_at, null); // recorded, and counted at no decision (DC8)
});

test('CS7 replays: answered from the event naming their own consent; a replay never re-consents or withdraws another', async () => {
  const { d1, p, v1 } = await setup();
  const n = nonce();
  assert.deepEqual((await consentC(d1, B, p, v1, { nonce: n, binding: losing(d1) })).external, UNKNOWN);
  const again = await consentC(d1, B, p, v1, { nonce: n, rev: 0 });
  assert.equal(again.internal.outcome, 'replayed');
  const c1 = again.external.consent_id;
  // Withdrawn and given again: the grant's replay names c1 and writes nothing.
  const wn = nonce();
  await applied(withdrawC(d1, B, p, c1, { nonce: wn }));
  const c2 = (await applied(consentC(d1, B, p, v1))).consent_id;
  const before = tables(d1);
  const replayed = await grantConsent(d1, DOMAINS, await cred(B), { kind: K.owned, project_id: p, version_id: v1,
    digest: digestOf(d1, v1), purpose: 'publication', agreement: AGREEMENT, rev: 0, nonce: n });
  assert.deepEqual(replayed.external, { ok: true, replay: true, kind: K.owned, project_id: p, version_id: v1, consent_id: c1 });
  const withdrawn = await withdrawConsent(d1, DOMAINS, await cred(B), { kind: K.owned, project_id: p, consent_id: c1,
    nonce: wn });
  assert.deepEqual(withdrawn.external, { ok: true, replay: true, kind: K.owned, project_id: p, version_id: v1, consent_id: c1,
    publication_id: null });
  assert.deepEqual(tables(d1), before);
  assert.equal(consentOf(d1, c2).withdrawn_at, null);
  for (const over of [{ agreement: OLD_AGREEMENT }, { rev: 1 }, { digest: `sha256:${'0'.repeat(64)}` }]) {
    await unchanged(d1, () => consentC(d1, B, p, v1, { nonce: n, rev: 0, ...over }), refused('request_reused'), undefined,
      JSON.stringify(over));
  }
  // A replay needs current authentication: a suspended consenter's is refused, and the refusal undoes nothing.
  states.suspend(d1, B);
  await unchanged(d1, () => consentC(d1, B, p, v1, { nonce: n, rev: 0 }), refused('identity_suspended'));
  states.reinstate(d1, B);
  const m = nonce();
  await applied(withdrawC(d1, B, p, c2));
  await unchanged(d1, () => consentC(d1, B, p, v1, { nonce: m, binding: unsent(d1) }), UNKNOWN);
  assert.equal((await consentC(d1, B, p, v1, { nonce: m })).internal.outcome, 'applied');
});

test('CS8 strict request fields: every other form is refused whole before anything is sent; no consenter, version list or bridge', async () => {
  const { d1, p, v1 } = await setup();
  const c = (await applied(consentC(d1, B, p, v1))).consent_id;
  const digest = digestOf(d1, v1);
  const extras = { rid: C, consenter: C, on_behalf_of: C, versions: [v1], legacy_note: true, setup_consent: true,
    scope: 'all_versions', expires_at: T0 + 1 };
  for (const [op, valid] of [
    [grantConsent, { kind: K.owned, project_id: p, version_id: v1, digest, purpose: 'publication', agreement: AGREEMENT,
      rev: 1, nonce: nonce() }],
    [withdrawConsent, { kind: K.owned, project_id: p, consent_id: c, nonce: nonce() }]]) {
    const { forms, reads } = otherForms(valid, { ...extras, ...(op === grantConsent ? { consent_id: c } : { version_id: v1 }) });
    for (const [why, input] of forms) {
      await refusedWhole(d1, async () => op(d1, DOMAINS, await cred(B), input), `${op.name} ${why}`);
    }
    assert.equal(reads.n, 0);
    const bad = [{ kind: 'Syn_owned' }, { project_id: 'p_1' }, { nonce: 'n' }];
    if (op === grantConsent) {
      bad.push({ version_id: c }, { digest: digest.slice(7) }, { purpose: 'Publication' }, { purpose: '' }, { purpose: null },
        { agreement: 'syn_publication' }, { agreement: 'syn_publication/0' }, { agreement: 'Syn/1' }, { agreement: null },
        { agreement: 'syn_publication/2 ' }, { rev: -1 }, { rev: 1.5 }, { rev: '1' }, { rev: null });
    } else bad.push({ consent_id: v1 }, { consent_id: ID('w') });
    for (const over of bad) {
      await refusedWhole(d1, async () => op(d1, DOMAINS, await cred(B), { ...valid, ...over }), `${op.name} ${JSON.stringify(over)}`);
    }
  }
});

test('CS9 a drawn id already taken is id_collision, definite, changing nothing', async () => {
  const { d1, p, v1 } = await setup();
  const first = await withDraw(1, async () => applied(consentC(d1, B, p, v1)));
  assert.equal(first.consent_id, `n_${'07'.repeat(16)}`);
  await applied(withdrawC(d1, B, p, first.consent_id));
  await unchanged(d1, () => withDraw(1, () => consentC(d1, B, p, v1)), refused('id_collision'));
});

test('CS10 a failure at any statement, a defective effect or a bypassed guard aborts the whole change; nothing remains', async () => {
  const { d1, p, o, v1 } = await setup();
  const c = (await applied(consentC(d1, B, p, v1))).consent_id;
  for (const [label, run] of [['grant', (n) => consentC(d1, B, p, v1, { rev: 0, nonce: n })],
    ['withdraw', (n) => withdrawC(d1, B, p, c, { nonce: n })]]) {
    for (let at = 1; at < 5; at += 1) {
      d1.control.between = (i) => { if (i === at) throw new Error('fail'); };
      try { await unchanged(d1, () => run(nonce()), UNKNOWN, undefined, `${label} ${at}`); } finally { d1.control.between = null; }
    }
  }
  await applied(withdrawC(d1, B, p, c));
  const grantFx = (from, to) => (s) => (s.startsWith('INSERT INTO coord_consents') ? s.replace(from, to) : s);
  for (const [why, change] of [
    ['another consenter', grantFx(/ev\.version_id, ev\.actor,/, `ev.version_id, '${C}',`)],
    ['another agreement', grantFx(/ev\.actor, (\?\d+), (\?\d+), ev\.at/, "ev.actor, $1, coalesce(nullif($2, $2), 'syn_publication/1'), ev.at")],
    ['no record', grantFx(/FROM coord_events AS ev WHERE (.*)$/, 'FROM coord_events AS ev WHERE $1 AND 0')]]) {
    await unchanged(d1, () => consentC(d1, B, p, v1, { binding: rewriting(d1, change) }), UNKNOWN, undefined, why);
  }
  const c2 = (await applied(consentC(d1, B, p, v1))).consent_id;
  const twin = (await applied(subjectS(d1, B, p, TEXT))).version_id; // another live consent of B's, to another version
  await applied(consentC(d1, B, p, twin));
  await unchanged(d1, () => withdrawC(d1, B, p, c2, { binding: rewriting(d1, (s) => (s.startsWith('UPDATE coord_consents')
    ? s.replace(/AND coord_consents\.id = ev\.consent_id/, 'AND coord_consents.id = coord_consents.id') : s)) }), UNKNOWN,
  undefined, 'a withdrawal of every live consent');
  // The guard's own checks removed: migration 0008's rules refuse a consent from a non-participant, to a superseded
  // version, and a withdrawal of another identity's consent, on their own.
  await unchanged(d1, () => consentC(d1, F, p, v1, { binding: rewriting(d1, withoutCheck(/^\(\(p\.owner IS/)) }), UNKNOWN,
    undefined, 'participant rule');
  await unchanged(d1, () => withdrawC(d1, C, p, c2, { binding: rewriting(d1, (s) => s.replace(/AND c\.rid = \?\d+ /, '')) }),
    UNKNOWN, undefined, 'withdrawal by another');
  assert.equal(consentOf(d1, c2).withdrawn_at, null);
  await applied(withdrawC(d1, B, p, c2));
  await applied(versionS(d1, B, p, o, v1, TEXT2));
  await unchanged(d1, () => consentC(d1, B, p, v1, { binding: rewriting(d1, withoutCheck(/hl\.n > v\.n/)) }), UNKNOWN,
    undefined, 'open rule');
});

test('CS11 coord-consent.js: its imports, the one table written, an update only to withdraw, off every route', () => {
  const dir = new URL('../public/_worker.js/', import.meta.url);
  const source = (f) => readFileSync(new URL(f, dir), 'utf8');
  const text = source('coord-consent.js');
  assert.deepEqual([...text.matchAll(/from\s+['"]\.\/([\w.-]+)['"]/g)].map((m) => m[1]).sort(), ['coord-codes.js',
    'coord-domains.js', 'coord-effects.js', 'coord-eligibility.js', 'coord-fields.js', 'coord-ids.js', 'coord-op.js',
    'coord-publications.js', 'research-auth.js']); // (008F.4) the ending statements and their outbox
  assert.deepEqual([...new Set([...text.matchAll(/(?:INSERT INTO|UPDATE) (\w+)/g)].map((m) => m[1]))], ['coord_consents']);
  assert.deepEqual([...text.matchAll(/UPDATE coord_consents SET ([^`]*?) FROM/g)].map((m) => m[1]),
    ['withdrawn_at = ev.at, withdraw_event = ev.id']);
  assert.doesNotMatch(text, /\b(DELETE|REPLACE|UPSERT)\b|ON CONFLICT|console\.|\bfetch\(|Date\.now|RELAY_KV|\bimport\(/);
  const code = text.split('\n').filter((l) => !l.trimStart().startsWith('//')).join('\n'); // comments aside
  assert.doesNotMatch(code, /legacy|bridge|setup|install|mothership/i);
  assert.ok(text.split('\n').length <= 300);
  const reached = new Set();
  for (const todo = ['index.js']; todo.length;) {
    const f = todo.pop();
    if (reached.has(f)) continue;
    reached.add(f);
    for (const m of source(f).matchAll(/\bfrom\s+['"]\.\/([\w.-]+\.js)['"]/g)) todo.push(m[1]);
  }
  assert.ok(reached.has('relay.js') && !reached.has('coord-consent.js'));
});
