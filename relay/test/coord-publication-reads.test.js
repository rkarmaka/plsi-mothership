// The steward-facing read of live publications not currently eligible (009B; 009A release gate A and finding M3):
// reasons by category only (IR1), the caller's exact steward grant as its scope (IR2), keyset pages of at most 25 over
// every such publication (IR3), and each item enough for the exact corrective ending (IR4). It writes nothing and
// returns no identity, consent, review, credential or locator. Evidence: node:sqlite through the real libraries.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as states from './coord-states.js';
import { A, B, C, D, DOMAINS, K, LIST, PUB, applied, appointP, consentC, cred, decideD, doc, get, member, nonce, project,
  refused, reviewR, rows, subjectS, unchanged } from './coord-synthetic.js';
import { accepted, doubtX, publishP, pubWorld, withdrawP } from './coord-publication-synthetic.js';
import { defineDomain, registry } from '../public/_worker.js/coord-domains.js';

let ineligiblePublications;
try { ({ ineligiblePublications } = await import('../public/_worker.js/coord-publication-reads.js')); } catch { /* absent */ }

const read = async (d1, { by = A, kind = K.pub, grant, after = null, domains = DOMAINS, tv = 1 } = {}) =>
  ineligiblePublications(d1, domains, await cred(by, tv), { kind, grant_id: grant ?? d1.grants[kind === K.pub ? 'pub' : 'list'],
    after });
const variant = (base, over) => defineDomain({ kind: base.kind, ownership: base.ownership, create: base.create,
  offer: base.offer, remove: base.remove, author: base.author, attribution: base.attribution, artifacts: base.artifacts,
  reviews: base.reviews, conflicts: base.conflicts, consent: base.consent, agreements: base.agreements,
  after_rejection: base.after_rejection, requires: base.requires, records: base.records, publication: base.publication,
  listing: base.listing, ...over });

test('IR1 reasons by category: standing, integrity, exposure, agreement and consent requirement; eligible and ended publications are not listed; nothing else is returned and nothing written', async () => {
  const d1 = await pubWorld();
  const ok = await accepted(d1, { n: 1 });
  const lOk = (await applied(publishP(d1, ok))).publication_id;
  const st = await accepted(d1, { n: 0, owner: C });
  const lSt = (await applied(publishP(d1, st))).publication_id;
  const dt = await accepted(d1, { n: 1 });
  const lDt = (await applied(publishP(d1, dt))).publication_id;
  const ended = await accepted(d1, { n: 0 });
  const lEnded = (await applied(publishP(d1, ended))).publication_id;
  await applied(withdrawP(d1, lEnded));
  states.restrict(d1, C, K.pub);
  await applied(doubtX(d1, d1.x.V, dt.verifications[0]));
  const before = d1.dump();
  const out = (await read(d1)).external;
  assert.equal(d1.dump(), before, 'a read writes nothing');
  assert.equal(out.ok, true);
  const by = Object.fromEntries(out.publications.map((x) => [x.publication_id, x]));
  assert.deepEqual(Object.keys(by).sort(), [lSt, lDt].sort());
  assert.deepEqual([by[lSt].reasons, by[lSt].end_reason], [['standing'], 'ineligible']);
  assert.deepEqual([by[lDt].reasons, by[lDt].end_reason], [['integrity_uncertain'], 'ineligible']);
  assert.deepEqual(Object.keys(by[lSt]).sort(), ['end_reason', 'exposure', 'opened_at', 'opened_generation', 'project_id',
    'publication_id', 'reasons', 'subject_id', 'version_id']);
  const text = JSON.stringify(out);
  for (const secret of [B, C, D, 'drive:', 'syn_pub/2']) assert.ok(!text.includes(secret), secret);
  assert.equal(out.next, null);
  // Domain changes, which the database cannot see: a narrowed exposure, a dropped agreement text.
  const narrowed = (await read(d1, { domains: registry(variant(PUB, { publication: 'listing' }), LIST) })).external;
  const n = Object.fromEntries(narrowed.publications.map((x) => [x.publication_id, x]));
  assert.deepEqual([n[lOk].reasons, n[lOk].end_reason], [['exposure'], 'withdrawn']);
  const reworded = (await read(d1, { domains: registry(variant(PUB, { agreements: ['syn_pub/3'] }), LIST) })).external;
  const r = Object.fromEntries(reworded.publications.map((x) => [x.publication_id, x]));
  assert.deepEqual(r[lOk].reasons, ['agreement']);
  assert.deepEqual(r[lSt].reasons, ['agreement', 'standing']);
  // A wider consent requirement: a syn_list version whose attributed contributor never consented.
  const p = await project(d1, B, K.list);
  const contributor = `r_${'e'.repeat(32)}`;
  states.addIdentity(d1, contributor, 'listcontributor');
  await member(d1, B, p, contributor, K.list);
  const v = (await applied(subjectS(d1, B, p, doc({ title: 'listed' }), { kind: K.list, contributors: [contributor] }))).version_id;
  await applied(reviewR(d1, D, p, v, d1.reviewer.list, { kind: K.list }));
  await applied(consentC(d1, B, p, v, { kind: K.list, agreement: 'syn_list/1' }));
  const k = (await applied(decideD(d1, A, p, v, d1.grants.list, { kind: K.list }))).decision_id;
  const lL = (await applied(publishP(d1, { p, o: get(d1, 'SELECT subject_id FROM coord_versions WHERE id = ?1', v).subject_id,
    v, k }, { kind: K.list }))).publication_id;
  const wider = (await read(d1, { kind: K.list, domains: registry(PUB, variant(LIST, { consent: ['owner', 'contributors'] })) })).external;
  assert.deepEqual(wider.publications.map((x) => [x.publication_id, x.reasons]), [[lL, ['consent_requirement']]]);
});

test('IR2 scope: the caller\'s own steward grant; a project steward sees its project only; refusals for another\'s grant, a non-steward and a restricted steward', async () => {
  const d1 = await pubWorld();
  const a = await accepted(d1, { n: 0 });
  const b = await accepted(d1, { n: 0 });
  for (const s of [a, b]) await applied(publishP(d1, s));
  states.restrict(d1, B, K.pub);
  const all = (await read(d1)).external.publications.map((x) => x.project_id).sort();
  assert.deepEqual(all, [a.p, b.p].sort());
  states.addIdentity(d1, 'r_' + 'f'.repeat(31) + '1', 'projsteward');
  const ps = 'r_' + 'f'.repeat(31) + '1';
  const g = await appointP(d1, A, a.p, ps, 'steward', K.pub);
  const mine = (await read(d1, { by: ps, grant: g })).external.publications.map((x) => x.project_id);
  assert.deepEqual(mine, [a.p]);
  await unchanged(d1, () => read(d1, { by: ps, grant: d1.grants.pub }), refused('not_steward'));
  await unchanged(d1, () => read(d1, { by: D }), refused('not_steward'));
  await unchanged(d1, () => read(d1, { grant: d1.grants.list }), refused('not_steward'));
  states.restrict(d1, A, K.pub);
  await unchanged(d1, () => read(d1), refused('identity_restricted'));
});

test('IR3 keyset pages: 27 ineligible publications in two pages of 25 and 2, ascending, each once; a malformed cursor refused', async () => {
  const d1 = await pubWorld();
  const ids = [];
  const p = await project(d1, B, K.pub); // one project: an identity creates at most ten projects in a kind
  for (let i = 0; i < 27; i += 1) ids.push((await applied(publishP(d1, await accepted(d1, { n: 0, p })))).publication_id);
  states.restrict(d1, B, K.pub);
  const one = (await read(d1)).external;
  assert.equal(one.publications.length, 25);
  assert.equal(one.next, one.publications[24].publication_id);
  const two = (await read(d1, { after: one.next })).external;
  assert.deepEqual([two.publications.length, two.next], [2, null]);
  const seen = [...one.publications, ...two.publications].map((x) => x.publication_id);
  assert.deepEqual(seen, [...ids].sort());
  await unchanged(d1, () => read(d1, { after: 'x_1' }), refused('bad_request'), 0);
});

test('IR4 each item names exactly the corrective ending it needs: the ending applies, and the publication leaves the read', async () => {
  const d1 = await pubWorld();
  const s = await accepted(d1, { n: 1 });
  const l = (await applied(publishP(d1, s))).publication_id;
  states.restrict(d1, B, K.pub);
  const [item] = (await read(d1)).external.publications;
  assert.equal(item.publication_id, l);
  await applied(withdrawP(d1, item.publication_id, { reason: item.end_reason }));
  assert.deepEqual((await read(d1)).external.publications, []);
  assert.ok(rows && nonce);
});
