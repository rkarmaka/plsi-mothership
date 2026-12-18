// Scientific subjects and versions (008E.2, coord-subjects.js) over the node:sqlite D1 fake: creation and its records
// (SV1, SV2); who may author, kind and scope (SV3, SV4); the runner's identity checks and the principals without a
// credential (SV5); contributors and their eligibility (SV6); lineage and expected state (SV7); no-op successors (SV8);
// replays and unknown outcomes (SV9); strict request fields (SV10); id collisions (SV11); transaction integrity at
// every statement and with missing or excessive effects (SV12); historical attribution after departure and revocation,
// with no implied consent (SV13); historical scientific participation for 008E.3 (SV14); the module's sources (SV15);
// the stored content exactly the validated text and its digest (SV16); the contributor set exact and sealed (SV17).
// Kinds, identities and documents are synthetic (coord-synthetic.js). Evidence: node:sqlite and Node's WebCrypto, one
// call at a time; competing requests are interleaved sequentially, never concurrent.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { sha256 as canonSha256, strictLoads } from '../public/_worker.js/canon.js';
import { requestFingerprint, requestKey } from '../public/_worker.js/coord-codes.js';
import { isId } from '../public/_worker.js/coord-ids.js';
import { BOOTSTRAP, ENROLLMENT, OPERATOR } from '../public/_worker.js/coord-op.js';
import { leaveProject, removeMember } from '../public/_worker.js/coord-membership.js';
import { createSubject, createVersion } from '../public/_worker.js/coord-subjects.js';
import * as states from './coord-states.js';
import { A, B, C, D, DOMAINS, E, F, G, K, S, T0, UNKNOWN, applied, appoint, appointP, count, cred, doc, get, head, late,
  losing, member, nonce, otherForms, project, refused, refusedWhole, rewriting, rid, rows, subjectS, unchanged, unsent,
  versionS, withDraw, world } from './coord-synthetic.js';
import { sourced } from './coord-artifact-synthetic.js';

const sha = (text) => `sha256:${createHash('sha256').update(Buffer.from(text, 'utf8')).digest('hex')}`;
const TEXT = doc({ title: 'synthetic finding', values: [1, 2, 3] });
const TEXT2 = doc({ title: 'synthetic finding, corrected', values: [1, 2, 4] });
const TEXT3 = doc({ title: 'synthetic finding, third', values: [1] });
const SCIENCE = ['coord_events', 'coord_subjects', 'coord_version_content', 'coord_version_contributors', 'coord_versions'];
const tables = (d1) => Object.fromEntries(rows(d1, "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
  .map(({ name }) => [name, rows(d1, `SELECT * FROM "${name}" ORDER BY 1`)]));
const changed = (before, after) => Object.keys(after).filter((t) => JSON.stringify(before[t]) !== JSON.stringify(after[t]));
const contributorsOf = (d1, v) => rows(d1, 'SELECT rid, source FROM coord_version_contributors WHERE version_id = ?1 '
  + 'ORDER BY source, rid', v);
// The statements of each batch a binding runs.
const counting = (d1, sizes) => ({ prepare: (s) => d1.prepare(s), batch: (l) => { sizes.push(l.length); return d1.batch(l); } });
const leave = async (d1, r, p, m, kind = K.owned) => applied(leaveProject(d1, DOMAINS, await cred(r), { kind, project_id: p,
  membership_id: m, nonce: nonce() }));
const remove = async (d1, by, p, r, m, kind = K.owned) => applied(removeMember(d1, DOMAINS, await cred(by), { kind,
  project_id: p, rid: r, membership_id: m, nonce: nonce() }));
// syn_owned project P owned by B, with C a member; a subject by B attributing C. Returns {d1, p, mC, o, v1}.
async function setup() {
  const d1 = await world();
  const p = await project(d1, B);
  const mC = await member(d1, B, p, C);
  const first = await applied(subjectS(d1, B, p, TEXT, { contributors: [C] }));
  return { d1, p, mC, o: first.subject_id, v1: first.version_id };
}

test('SV1 a subject: one event, the subject, version 1, its content and contributors, tied to it; nothing else changes', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  await member(d1, B, p, C);
  const before = tables(d1);
  const sizes = [];
  const n = nonce();
  const out = await subjectS(d1, B, p, TEXT, { contributors: [C], binding: counting(d1, sizes), nonce: n });
  assert.equal(out.internal.outcome, 'applied');
  const { subject_id: o, version_id: v } = out.external;
  assert.ok(isId('o', o) && isId('v', v));
  assert.deepEqual(out.external, { ok: true, replay: false, kind: K.owned, project_id: p, subject_id: o, version_id: v,
    digest: sha(TEXT) });
  assert.deepEqual(sizes, [11]); // guard, diagnosis, four effects with their assertions, post-conditions
  const ev = out.internal.event;
  assert.deepEqual({ ...ev, id: null }, { id: null, at: T0, actor: B, subject: null, kind: K.owned, role: null, code_id: null,
    grant_id: null, restriction_id: null, suspension_id: null, gen: null, tv: null, voided: null, project_id: p, offer_id: null,
    membership_id: null, subject_id: o, version_id: v, digest: sha(TEXT), review_id: null, consent_id: null, decision_id: null, executor_id: null, effect_id: null, attempt_id: null, source_id: null,
    verification_id: null, publication_id: null });
  assert.deepEqual(get(d1, 'SELECT action, key, fingerprint FROM coord_events WHERE id = ?1', ev.id), { action: 'subject_create',
    key: await requestKey(n), fingerprint: await requestFingerprint({ action: 'subject_create', principal: B,
      scope: `kind:${K.owned}`, params: { project_id: p, digest: sha(TEXT), contributors: JSON.stringify([C]) } }) });
  assert.deepEqual(rows(d1, 'SELECT * FROM coord_subjects'), [{ id: o, project_id: p, created_by: B, created_at: T0,
    create_event: ev.id }]);
  assert.deepEqual(rows(d1, 'SELECT * FROM coord_versions'), [{ id: v, subject_id: o, n: 1, parent: null, digest: sha(TEXT),
    contributors: 2, artifacts: 0, created_by: B, created_at: T0, create_event: ev.id }]);
  assert.deepEqual(rows(d1, 'SELECT * FROM coord_version_content'), [{ version_id: v, body: TEXT, create_event: ev.id }]);
  assert.deepEqual(rows(d1, 'SELECT * FROM coord_version_contributors ORDER BY source DESC'), [
    { version_id: v, rid: B, source: 'creator', create_event: ev.id },
    { version_id: v, rid: C, source: 'attributed', create_event: ev.id }]);
  // The stored body's own SHA-256, computed here by Node, is the version's digest: the relay hashed what it stored.
  assert.equal(sha(get(d1, 'SELECT body FROM coord_version_content').body), get(d1, 'SELECT digest FROM coord_versions').digest);
  assert.deepEqual(changed(before, tables(d1)), SCIENCE);
  // With artifact references, the version records how many its content declares (syn_owned allows references), and
  // (008F.3) its event writes one snapshot effect per reference (coord-artifact-verify.test.js); each locator is of the
  // one class (once 'drive:x' and 'drive:y' were accepted as opaque text).
  const art = doc({ artifacts: [{ name: 'a.csv', locator: `drive:file/${'x'.repeat(20)}`, bytes_sha256: 'cd'.repeat(32), bytes: 3,
    media_type: 'text/csv' }, { name: 'b.csv', locator: `drive:file/${'y'.repeat(20)}`, bytes_sha256: 'ef'.repeat(32), bytes: 4,
    media_type: 'text/csv' }] });
  await sourced(d1, p); // 008F.3 final review: artifact-bearing versions need a live source
  const withArt = await applied(subjectS(d1, B, p, art));
  assert.equal(get(d1, 'SELECT artifacts FROM coord_versions WHERE id = ?1', withArt.version_id).artifacts, 2);
  assert.equal(get(d1, "SELECT count(*) AS n FROM coord_effects WHERE type = 'artifact_snapshot' AND version_id = ?1",
    withArt.version_id).n, 2);
});

test('SV2 a version: the next number after its exact parent, its own records; earlier versions untouched; 9 statements', async () => {
  const { d1, p, o, v1 } = await setup();
  const v1Rows = [rows(d1, 'SELECT * FROM coord_versions'), rows(d1, 'SELECT * FROM coord_version_content'),
    rows(d1, 'SELECT * FROM coord_version_contributors ORDER BY rid')];
  const before = tables(d1);
  d1.control.now = T0 + 5;
  const sizes = [];
  const n = nonce();
  const out = await versionS(d1, C, p, o, v1, TEXT2, { contributors: [B], binding: counting(d1, sizes), nonce: n });
  assert.equal(out.internal.outcome, 'applied');
  const v2 = out.external.version_id;
  assert.deepEqual(out.external, { ok: true, replay: false, kind: K.owned, project_id: p, subject_id: o, version_id: v2,
    digest: sha(TEXT2) });
  assert.deepEqual(sizes, [9]);
  const ev = out.internal.event;
  assert.deepEqual([ev.actor, ev.subject, ev.project_id, ev.subject_id, ev.version_id, ev.digest, ev.at],
    [C, null, p, o, v2, sha(TEXT2), T0 + 5]);
  assert.equal(get(d1, 'SELECT fingerprint FROM coord_events WHERE id = ?1', ev.id).fingerprint, await requestFingerprint({
    action: 'version_create', principal: C, scope: `kind:${K.owned}`,
    params: { project_id: p, subject_id: o, parent: v1, digest: sha(TEXT2), contributors: JSON.stringify([B]) } }));
  assert.equal(get(d1, 'SELECT action FROM coord_events WHERE id = ?1', ev.id).action, 'version_create');
  assert.deepEqual(get(d1, 'SELECT * FROM coord_versions WHERE id = ?1', v2), { id: v2, subject_id: o, n: 2, parent: v1,
    digest: sha(TEXT2), contributors: 2, artifacts: 0, created_by: C, created_at: T0 + 5, create_event: ev.id });
  assert.deepEqual(contributorsOf(d1, v2), [{ rid: B, source: 'attributed' }, { rid: C, source: 'creator' }]);
  assert.deepEqual(head(d1, o), { id: v2, n: 2 });
  // Version 1 is exactly as it was; the subject row too; only the new version's records and its event are added.
  for (const [i, t] of ['coord_versions', 'coord_version_content', 'coord_version_contributors'].entries()) {
    const now = rows(d1, `SELECT * FROM ${t} WHERE ${i ? 'version_id' : 'id'} = ?1 ORDER BY 1, 2`, v1);
    assert.deepEqual(now, v1Rows[i].filter((r) => (r.version_id ?? r.id) === v1), t);
  }
  assert.deepEqual(changed(before, tables(d1)), SCIENCE.filter((t) => t !== 'coord_subjects'));
});

test('SV3 authorship comes from participation under the domain menu, never from ownership of a role or from the kind', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  await member(d1, B, p, C);
  const mD = await member(d1, B, p, D);
  const { subject_id: o, version_id: v1 } = await applied(subjectS(d1, C, p, TEXT)); // a member authors (syn_owned)
  // Role holders who are neither the owner nor members: A (kind steward), E (kind reviewer), F (project reviewer),
  // G (project steward). None authors a subject or a version, and the refusal changes nothing.
  await appoint(d1, A, E, 'reviewer', K.owned);
  await appointP(d1, A, p, F, 'reviewer');
  await appointP(d1, A, p, G, 'steward');
  for (const r of [A, E, F, G]) {
    await unchanged(d1, () => subjectS(d1, r, p, TEXT2), refused('not_permitted'), undefined, `${r} subject`);
    await unchanged(d1, () => versionS(d1, r, p, o, v1, TEXT2), refused('not_permitted'), undefined, `${r} version`);
  }
  // A live member of another project of the same kind authors nothing here: membership is of one project.
  const elsewhere = await project(d1, A);
  const H = rid('hank');
  states.addIdentity(d1, H, 'hank');
  await member(d1, A, elsewhere, H);
  await unchanged(d1, () => subjectS(d1, H, p, TEXT2), refused('not_permitted'), undefined, 'a member elsewhere');
  await unchanged(d1, () => versionS(d1, H, p, o, v1, TEXT2), refused('not_permitted'), undefined, 'a member elsewhere');
  await applied(subjectS(d1, H, elsewhere, TEXT2));
  // A former member (left) and a removed member author nothing more; the owner does.
  await leave(d1, D, p, mD);
  const mE = await member(d1, B, p, E);
  await remove(d1, B, p, E, mE);
  for (const r of [D, E]) await unchanged(d1, () => versionS(d1, r, p, o, v1, TEXT2), refused('not_permitted'), undefined, r);
  await applied(versionS(d1, B, p, o, v1, TEXT2));
  // The menu, not membership as such: syn_shared lets only the owner author (A owns, as its kind steward creator).
  const q = await project(d1, A, K.shared);
  await member(d1, A, q, C, K.shared);
  await unchanged(d1, () => subjectS(d1, C, q, TEXT, { kind: K.shared }), refused('not_permitted'));
  await applied(subjectS(d1, A, q, TEXT, { kind: K.shared }));
  // syn_open, communal: its creator S, a kind steward, is not a member and authors nothing; its members do.
  const c = await project(d1, S, K.open);
  await unchanged(d1, () => subjectS(d1, S, c, TEXT, { kind: K.open }), refused('not_permitted'));
  await member(d1, S, c, C, K.open);
  await applied(subjectS(d1, C, c, TEXT, { kind: K.open }));
  // Precedence: a caller who may not author learns nothing about subjects or versions.
  const ghost = `o_${'0'.repeat(32)}`;
  await unchanged(d1, () => versionS(d1, G, p, ghost, `v_${'0'.repeat(32)}`, TEXT2), refused('not_permitted'));
  await unchanged(d1, () => versionS(d1, C, p, ghost, v1, TEXT2), refused('subject_not_found'));
  // Authoring confers nothing: no role, grant, membership or code for any author or contributor.
  assert.equal(count(d1, 'coord_project_authority', `rid IN ('${B}', '${C}')`), 0);
  assert.equal(count(d1, 'coord_roles', `rid IN ('${B}', '${C}')`), 0);
});

test('SV4 the kind and scope: no domain, unknown or uninitialized kinds, another kind, project or subject', async () => {
  const { d1, p, o, v1 } = await setup();
  for (const kind of [K.bare, 'syn_none']) {
    await unchanged(d1, () => subjectS(d1, B, p, TEXT2, { kind }), refused('kind_unsupported'), 0, kind);
    await unchanged(d1, () => versionS(d1, B, p, o, v1, TEXT2, { kind }), refused('kind_unsupported'), 0, kind);
  }
  // syn_new has a domain but is not initialized, so no project exists there: a project named under it is not found.
  await unchanged(d1, () => subjectS(d1, B, p, TEXT2, { kind: K.fresh }), refused('project_not_found'));
  // P is syn_owned: named under syn_open's or syn_shared's scope it is not found, whatever the caller holds there.
  for (const [kind, by] of [[K.open, S], [K.shared, A]]) {
    await unchanged(d1, () => subjectS(d1, by, p, TEXT2, { kind }), refused('project_not_found'), undefined, kind);
    await unchanged(d1, () => versionS(d1, by, p, o, v1, TEXT2, { kind }), refused('project_not_found'), undefined, kind);
  }
  await unchanged(d1, () => subjectS(d1, B, `p_${'0'.repeat(32)}`, TEXT2), refused('project_not_found'));
  // A subject of another project of the same kind, and a version of another subject: not found, nothing changes.
  const q = await project(d1, C);
  const other = await applied(subjectS(d1, C, q, TEXT));
  await unchanged(d1, () => versionS(d1, B, p, other.subject_id, other.version_id, TEXT2), refused('subject_not_found'));
  await unchanged(d1, () => versionS(d1, C, q, other.subject_id, v1, TEXT2), refused('version_not_found'));
  const mine = await applied(subjectS(d1, B, p, TEXT3));
  await unchanged(d1, () => versionS(d1, B, p, o, mine.version_id, TEXT2), refused('version_not_found'));
  await unchanged(d1, () => versionS(d1, B, p, o, `v_${'0'.repeat(32)}`, TEXT2), refused('version_not_found'));
  // The content rules of the kind's domain: syn_shared allows no artifact reference, syn_owned does.
  const art = doc({ artifacts: [{ name: 'a', locator: `drive:file/${'0'.repeat(20)}`, bytes_sha256: '0'.repeat(64), bytes: 1,
    media_type: 'a/b' }] }); // 008F.3: the one locator class (once 'x')
  const s = await project(d1, A, K.shared);
  await unchanged(d1, () => subjectS(d1, A, s, art, { kind: K.shared }), refused('artifacts_unsupported'), 0);
  await sourced(d1, p); // 008F.3 final review: artifact-bearing versions need a live source
  await applied(subjectS(d1, B, p, art));
  for (const [text, error] of [[' {}', 'content_invalid'], ['[1]', 'content_invalid'], [doc({ a: 'x'.repeat(16380) }),
    'content_too_large'], [doc({ artifacts: [] }), 'artifact_invalid']]) {
    await unchanged(d1, () => subjectS(d1, B, p, text), refused(error), 0, error);
    await unchanged(d1, () => versionS(d1, B, p, o, v1, text), refused(error), 0, error);
  }
});

test('SV5 the runner: current credential, active, unrestricted in the kind; no principal without a credential', async () => {
  const { d1, p, o, v1 } = await setup();
  const rC = states.restrict(d1, C, K.owned);
  await unchanged(d1, () => subjectS(d1, C, p, TEXT2), refused('identity_restricted'));
  await unchanged(d1, () => versionS(d1, C, p, o, v1, TEXT2), refused('identity_restricted'));
  states.lift(d1, C, K.owned);
  states.restrict(d1, B, K.shared); // a restriction in another kind changes nothing here
  await applied(versionS(d1, C, p, o, v1, TEXT2));
  assert.ok(rC.id);
  const v2 = head(d1, o).id;
  states.suspend(d1, C);
  await unchanged(d1, () => versionS(d1, C, p, o, v2, TEXT3), refused('identity_suspended'));
  states.reinstate(d1, C);
  states.rotate(d1, C);
  await unchanged(d1, () => versionS(d1, C, p, o, v2, TEXT3), refused('credential_outdated'));
  await applied(versionS(d1, C, p, o, v2, TEXT3, { tv: 2 }));
  states.revoke(d1, B);
  await unchanged(d1, () => subjectS(d1, B, p, TEXT), refused('identity_revoked'));
  // Only a research credential: the bootstrap secret, an enrollment and the operator never author (coord-op.js and
  // migration 0007's shape rule; test R13 runs both actions for every principal). Thrown before anything is sent.
  for (const principal of [BOOTSTRAP, ENROLLMENT, OPERATOR, null, { rid: C, tv: 2 }]) {
    d1.control.calls = 0;
    await assert.rejects(createSubject(d1, DOMAINS, principal, { kind: K.owned, project_id: p, content: TEXT, contributors: [],
      nonce: nonce() }), TypeError);
    await assert.rejects(createVersion(d1, DOMAINS, principal, { kind: K.owned, project_id: p, subject_id: o, parent: v1,
      content: TEXT, contributors: [], nonce: nonce() }), TypeError);
    assert.equal(d1.control.calls, 0);
  }
});

test('SV6 contributors: current participants only, active and unrestricted, never the creator, at most 20, one spelling', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  await member(d1, B, p, C);
  const mD = await member(d1, B, p, D);
  await member(d1, B, p, E);
  await member(d1, B, p, F);
  await member(d1, B, p, G);
  // Each refused without a change: a non-participant (A, a kind steward), a former member, the caller itself, an
  // unknown identity, and participants that are suspended, revoked or restricted in the kind.
  await leave(d1, D, p, mD);
  states.suspend(d1, E);
  states.revoke(d1, F);
  states.restrict(d1, G, K.owned);
  const unknownRid = rid('nobody');
  for (const list of [[A], [D], [B], [unknownRid], [E], [F], [G], [C, D].sort()]) {
    await unchanged(d1, () => subjectS(d1, B, p, TEXT, { contributors: list }), refused('contributor_ineligible'), undefined,
      JSON.stringify(list));
  }
  // A live member of another project of the same kind is no participant here.
  const elsewhere = await project(d1, A);
  const H = rid('hank');
  states.addIdentity(d1, H, 'hank');
  await member(d1, A, elsewhere, H);
  await unchanged(d1, () => subjectS(d1, B, p, TEXT, { contributors: [H] }), refused('contributor_ineligible'));
  // The owner is a participant a member may name; a restriction in another kind is not counted.
  states.lift(d1, G, K.owned);
  states.restrict(d1, G, K.shared);
  const ok = await applied(subjectS(d1, C, p, TEXT, { contributors: [B, G].sort() }));
  assert.deepEqual(contributorsOf(d1, ok.version_id), [B, G].sort().map((r) => ({ rid: r, source: 'attributed' }))
    .concat([{ rid: C, source: 'creator' }]));
  // One spelling of each list: ascending, distinct research ids in a plain array; anything else is bad_request.
  const [x, y] = [B, G].sort();
  const sparse = [x];
  sparse[2] = y;
  const extra = Object.assign([x], { note: 'n' });
  const accessor = Object.defineProperty([], '0', { enumerable: true, get: () => x });
  class List extends Array {}
  for (const contributors of [[y, x], [x, x], ['r_short'], [C.toUpperCase()], sparse, extra, accessor, List.from([x]), x,
    { 0: x, length: 1 }, null, [[x]]]) {
    await unchanged(d1, () => subjectS(d1, C, p, TEXT, { contributors }), refused('bad_request'), 0, String(contributors));
  }
  // At most 20 besides the creator: 21 rows. 21 named is refused before anything is sent.
  const many = Array.from({ length: 21 }, (_, i) => rid(`member ${i}`)).sort();
  for (const [i, r] of many.entries()) states.addIdentity(d1, r, `member${i}`);
  for (const r of many) await member(d1, B, p, r);
  await unchanged(d1, () => subjectS(d1, B, p, TEXT, { contributors: many }), refused('contributor_limit'), 0);
  const twenty = await applied(subjectS(d1, B, p, TEXT, { contributors: many.slice(0, 20) }));
  assert.equal(count(d1, 'coord_version_contributors', `version_id = '${twenty.version_id}'`), 21);
  assert.equal(get(d1, 'SELECT contributors FROM coord_versions WHERE id = ?1', twenty.version_id).contributors, 21);
  // A domain that attributes nobody refuses any list before anything is sent (syn_open), and records the creator alone.
  const c = await project(d1, S, K.open);
  await member(d1, S, c, C, K.open);
  await member(d1, S, c, B, K.open);
  await unchanged(d1, () => subjectS(d1, C, c, TEXT, { kind: K.open, contributors: [B] }), refused('contributor_ineligible'), 0);
  const solo = await applied(subjectS(d1, C, c, TEXT, { kind: K.open }));
  assert.deepEqual(contributorsOf(d1, solo.version_id), [{ rid: C, source: 'creator' }]);
});

test('SV7 lineage: each version names its exact parent; a stale or competing request never becomes another successor', async () => {
  const { d1, p, o, v1 } = await setup();
  // Two requests built on version 1: the first applies; the second is state_changed and changes nothing.
  const v2 = (await applied(versionS(d1, B, p, o, v1, TEXT2))).version_id;
  await unchanged(d1, () => versionS(d1, C, p, o, v1, TEXT3), refused('state_changed'));
  // A competitor commits after the operation built its request and before its batch: the guard, in the transaction,
  // sees the new head.
  const before = tables(d1);
  const third = await versionS(d1, C, p, o, v2, TEXT3, { binding: late(d1, async () => {
    await applied(versionS(d1, B, p, o, v2, TEXT));
  }) });
  assert.deepEqual(third.external, refused('state_changed'));
  const v3 = head(d1, o).id;
  assert.deepEqual(changed(before, tables(d1)), SCIENCE.filter((t) => t !== 'coord_subjects')); // the competitor's alone
  assert.equal(get(d1, 'SELECT created_by FROM coord_versions WHERE id = ?1', v3).created_by, B);
  // With the guard's head check removed, the database's rules alone still refuse the second successor of v2: the
  // batch aborts, it reads as unknown, and nothing changes.
  const stale = (s) => s.replace(/AND \(NOT EXISTS \(SELECT 1 FROM coord_versions WHERE subject_id = \?\d+ AND n > q\.n\)\)/g,
    'AND (1)');
  await unchanged(d1, () => versionS(d1, C, p, o, v2, TEXT3, { binding: rewriting(d1, stale) }), UNKNOWN);
  // Same second: numbers, not times, order the versions; the head is derived, never stored.
  const at = rows(d1, 'SELECT n, parent, created_at FROM coord_versions WHERE subject_id = ?1 ORDER BY n', o);
  assert.deepEqual(at.map((r) => [r.n, r.created_at]), [[1, T0], [2, T0], [3, T0]]);
  assert.deepEqual(at.map((r) => r.parent), [null, v1, v2]);
  assert.deepEqual(head(d1, o), { id: v3, n: 3 });
  // Content is not record identity: version 4 repeats version 1's content (A, B, A), with its own id and number, and a
  // second subject with the same content is a second record.
  const v4 = await applied(versionS(d1, B, p, o, v3, TEXT, { contributors: [C] }));
  assert.equal(v4.digest, get(d1, 'SELECT digest FROM coord_versions WHERE id = ?1', v1).digest);
  assert.notEqual(v4.version_id, v1);
  const twin = await applied(subjectS(d1, B, p, TEXT, { contributors: [C] }));
  assert.equal(twin.digest, v4.digest);
  assert.notEqual(twin.subject_id, o);
  assert.equal(count(d1, 'coord_versions', `digest = '${sha(TEXT)}'`), 4); // versions 1, 3 and 4, and the twin's
});

test('SV8 a successor identical to its parent is no_change; a contributor-only correction is a new version', async () => {
  const { d1, p, o, v1 } = await setup(); // version 1: TEXT, by B, attributing C
  await member(d1, B, p, D);
  await unchanged(d1, () => versionS(d1, B, p, o, v1, TEXT, { contributors: [C] }), refused('no_change'));
  // Same content, but its contributors differ: a correction. Each applies as a new version with the parent's digest.
  const fixed = await applied(versionS(d1, B, p, o, v1, TEXT, { contributors: [C, D].sort() }));
  assert.equal(fixed.digest, sha(TEXT));
  const fewer = await applied(versionS(d1, B, p, o, fixed.version_id, TEXT, { contributors: [] }));
  const byOther = await applied(versionS(d1, C, p, o, fewer.version_id, TEXT, { contributors: [] }));
  await unchanged(d1, () => versionS(d1, C, p, o, byOther.version_id, TEXT), refused('no_change'));
  assert.deepEqual(rows(d1, 'SELECT n, contributors FROM coord_versions WHERE subject_id = ?1 ORDER BY n', o)
    .map((r) => [r.n, r.contributors]), [[1, 2], [2, 3], [3, 1], [4, 1]]);
  // no_change compares with the parent only: the same as an older version is allowed (version 5 repeats version 3).
  const v5 = await applied(versionS(d1, B, p, o, byOther.version_id, TEXT, { contributors: [C] }));
  // The same number of contributors, another identity attributed: a correction too (version 6 names D for C).
  await applied(versionS(d1, B, p, o, v5.version_id, TEXT, { contributors: [D] }));
  assert.deepEqual(contributorsOf(d1, head(d1, o).id), [{ rid: B, source: 'creator' }, { rid: D, source: 'attributed' }]
    .sort((x, y) => x.source.localeCompare(y.source)));
  // The same identities with creator and attributed exchanged are another attribution: a new version, which repeated
  // exactly is then no_change.
  const s2 = await applied(subjectS(d1, B, p, TEXT3, { contributors: [C] }));
  const swapped = await applied(versionS(d1, C, p, s2.subject_id, s2.version_id, TEXT3, { contributors: [B] }));
  assert.equal(swapped.digest, s2.digest);
  await unchanged(d1, () => versionS(d1, C, p, s2.subject_id, swapped.version_id, TEXT3, { contributors: [B] }),
    refused('no_change'));
});

test('SV9 replays: answered from the event under current authority, naming its own records; unknown outcomes', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  const mC = await member(d1, B, p, C);
  // A lost response: the identical request again is answered from the committed event, creating nothing.
  const n = nonce();
  assert.deepEqual((await subjectS(d1, B, p, TEXT, { contributors: [C], nonce: n, binding: losing(d1) })).external, UNKNOWN);
  const first = await subjectS(d1, B, p, TEXT, { contributors: [C], nonce: n });
  assert.equal(first.internal.outcome, 'replayed');
  assert.equal(count(d1, 'coord_subjects'), 1);
  const { subject_id: o, version_id: v1 } = first.external;
  assert.deepEqual(first.external, { ok: true, replay: true, kind: K.owned, project_id: p, subject_id: o, version_id: v1,
    digest: sha(TEXT) });
  // A version request whose response was lost, replayed after later versions moved the head: it names its own version
  // and moves nothing.
  const vn = nonce();
  await applied(versionS(d1, C, p, o, v1, TEXT2, { nonce: vn }));
  const v2 = head(d1, o).id;
  await applied(versionS(d1, B, p, o, v2, TEXT3));
  const before = tables(d1);
  const again = await versionS(d1, C, p, o, v1, TEXT2, { nonce: vn });
  assert.deepEqual(again.external, { ok: true, replay: true, kind: K.owned, project_id: p, subject_id: o, version_id: v2,
    digest: sha(TEXT2) });
  assert.equal(tables(d1).coord_events.length, before.coord_events.length);
  assert.deepEqual(tables(d1), before);
  // The same nonce with anything else: another content, contributor list, parent or project is request_reused.
  for (const over of [{ content: TEXT3 }, { contributors: [B] }, { parent: head(d1, o).id }]) {
    await unchanged(d1, async () => versionS(d1, C, p, o, v1, TEXT2, { nonce: vn, ...over }), refused('request_reused'),
      undefined, JSON.stringify(over).slice(0, 40));
  }
  await unchanged(d1, () => subjectS(d1, B, p, TEXT, { contributors: [], nonce: n }), refused('request_reused'));
  // A replay needs current authority: after C leaves, its committed request is not acknowledged (nor is it undone), and
  // the refusal does not tell whether it committed. The same after a restriction of the owner.
  await leave(d1, C, p, mC);
  await unchanged(d1, () => versionS(d1, C, p, o, v1, TEXT2, { nonce: vn }), refused('not_permitted'));
  states.restrict(d1, B, K.owned);
  await unchanged(d1, () => subjectS(d1, B, p, TEXT, { contributors: [C], nonce: n }), refused('identity_restricted'));
  states.lift(d1, B, K.owned);
  // Never sent: unknown, nothing changed; the identical request then applies once.
  const m = nonce();
  await unchanged(d1, () => subjectS(d1, B, p, TEXT2, { nonce: m, binding: unsent(d1) }), UNKNOWN);
  assert.equal((await subjectS(d1, B, p, TEXT2, { nonce: m })).internal.outcome, 'applied');
  assert.equal((await subjectS(d1, B, p, TEXT2, { nonce: m })).internal.outcome, 'replayed');
});

test('SV10 strict request fields: every other form is refused whole before anything is sent; no digest field', async () => {
  const { d1, p, o, v1 } = await setup();
  const base = { kind: K.owned, project_id: p, content: TEXT2, contributors: [], nonce: nonce() };
  const extras = { digest: sha(TEXT2), created_by: B, n: 2, author: 'owner', domain: K.open, verified: true, artifacts: [],
    expected_digest: sha(TEXT2) };
  for (const [op, valid] of [[createSubject, base], [createVersion, { ...base, subject_id: o, parent: v1 }]]) {
    const { forms, reads } = otherForms(valid, op === createSubject ? { ...extras, subject_id: o, parent: v1 } : extras);
    for (const [why, input] of forms) {
      await refusedWhole(d1, async () => op(d1, DOMAINS, await cred(B), input), `${op.name} ${why}`);
    }
    assert.equal(reads.n, 0);
    for (const over of [{ kind: 'Syn_owned' }, { project_id: 'p_1' }, { content: JSON.parse(TEXT2) }, { content: Buffer.from(TEXT2) },
      { content: null }, { content: 7 }, { contributors: 'none' }, { nonce: 'n' }, ...(op === createVersion
        ? [{ subject_id: v1 }, { parent: o }, { parent: null }] : [])]) {
      await refusedWhole(d1, async () => op(d1, DOMAINS, await cred(B), { ...valid, ...over }), `${op.name} ${JSON.stringify(over)}`);
    }
  }
});

test('SV11 a drawn id already taken is id_collision, definite, changing nothing', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  // A subject's first draw is its subject id, its second its version id; a version's first draw is its version id.
  const first = await withDraw(1, async () => applied(subjectS(d1, B, p, TEXT)));
  assert.equal(first.subject_id, `o_${'07'.repeat(16)}`);
  await unchanged(d1, () => withDraw(1, () => subjectS(d1, B, p, TEXT2)), refused('id_collision'));
  const second = await withDraw(2, async () => applied(subjectS(d1, B, p, TEXT2)));
  assert.equal(second.version_id, `v_${'07'.repeat(16)}`);
  await unchanged(d1, () => withDraw(2, () => subjectS(d1, B, p, TEXT3)), refused('id_collision'));
  await unchanged(d1, () => withDraw(1, () => versionS(d1, B, p, first.subject_id, first.version_id, TEXT3)),
    refused('id_collision'));
});

test('SV12 a failure at any statement, or a missing or excessive effect, aborts the whole change; nothing remains', async () => {
  const { d1, p, o, v1 } = await setup();
  await member(d1, B, p, D);
  await member(d1, B, p, E);
  // A failure before each statement of the batch (11 for a subject, 9 for a version): unknown, every table as it was;
  // the identical request then applies.
  for (const [label, run, size] of [
    ['subject', (n) => subjectS(d1, B, p, TEXT2, { contributors: [C], nonce: n }), 11],
    ['version', (n) => versionS(d1, B, p, o, head(d1, o).id, TEXT3, { contributors: [C, D].sort(), nonce: n }), 9]]) {
    for (let at = 1; at < size; at += 1) {
      const n = nonce();
      d1.control.between = (i) => { if (i === at) throw new Error('fail'); };
      try { await unchanged(d1, () => run(n), UNKNOWN, undefined, `${label} ${at}`); } finally { d1.control.between = null; }
    }
    assert.equal((await run(nonce())).internal.outcome, 'applied', label);
  }
  // Effects that do not write what they declare, rewritten in the SQL the operation sends: each aborts the batch.
  const v = head(d1, o).id;
  const cases = [
    ['one attributed contributor row missing', (s) => s.replace(/'attributed', ev\.id FROM json_each\((\?\d+)\) AS j,/,
      "'attributed', ev.id FROM json_each(json_remove($1, '$[0]')) AS j,")],
    ['the creator row twice', (s) => s.replace(/'creator', ev\.id FROM coord_events AS ev WHERE (ev\.key = \?\d+ AND ev\.attempt = \?\d+) UNION ALL/,
      "'creator', ev.id FROM coord_events AS ev WHERE $1 UNION ALL SELECT ev.version_id, ev.actor, 'creator', ev.id "
      + 'FROM coord_events AS ev WHERE $1 UNION ALL')],
    ['the creator again, as attributed', (s) => s.replace(/SELECT ev\.version_id, j\.value, 'attributed'/,
      "SELECT ev.version_id, ev.actor, 'attributed'")],
    ['an extra contributor row, eligible but not declared', (s) => s.replace(/'attributed', ev\.id FROM json_each\((\?\d+)\) AS j,/,
      `'attributed', ev.id FROM json_each(json_insert($1, '$[#]', '${E}')) AS j,`)],
    ['one contributor too many declared', (s) => s.replace(/ev\.digest, (\?\d+), (\?\d+), ev\.actor/, 'ev.digest, $1 + 1, $2, ev.actor')],
    ['no content', (s) => s.replace(/(INSERT INTO coord_version_content .* FROM coord_events AS ev WHERE .*)$/, '$1 AND 0')],
    ['another artifact count', (s) => s.replace(/ev\.digest, (\?\d+), (\?\d+), ev\.actor/, 'ev.digest, $1, $2 + 1, ev.actor')],
    ['another digest on the version', (s) => s.replace(/, ev\.digest, (\?\d+), (\?\d+), ev\.actor/, ", 'sha256:' || substr(ev.digest, 8, 63) || '0', $1, $2, ev.actor")],
  ];
  for (const [why, change] of cases) {
    await unchanged(d1, () => versionS(d1, B, p, o, v, doc({ case: why }), { contributors: [C, D].sort(),
      binding: rewriting(d1, change) }), UNKNOWN, undefined, why);
  }
  // The guard's own checks removed: the database's rules refuse a non-participant contributor and a non-participant
  // author on their own.
  const noCheck = (pattern) => (s) => s.replace(pattern, 'AND (1)');
  await unchanged(d1, () => versionS(d1, B, p, o, v, TEXT, { contributors: [A], binding: rewriting(d1,
    noCheck(/AND \(NOT EXISTS \(SELECT 1 FROM json_each\(\?\d+\) AS j WHERE j\.value IS .*?m\.ended_at IS NULL\)\)\)\)/)) }),
  UNKNOWN, undefined, 'contributor rule');
  await unchanged(d1, () => versionS(d1, A, p, o, v, TEXT, { binding: rewriting(d1,
    noCheck(/AND \(\(\(p\.owner IS \?\d+\) OR \(EXISTS \(SELECT 1 FROM coord_memberships WHERE .*?ended_at IS NULL\)\)\)\)/)) }),
  UNKNOWN, undefined, 'author rule');
  assert.equal(count(d1, 'coord_versions', `subject_id = '${o}'`), 2);
});

test('SV13 contributors are historical: departure, suspension, restriction or revocation changes nothing; no consent implied', async () => {
  const { d1, p, mC, o, v1 } = await setup(); // version 1 by B attributes C
  const record = () => [rows(d1, 'SELECT * FROM coord_versions WHERE id = ?1', v1), contributorsOf(d1, v1),
    rows(d1, 'SELECT * FROM coord_version_content WHERE version_id = ?1', v1)];
  const kept = JSON.stringify(record());
  // Naming C is B's claim: C made no event, gained no role, membership or code, and its records are as they were.
  assert.equal(count(d1, 'coord_events', `actor = '${C}' AND action IN ('subject_create', 'version_create')`), 0);
  assert.deepEqual(rows(d1, "SELECT name FROM pragma_table_info('coord_version_contributors')").map((r) => r.name),
    ['version_id', 'rid', 'source', 'create_event']); // no consent, approval, endorsement or verification field
  assert.equal(count(d1, 'coord_memberships', `rid = '${C}'`), 1);
  // A removed member's attribution stands as well.
  const mD = await member(d1, B, p, D);
  const vD = (await applied(subjectS(d1, B, p, TEXT3, { contributors: [D] }))).version_id;
  await remove(d1, B, p, D, mD);
  assert.deepEqual(contributorsOf(d1, vD), [{ rid: D, source: 'attributed' }, { rid: B, source: 'creator' }]);
  await leave(d1, C, p, mC);
  states.restrict(d1, C, K.owned);
  states.suspend(d1, C);
  states.reinstate(d1, C);
  states.revoke(d1, C);
  assert.equal(JSON.stringify(record()), kept);
  // A departed or revoked contributor is not attributed anew, but its earlier attribution stands.
  await unchanged(d1, () => versionS(d1, B, p, o, v1, TEXT2, { contributors: [C] }), refused('contributor_ineligible'));
  await applied(versionS(d1, B, p, o, v1, TEXT2));
  assert.deepEqual(contributorsOf(d1, v1), [{ rid: C, source: 'attributed' }, { rid: B, source: 'creator' }]
    .sort((x, y) => x.source.localeCompare(y.source) || x.rid.localeCompare(y.rid)));
  assert.equal(JSON.stringify(record()), kept);
});

test('SV14 historical participation: every standing 008E.3 needs is distinguishable, and identities are counted once', async () => {
  const d1 = await world();
  const p = await project(d1, B); // B owns P
  const mC = await member(d1, B, p, C);
  const mD = await member(d1, B, p, D);
  await member(d1, B, p, G);
  const { subject_id: o, version_id: v1 } = await applied(subjectS(d1, B, p, TEXT, { contributors: [C, G].sort() }));
  const v2 = (await applied(versionS(d1, C, p, o, v1, TEXT2, { contributors: [B] }))).version_id;
  await leave(d1, D, p, mD); // D: a former member who contributed nothing
  await appoint(d1, A, E, 'reviewer', K.owned); // E: kind-wide reviewer
  await appointP(d1, A, p, F, 'reviewer'); // F: project-scoped reviewer
  await appoint(d1, A, B, 'reviewer', K.owned); // B: owner, creator of v1, attributed on v2, and a kind reviewer
  await appointP(d1, A, p, B, 'reviewer'); // and a project reviewer too: two authority rows, one identity
  const set = (sql, ...v) => rows(d1, sql, ...v).map((r) => r.rid).sort();
  assert.deepEqual(set('SELECT owner AS rid FROM coord_projects WHERE id = ?1', p), [B]);
  assert.deepEqual(set('SELECT rid FROM coord_memberships WHERE project_id = ?1 AND ended_at IS NULL', p), [C, G].sort());
  assert.deepEqual(set('SELECT rid FROM coord_memberships WHERE project_id = ?1 AND ended_at IS NOT NULL', p), [D]);
  assert.deepEqual(set('SELECT created_by AS rid FROM coord_versions WHERE id = ?1', v2), [C]);
  assert.deepEqual(set("SELECT rid FROM coord_version_contributors WHERE version_id = ?1 AND source = 'attributed'", v2), [B]);
  // Contributors to earlier versions of the subject than v2, and to any version: by identity.
  assert.deepEqual(set('SELECT DISTINCT c.rid FROM coord_version_contributors AS c JOIN coord_versions AS v ON v.id = c.version_id '
    + 'WHERE v.subject_id = ?1 AND v.n < (SELECT n FROM coord_versions WHERE id = ?2)', o, v2), [B, C, G].sort());
  assert.equal(count(d1, 'coord_version_contributors AS c JOIN coord_versions AS v ON v.id = c.version_id',
    `v.subject_id = '${o}'`), 5); // five rows ...
  assert.equal(get(d1, 'SELECT count(DISTINCT c.rid) AS n FROM coord_version_contributors AS c JOIN coord_versions AS v '
    + 'ON v.id = c.version_id WHERE v.subject_id = ?1', o).n, 3); // ... three identities
  // Review authority, by source; B holds two rows and remains one researcher.
  const authority = rows(d1, "SELECT rid, source FROM coord_project_authority WHERE project_id = ?1 AND role = 'reviewer' "
    + 'ORDER BY rid, source', p);
  assert.deepEqual(authority, [{ rid: B, source: 'kind' }, { rid: B, source: 'project' }, { rid: E, source: 'kind' },
    { rid: F, source: 'project' }].sort((x, y) => x.rid.localeCompare(y.rid) || x.source.localeCompare(y.source)));
  assert.equal(get(d1, "SELECT count(DISTINCT rid) AS n FROM coord_project_authority WHERE project_id = ?1 AND role = 'reviewer'",
    p).n, 3);
  // Departure erases nothing: C leaves; its creation of v2 and attribution on v1 stand, and it is a former member now.
  await leave(d1, C, p, mC);
  assert.deepEqual(set('SELECT created_by AS rid FROM coord_versions WHERE id = ?1', v2), [C]);
  assert.ok(set("SELECT rid FROM coord_version_contributors WHERE version_id = ?1 AND source = 'attributed'", v1).includes(C));
  assert.deepEqual(set('SELECT rid FROM coord_memberships WHERE project_id = ?1 AND ended_at IS NOT NULL', p), [C, D].sort());
});

test('SV15 coord-subjects.js: its imports, the tables it writes, no update or delete, off every route', () => {
  const dir = new URL('../public/_worker.js/', import.meta.url);
  const source = (f) => readFileSync(new URL(f, dir), 'utf8');
  const text = source('coord-subjects.js');
  assert.deepEqual([...text.matchAll(/from\s+['"]\.\/([\w.-]+)['"]/g)].map((m) => m[1]).sort(), ['config.js',
    'coord-authority.js', 'coord-codes.js', 'coord-content.js', 'coord-domains.js', 'coord-effects.js', 'coord-fields.js',
    'coord-ids.js', 'coord-op.js', 'coord-sources.js', 'research-auth.js']); // 008F.3: the outbox of its snapshot
  // effects, and (final review) the live source those need
  assert.deepEqual([...new Set([...text.matchAll(/INSERT INTO (\w+)/g)].map((m) => m[1]))].sort(), ['coord_subjects',
    'coord_version_content', 'coord_version_contributors', 'coord_versions']);
  assert.doesNotMatch(text, /\b(UPDATE|DELETE|REPLACE|UPSERT)\b|ON CONFLICT|console\.|\bfetch\(|Date\.now|RELAY_KV|\bimport\(/);
  assert.ok(text.split('\n').length <= 300);
  const reached = new Set();
  for (const todo = ['index.js']; todo.length;) {
    const f = todo.pop();
    if (reached.has(f)) continue;
    reached.add(f);
    for (const m of source(f).matchAll(/\bfrom\s+['"]\.\/([\w.-]+\.js)['"]/g)) todo.push(m[1]);
  }
  assert.ok(reached.has('relay.js') && reached.has('coord.js'));
  for (const f of ['coord-subjects.js', 'coord-content.js']) assert.ok(!reached.has(f), f);
});

test('SV16 the stored content is exactly the validated text and its digest the relay\'s of it; nothing else commits', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  await sourced(d1, p); // 008F.3 final review: artifact-bearing versions need a live source
  const art = { name: 'raw.csv', locator: `drive:file/1${'x'.repeat(19)}`, bytes_sha256: 'ab'.repeat(32), bytes: 7, media_type: 'text/csv' };
  const tail = 'é中\u{1F600}';
  const base = Buffer.byteLength(doc({ artifacts: [art], pad: tail }));
  const full = doc({ artifacts: [art], pad: `${'x'.repeat(16384 - base)}${tail}` }); // exactly 16,384 bytes, multibyte
  assert.equal(Buffer.byteLength(full), 16384);
  let o = null;
  let parent = null;
  for (const text of [TEXT, doc({ artifacts: [art], note: tail }), full]) {
    const out = await applied(parent ? versionS(d1, B, p, o, parent, text) : subjectS(d1, B, p, text));
    [o, parent] = [out.subject_id, out.version_id];
    const body = get(d1, 'SELECT body FROM coord_version_content WHERE version_id = ?1', out.version_id).body;
    assert.ok(Buffer.from(body, 'utf8').equals(Buffer.from(text, 'utf8')), 'byte for byte the validated text');
    assert.equal(await canonSha256(strictLoads(body)), out.digest); // canon-v1 recomputed from the stored body
    assert.equal(sha(body), out.digest); // Node's own SHA-256 of the stored bytes
    const row = get(d1, 'SELECT v.digest AS v, e.digest AS e FROM coord_versions AS v JOIN coord_events AS e '
      + 'ON e.id = v.create_event WHERE v.id = ?1', out.version_id);
    assert.deepEqual(row, { v: out.digest, e: out.digest }); // the version and its creating event
  }
  // Defective content effects, rewritten in the SQL sent: another valid body of the same length and artifact count,
  // another body, the parent's body, the content twice, for the parent version, with the parent's event, or none. Each
  // aborts before commit (the exact-body post-condition, or 0007's rules), and every table stays as it was.
  const CONTENT = /(INSERT INTO coord_version_content \(version_id, body, create_event\) SELECT )ev\.version_id, (\?\d+), ev\.id( FROM coord_events AS ev WHERE .*)$/;
  const effect = (to) => (sql) => sql.replace(CONTENT, to);
  const v = head(d1, o).id;
  const cases = [
    ['the same length and artifact count', effect("$1ev.version_id, replace($2, 'synthetic', 'SYNTHETIC'), ev.id$3")],
    ['another valid body', effect("$1ev.version_id, json_set($2, '$.extra', 1), ev.id$3")],
    ['the parent\'s body', effect(`$1ev.version_id, coalesce((SELECT body FROM coord_version_content WHERE version_id = '${v}'), $2), ev.id$3`)],
    ['the content twice', effect('$1ev.version_id, $2, ev.id$3 UNION ALL SELECT ev.version_id, $2, ev.id$3')],
    ['for the parent version', effect(`$1coalesce('${v}', ev.version_id), $2, ev.id$3`)],
    ['with the parent\'s event', effect(`$1ev.version_id, $2, (SELECT create_event FROM coord_versions WHERE id = '${v}')$3`)],
    ['none', effect('$1ev.version_id, $2, ev.id$3 AND 0')],
  ];
  for (const [why, change] of cases) {
    await unchanged(d1, () => versionS(d1, B, p, o, v, TEXT2, { binding: rewriting(d1, change) }), UNKNOWN, undefined, why);
  }
  await unchanged(d1, () => subjectS(d1, B, p, TEXT2, { binding: rewriting(d1, cases[0][1]) }), UNKNOWN, undefined, 'subject');
  assert.deepEqual(head(d1, o), { id: v, n: 3 });
});

test('SV17 the contributor set is exactly the intended one, never another of the same size, and sealed at commit', async () => {
  const { d1, p, o, v1 } = await setup(); // version 1 by B attributing C
  await member(d1, B, p, D);
  await member(d1, B, p, E);
  const list = [C, D].sort();
  // Defective contributor effects that keep the count: an intended identity replaced by another eligible participant
  // (only the exact-set post-condition refuses it), and the creator's row given to another participant.
  const swapAttributed = (sql) => sql.replace(/SELECT ev\.version_id, j\.value, 'attributed'/,
    `SELECT ev.version_id, CASE WHEN j.value = '${C}' THEN '${E}' ELSE j.value END, 'attributed'`);
  const swapCreator = (sql) => sql.replace(/SELECT ev\.version_id, ev\.actor, 'creator'/, `SELECT ev.version_id, '${E}', 'creator'`);
  for (const [why, change] of [['an intended identity replaced', swapAttributed], ['another creator row', swapCreator]]) {
    await unchanged(d1, () => versionS(d1, B, p, o, v1, TEXT2, { contributors: list, binding: rewriting(d1, change) }), UNKNOWN,
      undefined, why);
  }
  // Committed: the creator once, as creator; each intended identity once, as attributed; nobody else; the count equal.
  const v2 = (await applied(versionS(d1, B, p, o, v1, TEXT2, { contributors: list }))).version_id;
  assert.deepEqual(contributorsOf(d1, v2), [...list.map((rid) => ({ rid, source: 'attributed' })), { rid: B, source: 'creator' }]);
  assert.equal(get(d1, 'SELECT contributors FROM coord_versions WHERE id = ?1', v2).contributors, 3);
  // Sealed: the version's own historical creating event adds no one later, in any insertion form, and nothing is
  // replaced, updated or deleted.
  const ev = get(d1, 'SELECT create_event FROM coord_versions WHERE id = ?1', v2).create_event;
  const raw = (verb, rid, tail = '') => d1.raw.prepare(`${verb} INTO coord_version_contributors (version_id, rid, source, `
    + `create_event) VALUES (?1, ?2, 'attributed', ?3)${tail}`).run(v2, rid, ev);
  const before = d1.dump();
  for (const verb of ['INSERT', 'INSERT OR REPLACE', 'REPLACE', 'INSERT OR IGNORE']) {
    assert.throws(() => raw(verb, E), /coord_version_contributors/, verb);
    assert.throws(() => raw(verb, C), /coord_version_contributors/, `${verb} a present identity`);
  }
  assert.throws(() => raw('INSERT', C, ` ON CONFLICT DO UPDATE SET rid = '${E}'`), /coord_version_contributors/, 'upsert');
  assert.throws(() => d1.raw.exec(`UPDATE coord_version_contributors SET rid = '${E}' WHERE version_id = '${v2}'`), /never changed/);
  assert.throws(() => d1.raw.exec(`DELETE FROM coord_version_contributors WHERE version_id = '${v2}'`), /never deleted/);
  assert.equal(d1.dump(), before);
  // Labelled step: the set is sealed by 0007's declared-count rule. With that one rule dropped in a savepoint (rolled
  // back), the historical event would admit an eligible participant, so no other rule stands in for it.
  d1.raw.exec('SAVEPOINT labelled');
  try {
    d1.raw.exec('DROP TRIGGER coord_version_contributors_complete');
    raw('INSERT', E);
    assert.equal(count(d1, 'coord_version_contributors', `version_id = '${v2}'`), 4);
  } finally { d1.raw.exec('ROLLBACK TO labelled; RELEASE labelled'); }
  assert.equal(d1.dump(), before);
});
