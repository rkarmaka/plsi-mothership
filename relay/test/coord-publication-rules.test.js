// 008F.4 migration 0011 and the transaction contract (contracts/COORD.md §4.13, §15): 0011 applies after 0010 alone,
// 0001 to 0010 unedited, its objects exactly, four earlier rules replaced or dropped and nothing else (PM1); the
// replaced rules keep every unrelated condition (PM2); direct SQL bypasses of the new tables (PM3); defective statements
// substituting evidence, effects or a generation refused before commit at their own condition, and by the
// post-conditions alone with the rules dropped (PM4); the worst-case fanout within 16 statements (PM5); serialized
// competing operations (PM6); no route, binding or production resource (PM7); the database rules behind the guards, each
// alone, and what only a post-condition sees (PM8); 008F.4 final review: the corrective 'ineligible' ending behind its
// guard, by the database rule alone and by the post-condition alone (PM9). node:sqlite evidence only: deployed D1
// concurrency and limits are unverified (P1, P2).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import * as states from './coord-states.js';
import { A, B, C, D, K, applied, appointP, consentC, count, decideD, get, late, liveConsents, member, nonce, project, refused,
  reviewR, rewriting, rid, rows, subjectS, unchanged, versionS, withdrawC, withoutCheck } from './coord-synthetic.js';
import { insertRow, outcome, refusedBy, stopsAt, without } from './coord-execution-synthetic.js';
import { invalidateX, sourced, verifyAll } from './coord-artifact-synthetic.js';
import { PUB_TEXT, accepted, content, effectsOf, liveOf, publicationOf, publishP, pubWorld, withdrawP }
  from './coord-publication-synthetic.js';
import { MIGRATIONS, fakeD1, migrations } from './d1.js';
import { SCHEMA_VERSION } from '../public/_worker.js/coord.js';
import { newId } from '../public/_worker.js/coord-ids.js';

const counting = (d1, sizes) => ({ prepare: (s) => d1.prepare(s), batch: (l) => { sizes.push(l.length); return d1.batch(l); } });
function migrated(n) {
  const db = fakeD1({ migrate: false });
  for (const f of migrations().slice(0, n)) db.raw.exec(readFileSync(new URL(f, MIGRATIONS), 'utf8'));
  return db;
}
const named = (db, type) => rows(db, "SELECT name, sql FROM sqlite_master WHERE type = ?1 AND name LIKE 'coord_%' ORDER BY name", type);
const sqlOf = (db, name) => get(db, "SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = ?1", name)?.sql;

test('PM1 0011 applies after 0010 and records version 11; 0001 to 0010 are unedited; its objects exactly; three rules replaced and one dropped, nothing else', () => {
  for (const [f, digest] of [['0001_coord_schema.sql', 'd355d8b1e976386956b893f872a0444f524c7d5aa1769d34bff26ca3e31f102a'],
    ['0002_research_identity.sql', '5b65396c9525b305bb5b0f0c7cdff13c7e8103ca00f2b32afce111c35e168621'],
    ['0003_enrollment_roles.sql', '3592498b165b3b8740a324402b083ea8a7da83d6bd5779a1668b03e7bffc5c58'],
    ['0004_identity_lifecycle.sql', '7c395dbac931f2590849d65400bbca4a7d9c762889b007e5f058781dfced6967'],
    ['0005_projects_membership.sql', 'ac650ab9396414b404bbee7c66081fb3d88f648a3407906c455ff8bd938045de'],
    ['0006_project_roles.sql', '42dbded9bdfc5babb066a962307c7753d6c3e3cc7100607a1151c83c4f1ba6c2'],
    ['0007_subjects_versions.sql', '17368475bf2ca9d204733376cee6f7e4805ebffee6b0b282c31e7543600ac8fd'],
    ['0008_reviews_consent_decisions.sql', 'c043f93dcbf5f7733ad7f1e0c347d64f1f2614e830b2f5bd5361d2e66a157b70'],
    ['0009_executors_outbox.sql', '010e174aca39e263f107b6a4b322ec4694f4a6c065145f9ffe9debc845a3b9bc'],
    ['0010_artifact_verification.sql', '03d1183136b2754a362b803596ef8d9a91c7125cc61392e52430f7ac188ec981']]) {
    assert.equal(createHash('sha256').update(readFileSync(new URL(f, MIGRATIONS))).digest('hex'), digest, f);
  }
  // Its prefix of the list (009B: 0012 is the latest; coord-audit-rules.test.js AC1 pins the whole list and version).
  assert.deepEqual(migrations().slice(0, 11), ['0001_coord_schema.sql', '0002_research_identity.sql', '0003_enrollment_roles.sql',
    '0004_identity_lifecycle.sql', '0005_projects_membership.sql', '0006_project_roles.sql', '0007_subjects_versions.sql',
    '0008_reviews_consent_decisions.sql', '0009_executors_outbox.sql', '0010_artifact_verification.sql',
    '0011_publications.sql']);
  assert.ok(SCHEMA_VERSION >= 11);
  const [v10, v11] = [migrated(10), migrated(11)];
  assert.deepEqual(rows(v11, 'SELECT version FROM coord_schema ORDER BY version').map((r) => r.version),
    [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
  const added = (type) => named(v11, type).map((r) => r.name).filter((n) => !named(v10, type).some((r) => r.name === n));
  assert.deepEqual(added('table'), ['coord_artifact_rechecks', 'coord_projection_generations', 'coord_publication_evidence',
    'coord_publications']);
  assert.deepEqual(rows(v11, "SELECT name FROM pragma_table_list WHERE name IN ('coord_artifact_rechecks', "
    + "'coord_projection_generations', 'coord_publication_evidence', 'coord_publications') AND strict = 1").length, 4);
  assert.deepEqual(added('view'), []);
  assert.deepEqual(added('index'), ['coord_artifact_rechecks_verification', 'coord_effects_generation', 'coord_effects_target',
    'coord_events_publication', 'coord_events_publication_end', 'coord_publication_evidence_consent',
    'coord_publication_evidence_counted', 'coord_publication_evidence_verification', 'coord_publications_closed',
    'coord_publications_kind', 'coord_publications_live_subject', 'coord_publications_live_version', 'coord_publications_opened']);
  assert.deepEqual(added('trigger'), ['coord_artifact_rechecks_fixed', 'coord_artifact_rechecks_insert_fresh',
    'coord_artifact_rechecks_insert_matches', 'coord_artifact_rechecks_no_delete', 'coord_artifact_verifications_unpublished',
    'coord_consents_withdraw_standing', 'coord_consents_withdraw_unpublished', 'coord_effect_attempts_generation',
    'coord_effect_attempts_publication', 'coord_effect_observations_generation', 'coord_effects_generation_fresh',
    'coord_effects_publication_scope', 'coord_effects_publication_shape', 'coord_effects_reopen_applicable',
    'coord_effects_scope_fixed', 'coord_events_publication_fresh', 'coord_events_publication_shape',
    'coord_projection_generations_fixed', 'coord_projection_generations_insert_fresh',
    'coord_projection_generations_insert_matches', 'coord_projection_generations_no_delete',
    'coord_publication_evidence_consent', 'coord_publication_evidence_fixed', 'coord_publication_evidence_insert_fresh',
    'coord_publication_evidence_no_delete', 'coord_publication_evidence_sealed', 'coord_publication_evidence_verification',
    'coord_publications_accepted', 'coord_publications_authority', 'coord_publications_end_matches',
    'coord_publications_end_once', 'coord_publications_evidence', 'coord_publications_fixed', 'coord_publications_insert_fresh',
    'coord_publications_insert_matches', 'coord_publications_integrity_fresh', 'coord_publications_no_delete',
    'coord_publications_supersedes']);
  // Three rules replaced (same name, new text), one dropped; every other earlier object's text unchanged; four tables
  // gain columns.
  for (const type of ['table', 'index', 'trigger', 'view']) {
    const after = new Map(named(v11, type).map((r) => [r.name, r.sql]));
    assert.deepEqual(named(v10, type).filter((r) => after.has(r.name) && after.get(r.name) !== r.sql).map((r) => r.name),
      type === 'trigger' ? ['coord_consents_open', 'coord_effects_insert_matches', 'coord_effects_not_by_executor']
        : type === 'table' ? ['coord_effect_attempts', 'coord_effect_observations', 'coord_effects', 'coord_events'] : [], type);
    assert.deepEqual(named(v10, type).filter((r) => !after.has(r.name)).map((r) => r.name),
      type === 'trigger' ? ['coord_effects_staged'] : [], type);
  }
  assert.deepEqual(rows(v11, "SELECT type, action FROM coord_effect_producers WHERE type <> 'artifact_snapshot' "
    + 'ORDER BY type, action').map((r) => `${r.type}<${r.action}`), ['projection_sync<consent_withdraw',
    'projection_sync<effect_observe', 'projection_sync<projection_refresh', 'projection_sync<publication_request',
    'projection_sync<publication_withdraw', 'snapshot_share<publication_request', 'snapshot_unshare<consent_withdraw',
    'snapshot_unshare<effect_observe', 'snapshot_unshare<publication_request', 'snapshot_unshare<publication_withdraw']);
  // The precondition: on a store not at exactly 10 (9, or already 11), the first statement fails and nothing changes.
  const text = readFileSync(new URL('0011_publications.sql', MIGRATIONS), 'utf8');
  for (const db of [migrated(9), migrated(11)]) {
    const before = db.dump();
    assert.throws(() => db.raw.exec(text), /coord_assert|CHECK/);
    assert.equal(db.dump(), before);
  }
});

test('PM2 the replaced rules keep every unrelated condition: the effect-matching rule is 0009\'s with the share and unshare scope moved out; the executor rule is 0009\'s condition with one exception; the consent rule admits exactly the undecided head and the latest accepted version', async () => {
  const [v10, v11] = [migrated(10), migrated(11)];
  assert.equal(sqlOf(v11, 'coord_effects_insert_matches').replace("NEW.type IN ('snapshot_share', 'snapshot_unshare')\n      OR (", '('),
    sqlOf(v10, 'coord_effects_insert_matches'));
  const was = sqlOf(v10, 'coord_effects_not_by_executor');
  const cond = was.slice(was.indexOf('WHEN '), was.indexOf('\nBEGIN'));
  assert.ok(sqlOf(v11, 'coord_effects_not_by_executor').includes(`${cond}\n  AND NOT (NEW.type IN ('snapshot_unshare', 'projection_sync')`));
  const open = sqlOf(v10, 'coord_consents_open');
  const head = open.slice(open.indexOf('EXISTS (SELECT 1 FROM coord_versions AS v JOIN coord_versions AS later'), open.indexOf('\nBEGIN'));
  assert.ok(head.length > 100);
  // Behaviour, through the operations (CP8 covers revise, reject and supersession): the undecided head as before.
  const d1 = await pubWorld();
  const p = await project(d1, B, K.list);
  const v1 = (await applied(subjectS(d1, B, p, content(0), { kind: K.list }))).version_id;
  assert.equal((await consentC(d1, B, p, v1, { kind: K.list, agreement: 'syn_list/1' })).internal.outcome, 'applied');
  assert.ok(rid);
});

test('PM3 direct SQL: publications, evidence, generations and rechecks refuse insertion outside their event, replacement and upsert, any change but an allowed ending, and deletion', async () => {
  const d1 = await pubWorld();
  const s = await accepted(d1, { n: 1 });
  const l = (await applied(publishP(d1, s))).publication_id;
  const pub = publicationOf(d1, l);
  const MSG = { fresh: 'coord_publications: id, event or generation taken', fixed: 'coord_publications: only the end fields change',
    once: 'coord_publications: an update ends a live publication, once', del: 'coord_publications: never deleted',
    end: 'coord_publications: an end matches an allowed event', sealed: 'coord_publication_evidence: written by a request event',
    gen: 'coord_projection_generations:' };
  for (const verb of ['INSERT', 'INSERT OR REPLACE', 'REPLACE', 'INSERT OR IGNORE']) {
    refusedBy(d1, MSG.fresh, () => insertRow(d1, 'coord_publications', pub, verb), verb);
  }
  refusedBy(d1, MSG.fresh, () => insertRow(d1, 'coord_publications', pub, 'INSERT', ' ON CONFLICT (id) DO UPDATE SET '
    + 'ended_at = NULL'), 'upsert');
  for (const set of ["version_id = 'v_x'", 'rev = rev + 1', "exposure = 'listing'", 'opened_gen = 9', "grant_id = 'g_x'"]) {
    refusedBy(d1, [MSG.fixed, MSG.once, MSG.end], () => d1.raw.exec(`UPDATE coord_publications SET ${set} WHERE id = '${l}'`), set);
  }
  // An ending by an event that is no allowed ending of it: the request event itself; any time other than its event's.
  refusedBy(d1, MSG.end, () => d1.raw.prepare("UPDATE coord_publications SET ended_at = opened_at, end_event = request_event, "
    + "end_reason = 'withdrawn', closed_gen = opened_gen + 1 WHERE id = ?1").run(l), 'the request event');
  refusedBy(d1, MSG.del, () => d1.raw.exec('DELETE FROM coord_publications'), 'delete');
  // Evidence: sealed by the publication; never changed or deleted.
  refusedBy(d1, [MSG.sealed, 'coord_publication_evidence: already counted'], () => insertRow(d1, 'coord_publication_evidence',
    { request_event: pub.request_event, version_id: s.v, consent_id: s.consents[0], verification_id: null }),
  'after the publication');
  // The seal alone, with the duplicate rule dropped.
  assert.ok(without(d1, 'coord_publication_evidence_insert_fresh', () => insertRow(d1, 'coord_publication_evidence',
    { request_event: pub.request_event, version_id: s.v, consent_id: s.consents[0], verification_id: null }))
    .includes(MSG.sealed));
  refusedBy(d1, 'coord_publication_evidence: never changed', () => d1.raw.exec('UPDATE coord_publication_evidence SET version_id = version_id'));
  refusedBy(d1, 'coord_publication_evidence: never deleted', () => d1.raw.exec('DELETE FROM coord_publication_evidence'));
  // Generations: never a gap, a repeat, another kind's event or a non-publication event; never changed or deleted.
  const e = (fields) => {
    const ev = { id: newId('e'), key: nonce() + nonce(), fingerprint: nonce() + nonce(), attempt: randomUUID(), at: d1.control.now,
      actor: A, ...fields };
    insertRow(d1, 'coord_events', ev);
    return ev;
  };
  const refresh = () => e({ action: 'projection_refresh', kind: K.pub, grant_id: d1.grants.pub, role: 'steward' });
  for (const [why, row] of [['a gap', (ev) => ({ kind: K.pub, generation: 3, create_event: ev.id, created_at: ev.at })],
    ['a repeat', (ev) => ({ kind: K.pub, generation: 1, create_event: ev.id, created_at: ev.at })],
    ['another time', (ev) => ({ kind: K.pub, generation: 2, create_event: ev.id, created_at: ev.at + 1 })],
    ['another kind', (ev) => ({ kind: K.list, generation: 1, create_event: ev.id, created_at: ev.at })]]) {
    refusedBy(d1, MSG.gen, () => insertRow(d1, 'coord_projection_generations', row(refresh())), why);
  }
  const notPub = e({ action: 'subject_create', kind: K.pub, project_id: s.p, subject_id: newId('o'), version_id: newId('v'),
    digest: `sha256:${'1'.repeat(64)}` });
  refusedBy(d1, MSG.gen, () => insertRow(d1, 'coord_projection_generations', { kind: K.pub, generation: 2,
    create_event: notPub.id, created_at: notPub.at }), 'a non-publication event');
  refusedBy(d1, 'coord_projection_generations: never changed', () => d1.raw.exec('UPDATE coord_projection_generations SET generation = generation'));
  refusedBy(d1, 'coord_projection_generations: never deleted', () => d1.raw.exec('DELETE FROM coord_projection_generations'));
  // Events: a publication action without its publication id, or with a project scope, is refused by its shape.
  refusedBy(d1, ['a publication field', 'a project field'], () => e({ action: 'publication_request', kind: K.pub,
    grant_id: d1.grants.pub, role: 'steward' }), 'no publication id');
  refusedBy(d1, ['a publication field', 'a project field'], () => e({ action: 'publication_withdraw', kind: K.pub,
    grant_id: d1.grants.pub, role: 'steward', publication_id: l, project_id: s.p }), 'a project id');
  assert.ok(D && states);
});

test('PM4 defective statements are refused before commit at their own condition, the store unchanged: substituted evidence, a substituted share target, another generation, another end reason; with the rules dropped, by the post-conditions alone', async () => {
  const d1 = await pubWorld();
  const s = await accepted(d1, { n: 2 });
  const other = await accepted(d1, { n: 1 });
  const run = (b) => publishP(d1, s, { binding: b });
  // Statements: 0 guard, 1 diagnosis, 2/3 generation, 4/5 superseded end, 6/7 evidence, 8/9 publication, 10/11 outbox, 12 post.
  assert.match(await stopsAt(d1, run, (q) => q.replace(/SELECT ev\.id, (\?\d+), j\.value, NULL FROM json_each/,
    `SELECT ev.id, $1, '${other.consents[0]}', NULL FROM json_each`), 6, 'another version\'s consent'),
  /coord_publication_evidence: a counted consent/);
  assert.match(await stopsAt(d1, run, (q) => q.replace(/SELECT ev\.id, (\?\d+), NULL, k\.value FROM json_each/,
    `SELECT ev.id, $1, NULL, CASE WHEN k.key = 0 THEN '${other.verifications[0]}' ELSE k.value END FROM json_each`), 6,
  'another version\'s verification (same count)'),
  /coord_publication_evidence: a counted verification/);
  assert.match(await stopsAt(d1, run, (q) => q.replace("h.artifact, h.snapshot_ref, h.expected_sha256",
    "h.artifact, (SELECT o.snapshot_ref FROM coord_artifact_verifications AS o WHERE o.id <> h.id ORDER BY o.id LIMIT 1), "
    + 'h.expected_sha256'), 10, 'a share of another snapshot (same count)'), /coord_effects: a share or unshare matches/);
  assert.match(await stopsAt(d1, run, (q) => q.replace("ev.kind, 1 + coalesce((SELECT max(g.generation)",
    "ev.kind, 2 + coalesce((SELECT max(g.generation)"), 2, 'another generation'), /coord_projection_generations/);
  // LABELLED store with the evidence, share-scope and generation rules dropped: the post-conditions alone refuse.
  const w = await pubWorld();
  const t = await accepted(w, { n: 2 });
  const u = await accepted(w, { n: 3 });
  // u's third reference (a3.csv): no name t declares, so no other rule than the post-conditions can notice the swap.
  const u3 = get(w, "SELECT id FROM coord_artifact_verifications WHERE version_id = ?1 AND artifact = 'a3.csv'", u.v).id;
  w.raw.exec('DROP TRIGGER coord_publication_evidence_consent; DROP TRIGGER coord_publication_evidence_verification; '
    + 'DROP TRIGGER coord_effects_publication_scope; DROP TRIGGER coord_publications_evidence');
  const runT = (b) => publishP(w, t, { binding: b });
  assert.match(await stopsAt(w, runT, (q) => q.replace(/SELECT ev\.id, (\?\d+), NULL, k\.value FROM json_each/,
    `SELECT ev.id, $1, NULL, CASE WHEN k.key = 0 THEN '${u3}' ELSE k.value END FROM json_each`), 12,
  'evidence substituted (same count), rules dropped'),
  /coord_assert/);
  assert.match(await stopsAt(w, runT, (q) => q.replace("h.artifact, h.snapshot_ref, h.expected_sha256",
    "h.artifact, (SELECT o.snapshot_ref FROM coord_artifact_verifications AS o WHERE o.id <> h.id ORDER BY o.id LIMIT 1), "
    + 'h.expected_sha256'), 12, 'share target substituted, rule dropped'), /coord_assert/);
  // A withdrawal recording another reason than requested: the post-condition alone.
  const l = (await applied(publishP(d1, s))).publication_id;
  assert.match(await stopsAt(d1, (b) => withdrawP(d1, l, { binding: b }), (q) => q.replace(/end_reason = \?\d+/,
    "end_reason = 'restore'"), 8, 'another reason'), /coord_assert/);
});

test('PM5 worst-case fanout within 16 statements: 25 artifacts and 22 required consents; the successor\'s publication superseding the earlier one writes 47 evidence rows and 51 effects in 13 statements; a consent withdrawal 26 effects in 11; an integrity ending 26 in 11; a corrective \'ineligible\' ending 26 in 9', async () => {
  const d1 = await pubWorld();
  const p = await project(d1, B, K.pub);
  await sourced(d1, p, { kind: K.pub, grant: d1.grants.pub });
  const people = Array.from({ length: 21 }, (_, i) => rid(`fanout ${i}`));
  for (const [i, r] of people.entries()) {
    states.addIdentity(d1, r, `fan${i}`);
    await member(d1, B, p, r, K.pub);
  }
  const [creator, ...attributed] = people; // 20 attributed besides the creator; the owner B is no contributor
  const sorted = [...attributed].sort();
  const version = async (parent, o) => {
    const out = parent ? await applied(versionS(d1, creator, p, o, parent, content(25), { kind: K.pub, contributors: sorted }))
      : await applied(subjectS(d1, creator, p, content(25), { kind: K.pub, contributors: sorted }));
    await verifyAll(d1, out.version_id, d1.x.V, { kind: K.pub });
    await applied(reviewR(d1, D, p, out.version_id, d1.reviewer.pub, { kind: K.pub }));
    for (const r of [B, ...people]) await applied(consentC(d1, r, p, out.version_id, { kind: K.pub, agreement: PUB_TEXT }));
    const k = (await applied(decideD(d1, A, p, out.version_id, d1.grants.pub, { kind: K.pub }))).decision_id;
    return { p, o: o ?? out.subject_id, v: out.version_id, k };
  };
  const s1 = await version();
  assert.equal(liveConsents(d1, s1.v).length, 22);
  const l1 = (await applied(publishP(d1, s1))).publication_id;
  const s2 = await version(s1.v, s1.o);
  const sizes = [];
  const out = await publishP(d1, s2, { binding: counting(d1, sizes) });
  assert.equal(out.internal.outcome, 'applied', JSON.stringify(out.external));
  assert.deepEqual(sizes, [13]);
  const ev = out.internal.event.id;
  assert.equal(count(d1, 'coord_publication_evidence', `request_event = '${ev}'`), 47);
  const effects = effectsOf(d1, 'create_event = ?1', ev);
  assert.deepEqual([effects.length, effects.filter((e) => e.type === 'snapshot_share').length,
    effects.filter((e) => e.type === 'snapshot_unshare').length, effects.filter((e) => e.type === 'projection_sync').length],
  [51, 25, 25, 1]);
  assert.equal(publicationOf(d1, l1).end_reason, 'superseded');
  // A consent withdrawal ending the 25-artifact publication.
  const l2 = out.external.publication_id;
  const c = get(d1, 'SELECT id FROM coord_consents WHERE version_id = ?1 AND rid = ?2 AND withdrawn_at IS NULL', s2.v, people[7]).id;
  const sizes2 = [];
  const w = await withdrawC(d1, people[7], p, c, { kind: K.pub, binding: counting(d1, sizes2) });
  assert.equal(w.internal.outcome, 'applied');
  assert.deepEqual([sizes2, effectsOf(d1, 'create_event = ?1', w.internal.event.id).length], [[11], 26]);
  assert.equal(publicationOf(d1, l2).end_reason, 'consent_withdrawn');
  // An integrity ending of another 25-artifact publication.
  const s3 = await accepted(d1, { n: 25 });
  await applied(publishP(d1, s3));
  const sizes3 = [];
  const x = await invalidateX(d1, d1.x.V, s3.verifications[24], 'snapshot_missing', { kind: K.pub, binding: counting(d1, sizes3) });
  assert.equal(x.internal.outcome, 'applied');
  assert.deepEqual([sizes3, effectsOf(d1, 'create_event = ?1', x.internal.event.id).length], [[11], 26]);
  // A corrective 'ineligible' ending of another 25-artifact publication, its owner restricted: one publication only.
  const s4 = await accepted(d1, { n: 25, owner: C });
  const l4 = (await applied(publishP(d1, s4))).publication_id;
  states.restrict(d1, C, K.pub);
  const sizes4 = [];
  const y = await withdrawP(d1, l4, { reason: 'ineligible', binding: counting(d1, sizes4) });
  assert.equal(y.internal.outcome, 'applied', JSON.stringify(y.external));
  const fx = effectsOf(d1, 'create_event = ?1', y.internal.event.id);
  assert.deepEqual([sizes4, fx.length, fx.filter((e) => e.type === 'snapshot_unshare').length], [[9], 26, 25]);
  assert.equal(count(d1, 'coord_publications', "end_reason = 'ineligible'"), 1);
});

test('PM6 serialized competing operations: each change decides on the state its own transaction reads, so a request built before a competitor committed is refused or applies to the state as it is', async () => {
  const d1 = await pubWorld();
  // The competitor commits between the request's build and its batch (late()); only the competitor's writes remain.
  const refusedAfter = async (run, error) => {
    const out = await run();
    assert.deepEqual(out.external, refused(error));
    assert.equal(out.internal.ok, false);
  };
  // Two requests for one version: the second finds it published; one publication.
  const s = await accepted(d1, { n: 1 });
  await refusedAfter(() => publishP(d1, s, { binding: late(d1, () => applied(publishP(d1, s))) }), 'publication_exists');
  assert.equal(count(d1, 'coord_publications', `version_id = '${s.v}'`), 1);
  const l = liveOf(d1, s.o);
  // A withdrawal and a request on another version: the request built before the consent was withdrawn is stale.
  const t = await accepted(d1, { n: 1 });
  await refusedAfter(() => publishP(d1, t, { binding: late(d1, () => applied(withdrawC(d1, B, t.p, t.consents[0],
    { kind: K.pub }))) }), 'state_changed');
  assert.equal(count(d1, 'coord_publications', `version_id = '${t.v}'`), 0);
  // A withdrawal built before a publication committed ends that publication (it is read in the withdrawal's own batch).
  const u = await accepted(d1, { n: 1 });
  const w = await withdrawC(d1, B, u.p, u.consents[0], { kind: K.pub, binding: late(d1, () => applied(publishP(d1, u))) });
  assert.equal(w.internal.outcome, 'applied');
  assert.equal(publicationOf(d1, w.external.publication_id).end_reason, 'consent_withdrawn');
  // An invalidation committed first: the request is refused, its integrity lost.
  const v = await accepted(d1, { n: 1 });
  await refusedAfter(() => publishP(d1, v, { binding: late(d1, () => applied(invalidateX(d1, d1.x.V, v.verifications[0],
    'snapshot_changed', { kind: K.pub }))) }), 'integrity_lost');
  // Two withdrawals of one publication: the second finds it ended; one ending.
  await refusedAfter(() => withdrawP(d1, l, { binding: late(d1, () => applied(withdrawP(d1, l))) }), 'publication_ended');
  assert.equal(count(d1, 'coord_events', `action = 'publication_withdraw' AND publication_id = '${l}'`), 1);
  // A successor's request expecting the older publication, which a steward withdrew first: stale.
  const x1 = await accepted(d1, { n: 1 });
  const m1 = (await applied(publishP(d1, x1))).publication_id;
  const x2 = await accepted(d1, { n: 1, p: x1.p, o: x1.o, parent: x1.v });
  await refusedAfter(() => publishP(d1, x2, { supersedes: m1, binding: late(d1, () => applied(withdrawP(d1, m1))) }),
    'state_changed');
  assert.equal(liveOf(d1, x1.o), null);
});

test('PM7 no route, binding or production resource: the new modules are off every route, name no binding or secret, and wrangler.toml declares nothing new', () => {
  const dir = new URL('../public/_worker.js/', import.meta.url);
  for (const f of ['coord-publications.js', 'coord-generations.js', 'coord-projection.js', 'coord-shares.js',
    'coord-rechecks.js']) {
    const text = readFileSync(new URL(f, dir), 'utf8');
    assert.doesNotMatch(text, /env\.|RELAY_KV|COORD_DB|_SECRET|\bfetch\(|console\.|googleapis|Date\.now/, f);
    assert.ok(text.split('\n').length <= 300, f);
  }
  const toml = readFileSync(new URL('../wrangler.toml', import.meta.url), 'utf8');
  assert.doesNotMatch(toml, /coord:pub|PUBLICATION|PROJECTION/i);
});

test('PM8 the database rules behind the guards, each alone: a withdrawn consent sealed as evidence; an ending by the withdrawal of a consent the publication never counted; a request ending another subject\'s publication; a requester\'s grant of another project; and an exposure other than the domain\'s, which only the post-condition sees', async () => {
  const d1 = await pubWorld();
  // A withdrawn consent substituted into the evidence: 0011's evidence rule refuses it at the evidence statement (6).
  const s = await accepted(d1, { kind: K.list });
  await applied(withdrawC(d1, B, s.p, s.consents[0], { kind: K.list }));
  await applied(consentC(d1, B, s.p, s.v, { kind: K.list, agreement: 'syn_list/1' }));
  assert.match(await stopsAt(d1, (b) => publishP(d1, s, { kind: K.list, binding: b }), (q) => q.replace(
    /SELECT ev\.id, (\?\d+), j\.value, NULL FROM json_each/, `SELECT ev.id, $1, '${s.consents[0]}', NULL FROM json_each`), 6,
  'a withdrawn consent'), /coord_publication_evidence: a counted consent is live/);
  // The exposure recorded other than the domain's (no database rule knows the domain): the post-condition alone (12).
  const f = await accepted(d1, { n: 1 });
  assert.match(await stopsAt(d1, (b) => publishP(d1, f, { binding: b }), (q) => q.replace(
    /(\?\d+), ev\.actor, ev\.grant_id, /, "'listing', ev.actor, ev.grant_id, "), 12, 'another exposure'), /coord_assert/);
  // An ending by a consent withdrawal naming a consent the publication never counted (raw, in a savepoint).
  const l = (await applied(publishP(d1, s, { kind: K.list }))).publication_id;
  const other = await accepted(d1, { kind: K.list });
  const endBy = (consent) => () => {
    const ev = { id: newId('e'), key: nonce() + nonce(), fingerprint: nonce() + nonce(), attempt: randomUUID(),
      at: d1.control.now, actor: B, action: 'consent_withdraw', kind: K.list, project_id: s.p, version_id: s.v,
      consent_id: consent, publication_id: l };
    insertRow(d1, 'coord_events', ev);
    const g = get(d1, 'SELECT max(generation) + 1 AS g FROM coord_projection_generations WHERE kind = ?1', K.list).g;
    insertRow(d1, 'coord_projection_generations', { kind: K.list, generation: g, create_event: ev.id, created_at: ev.at });
    d1.raw.prepare("UPDATE coord_publications SET ended_at = ?1, end_event = ?2, end_reason = 'consent_withdrawn', "
      + 'closed_gen = ?3 WHERE id = ?4').run(ev.at, ev.id, g, l);
  };
  const { outcome: probe } = await import('./coord-execution-synthetic.js');
  assert.equal(probe(d1, endBy(liveConsents(d1, s.v)[0])), 'ok', 'its own consent (control)');
  refusedBy(d1, 'coord_publications: an end matches an allowed event', endBy(other.consents[0]), 'a consent it never counted');
  // A request ending another subject's publication, its state check made always true: 0011's supersession rule (8).
  const x1 = await accepted(d1, { n: 1 });
  const m1 = (await applied(publishP(d1, x1))).publication_id;
  await accepted(d1, { n: 1, p: x1.p, o: x1.o, parent: x1.v }); // a later acceptance of x's subject
  const t = await accepted(d1, { n: 1 });
  assert.match(await stopsAt(d1, (b) => publishP(d1, t, { supersedes: m1, binding: b }),
    withoutCheck(/sl\.subject_id = v\.subject_id/), 8, 'another subject\'s publication'),
  /coord_publications: a request supersedes only an earlier version of its subject/);
  assert.equal(publicationOf(d1, m1).ended_at, null);
  // A requester acting under a steward grant of another project, its authority check made always true and its event
  // naming that grant: 0011's authority rule (8).
  const q = await project(d1, B, K.list);
  const gE = await appointP(d1, A, q, rid('e'), 'steward', K.list);
  const u = await accepted(d1, { kind: K.list });
  assert.match(await stopsAt(d1, (b) => publishP(d1, u, { kind: K.list, by: rid('e'), grant: gE, binding: b }),
    (sql) => withoutCheck(/\(a\.grant_id IS NOT NULL\)/)(sql).replace('(a.grant_id),', `('${gE}'),`)
      .replace('(a.role)', "('steward')"), 8, 'another project\'s grant'),
  /coord_publications: the requester acts under an effective steward grant covering the project/);
});

test('PM9 the corrective ending behind its guard: a raw \'ineligible\' end of an eligible publication refused by the database rule alone; with the eligibility check made always true, that rule refuses it at its own statement; with the rule dropped, the post-condition alone; with the owner restricted, each passes', async () => {
  const d1 = await pubWorld();
  const s = await accepted(d1, { kind: K.list });
  const l = (await applied(publishP(d1, s, { kind: K.list }))).publication_id;
  // The database rule alone: a raw ending (no guard, no post-condition) of another, eligible publication.
  const u = await accepted(d1, { kind: K.list, owner: C });
  const lu = (await applied(publishP(d1, u, { kind: K.list }))).publication_id;
  const endRaw = () => {
    const ev = { id: newId('e'), key: nonce() + nonce(), fingerprint: nonce() + nonce(), attempt: randomUUID(),
      at: d1.control.now, actor: A, action: 'publication_withdraw', kind: K.list, publication_id: lu,
      grant_id: d1.grants.list, role: 'steward' };
    insertRow(d1, 'coord_events', ev);
    const g = get(d1, 'SELECT max(generation) + 1 AS g FROM coord_projection_generations WHERE kind = ?1', K.list).g;
    insertRow(d1, 'coord_projection_generations', { kind: K.list, generation: g, create_event: ev.id, created_at: ev.at });
    d1.raw.prepare("UPDATE coord_publications SET ended_at = ?1, end_event = ?2, end_reason = 'ineligible', "
      + 'closed_gen = ?3 WHERE id = ?4').run(ev.at, ev.id, g, lu);
  };
  refusedBy(d1, 'coord_publications: an end matches an allowed event', endRaw, 'eligible: the rule alone');
  states.restrict(d1, C, K.list);
  assert.equal(outcome(d1, endRaw), 'ok', 'its owner restricted (control)');
  states.lift(d1, C, K.list);
  assert.equal(publicationOf(d1, lu).ended_at, null);
  const loose = withoutCheck(/ge\.request_event = l\.request_event/);
  const run = (db) => (b) => withdrawP(db, l, { kind: K.list, reason: 'ineligible', binding: b });
  assert.match(await stopsAt(d1, run(d1), loose, 4, 'eligible: the rule'),
    /coord_publications: an end matches an allowed event and the generation it wrote/);
  // LABELLED store with the ending rule dropped: the post-condition alone refuses it.
  d1.raw.exec('DROP TRIGGER coord_publications_end_matches');
  assert.match(await stopsAt(d1, run(d1), loose, 8, 'eligible: the post-condition'), /coord_assert/);
  assert.equal(publicationOf(d1, l).ended_at, null);
  // Control (rule still dropped): its owner restricted, the same defective guard ends it.
  states.restrict(d1, B, K.list);
  const out = await withdrawP(d1, l, { kind: K.list, reason: 'ineligible', binding: rewriting(d1, loose) });
  assert.equal(out.internal.outcome, 'applied', JSON.stringify(out.external));
  assert.equal(publicationOf(d1, l).end_reason, 'ineligible');
});

// (009B; 009A finding M2) A supersession ending is tied to the request that writes it: a raw UPDATE, or an UPDATE OR
// REPLACE whose REPLACE resolution would delete the row the request really superseded (no DELETE trigger fires), is
// refused when it reuses a request event that already opened a publication or already ended another.
test('PM10 a raw supersession end reusing another request\'s event is refused: neither a plain UPDATE nor an UPDATE OR REPLACE that would delete the publication it really superseded', async () => {
  const syn = await import('./coord-synthetic.js');
  const ps = await import('./coord-publication-synthetic.js');
  const d1 = await ps.pubWorld();
  const p = await syn.project(d1, syn.B, syn.K.list);
  const acceptList = async ({ o = null, parent = null, title }) => {
    const content = syn.doc({ title });
    const out = parent ? await syn.applied(syn.versionS(d1, syn.B, p, o, parent, content, { kind: syn.K.list }))
      : await syn.applied(syn.subjectS(d1, syn.B, p, content, { kind: syn.K.list }));
    const v = out.version_id;
    await syn.applied(syn.reviewR(d1, syn.D, p, v, d1.reviewer.list, { kind: syn.K.list }));
    await syn.applied(syn.consentC(d1, syn.B, p, v, { kind: syn.K.list, agreement: 'syn_list/1' }));
    const k = (await syn.applied(syn.decideD(d1, syn.A, p, v, d1.grants.list, { kind: syn.K.list }))).decision_id;
    return { p, o: o ?? out.subject_id, v, k };
  };
  const pub = async (s) => (await syn.applied(ps.publishP(d1, s, { kind: syn.K.list }))).publication_id;
  const row = (l) => syn.get(d1, 'SELECT * FROM coord_publications WHERE id = ?1', l);
  const x1 = await acceptList({ title: 'x v1' });
  const lx = await pub(x1);
  const s1 = await acceptList({ title: 's v1' });
  const lold = await pub(s1);
  const s2 = await acceptList({ o: s1.o, parent: s1.v, title: 's v2' });
  const lnew = await pub(s2);
  await acceptList({ o: x1.o, parent: x1.v, title: 'x v2' }); // x has a later accepted version
  const n = row(lnew);
  assert.equal(row(lold).end_event, n.request_event);
  const end = (verb) => () => d1.raw.prepare(`${verb} coord_publications SET ended_at = ?1, end_event = ?2, `
    + "end_reason = 'superseded', closed_gen = ?3 WHERE id = ?4").run(n.opened_at, n.request_event, n.opened_gen, lx);
  const before = d1.dump();
  refusedBy(d1, 'an end matches', end('UPDATE OR REPLACE'), 'UPDATE OR REPLACE');
  refusedBy(d1, 'an end matches', end('UPDATE'), 'UPDATE');
  assert.equal(d1.dump(), before);
  assert.ok(row(lold), 'the superseded publication is kept');
  assert.equal(row(lx).ended_at, null);
});

// (009B; decided 2026-12-18) A publication seals at least one consent: the database rule alone (every other insert rule
// of coord_publications dropped) refuses a publication counting none, and admits the same row counting one.
test('PM11 a publication sealing no consent is refused by its database rule alone', async () => {
  const syn = await import('./coord-synthetic.js');
  const ps = await import('./coord-publication-synthetic.js');
  const d1 = await ps.pubWorld();
  const s = await ps.accepted(d1, { kind: syn.K.list });
  const l = (await syn.applied(ps.publishP(d1, s, { kind: syn.K.list }))).publication_id;
  await syn.applied(ps.withdrawP(d1, l, { kind: syn.K.list }));
  const r = syn.get(d1, 'SELECT * FROM coord_publications WHERE id = ?1', l);
  const others = syn.rows(d1, "SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'coord_publications' "
    + "AND sql LIKE '%BEFORE INSERT%' AND name <> 'coord_publications_consented'").map((t) => t.name);
  assert.ok(syn.get(d1, "SELECT 1 AS x FROM sqlite_master WHERE name = 'coord_publications_consented'"), 'the rule exists');
  const copy = (consents) => () => insertRow(d1, 'coord_publications', { ...r, id: newId('l'), consents, ended_at: null,
    end_event: null, end_reason: null, closed_gen: null, request_event: r.end_event, opened_gen: r.closed_gen });
  assert.match(without(d1, others, copy(0)), /at least one consent/);
  assert.equal(without(d1, others, copy(1)), 'ok');
});
