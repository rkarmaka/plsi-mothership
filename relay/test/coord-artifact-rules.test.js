// Migration 0010 alone (008F.3; relay/migrations/0010_artifact_verification.sql): it applies only at version 9, leaves
// 0001 to 0009 byte for byte and replaces exactly three rules (AX1); the two replaced shape rules accept and refuse what
// 0008's did for every earlier action (AX2); each new rule on its own, against direct SQL in every insertion form, with
// the operations' guards out of the way: source scopes (AX3), verifications and their invalidation (AX4), snapshot
// effects (AX5), review and decision evidence (AX6), new declarations (AX7), a snapshot effect only while its project
// has a live source (AX8, 008F.3 final review). LABELLED raw rows throughout; each refused change leaves the store as it
// was. Evidence: node:sqlite only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fakeD1, migrations, MIGRATIONS } from './d1.js';
import { A, B, D, E, K, applied, appoint, consentC, count, get, nonce, project, reviewR, rows, subjectS, world } from './coord-synthetic.js';
import { accepts, cancelE, claimX, effectOf, executor, insertRow, outcome, refusedBy, without } from './coord-execution-synthetic.js';
import { endS, evidenceFor, invalidateX, snapX, snapshotsOf, snapshotter, sourced, verifyAll, withRefs } from
  './coord-artifact-synthetic.js';
import { newId } from '../public/_worker.js/coord-ids.js';
import { SCHEMA_VERSION } from '../public/_worker.js/coord.js';

const T0 = 1_700_000_000;
function migrated(n) {
  const db = fakeD1({ migrate: false });
  for (const f of migrations().slice(0, n)) db.raw.exec(readFileSync(new URL(f, MIGRATIONS), 'utf8'));
  return db;
}
const named = (db, type) => rows(db, "SELECT name, sql FROM sqlite_master WHERE type = ?1 AND name LIKE 'coord_%' ORDER BY name", type);
const at = (db) => get(db, 'SELECT unixepoch() AS t').t;
function event(db, fields) {
  const e = { id: newId('e'), key: randomBytes(32).toString('hex'), fingerprint: randomBytes(32).toString('hex'),
    attempt: randomUUID(), at: at(db), ...fields };
  insertRow(db, 'coord_events', e);
  return e;
}
const FORMS = [['INSERT', ''], ['INSERT OR REPLACE', ''], ['REPLACE', ''], ['INSERT OR IGNORE', ''], ['INSERT', ' ON CONFLICT DO NOTHING']];
// The same row in every insertion form: refused by `message` (a taken key is refused before conflict resolution, so
// REPLACE never deletes and IGNORE never hides it), the store unchanged.
function everyForm(db, table, row, message, why) {
  for (const [verb, tail] of FORMS) {
    const before = db.dump();
    refusedBy(db, message, () => insertRow(db, table, row, verb, tail), `${why}: ${verb}${tail}`);
    assert.equal(db.dump(), before, `${why}: ${verb}${tail}`);
  }
}

test('AX1 0010 applies after 0009 and records version 10; 0001 to 0009 are unedited; its objects exactly; three rules replaced, nothing else', () => {
  for (const [f, digest] of [['0001_coord_schema.sql', 'd355d8b1e976386956b893f872a0444f524c7d5aa1769d34bff26ca3e31f102a'],
    ['0002_research_identity.sql', '5b65396c9525b305bb5b0f0c7cdff13c7e8103ca00f2b32afce111c35e168621'],
    ['0003_enrollment_roles.sql', '3592498b165b3b8740a324402b083ea8a7da83d6bd5779a1668b03e7bffc5c58'],
    ['0004_identity_lifecycle.sql', '7c395dbac931f2590849d65400bbca4a7d9c762889b007e5f058781dfced6967'],
    ['0005_projects_membership.sql', 'ac650ab9396414b404bbee7c66081fb3d88f648a3407906c455ff8bd938045de'],
    ['0006_project_roles.sql', '42dbded9bdfc5babb066a962307c7753d6c3e3cc7100607a1151c83c4f1ba6c2'],
    ['0007_subjects_versions.sql', '17368475bf2ca9d204733376cee6f7e4805ebffee6b0b282c31e7543600ac8fd'],
    ['0008_reviews_consent_decisions.sql', 'c043f93dcbf5f7733ad7f1e0c347d64f1f2614e830b2f5bd5361d2e66a157b70'],
    ['0009_executors_outbox.sql', '010e174aca39e263f107b6a4b322ec4694f4a6c065145f9ffe9debc845a3b9bc']]) {
    assert.equal(createHash('sha256').update(readFileSync(new URL(f, MIGRATIONS))).digest('hex'), digest, f);
  }
  // 0010's place: the first ten migrations (since 008F.4 PM1, coord-publication-rules.test.js, pins the whole list, the version and 0010's bytes).
  assert.deepEqual(migrations().slice(0, 10), ['0001_coord_schema.sql', '0002_research_identity.sql',
    '0003_enrollment_roles.sql', '0004_identity_lifecycle.sql', '0005_projects_membership.sql', '0006_project_roles.sql',
    '0007_subjects_versions.sql', '0008_reviews_consent_decisions.sql', '0009_executors_outbox.sql',
    '0010_artifact_verification.sql']);
  const [v9, v10] = [migrated(9), migrated(10)];
  assert.deepEqual(rows(v10, 'SELECT version FROM coord_schema ORDER BY version').map((r) => r.version), [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
  const added = (type) => named(v10, type).map((r) => r.name).filter((n) => !named(v9, type).some((r) => r.name === n));
  assert.deepEqual(added('table'), ['coord_artifact_sources', 'coord_artifact_verifications', 'coord_decision_artifacts',
    'coord_review_artifacts']);
  assert.deepEqual(added('view'), []);
  assert.deepEqual(added('index'), ['coord_artifact_sources_folder', 'coord_artifact_sources_live', 'coord_artifact_verifications_current',
    'coord_artifact_verifications_effect', 'coord_effects_snapshot_live', 'coord_events_source', 'coord_events_source_end',
    'coord_events_verification', 'coord_events_verification_end']);
  assert.deepEqual(added('trigger'), ['coord_artifact_sources_end_matches', 'coord_artifact_sources_end_once',
    'coord_artifact_sources_fixed', 'coord_artifact_sources_insert_fresh', 'coord_artifact_sources_insert_matches',
    'coord_artifact_sources_no_delete', 'coord_artifact_verifications_fixed', 'coord_artifact_verifications_insert_fresh',
    'coord_artifact_verifications_insert_matches', 'coord_artifact_verifications_invalidate_matches',
    'coord_artifact_verifications_invalidate_once', 'coord_artifact_verifications_no_delete', 'coord_artifact_verifications_source',
    'coord_decision_artifacts_current', 'coord_decision_artifacts_fixed', 'coord_decision_artifacts_insert_fresh',
    'coord_decision_artifacts_no_delete', 'coord_decision_artifacts_sealed', 'coord_effect_attempts_snapshot_evidence',
    'coord_effects_snapshot_done', 'coord_effects_snapshot_fresh', 'coord_effects_snapshot_source', 'coord_events_artifact_fresh',
    'coord_events_artifact_shape',
    'coord_review_artifacts_current', 'coord_review_artifacts_fixed', 'coord_review_artifacts_insert_fresh',
    'coord_review_artifacts_no_delete', 'coord_review_artifacts_sealed', 'coord_reviews_artifacts',
    'coord_version_content_locators', 'coord_versions_artifact_cap']);
  // Nothing dropped; exactly three rules replaced (same name, new text); every other earlier object's text unchanged.
  for (const type of ['table', 'index', 'trigger', 'view']) {
    const after = new Map(named(v10, type).map((r) => [r.name, r.sql]));
    const changed = named(v9, type).filter((r) => after.get(r.name) !== r.sql).map((r) => r.name);
    assert.deepEqual(changed, type === 'trigger' ? ['coord_decisions_artifacts', 'coord_events_project_shape', 'coord_events_science_shape']
      : type === 'table' ? ['coord_events'] : [], type); // coord_events gains source_id and verification_id
  }
  assert.deepEqual(rows(v10, 'SELECT type, action FROM coord_effect_producers ORDER BY action'), [
    { type: 'artifact_snapshot', action: 'artifact_verify' }, { type: 'artifact_snapshot', action: 'subject_create' },
    { type: 'artifact_snapshot', action: 'version_create' }]);
  // The precondition: on a store not at exactly 9 (8, or already 10), the first statement fails and nothing changes.
  const text = readFileSync(new URL('0010_artifact_verification.sql', MIGRATIONS), 'utf8');
  for (const db of [migrated(8), migrated(10)]) {
    const before = db.dump();
    assert.throws(() => db.raw.exec(text), /coord_assert|CHECK/);
    assert.equal(db.dump(), before);
  }
});

// A seeded generator, so the differential matrix is the same on every run.
function seeded(seed) {
  let x = seed >>> 0;
  return () => { x = (x * 1664525 + 1013904223) >>> 0; return x / 2 ** 32; };
}

test('AX2 the replaced shape rules keep every earlier condition: their text is 0008\'s plus the 0010 additions alone, and every earlier action is accepted or refused alike', () => {
  const [v9, v10] = [migrated(9), migrated(10)];
  // The text: each replaced shape rule, its 0010 additions removed, is 0008's byte for byte.
  const sqlOf = (db, name) => get(db, "SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = ?1", name).sql;
  const science = sqlOf(v10, 'coord_events_science_shape')
    .replace("'review_withdraw', 'consent_grant', 'consent_withdraw', 'decide', 'artifact_verify'))",
      "'review_withdraw', 'consent_grant', 'consent_withdraw', 'decide'))")
    .replace(/\n    WHEN NEW\.action = 'artifact_verify'\n[\s\S]*?(?=\n    ELSE 1 END\))/, '');
  assert.equal(science, sqlOf(v9, 'coord_events_science_shape'));
  const projectShape = sqlOf(v10, 'coord_events_project_shape')
    .replace("'review_withdraw', 'consent_grant', 'consent_withdraw', 'decide', 'artifact_verify', 'artifact_source_assign',\n    'artifact_source_end'))",
      "'review_withdraw', 'consent_grant', 'consent_withdraw', 'decide'))")
    .replace("'consent_grant', 'consent_withdraw', 'decide', 'artifact_verify') THEN 1", "'consent_grant', 'consent_withdraw', 'decide') THEN 1")
    .replace(/\n    WHEN NEW\.action IN \('artifact_source_assign', 'artifact_source_end'\)\n[\s\S]*?(?=\n    ELSE NEW\.actor GLOB)/, '');
  assert.equal(projectShape, sqlOf(v9, 'coord_events_project_shape'));
  // The behaviour: events built from a template that each earlier action's shape accepts, then with one field and with
  // two fields changed, inserted into a store at 9 and one at 10; accepted in both or refused in both.
  for (const db of [v9, v10]) db.raw.exec("INSERT INTO coord_kinds (kind) VALUES ('syn_owned')");
  const actions = rows(v9, 'SELECT action FROM coord_actions ORDER BY action').map((r) => r.action);
  assert.equal(actions.length, 41);
  const rand = seeded(20261217);
  const pick = (xs) => xs[Math.floor(rand() * xs.length)];
  const id = (q) => `${q}_${createHash('sha256').update(String(rand())).digest('hex').slice(0, 32)}`;
  const DIGEST = `sha256:${'b'.repeat(64)}`;
  const ALTS = { actor: () => [B, 'operator', 'bootstrap'], kind: () => [null], subject: () => [null, A, B], role: () => [null, 'steward', 'reviewer'],
    code_id: () => [null, id('c')], grant_id: () => [null, id('g')], commitment: () => [null, 'a'.repeat(64)], project_id: () => [null, id('p')],
    offer_id: () => [null, id('i')], membership_id: () => [null, id('m')], subject_id: () => [null, id('o')], version_id: () => [null, id('v')],
    digest: () => [null, DIGEST], review_id: () => [null, id('w')], consent_id: () => [null, id('n')], decision_id: () => [null, id('k')] };
  const scoped = () => ({ project_id: id('p'), version_id: id('v') });
  const TEMPLATES = {
    subject_create: () => ({ ...scoped(), subject_id: id('o'), digest: DIGEST }), version_create: () => ({ ...scoped(), subject_id: id('o'), digest: DIGEST }),
    review: () => ({ ...scoped(), review_id: id('w'), digest: DIGEST, grant_id: id('g'), role: 'reviewer' }),
    review_supersede: () => ({ ...scoped(), review_id: id('w'), digest: DIGEST, grant_id: id('g'), role: 'steward' }),
    review_withdraw: () => ({ ...scoped(), review_id: id('w') }), consent_grant: () => ({ ...scoped(), consent_id: id('n'), digest: DIGEST }),
    consent_withdraw: () => ({ ...scoped(), consent_id: id('n') }), decide: () => ({ ...scoped(), decision_id: id('k'), grant_id: id('g'), role: 'steward' }),
    project_create: () => ({ project_id: id('p') }), member_offer: () => ({ project_id: id('p'), offer_id: id('i'), subject: B }),
    offer_cancel: () => ({ project_id: id('p'), offer_id: id('i'), subject: B }),
    member_join: () => ({ project_id: id('p'), offer_id: id('i'), membership_id: id('m'), subject: A }),
    member_leave: () => ({ project_id: id('p'), membership_id: id('m'), subject: A }),
    member_remove: () => ({ project_id: id('p'), membership_id: id('m'), subject: B }),
    project_code_issue: () => ({ project_id: id('p'), subject: B, role: 'reviewer', code_id: id('c'), grant_id: id('g') }),
    project_code_cancel: () => ({ project_id: id('p'), code_id: id('c') }),
    project_role_grant: () => ({ project_id: id('p'), subject: A, role: 'reviewer', code_id: id('c'), grant_id: id('g') }),
    project_role_revoke: () => ({ project_id: id('p'), subject: B, role: 'reviewer', grant_id: id('g') }),
    project_role_renounce: () => ({ project_id: id('p'), subject: A, role: 'reviewer', grant_id: id('g') }) };
  const base = (action) => ({ actor: A, kind: 'syn_owned', ...(TEMPLATES[action] ? TEMPLATES[action]() : {}) });
  const fresh = (action, fields) => ({ id: id('e'), key: randomBytes(32).toString('hex'), fingerprint: randomBytes(32).toString('hex'),
    attempt: randomUUID(), at: T0, action, ...fields });
  const compare = (action, fields, why) => {
    const e = fresh(action, fields);
    const [o9, o10] = [v9, v10].map((db) => outcome(db, () => insertRow(db, 'coord_events', e)));
    assert.equal(o10 === 'ok', o9 === 'ok', `${action} ${why}: ${o9} | ${o10}`);
    return o9 === 'ok';
  };
  let compared = 0;
  let accepted = 0;
  for (const action of actions) {
    if (TEMPLATES[action]) assert.ok(compare(action, base(action), 'its template'), `${action}: the template is a valid shape`);
    for (const f of Object.keys(ALTS)) {
      for (const alt of ALTS[f]()) {
        accepted += compare(action, { ...base(action), [f]: alt }, `${f} = ${alt}`) ? 1 : 0;
        compared += 1;
      }
    }
    for (let i = 0; i < 40; i += 1) {
      const [f1, f2] = [pick(Object.keys(ALTS)), pick(Object.keys(ALTS))];
      accepted += compare(action, { ...base(action), [f1]: pick(ALTS[f1]()), [f2]: pick(ALTS[f2]()) }, `${f1}, ${f2}`) ? 1 : 0;
      compared += 1;
    }
  }
  assert.ok(compared > 2500 && accepted > 200, `compared ${compared}, accepted ${accepted}`);
});

// A world for the raw-row tests: P of B's with its source S0, executor V, a subject declaring two references whose
// effects stay pending (raw rows act on them), and a claimed attempt `a` of the first effect `f`.
async function scene() {
  const d1 = await world();
  const V = await snapshotter(d1);
  const p = await project(d1, B);
  const src = await sourced(d1, p);
  const s = await applied(subjectS(d1, B, p, withRefs(2)));
  const byName = Object.fromEntries(rows(d1, "SELECT id, artifact FROM coord_effects WHERE type = 'artifact_snapshot' AND version_id = ?1",
    s.version_id).map((e) => [e.artifact, e.id]));
  const [f, g] = [byName['a1.csv'], byName['a2.csv']];
  const a = (await applied(claimX(d1, V, f, 0))).attempt.attempt_id;
  return { d1, V, p, src, s, f, g, a };
}

test('AX3 source rules alone: assigned and ended only by a steward of the project, matching its event; one live per project and folder; fixed; never deleted', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  const q = await project(d1, B);
  const gA = d1.grants.owned;
  const ev = (fields) => event(d1, { actor: A, action: 'artifact_source_assign', kind: K.owned, project_id: p, grant_id: gA,
    role: 'steward', source_id: newId('d'), ...fields });
  const row = (e, over = {}) => ({ id: e.source_id, kind: K.owned, project_id: e.project_id, folder: `drive:folder/${'f'.repeat(20)}`,
    assigned_by: e.actor, grant_id: e.grant_id, assigned_at: e.at, assign_event: e.id, ...over });
  const M = { fresh: 'coord_artifact_sources: id or event taken', match: 'coord_artifact_sources: a new source is live and assigned',
    fixed: 'coord_artifact_sources: only the end fields', once: 'coord_artifact_sources: an update ends a live source',
    end: 'coord_artifact_sources: an end matches', del: 'coord_artifact_sources: never deleted' };
  const e1 = ev();
  accepts(d1, () => insertRow(d1, 'coord_artifact_sources', row(e1)), 'the valid row');
  for (const [why, over] of [['another time', { assigned_at: e1.at + 1 }], ['another actor', { assigned_by: B }],
    ['another grant', { grant_id: newId('g') }], ['another project', { project_id: q }], ['born ended', { ended_at: e1.at, end_event: e1.id }]]) {
    refusedBy(d1, [M.match, 'FOREIGN KEY', 'CHECK'], () => insertRow(d1, 'coord_artifact_sources', row(e1, over)), why);
  }
  // An event by the owner, or under a reviewer's grant: not a steward of the project.
  const gD = await appoint(d1, A, D, 'reviewer', K.owned);
  refusedBy(d1, M.match, () => insertRow(d1, 'coord_artifact_sources', row(ev({ actor: B }))), 'the owner');
  refusedBy(d1, M.match, () => insertRow(d1, 'coord_artifact_sources', row(ev({ actor: D, grant_id: gD }))), 'a reviewer\'s grant');
  insertRow(d1, 'coord_artifact_sources', row(e1));
  // A second live source of P, or the same folder for Q, in every form.
  const e2 = ev();
  everyForm(d1, 'coord_artifact_sources', row(e2, { folder: `drive:folder/${'g'.repeat(20)}` }), M.fresh, 'a second live source');
  const e3 = ev({ project_id: q });
  everyForm(d1, 'coord_artifact_sources', row(e3), M.fresh, 'a live folder for another project');
  assert.ok(without(d1, 'coord_artifact_sources_insert_fresh', () => insertRow(d1, 'coord_artifact_sources', row(e3))).includes('UNIQUE'),
    'the index stands behind the rule');
  // Fixed fields; an end matches its own event by a steward; once; never deleted.
  for (const [col, v] of [['folder', `drive:folder/${'h'.repeat(20)}`], ['project_id', q], ['grant_id', newId('g')], ['assigned_at', 1]]) {
    refusedBy(d1, [M.fixed, M.once, M.end, 'CHECK', 'FOREIGN KEY'], () => d1.raw.prepare(`UPDATE coord_artifact_sources SET ${col} = ?1 WHERE id = ?2`).run(v, e1.source_id), col);
    assert.ok(without(d1, ['coord_artifact_sources_end_once', 'coord_artifact_sources_end_matches'], () => d1.raw.prepare(`UPDATE coord_artifact_sources SET ${col} = ?1 WHERE id = ?2`).run(v, e1.source_id)).match(/only the end fields|CHECK|FOREIGN KEY/), `${col}, the fixed rule alone`);
  }
  const end = (fields) => event(d1, { actor: A, action: 'artifact_source_end', kind: K.owned, project_id: p, grant_id: gA, role: 'steward',
    source_id: e1.source_id, ...fields });
  const setEnd = (e) => () => d1.raw.prepare('UPDATE coord_artifact_sources SET ended_at = ?1, end_event = ?2 WHERE id = ?3').run(e.at, e.id, e1.source_id);
  refusedBy(d1, M.end, () => setEnd(end({ actor: D, grant_id: gD }))(), 'a reviewer ends it');
  refusedBy(d1, M.end, () => setEnd(end({ source_id: newId('d') }))(), 'an event naming another source');
  accepts(d1, () => setEnd(end())(), 'a steward\'s end');
  setEnd(end())();
  refusedBy(d1, [M.once, 'coord_events: a source or verification event already recorded'], () => setEnd(end())(), 'twice');
  refusedBy(d1, M.del, () => d1.raw.exec('DELETE FROM coord_artifact_sources'), 'delete');
});

test('AX4 verification rules alone: from the report of the open attempt, of the declaration, the live source, a separate snapshot; one current per reference; invalidated once, by an executor\'s observation', async () => {
  const x = await scene();
  const { d1, V, p, src, s, f, g, a } = x;
  const h = newId('h');
  const ev = (fields) => event(d1, { actor: V, action: 'effect_report', kind: K.owned, executor_id: V, effect_id: f, attempt_id: a,
    verification_id: h, ...fields });
  const e = ev();
  const base = (over = {}) => ({ id: h, kind: K.owned, project_id: p, subject_id: s.subject_id, version_id: s.version_id, artifact: 'a1.csv',
    expected_sha256: effectOf(d1, f).expected_sha256, expected_bytes: effectOf(d1, f).expected_bytes, effect_id: f, attempt_id: a,
    executor: V, source_id: src, source_revision: 'r1', observed_sha256: effectOf(d1, f).expected_sha256,
    observed_bytes: effectOf(d1, f).expected_bytes, snapshot_ref: `drive:file/${'S'.repeat(24)}`, snapshot_revision: 'r2',
    snapshot_sha256: effectOf(d1, f).expected_sha256, snapshot_bytes: effectOf(d1, f).expected_bytes, verified_at: e.at, verify_event: e.id, ...over });
  const M = { match: 'coord_artifact_verifications: a verification matches', source: 'coord_artifact_verifications: read from',
    fresh: 'coord_artifact_verifications: id, attempt', fixed: 'coord_artifact_verifications: only the invalidation',
    once: 'coord_artifact_verifications: an update invalidates', inv: 'coord_artifact_verifications: an invalidation matches',
    del: 'coord_artifact_verifications: never deleted' };
  accepts(d1, () => insertRow(d1, 'coord_artifact_verifications', base()), 'the valid row');
  for (const [why, over, msg] of [['another reference', { artifact: 'a2.csv' }, M.match],
    ['another expected digest', { expected_sha256: '0'.repeat(64), observed_sha256: '0'.repeat(64), snapshot_sha256: '0'.repeat(64) }, M.match],
    ['another executor', { executor: (await snapshotter(d1, { name: 'other' })) }, M.match],
    ['another time', { verified_at: e.at + 1 }, M.match], ['the snapshot is the source', { snapshot_ref: effectOf(d1, f).locator }, M.match],
    ['another effect', { effect_id: g }, M.match], ['observed unlike the declaration', { observed_bytes: 1 }, 'CHECK'],
    ['the snapshot unlike it', { snapshot_sha256: '1'.repeat(64) }, 'CHECK'], ['born invalidated', { invalidated_at: e.at, invalidate_event: e.id,
      invalidation: 'snapshot_missing' }, M.match], ['another source', { source_id: newId('d') }, [M.source, 'FOREIGN KEY']]]) {
    refusedBy(d1, [].concat(msg), () => insertRow(d1, 'coord_artifact_verifications', base(over)), why);
  }
  // An event of another action, or naming another verification: refused.
  refusedBy(d1, M.match, () => {
    const obs = event(d1, { actor: V, action: 'effect_observe', kind: K.owned, executor_id: V, effect_id: f, attempt_id: null, verification_id: h });
    insertRow(d1, 'coord_artifact_verifications', base({ verify_event: obs.id, verified_at: obs.at }));
  }, 'an observation');
  refusedBy(d1, M.match, () => insertRow(d1, 'coord_artifact_verifications', base({ id: newId('h') })),
    'a verification its report does not name');
  // On a recorded row (all in one rolled-back savepoint): only the invalidation changes, once, by an observation of an
  // executor of the kind holding artifact_snapshot, naming this verification and its effect.
  const Y = (await executor(d1, { name: 'sync-only', types: ['projection_sync'] })).xid;
  accepts(d1, () => {
    insertRow(d1, 'coord_artifact_verifications', base());
    const inv = (by, fields = {}) => event(d1, { actor: by, action: 'effect_observe', kind: K.owned, executor_id: by, effect_id: f,
      attempt_id: null, verification_id: h, ...fields });
    // Each event is made inside its own refused change, so it is rolled back with it.
    const set = (mk, extra = '') => () => { const x = mk(); d1.raw.prepare('UPDATE coord_artifact_verifications SET '
      + `invalidated_at = ?1, invalidate_event = ?2, invalidation = 'snapshot_missing'${extra} WHERE id = ?3`).run(x.at, x.id, h); };
    refusedBy(d1, M.inv, set(() => inv(Y)), 'an executor without artifact_snapshot');
    refusedBy(d1, M.inv, set(() => event(d1, { actor: B, action: 'artifact_verify', kind: K.owned, project_id: p,
      version_id: s.version_id })), 'an event of another action');
    refusedBy(d1, M.inv, set(() => event(d1, { actor: V, action: 'effect_observe', kind: K.owned, executor_id: V, effect_id: g,
      attempt_id: null, verification_id: newId('h') })), 'an observation of another effect and verification');
    for (const [col, v] of [['source_revision', 'other'], ['snapshot_revision', 'other'], ['snapshot_ref', `drive:file/${'T'.repeat(24)}`],
      ['source_id', newId('d')], ['verified_at', e.at + 1]]) {
      refusedBy(d1, [M.fixed, 'CHECK', 'FOREIGN KEY'], set(() => inv(V), `, ${col} = '${v}'`), `${col} changed`);
    }
    set(() => inv(V))();
    refusedBy(d1, [M.once, 'coord_events: a source or verification event already recorded'], set(() => inv(V)), 'twice');
  }, 'the recorded row and its updates, rolled back');
  // The source ended: refused by the source rule alone.
  d1.raw.prepare('UPDATE coord_artifact_sources SET ended_at = ?1, end_event = ?2 WHERE id = ?3').run(e.at, event(d1, { actor: A,
    action: 'artifact_source_end', kind: K.owned, project_id: p, grant_id: d1.grants.owned, role: 'steward', source_id: src }).id, src);
  refusedBy(d1, M.source, () => insertRow(d1, 'coord_artifact_verifications', base()), 'an ended source');
});

test('AX5 snapshot effect rules alone: one live per reference in every form, none while verified; done and succeeded only with the verification of that event', async () => {
  const x = await scene();
  const { d1, V, src, s, f, a } = x;
  // A second live effect of the reference, from a raw artifact_verify event (a registered producer).
  const ve = event(d1, { actor: B, action: 'artifact_verify', kind: K.owned, project_id: x.p, version_id: s.version_id });
  const copy = (over = {}) => ({ ...effectOf(d1, f), id: newId('f'), created_at: ve.at, create_event: ve.id, state: 'pending', attempts: 0,
    attempt: null, not_before: ve.at, result: null, updated_at: ve.at, last_event: ve.id, ...over });
  const M = { fresh: 'coord_effects: one live snapshot per reference', done: 'coord_effects: a snapshot is done only with its verification',
    succ: 'coord_effect_attempts: a snapshot attempt succeeds only with its verification' };
  everyForm(d1, 'coord_effects', copy(), M.fresh, 'a second live effect');
  assert.ok(without(d1, 'coord_effects_snapshot_fresh', () => insertRow(d1, 'coord_effects', copy())).includes('UNIQUE'),
    'the partial index stands behind the rule');
  // A raw success report without a verification: the attempt rule and the effect rule each refuse it.
  const report = () => {
    const r = event(d1, { actor: V, action: 'effect_report', kind: K.owned, executor_id: V, effect_id: f, attempt_id: a });
    d1.raw.prepare("UPDATE coord_effect_attempts SET outcome = 'succeeded', closed_at = ?1, close_event = ?2 WHERE id = ?3").run(r.at, r.id, a);
    d1.raw.prepare("UPDATE coord_effects SET state = 'done', updated_at = ?1, last_event = ?2 WHERE id = ?3").run(r.at, r.id, f);
  };
  refusedBy(d1, [M.succ, M.done], report, 'no verification');
  assert.ok(without(d1, 'coord_effect_attempts_snapshot_evidence', report).includes(M.done), 'the effect rule alone');
  assert.ok(without(d1, 'coord_effects_snapshot_done', report).includes(M.succ), 'the attempt rule alone');
  // Verified through the operation; then no new live effect while it is current, in every form.
  await applied(snapX(d1, V, f, a, evidenceFor(d1, f, src)));
  everyForm(d1, 'coord_effects', copy({ id: newId('f') }), M.fresh, 'an effect while verified');
});

test('AX6 review and decision evidence rows alone: written by their own event before the record, current, of its version; fixed; the record rules', async () => {
  const d1 = await world();
  const V = await snapshotter(d1);
  const p = await project(d1, B);
  await sourced(d1, p);
  const gD = await appoint(d1, A, D, 'reviewer', K.owned);
  const s = await applied(subjectS(d1, B, p, withRefs(1)));
  const [h] = await verifyAll(d1, s.version_id, V);
  const t = await applied(subjectS(d1, B, p, withRefs(1, { title: 'other' })));
  const [ht] = await verifyAll(d1, t.version_id, V);
  const M = { rSeal: 'coord_review_artifacts: written by a review event before', rCur: 'coord_review_artifacts: a current verification',
    rFresh: 'coord_review_artifacts: already bound', dSeal: 'coord_decision_artifacts: written by a decision event before',
    dCur: 'coord_decision_artifacts: a current verification', dFresh: 'coord_decision_artifacts: already counted',
    rRule: 'coord_reviews: a review binds the current verification' };
  const re = event(d1, { actor: D, action: 'review', kind: K.owned, project_id: p, version_id: s.version_id, review_id: newId('w'),
    digest: get(d1, 'SELECT digest FROM coord_versions WHERE id = ?1', s.version_id).digest, grant_id: gD, role: 'reviewer' });
  accepts(d1, () => insertRow(d1, 'coord_review_artifacts', { review_event: re.id, verification_id: h }));
  refusedBy(d1, M.rCur, () => insertRow(d1, 'coord_review_artifacts', { review_event: re.id, verification_id: ht }), 'another version\'s');
  const ce = event(d1, { actor: B, action: 'consent_grant', kind: K.owned, project_id: p, version_id: s.version_id, consent_id: newId('n'),
    digest: re.digest });
  refusedBy(d1, M.rSeal, () => insertRow(d1, 'coord_review_artifacts', { review_event: ce.id, verification_id: h }), 'a consent event');
  insertRow(d1, 'coord_review_artifacts', { review_event: re.id, verification_id: h });
  everyForm(d1, 'coord_review_artifacts', { review_event: re.id, verification_id: h }, [M.rFresh, M.rSeal], 'twice');
  // The record: with its binding, accepted; without (or binding an invalidated one), refused by the review rule.
  const record = (e, verdict = 'ok') => () => insertRow(d1, 'coord_reviews', { id: e.review_id, version_id: s.version_id, reviewer: D,
    verdict, grant_id: gD, role: 'reviewer', supersedes: null, created_at: e.at, create_event: e.id });
  accepts(d1, record(re), 'bound');
  const bare = event(d1, { ...re, id: newId('e'), key: randomBytes(32).toString('hex'), attempt: randomUUID(), review_id: newId('w') });
  refusedBy(d1, M.rRule, record(bare), 'unbound');
  // Decision rows: by a decide event before its decision, current, of its version.
  const de = event(d1, { actor: A, action: 'decide', kind: K.owned, project_id: p, version_id: s.version_id, decision_id: newId('k'),
    grant_id: d1.grants.owned, role: 'steward' });
  accepts(d1, () => insertRow(d1, 'coord_decision_artifacts', { decide_event: de.id, verification_id: h }));
  refusedBy(d1, M.dCur, () => insertRow(d1, 'coord_decision_artifacts', { decide_event: de.id, verification_id: ht }), 'another version\'s');
  refusedBy(d1, M.dSeal, () => insertRow(d1, 'coord_decision_artifacts', { decide_event: re.id, verification_id: h }), 'a review event');
  insertRow(d1, 'coord_decision_artifacts', { decide_event: de.id, verification_id: h });
  everyForm(d1, 'coord_decision_artifacts', { decide_event: de.id, verification_id: h }, [M.dFresh, M.dSeal], 'twice');
  // Invalidated, the verification binds nothing new.
  await applied(invalidateX(d1, V, h, 'snapshot_missing'));
  const re2 = event(d1, { ...re, id: newId('e'), key: randomBytes(32).toString('hex'), attempt: randomUUID(), review_id: newId('w') });
  refusedBy(d1, M.rCur, () => insertRow(d1, 'coord_review_artifacts', { review_event: re2.id, verification_id: h }), 'invalidated');
  const de2 = event(d1, { ...de, id: newId('e'), key: randomBytes(32).toString('hex'), attempt: randomUUID(), decision_id: newId('k'),
    version_id: t.version_id });
  accepts(d1, () => insertRow(d1, 'coord_decision_artifacts', { decide_event: de2.id, verification_id: ht }), 'current');
  await applied(invalidateX(d1, V, ht, 'snapshot_changed'));
  refusedBy(d1, M.dCur, () => insertRow(d1, 'coord_decision_artifacts', { decide_event: de2.id, verification_id: ht }), 'invalidated');
  for (const table of ['coord_review_artifacts', 'coord_decision_artifacts']) {
    refusedBy(d1, `${table}: never changed`, () => d1.raw.exec(`UPDATE ${table} SET verification_id = verification_id`), table);
    refusedBy(d1, `${table}: never deleted`, () => d1.raw.exec(`DELETE FROM ${table}`), table);
  }
  assert.ok(E && consentC && reviewR && count && nonce);
});

test('AX7 declarations of new versions: at most 25, each locator drive:file/<id> (the relay refuses both first)', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  await sourced(d1, p); // 008F.3 final review: artifact-bearing versions need a live source
  // Raw: a version row declaring 26, written by its own valid creation event (shape and matching rules otherwise hold).
  const s = await applied(subjectS(d1, B, p, withRefs(1)));
  const v = get(d1, 'SELECT * FROM coord_versions WHERE id = ?1', s.version_id);
  refusedBy(d1, ['coord_versions: at most 25 artifact references', 'coord_versions:'], () => insertRow(d1, 'coord_versions',
    { ...v, id: newId('v'), n: 2, parent: v.id, artifacts: 26 }), '26 references');
  assert.ok(A && rows);
});

test('AX8 the source rule alone (008F.3 final review): a snapshot effect only while its own project has a live source, in every form; an end changes nothing recorded', async () => {
  const x = await scene();
  const { d1, p, src, s, g } = x;
  // g's own effect ended, so its reference needs one; a raw artifact_verify event (a registered producer) in its scope.
  await applied(cancelE(d1, A, g, 'pending', 0));
  const ve = event(d1, { actor: B, action: 'artifact_verify', kind: K.owned, project_id: p, version_id: s.version_id });
  const copy = () => ({ ...effectOf(d1, g), id: newId('f'), created_at: ve.at, create_event: ve.id, state: 'pending', attempts: 0,
    attempt: null, not_before: ve.at, result: null, updated_at: ve.at, last_event: ve.id });
  const RULE = 'coord_effects: a snapshot only while its project has a live source';
  // The source ended: refused in every form; with that rule dropped, the same row is accepted (it alone decided).
  const kept = rows(d1, 'SELECT * FROM coord_effects ORDER BY id');
  await applied(endS(d1, A, p, src, d1.grants.owned));
  assert.deepEqual(rows(d1, 'SELECT * FROM coord_effects ORDER BY id'), kept, 'the end changes no effect');
  everyForm(d1, 'coord_effects', copy(), RULE, 'the source ended');
  assert.equal(without(d1, 'coord_effects_snapshot_source', () => insertRow(d1, 'coord_effects', copy())), 'ok', 'that rule alone');
  // Another project's live source does not count for this project.
  const q = await project(d1, B);
  await sourced(d1, q);
  everyForm(d1, 'coord_effects', copy(), RULE, 'another project\'s source');
  // A live source of the project again: accepted.
  await sourced(d1, p, { folder: `drive:folder/${'R'.repeat(24)}` });
  accepts(d1, () => insertRow(d1, 'coord_effects', copy()), 'a live source');
  assert.ok(D && E);
});
