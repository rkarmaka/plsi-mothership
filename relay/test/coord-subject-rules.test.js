// Migration 0007 (008E.2) over the node:sqlite D1 fake: its place, objects and text (SX1), its precondition (SX2), the
// replaced project shape rule keeping its earlier behaviour, compared on version 6 and version 7 stores (SX3), the shape
// and uniqueness of the new events (SX4), and the rules of subjects (SX5), versions (SX6), version content (SX7) and
// contributors (SX8), in every insertion form, against updates and deletes. Raw SQL stands in for a defective statement
// or a bypassed guard. Each refused row breaks one rule only and is checked against that rule's own message, beside a
// positive control (the valid row accepted, then rolled back), so no result depends on the order the database fires its
// rules in. Kinds, ids and handles are synthetic. Evidence: node:sqlite only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fakeD1, migrations, MIGRATIONS } from './d1.js';
import * as states from './coord-states.js';
import { newId } from '../public/_worker.js/coord-ids.js';
import { SCHEMA_VERSION } from '../public/_worker.js/coord.js';
import { leaveProject } from '../public/_worker.js/coord-membership.js';
import { A, B, C, D, DOMAINS, E, F, G, K, applied, cred, doc, get, member, nonce, project, rid, rows, subjectS, world }
  from './coord-synthetic.js';

const MIGRATION = readFileSync(new URL('0007_subjects_versions.sql', MIGRATIONS), 'utf8');
const DIGEST = `sha256:${'ab'.repeat(32)}`;
const BODY = doc({ title: 'raw' });
function migrated(n) {
  const db = fakeD1({ migrate: false });
  for (const f of migrations().slice(0, n)) db.raw.exec(readFileSync(new URL(f, MIGRATIONS), 'utf8'));
  return db;
}
const named = (db, type) => rows(db, "SELECT name, sql FROM sqlite_master WHERE type = ?1 AND name LIKE 'coord_%' ORDER BY name", type);
function insertRow(db, table, row, verb = 'INSERT', tail = '') {
  const names = Object.keys(row);
  db.raw.prepare(`${verb} INTO ${table} (${names.join(', ')}) VALUES (${names.map((_, i) => `?${i + 1}`).join(', ')})${tail}`)
    .run(...Object.values(row));
}
function event(db, fields) {
  const e = { id: newId('e'), key: randomBytes(32).toString('hex'), fingerprint: randomBytes(32).toString('hex'), attempt: randomUUID(),
    at: get(db, 'SELECT unixepoch() AS t').t, ...fields };
  insertRow(db, 'coord_events', e);
  return e;
}
// Whether a change applies (then undone) or is refused, and the refusing rule's message.
function outcome(db, change) {
  db.raw.exec('SAVEPOINT outcome');
  try { change(); return 'ok'; } catch (e) { return e.message; } finally { db.raw.exec('ROLLBACK TO outcome; RELEASE outcome'); }
}
const accepts = (db, change, why) => assert.equal(outcome(db, change), 'ok', why);
const refusedBy = (db, message, change, why) => {
  const got = outcome(db, change);
  assert.ok((Array.isArray(message) ? message : [message]).some((m) => got.includes(m)), `${why}: ${got}`);
};
const MSG = {
  shape: 'coord_events: a scientific field or actor outside its action',
  project: 'coord_events: a project field or actor outside its action',
  fresh: 'coord_events: a subject or version already created',
  sFresh: 'coord_subjects: id or event already used', sMatch: 'coord_subjects: a new subject matches',
  sFixed: 'coord_subjects: never changed', sDelete: 'coord_subjects: never deleted',
  vFresh: 'coord_versions: id, event, number or parent already used', vMatch: 'coord_versions: a new version matches',
  vLine: 'coord_versions: a version follows the previous version', vAuthor: 'coord_versions: the creator is a participant',
  vFixed: 'coord_versions: never changed', vDelete: 'coord_versions: never deleted',
  bFresh: 'coord_version_content: the version already has its content', bMatch: "coord_version_content: written by its version",
  bArt: 'coord_version_content: the version records the artifact references',
  bLoc: 'coord_version_content: an artifact locator is drive:file/<id>', vCap: 'coord_versions: at most 25 artifact references', bFixed: 'coord_version_content: never changed',
  bDelete: 'coord_version_content: never deleted',
  cFresh: 'coord_version_contributors: already a contributor', cMatch: 'coord_version_contributors: written by its version',
  cComplete: 'coord_version_contributors: no more contributors', cEligible: 'coord_version_contributors: an attributed contributor',
  cFixed: 'coord_version_contributors: never changed', cDelete: 'coord_version_contributors: never deleted',
  check: 'CHECK constraint failed', fk: 'FOREIGN KEY constraint failed',
};

// The rows a subject_create or version_create change writes, raw. sEvent: the event of a new subject by r in project p
// (with its version 1); vEvent: the event of a version of subject o.
const sEvent = (d1, p, r, over = {}) => event(d1, { actor: r, action: 'subject_create', kind: K.owned, project_id: p,
  subject_id: newId('o'), version_id: newId('v'), digest: DIGEST, ...over });
const vEvent = (d1, p, o, r, over = {}) => event(d1, { actor: r, action: 'version_create', kind: K.owned, project_id: p,
  subject_id: o, version_id: newId('v'), digest: DIGEST, ...over });
const subjectFrom = (e, over = {}) => ({ id: e.subject_id, project_id: e.project_id, created_by: e.actor, created_at: e.at,
  create_event: e.id, ...over });
const versionFrom = (e, over = {}) => ({ id: e.version_id, subject_id: e.subject_id, n: 1, parent: null, digest: e.digest,
  contributors: 1, artifacts: 0, created_by: e.actor, created_at: e.at, create_event: e.id, ...over });
const contentFrom = (e, over = {}) => ({ version_id: e.version_id, body: BODY, create_event: e.id, ...over });
const contributorFrom = (e, rid, over = {}) => ({ version_id: e.version_id, rid, source: rid === e.actor ? 'creator' : 'attributed',
  create_event: e.id, ...over });
// A world with syn_owned project P (owner B; members C, D, E, F), and project Q (owner G).
async function scene() {
  const d1 = await world();
  const p = await project(d1, B);
  for (const r of [C, D, E, F]) await member(d1, B, p, r);
  const q = await project(d1, G);
  return { d1, p, q };
}
// A complete raw subject with version 1 (contributors: its creator, then attributed), written as the operation does.
function rawSubject(d1, p, r, attributed = []) {
  const e = sEvent(d1, p, r);
  insertRow(d1, 'coord_subjects', subjectFrom(e));
  insertRow(d1, 'coord_versions', versionFrom(e, { contributors: 1 + attributed.length }));
  insertRow(d1, 'coord_version_content', contentFrom(e));
  for (const x of [r, ...attributed]) insertRow(d1, 'coord_version_contributors', contributorFrom(e, x));
  return e;
}

test('SX1 0007 applies after 0006 and records version 7; 0001 to 0006 are unedited; its objects exactly; one rule replaced', () => {
  for (const [f, digest] of [['0001_coord_schema.sql', 'd355d8b1e976386956b893f872a0444f524c7d5aa1769d34bff26ca3e31f102a'],
    ['0002_research_identity.sql', '5b65396c9525b305bb5b0f0c7cdff13c7e8103ca00f2b32afce111c35e168621'],
    ['0003_enrollment_roles.sql', '3592498b165b3b8740a324402b083ea8a7da83d6bd5779a1668b03e7bffc5c58'],
    ['0004_identity_lifecycle.sql', '7c395dbac931f2590849d65400bbca4a7d9c762889b007e5f058781dfced6967'],
    ['0005_projects_membership.sql', 'ac650ab9396414b404bbee7c66081fb3d88f648a3407906c455ff8bd938045de'],
    ['0006_project_roles.sql', '42dbded9bdfc5babb066a962307c7753d6c3e3cc7100607a1151c83c4f1ba6c2']]) {
    assert.equal(createHash('sha256').update(readFileSync(new URL(f, MIGRATIONS))).digest('hex'), digest, f);
  }
  // 0007 is the seventh migration. The whole list and SCHEMA_VERSION exactly are pinned by the latest migration's own test
  // (008E.3: DX1).
  assert.deepEqual(migrations().slice(0, 7), ['0001_coord_schema.sql', '0002_research_identity.sql',
    '0003_enrollment_roles.sql', '0004_identity_lifecycle.sql', '0005_projects_membership.sql', '0006_project_roles.sql',
    '0007_subjects_versions.sql']);
  assert.ok(SCHEMA_VERSION >= 7);
  const v6 = migrated(6);
  const v7 = migrated(7);
  const versions = (db) => rows(db, 'SELECT version FROM coord_schema ORDER BY version').map((r) => r.version);
  assert.deepEqual([versions(v6), versions(v7)], [[1, 2, 3, 4, 5, 6], [1, 2, 3, 4, 5, 6, 7]]);
  const added = (type) => named(v7, type).map((r) => r.name).filter((n) => !named(v6, type).some((r) => r.name === n));
  assert.deepEqual(added('table'), ['coord_subjects', 'coord_version_content', 'coord_version_contributors', 'coord_versions']);
  assert.deepEqual(added('view'), []);
  assert.deepEqual(added('index'), ['coord_events_subject', 'coord_events_version', 'coord_subjects_project',
    'coord_version_contributors_rid']);
  assert.deepEqual(added('trigger'), ['coord_events_science_fresh', 'coord_events_science_shape', 'coord_subjects_fixed',
    'coord_subjects_insert_fresh', 'coord_subjects_insert_matches', 'coord_subjects_no_delete', 'coord_version_content_artifacts',
    'coord_version_content_fixed', 'coord_version_content_insert_fresh', 'coord_version_content_insert_matches',
    'coord_version_content_no_delete', 'coord_version_contributors_complete', 'coord_version_contributors_eligible',
    'coord_version_contributors_fixed', 'coord_version_contributors_insert_fresh', 'coord_version_contributors_insert_matches',
    'coord_version_contributors_no_delete', 'coord_versions_author', 'coord_versions_fixed', 'coord_versions_insert_fresh',
    'coord_versions_insert_matches', 'coord_versions_lineage', 'coord_versions_no_delete']);
  for (const t of added('table')) assert.equal(get(v7, 'SELECT strict FROM pragma_table_list WHERE name = ?1', t).strict, 1, t);
  // Every earlier object keeps its exact definition but the one replaced rule; coord_events gains three columns at its end.
  const replaced = [];
  for (const type of ['table', 'view', 'index', 'trigger']) {
    const after = new Map(named(v7, type).map((r) => [r.name, r.sql]));
    for (const { name, sql } of named(v6, type)) {
      assert.ok(after.has(name), name);
      if (name !== 'coord_events' && after.get(name) !== sql) replaced.push(name);
    }
  }
  assert.deepEqual(replaced, ['coord_events_project_shape']);
  const cols = (db, t) => rows(db, `SELECT name FROM pragma_table_info('${t}')`).map((c) => c.name);
  assert.deepEqual(cols(v7, 'coord_events'), [...cols(v6, 'coord_events'), 'subject_id', 'version_id', 'digest']);
  // The replaced rule differs from 0006's by the two new actions alone.
  const before = named(v6, 'trigger').find((r) => r.name === 'coord_events_project_shape').sql;
  const after = named(v7, 'trigger').find((r) => r.name === 'coord_events_project_shape').sql;
  assert.equal(after.replace(", 'subject_create', 'version_create'))", '))')
    .replace("\n    WHEN NEW.action IN ('subject_create', 'version_create') THEN 1", ''), before);
  // The text: the precondition first; no kind, no time function; nothing written to an earlier table but the actions,
  // the assertion and the schema version; the only drop the replaced rule; no review, consent, decision or outbox.
  assert.ok(MIGRATION.indexOf('INSERT INTO coord_assert') < MIGRATION.indexOf('INSERT INTO coord_actions'));
  assert.doesNotMatch(MIGRATION, /INSERT INTO coord_kinds|unixepoch|\b(datetime|julianday|strftime|date|time)\(|CURRENT_(TIME|DATE|TIMESTAMP)/i);
  assert.deepEqual([...new Set([...MIGRATION.matchAll(/(?:INSERT INTO|(?<!BEFORE )UPDATE|DELETE FROM) (\w+)/g)].map((m) => m[1]))].sort(),
    ['coord_actions', 'coord_assert', 'coord_schema']);
  assert.deepEqual([...MIGRATION.matchAll(/\bDROP\s+(\w+)\s+(\w+)/g)].map((m) => `${m[1]} ${m[2]}`), ['TRIGGER coord_events_project_shape']);
  assert.doesNotMatch(MIGRATION, /CREATE (TABLE|VIEW) \w*(review|consent|decision|outbox|task|ticket|lease|claim|type)/i);
});

test('SX2 0007 runs only over exactly version 6: on another version it aborts first and changes nothing', () => {
  for (const n of [5, 7]) {
    const db = migrated(n);
    const before = db.dump();
    assert.throws(() => db.raw.exec(MIGRATION), /coord_assert/);
    assert.equal(db.dump(), before, `over version ${n}`);
  }
});

test('SX3 the replaced project shape rule: version 6 and version 7 agree on every earlier project action', () => {
  const [v6, v7] = [migrated(6), migrated(7)];
  for (const db of [v6, v7]) db.raw.exec("INSERT INTO coord_kinds (kind) VALUES ('kind_a')");
  const r = (s) => `r_${createHash('sha256').update(s).digest('hex').slice(0, 32)}`;
  const [a, b] = [r('a'), r('b')];
  const p = `p_${'1'.repeat(32)}`;
  const ids = { offer_id: `i_${'2'.repeat(32)}`, membership_id: `m_${'3'.repeat(32)}`, code_id: `c_${'4'.repeat(32)}`,
    grant_id: `g_${'5'.repeat(32)}` };
  const valid = {
    project_create: { subject: a }, member_offer: { subject: b, offer_id: ids.offer_id },
    offer_cancel: { subject: b, offer_id: ids.offer_id }, member_join: { subject: a, offer_id: ids.offer_id, membership_id: ids.membership_id },
    member_leave: { subject: a, membership_id: ids.membership_id }, member_remove: { subject: b, membership_id: ids.membership_id },
    project_code_issue: { subject: b, role: 'reviewer', code_id: ids.code_id, grant_id: ids.grant_id },
    project_code_cancel: { code_id: ids.code_id }, project_role_grant: { subject: a, role: 'reviewer', code_id: ids.code_id, grant_id: ids.grant_id },
    project_role_revoke: { subject: b, role: 'reviewer', grant_id: ids.grant_id }, project_role_renounce: { subject: a, role: 'reviewer', grant_id: ids.grant_id },
  };
  const variants = [{}, { project_id: null }, { kind: null }, { actor: 'bootstrap' }, { subject: null }, { subject: a }, { subject: b },
    { role: 'steward' }, { role: null }, { code_id: ids.code_id }, { code_id: null }, { grant_id: ids.grant_id }, { grant_id: null },
    { commitment: 'c'.repeat(64) }, { offer_id: ids.offer_id }, { offer_id: null }, { membership_id: ids.membership_id },
    { membership_id: null }];
  let compared = 0;
  for (const [action, fields] of Object.entries(valid)) {
    for (const v of variants) {
      const ev = { actor: a, action, kind: 'kind_a', project_id: p, ...fields, ...v };
      // Accepted or refused alike (which rule's message comes first depends on firing order, so it is not compared).
      const [x, y] = [v6, v7].map((db) => outcome(db, () => event(db, ev)));
      assert.equal(x === 'ok', y === 'ok', `${action} ${JSON.stringify(v)}: v6 ${x} / v7 ${y}`);
      compared += 1;
    }
    assert.equal(outcome(v7, () => event(v7, { actor: a, action, kind: 'kind_a', project_id: p, ...fields })), 'ok', action);
  }
  // Every earlier action outside the project lane is unaffected as well: it still names no project.
  for (const action of ['code_issue', 'role_grant', 'enroll', 'restrict']) {
    const [x, y] = [v6, v7].map((db) => outcome(db, () => event(db, { actor: a, action, kind: 'kind_a', project_id: p })));
    assert.equal(x === 'ok', y === 'ok', action);
    assert.notEqual(y, 'ok', action);
  }
  assert.ok(compared >= 190);
});

test('SX4 the new events: three fields on their two actions only, by a research identity, unique per record', async () => {
  const { d1, p } = await scene();
  const base = { actor: B, kind: K.owned, project_id: p, subject_id: newId('o'), version_id: newId('v'), digest: DIGEST };
  for (const action of ['subject_create', 'version_create']) {
    accepts(d1, () => event(d1, { ...base, action }), action);
    for (const [message, over] of [
      [MSG.shape, { subject_id: null }], [MSG.shape, { version_id: null }], [MSG.shape, { digest: null }],
      [MSG.shape, { actor: 'bootstrap' }], [MSG.shape, { kind: null }], [MSG.shape, { subject: B }], [MSG.shape, { subject: C }],
      [MSG.shape, { role: 'reviewer' }], [MSG.shape, { code_id: newId('c') }], [MSG.shape, { grant_id: newId('g') }],
      [MSG.shape, { commitment: 'c'.repeat(64) }], [MSG.project, { project_id: null }], [MSG.project, { offer_id: newId('i') }],
      [MSG.project, { membership_id: newId('m') }], [MSG.check, { digest: DIGEST.toUpperCase() }],
      [MSG.check, { digest: `sha256:${'ab'.repeat(31)}` }], [MSG.check, { digest: 'ab'.repeat(32) }],
      [MSG.check, { subject_id: newId('v') }], [MSG.check, { version_id: newId('o') }]]) {
      refusedBy(d1, message, () => event(d1, { ...base, action, ...over }), `${action} ${JSON.stringify(over)}`);
    }
    // The operator breaks two rules, this shape and 0004's lifecycle shape, each refusing it alone.
    refusedBy(d1, [MSG.shape, 'coord_events: a lifecycle field or actor'], () => event(d1, { ...base, action, actor: 'operator' }),
      `${action} by the operator`);
  }
  // The fields belong to these actions alone (a fresh project id, so 0005's one-creation rule has nothing to refuse).
  for (const [action, extra] of [['project_create', { project_id: newId('p') }],
    ['member_leave', { subject: B, membership_id: newId('m') }]]) {
    for (const f of ['subject_id', 'version_id', 'digest']) {
      refusedBy(d1, MSG.shape, () => event(d1, { actor: B, action, kind: K.owned, project_id: p, ...extra, [f]: base[f] }), `${action} ${f}`);
    }
  }
  // One creating event per subject and per version, across both actions.
  const first = event(d1, { ...base, action: 'subject_create' });
  refusedBy(d1, MSG.fresh, () => event(d1, { ...base, action: 'subject_create', version_id: newId('v') }), 'a subject twice');
  refusedBy(d1, MSG.fresh, () => event(d1, { ...base, action: 'subject_create', subject_id: newId('o') }), 'a version twice');
  refusedBy(d1, MSG.fresh, () => event(d1, { ...base, action: 'version_create' }), 'version 1 again');
  accepts(d1, () => event(d1, { ...base, action: 'version_create', version_id: newId('v') }), 'a later version of the subject');
  // Before conflict resolution: a REPLACE would otherwise delete the earlier event, which no delete rule would see.
  const replace = (over) => insertRow(d1, 'coord_events', { id: newId('e'), key: randomBytes(32).toString('hex'),
    fingerprint: randomBytes(32).toString('hex'), attempt: randomUUID(), at: first.at, ...base, ...over }, 'INSERT OR REPLACE');
  refusedBy(d1, MSG.fresh, () => replace({ action: 'subject_create', version_id: newId('v') }), 'REPLACE a subject event');
  refusedBy(d1, MSG.fresh, () => replace({ action: 'version_create' }), 'REPLACE a version event');
  assert.equal(get(d1, 'SELECT id FROM coord_events WHERE id = ?1', first.id).id, first.id);
});

test('SX5 subjects: bound to their creating event and project, never changed, never deleted, in every insertion form', async () => {
  const { d1, p, q } = await scene();
  const e = sEvent(d1, p, B);
  accepts(d1, () => insertRow(d1, 'coord_subjects', subjectFrom(e)), 'the valid row');
  for (const [message, over] of [[MSG.sMatch, { created_by: C }], [MSG.sMatch, { created_at: e.at + 1 }],
    [MSG.sMatch, { project_id: q }], [MSG.sMatch, { id: newId('o') }],
    [[MSG.sMatch, MSG.fk], { project_id: `p_${'9'.repeat(32)}` }], // an unknown project: the rule joins it, and the key
    [[MSG.check, MSG.sMatch], { id: newId('v') }]]) { // a malformed id: the CHECK, and no event names it
    refusedBy(d1, message, () => insertRow(d1, 'coord_subjects', subjectFrom(e, over)), JSON.stringify(over));
  }
  // The event must be this subject's subject_create, of the project's kind.
  for (const [why, ev] of [['a version_create', vEvent(d1, p, e.subject_id, B, { subject_id: newId('o') })],
    ['another kind', sEvent(d1, p, B, { kind: K.shared })]]) {
    refusedBy(d1, MSG.sMatch, () => insertRow(d1, 'coord_subjects', subjectFrom(ev)), why);
  }
  insertRow(d1, 'coord_subjects', subjectFrom(e));
  for (const verb of ['INSERT', 'INSERT OR REPLACE', 'REPLACE', 'INSERT OR IGNORE']) {
    refusedBy(d1, MSG.sFresh, () => insertRow(d1, 'coord_subjects', subjectFrom(e), verb), verb);
  }
  refusedBy(d1, MSG.sFresh, () => insertRow(d1, 'coord_subjects', subjectFrom(e), 'INSERT',
    ' ON CONFLICT (id) DO UPDATE SET created_by = excluded.created_by'), 'upsert');
  for (const set of ["created_by = 'r_x'", 'created_at = 0', `project_id = '${q}'`, 'id = id']) {
    refusedBy(d1, MSG.sFixed, () => d1.raw.exec(`UPDATE coord_subjects SET ${set}`), set);
  }
  refusedBy(d1, MSG.sDelete, () => d1.raw.exec('DELETE FROM coord_subjects'), 'delete');
});

test('SX6 versions: their event, subject, project and kind; exact lineage; a participant creator; immutable', async () => {
  const { d1, p, q } = await scene();
  const e = rawSubject(d1, p, B); // version 1 of subject o
  const o = e.subject_id;
  // Version 2: valid as the operation writes it.
  const e2 = vEvent(d1, p, o, C);
  const v2 = (over = {}) => versionFrom(e2, { n: 2, parent: e.version_id, ...over });
  accepts(d1, () => insertRow(d1, 'coord_versions', v2()), 'version 2');
  for (const [message, over] of [
    [MSG.vMatch, { created_by: D }], [MSG.vMatch, { created_at: e2.at + 1 }], [MSG.vMatch, { digest: `sha256:${'cd'.repeat(32)}` }],
    [MSG.vMatch, { id: newId('v') }], [MSG.vMatch, { create_event: vEvent(d1, p, o, C).id }], // another version's event
    [MSG.vLine, { n: 3 }], [MSG.check, { n: 0 }], [MSG.check, { contributors: 0 }],
    [MSG.check, { contributors: 22 }], [MSG.check, { artifacts: -1 }],
    // each refused by two independent checks: the number without a parent (the CHECK and the lineage rule), an unknown
    // parent (the lineage rule and the key), a malformed digest (no event can carry one, so the event binding too)
    [[MSG.check, MSG.vLine], { parent: null }], [[MSG.vLine, MSG.fk], { parent: `v_${'9'.repeat(32)}` }],
    [[MSG.check, MSG.vMatch], { digest: 'ab'.repeat(32) }]]) {
    refusedBy(d1, message, () => insertRow(d1, 'coord_versions', v2(over)), JSON.stringify(over));
  }
  // The event's scope: another project or kind on the event, or a subject_create for a later version.
  refusedBy(d1, MSG.vMatch, () => insertRow(d1, 'coord_versions', versionFrom(vEvent(d1, q, o, C), { n: 2, parent: e.version_id })),
    'the event names another project');
  refusedBy(d1, MSG.vMatch, () => insertRow(d1, 'coord_versions', versionFrom(vEvent(d1, p, o, C, { kind: K.shared }),
    { n: 2, parent: e.version_id })), 'the event names another kind');
  // A subject_create naming an existing subject is refused as an event already (SX4); with that rule dropped in a
  // labelled step, the version rule refuses one as the creator of a version 2 on its own.
  refusedBy(d1, MSG.vMatch, () => {
    d1.raw.exec('DROP TRIGGER coord_events_science_fresh'); // isolation steps, rolled back with the rest
    d1.raw.exec('DROP INDEX coord_events_subject');
    insertRow(d1, 'coord_versions', versionFrom(sEvent(d1, p, C, { subject_id: o }), { n: 2, parent: e.version_id }));
  }, 'a subject_create for version 2');
  // Version 1 only from its subject's own creating event: a version 1 of an existing subject from another event, and a
  // version_create claiming number 1, are refused.
  const other = rawSubject(d1, p, D);
  const bare = sEvent(d1, p, D); // a subject with no version yet, so no other rule has anything to refuse
  insertRow(d1, 'coord_subjects', subjectFrom(bare));
  refusedBy(d1, MSG.vMatch, () => insertRow(d1, 'coord_versions', versionFrom(vEvent(d1, p, bare.subject_id, D))),
    'version_create as number 1');
  refusedBy(d1, MSG.vMatch, () => {
    d1.raw.exec('DROP TRIGGER coord_events_science_fresh; DROP INDEX coord_events_subject'); // isolation, rolled back
    insertRow(d1, 'coord_versions', versionFrom(sEvent(d1, p, D, { subject_id: bare.subject_id })));
  }, 'another subject_create for the subject');
  // A version 1 never names a parent (the CHECK alone: its event, subject and creator are its own).
  const lone = sEvent(d1, p, D);
  insertRow(d1, 'coord_subjects', subjectFrom(lone));
  accepts(d1, () => insertRow(d1, 'coord_versions', versionFrom(lone)), 'version 1 of a new subject');
  refusedBy(d1, MSG.check, () => insertRow(d1, 'coord_versions', versionFrom(lone, { parent: e.version_id })), 'version 1 with a parent');
  // The event's subject: a version_create naming another subject of the same project writes no version here.
  refusedBy(d1, MSG.vMatch, () => insertRow(d1, 'coord_versions', versionFrom(vEvent(d1, p, other.subject_id, C),
    { subject_id: o, n: 2, parent: e.version_id })), 'an event naming another subject of the project');
  // Lineage: the parent is the exact previous version of the same subject.
  refusedBy(d1, MSG.vLine, () => insertRow(d1, 'coord_versions', v2({ parent: other.version_id })), 'a parent of another subject');
  // Authorship: the creator is the owner or a live member when the version is written.
  const nonMember = vEvent(d1, p, o, A);
  refusedBy(d1, MSG.vAuthor, () => insertRow(d1, 'coord_versions', versionFrom(nonMember, { n: 2, parent: e.version_id })), 'A');
  const mF = get(d1, 'SELECT id FROM coord_memberships WHERE rid = ?1', F).id;
  await applied(leaveProject(d1, DOMAINS, await cred(F), { kind: K.owned, project_id: p, membership_id: mF, nonce: nonce() }));
  const former = vEvent(d1, p, o, F);
  refusedBy(d1, MSG.vAuthor, () => insertRow(d1, 'coord_versions', versionFrom(former, { n: 2, parent: e.version_id })), 'F left');
  accepts(d1, () => insertRow(d1, 'coord_versions', versionFrom(vEvent(d1, p, o, B), { n: 2, parent: e.version_id })), 'the owner');
  // Taken keys, in every insertion form: the same row again, another version 2, a second child of version 1.
  insertRow(d1, 'coord_versions', v2());
  const e3 = vEvent(d1, p, o, D);
  for (const verb of ['INSERT', 'INSERT OR REPLACE', 'REPLACE', 'INSERT OR IGNORE']) {
    refusedBy(d1, MSG.vFresh, () => insertRow(d1, 'coord_versions', v2(), verb), `${verb} the same`);
    refusedBy(d1, MSG.vFresh, () => insertRow(d1, 'coord_versions', versionFrom(e3, { n: 2, parent: e.version_id }), verb),
      `${verb} a second version 2`);
  }
  refusedBy(d1, MSG.vFresh, () => insertRow(d1, 'coord_versions', versionFrom(e3, { n: 2, parent: e.version_id }), 'INSERT',
    ' ON CONFLICT DO UPDATE SET digest = excluded.digest'), 'upsert');
  accepts(d1, () => insertRow(d1, 'coord_versions', versionFrom(e3, { n: 3, parent: e2.version_id })), 'version 3 after 2');
  for (const set of ['n = n + 1', 'parent = NULL', `digest = '${DIGEST}'`, 'contributors = contributors', 'artifacts = 1',
    "created_by = 'r_x'", 'subject_id = subject_id']) {
    refusedBy(d1, MSG.vFixed, () => d1.raw.exec(`UPDATE coord_versions SET ${set}`), set);
  }
  refusedBy(d1, MSG.vDelete, () => d1.raw.exec(`DELETE FROM coord_versions WHERE id = '${e2.version_id}'`), 'delete');
});

test('SX7 version content: written once by its version\'s own event, its artifact count, at most 16 KiB of a JSON object', async () => {
  const { d1, p } = await scene();
  const e = sEvent(d1, p, B);
  insertRow(d1, 'coord_subjects', subjectFrom(e));
  insertRow(d1, 'coord_versions', versionFrom(e, { artifacts: 1 }));
  // 008F.3 (0010): each locator of new content is of the one class, drive:file/<id>.
  const L = (s) => `drive:file/${s.repeat(20)}`;
  const art = doc({ artifacts: [{ name: 'a', locator: L('a') }] });
  accepts(d1, () => insertRow(d1, 'coord_version_content', contentFrom(e, { body: art })), 'the valid row');
  const other = sEvent(d1, p, B);
  for (const [message, over] of [[MSG.bMatch, { create_event: other.id }], [MSG.bArt, { body: BODY }],
    [MSG.bArt, { body: doc({ artifacts: [{ locator: L('b') }, { locator: L('c') }] }) }],
    [MSG.bLoc, { body: doc({ artifacts: [{ name: 'a', locator: 'x:y' }] }) }],
    [MSG.bLoc, { body: doc({ artifacts: [{ name: 'a', locator: `${L('d')}?q` }] }) }],
    [MSG.bLoc, { body: doc({ artifacts: [{ name: 'a' }] }) }],
    [MSG.check, { body: doc({ artifacts: [{ name: 'a', locator: L('a') }], pad: 'x'.repeat(16384) }) }],
    [[MSG.bMatch, MSG.bArt, MSG.fk], { version_id: newId('v') }]]) { // an unknown version: every rule that joins it
    refusedBy(d1, message, () => insertRow(d1, 'coord_version_content', contentFrom(e, { body: art, ...over })),
      JSON.stringify(over).slice(0, 60));
  }
  refusedBy(d1, ['malformed JSON', MSG.check], () => insertRow(d1, 'coord_version_content', contentFrom(e, { body: '{"a":' })),
    'invalid JSON');
  // Not an object, against a version that declares no artifact (so its count rule holds): the CHECK alone.
  const e0 = sEvent(d1, p, B);
  insertRow(d1, 'coord_subjects', subjectFrom(e0));
  insertRow(d1, 'coord_versions', versionFrom(e0));
  accepts(d1, () => insertRow(d1, 'coord_version_content', contentFrom(e0)), 'an object');
  for (const body of ['[1]', '"text"', '12', 'null', '[{"artifacts":[]}]']) {
    refusedBy(d1, MSG.check, () => insertRow(d1, 'coord_version_content', contentFrom(e0, { body })), body);
  }
  // The size bound is in UTF-8 bytes: 16,384 accepted, 16,385 refused.
  const head = `{"artifacts":[{"name":"a","locator":"${L('a')}"}],"pad":"`; // 008F.3: a locator of the one class
  const sized = (n) => `${head}${'é'.repeat(Math.floor((n - head.length - 2) / 2))}${'x'.repeat((n - head.length - 2) % 2)}"}`;
  assert.equal(Buffer.byteLength(sized(16384)), 16384);
  accepts(d1, () => insertRow(d1, 'coord_version_content', contentFrom(e, { body: sized(16384) })), '16,384 bytes');
  refusedBy(d1, MSG.check, () => insertRow(d1, 'coord_version_content', contentFrom(e, { body: sized(16385) })), '16,385 bytes');
  insertRow(d1, 'coord_version_content', contentFrom(e, { body: art }));
  for (const verb of ['INSERT', 'INSERT OR REPLACE', 'REPLACE', 'INSERT OR IGNORE']) {
    refusedBy(d1, MSG.bFresh, () => insertRow(d1, 'coord_version_content', contentFrom(e, { body: art }), verb), verb);
  }
  refusedBy(d1, MSG.bFresh, () => insertRow(d1, 'coord_version_content', contentFrom(e, { body: art }), 'INSERT',
    ' ON CONFLICT DO UPDATE SET body = excluded.body'), 'upsert');
  refusedBy(d1, MSG.bFixed, () => d1.raw.exec(`UPDATE coord_version_content SET body = '${art}'`), 'update');
  refusedBy(d1, MSG.bDelete, () => d1.raw.exec('DELETE FROM coord_version_content'), 'delete');
});

test('SX8 contributors: by the version\'s own event, the creator as creator, eligible participants, never beyond the set', async () => {
  const { d1, p } = await scene(); // P: owner B; members C, D, E, F; G owns Q
  const e = sEvent(d1, p, C);
  insertRow(d1, 'coord_subjects', subjectFrom(e));
  insertRow(d1, 'coord_versions', versionFrom(e, { contributors: 3 }));
  insertRow(d1, 'coord_version_content', contentFrom(e));
  const add = (rid, over = {}, verb = 'INSERT', tail = '') => insertRow(d1, 'coord_version_contributors',
    contributorFrom(e, rid, over), verb, tail);
  accepts(d1, () => add(C), 'the creator');
  accepts(d1, () => add(B), 'the owner, attributed');
  accepts(d1, () => add(D), 'a member, attributed');
  const other = sEvent(d1, p, C);
  for (const [message, rid, over] of [[MSG.cMatch, D, { create_event: other.id }], [MSG.cMatch, D, { source: 'creator' }],
    [MSG.cMatch, C, { source: 'attributed' }], [[MSG.check, MSG.cMatch], D, { source: 'consented' }],
    [[MSG.cMatch, MSG.cEligible, MSG.fk], D, { version_id: newId('v') }]]) { // an unknown version: every rule that joins it
    refusedBy(d1, message, () => add(rid, over), `${rid} ${JSON.stringify(over)}`);
  }
  // Eligibility, each the only failing condition: a non-participant (G owns another project; A a kind steward), and
  // members that are suspended, revoked or restricted in the kind; a restriction in another kind is not counted.
  for (const r of [G, A]) refusedBy(d1, MSG.cEligible, () => add(r), r);
  // A former member: it left the project, so it is no participant now.
  const H = rid('former');
  states.addIdentity(d1, H, 'former');
  const mH = await member(d1, B, p, H);
  accepts(d1, () => add(H), 'a member, before leaving');
  await applied(leaveProject(d1, DOMAINS, await cred(H), { kind: K.owned, project_id: p, membership_id: mH, nonce: nonce() }));
  refusedBy(d1, MSG.cEligible, () => add(H), 'a former member');
  states.restrict(d1, D, K.shared);
  accepts(d1, () => add(D), 'restricted elsewhere');
  states.restrict(d1, D, K.owned);
  refusedBy(d1, MSG.cEligible, () => add(D), 'restricted in the kind');
  states.suspend(d1, E);
  refusedBy(d1, MSG.cEligible, () => add(E), 'suspended');
  states.revoke(d1, F);
  refusedBy(d1, MSG.cEligible, () => add(F), 'revoked');
  states.lift(d1, D, K.owned);
  // The set as declared (3): its rows written, one more is refused in every form, and nothing changes or is deleted.
  add(C);
  add(B);
  add(D);
  states.reinstate(d1, E);
  for (const verb of ['INSERT', 'INSERT OR REPLACE', 'REPLACE', 'INSERT OR IGNORE']) {
    refusedBy(d1, [MSG.cComplete, MSG.cFresh], () => add(B, {}, verb), `${verb} again`);
    refusedBy(d1, MSG.cComplete, () => add(E, {}, verb), `${verb} an eligible extra`);
  }
  refusedBy(d1, [MSG.cComplete, MSG.cFresh], () => add(B, {}, 'INSERT', ' ON CONFLICT DO UPDATE SET source = excluded.source'),
    'upsert');
  // Each rule alone: a duplicate below the declared count is refused as a duplicate.
  const e2 = sEvent(d1, p, C);
  insertRow(d1, 'coord_subjects', subjectFrom(e2));
  insertRow(d1, 'coord_versions', versionFrom(e2, { contributors: 3 }));
  insertRow(d1, 'coord_version_contributors', contributorFrom(e2, C));
  refusedBy(d1, MSG.cFresh, () => insertRow(d1, 'coord_version_contributors', contributorFrom(e2, C)), 'a duplicate');
  for (const set of ["source = 'attributed'", `rid = '${E}'`, `version_id = '${e2.version_id}'`, 'create_event = create_event']) {
    refusedBy(d1, MSG.cFixed, () => d1.raw.exec(`UPDATE coord_version_contributors SET ${set} WHERE version_id = '${e.version_id}'`), set);
  }
  refusedBy(d1, MSG.cDelete, () => d1.raw.exec('DELETE FROM coord_version_contributors'), 'delete');
  // The operation's rows pass every rule as written (a positive control through the operation itself).
  await applied(subjectS(d1, B, p, doc({ k: 1 }), { contributors: [C, D].sort() }));
});
