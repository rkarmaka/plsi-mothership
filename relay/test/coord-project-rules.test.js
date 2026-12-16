// Migration 0006 (008E.1b) over the node:sqlite D1 fake: its place and objects (PX1, PX2), the three replaced rules
// keeping their earlier behaviour, compared on version 5 and version 6 stores (PX3), the shape of the new events (PX4),
// project role codes (PX5), project grants and the escalation they must never allow, in every insertion form (PX6), the
// views and the voidable set (PX7), the issuer side of a membership (PX8), and the issuer side of a project grant: the
// code's issuer an effective kind steward through the exact issuing grant (PX9). Raw SQL stands in for a defective
// statement or a bypassed guard; each refusal has a positive control (the same row accepted, then rolled back) so that it
// is refused for the reason the test names. Kinds, ids and handles are synthetic. Evidence: node:sqlite only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fakeD1, migrations, MIGRATIONS } from './d1.js';
import * as states from './coord-states.js';
import { codeDigest } from '../public/_worker.js/coord-codes.js';
import { newId } from '../public/_worker.js/coord-ids.js';
import { SCHEMA_VERSION } from '../public/_worker.js/coord.js';
import { createProject } from '../public/_worker.js/coord-projects.js';
import { acceptOffer, offerMembership } from '../public/_worker.js/coord-membership.js';
import { issueRoleCode } from '../public/_worker.js/coord-issue.js';
import { revokeRole } from '../public/_worker.js/coord-roles.js';
import { liftRestriction, restrictIdentity } from '../public/_worker.js/coord-restrict.js';
import { reinstateIdentity, suspendIdentity } from '../public/_worker.js/coord-suspend.js';
import { revokeIdentity } from '../public/_worker.js/coord-revoke.js';
import { grantEffective } from '../public/_worker.js/coord-authority.js';
import { A, B, C, D, DOMAINS, E, ENV, F, G, K, OS, S, T0, UNKNOWN, applied, appoint, appointP, count, cred, get, ident, issueP, nonce,
  redeemP, refused, rewriting, rid, rows, sha, unchanged, world } from './coord-synthetic.js';

const TTL = 72 * 3600;
const MIGRATION = readFileSync(new URL('0006_project_roles.sql', MIGRATIONS), 'utf8');
function migrated(n) {
  const db = fakeD1({ migrate: false });
  for (const f of migrations().slice(0, n)) db.raw.exec(readFileSync(new URL(f, MIGRATIONS), 'utf8'));
  return db;
}
const named = (db, type) => rows(db, "SELECT name, sql FROM sqlite_master WHERE type = ?1 AND name LIKE 'coord_%' ORDER BY name", type);

// Raw rows: an event with fresh request fields at the service clock, and an insertion in a chosen form.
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
// A change that must apply, undone at once: the positive control of a refusal built from the same rows.
function probe(db, change) {
  db.raw.exec('SAVEPOINT probe');
  try { change(); } finally { db.raw.exec('ROLLBACK TO probe; RELEASE probe'); }
}
// Whether a change applies (then undone) or is refused, and why.
function outcome(db, change) {
  db.raw.exec('SAVEPOINT outcome');
  try { change(); return 'ok'; } catch (e) { return `refused: ${e.message}`; } finally {
    db.raw.exec('ROLLBACK TO outcome; RELEASE outcome');
  }
}

// A project role code written raw with its issuing event (defaults: A through syn_owned's grant, reviewer, for rid).
// Returns {id, text, event}.
async function rawCode(d1, { p, r, role = 'reviewer', kind = K.owned, issuer = A, grant = d1.grants.owned, ...over }) {
  const text = `plsc1-r-${randomBytes(16).toString('hex')}`;
  const e = event(d1, { actor: issuer, action: 'project_code_issue', subject: r, kind, role, code_id: newId('c'), grant_id: grant,
    project_id: p, ...(over.event ?? {}) });
  insertRow(d1, 'coord_codes', { id: e.code_id, digest: await codeDigest(text), type: 'role', kind, role, rid: r, issuer_grant: grant,
    issue_event: e.id, issued_at: e.at, expires_at: e.at + TTL, state: 'outstanding', project_id: p, ...(over.code ?? {}) });
  return { id: e.code_id, text, event: e };
}
// The grant row and redemption event of code c for its bound identity (the operation writes these two, then closes the
// code).
const grantEvent = (d1, c, over = {}) => event(d1, { actor: c.r, action: 'project_role_grant', subject: c.r, kind: c.kind, role: c.role,
  code_id: c.id, grant_id: newId('g'), project_id: c.p, ...over });
const grantFrom = (e, over = {}) => ({ id: e.grant_id, rid: e.subject, role: e.role, project_id: e.project_id, kind: e.kind, code_id: e.code_id,
  granted_at: e.at, grant_event: e.id, ...over });

test('PX1 0006 applies after 0005 and records version 6; 0001 to 0005 are unedited; its objects exactly; three rules replaced; its text', () => {
  for (const [f, digest] of [['0001_coord_schema.sql', 'd355d8b1e976386956b893f872a0444f524c7d5aa1769d34bff26ca3e31f102a'],
    ['0002_research_identity.sql', '5b65396c9525b305bb5b0f0c7cdff13c7e8103ca00f2b32afce111c35e168621'],
    ['0003_enrollment_roles.sql', '3592498b165b3b8740a324402b083ea8a7da83d6bd5779a1668b03e7bffc5c58'],
    ['0004_identity_lifecycle.sql', '7c395dbac931f2590849d65400bbca4a7d9c762889b007e5f058781dfced6967'],
    ['0005_projects_membership.sql', 'ac650ab9396414b404bbee7c66081fb3d88f648a3407906c455ff8bd938045de']]) {
    assert.equal(createHash('sha256').update(readFileSync(new URL(f, MIGRATIONS))).digest('hex'), digest, f);
  }
  // 0006 is the sixth migration. The whole list and SCHEMA_VERSION exactly are pinned by the latest migration's own test
  // (008E.2: SX1).
  assert.deepEqual(migrations().slice(0, 6), ['0001_coord_schema.sql', '0002_research_identity.sql',
    '0003_enrollment_roles.sql', '0004_identity_lifecycle.sql', '0005_projects_membership.sql', '0006_project_roles.sql']);
  assert.ok(SCHEMA_VERSION >= 6);
  const v5 = migrated(5);
  const v6 = migrated(6);
  const versions = (db) => rows(db, 'SELECT version FROM coord_schema ORDER BY version').map((r) => r.version);
  assert.deepEqual([versions(v5), versions(v6)], [[1, 2, 3, 4, 5], [1, 2, 3, 4, 5, 6]]);
  const added = (type) => named(v6, type).map((r) => r.name).filter((n) => !named(v5, type).some((r) => r.name === n));
  assert.deepEqual(added('table'), ['coord_project_roles']);
  assert.deepEqual(added('view'), ['coord_effective_project_roles', 'coord_project_authority']);
  assert.deepEqual(added('index'), ['coord_codes_project', 'coord_project_roles_live']);
  assert.deepEqual(added('trigger'), ['coord_codes_project_fixed', 'coord_memberships_issuer_standing', 'coord_project_roles_end_matches',
    'coord_project_roles_end_once', 'coord_project_roles_fixed', 'coord_project_roles_insert_fresh', 'coord_project_roles_insert_matches',
    'coord_project_roles_no_delete', 'coord_project_roles_void_code', 'coord_roles_project_code', 'coord_roles_project_id']);
  assert.equal(get(v6, "SELECT strict FROM pragma_table_list WHERE name = 'coord_project_roles'").strict, 1);
  // Every earlier object keeps its exact definition but the three replaced rules, which keep their names; coord_codes gains
  // project_id at its end, coord_events nothing.
  const replaced = [];
  for (const type of ['table', 'view', 'index', 'trigger']) {
    const after = new Map(named(v6, type).map((r) => [r.name, r.sql]));
    for (const { name, sql } of named(v5, type)) {
      assert.ok(after.has(name), name);
      if (name !== 'coord_codes' && after.get(name) !== sql) replaced.push(name);
    }
  }
  assert.deepEqual(replaced.sort(), ['coord_codes_close_matches', 'coord_codes_insert_matches', 'coord_events_project_shape']);
  const cols = (db, t) => rows(db, `SELECT name FROM pragma_table_info('${t}')`).map((c) => c.name);
  assert.deepEqual(cols(v6, 'coord_codes'), [...cols(v5, 'coord_codes'), 'project_id']);
  assert.deepEqual(cols(v6, 'coord_events'), cols(v5, 'coord_events'));
  // The text: the precondition first; no kind, no time function; nothing written to the code, grant, void or
  // initialization tables; the only drops are the three replaced rules; the version last.
  assert.ok(MIGRATION.indexOf('INSERT INTO coord_assert') < MIGRATION.indexOf('INSERT INTO coord_actions'));
  assert.doesNotMatch(MIGRATION, /INSERT INTO coord_kinds|unixepoch|\b(datetime|julianday|strftime|date|time)\(|CURRENT_(TIME|DATE|TIMESTAMP)/i);
  assert.doesNotMatch(MIGRATION, /(INSERT INTO|UPDATE|DELETE FROM) coord_(roles|codes|code_voids|kind_init|project_roles|memberships)\b/);
  assert.deepEqual([...MIGRATION.matchAll(/\bDROP\s+(\w+)\s+(\w+)/g)].map((m) => `${m[1]} ${m[2]}`).sort(),
    ['TRIGGER coord_codes_close_matches', 'TRIGGER coord_codes_insert_matches', 'TRIGGER coord_events_project_shape']);
  assert.doesNotMatch(MIGRATION, /executor'\)|'executor'/);
});

test('PX2 0006 runs only on a store exactly at version 5: over version 4, or a second time, it aborts first and changes nothing', () => {
  for (const n of [4, 6]) {
    const db = migrated(n);
    const before = JSON.stringify(rows(db, 'SELECT type, name, sql FROM sqlite_master ORDER BY name')) + db.dump();
    assert.throws(() => db.raw.exec(MIGRATION), /coord_assert/, `at ${n}`);
    assert.equal(JSON.stringify(rows(db, 'SELECT type, name, sql FROM sqlite_master ORDER BY name')) + db.dump(), before, `at ${n}`);
  }
});

// PX3: the same scenario, written with fixed ids on a version 5 and on a version 6 store; each case is then applied to
// both and undone, and must apply on both or be refused on both. Ids, keys and attempts come from labels, so the two
// stores hold the same rows.
const fid = (prefix, label) => `${prefix}_${sha(`px3 ${label}`).slice(0, 32)}`;
const fuuid = (label) => { const h = sha(`px3 uuid ${label}`); return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20, 32)}`; };
const fevent = (db, label, fields) => { const e = { id: fid('e', label), key: sha(`k ${label}`), fingerprint: sha(`f ${label}`),
  attempt: fuuid(label), at: T0, ...fields }; insertRow(db, 'coord_events', e); return e; };
const FX = Object.freeze({ a: rid('px3 a'), b: rid('px3 b'), c: rid('px3 c'), d: rid('px3 d'), e: rid('px3 e') });
function px3Base(db) {
  db.control.now = T0;
  db.raw.exec("INSERT INTO coord_kinds (kind) VALUES ('kind_a'), ('kind_b'), ('kind_c')");
  for (const [r, h] of Object.entries(FX)) states.addIdentity(db, h, `px3${r}`);
  const code = (label, row) => insertRow(db, 'coord_codes', { id: fid('c', label), digest: sha(`d ${label}`), issued_at: T0,
    expires_at: T0 + 3600, state: 'outstanding', ...row });
  const close = (label, ev) => db.raw.prepare("UPDATE coord_codes SET state = 'redeemed', closed_at = ?1, close_event = ?2 WHERE id = ?3")
    .run(T0, ev.id, fid('c', label));
  for (const [kind, r] of [['kind_a', FX.a], ['kind_b', FX.d]]) { // initialization: A of kind_a, D of kind_b
    fevent(db, `boot issue ${kind}`, { actor: 'bootstrap', action: 'bootstrap_issue', subject: r, kind, role: 'steward',
      code_id: fid('c', `boot ${kind}`) });
    code(`boot ${kind}`, { type: 'bootstrap', kind, role: 'steward', rid: r, issuer_grant: null, issue_event: fid('e', `boot issue ${kind}`) });
    const ev = fevent(db, `boot redeem ${kind}`, { actor: r, action: 'bootstrap_redeem', subject: r, kind, role: 'steward',
      code_id: fid('c', `boot ${kind}`), grant_id: fid('g', kind) });
    insertRow(db, 'coord_kind_init', { kind, rid: r, code_id: fid('c', `boot ${kind}`), event_id: ev.id, at: T0 });
    insertRow(db, 'coord_roles', { id: fid('g', kind), rid: r, role: 'steward', kind, code_id: fid('c', `boot ${kind}`), granted_at: T0,
      grant_event: ev.id });
    close(`boot ${kind}`, ev);
  }
  for (const [label, r, role] of [['b steward', FX.b, 'steward'], ['c reviewer', FX.c, 'reviewer']]) { // B steward, C reviewer, kind_a
    fevent(db, `issue ${label}`, { actor: FX.a, action: 'code_issue', subject: r, kind: 'kind_a', role, code_id: fid('c', label),
      grant_id: fid('g', 'kind_a') });
    code(label, { type: 'role', kind: 'kind_a', role, rid: r, issuer_grant: fid('g', 'kind_a'), issue_event: fid('e', `issue ${label}`) });
    const ev = fevent(db, `grant ${label}`, { actor: r, action: 'role_grant', subject: r, kind: 'kind_a', role, code_id: fid('c', label),
      grant_id: fid('g', label) });
    insertRow(db, 'coord_roles', { id: fid('g', label), rid: r, role, kind: 'kind_a', code_id: fid('c', label), granted_at: T0,
      grant_event: ev.id });
    close(label, ev);
  }
  const ended = fevent(db, 'renounce b', { actor: FX.b, action: 'role_renounce', subject: FX.b, kind: 'kind_a', role: 'steward',
    grant_id: fid('g', 'b steward') });
  db.raw.prepare('UPDATE coord_roles SET ended_at = ?1, end_event = ?2 WHERE id = ?3').run(T0, ended.id, fid('g', 'b steward'));
}

test('PX3 the replaced rules keep their earlier behaviour for every earlier action: version 5 and version 6 agree on each case', async () => {
  const v5 = migrated(5);
  const v6 = migrated(6);
  for (const db of [v5, v6]) px3Base(db);
  const gA = fid('g', 'kind_a');
  // New codes: [expected, label, code fields, event fields].
  const steward = (label, ev = {}, row = {}) => [label, { type: 'enrollment', kind: 'kind_a', role: null, rid: null, issuer_grant: gA,
    ...row }, { actor: FX.a, action: 'code_issue', kind: 'kind_a', grant_id: gA, ...ev }];
  const codes = [
    ['ok', ...steward('a steward enrollment code')],
    ['ok', ...steward('a steward role code', { subject: FX.e, role: 'reviewer' }, { type: 'role', role: 'reviewer', rid: FX.e })],
    ['ok', 'an operator enrollment code', { type: 'enrollment', kind: 'kind_c', role: null, rid: null, issuer_grant: null },
      { actor: 'bootstrap', action: 'bootstrap_issue', kind: 'kind_c' }],
    ['ok', 'an operator bootstrap code', { type: 'bootstrap', kind: 'kind_c', role: 'steward', rid: FX.e, issuer_grant: null },
      { actor: 'bootstrap', action: 'bootstrap_issue', kind: 'kind_c', subject: FX.e, role: 'steward' }],
    ['no', ...steward('through an ended grant', { actor: FX.b, grant_id: fid('g', 'b steward') }, { issuer_grant: fid('g', 'b steward') })],
    ['no', ...steward('through a reviewer grant', { actor: FX.c, grant_id: fid('g', 'c reviewer') }, { issuer_grant: fid('g', 'c reviewer') })],
    ['no', ...steward('through another kind\'s grant', { actor: FX.d, grant_id: fid('g', 'kind_b') }, { issuer_grant: fid('g', 'kind_b') })],
    ['no', ...steward('by another actor', { actor: FX.d })],
    ['no', ...steward('as an operator issuance', { action: 'bootstrap_issue' })],
    ['no', 'an operator code by a research actor', { type: 'enrollment', kind: 'kind_c', role: null, rid: null, issuer_grant: null },
      { actor: FX.a, action: 'bootstrap_issue', kind: 'kind_c' }],
    ['no', ...steward('no grant on the code', {}, { issuer_grant: null })],
    ['no', ...steward('another kind on the event', { kind: 'kind_b' })],
    ['no', ...steward('another role on the event', { role: 'reviewer' })],
    ['no', ...steward('another subject on the event', { subject: FX.e })],
    ['no', ...steward('another time', { at: T0 + 1 }, { issued_at: T0 })],
    ['no', ...steward('born closed', {}, { state: 'redeemed', closed_at: T0, close_event: fid('e', 'boot redeem kind_a') })],
    ['no', ...steward('a redemption event', { action: 'role_grant' })],
  ];
  const check = (label, expected, run) => {
    const [a, b] = [v5, v6].map((db) => outcome(db, () => run(db)));
    assert.equal(a.startsWith('ok'), b.startsWith('ok'), `${label}: v5 ${a} / v6 ${b}`);
    assert.equal(a === 'ok', expected === 'ok', `${label}: ${a}`);
  };
  for (const [expected, label, row, ev] of codes) {
    check(label, expected, (db) => {
      const e = fevent(db, `case ${label}`, { code_id: fid('c', `case ${label}`), ...ev });
      insertRow(db, 'coord_codes', { id: fid('c', `case ${label}`), digest: sha(`case d ${label}`), issue_event: e.id, issued_at: e.at,
        expires_at: T0 + 3600, state: 'outstanding', ...row });
    });
  }
  // Closings of outstanding codes, each created first (accepted on both): [label, expected, the code, the closing].
  const make = (db, label, row, ev) => { const e = fevent(db, `mk ${label}`, { code_id: fid('c', `mk ${label}`), ...ev });
    insertRow(db, 'coord_codes', { id: fid('c', `mk ${label}`), digest: sha(`mk d ${label}`), issue_event: e.id, issued_at: T0,
      expires_at: T0 + 3600, state: 'outstanding', ...row }); return fid('c', `mk ${label}`); };
  const enrolment = (db, label) => make(db, label, { type: 'enrollment', kind: 'kind_a', role: null, rid: null, issuer_grant: gA },
    { actor: FX.a, action: 'code_issue', kind: 'kind_a', grant_id: gA });
  const roleCode = (db, label) => make(db, label, { type: 'role', kind: 'kind_a', role: 'reviewer', rid: FX.e, issuer_grant: gA },
    { actor: FX.a, action: 'code_issue', kind: 'kind_a', subject: FX.e, role: 'reviewer', grant_id: gA });
  const operatorCode = (db, label) => make(db, label, { type: 'enrollment', kind: 'kind_c', role: null, rid: null, issuer_grant: null },
    { actor: 'bootstrap', action: 'bootstrap_issue', kind: 'kind_c' });
  const bootCode = (db, label) => make(db, label, { type: 'bootstrap', kind: 'kind_c', role: 'steward', rid: FX.e, issuer_grant: null },
    { actor: 'bootstrap', action: 'bootstrap_issue', kind: 'kind_c', subject: FX.e, role: 'steward' });
  const closeAs = (db, c, state, label, ev) => { const e = fevent(db, `close ${label}`, { code_id: c, at: T0, ...ev });
    db.raw.prepare('UPDATE coord_codes SET state = ?1, closed_at = ?2, close_event = ?3 WHERE id = ?4').run(state, T0, e.id, c); return e; };
  const roleGrant = (db, c, label, ev = {}, withGrant = true) => {
    const e = fevent(db, `rg ${label}`, { actor: FX.e, action: 'role_grant', subject: FX.e, kind: 'kind_a', role: 'reviewer', code_id: c,
      grant_id: fid('g', `rg ${label}`), ...ev });
    if (withGrant) insertRow(db, 'coord_roles', { id: e.grant_id, rid: FX.e, role: 'reviewer', kind: 'kind_a', code_id: c, granted_at: T0,
      grant_event: e.id });
    db.raw.prepare("UPDATE coord_codes SET state = 'redeemed', closed_at = ?1, close_event = ?2 WHERE id = ?3").run(T0, e.id, c);
  };
  const closings = [
    ['ok', 'an enrollment redeemed by its enrollment', (db, l) => { const c = enrolment(db, l); states.addIdentity(db, rid(`px3 new ${l}`), `n${sha(l).slice(0, 8)}`);
      closeAs(db, c, 'redeemed', l, { actor: rid(`px3 new ${l}`), action: 'enroll', subject: rid(`px3 new ${l}`), kind: 'kind_a' }); }],
    ['no', 'an enrollment redeemed for nobody', (db, l) => closeAs(db, enrolment(db, l), 'redeemed', l, { actor: rid(`px3 none ${l}`),
      action: 'enroll', subject: rid(`px3 none ${l}`), kind: 'kind_a' })],
    ['no', 'an enrollment redeemed by a role grant', (db, l) => closeAs(db, enrolment(db, l), 'redeemed', l, { actor: FX.e,
      action: 'role_grant', subject: FX.e, kind: 'kind_a' })],
    ['ok', 'a role code redeemed with its grant', (db, l) => roleGrant(db, roleCode(db, l), l)],
    ['no', 'a role code redeemed without a grant', (db, l) => roleGrant(db, roleCode(db, l), l, {}, false)],
    ['no', 'a role code redeemed by an enrollment', (db, l) => { const c = roleCode(db, l); states.addIdentity(db, rid(`px3 new ${l}`), `n${sha(l).slice(0, 8)}`);
      closeAs(db, c, 'redeemed', l, { actor: rid(`px3 new ${l}`), action: 'enroll', subject: rid(`px3 new ${l}`), kind: 'kind_a' }); }],
    ['ok', 'a steward code cancelled by a steward', (db, l) => closeAs(db, enrolment(db, l), 'cancelled', l, { actor: FX.a,
      action: 'code_cancel', kind: 'kind_a' })],
    ['no', 'a steward code cancelled by the operator', (db, l) => closeAs(db, enrolment(db, l), 'cancelled', l, { actor: 'bootstrap',
      action: 'bootstrap_cancel', kind: 'kind_a' })],
    ['ok', 'an operator code cancelled by the operator', (db, l) => closeAs(db, operatorCode(db, l), 'cancelled', l, { actor: 'bootstrap',
      action: 'bootstrap_cancel', kind: 'kind_c' })],
    ['no', 'an operator code cancelled by a steward', (db, l) => closeAs(db, operatorCode(db, l), 'cancelled', l, { actor: FX.a,
      action: 'code_cancel', kind: 'kind_c' })],
    ['no', 'a cancellation at another time', (db, l) => { const c = enrolment(db, l); const e = fevent(db, `close ${l}`, { actor: FX.a,
      action: 'code_cancel', kind: 'kind_a', code_id: c });
      db.raw.prepare("UPDATE coord_codes SET state = 'cancelled', closed_at = ?1, close_event = ?2 WHERE id = ?3").run(T0 + 1, e.id, c); }],
    ['no', 'a cancellation of another kind', (db, l) => closeAs(db, enrolment(db, l), 'cancelled', l, { actor: FX.a, action: 'code_cancel',
      kind: 'kind_b' })],
    ['no', 'a cancellation naming another code', (db, l) => { const c = enrolment(db, l); const e = fevent(db, `close ${l}`, { actor: FX.a,
      action: 'code_cancel', kind: 'kind_a', code_id: fid('c', 'b steward') });
      db.raw.prepare("UPDATE coord_codes SET state = 'cancelled', closed_at = ?1, close_event = ?2 WHERE id = ?3").run(T0, e.id, c); }],
    ['no', 'redeemed by a cancellation', (db, l) => closeAs(db, enrolment(db, l), 'redeemed', l, { actor: FX.a, action: 'code_cancel',
      kind: 'kind_a' })],
    ['ok', 'a bootstrap code redeemed with its initialization and grant', (db, l) => { const c = bootCode(db, l);
      const e = fevent(db, `br ${l}`, { actor: FX.e, action: 'bootstrap_redeem', subject: FX.e, kind: 'kind_c', role: 'steward', code_id: c,
        grant_id: fid('g', `br ${l}`) });
      insertRow(db, 'coord_kind_init', { kind: 'kind_c', rid: FX.e, code_id: c, event_id: e.id, at: T0 });
      insertRow(db, 'coord_roles', { id: e.grant_id, rid: FX.e, role: 'steward', kind: 'kind_c', code_id: c, granted_at: T0, grant_event: e.id });
      db.raw.prepare("UPDATE coord_codes SET state = 'redeemed', closed_at = ?1, close_event = ?2 WHERE id = ?3").run(T0, e.id, c); }],
    ['no', 'a bootstrap code redeemed without its grant', (db, l) => { const c = bootCode(db, l);
      const e = fevent(db, `br ${l}`, { actor: FX.e, action: 'bootstrap_redeem', subject: FX.e, kind: 'kind_c', role: 'steward', code_id: c,
        grant_id: fid('g', `br ${l}`) });
      db.raw.prepare("UPDATE coord_codes SET state = 'redeemed', closed_at = ?1, close_event = ?2 WHERE id = ?3").run(T0, e.id, c); }],
  ];
  for (const [expected, label, run] of closings) check(label, expected, (db) => run(db, label));
  // 0005's event shapes, for its six actions and for an action outside them.
  const p = fid('p', 'project');
  const base = { actor: FX.b, kind: 'kind_a' };
  const shapes = [
    ['ok', 'a creation', { ...base, action: 'project_create', subject: FX.b, project_id: p }],
    ['ok', 'a communal creation', { ...base, action: 'project_create', project_id: p }],
    ['ok', 'an offer', { ...base, action: 'member_offer', subject: FX.c, project_id: p, offer_id: fid('i', 'o') }],
    ['ok', 'a steward\'s offer', { ...base, action: 'member_offer', subject: FX.c, project_id: p, offer_id: fid('i', 'o'), grant_id: gA }],
    ['ok', 'a cancellation', { ...base, action: 'offer_cancel', subject: FX.c, project_id: p, offer_id: fid('i', 'o') }],
    ['ok', 'an acceptance', { ...base, action: 'member_join', subject: FX.b, project_id: p, offer_id: fid('i', 'o'), membership_id: fid('m', 'm') }],
    ['ok', 'a leave', { ...base, action: 'member_leave', subject: FX.b, project_id: p, membership_id: fid('m', 'm') }],
    ['ok', 'a removal', { ...base, action: 'member_remove', subject: FX.c, project_id: p, membership_id: fid('m', 'm') }],
    ['ok', 'a role renunciation', { ...base, action: 'role_renounce', subject: FX.b, role: 'reviewer', grant_id: gA }],
    ['no', 'project_id on a role event', { ...base, action: 'role_renounce', subject: FX.b, role: 'reviewer', grant_id: gA, project_id: p }],
    ['no', 'project_id on a code issuance', { ...base, action: 'code_issue', code_id: fid('c', 'x'), grant_id: gA, project_id: p }],
    ['no', 'no project_id', { ...base, action: 'project_create', subject: FX.b }],
    ['no', 'an offer id on a creation', { ...base, action: 'project_create', subject: FX.b, project_id: p, offer_id: fid('i', 'o') }],
    ['no', 'a membership id on an offer', { ...base, action: 'member_offer', subject: FX.c, project_id: p, offer_id: fid('i', 'o'),
      membership_id: fid('m', 'm') }],
    ['no', 'no offer id on an acceptance', { ...base, action: 'member_join', subject: FX.b, project_id: p, membership_id: fid('m', 'm') }],
    ['no', 'no kind', { actor: FX.b, action: 'project_create', subject: FX.b, project_id: p }],
    ['no', 'a role', { ...base, action: 'project_create', subject: FX.b, project_id: p, role: 'steward' }],
    ['no', 'a code', { ...base, action: 'project_create', subject: FX.b, project_id: p, code_id: fid('c', 'x') }],
    ['no', 'a commitment', { ...base, action: 'project_create', subject: FX.b, project_id: p, commitment: sha('c') }],
    ['no', 'a grant on an acceptance', { ...base, action: 'member_join', subject: FX.b, project_id: p, offer_id: fid('i', 'o'),
      membership_id: fid('m', 'm'), grant_id: gA }],
    ['no', 'the bootstrap secret as actor', { actor: 'bootstrap', kind: 'kind_a', action: 'project_create', project_id: p }],
    ['no', 'a creation owned by another', { ...base, action: 'project_create', subject: FX.c, project_id: p }],
    ['no', 'an offer to oneself', { ...base, action: 'member_offer', subject: FX.b, project_id: p, offer_id: fid('i', 'o') }],
    ['no', 'a cancellation naming nobody', { ...base, action: 'offer_cancel', project_id: p, offer_id: fid('i', 'o') }],
    ['no', 'a removal of oneself', { ...base, action: 'member_remove', subject: FX.b, project_id: p, membership_id: fid('m', 'm') }],
    ['no', 'an acceptance by another', { ...base, action: 'member_join', subject: FX.c, project_id: p, offer_id: fid('i', 'o'),
      membership_id: fid('m', 'm') }],
    ['no', 'a leave by another', { ...base, action: 'member_leave', subject: FX.c, project_id: p, membership_id: fid('m', 'm') }],
  ];
  for (const [expected, label, ev] of shapes) check(label, expected, (db) => fevent(db, `shape ${label}`, ev));
  assert.ok([...codes, ...closings, ...shapes].filter((c) => c[0] === 'ok').length >= 15);
});

test('PX4 the project role events: each with exactly its own fields, by a research identity in a kind scope; kind events never name a project', async () => {
  const d1 = await world();
  const p = (await applied(createProject(d1, DOMAINS, await cred(B), { kind: K.owned, nonce: nonce() }))).project_id;
  const g = newId('g');
  const c = newId('c');
  const base = { kind: K.owned, project_id: p };
  const valid = {
    project_code_issue: { ...base, actor: A, subject: C, role: 'reviewer', code_id: c, grant_id: d1.grants.owned },
    project_code_cancel: { ...base, actor: A, code_id: c },
    project_role_grant: { ...base, actor: C, subject: C, role: 'reviewer', code_id: c, grant_id: g },
    project_role_revoke: { ...base, actor: A, subject: C, role: 'reviewer', grant_id: g },
    project_role_renounce: { ...base, actor: C, subject: C, role: 'reviewer', grant_id: g },
  };
  for (const [action, ev] of Object.entries(valid)) probe(d1, () => event(d1, { action, ...ev }));
  const bad = [
    ...Object.entries(valid).flatMap(([action, ev]) => [
      [`${action} without a project`, { action, ...ev, project_id: null }],
      [`${action} without a kind`, { action, ...ev, kind: null }],
      [`${action} with a commitment`, { action, ...ev, commitment: sha('x') }],
      [`${action} with an offer`, { action, ...ev, offer_id: newId('i') }],
      [`${action} with a membership`, { action, ...ev, membership_id: newId('m') }],
      [`${action} by the bootstrap secret`, { action, ...ev, actor: 'bootstrap' }],
    ]),
    ['an issuance to its issuer', { action: 'project_code_issue', ...valid.project_code_issue, subject: A }],
    ['an issuance to nobody', { action: 'project_code_issue', ...valid.project_code_issue, subject: null }],
    ['an issuance with no role', { action: 'project_code_issue', ...valid.project_code_issue, role: null }],
    ['an issuance with no code', { action: 'project_code_issue', ...valid.project_code_issue, code_id: null }],
    ['an issuance with no grant', { action: 'project_code_issue', ...valid.project_code_issue, grant_id: null }],
    ['a cancellation naming a target', { action: 'project_code_cancel', ...valid.project_code_cancel, subject: C }],
    ['a cancellation naming a role', { action: 'project_code_cancel', ...valid.project_code_cancel, role: 'reviewer' }],
    ['a cancellation naming a grant', { action: 'project_code_cancel', ...valid.project_code_cancel, grant_id: g }],
    ['a cancellation with no code', { action: 'project_code_cancel', ...valid.project_code_cancel, code_id: null }],
    ['a redemption by another', { action: 'project_role_grant', ...valid.project_role_grant, actor: D }],
    ['a redemption with no code', { action: 'project_role_grant', ...valid.project_role_grant, code_id: null }],
    ['a redemption with no grant', { action: 'project_role_grant', ...valid.project_role_grant, grant_id: null }],
    ['a redemption with no role', { action: 'project_role_grant', ...valid.project_role_grant, role: null }],
    ['a revocation of oneself', { action: 'project_role_revoke', ...valid.project_role_revoke, subject: A }],
    ['a revocation naming a code', { action: 'project_role_revoke', ...valid.project_role_revoke, code_id: c }],
    ['a revocation with no grant', { action: 'project_role_revoke', ...valid.project_role_revoke, grant_id: null }],
    ['a revocation with no role', { action: 'project_role_revoke', ...valid.project_role_revoke, role: null }],
    ['a renunciation by another', { action: 'project_role_renounce', ...valid.project_role_renounce, actor: A }],
    ['a renunciation naming a code', { action: 'project_role_renounce', ...valid.project_role_renounce, code_id: c }],
    ['a renunciation with no grant', { action: 'project_role_renounce', ...valid.project_role_renounce, grant_id: null }],
    ['a renunciation with no role', { action: 'project_role_renounce', ...valid.project_role_renounce, role: null }],
    // The kind lane never names a project.
    ['a kind issuance naming a project', { ...valid.project_code_issue, action: 'code_issue' }],
    ['a kind cancellation naming a project', { ...valid.project_code_cancel, action: 'code_cancel' }],
    ['a kind redemption naming a project', { ...valid.project_role_grant, action: 'role_grant' }],
    ['a kind revocation naming a project', { ...valid.project_role_revoke, action: 'role_revoke' }],
    ['a kind renunciation naming a project', { ...valid.project_role_renounce, action: 'role_renounce' }],
    ['a bootstrap redemption naming a project', { ...valid.project_role_grant, action: 'bootstrap_redeem', role: 'steward' }],
    ['an enrollment naming a project', { kind: K.owned, project_id: p, actor: G, subject: G, code_id: c, action: 'enroll' }],
  ];
  for (const [why, ev] of bad) {
    const fields = Object.fromEntries(Object.entries(ev).filter(([, v]) => v !== null));
    assert.throws(() => event(d1, fields), /project field|lifecycle field|CHECK|FOREIGN KEY/, why);
  }
});

test('PX5 a project role code: of a project of its kind, issued only by project_code_issue through a live kind steward grant; project_id fixed; closed only in its own lane', async () => {
  const d1 = await world();
  const p = (await applied(createProject(d1, DOMAINS, await cred(B), { kind: K.owned, nonce: nonce() }))).project_id;
  const other = (await applied(createProject(d1, DOMAINS, await cred(A), { kind: K.shared, nonce: nonce() }))).project_id;
  await appoint(d1, A, E, 'steward', K.owned);
  const eGrant = get(d1, 'SELECT id FROM coord_roles WHERE rid = ?1', E).id;
  const gProject = await appointP(d1, A, p, F, 'steward');
  // Positive control, then each defect alone.
  const fresh = (over = {}) => rawCode(d1, { p, r: C, ...over });
  const tryCode = async (why, over, re) => {
    let thrown = null;
    d1.raw.exec('SAVEPOINT c');
    try { await fresh(over); } catch (e) { thrown = e; } finally { d1.raw.exec('ROLLBACK TO c; RELEASE c'); }
    if (re === null) assert.equal(thrown, null, `${why}: ${thrown?.message}`);
    else assert.match(thrown?.message ?? 'accepted', re, why);
  };
  await tryCode('valid', {}, null);
  await tryCode('through another steward\'s live grant', { issuer: E, grant: eGrant }, null);
  await tryCode('a kind issuance event', { event: { action: 'code_issue', project_id: null } }, /matches its issuing event/);
  await tryCode('a kind code from a project issuance', { code: { project_id: null } }, /matches its issuing event/);
  await tryCode('the event naming another project', { event: { project_id: other } }, /matches its issuing event/);
  await tryCode('a project of another kind', { p: other }, /matches its issuing event/);
  await tryCode('an unknown project', { p: newId('p') }, /FOREIGN KEY|matches its issuing event/);
  // project_id only on a role code: the column's CHECK, seen alone with the matching rule dropped (labelled).
  d1.raw.exec('SAVEPOINT labelled; DROP TRIGGER coord_codes_insert_matches');
  await tryCode('an enrollment code with a project', { code: { type: 'enrollment', role: null, rid: null } }, /CHECK constraint/);
  await tryCode('the same as a role code', {}, null);
  d1.raw.exec('ROLLBACK TO labelled; RELEASE labelled');
  await tryCode('through a project grant', { grant: gProject, issuer: F }, /FOREIGN KEY|matches its issuing event/);
  await tryCode('by another actor', { issuer: E }, /matches its issuing event/);
  // The issuance action's lane, seen alone with the event-shape rule dropped (labelled), so that events can carry a
  // project or not whatever their action: a kind code only from code_issue, a project code only from project_code_issue.
  d1.raw.exec('SAVEPOINT shapeless; DROP TRIGGER coord_events_project_shape');
  await tryCode('a kind code from a project issuance event', { p: null, event: { action: 'project_code_issue' } },
    /matches its issuing event/);
  await tryCode('a project code from a kind issuance event', { event: { action: 'code_issue' } }, /matches its issuing event/);
  await tryCode('a kind code from a kind issuance event', { p: null, event: { action: 'code_issue' } }, null);
  d1.raw.exec('ROLLBACK TO shapeless; RELEASE shapeless');
  await applied(revokeRole(d1, await cred(A), { kind: K.owned, rid: E, role: 'steward', grant_id: eGrant, nonce: nonce() }));
  await tryCode('through an ended grant', { issuer: E, grant: eGrant }, /matches its issuing event/);
  // project_id is fixed, also when a valid closing update changes it, and in every insertion form. An update that only
  // moves the project closes nothing, so 0003's closing rules refuse it as well, whichever SQLite fires first; with them
  // dropped (labelled), the fixed-project rule alone refuses it.
  const code = await fresh();
  const moves = [null, other, newId('p')];
  const move = (value) => () => d1.raw.prepare('UPDATE coord_codes SET project_id = ?1 WHERE id = ?2').run(value, code.id);
  for (const value of moves) assert.throws(move(value), /only the state|matches its closing event|closes an outstanding code, once/);
  d1.raw.exec('SAVEPOINT labelled; DROP TRIGGER coord_codes_close_once; DROP TRIGGER coord_codes_close_matches');
  for (const value of moves) assert.throws(move(value), /only the state/, `${value}, the closing rules dropped`);
  d1.raw.exec('ROLLBACK TO labelled; RELEASE labelled');
  // An otherwise valid closing that also moves the project (its event naming the new value, so the closing rules hold):
  // only the fixed-project rule refuses it, whatever the firing order.
  for (const [value, ev] of [[null, { action: 'code_cancel' }], [other, { action: 'project_code_cancel', project_id: other }]]) {
    const e = event(d1, { actor: A, kind: K.owned, code_id: code.id, ...ev });
    assert.throws(() => d1.raw.prepare("UPDATE coord_codes SET state = 'cancelled', closed_at = ?1, close_event = ?2, project_id = ?3 "
      + 'WHERE id = ?4').run(e.at, e.id, value, code.id), /only the state/, String(value));
  }
  // The same row again (it matches its event, so the taken-key rule alone refuses it), in every form, an upsert that
  // would move the project included.
  const row = get(d1, 'SELECT * FROM coord_codes WHERE id = ?1', code.id);
  for (const [verb, tail] of [['INSERT', ''], ['INSERT OR REPLACE', ''], ['REPLACE', ''], ['INSERT OR IGNORE', ''],
    ['INSERT', ' ON CONFLICT (id) DO UPDATE SET project_id = NULL'], ['INSERT', ` ON CONFLICT DO UPDATE SET project_id = '${other}'`],
    ['INSERT', ' ON CONFLICT DO NOTHING']]) {
    assert.throws(() => insertRow(d1, 'coord_codes', row, verb, tail), /already taken/, `${verb}${tail}`);
  }
  assert.equal(get(d1, 'SELECT project_id FROM coord_codes WHERE id = ?1', code.id).project_id, p);
  // Closing: a project code only by project_code_cancel naming its project, or by project_role_grant into its own project
  // grant; a kind code never in the project lane.
  const kindCode = (await applied(issueRoleCode(d1, await cred(A), { kind: K.owned, rid: D, role: 'reviewer', nonce: nonce() }))).code_id;
  const closeWith = (c, ev, state = 'cancelled') => {
    const e = event(d1, { kind: K.owned, code_id: c, ...ev });
    d1.raw.prepare('UPDATE coord_codes SET state = ?1, closed_at = ?2, close_event = ?3 WHERE id = ?4').run(state, e.at, e.id, c);
  };
  for (const [why, c, ev, state] of [
    ['a project code by a kind cancellation', code.id, { actor: A, action: 'code_cancel' }],
    ['a project code by another project\'s cancellation', code.id, { actor: A, action: 'project_code_cancel', project_id: other }],
    ['a kind code by a project cancellation', kindCode, { actor: A, action: 'project_code_cancel', project_id: p }],
    ['a project code by a kind redemption', code.id, { actor: C, action: 'role_grant', subject: C, role: 'reviewer', grant_id: newId('g') },
      'redeemed'],
    ['a kind code by a project redemption', kindCode, { actor: D, action: 'project_role_grant', subject: D, role: 'reviewer',
      grant_id: newId('g'), project_id: p }, 'redeemed'],
    ['a project code by a project redemption with no grant', code.id, { actor: C, action: 'project_role_grant', subject: C, role: 'reviewer',
      grant_id: newId('g'), project_id: p }, 'redeemed']]) {
    assert.throws(() => closeWith(c, ev, state), /matches its closing event/, why);
  }
  probe(d1, () => closeWith(code.id, { actor: A, action: 'project_code_cancel', project_id: p }));
  probe(d1, () => closeWith(kindCode, { actor: A, action: 'code_cancel' }));
});

test('PX6 a project code never yields a kind grant, nor a kind code a project grant, in every insertion form; project grants are bound to their code, scope and event', async () => {
  const d1 = await world();
  const p = (await applied(createProject(d1, DOMAINS, await cred(B), { kind: K.owned, nonce: nonce() }))).project_id;
  const p2 = (await applied(createProject(d1, DOMAINS, await cred(B), { kind: K.owned, nonce: nonce() }))).project_id;
  const q = (await applied(createProject(d1, DOMAINS, await cred(A), { kind: K.shared, nonce: nonce() }))).project_id;
  // 1. A project code into coord_roles: refused in every form by 0006's rule, whatever the event; with that rule dropped
  // (labelled), 0003's rules alone accept it: the gap 0006 closes.
  const pc = { ...(await rawCode(d1, { p, r: C })), r: C, p, kind: K.owned, role: 'reviewer' };
  const kindEvent = event(d1, { actor: C, action: 'role_grant', subject: C, kind: K.owned, role: 'reviewer', code_id: pc.id, grant_id: newId('g') });
  const kindRow = { id: kindEvent.grant_id, rid: C, role: 'reviewer', kind: K.owned, code_id: pc.id, granted_at: kindEvent.at,
    grant_event: kindEvent.id };
  for (const [verb, tail] of [['INSERT', ''], ['INSERT OR REPLACE', ''], ['INSERT OR IGNORE', ''], ['REPLACE', ''],
    ['INSERT', ' ON CONFLICT DO NOTHING'], ['INSERT', ' ON CONFLICT (id) DO UPDATE SET ended_at = NULL']]) {
    assert.throws(() => insertRow(d1, 'coord_roles', kindRow, verb, tail), /a project role code grants no kind role/, `${verb}${tail}`);
  }
  probe(d1, () => { d1.raw.exec('DROP TRIGGER coord_roles_project_code'); insertRow(d1, 'coord_roles', kindRow); });
  assert.equal(count(d1, 'coord_roles', `code_id = '${pc.id}'`), 0);
  // 2. Project grants: the positive control, then each defect alone.
  const valid = () => grantFrom(grantEvent(d1, pc));
  probe(d1, () => insertRow(d1, 'coord_project_roles', valid()));
  const k = await applied(issueRoleCode(d1, await cred(A), { kind: K.owned, rid: D, role: 'reviewer', nonce: nonce() }));
  const kc = { id: k.code_id, r: D, p, kind: K.owned, role: 'reviewer' };
  const pcB = { ...(await rawCode(d1, { p: p2, r: E })), r: E, p: p2, kind: K.owned, role: 'reviewer' };
  const cases = [
    ['a kind code', () => grantFrom(grantEvent(d1, kc))],
    ['a code of another project', () => grantFrom(grantEvent(d1, pcB, { project_id: p }), { project_id: p })],
    ['another project than the event', () => grantFrom(grantEvent(d1, pc), { project_id: p2 })],
    ['the event naming another project', () => grantFrom(grantEvent(d1, pc, { project_id: p2 }), { project_id: p })],
    ['a project of another kind', () => grantFrom(grantEvent(d1, pc, { project_id: q }), { project_id: q })],
    ['another kind', () => grantFrom(grantEvent(d1, pc, { kind: K.shared }), { kind: K.shared })],
    ['another role', () => grantFrom(grantEvent(d1, pc, { role: 'steward' }), { role: 'steward' })],
    ['another holder', () => grantFrom(grantEvent(d1, pc, { actor: D, subject: D }), { rid: D })],
    ['a kind redemption event', () => grantFrom(event(d1, { actor: C, action: 'role_grant', subject: C, kind: K.owned, role: 'reviewer',
      code_id: pc.id, grant_id: newId('g') }), { project_id: p })],
    ['another time', () => grantFrom(grantEvent(d1, pc), { granted_at: T0 + 1 })],
    ['ended at birth', () => grantFrom(grantEvent(d1, pc), { ended_at: T0, end_event: kindEvent.id })],
  ];
  for (const [why, row] of cases) assert.throws(() => insertRow(d1, 'coord_project_roles', row()), /matches its event|FOREIGN KEY|CHECK/, why);
  // A cancelled code, and a holder suspended when its grant is written (its code issued raw after the suspension, so no
  // void applies): refused by the grant rule alone.
  const pcX = { ...(await rawCode(d1, { p, r: D, role: 'steward' })), r: D, p, kind: K.owned, role: 'steward' };
  probe(d1, () => insertRow(d1, 'coord_project_roles', grantFrom(grantEvent(d1, pcX))));
  const cancelX = event(d1, { actor: A, action: 'project_code_cancel', kind: K.owned, code_id: pcX.id, project_id: p });
  d1.raw.prepare("UPDATE coord_codes SET state = 'cancelled', closed_at = ?1, close_event = ?2 WHERE id = ?3").run(cancelX.at, cancelX.id, pcX.id);
  assert.throws(() => insertRow(d1, 'coord_project_roles', grantFrom(grantEvent(d1, pcX))), /matches its event/, 'a cancelled code');
  const H = rid('px6 h');
  states.addIdentity(d1, H, 'henry');
  states.suspend(d1, H);
  const pcH = { ...(await rawCode(d1, { p, r: H })), r: H, p, kind: K.owned, role: 'reviewer' };
  assert.equal(count(d1, 'coord_code_voids', `code_id = '${pcH.id}'`), 0);
  assert.throws(() => insertRow(d1, 'coord_project_roles', grantFrom(grantEvent(d1, pcH))), /matches its event/, 'holder suspended');
  states.reinstate(d1, H);
  probe(d1, () => insertRow(d1, 'coord_project_roles', grantFrom(grantEvent(d1, pcH))));
  // Expired, issued through a grant that has since ended, its holder suspended or restricted: refused; then the voids.
  const late = { ...(await rawCode(d1, { p, r: G })), r: G, p, kind: K.owned, role: 'reviewer' };
  probe(d1, () => insertRow(d1, 'coord_project_roles', grantFrom(grantEvent(d1, late))));
  d1.control.now = T0 + TTL;
  assert.throws(() => insertRow(d1, 'coord_project_roles', grantFrom(grantEvent(d1, late))), /matches its event/, 'expired');
  d1.control.now = T0;
  await appoint(d1, A, S, 'steward', K.owned);
  const sGrant = get(d1, 'SELECT id FROM coord_roles WHERE rid = ?1 AND kind = ?2', S, K.owned).id;
  const viaS = { ...(await rawCode(d1, { p, r: F, issuer: S, grant: sGrant })), r: F, p, kind: K.owned, role: 'reviewer' };
  probe(d1, () => insertRow(d1, 'coord_project_roles', grantFrom(grantEvent(d1, viaS))));
  states.restrict(d1, F, K.owned, { by: A }); // F restricted in the kind (the writer voids F's codes too: undone below)
  d1.raw.exec('SAVEPOINT r'); // without the void: drop the void rule to see the holder rule alone
  d1.raw.exec('DROP TRIGGER coord_project_roles_void_code');
  assert.throws(() => insertRow(d1, 'coord_project_roles', grantFrom(grantEvent(d1, viaS))), /matches its event/, 'holder restricted');
  d1.raw.exec('ROLLBACK TO r; RELEASE r');
  assert.throws(() => insertRow(d1, 'coord_project_roles', grantFrom(grantEvent(d1, viaS))), /voided code grants nothing|matches its event/,
    'voided');
  states.lift(d1, F, K.owned, { by: A });
  assert.throws(() => insertRow(d1, 'coord_project_roles', grantFrom(grantEvent(d1, viaS))), /voided code grants nothing/,
    'voided, after the lift');
  const viaS2 = { ...(await rawCode(d1, { p, r: G, role: 'steward', issuer: S, grant: sGrant })), r: G, p, kind: K.owned, role: 'steward' };
  probe(d1, () => insertRow(d1, 'coord_project_roles', grantFrom(grantEvent(d1, viaS2))));
  await applied(revokeRole(d1, await cred(A), { kind: K.owned, rid: S, role: 'steward', grant_id: sGrant, nonce: nonce() }));
  assert.throws(() => insertRow(d1, 'coord_project_roles', grantFrom(grantEvent(d1, viaS2))), /matches its event/, 'issuing grant ended');
  // 3. Taken keys, in every form: a live grant of the role in the project, the code, the grant itself, a kind grant's id.
  // Each row otherwise matches its event and an outstanding code, so the insert rule's taken-key check alone refuses it.
  const first = grantFrom(grantEvent(d1, pc));
  insertRow(d1, 'coord_project_roles', first); // raw: pc stays outstanding
  const pc2 = { ...(await rawCode(d1, { p, r: C })), r: C, p, kind: K.owned, role: 'reviewer' };
  const pcB2 = { ...(await rawCode(d1, { p, r: B, role: 'steward' })), r: B, p, kind: K.owned, role: 'steward' };
  probe(d1, () => insertRow(d1, 'coord_project_roles', grantFrom(grantEvent(d1, pcB2))));
  for (const [why, row] of [['the role held', () => grantFrom(grantEvent(d1, pc2))], ['the code', () => grantFrom(grantEvent(d1, pc))],
    ['the same grant', () => first], ['a kind grant\'s id', () => grantFrom(grantEvent(d1, pcB2, { grant_id: d1.grants.owned }))]]) {
    for (const verb of ['INSERT', 'INSERT OR REPLACE', 'INSERT OR IGNORE', 'REPLACE']) {
      assert.throws(() => insertRow(d1, 'coord_project_roles', row(), verb), /already used|already held/, `${why} ${verb}`);
    }
  }
  const kev = event(d1, { actor: D, action: 'role_grant', subject: D, kind: K.owned, role: 'reviewer', code_id: kc.id, grant_id: first.id });
  assert.throws(() => insertRow(d1, 'coord_roles', { id: first.id, rid: D, role: 'reviewer', kind: K.owned, code_id: kc.id,
    granted_at: kev.at, grant_event: kev.id }), /already used by a project grant/, 'a project grant\'s id as a kind grant');
  // 4. Fixed but for its end; ended once, by its own revocation (another actor) or renunciation (its holder); never deleted.
  const revoke = event(d1, { actor: A, action: 'project_role_revoke', subject: C, kind: K.owned, role: 'reviewer', grant_id: first.id,
    project_id: p });
  for (const [col, value] of [['rid', D], ['role', 'steward'], ['project_id', p2], ['kind', K.shared], ['code_id', pcB.id],
    ['granted_at', T0 + 1], ['grant_event', kindEvent.id]]) {
    assert.throws(() => d1.raw.prepare(`UPDATE coord_project_roles SET ended_at = ?1, end_event = ?2, ${col} = ?3 WHERE id = ?4`)
      .run(revoke.at, revoke.id, value, first.id), /only the ending|matches its ending event|FOREIGN KEY/, col);
  }
  // The ending events the shape rule already refuses (a revocation by the holder, a renunciation by another) are built with
  // it dropped (labelled), so the ending rule alone refuses each.
  d1.raw.exec('SAVEPOINT shapeless; DROP TRIGGER coord_events_project_shape');
  for (const [why, ev] of [
    ['a revocation by the holder', { actor: C, action: 'project_role_revoke' }],
    ['a renunciation by another', { actor: A, action: 'project_role_renounce' }],
    ['another project', { actor: A, action: 'project_role_revoke', project_id: p2 }],
    ['another role', { actor: A, action: 'project_role_revoke', role: 'steward' }],
    ['another grant', { actor: A, action: 'project_role_revoke', grant_id: newId('g') }],
    ['a kind revocation', { actor: A, action: 'role_revoke', project_id: null }]]) {
    const e = event(d1, Object.fromEntries(Object.entries({ subject: C, kind: K.owned, role: 'reviewer', grant_id: first.id, project_id: p, ...ev })
      .filter(([, v]) => v !== null)));
    assert.throws(() => d1.raw.prepare('UPDATE coord_project_roles SET ended_at = ?1, end_event = ?2 WHERE id = ?3').run(e.at, e.id, first.id),
      /matches its ending event/, why);
  }
  d1.raw.exec('ROLLBACK TO shapeless; RELEASE shapeless');
  assert.throws(() => d1.raw.prepare('UPDATE coord_project_roles SET ended_at = ?1, end_event = ?2 WHERE id = ?3')
    .run(revoke.at + 1, revoke.id, first.id), /matches its ending event/, 'another time');
  d1.raw.prepare('UPDATE coord_project_roles SET ended_at = ?1, end_event = ?2 WHERE id = ?3').run(revoke.at, revoke.id, first.id);
  assert.throws(() => d1.raw.prepare('UPDATE coord_project_roles SET ended_at = ?1, end_event = ?2 WHERE id = ?3')
    .run(revoke.at, revoke.id, first.id), /once/);
  assert.throws(() => d1.raw.prepare('DELETE FROM coord_project_roles WHERE id = ?1').run(first.id), /never deleted/);
  // No executor grant: the column's CHECK, seen alone with the insert rules dropped (labelled).
  d1.raw.exec('SAVEPOINT labelled; DROP TRIGGER coord_project_roles_insert_matches; DROP TRIGGER coord_project_roles_insert_fresh; '
    + 'DROP TRIGGER coord_project_roles_void_code');
  assert.throws(() => d1.raw.prepare("INSERT INTO coord_project_roles (id, rid, role, project_id, kind, code_id, granted_at, grant_event) "
    + "VALUES (?1, ?2, 'executor', ?3, ?4, ?5, ?6, ?7)").run(newId('g'), C, p, K.owned, pcB.id, T0, kindEvent.id), /CHECK constraint/,
    'no executor');
  d1.raw.exec('ROLLBACK TO labelled; RELEASE labelled');
});

test('PX7 the views: effective project grants and project authority from both sources, never read as kind authority; project codes in the voidable set', async () => {
  const d1 = await world();
  const p = (await applied(createProject(d1, DOMAINS, await cred(B), { kind: K.owned, nonce: nonce() }))).project_id;
  const gC = await appointP(d1, A, p, C, 'reviewer');
  const gD = await appointP(d1, A, p, D, 'steward');
  const cols = (v) => rows(d1, `SELECT name FROM pragma_table_info('${v}')`).map((c) => c.name);
  assert.deepEqual(cols('coord_effective_project_roles'), ['grant_id', 'rid', 'role', 'project_id', 'kind']);
  assert.deepEqual(cols('coord_project_authority'), ['grant_id', 'rid', 'role', 'project_id', 'kind', 'source']);
  assert.deepEqual(cols('coord_effective_roles'), ['grant_id', 'rid', 'role', 'kind']);
  const eff = () => rows(d1, 'SELECT grant_id, rid, role, project_id, kind FROM coord_effective_project_roles ORDER BY grant_id');
  assert.deepEqual(eff(), [{ grant_id: gC, rid: C, role: 'reviewer', project_id: p, kind: K.owned },
    { grant_id: gD, rid: D, role: 'steward', project_id: p, kind: K.owned }].sort((a, b) => (a.grant_id < b.grant_id ? -1 : 1)));
  assert.deepEqual(rows(d1, "SELECT grant_id, rid, source FROM coord_project_authority WHERE source = 'kind'"),
    [{ grant_id: d1.grants.owned, rid: A, source: 'kind' }]);
  assert.equal(count(d1, 'coord_effective_roles', `grant_id IN ('${gC}', '${gD}')`), 0);
  assert.equal(count(d1, 'coord_effective_roles', `rid IN ('${C}', '${D}')`), 0);
  // Out of the views: suspended, restricted in the kind, ended; a restriction elsewhere does not count.
  states.suspend(d1, C);
  assert.deepEqual(eff().map((r) => r.rid), [D]);
  states.reinstate(d1, C);
  states.restrict(d1, D, K.owned, { by: A });
  assert.deepEqual(eff().map((r) => r.rid), [C]);
  states.restrict(d1, C, K.shared, { by: A });
  assert.deepEqual(eff().map((r) => r.rid), [C]);
  // The voidable set (0004's view, unchanged) holds project codes: by the issuer's grant and by the bound identity.
  const code = await applied(issueP(d1, A, p, E, 'reviewer'));
  assert.deepEqual(rows(d1, 'SELECT rid, kind FROM coord_voidable WHERE code_id = ?1 ORDER BY rid, kind', code.code_id)
    .map((r) => `${r.rid}:${r.kind}`).sort(), [`${A}:${K.owned}`, `${A}:null`, `${E}:${K.owned}`, `${E}:null`].sort());
});

test('PX8 a membership is refused when its offer\'s issuer has moved since issuance: owner or steward suspended, restricted in the kind, revoked, or the issuing grant ended', async () => {
  const d1 = await world();
  // Owner offers in syn_owned (B owns pB, offers as the owner); steward offers in syn_open (communal pS; A, a second steward
  // there, offers through its grant).
  const pB = (await applied(createProject(d1, DOMAINS, await cred(B), { kind: K.owned, nonce: nonce() }))).project_id;
  const pS = (await applied(createProject(d1, DOMAINS, await cred(S), { kind: K.open, nonce: nonce() }))).project_id;
  await appoint(d1, S, A, 'steward', K.open);
  const aGrant = get(d1, 'SELECT id FROM coord_roles WHERE rid = ?1 AND kind = ?2 AND ended_at IS NULL', A, K.open).id;
  const memberRev = (p, r) => get(d1, 'SELECT (SELECT count(*) + count(closed_at) FROM coord_member_offers WHERE project_id = ?1 AND rid = ?2) '
    + '+ (SELECT count(*) + count(ended_at) FROM coord_memberships WHERE project_id = ?1 AND rid = ?2) AS n', p, r).n;
  const offer = async (by, p, kind, r) => (await applied(offerMembership(d1, DOMAINS, await cred(by), { kind, project_id: p, rid: r,
    rev: memberRev(p, r), nonce: nonce() }))).offer_id;
  // A raw membership from the offer, by its own recipient: the acceptance guard bypassed.
  const joinRaw = (p, kind, r, o) => {
    const e = event(d1, { actor: r, action: 'member_join', kind, subject: r, project_id: p, offer_id: o, membership_id: newId('m') });
    insertRow(d1, 'coord_memberships', { id: e.membership_id, project_id: p, rid: r, offer_id: o, joined_at: e.at, join_event: e.id });
  };
  const STOOD = /the offer's issuer has kept its standing/;
  // The owner restricted in the kind and lifted: its earlier offer dies (the issuer's revision moved).
  const o1 = await offer(B, pB, K.owned, C);
  assert.equal(get(d1, 'SELECT issuer_grant FROM coord_member_offers WHERE id = ?1', o1).issuer_grant, null);
  probe(d1, () => joinRaw(pB, K.owned, C, o1));
  states.restrict(d1, B, K.owned, { by: A });
  states.lift(d1, B, K.owned, { by: A });
  assert.throws(() => joinRaw(pB, K.owned, C, o1), STOOD, 'owner restricted, lifted');
  // A steward suspended and reinstated: its earlier offer dies (the issuer's generation moved).
  const o2 = await offer(A, pS, K.open, E);
  assert.equal(get(d1, 'SELECT issuer_grant FROM coord_member_offers WHERE id = ?1', o2).issuer_grant, aGrant);
  probe(d1, () => joinRaw(pS, K.open, E, o2));
  states.suspend(d1, A);
  states.reinstate(d1, A);
  assert.throws(() => joinRaw(pS, K.open, E, o2), STOOD, 'steward suspended, reinstated');
  // The exact grant a steward offered through, ended: its offer dies, and a new grant revives nothing.
  const o3 = await offer(A, pS, K.open, F);
  probe(d1, () => joinRaw(pS, K.open, F, o3));
  await applied(revokeRole(d1, await cred(S), { kind: K.open, rid: A, role: 'steward', grant_id: aGrant, nonce: nonce() }));
  assert.throws(() => joinRaw(pS, K.open, F, o3), STOOD, 'issuing grant ended');
  await appoint(d1, S, A, 'steward', K.open);
  assert.throws(() => joinRaw(pS, K.open, F, o3), STOOD, 'issuing grant ended, issuer re-appointed');
  // A steward restricted in the kind and lifted, on a fresh offer through its new grant.
  const o4 = await offer(A, pS, K.open, G);
  probe(d1, () => joinRaw(pS, K.open, G, o4));
  states.restrict(d1, A, K.open, { by: S });
  states.lift(d1, A, K.open, { by: S });
  assert.throws(() => joinRaw(pS, K.open, G, o4), STOOD, 'steward restricted, lifted');
  // The owner permanently revoked: its offer dies.
  const o5 = await offer(B, pB, K.owned, D);
  probe(d1, () => joinRaw(pB, K.owned, D, o5));
  states.revoke(d1, B);
  assert.throws(() => joinRaw(pB, K.owned, D, o5), STOOD, 'owner revoked');
  // Each refusal is the issuer rule alone: with it dropped (labelled), 0005's rules accept the same rows.
  d1.raw.exec('SAVEPOINT labelled');
  d1.raw.exec('DROP TRIGGER coord_memberships_issuer_standing');
  for (const [p, kind, r, o] of [[pB, K.owned, C, o1], [pS, K.open, E, o2], [pS, K.open, F, o3], [pS, K.open, G, o4], [pB, K.owned, D, o5]]) {
    joinRaw(p, kind, r, o);
  }
  d1.raw.exec('ROLLBACK TO labelled; RELEASE labelled');
  assert.equal(count(d1, 'coord_memberships'), 0);
  // Through the operation the acceptance guard refuses first (offer_invalid), before any rule is reached.
  const out = await acceptOffer(d1, DOMAINS, await cred(F), { kind: K.open, project_id: pS, offer_id: o3, nonce: nonce() });
  assert.deepEqual(out.external, { ok: false, error: 'offer_invalid' });
});

// PX9: the issuer side of a project grant. A code written raw after its issuer lost standing stands in for a bypassed
// issuance guard: no void exists, so 0004's void rule does not apply, and the refusal is shown to be the effective-issuer
// condition's alone by the rule's earlier form (labelled synthetic: recreated inside a savepoint, then undone), which read
// the issuing grant from coord_roles and required it only unended, and accepts the same row. Where a code is both voided
// and issued by an issuer without standing, each rule is shown to refuse it alone, so no assertion rests on which rule
// SQLite fires first.
const GRANT_RULE = 'coord_project_roles_insert_matches';
const MATCHES = /a new grant is live and matches its event, code and scope/;
const VOIDED = /a voided code grants nothing/;
// The rule as 0006 had it before the 008E.1b final review, kept here as fixed text so that the variant never depends on
// the current rule's text: it differs only in the issuer's join and its end check.
const ENDED_ONLY = `CREATE TRIGGER ${GRANT_RULE} BEFORE INSERT ON coord_project_roles
WHEN NEW.ended_at IS NOT NULL OR NOT EXISTS (
  SELECT 1 FROM coord_events AS e
  JOIN coord_codes AS c ON c.id = NEW.code_id
  JOIN coord_projects AS p ON p.id = NEW.project_id
  JOIN coord_roles AS issuer ON issuer.id = c.issuer_grant
  JOIN coord_identities AS i ON i.rid = NEW.rid
  WHERE e.id = NEW.grant_event AND e.action = 'project_role_grant' AND e.grant_id IS NEW.id AND e.subject IS NEW.rid
    AND e.actor IS NEW.rid AND e.kind IS NEW.kind AND e.role IS NEW.role AND e.code_id IS NEW.code_id
    AND e.project_id IS NEW.project_id AND e.at IS NEW.granted_at
    AND c.type = 'role' AND c.state = 'outstanding' AND c.kind = NEW.kind AND c.rid IS NEW.rid AND c.role IS NEW.role
    AND c.project_id IS NEW.project_id AND c.expires_at > NEW.granted_at
    AND p.kind = NEW.kind
    AND issuer.role = 'steward' AND issuer.kind = NEW.kind AND issuer.ended_at IS NULL
    AND i.status = 'active'
    AND NOT EXISTS (SELECT 1 FROM coord_kind_restrictions AS r WHERE r.rid = NEW.rid AND r.kind = NEW.kind
      AND r.lifted_at IS NULL))
BEGIN
  SELECT RAISE(ABORT, 'coord_project_roles: a new grant is live and matches its event, code and scope');
END`;
// change, run with the grant rule in its earlier form (older) and/or the void rule dropped (noVoid), then undone.
function under(d1, { older = false, noVoid = false }, change) {
  d1.raw.exec('SAVEPOINT variant');
  try {
    if (older) d1.raw.exec(`DROP TRIGGER ${GRANT_RULE}; ${ENDED_ONLY}`);
    if (noVoid) d1.raw.exec('DROP TRIGGER coord_project_roles_void_code');
    change();
  } finally { d1.raw.exec('ROLLBACK TO variant; RELEASE variant'); }
}

test('PX9 a project grant needs its code\'s issuer to be an effective steward of the kind at redemption, through the exact issuing grant; apart from the voids; other kinds and rotation do not count', async () => {
  const d1 = await world();
  const p = (await applied(createProject(d1, DOMAINS, await cred(B), { kind: K.owned, nonce: nonce() }))).project_id;
  // Issuers besides A, each appointed a kind steward of syn_owned: S is restricted, E suspended, H revoked, J's grant ended.
  const [H, J, M] = [rid('px9 h'), rid('px9 j'), rid('px9 m')];
  for (const [r, h] of [[H, 'hana'], [J, 'jona'], [M, 'mona']]) states.addIdentity(d1, r, h);
  const steward = async (r) => { await appoint(d1, A, r, 'steward', K.owned);
    return get(d1, 'SELECT id FROM coord_roles WHERE rid = ?1 AND kind = ?2 AND ended_at IS NULL', r, K.owned).id; };
  const [gS, gE, gH, gJ] = [await steward(S), await steward(E), await steward(H), await steward(J)];
  const code = async (r, issuer, grant, role = 'reviewer') => ({ ...(await rawCode(d1, { p, r, role, issuer, grant })), r, p,
    kind: K.owned, role });
  const put = (c) => () => insertRow(d1, 'coord_project_roles', grantFrom(grantEvent(d1, c)));
  const isVoid = (c) => count(d1, 'coord_code_voids', `code_id = '${c.id}'`) === 1;
  // A redemption whose guard has lost its own issuer check (labelled: the SQL rewritten on its way to the store), so that its
  // batch reaches the rule; the rewrite must have happened.
  const CHECK = grantEffective('c.issuer_grant', 'steward');
  let rewritten = 0;
  const bypass = rewriting(d1, (s) => { if (s.includes(CHECK)) rewritten += 1; return s.split(CHECK).join('1'); });
  const bypassed = async (r, c) => {
    const before = rewritten;
    await unchanged(d1, () => redeemP(d1, r, p, c.role, c.text, { binding: bypass }), UNKNOWN, undefined, 'the rule aborts the batch');
    assert.ok(rewritten > before, 'the guard was rewritten');
  };
  // 1. Restricted in the kind. c0 was issued before the restriction, which voided it; c1 was written after it, unvoided.
  const c0 = await code(C, S, gS);
  probe(d1, put(c0));
  states.restrict(d1, S, K.owned, { by: A });
  const c1 = await code(D, S, gS);
  assert.deepEqual([isVoid(c0), isVoid(c1)], [true, false]);
  assert.throws(put(c1), MATCHES, 'issuer restricted');
  under(d1, { older: true }, put(c1));
  under(d1, { noVoid: true }, () => assert.throws(put(c0), MATCHES, 'issuer restricted, void rule dropped'));
  under(d1, { older: true }, () => assert.throws(put(c0), VOIDED, 'issuer restricted, earlier grant rule'));
  under(d1, { older: true, noVoid: true }, put(c0));
  // Through the operation: code_invalid from the guard; with the guard's issuer check gone, the rule aborts the whole batch.
  await unchanged(d1, () => redeemP(d1, D, p, 'reviewer', c1.text), refused('code_invalid'));
  await bypassed(D, c1);
  // Lifted: the issuer has standing again, so the unvoided c1 is accepted; c0 stays void for good, refused by its void alone.
  states.lift(d1, S, K.owned, { by: A });
  probe(d1, put(c1));
  assert.throws(put(c0), VOIDED, 'voided, after the lift');
  under(d1, { noVoid: true }, put(c0));
  // 2. Suspended (not active): refused; the earlier rule accepts; reinstated, accepted.
  states.suspend(d1, E);
  const c2 = await code(F, E, gE);
  assert.equal(isVoid(c2), false);
  assert.throws(put(c2), MATCHES, 'issuer suspended');
  under(d1, { older: true }, put(c2));
  await bypassed(F, c2);
  states.reinstate(d1, E);
  probe(d1, put(c2));
  // 3. Permanently revoked: refused; the earlier rule accepts.
  states.revoke(d1, H);
  const c3 = await code(G, H, gH);
  assert.equal(isVoid(c3), false);
  assert.throws(put(c3), MATCHES, 'issuer revoked');
  under(d1, { older: true }, put(c3));
  await unchanged(d1, () => redeemP(d1, G, p, 'reviewer', c3.text), refused('code_invalid'));
  await bypassed(G, c3);
  // 4. The exact issuing grant ended, then the issuer re-appointed: still refused, by either form of the rule, with no void
  // (L18); the issuer's new effective grant does not stand in for the one the code names. A code through it is accepted.
  const c4 = await code(C, J, gJ, 'steward');
  probe(d1, put(c4));
  await applied(revokeRole(d1, await cred(A), { kind: K.owned, rid: J, role: 'steward', grant_id: gJ, nonce: nonce() }));
  const gJ2 = await steward(J);
  assert.notEqual(gJ2, gJ);
  assert.equal(isVoid(c4), false);
  assert.throws(put(c4), MATCHES, 'issuing grant ended, issuer re-appointed');
  under(d1, { older: true }, () => assert.throws(put(c4), MATCHES, 'issuing grant ended, earlier grant rule'));
  probe(d1, put(await code(C, J, gJ2, 'steward')));
  // 5. Not standing that counts: the issuer and the holder restricted in another kind, then both rotating their credentials.
  // A's code, issued through the operation, stays unvoided, is accepted after each change, and redeems through the operation.
  const c5 = await applied(issueP(d1, A, p, M, 'reviewer'));
  const c5row = { id: c5.code_id, r: M, p, kind: K.owned, role: 'reviewer' };
  states.restrict(d1, A, K.shared);
  states.restrict(d1, M, K.shared);
  probe(d1, put(c5row));
  states.rotate(d1, A);
  states.rotate(d1, M);
  probe(d1, put(c5row));
  assert.equal(isVoid(c5row), false);
  const g5 = await applied(redeemP(d1, M, p, 'reviewer', c5.code, { tv: ident(d1, M).tv }));
  assert.equal(count(d1, 'coord_effective_project_roles', `grant_id = '${g5.grant_id}'`), 1);
  // 6. Labelled: with the earlier rule in place for good, the same bypassed redemption of c3 (issuer revoked) applies, so the
  // refusal above was the effective-issuer condition's.
  d1.raw.exec(`DROP TRIGGER ${GRANT_RULE}; ${ENDED_ONLY}`);
  await applied(redeemP(d1, G, p, 'reviewer', c3.text, { binding: bypass }));
});
