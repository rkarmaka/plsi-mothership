// The shared identity-lifecycle infrastructure of 008D.1 over the node:sqlite D1 fake (d1.js): migration 0004 (IR1),
// the event shapes (IR2), restriction and suspension records (IR3, IR4), identity transitions bound to their exact
// events (IR5), code voids (IR6), unique versions, generations and commitments (IR7), the effective-authority view
// (IR8), the runner and expected prior state (IR9), variable-count voids (IR10), the operator's secret (IR11), the
// restriction reads (IR12), last-steward protection across kinds (IR13), recovery invalidation (IR14) and the grants and
// initializations a voided code never makes (IR15).
// Kinds kind_a to kind_e are synthetic, registered by these tests only; secrets, ids and handles are synthetic.
// restrictSpec, suspendSpec and revokeSpec are test scaffolding: 008D-shaped changes built from the 008D.1
// infrastructure, as 008D.2's operations are. They are not those operations (coord-restrict.js, coord-suspend.js,
// coord-revoke.js, tested in their own suites); the refusal codes they use (state_changed and the others) are the
// ones the 008D.2 final review approved. The fixture writers (coord-states.js)
// skip the operations' guards; a test that builds a state an operation would refuse, or drops a rule, says so.
// Evidence: node:sqlite and Node's WebCrypto, one call at a time. Nothing here ran on D1 or workerd, and no test shows
// behaviour under concurrent batches: competing changes are interleaved sequentially.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac, randomBytes, randomUUID } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { MIGRATIONS, fakeD1, migrations } from './d1.js';
import { call, fakeEnv } from './fake.js';
import * as states from './coord-states.js';
import { COORD } from '../public/_worker.js/config.js';
import { SCHEMA_VERSION } from '../public/_worker.js/coord.js';
import { BOOTSTRAP, CURRENT, ENROLLMENT, OPERATOR, protectedChange } from '../public/_worker.js/coord-op.js';
import { recoveryCommitment, requestFingerprint } from '../public/_worker.js/coord-codes.js';
import { newId } from '../public/_worker.js/coord-ids.js';
import { COORD_SECRETS, coordKey, presentedRefusal } from '../public/_worker.js/coord-keys.js';
import * as authority from '../public/_worker.js/coord-authority.js';
import { VOID_CODES, allVoided, notVoided, voidCount } from '../public/_worker.js/coord-voids.js';
import { bootstrapRefusal, redeemBootstrapCode } from '../public/_worker.js/coord-bootstrap.js';
import { cancelOperatorCode, cancelStewardCode, issueBootstrapCode, issueOperatorEnrollmentCode, issueRoleCode,
  issueStewardEnrollmentCode } from '../public/_worker.js/coord-issue.js';
import { redeemRoleCode, revokeRole } from '../public/_worker.js/coord-roles.js';
import { enroll, recoverEnrollment } from '../public/_worker.js/coord-enroll.js';
import { actorCheck, credential, identity } from '../public/_worker.js/research-auth.js';

const T0 = 1_700_000_000;
const sha = (s) => createHash('sha256').update(s).digest('hex');
const RS = sha('synthetic research token secret, identity rule tests only');
const BS = sha('synthetic bootstrap secret, identity rule tests only');
const OS = sha('synthetic operator secret, identity rule tests only');
const ENV = Object.freeze({ RESEARCH_TOKEN_SECRET: RS, COORD_BOOTSTRAP_SECRET: BS, COORD_OPERATOR_SECRET: OS });
const rid = (s) => `r_${sha(`identity rule test rid ${s}`).slice(0, 32)}`;
const [A, B, C, D, E, F, G] = ['a', 'b', 'c', 'd', 'e', 'f', 'g'].map(rid);
const [KIND_A, KIND_B, KIND_C, KIND_D, KIND_E] = ['kind_a', 'kind_b', 'kind_c', 'kind_d', 'kind_e'];
const hex = (bytes) => randomBytes(bytes).toString('hex');
const nonce = () => hex(16);
const refused = (error) => ({ ok: false, outcome: 'refused', error });
const UNKNOWN = Object.freeze({ ok: false, outcome: 'unknown' });

const b64 = (s) => Buffer.from(s).toString('base64url');
const mac = (msg) => createHmac('sha256', Buffer.from(RS, 'hex')).update(msg).digest('base64url');
const token = (r, tv = 1) => `plsr1.${b64(`${r}:${tv}`)}.${mac(`v1r:${r}:${tv}`)}`;
async function cred(r, tv = 1) {
  const c = await credential(new Request('https://relay.test/coord/x', { headers: { authorization: `Bearer ${token(r, tv)}` } }), ENV);
  assert.ok(!(c instanceof Response));
  return c;
}
const get = (d1, sql, ...v) => { const r = d1.raw.prepare(sql).get(...v); return r && { ...r }; };
const rows = (d1, sql, ...v) => d1.raw.prepare(sql).all(...v).map((r) => ({ ...r }));
const count = (d1, table, where = '1') => get(d1, `SELECT count(*) AS n FROM ${table} WHERE ${where}`).n;
const versions = (d1) => rows(d1, 'SELECT version FROM coord_schema ORDER BY version').map((r) => r.version);
const migration = (f) => readFileSync(new URL(f, MIGRATIONS), 'utf8');
const ZERO_FOUR = migration('0004_identity_lifecycle.sql');
const ident = (d1, r) => get(d1, 'SELECT tv, gen, status FROM coord_identities WHERE rid = ?1', r);
const voidable = (d1, r, kind = null) => rows(d1, 'SELECT code_id FROM coord_voidable WHERE rid = ?1 AND kind IS ?2 '
  + 'ORDER BY code_id', r, kind).map((x) => x.code_id);
const voidsOf = (d1, eventId) => rows(d1, 'SELECT code_id FROM coord_code_voids WHERE event_id = ?1 ORDER BY code_id',
  eventId).map((x) => x.code_id);
const sorted = (list) => [...list].sort();

// A store migrated up to and including the n-th migration, at T0.
function migrated(n) {
  const d1 = fakeD1({ migrate: false });
  for (const f of migrations().slice(0, n)) d1.raw.exec(migration(f));
  d1.control.now = T0;
  return d1;
}

// Every kind registered; kind_a initialized through the operations, its first steward A.
async function world() {
  const d1 = fakeD1({ schema: "INSERT INTO coord_kinds (kind) VALUES ('kind_a'), ('kind_b'), ('kind_c'), ('kind_d'), ('kind_e');" });
  d1.control.now = T0;
  for (const [r, h] of [[A, 'alice'], [B, 'bob'], [C, 'carol'], [D, 'dave'], [E, 'erin'], [F, 'frank'], [G, 'gina']]) {
    states.addIdentity(d1, r, h);
  }
  d1.grantA = await initialize(d1, KIND_A, A);
  d1.control.calls = 0;
  return d1;
}
async function initialize(d1, kind, r) {
  const b = await issueBootstrapCode(d1, ENV, BS, { kind, rid: r, nonce: nonce() });
  const out = await redeemBootstrapCode(d1, await cred(r), { kind, code: b.external.code, nonce: nonce() });
  assert.equal(out.internal.outcome, 'applied');
  return out.internal.event.grant_id;
}
const roleCode = async (d1, by, r, role = 'reviewer', kind = KIND_A) => {
  const out = await issueRoleCode(d1, await cred(by), { kind, rid: r, role, nonce: nonce() });
  assert.equal(out.internal.outcome, 'applied', JSON.stringify(out.external));
  return out.external;
};
const enrollCode = async (d1, by, kind = KIND_A) => {
  const out = await issueStewardEnrollmentCode(d1, await cred(by), { kind, nonce: nonce() });
  assert.equal(out.internal.outcome, 'applied', JSON.stringify(out.external));
  return out.external;
};
async function appoint(d1, issuer, r, role = 'reviewer', kind = KIND_A) {
  const code = await roleCode(d1, issuer, r, role, kind);
  const out = await redeemRoleCode(d1, await cred(r), { kind, code: code.code, nonce: nonce() });
  assert.equal(out.internal.outcome, 'applied', JSON.stringify(out.external));
  return out.internal.event.grant_id;
}
const liveGrant = (d1, r, role, kind) => get(d1, 'SELECT id FROM coord_roles WHERE rid = ?1 AND role = ?2 AND kind = ?3 '
  + 'AND ended_at IS NULL', r, role, kind)?.id;
async function enrolling(d1, code, handle) {
  const recovery = nonce();
  const req = { code, handle, nonce: nonce(), commitment: await recoveryCommitment(recovery) };
  const out = await enroll(d1, ENV, new Headers(), req);
  return { out, req: { ...req, recovery } };
}

// A raw event, for the tests of the database's rules alone.
function insertEvent(d1, fields) {
  const e = { id: newId('e'), key: hex(32), fingerprint: hex(32), attempt: randomUUID(), at: T0, ...fields };
  const names = Object.keys(e);
  d1.raw.prepare(`INSERT INTO coord_events (${names.join(', ')}) VALUES (${names.map((_, i) => `?${i + 1}`).join(', ')})`)
    .run(...Object.values(e));
  return e;
}
function insertRow(d1, table, row, verb = 'INSERT', tail = '') {
  const names = Object.keys(row);
  d1.raw.prepare(`${verb} INTO ${table} (${names.join(', ')}) VALUES (${names.map((_, i) => `?${i + 1}`).join(', ')}) ${tail}`)
    .run(...Object.values(row));
}
// Each insertion form of a row that must be refused, leaving every table as it was.
function refusedInEveryForm(d1, table, row, conflictColumn, why) {
  for (const [verb, tail] of [['INSERT', ''], ['INSERT OR REPLACE', ''], ['INSERT OR IGNORE', ''], ['REPLACE', ''],
    ['INSERT', 'ON CONFLICT DO NOTHING'], ['INSERT', `ON CONFLICT DO UPDATE SET ${conflictColumn} = excluded.${conflictColumn}`]]) {
    const before = d1.dump();
    assert.throws(() => insertRow(d1, table, row, verb, tail), /coord_|constraint/i, `${why} ${verb} ${tail}`);
    assert.equal(d1.dump(), before, `${why} ${verb} ${tail}`);
  }
}
function refusedSql(d1, sql, why, ...values) {
  const before = d1.dump();
  assert.throws(() => d1.raw.prepare(sql).run(...values), /coord_|constraint/i, why ?? sql);
  assert.equal(d1.dump(), before, why ?? sql);
}

// Bindings: a call that never reached the store, a response lost after commit, a competitor that commits after the
// change's checks before the store and before its batch, and one that rewrites the SQL the change sends.
const unsent = (d1) => ({ prepare: (s) => d1.prepare(s), batch: async () => { throw new Error('unreachable'); } });
const losing = (d1) => ({ prepare: (s) => d1.prepare(s), batch: async (l) => { await d1.batch(l); throw new Error('lost'); } });
const late = (d1, first) => ({ prepare: (s) => d1.prepare(s), batch: async (l) => { await first(); return d1.batch(l); } });
const rewriting = (d1, change) => ({ prepare: (s) => d1.prepare(change(s)), batch: (l) => d1.batch(l) });

async function unchanged(d1, run, expected, why) {
  const before = d1.dump();
  const out = await run();
  assert.deepEqual(out, expected, why);
  assert.equal(d1.dump(), before, why);
  return out;
}

// Scaffolding (see the header): 008D-shaped changes, each one protectedChange built from coord-voids.js,
// coord-authority.js and the runner. The expected prior state is a fingerprint parameter and a guard check.
const TARGET = 'LEFT JOIN coord_identities AS target ON target.rid = @rid';
const RESTRICTION = { rows: 1, sql: 'INSERT INTO coord_kind_restrictions (id, rid, kind, reason, restricted_at, restrict_event) '
  + `SELECT ev.restriction_id, ev.subject, ev.kind, @reason, ev.at, ev.id FROM ${CURRENT}` };
async function restrictSpec(by, { rid: r, rev, kind = KIND_A, n = nonce(), reason = 'test_reason', id = newId('x') }) {
  return {
    action: 'restrict', by: actorCheck(await cred(by), { scope: 'kind', kind }), nonce: n,
    params: { rid: r, reason, rev }, values: { rid: r, reason, rev, restriction_id: id }, from: [TARGET],
    event: { subject: 'target.rid', restriction_id: '@restriction_id', voided: voidCount('@rid', '@scope_kind') },
    checks: [
      { error: 'not_steward', sql: authority.holdsRole('@actor_rid', 'steward', '@scope_kind'), replay: true },
      { error: 'target_self', sql: '@rid IS NOT @actor_rid' },
      { error: 'target_ineligible', sql: "target.status IN ('active', 'suspended')" },
      { error: 'state_changed', sql: `${authority.restrictionRevision('@rid', '@scope_kind')} = @rev` },
      { error: 'already_restricted', sql: `NOT ${authority.restrictedIn('@rid', '@scope_kind')}` },
      { error: 'last_steward', sql: authority.stewardRemains('@scope_kind', '@rid') },
    ],
    effects: [VOID_CODES, RESTRICTION],
    post: [allVoided('@rid', '@scope_kind'), authority.restrictedIn('@rid', '@scope_kind'),
      authority.stewardRemains('@scope_kind', '@rid')],
  };
}
const SUSPENSION = { rows: 1, sql: 'INSERT INTO coord_suspensions (id, rid, reason, suspended_at, suspend_event) '
  + `SELECT ev.suspension_id, ev.subject, @reason, ev.at, ev.id FROM ${CURRENT}` };
const STATUS = (status) => ({ rows: 1, sql: `UPDATE coord_identities SET status = '${status}', gen = ev.gen `
  + `FROM ${CURRENT} AND coord_identities.rid = ev.subject` });
function suspendSpec({ rid: r, gen, n = nonce(), reason = 'test_reason', id = newId('s') }) {
  return {
    action: 'suspend', by: OPERATOR, scope: { scope: 'identity' }, nonce: n,
    params: { rid: r, reason, gen }, values: { rid: r, reason, gen, suspension_id: id }, from: [TARGET],
    event: { subject: 'target.rid', suspension_id: '@suspension_id', gen: 'target.gen + 1', tv: 'target.tv',
      voided: voidCount('@rid') },
    checks: [
      { error: 'target_unknown', sql: 'target.rid IS NOT NULL' },
      { error: 'target_revoked', sql: "target.status IS NOT 'revoked'" },
      { error: 'state_changed', sql: 'target.gen = @gen' },
      { error: 'already_suspended', sql: "target.status = 'active'" },
      { error: 'last_steward', sql: authority.everyKindKeepsSteward('@rid') },
    ],
    effects: [VOID_CODES, SUSPENSION, STATUS('suspended')],
    post: [allVoided('@rid'), authority.stewardsKeptAfter('@rid')],
  };
}
async function revokeSpec(by, { gen, tv = 1, n = nonce() }) {
  return {
    action: 'revoke_self', by: actorCheck(await cred(by, tv), { scope: 'identity' }), nonce: n,
    params: { tv, gen }, values: { gen },
    event: { subject: '@actor_rid', gen: '@gen + 1', tv: '@actor_tv', voided: voidCount('@actor_rid') },
    checks: [
      { error: 'state_changed', sql: `${authority.identityGeneration('@actor_rid')} = @gen` },
      { error: 'last_steward', sql: authority.everyKindKeepsSteward('@actor_rid') },
    ],
    effects: [VOID_CODES, STATUS('revoked')],
    post: [allVoided('@actor_rid'), authority.stewardsKeptAfter('@actor_rid')],
  };
}

// IR1: migration 0004

test('IR1 0004 applies after 0003 and records version 4; 0001 to 0003 are unedited; its objects, exactly; the view keeps its columns', () => {
  // The committed migrations, byte for byte as at 67a0de2.
  for (const [f, digest] of [['0001_coord_schema.sql', 'd355d8b1e976386956b893f872a0444f524c7d5aa1769d34bff26ca3e31f102a'],
    ['0002_research_identity.sql', '5b65396c9525b305bb5b0f0c7cdff13c7e8103ca00f2b32afce111c35e168621'],
    ['0003_enrollment_roles.sql', '3592498b165b3b8740a324402b083ea8a7da83d6bd5779a1668b03e7bffc5c58']]) {
    assert.equal(createHash('sha256').update(readFileSync(new URL(f, MIGRATIONS))).digest('hex'), digest, f);
  }
  // 0004 is the fourth migration. The whole list and SCHEMA_VERSION exactly are pinned by the latest migration's own test
  // (008E.1a: PJ12, 0005).
  assert.deepEqual(migrations().slice(0, 4), ['0001_coord_schema.sql', '0002_research_identity.sql',
    '0003_enrollment_roles.sql', '0004_identity_lifecycle.sql']);
  assert.ok(SCHEMA_VERSION >= 4);
  const v3 = migrated(3);
  const d1 = migrated(4);
  assert.deepEqual(versions(v3), [1, 2, 3]);
  assert.deepEqual(versions(d1), [1, 2, 3, 4]);
  const names = (db, type) => rows(db, "SELECT name FROM sqlite_master WHERE type = ?1 AND name LIKE 'coord_%' ORDER BY name", type)
    .map((r) => r.name);
  const added = (type) => names(d1, type).filter((n) => !names(v3, type).includes(n));
  assert.deepEqual(added('table'), ['coord_code_voids', 'coord_kind_restrictions', 'coord_suspensions']);
  assert.deepEqual(names(v3, 'table').filter((n) => !names(d1, 'table').includes(n)), ['coord_restrictions']);
  assert.deepEqual(added('view'), ['coord_voidable']);
  assert.deepEqual(added('index'), ['coord_code_voids_event', 'coord_events_commitment', 'coord_events_generation',
    'coord_events_rotation', 'coord_kind_restrictions_live', 'coord_suspensions_live']);
  assert.deepEqual(added('trigger'), ['coord_code_voids_fixed', 'coord_code_voids_insert_fresh', 'coord_code_voids_insert_matches',
    'coord_code_voids_no_delete', 'coord_codes_void_final', 'coord_events_lifecycle_fresh', 'coord_events_lifecycle_shape',
    'coord_identities_insert_initial', 'coord_identities_transition', 'coord_kind_init_void_code', 'coord_kind_restrictions_fixed',
    'coord_kind_restrictions_insert_fresh', 'coord_kind_restrictions_insert_matches', 'coord_kind_restrictions_lift_matches',
    'coord_kind_restrictions_lift_once', 'coord_kind_restrictions_no_delete', 'coord_roles_void_code', 'coord_suspensions_end_matches',
    'coord_suspensions_end_once', 'coord_suspensions_fixed', 'coord_suspensions_insert_fresh', 'coord_suspensions_insert_matches',
    'coord_suspensions_no_delete']);
  for (const t of added('table')) assert.equal(get(d1, `SELECT strict FROM pragma_table_list WHERE name = '${t}'`).strict, 1, t);
  // The effective-authority view keeps its interface.
  const cols = (db, t) => rows(db, `SELECT name FROM pragma_table_info('${t}')`).map((c) => c.name);
  assert.deepEqual(cols(d1, 'coord_effective_roles'), cols(v3, 'coord_effective_roles'));
  assert.deepEqual(cols(d1, 'coord_effective_roles'), ['grant_id', 'rid', 'role', 'kind']);
  // No production reader names the removed table (a reader still naming it would fail: "no such table").
  const dir = new URL('../public/_worker.js/', import.meta.url);
  for (const f of readdirSync(dir)) assert.doesNotMatch(readFileSync(new URL(f, dir), 'utf8'), /\bcoord_restrictions\b/, f);
  assert.throws(() => d1.raw.prepare('SELECT 1 FROM coord_restrictions').all(), /no such table/);
  // 0004's text: no time function, no kind, the version last, and an assertion first.
  assert.doesNotMatch(ZERO_FOUR, /unixepoch|\b(datetime|julianday|strftime|date|time)\(|CURRENT_(TIME|DATE|TIMESTAMP)/i);
  assert.doesNotMatch(ZERO_FOUR, /INSERT INTO coord_kinds/);
  assert.ok(ZERO_FOUR.indexOf('INSERT INTO coord_assert') < ZERO_FOUR.indexOf('INSERT INTO coord_actions'));
});

test('IR1 0004 refuses to run over a 0002 restriction, a non-initial identity or a reused commitment, and changes nothing', () => {
  const add = (db, status = 'active', tv = 1, r = A) => db.raw.prepare('INSERT INTO coord_identities (rid, handle, tv, status, '
    + 'created_at) VALUES (?1, ?2, ?3, ?4, 0)').run(r, `h${r.slice(2, 10)}`, tv, status);
  const commitment = hex(32);
  const reused = (db) => {
    for (const k of [1, 2]) {
      db.raw.prepare("INSERT INTO coord_events (id, key, fingerprint, attempt, at, actor, action, commitment) "
        + "VALUES (?1, ?2, ?3, ?4, 0, 'bootstrap', 'bootstrap_cancel', ?5)").run(newId('e'), hex(32), hex(32), randomUUID(),
        commitment);
      void k;
    }
  };
  for (const [why, setup] of [
    ['a restriction', (db) => { add(db); db.raw.exec(`INSERT INTO coord_restrictions VALUES ('${A}', 'kind_a', 'test_reason', 0)`); }],
    ['a suspended identity', (db) => add(db, 'suspended')],
    ['a revoked identity', (db) => add(db, 'revoked')],
    ['a credential version above 1', (db) => add(db, 'active', 2)],
    ['one commitment on two events', reused]]) {
    const db = migrated(3);
    setup(db);
    const before = db.dump();
    const schema = JSON.stringify(rows(db, 'SELECT type, name, sql FROM sqlite_master ORDER BY name'));
    assert.throws(() => db.raw.exec(ZERO_FOUR), /coord_assert/, why);
    assert.equal(db.dump(), before, why); // the old restriction is kept, never deleted or converted
    assert.equal(JSON.stringify(rows(db, 'SELECT type, name, sql FROM sqlite_master ORDER BY name')), schema, why);
    assert.deepEqual(versions(db), [1, 2, 3]);
  }
  // A consistent 0003 store migrates: its identities start generation 0, its events keep every field.
  const db = migrated(3);
  add(db);
  add(db, 'active', 1, B);
  db.raw.exec(ZERO_FOUR);
  assert.deepEqual(versions(db), [1, 2, 3, 4]);
  assert.deepEqual(rows(db, 'SELECT tv, gen, status FROM coord_identities'), [{ tv: 1, gen: 0, status: 'active' }, { tv: 1, gen: 0,
    status: 'active' }]);
});

test('IR1 a 0004 that stops part way records no version 4: every COORD read and change fails closed; running it again fails', async () => {
  // node:sqlite's exec runs statements one by one with no transaction, so a failure part way leaves the earlier ones
  // applied. Whether wrangler applies a D1 migration atomically is unverified (P1); this is the node:sqlite case only.
  const cuts = ['INSERT INTO coord_actions', 'CREATE UNIQUE INDEX coord_events_rotation', 'CREATE TABLE coord_code_voids',
    'CREATE TRIGGER coord_kind_init_void_code', 'CREATE TABLE coord_kind_restrictions', 'DROP TABLE coord_restrictions', 'CREATE VIEW coord_effective_roles',
    'CREATE TRIGGER coord_identities_transition', 'INSERT INTO coord_schema (version) VALUES (4)'];
  for (const cut of cuts) {
    const db = migrated(3);
    db.raw.exec("CREATE TABLE bumps (id INTEGER PRIMARY KEY, n INTEGER NOT NULL) STRICT; INSERT INTO bumps VALUES (1, 0);");
    states.addIdentity(db, A, 'alice');
    db.raw.exec(ZERO_FOUR.slice(0, ZERO_FOUR.indexOf(cut)));
    assert.deepEqual(versions(db), [1, 2, 3], cut);
    const info = await call(fakeEnv({ COORD_DB: db }), 'GET', '/coord/info');
    assert.equal(info.status, 503, cut);
    assert.deepEqual(await info.json(), { ok: false, error: 'coord_schema_mismatch' }, cut);
    const read = await identity(await cred(A), { scope: 'identity' }, db);
    assert.equal(read.status, 503, cut);
    const before = db.dump();
    const out = await protectedChange(db, { action: 'role_grant', by: actorCheck(await cred(A), { scope: 'identity' }),
      nonce: nonce(), effects: [{ rows: 1, sql: `UPDATE bumps SET n = n + 1 FROM ${CURRENT} AND bumps.id = 1` }] });
    assert.ok([JSON.stringify(refused('coord_schema_mismatch')), JSON.stringify(UNKNOWN)].includes(JSON.stringify(out)), cut);
    assert.equal(db.dump(), before, cut);
    if (cut !== cuts[0]) assert.throws(() => db.raw.exec(ZERO_FOUR), undefined, cut); // repair is manual
  }
});

// IR2: event shapes

const SHAPES = () => ({
  restrict: { actor: B, subject: C, kind: KIND_A, restriction_id: newId('x'), voided: 0 },
  unrestrict: { actor: B, subject: C, kind: KIND_A, restriction_id: newId('x') },
  suspend: { actor: 'operator', subject: C, suspension_id: newId('s'), gen: 1, tv: 1, voided: 0 },
  reinstate: { actor: 'operator', subject: C, suspension_id: newId('s'), gen: 2, tv: 1 },
  revoke_self: { actor: C, subject: C, gen: 3, tv: 1, voided: 0 },
  rotate: { actor: C, subject: C, gen: 0, tv: 2, commitment: hex(32) },
});

test('IR2 each lifecycle event has its own shape: required fields, no other field, and its one actor', async () => {
  const d1 = await world();
  const event = (action, fields) => ({ id: newId('e'), key: hex(32), fingerprint: hex(32), attempt: randomUUID(), at: T0, action,
    ...fields });
  for (const [action, good] of Object.entries(SHAPES())) {
    const bad = [];
    for (const field of Object.keys(good)) if (field !== 'actor') bad.push([`no ${field}`, { [field]: null }]);
    for (const [field, value] of [['role', 'steward'], ['code_id', newId('c')], ['grant_id', newId('g')], ['commitment', hex(32)],
      ['restriction_id', newId('x')], ['suspension_id', newId('s')], ['gen', 3], ['tv', 3], ['voided', 1], ['kind', KIND_A]]) {
      if (!(field in good)) bad.push([`with ${field}`, { [field]: value }]);
    }
    const actors = { restrict: [C, 'bootstrap', 'operator'], unrestrict: [C, 'bootstrap', 'operator'],
      suspend: ['bootstrap', B, C], reinstate: ['bootstrap', B, C], revoke_self: [B, 'operator', 'bootstrap'],
      rotate: [B, 'operator', 'bootstrap'] }[action];
    for (const actor of actors) bad.push([`by ${actor}`, { actor }]);
    for (const [why, change] of bad) {
      const before = d1.dump();
      assert.throws(() => insertRow(d1, 'coord_events', event(action, { ...good, ...change })),
        /coord_events: a lifecycle field|constraint/, `${action} ${why}`);
      assert.equal(d1.dump(), before, `${action} ${why}`);
    }
    insertRow(d1, 'coord_events', event(action, good)); // the shape alone: no record or status changes here
  }
  // The new fields on 0003's actions, and the operator on any of them, are refused.
  for (const action of ['bootstrap_issue', 'bootstrap_cancel', 'bootstrap_redeem', 'code_issue', 'code_cancel', 'enroll',
    'role_grant', 'role_revoke', 'role_renounce']) {
    for (const change of [{ restriction_id: newId('x') }, { suspension_id: newId('s') }, { gen: 0 }, { tv: 1 }, { voided: 0 },
      { actor: 'operator' }]) {
      assert.throws(() => insertRow(d1, 'coord_events', event(action, { actor: B, ...change })), /coord_events: a lifecycle field/,
        `${action} ${JSON.stringify(change)}`);
    }
    insertRow(d1, 'coord_events', event(action, { actor: B }));
  }
});

// IR3: restriction records

function restrictEvent(d1, { subject, kind = KIND_A, id = newId('x'), voided = 0, actor = A, at = T0, action = 'restrict' }) {
  return insertEvent(d1, { actor, action, subject, kind, restriction_id: id, at,
    ...(action === 'restrict' ? { voided } : {}) });
}
const restrictionRow = (e, extra = {}) => ({ id: e.restriction_id, rid: e.subject, kind: e.kind, reason: 'test_reason',
  restricted_at: e.at, restrict_event: e.id, ...extra });

test('IR3 a restriction record matches its event, is live once per identity and kind, lifts once, and is never deleted', async () => {
  const d1 = await world();
  await initialize(d1, KIND_B, B);
  const e = restrictEvent(d1, { subject: C });
  const other = restrictEvent(d1, { subject: D });
  for (const [why, row] of [['another id', restrictionRow(e, { id: newId('x') })], ['another identity', restrictionRow(e, { rid: D })],
    ['another kind', restrictionRow(e, { kind: KIND_B })], ['another time', restrictionRow(e, { restricted_at: T0 + 1 })],
    ['another event', restrictionRow(e, { restrict_event: other.id })], ['lifted at insert', restrictionRow(e, { lifted_at: T0 })],
    ['a lifting event', restrictionRow(restrictEvent(d1, { subject: C, action: 'unrestrict' }))]]) {
    refusedInEveryForm(d1, 'coord_kind_restrictions', row, 'reason', why);
  }
  // Formats (formerly 0002's, research-auth T1): a reason code, never text; times and ids in their forms.
  for (const [why, row] of [['free text', { reason: 'free text reason' }], ['capitals', { reason: 'Reason' }],
    ['too long', { reason: 'r'.repeat(33) }], ['empty', { reason: '' }]]) {
    refusedSql(d1, 'INSERT INTO coord_kind_restrictions (id, rid, kind, reason, restricted_at, restrict_event) VALUES (?1, ?2, ?3, ?4, '
      + '?5, ?6)', why, ...Object.values(restrictionRow(e, row)));
  }
  // An uninitialized kind is refused by its foreign key, before any rule could match.
  const uninit = restrictEvent(d1, { subject: C, kind: KIND_C });
  assert.throws(() => insertRow(d1, 'coord_kind_restrictions', restrictionRow(uninit)), /FOREIGN KEY|coord_/);
  insertRow(d1, 'coord_kind_restrictions', restrictionRow(e));
  // One live restriction per identity and kind, in every form; another kind is separate.
  const second = restrictEvent(d1, { subject: C });
  refusedInEveryForm(d1, 'coord_kind_restrictions', restrictionRow(second), 'reason', 'a second live restriction');
  refusedInEveryForm(d1, 'coord_kind_restrictions', restrictionRow(e), 'reason', 'the same record again');
  insertRow(d1, 'coord_kind_restrictions', restrictionRow(restrictEvent(d1, { subject: C, kind: KIND_B, actor: B })));
  // Only the lifting fields change, once, by the matching lift event.
  for (const set of [`id = '${newId('x')}'`, `rid = '${D}'`, "kind = 'kind_b'", "reason = 'other'", 'restricted_at = 5',
    `restrict_event = '${other.id}'`]) {
    refusedSql(d1, `UPDATE coord_kind_restrictions SET ${set} WHERE id = '${e.restriction_id}'`, set);
  }
  const lift = (ev, extra = '') => `UPDATE coord_kind_restrictions SET lifted_at = ${ev.at}, lift_event = '${ev.id}'${extra} `
    + `WHERE id = '${e.restriction_id}'`;
  for (const [why, ev] of [['a restrict event', other], ['its own restrict event', e],
    ['another record\'s lift', restrictEvent(d1, { subject: C, action: 'unrestrict' })],
    ['another identity\'s', restrictEvent(d1, { subject: D, id: e.restriction_id, action: 'unrestrict' })],
    ['another time', restrictEvent(d1, { subject: C, id: e.restriction_id, action: 'unrestrict', at: T0 + 1 })]]) {
    refusedSql(d1, why === 'another time' ? lift(ev, `, lifted_at = ${T0}`) : lift(ev), why);
  }
  const lifting = restrictEvent(d1, { subject: C, id: e.restriction_id, action: 'unrestrict' });
  for (const extra of [", reason = 'other'", ', restricted_at = 1']) refusedSql(d1, lift(lifting, extra), `lifted with ${extra}`);
  d1.raw.exec(lift(lifting));
  refusedSql(d1, lift(lifting), 'lifted twice');
  refusedInEveryForm(d1, 'coord_kind_restrictions', restrictionRow(e), 'reason', 'a lifted record put back live');
  refusedSql(d1, `UPDATE coord_kind_restrictions SET lifted_at = NULL, lift_event = NULL WHERE id = '${e.restriction_id}'`, 'unlifted');
  refusedSql(d1, `DELETE FROM coord_kind_restrictions WHERE id = '${e.restriction_id}'`, 'deleted');
  // A later restriction is a new record with a new id; the lifted one stays.
  states.restrict(d1, C, KIND_A, { by: A });
  assert.equal(count(d1, 'coord_kind_restrictions', `rid = '${C}' AND kind = 'kind_a'`), 2);
  // A restriction is recorded only once its event's codes are void: a count it did not void, or a code left.
  assert.throws(() => insertRow(d1, 'coord_kind_restrictions', restrictionRow(restrictEvent(d1, { subject: B, voided: 1 }))),
    /coord_kind_restrictions: a new restriction/, 'a count it did not void, with nothing to void');
  const code = await roleCode(d1, A, D);
  for (const voided of [0, 1]) {
    const ev = restrictEvent(d1, { subject: D, voided });
    assert.throws(() => insertRow(d1, 'coord_kind_restrictions', restrictionRow(ev)), /coord_kind_restrictions: a new restriction/,
      `voided ${voided}`);
  }
  assert.equal(count(d1, 'coord_code_voids', `code_id = '${code.code_id}'`), 0);
});

// IR4: suspension records

function suspendEvent(d1, { subject = C, id = newId('s'), gen, tv = 1, voided = 0, at = T0, action = 'suspend' }) {
  return insertEvent(d1, { actor: 'operator', action, subject, suspension_id: id, gen, tv, at,
    ...(action === 'suspend' ? { voided } : {}) });
}
const suspensionRow = (e, extra = {}) => ({ id: e.suspension_id, rid: e.subject, reason: 'test_reason', suspended_at: e.at,
  suspend_event: e.id, ...extra });

test('IR4 a suspension record matches its event and its identity\'s next generation, needs an active identity with its codes void, and is live once', async () => {
  const d1 = await world();
  const e = suspendEvent(d1, { gen: 1 });
  // Each wrong event is of a generation of its own, since one event holds each (IR7).
  for (const [why, row] of [['another id', suspensionRow(e, { id: newId('s') })], ['another identity', suspensionRow(e, { rid: D })],
    ['another time', suspensionRow(e, { suspended_at: T0 + 1 })], ['ended at insert', suspensionRow(e, { reinstated_at: T0 })],
    ['a generation ahead', suspensionRow(suspendEvent(d1, { gen: 2 }))], ['the generation it has', suspensionRow(suspendEvent(d1, { gen: 0 }))],
    ['another credential version', suspensionRow(suspendEvent(d1, { subject: G, gen: 1, tv: 2 }))],
    ['a reinstatement event', suspensionRow(suspendEvent(d1, { subject: F, gen: 1, action: 'reinstate' }))]]) {
    refusedInEveryForm(d1, 'coord_suspensions', row, 'reason', why);
  }
  // Formats: a reason code, never text. (A CHECK failure under OR IGNORE skips the row silently, so a plain INSERT.)
  for (const reason of ['Free text', 'free text reason', 'r'.repeat(33), '']) {
    refusedSql(d1, 'INSERT INTO coord_suspensions (id, rid, reason, suspended_at, suspend_event) VALUES (?1, ?2, ?3, ?4, ?5)', reason,
      ...Object.values(suspensionRow(e, { reason })));
  }
  // Only an active identity; and only once its codes are void.
  states.revoke(d1, D);
  refusedInEveryForm(d1, 'coord_suspensions', suspensionRow(suspendEvent(d1, { subject: D, gen: 2 })), 'reason', 'revoked');
  await roleCode(d1, A, E);
  refusedInEveryForm(d1, 'coord_suspensions', suspensionRow(suspendEvent(d1, { subject: E, gen: 1 })), 'reason', 'codes left');
  refusedInEveryForm(d1, 'coord_suspensions', suspensionRow(suspendEvent(d1, { subject: B, gen: 1, voided: 1 })), 'reason',
    'a count it did not void');
  insertRow(d1, 'coord_suspensions', suspensionRow(e));
  refusedInEveryForm(d1, 'coord_suspensions', suspensionRow(e), 'reason', 'the same record again');
  d1.raw.exec(`UPDATE coord_identities SET status = 'suspended', gen = 1 WHERE rid = '${C}'`);
  refusedInEveryForm(d1, 'coord_suspensions', suspensionRow(suspendEvent(d1, { gen: 3 })), 'reason', 'a second live suspension');
  for (const set of [`id = '${newId('s')}'`, `rid = '${D}'`, "reason = 'other'", 'suspended_at = 5', `suspend_event = '${newId('e')}'`]) {
    refusedSql(d1, `UPDATE coord_suspensions SET ${set} WHERE id = '${e.suspension_id}'`, set);
  }
  refusedSql(d1, `DELETE FROM coord_suspensions WHERE id = '${e.suspension_id}'`, 'deleted');
});

test('IR4 a suspension ends once, only by the reinstatement of the next generation that names it, while it holds the identity', async () => {
  // C suspended by s (generation 1); each wrong ending in a world of its own, since one event holds each generation.
  const suspended = async () => {
    const d1 = await world();
    d1.s = states.suspend(d1, C);
    return d1;
  };
  const end = (d1, ev) => `UPDATE coord_suspensions SET reinstated_at = ${ev.at}, reinstate_event = '${ev.id}' WHERE id = '${d1.s.id}'`;
  for (const [why, make] of [
    ['its own suspension event', (d1) => d1.s.event],
    ['another suspension event naming it', (d1) => suspendEvent(d1, { id: d1.s.id, gen: 2 })],
    ['another suspension\'s reinstatement', (d1) => suspendEvent(d1, { gen: 2, action: 'reinstate' })],
    ['a generation ahead', (d1) => suspendEvent(d1, { id: d1.s.id, gen: 3, action: 'reinstate' })],
    ['another credential version', (d1) => suspendEvent(d1, { id: d1.s.id, gen: 2, tv: 2, action: 'reinstate' })],
    ['another identity\'s', (d1) => { states.suspend(d1, E); return suspendEvent(d1, { subject: E, id: d1.s.id, gen: 2, action: 'reinstate' }); }],
    ['another time', (d1) => ({ ...suspendEvent(d1, { id: d1.s.id, gen: 2, action: 'reinstate', at: T0 + 1 }), at: T0 + 2 })]]) {
    const d1 = await suspended();
    refusedSql(d1, end(d1, make(d1)), why);
  }
  // A suspension whose identity was moved on is not the one to end (labelled: the identity rule dropped, so C's
  // generation is changed by hand).
  const moved = await suspended();
  moved.raw.exec(`DROP TRIGGER coord_identities_transition; UPDATE coord_identities SET gen = 3 WHERE rid = '${C}'`);
  refusedSql(moved, end(moved, suspendEvent(moved, { id: moved.s.id, gen: 4, action: 'reinstate' })), 'begun in an earlier generation');
  const d1 = await suspended();
  const back = suspendEvent(d1, { id: d1.s.id, gen: 2, action: 'reinstate' });
  refusedSql(d1, end(d1, back).replace(' WHERE', ", reason = 'other' WHERE"), 'ended with a new reason');
  d1.raw.exec(end(d1, back));
  refusedSql(d1, end(d1, back), 'ended twice');
  refusedSql(d1, `UPDATE coord_suspensions SET reinstated_at = NULL, reinstate_event = NULL WHERE id = '${d1.s.id}'`, 'reopened');
  refusedSql(d1, `DELETE FROM coord_suspensions WHERE id = '${d1.s.id}'`, 'deleted');
  d1.raw.exec(`UPDATE coord_identities SET status = 'active', gen = 2 WHERE rid = '${C}'`);
  assert.deepEqual(ident(d1, C), { tv: 1, gen: 2, status: 'active' });
});

// IR5: identity transitions

test('IR5 a new identity starts active at version 1 and generation 0, in every insertion form', async () => {
  const d1 = await world();
  for (const [why, row] of [['suspended', { status: 'suspended' }], ['revoked', { status: 'revoked' }], ['version 2', { tv: 2 }],
    ['generation 1', { gen: 1 }]]) {
    refusedInEveryForm(d1, 'coord_identities', { rid: rid(`new ${why}`), handle: 'newcomer', tv: 1, status: 'active', created_at: 0,
      ...row }, 'handle', why);
  }
  states.addIdentity(d1, rid('new'), 'newcomer');
  assert.deepEqual(ident(d1, rid('new')), { tv: 1, gen: 0, status: 'active' });
});

const raw = (set, r = C) => `UPDATE coord_identities SET ${set} WHERE rid = '${r}'`;

test('IR5 a status or generation change needs its own event and record: never a raw change, a lone event or another identity\'s', async () => {
  const d1 = await world();
  for (const set of ["status = 'suspended'", "status = 'suspended', gen = 1", "status = 'revoked', gen = 1", 'tv = 2',
    'gen = 1', "status = 'active', gen = 1", "status = 'suspended', gen = 1, tv = 2"]) {
    for (const verb of ['UPDATE', 'UPDATE OR REPLACE', 'UPDATE OR IGNORE']) refusedSql(d1, raw(set).replace('UPDATE', verb), `${verb} ${set}`);
  }
  // A suspension event alone, without its record, suspends nothing; nor does another identity's suspension.
  suspendEvent(d1, { subject: E, gen: 1 });
  refusedSql(d1, raw("status = 'suspended', gen = 1", E), 'a suspension event without its record');
  states.suspend(d1, D);
  refusedSql(d1, raw("status = 'suspended', gen = 1"), 'another identity\'s suspension');
  // An insert that would replace a row is refused before conflict resolution (0002), whatever state it names.
  refusedInEveryForm(d1, 'coord_identities', { rid: D, handle: 'dave', tv: 1, status: 'active', created_at: 0 }, 'status',
    'a suspended identity replaced');
});

test('IR5 an earlier transition event never authorizes a later change: generations only move on, one event each', async () => {
  const d1 = await world();
  // C: suspended (1), reinstated (2), suspended (3), in the same second.
  const s1 = states.suspend(d1, C);
  states.reinstate(d1, C);
  states.suspend(d1, C);
  // The reinstatement of generation 2 is history: back to 2, on to 4, or to 3 with no event, all refused.
  for (const set of ["status = 'active', gen = 2", "status = 'active', gen = 4", "status = 'active'", "status = 'active', gen = 3"]) {
    refusedSql(d1, raw(set), `historical reinstatement: ${set}`);
  }
  // An event for generation 4 that names the earlier, ended suspension cannot end it, so it reinstates nothing.
  const wrong = suspendEvent(d1, { id: s1.id, gen: 4, action: 'reinstate' });
  refusedSql(d1, `UPDATE coord_suspensions SET reinstated_at = ${wrong.at}, reinstate_event = '${wrong.id}' WHERE id = '${s1.id}'`,
    'the earlier suspension ended again');
  refusedSql(d1, raw("status = 'active', gen = 4"), 'a reinstatement of an ended suspension');
  // F: suspended (1) and reinstated (2): its suspension event of generation 1 cannot suspend it again.
  states.suspend(d1, F);
  states.reinstate(d1, F);
  for (const set of ["status = 'suspended', gen = 1", "status = 'suspended', gen = 3", "status = 'suspended', gen = 2"]) {
    refusedSql(d1, raw(set, F), `historical suspension: ${set}`);
  }
  assert.deepEqual([ident(d1, C), ident(d1, F)], [{ tv: 1, gen: 3, status: 'suspended' }, { tv: 1, gen: 2, status: 'active' }]);
});

test('IR5 a credential version changes only by the rotation to that version, of this identity, made in its generation, while active', async () => {
  const d1 = await world();
  insertEvent(d1, { actor: D, action: 'rotate', subject: D, gen: 0, tv: 2, commitment: hex(32) });
  refusedSql(d1, raw('tv = 2'), 'another identity\'s rotation');
  insertEvent(d1, { actor: C, action: 'rotate', subject: C, gen: 0, tv: 3, commitment: hex(32) });
  refusedSql(d1, raw('tv = 3'), 'a version ahead');
  refusedSql(d1, raw('tv = 2'), 'no rotation to version 2');
  // A rotation made in an earlier generation: C reaches generation 2, then a rotation event of generation 0 appears.
  states.suspend(d1, C);
  states.reinstate(d1, C);
  insertEvent(d1, { actor: C, action: 'rotate', subject: C, gen: 0, tv: 2, commitment: hex(32) });
  refusedSql(d1, raw('tv = 2'), 'a rotation of an earlier generation');
  refusedSql(d1, raw('tv = 2, gen = 0'), 'the generation set back to match it');
  // While suspended, and together with a status change.
  states.rotate(d1, E);
  states.suspend(d1, E);
  insertEvent(d1, { actor: E, action: 'rotate', subject: E, gen: 1, tv: 3, commitment: hex(32) });
  refusedSql(d1, raw('tv = 3', E), 'a rotation while suspended');
  refusedSql(d1, raw("tv = 3, status = 'active'", E), 'a rotation reactivating a suspended identity');
  refusedSql(d1, raw("tv = 3, status = 'active', gen = 2", E), 'a rotation with a reinstatement');
  const rot = states.rotate(d1, F);
  assert.deepEqual([rot.gen, rot.tv, ident(d1, F).tv], [0, 2, 2]);
});

test('IR5 each transition\'s own from-state, to-state, generation step and version: an event of one transition never authorizes another', async () => {
  const d1 = await world();
  // A rotation event to version 2 (C, generation 0) moves the version only, keeping the status active.
  insertEvent(d1, { actor: C, action: 'rotate', subject: C, gen: 0, tv: 2, commitment: hex(32) });
  for (const set of ["tv = 2, status = 'suspended'", "tv = 2, status = 'revoked'"]) refusedSql(d1, raw(set), `rotation: ${set}`);
  // A suspension event and its live record (D, generation 1) suspend D: never revoke it, nor leave it active.
  const sD = suspendEvent(d1, { subject: D, gen: 1 });
  insertRow(d1, 'coord_suspensions', suspensionRow(sD));
  for (const set of ["status = 'revoked', gen = 1", 'gen = 1', "status = 'active', gen = 1"]) refusedSql(d1, raw(set, D), `suspension: ${set}`);
  d1.raw.exec(raw("status = 'suspended', gen = 1", D));
  // A reinstatement event that ended D's suspension reinstates D: never revokes it.
  const back = suspendEvent(d1, { subject: D, id: sD.suspension_id, gen: 2, action: 'reinstate' });
  d1.raw.exec(`UPDATE coord_suspensions SET reinstated_at = ${back.at}, reinstate_event = '${back.id}' WHERE id = '${sD.suspension_id}'`);
  for (const set of ["status = 'revoked', gen = 2", "status = 'suspended', gen = 2"]) refusedSql(d1, raw(set, D), `reinstatement: ${set}`);
  d1.raw.exec(raw("status = 'active', gen = 2", D));
  // A permanent revocation event: from active only, to revoked only, one generation on, at the same version, with its
  // count and its codes void.
  const S = states.suspend(d1, E);
  insertEvent(d1, { actor: E, action: 'revoke_self', subject: E, gen: 2, tv: 1, voided: 0 });
  refusedSql(d1, raw("status = 'revoked', gen = 2", E), 'revocation of a suspended identity');
  void S;
  insertEvent(d1, { actor: F, action: 'revoke_self', subject: F, gen: 1, tv: 1, voided: 0 });
  for (const set of ["status = 'suspended', gen = 1", "status = 'active', gen = 1"]) refusedSql(d1, raw(set, F), `revocation: ${set}`);
  insertEvent(d1, { actor: G, action: 'revoke_self', subject: G, gen: 5, tv: 1, voided: 0 });
  refusedSql(d1, raw("status = 'revoked', gen = 5", G), 'revocation skipping generations');
  insertEvent(d1, { actor: B, action: 'revoke_self', subject: B, gen: 1, tv: 2, voided: 0 });
  refusedSql(d1, raw("status = 'revoked', gen = 1, tv = 2", B), 'revocation with a new version');
  insertEvent(d1, { actor: A, action: 'revoke_self', subject: A, gen: 1, tv: 1, voided: 1 });
  refusedSql(d1, raw("status = 'revoked', gen = 1", A), 'a revocation count it did not void');
  d1.raw.exec(raw("status = 'revoked', gen = 1", F));
  assert.deepEqual(ident(d1, F), { tv: 1, gen: 1, status: 'revoked' });
});

test('IR5 permanent revocation needs the identity\'s own event with its codes void, and is final whatever event exists', async () => {
  const d1 = await world();
  await roleCode(d1, A, F);
  insertEvent(d1, { actor: F, action: 'revoke_self', subject: F, gen: 1, tv: 1, voided: 0 });
  refusedSql(d1, raw("status = 'revoked', gen = 1", F), 'a revocation that left a code');
  states.revoke(d1, G);
  suspendEvent(d1, { subject: G, gen: 2, action: 'reinstate' });
  insertEvent(d1, { actor: G, action: 'rotate', subject: G, gen: 1, tv: 2, commitment: hex(32) });
  for (const set of ["status = 'active', gen = 2", 'tv = 2', "status = 'suspended', gen = 2", "status = 'revoked', gen = 2"]) {
    refusedSql(d1, raw(set, G), `revoked: ${set}`);
  }
  assert.throws(() => states.suspend(d1, G), /coord_/);
  assert.throws(() => states.revoke(d1, G), /coord_/);
  assert.deepEqual(ident(d1, G), { tv: 1, gen: 1, status: 'revoked' });
});

test('IR5 transitions in one second stay distinct: an identity\'s generation and version name exactly one event each', async () => {
  const d1 = await world();
  // Every event at T0: the times are equal, so only the generation and version tell them apart.
  const s1 = states.suspend(d1, C);
  states.reinstate(d1, C);
  states.rotate(d1, C);
  const s2 = states.suspend(d1, C);
  states.reinstate(d1, C);
  states.rotate(d1, C);
  states.revoke(d1, C);
  assert.equal(count(d1, 'coord_events', `subject = '${C}' AND at <> ${T0}`), 0);
  assert.deepEqual(ident(d1, C), { tv: 3, gen: 5, status: 'revoked' });
  const at = (gen) => rows(d1, "SELECT action FROM coord_events WHERE subject = ?1 AND gen = ?2 AND action IN ('suspend', 'reinstate', "
    + "'revoke_self')", C, gen).map((r) => r.action);
  assert.deepEqual([1, 2, 3, 4, 5].map(at), [['suspend'], ['reinstate'], ['suspend'], ['reinstate'], ['revoke_self']]);
  assert.deepEqual(rows(d1, "SELECT tv, gen FROM coord_events WHERE subject = ?1 AND action = 'rotate' ORDER BY tv", C),
    [{ tv: 2, gen: 2 }, { tv: 3, gen: 4 }]);
  // Each suspension record names the event of its generation.
  assert.deepEqual([s1.event.gen, s2.event.gen], [1, 3]);
  assert.equal(count(d1, 'coord_suspensions', `rid = '${C}' AND reinstated_at IS NULL`), 0);
});

test('IR5 a rotation never moves the generation and a status transition never moves the version, whatever events name both', async () => {
  const d1 = await world();
  // C at generation 0, version 1: a rotation event to version 2 made in generation 1 rotates C neither with the
  // generation step nor without it.
  insertEvent(d1, { actor: C, action: 'rotate', subject: C, gen: 1, tv: 2, commitment: hex(32) });
  for (const set of ['tv = 2, gen = 1', 'tv = 2']) refusedSql(d1, raw(set), `a rotation event of generation 1: ${set}`);
  // D's own suspension event and record (generation 1, version 1), and a rotation event that names generation 1 and
  // version 2: the suspension never moves the version.
  const sD = suspendEvent(d1, { subject: D, gen: 1 });
  insertRow(d1, 'coord_suspensions', suspensionRow(sD));
  insertEvent(d1, { actor: D, action: 'rotate', subject: D, gen: 1, tv: 2, commitment: hex(32) });
  refusedSql(d1, raw("status = 'suspended', gen = 1, tv = 2", D), 'a suspension with a version change');
  d1.raw.exec(raw("status = 'suspended', gen = 1", D));
  // Nor does the reinstatement that ends it.
  const back = suspendEvent(d1, { subject: D, id: sD.suspension_id, gen: 2, action: 'reinstate' });
  d1.raw.exec(`UPDATE coord_suspensions SET reinstated_at = ${back.at}, reinstate_event = '${back.id}' WHERE id = '${sD.suspension_id}'`);
  refusedSql(d1, raw("status = 'active', gen = 2, tv = 2", D), 'a reinstatement with a version change');
  d1.raw.exec(raw("status = 'active', gen = 2", D));
  // A suspension event that names a version other than the identity's gets no record, so it suspends nothing.
  const sE = suspendEvent(d1, { subject: E, gen: 1, tv: 2 });
  assert.throws(() => insertRow(d1, 'coord_suspensions', suspensionRow(sE)), /coord_suspensions: a new suspension/);
  refusedSql(d1, raw("status = 'suspended', gen = 1, tv = 2", E), 'a suspension event at another version');
  // Nor does a revocation event that names another version revoke.
  insertEvent(d1, { actor: F, action: 'revoke_self', subject: F, gen: 1, tv: 2, voided: 0 });
  for (const set of ["status = 'revoked', gen = 1, tv = 2", "status = 'revoked', gen = 1"]) refusedSql(d1, raw(set, F), `revocation: ${set}`);
  assert.deepEqual([C, D, E, F].map((r) => ident(d1, r)), [{ tv: 1, gen: 0, status: 'active' }, { tv: 1, gen: 2, status: 'active' },
    { tv: 1, gen: 0, status: 'active' }, { tv: 1, gen: 0, status: 'active' }]);
});

test('IR5 generations and versions stop at 999999999999999, a safe integer: the next one fails closed and never wraps (labelled: set with 0004\'s transition rule and 0002\'s version step dropped, then restored)', async () => {
  const MAX = 999999999999999;
  assert.ok(Number.isSafeInteger(MAX + 1));
  const d1 = await world();
  // Out of range or fractional: refused by the event columns themselves, before any rule reads them.
  for (const bad of [{ gen: MAX + 1 }, { gen: -1 }, { gen: 1.5 }, { tv: MAX + 1 }, { tv: 0 }, { tv: 2.5 }]) {
    const before = d1.dump();
    assert.throws(() => suspendEvent(d1, { subject: C, gen: 1, ...bad }), /CHECK constraint failed|cannot store REAL value in INTEGER column/, JSON.stringify(bad));
    assert.equal(d1.dump(), before, JSON.stringify(bad));
  }
  // Exceptional state: C at the last generation and D at the last version, written with the two rules dropped.
  const rules = ['coord_identities_transition', 'coord_identities_tv_step']
    .map((n) => get(d1, 'SELECT sql FROM sqlite_master WHERE name = ?1', n).sql);
  d1.raw.exec('DROP TRIGGER coord_identities_transition; DROP TRIGGER coord_identities_tv_step');
  for (const set of [`gen = ${MAX + 1}`, 'gen = -1', 'gen = 1.5', `tv = ${MAX + 1}`]) {
    assert.throws(() => d1.raw.exec(raw(set)), /CHECK constraint failed|cannot store REAL value in INTEGER column/, `the identity's own column: ${set}`);
  }
  d1.raw.exec(raw(`gen = ${MAX}`));
  d1.raw.exec(raw(`tv = ${MAX}`, D));
  for (const r of rules) d1.raw.exec(r);
  // The next status transition and the next rotation cannot be recorded: refused before commit, nothing written.
  await unchanged(d1, () => protectedChange(d1, suspendSpec({ rid: C, gen: MAX })), UNKNOWN, 'a suspension past the last generation');
  await unchanged(d1, async () => protectedChange(d1, await revokeSpec(C, { gen: MAX })), UNKNOWN, 'a revocation past the last generation');
  assert.throws(() => states.suspend(d1, C), /CHECK constraint failed/);
  assert.throws(() => states.rotate(d1, D), /CHECK constraint failed/);
  assert.deepEqual([ident(d1, C), ident(d1, D)], [{ tv: 1, gen: MAX, status: 'active' }, { tv: MAX, gen: 0, status: 'active' }]);
  // An expected state is a safe integer in the fingerprint, or the request is refused before anything is sent.
  for (const gen of [2 ** 53, 1.5, -0.5, Number.NaN]) {
    assert.throws(() => requestFingerprint({ action: 'suspend', principal: 'operator', scope: 'identity', params: { gen } }), TypeError,
      String(gen));
  }
});

// IR6: code voids

// C's codes, of every class the set includes or leaves out: d1.x holds their ids, d1.t their texts. kind_a and kind_b
// are initialized, kind_c is not.
async function voidWorld() {
  const d1 = await world();
  const x = {};
  const t = {};
  const keep = (name, external) => { x[name] = external.code_id; t[name] = external.code; return external; };
  // Through C's first steward grant, since ended: already dead, never voided.
  const g0 = await appoint(d1, A, C, 'steward');
  keep('e0', await enrollCode(d1, C));
  assert.equal((await revokeRole(d1, await cred(A), { kind: KIND_A, rid: C, role: 'steward', grant_id: g0, nonce: nonce() }))
    .internal.outcome, 'applied');
  await appoint(d1, A, C, 'steward'); // C's live steward grant in kind_a
  keep('r2', await roleCode(d1, C, E)); // expires first
  d1.control.now = T0 + COORD.ttl.role; // r2 has expired; it is still outstanding
  keep('e1', await enrollCode(d1, C));
  keep('r1', await roleCode(d1, C, D));
  keep('e2', await enrollCode(d1, C));
  assert.equal((await cancelStewardCode(d1, await cred(C), { kind: KIND_A, code_id: x.e2, nonce: nonce() })).internal.outcome,
    'applied'); // cancelled
  keep('r4', await roleCode(d1, C, F));
  assert.equal((await redeemRoleCode(d1, await cred(F), { kind: KIND_A, code: t.r4, nonce: nonce() })).internal.outcome, 'applied');
  keep('q1', await roleCode(d1, A, C, 'reviewer')); // bound to C, through A's live grant
  keep('ea', await enrollCode(d1, A)); // another steward's
  // kind_b: B its first steward; G a steward whose grant ends after it issued q0 for C; C a steward too.
  await initialize(d1, KIND_B, B);
  const gG = await appoint(d1, B, G, 'steward', KIND_B);
  keep('q0', await roleCode(d1, G, C, 'reviewer', KIND_B));
  assert.equal((await revokeRole(d1, await cred(B), { kind: KIND_B, rid: G, role: 'steward', grant_id: gG, nonce: nonce() }))
    .internal.outcome, 'applied');
  await appoint(d1, B, C, 'steward', KIND_B);
  keep('b1', await enrollCode(d1, C, KIND_B));
  // kind_c, not initialized: a bootstrap code bound to C and an operator enrollment code bound to nobody.
  keep('bc1', (await issueBootstrapCode(d1, ENV, BS, { kind: KIND_C, rid: C, nonce: nonce() })).external);
  keep('oe1', (await issueOperatorEnrollmentCode(d1, ENV, BS, { kind: KIND_C, nonce: nonce() })).external);
  Object.assign(d1, { x, t });
  return d1;
}

test('IR6 the void set is exactly the approved one: C\'s live-grant codes and its bound codes, by kind and for the whole identity', async () => {
  const d1 = await voidWorld();
  const { x } = d1;
  // A restriction in kind_a: codes issued through C's live grant there (expired or not) and role codes bound to C there.
  assert.deepEqual(voidable(d1, C, KIND_A), sorted([x.e1, x.r1, x.r2, x.q1]));
  assert.deepEqual(voidable(d1, C, KIND_B), [x.b1]);
  assert.deepEqual(voidable(d1, C, KIND_C), []); // a bootstrap code is voided by a change to the whole identity only
  // A suspension or permanent revocation: all of those in every kind, and the bootstrap code bound to C.
  assert.deepEqual(voidable(d1, C), sorted([x.e1, x.r1, x.r2, x.q1, x.b1, x.bc1]));
  // Never: through an ended grant (e0), through a live grant since ended (q0), closed codes (e2, r4), another steward's
  // codes (ea), and an operator enrollment code bound to nobody (oe1).
  const everyone = rows(d1, 'SELECT DISTINCT code_id FROM coord_voidable').map((r) => r.code_id);
  for (const k of ['e0', 'q0', 'e2', 'r4', 'oe1']) assert.ok(!everyone.includes(x[k]), k);
  assert.ok(!voidable(d1, C).includes(x.ea));
  assert.deepEqual(voidable(d1, A, KIND_A), sorted([x.ea, x.q1])); // q1 belongs to A's set too, as its issuer
  assert.deepEqual(voidable(d1, D, KIND_A), [x.r1]); // and r1 to D's, as its recipient
  // The guard's count reads the same view.
  const n = (r, kind) => get(d1, `SELECT ${voidCount('@r', ...(kind ? ['@k'] : [])).replace('@r', `'${r}'`)
    .replace('@k', `'${kind}'`)} AS n`).n;
  assert.deepEqual([n(C, KIND_A), n(C, KIND_B), n(C)], [4, 1, 6]);
  // The view reads codes, grants and voids only: never an identity's status or restrictions.
  const sql = get(d1, "SELECT sql FROM sqlite_master WHERE name = 'coord_voidable'").sql;
  assert.deepEqual([...new Set(sql.match(/coord_\w+/g))].sort(), ['coord_code_voids', 'coord_codes', 'coord_roles', 'coord_voidable']);
});

test('IR6 the set does not move with the status or restrictions a change writes (labelled: 0004\'s identity and record rules dropped)', async () => {
  // Exceptional state: the rules that order a transition after its voids are dropped, so C's status and restrictions
  // can change with no void. The set stays the same, so whatever order a change writes in, it voids the same codes.
  const d1 = await voidWorld();
  const before = voidable(d1, C).concat(voidable(d1, C, KIND_A));
  d1.raw.exec('DROP TRIGGER coord_identities_transition; DROP TRIGGER coord_kind_restrictions_insert_matches; '
    + 'DROP TRIGGER coord_suspensions_insert_matches; DROP TRIGGER coord_events_lifecycle_shape');
  d1.raw.exec(`UPDATE coord_identities SET status = 'suspended', gen = 1 WHERE rid = '${C}'`);
  const e = insertEvent(d1, { actor: A, action: 'restrict', subject: C, kind: KIND_A, restriction_id: newId('x'), voided: 0 });
  insertRow(d1, 'coord_kind_restrictions', restrictionRow(e));
  assert.deepEqual(voidable(d1, C).concat(voidable(d1, C, KIND_A)), before);
  d1.raw.exec(`UPDATE coord_identities SET status = 'revoked', gen = 2 WHERE rid = '${C}'`);
  assert.deepEqual(voidable(d1, C).concat(voidable(d1, C, KIND_A)), before);
});

test('IR6 voids are permanent: a voided code never redeems, after a lift or a reinstatement too, but may be cancelled and still counts', async () => {
  const d1 = await voidWorld();
  const { x, t } = d1;
  // Restricted in kind_a by A (expected revision 0), then suspended by the operator (expected generation 0).
  const r = await protectedChange(d1, await restrictSpec(A, { rid: C, rev: 0 }));
  assert.equal(r.outcome, 'applied', JSON.stringify(r));
  assert.equal(r.event.voided, 4);
  assert.deepEqual(voidsOf(d1, r.event.id), sorted([x.e1, x.r1, x.r2, x.q1]));
  const s = await protectedChange(d1, suspendSpec({ rid: C, gen: 0 }));
  assert.equal(s.outcome, 'applied', JSON.stringify(s));
  assert.deepEqual([s.event.voided, voidsOf(d1, s.event.id)], [2, sorted([x.b1, x.bc1])]);
  assert.deepEqual(rows(d1, 'SELECT DISTINCT at FROM coord_code_voids'), [{ at: T0 + COORD.ttl.role }]); // the events' own time
  assert.deepEqual(voidable(d1, C), []);
  // Lifted and reinstated: nothing revives. Each redemption refuses its voided code as code_invalid.
  states.lift(d1, C, KIND_A, { by: A });
  states.reinstate(d1, C);
  const invalid = { ok: false, error: 'code_invalid' };
  assert.deepEqual((await redeemRoleCode(d1, await cred(D), { kind: KIND_A, code: t.r1, nonce: nonce() })).external, invalid);
  assert.deepEqual((await redeemRoleCode(d1, await cred(C), { kind: KIND_A, code: t.q1, nonce: nonce() })).external, invalid);
  assert.deepEqual((await redeemBootstrapCode(d1, await cred(C), { kind: KIND_C, code: t.bc1, nonce: nonce() })).external, invalid);
  for (const k of ['e1', 'b1']) assert.deepEqual((await enrolling(d1, t[k], `h${k}`)).out.external, invalid, k);
  for (const k of ['e1', 'r1', 'r2', 'q1', 'b1', 'bc1']) assert.equal(get(d1, 'SELECT state FROM coord_codes WHERE id = ?1', x[k]).state, 'outstanding');
  // The database never lets one be redeemed, whatever event names it (inside a savepoint, rolled back after). It
  // refuses the grant (IR15); with that rule dropped inside the savepoint (labelled), it still refuses the closing.
  d1.raw.exec('SAVEPOINT raw');
  const g = newId('g');
  const ev = insertEvent(d1, { actor: D, action: 'role_grant', subject: D, kind: KIND_A, role: 'reviewer', code_id: x.r1, grant_id: g,
    at: d1.control.now });
  const grant = { id: g, rid: D, role: 'reviewer', kind: KIND_A, code_id: x.r1, granted_at: ev.at, grant_event: ev.id };
  assert.throws(() => insertRow(d1, 'coord_roles', grant), /coord_roles: a voided code grants nothing/);
  d1.raw.exec('DROP TRIGGER coord_roles_void_code');
  insertRow(d1, 'coord_roles', grant);
  assert.throws(() => d1.raw.exec(`UPDATE coord_codes SET state = 'redeemed', closed_at = ${ev.at}, close_event = '${ev.id}' `
    + `WHERE id = '${x.r1}'`), /coord_codes: a voided code never redeems/);
  d1.raw.exec('ROLLBACK TO raw; RELEASE raw');
  assert.equal(count(d1, 'sqlite_master', "name = 'coord_roles_void_code'"), 1);
  // Voided outstanding codes still count (L3): D keeps its one outstanding reviewer code until it is cancelled.
  assert.deepEqual((await issueRoleCode(d1, await cred(A), { kind: KIND_A, rid: D, role: 'reviewer', nonce: nonce() })).external,
    { ok: false, error: 'code_outstanding' });
  assert.equal((await cancelStewardCode(d1, await cred(A), { kind: KIND_A, code_id: x.r1, nonce: nonce() })).internal.outcome, 'applied');
  assert.equal(get(d1, 'SELECT state FROM coord_codes WHERE id = ?1', x.r1).state, 'cancelled');
  assert.equal(count(d1, 'coord_code_voids', `code_id = '${x.r1}'`), 1); // the void stays
  assert.equal((await issueRoleCode(d1, await cred(A), { kind: KIND_A, rid: D, role: 'reviewer', nonce: nonce() })).internal.outcome,
    'applied');
  // After the lift and the reinstatement, C's new codes work.
  const fresh = await enrollCode(d1, C);
  assert.equal((await enrolling(d1, fresh.code, 'afterward')).out.internal.outcome, 'applied');
  // Voids are never changed or removed, and a code is voided once.
  refusedSql(d1, `UPDATE coord_code_voids SET at = 5 WHERE code_id = '${x.e1}'`, 'updated');
  refusedSql(d1, `DELETE FROM coord_code_voids WHERE code_id = '${x.e1}'`, 'deleted');
  refusedInEveryForm(d1, 'coord_code_voids', { code_id: x.e1, event_id: r.event.id, at: r.event.at }, 'at', 'voided twice');
});

test('IR6 a void needs a voiding event of its time, a code in that event\'s set, and room in its count', async () => {
  const d1 = await voidWorld();
  const { x } = d1;
  const now = d1.control.now;
  const e = insertEvent(d1, { actor: A, action: 'restrict', subject: C, kind: KIND_A, restriction_id: newId('x'), voided: 4, at: now });
  for (const [why, row] of [
    ['another kind\'s code', { code_id: x.b1, event_id: e.id, at: now }],
    ['a bootstrap code, for a restriction', { code_id: x.bc1, event_id: e.id, at: now }],
    ['another steward\'s code', { code_id: x.ea, event_id: e.id, at: now }],
    ['through an ended grant', { code_id: x.e0, event_id: e.id, at: now }],
    ['a closed code', { code_id: x.r4, event_id: e.id, at: now }],
    ['an operator enrollment code', { code_id: x.oe1, event_id: e.id, at: now }],
    ['another time', { code_id: x.e1, event_id: e.id, at: now + 1 }],
    ['an unknown event', { code_id: x.e1, event_id: newId('e'), at: now }],
  ]) refusedInEveryForm(d1, 'coord_code_voids', row, 'at', why);
  for (const action of ['unrestrict', 'reinstate', 'rotate']) {
    const ev = insertEvent(d1, { ...SHAPES()[action], action, subject: C, ...(action === 'rotate' ? { actor: C } : {}), at: now });
    refusedInEveryForm(d1, 'coord_code_voids', { code_id: x.e1, event_id: ev.id, at: now }, 'at', `by ${action}`);
  }
  // Within its count only: an event that recorded 1 voids one code of its set, never a second.
  const one = insertEvent(d1, { actor: A, action: 'restrict', subject: C, kind: KIND_A, restriction_id: newId('x'), voided: 1, at: now });
  insertRow(d1, 'coord_code_voids', { code_id: x.e1, event_id: one.id, at: now });
  refusedInEveryForm(d1, 'coord_code_voids', { code_id: x.r1, event_id: one.id, at: now }, 'at', 'beyond the count');
});

test('IR6 a code that meets several conditions of a set is counted and voided once (labelled: a role code bound to its own issuer, which issuance refuses as target_self, written as raw SQL the rules accept)', async () => {
  for (const change of ['restriction', 'suspension']) {
    const d1 = await world();
    const gC = await appoint(d1, A, C, 'steward');
    const ev = insertEvent(d1, { actor: C, action: 'code_issue', subject: C, kind: KIND_A, role: 'reviewer', code_id: newId('c'),
      grant_id: gC });
    insertRow(d1, 'coord_codes', { id: ev.code_id, digest: hex(32), type: 'role', kind: KIND_A, role: 'reviewer', rid: C,
      issuer_grant: gC, issue_event: ev.id, issued_at: ev.at, expires_at: ev.at + COORD.ttl.role, state: 'outstanding' });
    // Issued through C's live grant and bound to C: one row in C's set in kind_a and one in its whole-identity set.
    assert.deepEqual(rows(d1, 'SELECT rid, kind FROM coord_voidable WHERE code_id = ?1 ORDER BY kind', ev.code_id),
      [{ rid: C, kind: null }, { rid: C, kind: KIND_A }]);
    const out = await protectedChange(d1, change === 'restriction' ? await restrictSpec(A, { rid: C, rev: 0 })
      : suspendSpec({ rid: C, gen: 0 }));
    assert.equal(out.outcome, 'applied', change);
    assert.deepEqual([out.event.voided, voidsOf(d1, out.event.id)], [1, [ev.code_id]], change);
  }
});

test('IR6 voided codes fill the issuer\'s quota until they are cancelled: a kind\'s bootstrap codes, voided by a suspension', async () => {
  const d1 = await world();
  const issued = [];
  for (let i = 0; i < COORD.quota.bootstrapPerKind; i += 1) {
    issued.push((await issueBootstrapCode(d1, ENV, BS, { kind: KIND_D, rid: C, nonce: nonce() })).external.code_id);
  }
  const s = await protectedChange(d1, suspendSpec({ rid: C, gen: 0 }));
  assert.deepEqual(voidsOf(d1, s.event.id), sorted(issued));
  states.reinstate(d1, C);
  const before = d1.dump();
  assert.deepEqual((await issueBootstrapCode(d1, ENV, BS, { kind: KIND_D, rid: D, nonce: nonce() })).external,
    { ok: false, error: 'code_quota' });
  assert.equal(d1.dump(), before);
  // The operator cancels one voided code: it stays void, and its place in the quota is free.
  assert.equal((await cancelOperatorCode(d1, ENV, BS, { kind: KIND_D, code_id: issued[0], nonce: nonce() })).internal.outcome, 'applied');
  assert.deepEqual(get(d1, 'SELECT c.state, v.event_id FROM coord_codes AS c JOIN coord_code_voids AS v ON v.code_id = c.id '
    + 'WHERE c.id = ?1', issued[0]), { state: 'cancelled', event_id: s.event.id });
  assert.equal((await issueBootstrapCode(d1, ENV, BS, { kind: KIND_D, rid: D, nonce: nonce() })).internal.outcome, 'applied');
});

// IR7: versions, generations and commitments are used once

test('IR7 one rotation per version, one status event per generation, one event per commitment: in every insertion form', async () => {
  const d1 = await world();
  const rotation = states.rotate(d1, C);
  const base = (extra) => ({ id: newId('e'), key: hex(32), fingerprint: hex(32), attempt: randomUUID(), at: T0, ...extra });
  refusedInEveryForm(d1, 'coord_events', base({ actor: C, action: 'rotate', subject: C, gen: 0, tv: 2, commitment: hex(32) }), 'at',
    'a second rotation to version 2');
  const s = states.suspend(d1, D);
  refusedInEveryForm(d1, 'coord_events', base({ actor: 'operator', action: 'reinstate', subject: D, suspension_id: s.id, gen: 1, tv: 1 }),
    'at', 'a second event of generation 1');
  // A commitment is used by one event, enrollment or rotation, never a second.
  refusedInEveryForm(d1, 'coord_events', base({ actor: E, action: 'rotate', subject: E, gen: 0, tv: 2, commitment: rotation.commitment }),
    'at', 'a rotation reusing a rotation\'s commitment');
  const { out, req } = await enrolling(d1, (await enrollCode(d1, A)).code, 'enrollee');
  assert.equal(out.internal.outcome, 'applied');
  refusedInEveryForm(d1, 'coord_events', base({ actor: E, action: 'rotate', subject: E, gen: 0, tv: 2, commitment: req.commitment }),
    'at', 'a rotation reusing an enrollment\'s commitment');
  assert.ok(get(d1, 'SELECT 1 AS x FROM coord_events WHERE id = ?1', rotation.id)); // REPLACE deleted nothing
  // Enrollment refuses a commitment already used, by an enrollment or a rotation, and changes nothing.
  for (const commitment of [req.commitment, rotation.commitment]) {
    const code = (await enrollCode(d1, A)).code;
    const before = d1.dump();
    const again = await enroll(d1, ENV, new Headers(), { code, handle: `h${commitment.slice(0, 6)}`, commitment, nonce: nonce() });
    assert.deepEqual(again.external, { ok: false, error: 'commitment_reused' });
    assert.equal(d1.dump(), before);
  }
  // The identical enrollment request is still a replay, and a fresh one with a fresh commitment applies.
  assert.deepEqual((await enroll(d1, ENV, new Headers(), { code: req.code, handle: req.handle, commitment: req.commitment,
    nonce: req.nonce })).external, { ok: true, replay: true });
});

test('IR7 commitment_reused is told only to a caller with an eligible enrollment code; a committed enrollment whose answer was lost is still acknowledged', async () => {
  const d1 = await world();
  const used = await enrolling(d1, (await enrollCode(d1, A)).code, 'enrollee');
  assert.equal(used.out.internal.outcome, 'applied');
  // Codes that never redeem: unknown but well formed, cancelled, voided (C restricted), issued through an ended grant
  // (D's), an operator code of a kind initialized since, and expired.
  await appoint(d1, A, C, 'steward');
  const gD = await appoint(d1, A, D, 'steward');
  const cancelled = await enrollCode(d1, A);
  assert.equal((await cancelStewardCode(d1, await cred(A), { kind: KIND_A, code_id: cancelled.code_id, nonce: nonce() }))
    .internal.outcome, 'applied');
  const voided = await enrollCode(d1, C);
  states.restrict(d1, C, KIND_A, { by: A });
  const ended = await enrollCode(d1, D);
  assert.equal((await revokeRole(d1, await cred(A), { kind: KIND_A, rid: D, role: 'steward', grant_id: gD, nonce: nonce() }))
    .internal.outcome, 'applied');
  const operatorCode = (await issueOperatorEnrollmentCode(d1, ENV, BS, { kind: KIND_B, nonce: nonce() })).external;
  await initialize(d1, KIND_B, B);
  const expired = await enrollCode(d1, A);
  d1.control.now = T0 + COORD.ttl.enrollment;
  const ineligible = [['unknown', `plsc1-e-${hex(16)}`], ['cancelled', cancelled.code], ['voided', voided.code], ['ended grant', ended.code],
    ['operator code, kind initialized', operatorCode.code], ['expired', expired.code]];
  for (const [why, code] of ineligible) {
    for (const commitment of [used.req.commitment, hex(32)]) {
      const before = d1.dump();
      const out = await enroll(d1, ENV, new Headers(), { code, handle: 'prober', commitment, nonce: nonce() });
      assert.deepEqual(out.external, { ok: false, error: 'code_invalid' }, why);
      assert.equal(d1.dump(), before, why);
    }
  }
  // An eligible code is told, and nothing is written; with a fresh commitment it enrolls.
  const eligible = (await enrollCode(d1, A)).code;
  await unchanged(d1, async () => (await enroll(d1, ENV, new Headers(), { code: eligible, handle: 'prober', commitment: used.req.commitment,
    nonce: nonce() })).external, { ok: false, error: 'commitment_reused' }, 'eligible code, used commitment');
  // A lost answer: the enrollment committed. The identical request is acknowledged, not refused by its own commitment.
  const lost = { code: eligible, handle: 'lostanswer', commitment: hex(32), nonce: nonce() };
  assert.deepEqual((await enroll(losing(d1), ENV, new Headers(), lost)).external, { ok: false, error: 'outcome_unknown' });
  assert.equal(count(d1, 'coord_identities', "handle = 'lostanswer' AND gen = 0 AND tv = 1 AND status = 'active'"), 1);
  await unchanged(d1, async () => (await enroll(d1, ENV, new Headers(), lost)).external, { ok: true, replay: true }, 'lost answer');
  // Both answers are exactly those above, with no commitment, event id or recovery nonce; the commitment is on one event.
  assert.equal(count(d1, 'coord_events', `commitment = '${lost.commitment}'`), 1);
});

// IR8: the effective-authority view

test('IR8 a restriction removes exactly that grant\'s authority and a lift restores it; a suspension all of it until reinstatement; revocation for good', async () => {
  const d1 = await world();
  await initialize(d1, KIND_B, B);
  const gC = await appoint(d1, A, C, 'steward');
  const gCb = await appoint(d1, B, C, 'steward', KIND_B);
  const mine = () => rows(d1, 'SELECT grant_id FROM coord_effective_roles WHERE rid = ?1 ORDER BY grant_id', C).map((r) => r.grant_id);
  assert.deepEqual(mine(), sorted([gC, gCb]));
  states.restrict(d1, C, KIND_A, { by: A });
  assert.deepEqual(mine(), [gCb]);
  states.lift(d1, C, KIND_A, { by: A });
  assert.deepEqual(mine(), sorted([gC, gCb])); // a lifted record does not count
  states.suspend(d1, C);
  assert.deepEqual(mine(), []);
  states.reinstate(d1, C);
  assert.deepEqual(mine(), sorted([gC, gCb])); // the grants were kept (L20)
  assert.equal(count(d1, 'coord_roles', `rid = '${C}' AND ended_at IS NULL`), 2);
  states.revoke(d1, C);
  assert.deepEqual(mine(), []);
  assert.equal(count(d1, 'coord_roles', `rid = '${C}' AND ended_at IS NULL`), 2); // revocation ends no grant (L20)
});

// IR9: the runner, the operator principal and expected prior state

test('IR9 the operator runs suspension and reinstatement only, at identity scope only; nothing else runs them', async () => {
  const d1 = await world();
  const bump = { effects: [{ rows: 1, sql: `UPDATE coord_identities SET created_at = created_at FROM ${CURRENT} AND 0` }] };
  for (const spec of [
    { ...suspendSpec({ rid: C, gen: 0 }), scope: { scope: 'kind', kind: KIND_A } }, // a kind scope
    { ...suspendSpec({ rid: C, gen: 0 }), scope: undefined },
    { ...suspendSpec({ rid: C, gen: 0 }), action: 'restrict' },
    { ...suspendSpec({ rid: C, gen: 0 }), action: 'rotate' },
    { ...suspendSpec({ rid: C, gen: 0 }), action: 'code_issue' },
    { ...suspendSpec({ rid: C, gen: 0 }), action: 'bootstrap_issue' },
    { ...suspendSpec({ rid: C, gen: 0 }), action: 'role_revoke' },
    { ...suspendSpec({ rid: C, gen: 0 }), by: BOOTSTRAP },
    { ...suspendSpec({ rid: C, gen: 0 }), by: ENROLLMENT, event: { subject: '@rid' } },
    { ...suspendSpec({ rid: C, gen: 0 }), by: actorCheck(await cred(A), { scope: 'identity' }), scope: undefined },
    { ...suspendSpec({ rid: C, gen: 0 }), by: Object.freeze({ principal: 'operator' }) }, // a copy is not the principal
    { action: 'reinstate', by: actorCheck(await cred(A), { scope: 'identity' }), nonce: nonce(), ...bump },
  ]) {
    d1.control.calls = 0;
    await assert.rejects(protectedChange(d1, spec), TypeError, JSON.stringify(spec.action));
    assert.equal(d1.control.calls, 0);
  }
  // Applied: its event's actor is the operator, its fingerprint the operator's, its fields stored and reported.
  const n = nonce();
  const out = await protectedChange(d1, suspendSpec({ rid: C, gen: 0, n }));
  assert.equal(out.outcome, 'applied', JSON.stringify(out));
  const ev = out.event;
  assert.deepEqual({ ...ev, id: null, suspension_id: null }, { id: null, at: T0, actor: 'operator', subject: C, kind: null, role: null,
    code_id: null, grant_id: null, restriction_id: null, suspension_id: null, gen: 1, tv: 1, voided: 0, project_id: null, offer_id: null, membership_id: null,
    subject_id: null, version_id: null, digest: null,
    review_id: null, consent_id: null, decision_id: null, executor_id: null, effect_id: null, attempt_id: null, source_id: null,
    verification_id: null, publication_id: null });
  assert.equal(get(d1, 'SELECT fingerprint FROM coord_events WHERE id = ?1', ev.id).fingerprint,
    await requestFingerprint({ action: 'suspend', principal: 'operator', scope: 'identity', params: { rid: C, reason: 'test_reason',
      gen: 0 } }));
  assert.deepEqual(get(d1, 'SELECT id, rid, suspend_event FROM coord_suspensions'), { id: ev.suspension_id, rid: C, suspend_event: ev.id });
  // The replay reports the same event; recording a kind is refused by the database (an identity-wide event has none).
  assert.deepEqual((await protectedChange(d1, suspendSpec({ rid: C, gen: 0, n }))).event, ev);
  await unchanged(d1, () => protectedChange(d1, { ...suspendSpec({ rid: D, gen: 0 }), event: { ...suspendSpec({ rid: D, gen: 0 }).event,
    kind: "'kind_a'" } }), UNKNOWN, 'an operator event with a kind');
});

test('IR9 expected prior state: a stale request never applies after an intervening cycle; a committed one is acknowledged with its own record', async () => {
  const d1 = await world();
  await appoint(d1, A, B, 'steward');
  const revision = () => get(d1, `SELECT ${authority.restrictionRevision('@r', '@k').replace('@r', `'${C}'`).replace('@k', "'kind_a'")} AS n`).n;
  // A restriction left unresolved (never reached the store) at revision 0; B restricts and lifts C meanwhile, all in
  // the same second. Sent again with its nonce, it is stale: refused, nothing written.
  const n1 = nonce();
  assert.deepEqual(await protectedChange(unsent(d1), await restrictSpec(A, { rid: C, rev: 0, n: n1 })), UNKNOWN);
  const byB = await protectedChange(d1, await restrictSpec(B, { rid: C, rev: 0 }));
  assert.equal(byB.outcome, 'applied');
  states.lift(d1, C, KIND_A, { by: B });
  assert.equal(revision(), 2);
  await unchanged(d1, async () => protectedChange(d1, await restrictSpec(A, { rid: C, rev: 0, n: n1 })), refused('state_changed'),
    'stale restriction');
  // Built against the current state, it applies; against the current state while restricted, it is already_restricted.
  const n2 = nonce();
  const mine = await protectedChange(d1, await restrictSpec(A, { rid: C, rev: 2, n: n2 }));
  assert.equal(mine.outcome, 'applied');
  await unchanged(d1, async () => protectedChange(d1, await restrictSpec(B, { rid: C, rev: 3 })), refused('already_restricted'),
    'current state, restricted');
  // Committed, then a lift and a newer restriction: the identical request is acknowledged with its original record,
  // and the newer one is untouched. The same nonce with another expected state is request_reused.
  states.lift(d1, C, KIND_A, { by: B });
  const newer = await protectedChange(d1, await restrictSpec(B, { rid: C, rev: 4 }));
  const again = await protectedChange(d1, await restrictSpec(A, { rid: C, rev: 2, n: n2 }));
  assert.equal(again.outcome, 'replayed');
  assert.equal(again.event.restriction_id, mine.event.restriction_id);
  assert.equal(get(d1, 'SELECT lifted_at FROM coord_kind_restrictions WHERE id = ?1', newer.event.restriction_id).lifted_at, null);
  await unchanged(d1, async () => protectedChange(d1, await restrictSpec(A, { rid: C, rev: 4, n: n2 })), refused('request_reused'),
    'same nonce, other state');
  assert.equal(revision(), 5);
  // Suspension: an unresolved suspension at generation 0; a suspension and reinstatement meanwhile; stale.
  const n3 = nonce();
  assert.deepEqual(await protectedChange(unsent(d1), suspendSpec({ rid: D, gen: 0, n: n3 })), UNKNOWN);
  states.suspend(d1, D);
  states.reinstate(d1, D);
  await unchanged(d1, () => protectedChange(d1, suspendSpec({ rid: D, gen: 0, n: n3 })), refused('state_changed'), 'stale suspension');
  // A rotation leaves the generation: it never makes a pending suspension stale (no credential holder can block one).
  states.rotate(d1, E);
  const s = await protectedChange(d1, suspendSpec({ rid: E, gen: 0 }));
  assert.equal(s.outcome, 'applied');
  // A committed suspension is acknowledged with its own record after a reinstatement and a newer suspension.
  const n4 = nonce();
  const first = await protectedChange(d1, suspendSpec({ rid: F, gen: 0, n: n4 }));
  states.reinstate(d1, F);
  const second = await protectedChange(d1, suspendSpec({ rid: F, gen: 2 }));
  const ack = await protectedChange(d1, suspendSpec({ rid: F, gen: 0, n: n4 }));
  assert.equal(ack.outcome, 'replayed');
  assert.equal(ack.event.suspension_id, first.event.suspension_id);
  assert.equal(get(d1, 'SELECT reinstated_at FROM coord_suspensions WHERE id = ?1', second.event.suspension_id).reinstated_at, null);
  // Self-revocation: the credential version alone would not see a suspension and reinstatement; the generation does.
  const n5 = nonce();
  assert.deepEqual(await protectedChange(unsent(d1), await revokeSpec(G, { gen: 0, n: n5 })), UNKNOWN);
  states.suspend(d1, G);
  states.reinstate(d1, G);
  assert.equal(ident(d1, G).tv, 1);
  await unchanged(d1, async () => protectedChange(d1, await revokeSpec(G, { gen: 0, n: n5 })), refused('state_changed'), 'stale revocation');
  assert.equal((await protectedChange(d1, await revokeSpec(G, { gen: 2 }))).outcome, 'applied');
  assert.deepEqual(ident(d1, G), { tv: 1, gen: 3, status: 'revoked' });
});

// IR10: variable-count voids

test('IR10 a void count is exact: one statement over every kind, and a short, long or empty effect aborts with nothing changed', async () => {
  const d1 = await voidWorld();
  // Six codes over three kinds, in one statement of the suspension's nine.
  const spec = suspendSpec({ rid: C, gen: 0 });
  assert.equal(2 + 2 * spec.effects.length + 1, 9);
  const variants = [
    ['one short', (s) => s.replace('AND v.kind IS ev.kind', 'AND v.kind IS ev.kind AND v.code_id <> (SELECT min(code_id) FROM coord_voidable '
      + 'WHERE kind IS NULL AND rid = ev.subject)')],
    ['none', (s) => s.replace('AND v.kind IS ev.kind', 'AND v.kind IS ev.kind AND 0')],
    ['a count of 0', (s) => s.replace(/\(SELECT count\(\*\) FROM coord_voidable WHERE rid = \?\d+ AND kind IS NULL\)/, '0')],
    ['a count one more', (s) => s.replace(/\(SELECT count\(\*\) FROM coord_voidable WHERE rid = (\?\d+) AND kind IS NULL\)/,
      '(SELECT count(*) + 1 FROM coord_voidable WHERE rid = $1 AND kind IS NULL)')],
  ];
  for (const [why, edit] of variants) {
    await unchanged(d1, () => protectedChange(rewriting(d1, edit), suspendSpec({ rid: C, gen: 0 })), UNKNOWN, why);
  }
  // Labelled: with 0004's void and record rules dropped, the runner's own checks still abort each of these: the
  // counted effect (a short or long count) and the post-condition (a code left).
  d1.raw.exec('DROP TRIGGER coord_code_voids_insert_matches; DROP TRIGGER coord_suspensions_insert_matches');
  for (const [why, edit] of [...variants,
    ['one more row, outside the set', (s) => (s.startsWith('INSERT INTO coord_code_voids') ? `${s} UNION ALL SELECT c.id, ev.id, ev.at `
      + `FROM coord_codes AS c, ${s.match(/coord_events AS ev WHERE ev\.key = \?\d+ AND ev\.attempt = \?\d+/)[0]} `
      + "AND c.id = (SELECT min(id) FROM coord_codes WHERE state = 'redeemed')" : s)],
    ['both short alike: a code left', (s) => s.replace('AND v.kind IS ev.kind', 'AND v.kind IS ev.kind AND v.code_id <> (SELECT min(code_id) '
      + 'FROM coord_voidable WHERE kind IS NULL AND rid = ev.subject)').replace(/\(SELECT count\(\*\) FROM coord_voidable WHERE rid = (\?\d+) AND kind IS NULL\)/,
      '(SELECT count(*) - 1 FROM coord_voidable WHERE rid = $1 AND kind IS NULL)')]]) {
    await unchanged(d1, () => protectedChange(rewriting(d1, edit), suspendSpec({ rid: C, gen: 0 })), UNKNOWN, `runner: ${why}`);
  }
  const out = await protectedChange(d1, suspendSpec({ rid: C, gen: 0 }));
  assert.equal(out.event.voided, 6);
  assert.equal(count(d1, 'coord_code_voids', `event_id = '${out.event.id}'`), 6);
  // An identity with nothing to void: a count of 0 and an effect of no row.
  const none = await protectedChange(d1, suspendSpec({ rid: G, gen: 0 }));
  assert.equal(none.event.voided, 0);
});

// IR11: the operator's secret

test('IR11 the operator\'s secret: one constant-time check shared with the bootstrap secret, and no key material shared with any other', async () => {
  assert.deepEqual([...COORD_SECRETS], ['RESEARCH_TOKEN_SECRET', 'COORD_BOOTSTRAP_SECRET', 'COORD_OPERATOR_SECRET',
    'COORD_EXECUTOR_SECRET']); // 008F.1 adds the executor secret (EA2)
  const op = (env, presented) => presentedRefusal(env, 'COORD_OPERATOR_SECRET', presented);
  assert.equal(await op(ENV, OS), null);
  for (const presented of [BS, RS, OS.toUpperCase(), OS.slice(1), `${OS} `, '', undefined, null, 7, 'x'.repeat(257), '\uD800']) {
    assert.equal(await op(ENV, presented), 'unauthorized', String(presented));
  }
  assert.equal(await bootstrapRefusal(ENV, OS), 'unauthorized'); // the operator's secret is not the bootstrap secret
  assert.equal(await bootstrapRefusal(ENV, BS), null);
  for (const value of [undefined, '', 'short', OS.toUpperCase(), `${OS}\n`]) {
    assert.equal(await op({ ...ENV, COORD_OPERATOR_SECRET: value }, value), 'coord_not_configured', String(value));
  }
  // Shared with another COORD or WIRE secret, in any reading: both are disabled, and research credentials too when it
  // is the research secret.
  const bytes = Buffer.from(OS, 'hex');
  for (const shared of [OS, OS.toUpperCase(), bytes.toString('base64'), bytes.toString('base64url'), OS + '00'.repeat(8)]) {
    for (const other of ['COORD_BOOTSTRAP_SECRET', 'RESEARCH_TOKEN_SECRET', 'TOKEN_HMAC_SECRET', 'ADMIN_KEY', 'INTAKE_KEY',
      'MOTHERSHIP_SENDER_KEY', 'TURNSTILE_SECRET_KEY']) {
      const env = { ...ENV, [other]: shared };
      assert.equal(await op(env, OS), 'coord_not_configured', `${other} ${shared}`);
      assert.equal(await coordKey(env, 'COORD_OPERATOR_SECRET'), null);
      if (other === 'COORD_BOOTSTRAP_SECRET' && /^[0-9a-f]+$/.test(shared)) {
        assert.equal(await bootstrapRefusal(env, shared), 'coord_not_configured');
      }
      if (other === 'RESEARCH_TOKEN_SECRET' && /^[0-9a-f]+$/.test(shared)) assert.equal(await coordKey(env, 'RESEARCH_TOKEN_SECRET'), null);
    }
  }
  // Only the two presented secrets have a presented check; the research secret is never presented.
  for (const name of ['RESEARCH_TOKEN_SECRET', 'ADMIN_KEY', 'coord_operator_secret', undefined]) {
    await assert.rejects(presentedRefusal(ENV, name, OS), TypeError);
  }
  // A crypto failure is coord_unavailable, never a pass.
  const subtle = globalThis.crypto.subtle;
  subtle.digest = async () => { throw new Error('boom'); };
  try {
    assert.equal(await op({ ...ENV, TURNSTILE_SECRET_KEY: 'k'.repeat(65) }, OS), 'coord_unavailable');
    assert.equal(await op(ENV, OS), 'coord_unavailable');
  } finally {
    delete subtle.digest;
  }
  // Without the operator's secret, the bootstrap secret and research credentials behave as before.
  const without = { RESEARCH_TOKEN_SECRET: RS, COORD_BOOTSTRAP_SECRET: BS };
  assert.equal(await bootstrapRefusal(without, BS), null);
  assert.equal(await op(without, OS), 'coord_not_configured');
});

// IR12: the restriction readers

test('IR12 restrictedIn: the actor check, the read and the diagnosis refuse a live restriction in the kind only, and accept again after the lift', async () => {
  const d1 = await world();
  await initialize(d1, KIND_B, B);
  await appoint(d1, A, C, 'steward');
  const KA = { scope: 'kind', kind: KIND_A };
  const change = async () => protectedChange(d1, { action: 'code_issue', by: actorCheck(await cred(C), KA), nonce: nonce(),
    effects: [{ rows: 0, sql: `UPDATE coord_identities SET created_at = created_at FROM ${CURRENT} AND 0` }] });
  const read = async (scope) => identity(await cred(C), scope, d1);
  states.restrict(d1, C, KIND_A, { by: A });
  assert.deepEqual(await change(), refused('identity_restricted'));
  assert.equal((await read(KA)).status, 403);
  assert.deepEqual(await (await read(KA)).json(), { ok: false, error: 'identity_restricted' });
  assert.ok(!((await read({ scope: 'identity' })) instanceof Response)); // identity scope: kind restrictions do not apply
  assert.ok(!((await read({ scope: 'kind', kind: KIND_B })) instanceof Response)); // another kind
  states.lift(d1, C, KIND_A, { by: A });
  assert.equal((await change()).outcome, 'applied'); // a lifted record does not count
  assert.deepEqual({ ...(await read(KA)) }, { rid: C, handle: 'carol', tv: 1, status: 'active' });
  // The one definition, and its argument check.
  assert.equal(authority.restrictedIn('@a', 'b.c'), 'EXISTS (SELECT 1 FROM coord_kind_restrictions WHERE rid = @a AND kind = b.c '
    + 'AND lifted_at IS NULL)');
  for (const bad of ["'x'", '@a; DROP', 'a.b.c', '', null]) assert.throws(() => authority.restrictedIn(bad, '@k'), TypeError);
});

// IR13: last-effective-steward protection across kinds

test('IR13 a whole-identity removal keeps a steward in every kind where the identity is effective, all or nothing; other kinds do not block', async () => {
  const d1 = await world();
  // kind_a: A and C effective stewards. kind_b: C its only effective steward; D a suspended steward, E a restricted
  // one, F a revoked one, none counting. kind_c: C's steward grant ended, and D, its only other steward, is suspended,
  // so no one is effective there. kind_d: C restricted, and alone there. kind_e: no effective steward at all (B
  // suspended). The suspensions of D and B and the restriction of C leave kinds with no effective steward: states the
  // operations would refuse, built by the fixture.
  await appoint(d1, A, C, 'steward');
  await initialize(d1, KIND_C, D);
  const gCc = await appoint(d1, D, C, 'steward', KIND_C);
  assert.equal((await revokeRole(d1, await cred(D), { kind: KIND_C, rid: C, role: 'steward', grant_id: gCc, nonce: nonce() }))
    .internal.outcome, 'applied');
  await initialize(d1, KIND_B, C);
  for (const r of [D, E, F]) await appoint(d1, C, r, 'steward', KIND_B);
  states.suspend(d1, D);
  states.restrict(d1, E, KIND_B, { by: C });
  states.revoke(d1, F);
  await initialize(d1, KIND_D, C);
  states.restrict(d1, C, KIND_D);
  await initialize(d1, KIND_E, B);
  states.suspend(d1, B);
  // Refused as a whole: no event, no void, no record, no status change.
  await unchanged(d1, () => protectedChange(d1, suspendSpec({ rid: C, gen: 0 })), refused('last_steward'), 'suspension');
  await unchanged(d1, async () => protectedChange(d1, await revokeSpec(C, { gen: 0 })), refused('last_steward'), 'revocation');
  // The guard blinded in the guard and its diagnosis: the post-condition still refuses to commit.
  const blind = (s) => s.replace(/NOT EXISTS \(SELECT 1 FROM coord_effective_roles AS mine WHERE mine\.rid = \?\d+ AND mine\.role = 'steward' AND NOT EXISTS \(SELECT 1 FROM coord_effective_roles AS other WHERE other\.kind = mine\.kind AND other\.role = 'steward' AND other\.rid IS NOT \?\d+\)\)/g, '1');
  await unchanged(d1, () => protectedChange(rewriting(d1, blind), suspendSpec({ rid: C, gen: 0 })), UNKNOWN, 'blind guard, suspension');
  await unchanged(d1, async () => protectedChange(rewriting(d1, blind), await revokeSpec(C, { gen: 0 })), UNKNOWN, 'blind guard, revocation');
  // With a second effective steward in kind_b, both apply; kind_c (ended there, and no one effective), kind_d
  // (restricted) and kind_e (no one effective) never blocked. The suspension is reinstated (fixture) so that the revocation can be shown too.
  await appoint(d1, C, G, 'steward', KIND_B);
  assert.equal((await protectedChange(d1, suspendSpec({ rid: C, gen: 0 }))).outcome, 'applied');
  states.reinstate(d1, C);
  assert.equal((await protectedChange(d1, await revokeSpec(C, { gen: 2 }))).outcome, 'applied');
  for (const k of [KIND_C, KIND_E]) assert.equal(count(d1, 'coord_effective_roles', `kind = '${k}'`), 0, k); // nothing restores them
  // Kind-scoped: a restriction keeps another effective steward in its kind; competing removals, interleaved: the
  // second sees the first's result.
  const w = await world();
  await appoint(w, A, B, 'steward');
  let first;
  const second = await protectedChange(late(w, async () => {
    first = await protectedChange(w, await restrictSpec(A, { rid: B, rev: 0 }));
  }), await restrictSpec(B, { rid: A, rev: 0 }));
  assert.equal(first.outcome, 'applied');
  assert.deepEqual(second, refused('identity_restricted')); // B, restricted first, is no steward there now
  // The operator suspends A while B revokes itself: B committing first leaves A the last, so the suspension is refused.
  const v = await world();
  await appoint(v, A, B, 'steward');
  const suspended = await protectedChange(late(v, async () => {
    assert.equal((await protectedChange(v, await revokeSpec(B, { gen: 0 }))).outcome, 'applied');
  }), suspendSpec({ rid: A, gen: 0 }));
  assert.deepEqual(suspended, refused('last_steward'));
  assert.equal(count(v, 'coord_effective_roles', "kind = 'kind_a' AND role = 'steward'"), 1);
});

// IR14: recovery invalidation

test('IR14 a suspension ends enrollment recovery for good, even reinstated within the window and in the same second; a restriction does not', async () => {
  const d1 = await world();
  const recovering = (req) => recoverEnrollment(d1, ENV, new Headers(), { code: req.code, handle: req.handle, recovery: req.recovery });
  const one = await enrolling(d1, (await enrollCode(d1, A)).code, 'first');
  const two = await enrolling(d1, (await enrollCode(d1, A)).code, 'second');
  const [r1, r2] = [one.out.external.rid, two.out.external.rid];
  assert.equal((await recovering(one.req)).external.rid, r1);
  states.suspend(d1, r1);
  states.reinstate(d1, r1);
  assert.deepEqual(ident(d1, r1), { tv: 1, gen: 2, status: 'active' }); // the state enrollment left, but for the generation
  for (const at of [T0, T0 + COORD.recovery - 1]) {
    d1.control.now = at;
    assert.deepEqual((await recovering(one.req)).external, { ok: false, error: 'recovery_unavailable' });
    assert.equal((await recovering(two.req)).external.rid, r2);
  }
  d1.control.now = T0;
  states.restrict(d1, r2, KIND_A, { by: A });
  assert.equal((await recovering(two.req)).external.rid, r2); // a kind restriction does not end it (L9)
  states.revoke(d1, r2);
  assert.deepEqual((await recovering(two.req)).external, { ok: false, error: 'recovery_unavailable' });
  // A rotation's event records the generation it was made in, so 008D.3's recovery can require the identity to be
  // in it still: a suspension and reinstatement in the same second leave the version and change the generation.
  const rotation = states.rotate(d1, C);
  const current = () => get(d1, "SELECT count(*) AS n FROM coord_events AS e JOIN coord_identities AS i ON i.rid = e.subject "
    + "WHERE e.id = ?1 AND e.action = 'rotate' AND e.tv = i.tv AND e.gen = i.gen AND i.status = 'active'", rotation.id).n;
  assert.equal(current(), 1);
  states.suspend(d1, C);
  states.reinstate(d1, C);
  assert.deepEqual([ident(d1, C).tv, rotation.at], [2, T0]);
  assert.equal(current(), 0);
});

// IR15: a voided code grants no role and initializes no kind

const VOID_GRANT = /coord_roles: a voided code grants nothing/;
const VOID_INIT = /coord_kind_init: a voided code initializes nothing/;
// Every insertion form, the conflict clauses and upserts included: each refused by the named rule, nothing changed.
function refusedByRule(d1, table, row, conflictColumn, rule, why) {
  for (const [verb, tail] of [['INSERT', ''], ['INSERT OR REPLACE', ''], ['REPLACE', ''], ['INSERT OR IGNORE', ''],
    ['INSERT OR FAIL', ''], ['INSERT OR ABORT', ''], ['INSERT OR ROLLBACK', ''], ['INSERT', 'ON CONFLICT DO NOTHING'],
    ['INSERT', `ON CONFLICT DO UPDATE SET ${conflictColumn} = excluded.${conflictColumn}`]]) {
    const before = d1.dump();
    assert.throws(() => insertRow(d1, table, row, verb, tail), rule, `${why} ${verb} ${tail}`);
    assert.equal(d1.dump(), before, `${why} ${verb} ${tail}`);
  }
}
// voidWorld, then C restricted in kind_a (voiding e1, r1, r2, q1) and suspended (voiding b1, bc1), through the
// scaffolding; then lifted and reinstated, so every voided code is otherwise redeemable again: its holder active and
// unrestricted, its issuing grant effective, and not expired (r2 aside).
async function voidedWorld() {
  const d1 = await voidWorld();
  assert.equal((await protectedChange(d1, await restrictSpec(A, { rid: C, rev: 0 }))).outcome, 'applied');
  assert.equal((await protectedChange(d1, suspendSpec({ rid: C, gen: 0 }))).outcome, 'applied');
  states.lift(d1, C, KIND_A, { by: A });
  states.reinstate(d1, C);
  return d1;
}
const grantEvent = (d1, who, code, now) => insertEvent(d1, { actor: who, action: 'role_grant', subject: who, kind: KIND_A,
  role: 'reviewer', code_id: code, grant_id: newId('g'), at: now });
const grantRow = (e) => ({ id: e.grant_id, rid: e.subject, role: e.role, kind: e.kind, code_id: e.code_id, granted_at: e.at,
  grant_event: e.id });
const initEvent = (d1, who, kind, code, now) => insertEvent(d1, { actor: who, action: 'bootstrap_redeem', subject: who, kind,
  role: 'steward', code_id: code, grant_id: newId('g'), at: now });
const initRow = (e) => ({ kind: e.kind, rid: e.subject, code_id: e.code_id, event_id: e.id, at: e.at });

test('IR15 a voided code grants no role and initializes no kind, in every insertion form, with the code left outstanding', async () => {
  const d1 = await voidedWorld();
  const { x } = d1;
  const now = d1.control.now;
  // A grant from voided r1 (bound to D) and q1 (bound to C), each with its own event, meeting every rule of 0003.
  for (const [k, who] of [['r1', D], ['q1', C]]) {
    refusedByRule(d1, 'coord_roles', grantRow(grantEvent(d1, who, x[k], now)), 'granted_at', VOID_GRANT, k);
  }
  // C's initialization of kind_c from voided bc1, with its own redemption event.
  refusedByRule(d1, 'coord_kind_init', initRow(initEvent(d1, C, KIND_C, x.bc1, now)), 'at', VOID_INIT, 'bc1');
  // The same rows from codes never voided pass every rule, so the void alone refuses them (inside a savepoint, rolled
  // back).
  const role = await roleCode(d1, A, G);
  const boot = (await issueBootstrapCode(d1, ENV, BS, { kind: KIND_D, rid: C, nonce: nonce() })).external;
  d1.raw.exec('SAVEPOINT calibration');
  insertRow(d1, 'coord_roles', grantRow(grantEvent(d1, G, role.code_id, now)));
  insertRow(d1, 'coord_kind_init', initRow(initEvent(d1, C, KIND_D, boot.code_id, now)));
  d1.raw.exec('ROLLBACK TO calibration; RELEASE calibration');
  // Voided part way through a redemption, in one transaction each (rolled back). Initialized, then voided: the grant
  // is refused at its own step. Granted, then voided: coord_codes_void_final refuses the closing.
  const late = (await issueBootstrapCode(d1, ENV, BS, { kind: KIND_E, rid: E, nonce: nonce() })).external;
  d1.raw.exec('SAVEPOINT late_void');
  const redeem = initEvent(d1, E, KIND_E, late.code_id, now);
  insertRow(d1, 'coord_kind_init', initRow(redeem));
  const s = suspendEvent(d1, { subject: E, gen: 1, voided: 1, at: now });
  insertRow(d1, 'coord_code_voids', { code_id: late.code_id, event_id: s.id, at: now });
  assert.throws(() => insertRow(d1, 'coord_roles', grantRow(redeem)), VOID_GRANT);
  d1.raw.exec('ROLLBACK TO late_void');
  const granted = grantEvent(d1, G, role.code_id, now);
  insertRow(d1, 'coord_roles', grantRow(granted));
  const r = insertEvent(d1, { actor: B, action: 'restrict', subject: A, kind: KIND_A, restriction_id: newId('x'), voided: 1, at: now });
  insertRow(d1, 'coord_code_voids', { code_id: role.code_id, event_id: r.id, at: now });
  assert.throws(() => d1.raw.exec(`UPDATE coord_codes SET state = 'redeemed', closed_at = ${now}, close_event = '${granted.id}' `
    + `WHERE id = '${role.code_id}'`), /coord_codes: a voided code never redeems/);
  d1.raw.exec('ROLLBACK TO late_void; RELEASE late_void');
  // Redemption of codes never voided goes on as before.
  assert.equal((await redeemRoleCode(d1, await cred(G), { kind: KIND_A, code: role.code, nonce: nonce() })).internal.outcome, 'applied');
  assert.equal((await redeemBootstrapCode(d1, await cred(C), { kind: KIND_D, code: boot.code, nonce: nonce() })).internal.outcome,
    'applied');
  assert.equal((await redeemBootstrapCode(d1, await cred(E), { kind: KIND_E, code: late.code, nonce: nonce() })).internal.outcome,
    'applied');
  // Voided outstanding codes may still be cancelled: a steward's and an operator's. They stay void.
  assert.equal((await cancelStewardCode(d1, await cred(A), { kind: KIND_A, code_id: x.e1, nonce: nonce() })).internal.outcome, 'applied');
  assert.equal((await cancelOperatorCode(d1, ENV, BS, { kind: KIND_C, code_id: x.bc1, nonce: nonce() })).internal.outcome, 'applied');
  assert.deepEqual(rows(d1, 'SELECT c.state FROM coord_codes AS c JOIN coord_code_voids AS v ON v.code_id = c.id WHERE c.id IN (?1, ?2)',
    x.e1, x.bc1), [{ state: 'cancelled' }, { state: 'cancelled' }]);
});

test('IR15 a transaction that reaches a grant or initialization from a voided code rolls back whole: a raw batch, and a redemption with its void check blinded', async () => {
  const d1 = await voidedWorld();
  const { x, t } = d1;
  const now = d1.control.now;
  const ins = (table, row) => {
    const names = Object.keys(row);
    return d1.prepare(`INSERT INTO ${table} (${names.join(', ')}) VALUES (${names.map((_, i) => `?${i + 1}`).join(', ')})`)
      .bind(...Object.values(row));
  };
  const eventRow = (fields) => ({ id: newId('e'), key: hex(32), fingerprint: hex(32), attempt: randomUUID(), at: now, ...fields });
  // One batch, the event and then the grant or the initialization, as a redemption that never closes its code.
  const g = eventRow({ actor: D, action: 'role_grant', subject: D, kind: KIND_A, role: 'reviewer', code_id: x.r1, grant_id: newId('g') });
  const b = eventRow({ actor: C, action: 'bootstrap_redeem', subject: C, kind: KIND_C, role: 'steward', code_id: x.bc1,
    grant_id: newId('g') });
  for (const [why, statements, rule] of [['grant', [ins('coord_events', g), ins('coord_roles', grantRow(g))], VOID_GRANT],
    ['initialization', [ins('coord_events', b), ins('coord_kind_init', initRow(b))], VOID_INIT]]) {
    const before = d1.dump();
    await assert.rejects(d1.batch(statements), rule, why);
    assert.equal(d1.dump(), before, why); // the event is gone with it
  }
  // The operations themselves, their void check (notVoided) blinded in the guard and the diagnosis: the guard writes
  // its event, the first effect is refused by the rule, and the whole batch rolls back. Outcome unknown, nothing
  // written, the code still outstanding.
  const blind = (s) => s.replaceAll(notVoided('c.id'), '1');
  for (const [why, run, rule] of [
    ['role code', async (binding) => redeemRoleCode(binding, await cred(D), { kind: KIND_A, code: t.r1, nonce: nonce() }), VOID_GRANT],
    ['bootstrap code', async (binding) => redeemBootstrapCode(binding, await cred(C), { kind: KIND_C, code: t.bc1, nonce: nonce() }),
      VOID_INIT]]) {
    const errors = [];
    const binding = { prepare: (s) => d1.prepare(blind(s)),
      batch: async (l) => { try { return await d1.batch(l); } catch (e) { errors.push(e.message); throw e; } } };
    const before = d1.dump();
    assert.equal((await run(binding)).internal.outcome, 'unknown', why);
    assert.equal(d1.dump(), before, why);
    assert.equal(errors.length, 1, why);
    assert.match(errors[0], rule, why);
  }
  for (const k of ['r1', 'bc1']) assert.equal(get(d1, 'SELECT state FROM coord_codes WHERE id = ?1', x[k]).state, 'outstanding', k);
});
