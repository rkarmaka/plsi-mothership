// The shared coordination infrastructure of 008C.1 over the node:sqlite D1 fake (d1.js). K: the kind and action
// registries. E: audit events. N: kind initialization. C: codes. G: grants. V: the effective-authority view. R: the
// protected-change runner (coord-op.js), with a non-idempotent effect so a repeated change cannot hide. U: ids, codes,
// nonces, fingerprints, secrets and authority conditions. L: the store's limits. Z: sources.
// Kinds kind_a and kind_b and the test_* actions are synthetic, registered by these tests only: migrations 0003 and
// 0004 register no kind. Fixtures write rows with raw SQL, so the database rules alone are what is tested in K to V;
// identity status, versions and restrictions go through their events (coord-states.js, migration 0004).
// Evidence: node:sqlite and Node's WebCrypto, one call at a time. Nothing here ran on D1 or workerd, and no test
// shows behaviour under concurrent batches.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac, randomBytes, randomUUID } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { MIGRATIONS, fakeD1, migrations } from './d1.js';
import * as states from './coord-states.js';
import { StoreError, stmt, store } from '../public/_worker.js/coord-store.js';
import { COORD } from '../public/_worker.js/config.js';
import { BOOTSTRAP, CURRENT, ENROLLMENT, OPERATOR, protectedChange } from '../public/_worker.js/coord-op.js';
import { codeDigest, newCode, parseCode, parseNonce, recoveryCommitment, requestFingerprint, requestKey }
  from '../public/_worker.js/coord-codes.js';
import { ID_BYTES, isId, newId } from '../public/_worker.js/coord-ids.js';
import { COORD_SECRETS, coordKey } from '../public/_worker.js/coord-keys.js';
import * as authority from '../public/_worker.js/coord-authority.js';
import { RID_BYTES, actorCheck, credential } from '../public/_worker.js/research-auth.js';

const T0 = 1_700_000_000;
const sha = (s) => createHash('sha256').update(s).digest('hex');
let seq = 0;
const fresh = (p) => `${p}_${sha(`fixture ${p} ${seq++}`).slice(0, 32)}`;
const rid = (s) => `r_${sha(`rid ${s}`).slice(0, 32)}`;
const [A, B, C, D, E, F] = ['a', 'b', 'c', 'd', 'e', 'f'].map(rid);
const RS = sha('synthetic research token secret, tests only');
const nonce = () => randomBytes(16).toString('hex');

const SYNTH = `
  INSERT INTO coord_kinds (kind) VALUES ('kind_a'), ('kind_b');
  INSERT INTO coord_actions (action) VALUES ('test_bump');
  CREATE TABLE bumps (id INTEGER PRIMARY KEY, n INTEGER NOT NULL) STRICT;
  INSERT INTO bumps VALUES (1, 0), (2, 0), (3, 0);
  CREATE TABLE things (id INTEGER PRIMARY KEY, owner TEXT NOT NULL, closed_by TEXT) STRICT;
  INSERT INTO things (owner) VALUES ('${A}'), ('${A}'), ('${A}'), ('${B}');`;

function world() {
  const d1 = fakeD1({ schema: SYNTH });
  d1.control.now = T0;
  const add = d1.raw.prepare("INSERT INTO coord_identities (rid, handle, tv, status, created_at) VALUES (?1, ?2, 1, 'active', 0)");
  for (const [r, h] of [[A, 'alice'], [B, 'bob'], [C, 'carol'], [D, 'dave'], [E, 'erin'], [F, 'frank']]) add.run(r, h);
  return d1;
}
const cols = (row) => Object.keys(row);
const placeholders = (row) => cols(row).map((_, i) => `?${i + 1}`).join(', ');
function insert(d1, table, row) {
  d1.raw.prepare(`INSERT INTO ${table} (${cols(row).join(', ')}) VALUES (${placeholders(row)})`).run(...Object.values(row));
}
const get = (d1, sql, ...v) => d1.raw.prepare(sql).get(...v);
const count = (d1, table) => get(d1, `SELECT count(*) AS n FROM ${table}`).n;
const bumps = (d1) => get(d1, 'SELECT n FROM bumps WHERE id = 1').n;

// Fixture rows, written the way the 008C operations will write them: the event first, then its effects.
function event(d1, action, fields = {}) {
  const e = { id: fresh('e'), key: sha(`key ${seq++}`), fingerprint: sha('fp'), attempt: randomUUID(), at: d1.control.now,
    actor: 'bootstrap', action, ...fields };
  insert(d1, 'coord_events', e);
  return e;
}
function code(d1, { kind, type, issuer = null, bound = null, role = null, at = d1.control.now }) {
  const id = fresh('c');
  const e = issuer
    ? event(d1, 'code_issue', { actor: issuer.rid, kind, role, subject: bound, code_id: id, grant_id: issuer.grant, at })
    : event(d1, 'bootstrap_issue', { kind, role, subject: bound, code_id: id, at });
  insert(d1, 'coord_codes', { id, digest: sha(`digest ${id}`), type, kind, role, rid: bound, issuer_grant: issuer?.grant ?? null,
    issue_event: e.id, issued_at: at, expires_at: at + COORD.ttl[type], state: 'outstanding' });
  return id;
}
const closeCode = (d1, id, state, e) => d1.raw.prepare('UPDATE coord_codes SET state = ?1, closed_at = ?2, close_event = ?3 WHERE id = ?4')
  .run(state, e.at, e.id, id);
function initialize(d1, kind, r) {
  const c = code(d1, { kind, type: 'bootstrap', bound: r, role: 'steward' });
  const grant = fresh('g');
  const e = event(d1, 'bootstrap_redeem', { actor: r, subject: r, kind, role: 'steward', code_id: c, grant_id: grant });
  insert(d1, 'coord_kind_init', { kind, rid: r, code_id: c, event_id: e.id, at: e.at });
  insert(d1, 'coord_roles', { id: grant, rid: r, role: 'steward', kind, code_id: c, granted_at: e.at, grant_event: e.id });
  closeCode(d1, c, 'redeemed', e);
  return { grant, code: c, event: e.id, rid: r, kind };
}
function appoint(d1, issuer, r, role) {
  const c = code(d1, { kind: issuer.kind, type: 'role', issuer, bound: r, role });
  const grant = fresh('g');
  const e = event(d1, 'role_grant', { actor: r, subject: r, kind: issuer.kind, role, code_id: c, grant_id: grant });
  insert(d1, 'coord_roles', { id: grant, rid: r, role, kind: issuer.kind, code_id: c, granted_at: e.at, grant_event: e.id });
  closeCode(d1, c, 'redeemed', e);
  return { grant, code: c, event: e.id, rid: r, kind: issuer.kind };
}
function endGrant(d1, grant, actor, action) {
  const g = get(d1, 'SELECT rid, role, kind FROM coord_roles WHERE id = ?1', grant);
  const e = event(d1, action, { actor, subject: g.rid, kind: g.kind, role: g.role, grant_id: grant });
  d1.raw.prepare('UPDATE coord_roles SET ended_at = ?1, end_event = ?2 WHERE id = ?3').run(e.at, e.id, grant);
  return e;
}

// Every way of inserting a row: each must fail, leaving the database as it was.
function refusedInEveryForm(d1, table, row, conflictColumn) {
  const values = `(${cols(row).join(', ')}) VALUES (${placeholders(row)})`;
  const forms = [`INSERT INTO ${table} ${values}`, `INSERT OR REPLACE INTO ${table} ${values}`,
    `INSERT OR IGNORE INTO ${table} ${values}`, `REPLACE INTO ${table} ${values}`,
    `INSERT INTO ${table} ${values} ON CONFLICT DO NOTHING`,
    `INSERT INTO ${table} ${values} ON CONFLICT DO UPDATE SET ${conflictColumn} = excluded.${conflictColumn}`];
  for (const sql of forms) {
    const before = d1.dump();
    assert.throws(() => d1.raw.prepare(sql).run(...Object.values(row)), /coord_|constraint/i, sql);
    assert.equal(d1.dump(), before, sql);
  }
}
function refusedSql(d1, sql, ...values) {
  const before = d1.dump();
  assert.throws(() => d1.raw.prepare(sql).run(...values), /coord_|constraint/i, sql);
  assert.equal(d1.dump(), before, sql);
}

// K: registries

test('K1 0003 to 0012 register no kind and exactly the 008C, 008D, 008E.1a, 008E.1b, 008E.2, 008E.3, 008F.1, 008F.3, 008F.4 and 009B actions; a fresh store has no kind, code, grant or event', () => {
  const d1 = fakeD1();
  assert.equal(count(d1, 'coord_kinds'), 0);
  for (const t of ['coord_kind_init', 'coord_codes', 'coord_roles', 'coord_events']) assert.equal(count(d1, t), 0, t);
  assert.deepEqual(d1.raw.prepare('SELECT action FROM coord_actions ORDER BY action').all().map((r) => r.action),
    ['artifact_source_assign', 'artifact_source_end', 'artifact_verify',
      'bootstrap_cancel', 'bootstrap_issue', 'bootstrap_redeem', 'code_cancel', 'code_issue', 'consent_grant',
      'consent_withdraw', 'decide', 'effect_cancel', 'effect_claim', 'effect_observe', 'effect_report', 'effect_requeue',
      'enroll', 'executor_create', 'executor_revoke', 'member_join', 'member_leave', 'member_offer', 'member_remove',
      'offer_cancel', 'project_code_cancel', 'project_code_issue', 'project_create', 'project_role_grant',
      'project_role_renounce', 'project_role_revoke', 'projection_refresh', 'publication_request',
      'publication_withdraw', 'reinstate', 'removal_reissue', 'restrict', 'review', 'review_supersede',
      'review_withdraw', 'revoke_self', 'role_grant', 'role_renounce', 'role_revoke', 'rotate', 'subject_create',
      'suspend', 'unrestrict', 'version_create']);
  for (const f of ['0003_enrollment_roles.sql', '0004_identity_lifecycle.sql', '0005_projects_membership.sql',
    '0006_project_roles.sql', '0007_subjects_versions.sql', '0008_reviews_consent_decisions.sql',
    '0009_executors_outbox.sql', '0010_artifact_verification.sql', '0011_publications.sql', '0012_audit_corrections.sql']) {
    assert.doesNotMatch(readFileSync(new URL(f, MIGRATIONS), 'utf8'), /INSERT INTO coord_kinds/, f);
  }
});

test('K2 a kind or action is registered once, in every insertion form, and never changed or removed; formats hold', () => {
  const d1 = world();
  refusedInEveryForm(d1, 'coord_kinds', { kind: 'kind_a' }, 'kind');
  refusedInEveryForm(d1, 'coord_actions', { action: 'enroll' }, 'action');
  refusedSql(d1, "UPDATE coord_kinds SET kind = 'kind_c' WHERE kind = 'kind_b'");
  refusedSql(d1, "UPDATE coord_actions SET action = 'enrol' WHERE action = 'enroll'");
  refusedSql(d1, "DELETE FROM coord_kinds WHERE kind = 'kind_b'");
  refusedSql(d1, "DELETE FROM coord_actions WHERE action = 'test_bump'");
  for (const kind of ['', 'Kind', '1kind', 'kind-a', 'k'.repeat(33), 'kind a']) {
    refusedSql(d1, 'INSERT INTO coord_kinds (kind) VALUES (?1)', kind);
  }
  insert(d1, 'coord_kinds', { kind: 'k'.repeat(32) });
});

test('K3 unknown kinds and actions fail closed: no event, code or initialization can name one', () => {
  const d1 = world();
  assert.throws(() => event(d1, 'test_unknown'), /FOREIGN KEY/);
  assert.throws(() => event(d1, 'test_bump', { kind: 'kind_z' }), /FOREIGN KEY/);
  assert.throws(() => code(d1, { kind: 'kind_z', type: 'enrollment' }), /FOREIGN KEY/);
  assert.equal(count(d1, 'coord_events'), 0);
});

// E: audit events

test('E1 events are append-only: no update of any column, no delete', () => {
  const d1 = world();
  const e = event(d1, 'test_bump', { kind: 'kind_a' });
  for (const [column, value] of [['id', fresh('e')], ['key', sha('k2')], ['fingerprint', sha('f2')], ['attempt', randomUUID()],
    ['at', T0 + 1], ['actor', A], ['action', 'enroll'], ['subject', A], ['kind', 'kind_b'], ['commitment', sha('c')],
    ['restriction_id', fresh('x')], ['suspension_id', fresh('s')], ['gen', 1], ['tv', 2], ['voided', 0]]) {
    refusedSql(d1, `UPDATE coord_events SET ${column} = ?1 WHERE id = ?2`, value, e.id);
    refusedSql(d1, `UPDATE OR REPLACE coord_events SET ${column} = ?1 WHERE id = ?2`, value, e.id);
  }
  refusedSql(d1, 'DELETE FROM coord_events WHERE id = ?1', e.id);
});

test('E2 a taken id, key or attempt is refused in every insertion form, so a replayed key never adds or replaces', () => {
  const d1 = world();
  const e = event(d1, 'test_bump');
  const base = { id: fresh('e'), key: sha('another key'), fingerprint: sha('fp'), attempt: randomUUID(), at: T0, actor: 'bootstrap',
    action: 'test_bump' };
  refusedInEveryForm(d1, 'coord_events', { ...base, id: e.id }, 'at');
  refusedInEveryForm(d1, 'coord_events', { ...base, key: e.key }, 'at');
  refusedInEveryForm(d1, 'coord_events', { ...base, attempt: e.attempt }, 'at');
  insert(d1, 'coord_events', base);
  assert.equal(count(d1, 'coord_events'), 2);
});

test('E3 event columns keep their formats: ids, hex digests, the attempt, the actor, roles and the commitment', () => {
  const d1 = world();
  const ok = { id: fresh('e'), key: sha('k'), fingerprint: sha('f'), attempt: randomUUID(), at: T0, actor: A, action: 'test_bump' };
  for (const bad of [{ id: 'e_123' }, { id: fresh('g') }, { key: sha('k').toUpperCase() }, { key: sha('k').slice(1) },
    { fingerprint: 'x'.repeat(64) }, { attempt: 'not-a-uuid' }, { attempt: randomUUID().toUpperCase() }, { at: -1 },
    { actor: 'operatorx' }, { actor: A.toUpperCase() }, { subject: 'alice' }, { role: 'owner' }, { code_id: fresh('g') },
    { grant_id: fresh('c') }, { commitment: 'abc' }]) {
    refusedSql(d1, `INSERT INTO coord_events (${cols({ ...ok, ...bad }).join(', ')}) VALUES (${placeholders({ ...ok, ...bad })})`,
      ...Object.values({ ...ok, ...bad }));
  }
  for (const actor of [A, 'bootstrap']) {
    insert(d1, 'coord_events', { ...ok, id: fresh('e'), key: sha(actor), attempt: randomUUID(), actor });
  }
  // 0004: the actor 'operator' only suspends and reinstates (IR2), so it is refused on any other action.
  refusedSql(d1, `INSERT INTO coord_events (${cols(ok).join(', ')}) VALUES (${placeholders(ok)})`,
    ...Object.values({ ...ok, id: fresh('e'), key: sha('operator'), attempt: randomUUID(), actor: 'operator' }));
});

// N: kind initialization

test('N1 initialization is permanent: once per kind in every insertion form, never updated or deleted', () => {
  const d1 = world();
  const first = initialize(d1, 'kind_a', A);
  // A second, otherwise valid redemption for the same kind: its own code and event.
  const c2 = code(d1, { kind: 'kind_a', type: 'bootstrap', bound: B, role: 'steward' });
  const e2 = event(d1, 'bootstrap_redeem', { actor: B, subject: B, kind: 'kind_a', role: 'steward', code_id: c2, grant_id: fresh('g') });
  refusedInEveryForm(d1, 'coord_kind_init', { kind: 'kind_a', rid: B, code_id: c2, event_id: e2.id, at: T0 }, 'rid');
  for (const [column, value] of [['kind', 'kind_b'], ['rid', B], ['code_id', c2], ['event_id', e2.id], ['at', T0 + 1]]) {
    refusedSql(d1, `UPDATE coord_kind_init SET ${column} = ?1 WHERE kind = 'kind_a'`, value);
    refusedSql(d1, `UPDATE OR REPLACE coord_kind_init SET ${column} = ?1 WHERE kind = 'kind_a'`, value);
  }
  refusedSql(d1, "DELETE FROM coord_kind_init WHERE kind = 'kind_a'");
  assert.deepEqual({ ...get(d1, 'SELECT rid, code_id, event_id FROM coord_kind_init') }, { rid: A, code_id: first.code, event_id: first.event });
});

test('N2 an initialization must match its bootstrap redemption event and bound, outstanding bootstrap code', () => {
  const d1 = world();
  const c = code(d1, { kind: 'kind_a', type: 'bootstrap', bound: A, role: 'steward' });
  const other = code(d1, { kind: 'kind_b', type: 'bootstrap', bound: A, role: 'steward' });
  const enrol = code(d1, { kind: 'kind_a', type: 'enrollment' });
  const redeem = (fields) => event(d1, 'bootstrap_redeem', { actor: A, subject: A, kind: 'kind_a', role: 'steward', code_id: c,
    grant_id: fresh('g'), ...fields });
  const row = (e, extra = {}) => ({ kind: 'kind_a', rid: A, code_id: c, event_id: e.id, at: e.at, ...extra });
  for (const [e, extra] of [[redeem({ action: 'role_grant' }), {}], [redeem({ kind: 'kind_b' }), {}], [redeem({ subject: B }), {}],
    [redeem({ actor: B }), {}], [redeem({ code_id: other }), {}], [redeem({}), { at: T0 + 1 }], [redeem({}), { rid: B }],
    [redeem({ subject: B, actor: B }), { rid: B }], // the code is bound to A
    [redeem({ code_id: other }), { code_id: other }], [redeem({ code_id: enrol }), { code_id: enrol }]]) {
    refusedSql(d1, `INSERT INTO coord_kind_init (${cols(row(e, extra)).join(', ')}) VALUES (${placeholders(row(e, extra))})`,
      ...Object.values(row(e, extra)));
  }
  assert.equal(count(d1, 'coord_kind_init'), 0);
  initialize(d1, 'kind_b', B);
  assert.equal(count(d1, 'coord_kind_init'), 1);
});

// C: codes

test('C1 codes keep each type\'s shape, a lifetime of at most the §8.2 one, and no plaintext', () => {
  const d1 = world();
  const steward = initialize(d1, 'kind_a', A);
  assert.equal(COORD.ttl.enrollment, 604800);
  assert.equal(COORD.ttl.role, 259200);
  assert.equal(COORD.ttl.bootstrap, 86400);
  // Exactly the configured lifetime is accepted, one second more is refused, for each type.
  for (const [type, fields] of [['enrollment', {}], ['role', { issuer: steward, bound: B, role: 'reviewer' }],
    ['bootstrap', { bound: B, role: 'steward' }]]) {
    const id = code(d1, { kind: 'kind_a', type, ...fields });
    assert.equal(get(d1, 'SELECT expires_at - issued_at AS t FROM coord_codes WHERE id = ?1', id).t, COORD.ttl[type]);
    const id2 = fresh('c');
    const e = fields.issuer
      ? event(d1, 'code_issue', { actor: A, kind: 'kind_a', role: fields.role, subject: B, code_id: id2, grant_id: steward.grant })
      : event(d1, 'bootstrap_issue', { kind: 'kind_a', role: fields.role ?? null, subject: fields.bound ?? null, code_id: id2 });
    const row = { id: id2, digest: sha(id2), type, kind: 'kind_a', role: fields.role ?? null, rid: fields.bound ?? null,
      issuer_grant: fields.issuer?.grant ?? null, issue_event: e.id, issued_at: T0, expires_at: T0 + COORD.ttl[type] + 1, state: 'outstanding' };
    refusedSql(d1, `INSERT INTO coord_codes (${cols(row).join(', ')}) VALUES (${placeholders(row)})`, ...Object.values(row));
  }
  // Shapes: an operator role code, a role code with no binding, a bootstrap code as reviewer or unbound, an enrollment
  // code bound to someone.
  for (const [type, extra] of [['role', { role: 'reviewer', rid: B, issuer_grant: null }], ['role', { role: 'reviewer', rid: null }],
    ['bootstrap', { role: 'reviewer', rid: B }], ['bootstrap', { role: 'steward', rid: null }], ['enrollment', { rid: B }],
    ['enrollment', { role: 'steward' }], ['role', { role: 'executor', rid: B }]]) {
    const id = fresh('c');
    const row = { id, digest: sha(id), type, kind: 'kind_a', role: null, rid: null, issuer_grant: steward.grant, issue_event: fresh('e'),
      issued_at: T0, expires_at: T0 + 60, state: 'outstanding', ...extra };
    refusedSql(d1, `INSERT INTO coord_codes (${cols(row).join(', ')}) VALUES (${placeholders(row)})`, ...Object.values(row));
  }
});

test('C2 a new code is outstanding and matches its issuing event, and a steward code its live steward grant', () => {
  const d1 = world();
  const steward = initialize(d1, 'kind_a', A);
  const reviewer = appoint(d1, steward, B, 'reviewer');
  const other = initialize(d1, 'kind_b', C);
  const make = (issueFields, rowFields) => {
    const id = fresh('c');
    const e = event(d1, 'code_issue', { actor: A, kind: 'kind_a', role: 'reviewer', subject: D, code_id: id, grant_id: steward.grant,
      ...issueFields });
    return { id, digest: sha(id), type: 'role', kind: 'kind_a', role: 'reviewer', rid: D, issuer_grant: steward.grant,
      issue_event: e.id, issued_at: T0, expires_at: T0 + 60, state: 'outstanding', ...rowFields };
  };
  for (const [issueFields, rowFields] of [
    [{ action: 'bootstrap_issue' }, {}], [{ actor: B }, {}], [{ kind: 'kind_b' }, {}], [{ role: 'steward' }, {}],
    [{ subject: E }, {}], [{ code_id: fresh('c') }, {}], [{ grant_id: other.grant }, {}], [{ at: T0 + 1 }, {}],
    [{ grant_id: reviewer.grant, actor: B }, { issuer_grant: reviewer.grant }], // a reviewer's grant issues nothing
    [{ grant_id: other.grant, actor: C }, { issuer_grant: other.grant }], // a steward of another kind
    [{}, { state: 'redeemed' }]]) {
    const row = make(issueFields, rowFields);
    refusedSql(d1, `INSERT INTO coord_codes (${cols(row).join(', ')}) VALUES (${placeholders(row)})`, ...Object.values(row));
  }
  // An operator code needs a bootstrap_issue event by 'bootstrap'.
  const id = fresh('c');
  const e = event(d1, 'bootstrap_issue', { actor: A, kind: 'kind_a', code_id: id });
  const row = { id, digest: sha(id), type: 'enrollment', kind: 'kind_a', issue_event: e.id, issued_at: T0, expires_at: T0 + 60,
    state: 'outstanding' };
  refusedSql(d1, `INSERT INTO coord_codes (${cols(row).join(', ')}) VALUES (${placeholders(row)})`, ...Object.values(row));
  // The operator issues no role code, even through a matching event.
  const op = fresh('c');
  const opEvent = event(d1, 'bootstrap_issue', { kind: 'kind_a', role: 'reviewer', subject: D, code_id: op });
  const opRow = { id: op, digest: sha(op), type: 'role', kind: 'kind_a', role: 'reviewer', rid: D, issuer_grant: null,
    issue_event: opEvent.id, issued_at: T0, expires_at: T0 + 60, state: 'outstanding' };
  refusedSql(d1, `INSERT INTO coord_codes (${cols(opRow).join(', ')}) VALUES (${placeholders(opRow)})`, ...Object.values(opRow));
  // An ended grant issues nothing.
  endGrant(d1, steward.grant, A, 'role_renounce');
  assert.throws(() => code(d1, { kind: 'kind_a', type: 'enrollment', issuer: steward }), /coord_codes/);
});

test('C3 a taken id, digest or issuing event is refused in every insertion form', () => {
  const d1 = world();
  const steward = initialize(d1, 'kind_a', A);
  const existing = get(d1, 'SELECT * FROM coord_codes WHERE id = ?1', code(d1, { kind: 'kind_a', type: 'enrollment', issuer: steward }));
  const id = fresh('c');
  const e = event(d1, 'code_issue', { actor: A, kind: 'kind_a', code_id: id, grant_id: steward.grant });
  const row = { id, digest: sha(id), type: 'enrollment', kind: 'kind_a', issuer_grant: steward.grant, issue_event: e.id,
    issued_at: T0, expires_at: T0 + 60, state: 'outstanding' };
  refusedInEveryForm(d1, 'coord_codes', { ...row, id: existing.id }, 'expires_at');
  refusedInEveryForm(d1, 'coord_codes', { ...row, digest: existing.digest }, 'expires_at');
  refusedInEveryForm(d1, 'coord_codes', { ...row, issue_event: existing.issue_event }, 'expires_at');
  insert(d1, 'coord_codes', row);
});

test('C4 a code closes once, by its own redemption or cancellation event; it is never reopened, reassigned or deleted', () => {
  const d1 = world();
  const steward = initialize(d1, 'kind_a', A);
  const reviewer = appoint(d1, steward, B, 'reviewer');
  const enrol = code(d1, { kind: 'kind_a', type: 'enrollment', issuer: steward });
  const op = code(d1, { kind: 'kind_a', type: 'enrollment' });
  const cancel = (c, fields = {}) => event(d1, 'code_cancel', { actor: A, kind: 'kind_a', code_id: c, ...fields });
  const attempt = (c, state, e, at = e.at) => refusedSql(d1,
    'UPDATE coord_codes SET state = ?1, closed_at = ?2, close_event = ?3 WHERE id = ?4', state, at, e.id, c);
  // Wrong events: another code's, another kind's, another action's, another time, an operator code by a steward
  // cancellation, a redemption by a cancellation event, and an enrollment redemption whose identity does not exist.
  attempt(enrol, 'cancelled', cancel(op));
  attempt(enrol, 'cancelled', cancel(enrol, { kind: 'kind_b' }));
  attempt(enrol, 'cancelled', event(d1, 'role_revoke', { actor: A, kind: 'kind_a', code_id: enrol }));
  attempt(enrol, 'cancelled', cancel(enrol), T0 + 1);
  attempt(op, 'cancelled', cancel(op));
  attempt(enrol, 'redeemed', cancel(enrol));
  attempt(enrol, 'redeemed', event(d1, 'enroll', { actor: rid('nobody'), subject: rid('nobody'), kind: 'kind_a', code_id: enrol }));
  // Its own cancellation closes it; then nothing changes it again.
  closeCode(d1, enrol, 'cancelled', cancel(enrol));
  attempt(enrol, 'cancelled', cancel(enrol));
  refusedSql(d1, "UPDATE coord_codes SET state = 'outstanding', closed_at = NULL, close_event = NULL WHERE id = ?1", enrol);
  closeCode(d1, op, 'cancelled', event(d1, 'bootstrap_cancel', { kind: 'kind_a', code_id: op }));
  // A redeemed role code: never reopened or reassigned, in plain and REPLACE updates alike.
  for (const [column, value] of [['state', 'outstanding'], ['state', 'cancelled'], ['rid', C], ['kind', 'kind_b'], ['role', 'steward'],
    ['issuer_grant', reviewer.grant], ['digest', sha('x')], ['expires_at', T0 + 9], ['issued_at', T0 - 1], ['type', 'enrollment'],
    ['issue_event', fresh('e')], ['id', fresh('c')], ['close_event', null]]) {
    refusedSql(d1, `UPDATE coord_codes SET ${column} = ?1 WHERE id = ?2`, value, reviewer.code);
    refusedSql(d1, `UPDATE OR REPLACE coord_codes SET ${column} = ?1 WHERE id = ?2`, value, reviewer.code);
  }
  // An outstanding code is not reassigned either, and an update that does not close it is refused.
  const live = code(d1, { kind: 'kind_a', type: 'role', issuer: steward, bound: C, role: 'reviewer' });
  for (const [column, value] of [['rid', D], ['role', 'steward'], ['kind', 'kind_b'], ['expires_at', T0 + 999999]]) {
    refusedSql(d1, `UPDATE coord_codes SET ${column} = ?1 WHERE id = ?2`, value, live);
  }
  refusedSql(d1, "UPDATE coord_codes SET state = 'outstanding' WHERE id = ?1", live);
  // Redeemed by its own role_grant event, but no grant was written.
  attempt(live, 'redeemed', event(d1, 'role_grant', { actor: C, subject: C, kind: 'kind_a', role: 'reviewer', code_id: live,
    grant_id: fresh('g') }));
  // An UPDATE OR REPLACE taking another code's closing event would delete that code without its trigger.
  const cancelLive = cancel(live);
  refusedSql(d1, 'UPDATE OR REPLACE coord_codes SET state = ?1, closed_at = ?2, close_event = ?3 WHERE id = ?4',
    'cancelled', T0, get(d1, 'SELECT close_event FROM coord_codes WHERE id = ?1', enrol).close_event, live);
  closeCode(d1, live, 'cancelled', cancelLive);
  refusedSql(d1, 'DELETE FROM coord_codes WHERE id = ?1', live);
});

test('C5 a code redeemed at or after its expiry is refused by the schema; one second before is accepted', () => {
  const d1 = world();
  const steward = initialize(d1, 'kind_a', A);
  const at = (t) => {
    d1.control.now = T0;
    const c = code(d1, { kind: 'kind_a', type: 'enrollment', issuer: steward });
    d1.control.now = t;
    const r = rid(`enrolled ${c}`);
    const e = event(d1, 'enroll', { actor: r, subject: r, kind: 'kind_a', code_id: c });
    insert(d1, 'coord_identities', { rid: r, handle: `h${seq++}`, tv: 1, status: 'active', created_at: t });
    return () => closeCode(d1, c, 'redeemed', e);
  };
  assert.throws(at(T0 + COORD.ttl.enrollment), /CHECK/);
  at(T0 + COORD.ttl.enrollment - 1)();
});

// G: grants

test('G1 a grant comes from exactly one code, at the code\'s kind, role and identity, through its own event', () => {
  const d1 = world();
  const steward = initialize(d1, 'kind_a', A);
  const other = initialize(d1, 'kind_b', C);
  const rc = code(d1, { kind: 'kind_a', type: 'role', issuer: steward, bound: B, role: 'reviewer' });
  const try_ = (eventFields, rowFields) => {
    const grant = fresh('g');
    const e = event(d1, 'role_grant', { actor: B, subject: B, kind: 'kind_a', role: 'reviewer', code_id: rc, grant_id: grant, ...eventFields });
    const row = { id: grant, rid: B, role: 'reviewer', kind: 'kind_a', code_id: rc, granted_at: e.at, grant_event: e.id, ...rowFields };
    refusedSql(d1, `INSERT INTO coord_roles (${cols(row).join(', ')}) VALUES (${placeholders(row)})`, ...Object.values(row));
  };
  // The scope, identity or role disagrees with the code or the event, or the event is another action's.
  for (const [eventFields, rowFields] of [[{}, { rid: D }], [{ subject: D, actor: D }, { rid: D }], [{}, { role: 'steward' }],
    [{ role: 'steward' }, { role: 'steward' }], [{ kind: 'kind_b' }, { kind: 'kind_b' }], [{}, { kind: 'kind_b' }],
    [{ action: 'bootstrap_redeem' }, {}], [{ action: 'enroll' }, {}], [{ actor: A }, {}], [{ code_id: other.code }, {}],
    [{ grant_id: fresh('g') }, {}], [{}, { granted_at: T0 + 1 }], [{}, { ended_at: T0 }]]) {
    try_(eventFields, rowFields);
  }
  // A code of another kind, an enrollment code, or one already closed (redeemed, or cancelled but otherwise matching).
  const enrol = code(d1, { kind: 'kind_a', type: 'enrollment', issuer: steward });
  const cancelled = code(d1, { kind: 'kind_a', type: 'role', issuer: steward, bound: B, role: 'reviewer' });
  closeCode(d1, cancelled, 'cancelled', event(d1, 'code_cancel', { actor: A, kind: 'kind_a', code_id: cancelled }));
  for (const c of [enrol, other.code, steward.code, cancelled]) {
    const grant = fresh('g');
    const e = event(d1, 'role_grant', { actor: B, subject: B, kind: 'kind_a', role: 'reviewer', code_id: c, grant_id: grant });
    const row = { id: grant, rid: B, role: 'reviewer', kind: 'kind_a', code_id: c, granted_at: e.at, grant_event: e.id };
    refusedSql(d1, `INSERT INTO coord_roles (${cols(row).join(', ')}) VALUES (${placeholders(row)})`, ...Object.values(row));
  }
  // A bootstrap code grants a steward only together with the kind's initialization by the same event.
  const bc = code(d1, { kind: 'kind_a', type: 'bootstrap', bound: B, role: 'steward' });
  const grant = fresh('g');
  const e = event(d1, 'bootstrap_redeem', { actor: B, subject: B, kind: 'kind_a', role: 'steward', code_id: bc, grant_id: grant });
  refusedSql(d1, 'INSERT INTO coord_roles (id, rid, role, kind, code_id, granted_at, grant_event) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)',
    grant, B, 'steward', 'kind_a', bc, e.at, e.id);
  // No grant in a kind that is not initialized.
  insert(d1, 'coord_kinds', { kind: 'kind_c' });
  assert.throws(() => appoint(d1, { ...steward, kind: 'kind_c' }, B, 'reviewer'), /coord_|FOREIGN KEY/);
  assert.equal(count(d1, 'coord_roles'), 2);
  appoint(d1, steward, B, 'reviewer');
});

test('G2 one code gives one grant, and one live grant per identity, role and kind, in every insertion form', () => {
  const d1 = world();
  const steward = initialize(d1, 'kind_a', A);
  const first = appoint(d1, steward, B, 'reviewer');
  // The same code again (it is closed now, so the row also fails its match), and a second valid code for the role held.
  const g = fresh('g');
  const e = event(d1, 'role_grant', { actor: B, subject: B, kind: 'kind_a', role: 'reviewer', code_id: first.code, grant_id: g });
  refusedInEveryForm(d1, 'coord_roles', { id: g, rid: B, role: 'reviewer', kind: 'kind_a', code_id: first.code, granted_at: T0,
    grant_event: e.id }, 'granted_at');
  const second = code(d1, { kind: 'kind_a', type: 'role', issuer: steward, bound: B, role: 'reviewer' });
  const g2 = fresh('g');
  const e2 = event(d1, 'role_grant', { actor: B, subject: B, kind: 'kind_a', role: 'reviewer', code_id: second, grant_id: g2 });
  refusedInEveryForm(d1, 'coord_roles', { id: g2, rid: B, role: 'reviewer', kind: 'kind_a', code_id: second, granted_at: T0,
    grant_event: e2.id }, 'granted_at');
  refusedInEveryForm(d1, 'coord_roles', { id: first.grant, rid: B, role: 'reviewer', kind: 'kind_a', code_id: second, granted_at: T0,
    grant_event: e2.id }, 'granted_at');
  // An old event cannot authorize a fresh grant: the earlier grant's event is taken.
  refusedInEveryForm(d1, 'coord_roles', { id: g2, rid: B, role: 'reviewer', kind: 'kind_a', code_id: second, granted_at: T0,
    grant_event: first.event }, 'granted_at');
  // Once the first grant has ended, the second code grants the role again, as a new grant.
  endGrant(d1, first.grant, A, 'role_revoke');
  insert(d1, 'coord_roles', { id: g2, rid: B, role: 'reviewer', kind: 'kind_a', code_id: second, granted_at: T0, grant_event: e2.id });
  assert.equal(get(d1, 'SELECT count(*) AS n FROM coord_roles WHERE rid = ?1 AND ended_at IS NULL', B).n, 1);
});

test('G3 no executor grant; a grant ends once, by its own revocation or renunciation; never reopened or reassigned', () => {
  const d1 = world();
  const steward = initialize(d1, 'kind_a', A);
  assert.throws(() => code(d1, { kind: 'kind_a', type: 'role', issuer: steward, bound: B, role: 'executor' }), /CHECK/);
  const c = code(d1, { kind: 'kind_a', type: 'role', issuer: steward, bound: B, role: 'reviewer' });
  const g = fresh('g');
  const e = event(d1, 'role_grant', { actor: B, subject: B, kind: 'kind_a', role: 'executor', code_id: c, grant_id: g });
  refusedSql(d1, 'INSERT INTO coord_roles (id, rid, role, kind, code_id, granted_at, grant_event) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)',
    g, B, 'executor', 'kind_a', c, T0, e.id);
  const reviewer = appoint(d1, steward, B, 'reviewer');
  const second = appoint(d1, steward, C, 'reviewer');
  const end = (fields) => event(d1, 'role_revoke', { actor: A, subject: B, kind: 'kind_a', role: 'reviewer',
    grant_id: reviewer.grant, ...fields });
  const attempt = (e, at = e.at) => refusedSql(d1, 'UPDATE coord_roles SET ended_at = ?1, end_event = ?2 WHERE id = ?3',
    at, e.id, reviewer.grant);
  attempt(end({ grant_id: second.grant }));
  attempt(end({ subject: C }));
  attempt(end({ kind: 'kind_b' }));
  attempt(end({ role: 'steward' }));
  attempt(end({ action: 'role_grant' }));
  attempt(end({ actor: B })); // a revocation of one's own grant
  attempt(end({ action: 'role_renounce' })); // a renunciation by someone else
  attempt(end({}), T0 + 1);
  refusedSql(d1, 'UPDATE coord_roles SET rid = ?1 WHERE id = ?2', C, reviewer.grant);
  endGrant(d1, reviewer.grant, B, 'role_renounce');
  attempt(end({}));
  for (const [column, value] of [['ended_at', null], ['end_event', null], ['rid', C], ['role', 'steward'], ['kind', 'kind_b'],
    ['code_id', second.code], ['granted_at', T0 - 1], ['grant_event', second.event], ['id', fresh('g')]]) {
    refusedSql(d1, `UPDATE coord_roles SET ${column} = ?1 WHERE id = ?2`, value, reviewer.grant);
    refusedSql(d1, `UPDATE OR REPLACE coord_roles SET ${column} = ?1 WHERE id = ?2`, value, reviewer.grant);
  }
  refusedSql(d1, 'UPDATE coord_roles SET ended_at = ended_at WHERE id = ?1', second.grant);
  refusedSql(d1, 'DELETE FROM coord_roles WHERE id = ?1', second.grant);
});

// V: the effective-authority view

test('V1 effective roles: live grants of active, unrestricted identities in initialized kinds, and nothing else', () => {
  const d1 = world();
  const a = initialize(d1, 'kind_a', A);
  const reviewerB = appoint(d1, a, B, 'reviewer');
  const stewardC = appoint(d1, a, C, 'steward');
  const stewardD = appoint(d1, a, D, 'steward');
  const stewardE = appoint(d1, a, E, 'steward');
  const stewardF = appoint(d1, a, F, 'steward');
  const b = initialize(d1, 'kind_b', D);
  endGrant(d1, stewardC.grant, A, 'role_revoke');
  states.restrict(d1, D, 'kind_a');
  states.suspend(d1, E);
  states.revoke(d1, F);
  const view = () => d1.raw.prepare('SELECT grant_id, rid, role, kind FROM coord_effective_roles ORDER BY kind, rid')
    .all().map((r) => ({ ...r }));
  const expected = [{ grant_id: a.grant, rid: A, role: 'steward', kind: 'kind_a' },
    { grant_id: reviewerB.grant, rid: B, role: 'reviewer', kind: 'kind_a' },
    { grant_id: b.grant, rid: D, role: 'steward', kind: 'kind_b' }].sort((x, y) => x.kind.localeCompare(y.kind) || x.rid.localeCompare(y.rid));
  assert.deepEqual(view(), expected);
  assert.equal(count(d1, 'coord_roles'), 7); // the stored rows alone would say otherwise
  // A restriction is per kind: D stays effective in kind_b. Lifting it restores kind_a; a suspension lifted likewise.
  states.lift(d1, D, 'kind_a');
  states.reinstate(d1, E);
  assert.deepEqual(view().map((r) => r.grant_id).sort(), [a.grant, reviewerB.grant, stewardD.grant, stewardE.grant, b.grant].sort());
});

test('V2 authority conditions read the view: holder, grant, the last steward of a kind and of a whole identity', () => {
  const d1 = world();
  const a = initialize(d1, 'kind_a', A);
  const b = initialize(d1, 'kind_b', A);
  const c = appoint(d1, a, C, 'steward');
  const holds = (sql, values) => get(d1, `SELECT ${sql.replace(/@(\w+)/g, (_, n) => `'${values[n]}'`)} AS ok`).ok;
  assert.equal(holds(authority.holdsRole('@r', 'steward', '@k'), { r: A, k: 'kind_a' }), 1);
  assert.equal(holds(authority.holdsRole('@r', 'reviewer', '@k'), { r: A, k: 'kind_a' }), 0);
  assert.equal(holds(authority.grantEffective('@g', 'steward'), { g: a.grant }), 1);
  assert.equal(holds(authority.stewardRemains('@k', '@r'), { k: 'kind_a', r: A }), 1); // C remains
  assert.equal(holds(authority.stewardRemains('@k', '@r'), { k: 'kind_b', r: A }), 0); // A is kind_b's only steward
  assert.equal(holds(authority.everyKindKeepsSteward('@r'), { r: A }), 0); // kind_b would lose its last
  assert.equal(holds(authority.everyKindKeepsSteward('@r'), { r: C }), 1);
  assert.equal(holds(authority.kindInitialized('@k'), { k: 'kind_b' }), 1);
  assert.equal(holds(authority.kindRegistered('@k'), { k: 'kind_z' }), 0);
  states.restrict(d1, C, 'kind_a');
  assert.equal(holds(authority.stewardRemains('@k', '@r'), { k: 'kind_a', r: A }), 0); // a restricted steward does not count
  assert.equal(holds(authority.grantEffective('@g', 'steward'), { g: c.grant }), 0);
  endGrant(d1, a.grant, A, 'role_renounce');
  assert.equal(holds(authority.grantEffective('@g', 'steward'), { g: a.grant }), 0);
  void b;
  for (const bad of ["'x'", '@a; DROP', 'a.b.c', '', 'kind', null]) assert.throws(() => authority.holdsRole(bad, 'steward', '@k'), TypeError);
  assert.throws(() => authority.grantEffective('@g', 'executor'), TypeError);
});

// R: the protected-change runner

const KIND_A = { scope: 'kind', kind: 'kind_a' };
const b64 = (s) => Buffer.from(s).toString('base64url');
const mac = (msg) => createHmac('sha256', Buffer.from(RS, 'hex')).update(msg).digest('base64url');
const token = (r, tv) => `plsr1.${b64(`${r}:${tv}`)}.${mac(`v1r:${r}:${tv}`)}`;
async function cred(r = A, tv = 1) {
  const c = await credential(new Request('https://relay.test/coord/x', { headers: { authorization: `Bearer ${token(r, tv)}` } }),
    { RESEARCH_TOKEN_SECRET: RS });
  assert.ok(!(c instanceof Response));
  return c;
}
// A non-idempotent synthetic change in kind_a: each application adds 1 to bumps row 1.
const BUMP = { sql: `UPDATE bumps SET n = n + 1 FROM ${CURRENT} AND bumps.id = 1`, rows: 1 };
const bump = (by, n, extra = {}) => ({ action: 'test_bump', by, nonce: n, params: { target: 1 }, effects: [BUMP], ...extra });
// The same change by the principals without a credential, through one of their own actions (coord-op.js).
const boot = (n, extra = {}) => bump(BOOTSTRAP, n, { action: 'bootstrap_issue', ...extra });
const enrol = (n, extra = {}) => bump(ENROLLMENT, n, { action: 'enroll', ...extra });
const losing = (d1) => ({ prepare: (s) => d1.prepare(s), batch: async (list) => { await d1.batch(list); throw new Error('lost'); } });
const unsent = (d1) => ({ prepare: (s) => d1.prepare(s), batch: async () => { throw new Error('unreachable'); } });
const events = (d1) => count(d1, 'coord_events');
// The events of the synthetic change alone: a fixture writes its own lifecycle events (coord-states.js).
const bumpEvents = (d1) => get(d1, "SELECT count(*) AS n FROM coord_events WHERE action = 'test_bump'").n;
// The lifecycle fields every event reports (migration 0004): none for the 008C actions and test_bump.
// The 0004 lifecycle fields and the 0005 project fields (008E.1a): null on every 008C event.
const NO_LIFECYCLE = Object.freeze({ restriction_id: null, suspension_id: null, gen: null, tv: null, voided: null,
  project_id: null, offer_id: null, membership_id: null, subject_id: null, version_id: null, digest: null,
  review_id: null, consent_id: null, decision_id: null, executor_id: null, effect_id: null, attempt_id: null, source_id: null,
    verification_id: null, publication_id: null });

test('R1 applied: one event with the request key and fingerprint, each effect exactly once, values from the event', async () => {
  const d1 = world();
  const n = nonce();
  const out = await protectedChange(d1, bump(actorCheck(await cred(), KIND_A), n));
  assert.equal(out.ok, true);
  assert.equal(out.outcome, 'applied');
  assert.ok(isId('e', out.event.id));
  assert.deepEqual({ ...out.event, id: null }, { id: null, at: T0, actor: A, subject: null, kind: 'kind_a', role: null, code_id: null,
    grant_id: null, ...NO_LIFECYCLE });
  assert.equal(bumps(d1), 1);
  const row = get(d1, 'SELECT * FROM coord_events');
  assert.equal(row.key, await requestKey(n));
  assert.equal(row.fingerprint, await requestFingerprint({ action: 'test_bump', principal: A, scope: 'kind:kind_a', params: { target: 1 } }));
  assert.equal(row.action, 'test_bump');
  assert.doesNotMatch(d1.dump(), new RegExp(n)); // the nonce itself is never stored
});

test('R2 the identical request again is answered from the committed event: no effect, no second event', async () => {
  const d1 = world();
  const n = nonce();
  const by = actorCheck(await cred(), KIND_A);
  const first = await protectedChange(d1, bump(by, n));
  d1.control.now = T0 + 999_999; // a replay has no window; the event answers
  const again = await protectedChange(d1, bump(actorCheck(await cred(), KIND_A), n));
  assert.deepEqual(again, { ok: true, outcome: 'replayed', event: first.event });
  assert.equal(bumps(d1), 1);
  assert.equal(events(d1), 1);
});

test('R3 a reused nonce with anything else changed is request_reused and changes nothing', async () => {
  const d1 = world();
  initialize(d1, 'kind_b', B);
  const n = nonce();
  await protectedChange(d1, bump(actorCheck(await cred(), KIND_A), n));
  const before = d1.dump();
  for (const spec of [bump(actorCheck(await cred(), KIND_A), n, { params: { target: 2 } }),
    bump(actorCheck(await cred(), KIND_A), n, { params: { target: '1' } }), // a string is not the integer
    bump(actorCheck(await cred(), KIND_A), n, { params: { target: 1, more: 'x' } }),
    bump(actorCheck(await cred(), KIND_A), n, { params: {} }),
    bump(actorCheck(await cred(), { scope: 'kind', kind: 'kind_b' }), n), // another scope
    bump(actorCheck(await cred(), { scope: 'identity' }), n),
    bump(actorCheck(await cred(B), KIND_A), n), // another actor
    boot(n, { scope: KIND_A }), // another principal (and its own action)
    enrol(n, { scope: KIND_A, event: { subject: '@new_rid' }, values: { new_rid: E } })]) {
    assert.deepEqual(await protectedChange(d1, spec), { ok: false, outcome: 'refused', error: 'request_reused' });
  }
  assert.equal(d1.dump(), before);
});

test('R4 every refusal changes nothing and writes no event; precedence: schema, kind, actor, request, then the operation', async () => {
  const cases = [
    ['coord_schema_mismatch', (d1) => d1.raw.exec('INSERT INTO coord_schema (version) VALUES (13)')],
    ['coord_schema_mismatch', (d1) => d1.raw.exec('DELETE FROM coord_schema WHERE version = 4')],
    ['coord_schema_mismatch', (d1) => d1.raw.exec('DELETE FROM coord_schema WHERE version = 3')],
    ['kind_unsupported', null, { scope: 'kind', kind: 'kind_z' }],
    ['unauthorized', (d1) => states.rotate(d1, A), KIND_A, 3],
    ['credential_outdated', (d1) => states.rotate(d1, A)],
    ['identity_revoked', (d1) => states.revoke(d1, A)],
    ['identity_suspended', (d1) => states.suspend(d1, A)],
    ['identity_restricted', (d1) => { states.initKind(d1, 'kind_a'); states.restrict(d1, A, 'kind_a'); }],
    ['test_refused', null, KIND_A, 1, [{ error: 'test_refused', sql: '@limit > 5' }]],
    ['test_first', null, KIND_A, 1, [{ error: 'test_first', sql: '0' }, { error: 'test_second', sql: '0' }]],
    ['coord_schema_mismatch', (d1) => { // the schema outranks every other failure
      states.revoke(d1, A);
      d1.raw.exec('INSERT INTO coord_schema (version) VALUES (13)');
    }, { scope: 'kind', kind: 'kind_z' }],
    ['kind_unsupported', (d1) => states.revoke(d1, A), { scope: 'kind', kind: 'kind_z' }],
    ['identity_suspended', null, KIND_A, 1, [{ error: 'test_refused', sql: '0' }], (d1) => states.suspend(d1, A)],
  ];
  for (const [error, before, scope = KIND_A, tv = 1, checks = [], late] of cases) {
    const d1 = world();
    if (before) before(d1);
    const by = actorCheck(await cred(A, tv), scope);
    // The state may also change after the credential was checked and before the batch: the guard sees it.
    const binding = late ? { prepare: (s) => d1.prepare(s), batch: async (l) => { late(d1); return d1.batch(l); } } : d1;
    const snapshot = late ? null : d1.dump();
    const out = await protectedChange(binding, bump(by, nonce(), { checks, values: checks.length ? { limit: 1 } : {} }));
    assert.deepEqual(out, { ok: false, outcome: 'refused', error }, error);
    if (snapshot) assert.equal(d1.dump(), snapshot, error);
    assert.equal(bumpEvents(d1), 0);
    assert.equal(bumps(d1), 0);
  }
});

test('R5 a replay needs current authentication and authority: a historical event grants nothing now', async () => {
  const replayAfter = async (change, checks = []) => {
    const d1 = world();
    const n = nonce();
    const values = checks.length ? { gate: 1 } : {};
    assert.equal((await protectedChange(d1, bump(actorCheck(await cred(), KIND_A), n, { checks, values }))).outcome, 'applied');
    change(d1);
    const out = await protectedChange(d1, bump(actorCheck(await cred(A, d1.control.tv ?? 1), KIND_A), n, { checks, values }));
    assert.equal(bumps(d1), 1);
    assert.equal(bumpEvents(d1), 1);
    return out;
  };
  const refusal = (error) => ({ ok: false, outcome: 'refused', error });
  assert.deepEqual(await replayAfter((d1) => states.suspend(d1, A)), refusal('identity_suspended'));
  assert.deepEqual(await replayAfter((d1) => { states.initKind(d1, 'kind_a'); states.restrict(d1, A, 'kind_a'); }),
    refusal('identity_restricted'));
  assert.deepEqual(await replayAfter((d1) => states.rotate(d1, A)), refusal('credential_outdated'));
  assert.deepEqual(await replayAfter((d1) => d1.raw.exec('INSERT INTO coord_schema (version) VALUES (13)')), refusal('coord_schema_mismatch'));
  // An authority check marked for replays is required again; a state check is not (the change consumed its state).
  const authorityGone = [{ error: 'test_not_allowed', sql: "EXISTS (SELECT 1 FROM bumps WHERE id = 3 AND n = 0)", replay: true }];
  assert.deepEqual(await replayAfter((d1) => d1.raw.exec('UPDATE bumps SET n = 5 WHERE id = 3'), authorityGone), refusal('test_not_allowed'));
  const stateGone = [{ error: 'test_spent', sql: 'EXISTS (SELECT 1 FROM bumps WHERE id = 3 AND n = 0)' }];
  assert.equal((await replayAfter((d1) => d1.raw.exec('UPDATE bumps SET n = 5 WHERE id = 3'), stateGone)).outcome, 'replayed');
  // After a rotation, the replay authenticates with the current credential and is answered.
  assert.equal((await replayAfter((d1) => {
    states.rotate(d1, A);
    d1.control.tv = 2;
  })).outcome, 'replayed');
});

test('R6 lost responses: the identical request reconciles without applying twice; only a new nonce applies again', async () => {
  const d1 = world();
  const by = actorCheck(await cred(), KIND_A);
  // Committed, then the response was lost.
  const n1 = nonce();
  assert.deepEqual(await protectedChange(losing(d1), bump(by, n1)), { ok: false, outcome: 'unknown' });
  assert.equal(bumps(d1), 1);
  assert.equal((await protectedChange(d1, bump(by, n1))).outcome, 'replayed');
  assert.equal((await protectedChange(losing(d1), bump(by, n1))).outcome, 'unknown'); // lost again: still once
  assert.equal((await protectedChange(d1, bump(by, n1))).outcome, 'replayed');
  assert.equal(bumps(d1), 1);
  // Never sent: the identical request applies, once.
  const n2 = nonce();
  assert.deepEqual(await protectedChange(unsent(d1), bump(by, n2)), { ok: false, outcome: 'unknown' });
  assert.equal(bumps(d1), 1);
  assert.equal((await protectedChange(d1, bump(by, n2))).outcome, 'applied');
  assert.equal((await protectedChange(d1, bump(by, n2))).outcome, 'replayed');
  assert.equal(bumps(d1), 2);
  // The effect is genuinely not idempotent: a new nonce is a new change. Clients keep the nonce of an unresolved one.
  assert.equal((await protectedChange(d1, bump(by, nonce()))).outcome, 'applied');
  assert.equal(bumps(d1), 3);
  assert.equal(events(d1), 3);
  // An unavailable store is unknown too, and changes nothing.
  d1.control.down = true;
  assert.deepEqual(await protectedChange(d1, bump(by, nonce())), { ok: false, outcome: 'unknown' });
});

test('R7 effect counts are enforced before commit: zero rows or too many abort the batch, which rolls back whole', async () => {
  const by = actorCheck(await cred(), KIND_A);
  const run = async (effects) => {
    const d1 = world();
    const before = d1.dump();
    const out = await protectedChange(d1, bump(by, nonce(), { effects }));
    return { d1, out, same: d1.dump() === before };
  };
  for (const effects of [
    [{ sql: `UPDATE bumps SET n = n + 1 FROM ${CURRENT} AND bumps.id = 99`, rows: 1 }], // matches nothing
    [{ sql: `UPDATE bumps SET n = n + 1 FROM ${CURRENT} AND bumps.id IN (1, 2)`, rows: 1 }], // matches two
    [BUMP, { sql: `UPDATE bumps SET n = n + 1 FROM ${CURRENT} AND bumps.id > 0`, rows: 2 }], // three, two declared
    [BUMP, BUMP, { sql: `UPDATE bumps SET n = n + 1 FROM ${CURRENT} AND bumps.id = 99`, rows: 1 }], // the last one fails
    [{ ...BUMP, rows: 'NULL' }], // an unknown count is not a match
  ]) {
    const { d1, out, same } = await run(effects);
    assert.deepEqual(out, { ok: false, outcome: 'unknown' }); // the store reports the abort as a failed call
    assert.ok(same, 'nothing committed: no event, no effect');
    assert.equal(events(d1), 0);
  }
  const ok = await run([{ sql: `UPDATE bumps SET n = n + 1 FROM ${CURRENT} AND bumps.id IN (1, 2)`, rows: 2 }]);
  assert.equal(ok.out.outcome, 'applied');
  // A count given as SQL, evaluated after the effect inside the same transaction: here, the rows it marked.
  const marked = await run([{ sql: `UPDATE things SET closed_by = ev.id FROM ${CURRENT} AND things.owner = ev.actor`,
    rows: 'SELECT count(*) FROM things WHERE closed_by = (SELECT id FROM coord_events WHERE key = @key AND attempt = @attempt)' }]);
  assert.equal(marked.out.outcome, 'applied');
  assert.equal(get(marked.d1, 'SELECT count(*) AS n FROM things WHERE closed_by IS NOT NULL').n, 3);
});

test('R8 an effect that reads the event by its key alone is aborted on replay: an old event authorizes nothing', async () => {
  const d1 = world();
  const by = actorCheck(await cred(), KIND_A);
  const n = nonce();
  // Passes the runner's textual check (it contains CURRENT) but also matches any event with this key.
  const leaky = { sql: `UPDATE bumps SET n = n + 1 WHERE id = 1 AND EXISTS (SELECT 1 FROM ${CURRENT} OR ev.key = @key)`, rows: 1 };
  assert.equal((await protectedChange(d1, bump(by, n, { effects: [leaky] }))).outcome, 'applied');
  assert.equal(bumps(d1), 1);
  const before = d1.dump();
  assert.deepEqual(await protectedChange(d1, bump(by, n, { effects: [leaky] })), { ok: false, outcome: 'unknown' });
  assert.equal(d1.dump(), before);
  // The runner refuses, before sending, an effect that does not read CURRENT, that writes an event or assertion, or
  // that is not an INSERT, UPDATE or DELETE. After a SELECT, changes() still holds an earlier statement's count (the
  // guard's 1 for a first effect), so a SELECT declared as one row would pass its assertion having changed nothing.
  for (const sql of ['UPDATE bumps SET n = n + 1 WHERE EXISTS (SELECT 1 FROM coord_events WHERE key = @key AND attempt = @attempt)',
    `INSERT INTO coord_events (id) SELECT id FROM ${CURRENT}`, `INSERT OR IGNORE INTO coord_events (id) SELECT id FROM ${CURRENT}`,
    `INSERT INTO coord_assert (ok) SELECT 1 FROM ${CURRENT}`, `UPDATE coord_events SET at = 0 FROM ${CURRENT}`,
    `SELECT 1 FROM ${CURRENT}`, ` select ev.id FROM ${CURRENT}`, `WITH x AS (SELECT 1) SELECT 1 FROM ${CURRENT}`]) {
    d1.control.calls = 0;
    await assert.rejects(protectedChange(d1, bump(by, nonce(), { effects: [{ sql, rows: 1 }] })), TypeError, sql);
    assert.equal(d1.control.calls, 0);
  }
});

test('R9 a committed inconsistency is reported as such: never as a refusal, never as an unknown, retryable outcome', async () => {
  const by = actorCheck(await cred(), KIND_A);
  // The store committed, then answered something unreadable.
  const d1 = world();
  const garbled = { prepare: (s) => d1.prepare(s), batch: async (l) => (await d1.batch(l)).map(() => ({ results: 'x' })) };
  assert.deepEqual(await protectedChange(garbled, bump(by, nonce())), { ok: false, outcome: 'inconsistent', violation: 'bad_result' });
  assert.equal(bumps(d1), 1);
  // A check that reads coord_events without leaving out this attempt's own event: the guard applied, the diagnosis
  // disagrees. The change committed, and the runner says so.
  const d2 = world();
  const reads = [{ error: 'test_count', sql: '(SELECT count(*) FROM coord_events) = 0' }];
  assert.deepEqual(await protectedChange(d2, bump(by, nonce(), { checks: reads })),
    { ok: false, outcome: 'inconsistent', violation: 'bad_diagnosis' });
  assert.equal(bumps(d2), 1);
  assert.equal(events(d2), 1);
});

test('R10 the clock: read once inside the guard, stored on the event, reused by the diagnosis; expiry is exact', async () => {
  const by = actorCheck(await cred(), KIND_A);
  const expiring = (n) => bump(by, n, { checks: [{ error: 'test_expired', sql: '@expires > clock.now' }], values: { expires: T0 + 10 } });
  const d1 = world();
  d1.control.now = T0 + 10;
  assert.deepEqual(await protectedChange(d1, expiring(nonce())), { ok: false, outcome: 'refused', error: 'test_expired' });
  d1.control.now = T0 + 9;
  // The clock moves on between the batch's statements: the diagnosis uses the guard's reading, so it agrees.
  d1.control.between = () => { d1.control.now += 1; };
  const out = await protectedChange(d1, expiring(nonce()));
  assert.equal(out.outcome, 'applied');
  assert.equal(out.event.at, T0 + 9);
  assert.equal(get(d1, 'SELECT at FROM coord_events').at, T0 + 9);
  // A refusing guard stores no clock, so a lower-bound time check can flip before the diagnosis reads it. The runner
  // reports that disagreement rather than invent a reason; operations check upper bounds (expiry) only.
  const d2 = world();
  d2.control.between = () => { d2.control.now += 1; };
  const before = d2.dump();
  const early = bump(by, nonce(), { checks: [{ error: 'test_early', sql: 'clock.now > @start' }], values: { start: T0 } });
  assert.deepEqual(await protectedChange(d2, early), { ok: false, outcome: 'inconsistent', violation: 'bad_diagnosis' });
  assert.equal(d2.dump(), before);
});

test('R11 principals: the bootstrap secret and an enrollment act with an explicit scope; a credential carries its own', async () => {
  const d1 = world();
  const op = await protectedChange(d1, boot(nonce(), { scope: KIND_A }));
  assert.equal(op.outcome, 'applied');
  assert.equal(op.event.actor, 'bootstrap');
  const enrolled = await protectedChange(d1, enrol(nonce(), { scope: KIND_A, event: { subject: '@new_rid' },
    values: { new_rid: E } }));
  assert.equal(enrolled.event.actor, E);
  assert.equal(enrolled.event.subject, E);
  assert.equal(enrolled.event.kind, 'kind_a');
  // An identity-scoped change records the kind its operation names, if any; a kind-scoped one only its scope's.
  const named = await protectedChange(d1, boot(nonce(), { action: 'bootstrap_cancel', scope: { scope: 'identity' },
    event: { kind: "'kind_b'" } }));
  assert.equal(named.event.kind, 'kind_b');
  assert.deepEqual(await protectedChange(d1, boot(nonce(), { scope: { scope: 'kind', kind: 'kind_z' } })),
    { ok: false, outcome: 'refused', error: 'kind_unsupported' });
  assert.equal(bumps(d1), 3);
  const by = actorCheck(await cred(), KIND_A);
  const bad = [
    bump(by, nonce(), { event: { kind: "'kind_b'" } }), boot(nonce(), { scope: KIND_A, event: { kind: "'kind_a'" } }),
    bump(by, nonce(), { scope: KIND_A }), boot(nonce()), boot(nonce(), { scope: { scope: 'kind' } }),
    enrol(nonce(), { scope: KIND_A }), bump({ ...by }, nonce()),
    bump(Object.freeze({ principal: 'bootstrap' }), nonce(), { action: 'bootstrap_issue', scope: KIND_A }),
    bump(by, 'A'.repeat(32)), bump(by, nonce().slice(1)), bump(by, nonce(), { values: { key: 'x' } }),
    bump(by, nonce(), { values: { actor_rid: B } }), bump(by, nonce(), { values: { scope_kind: 'kind_b' } }),
    bump(by, nonce(), { from: ['JOIN bumps AS b ON b.id = 1'] }), bump(by, nonce(), { event: { owner: "'x'" } }),
    bump(by, nonce(), { checks: [{ error: 'Bad Error', sql: '1' }] }), bump(by, nonce(), { checks: [{ error: 'x', sql: '1', replay: 'yes' }] }),
    bump(by, nonce(), { effects: [] }), bump(by, nonce(), { effects: [{ ...BUMP, rows: -1 }] }),
    bump(by, nonce(), { effects: [{ ...BUMP, rows: 1.5 }] }),
    bump(by, nonce(), { action: 'Bad' }), bump(by, nonce(), { params: { code: 'plsc1-e-' + '0'.repeat(32) } }),
    bump(by, nonce(), { effects: Array(8).fill(BUMP) }),
  ];
  for (const spec of bad) {
    d1.control.calls = 0;
    await assert.rejects(protectedChange(d1, spec), TypeError);
    assert.equal(d1.control.calls, 0);
  }
  // An unregistered action is refused by the database: the guard's insert fails and nothing commits.
  assert.deepEqual(await protectedChange(d1, bump(by, nonce(), { action: 'test_unknown' })), { ok: false, outcome: 'unknown' });
  assert.equal(bumps(d1), 3);
});

test('R12 post-conditions and 008D-shaped changes fit: a whole-identity last-steward guard and a variable-count effect', async () => {
  const d1 = world();
  const a = initialize(d1, 'kind_a', A);
  appoint(d1, a, B, 'steward');
  initialize(d1, 'kind_b', C);
  // An identity closes every 'thing' it owns (a stand-in for its outstanding codes, as a permanent self-revocation
  // would) only if no kind loses its last steward.
  const invalidate = async (target, n) => ({ action: 'test_bump', by: actorCheck(await cred(target), { scope: 'identity' }),
    nonce: n, params: { target }, values: { target }, event: { subject: '@target' },
    checks: [{ error: 'last_steward', sql: authority.everyKindKeepsSteward('@target') }],
    effects: [{ sql: `UPDATE things SET closed_by = ev.id FROM ${CURRENT} AND things.owner = ev.subject AND things.closed_by IS NULL`,
      rows: 'SELECT count(*) FROM things WHERE closed_by = (SELECT id FROM coord_events WHERE key = @key AND attempt = @attempt)' }],
    post: ['NOT EXISTS (SELECT 1 FROM things WHERE owner = @target AND closed_by IS NULL)'] });
  assert.deepEqual(await protectedChange(d1, await invalidate(C, nonce())), { ok: false, outcome: 'refused', error: 'last_steward' });
  assert.equal((await protectedChange(d1, await invalidate(A, nonce()))).outcome, 'applied');
  assert.equal(get(d1, 'SELECT count(*) AS n FROM things WHERE closed_by IS NOT NULL').n, 3);
  // A failing post-condition aborts the whole change.
  const before = d1.dump();
  for (const post of ['NOT EXISTS (SELECT 1 FROM things)', 'NULL']) { // an unknown result fails too
    assert.deepEqual(await protectedChange(d1, { ...(await invalidate(B, nonce())), post: [post] }), { ok: false, outcome: 'unknown' });
    assert.equal(d1.dump(), before);
  }
  // The budget: seven effects with their assertions are sixteen statements, the batch limit.
  const seven = await protectedChange(d1, boot(nonce(), { scope: KIND_A, effects: Array(7).fill(BUMP) }));
  assert.equal(seven.outcome, 'applied');
  assert.equal(bumps(d1), 7);
});

test('R13 each principal runs only its own actions, so no change without a credential acts as the identity it names', async () => {
  const d1 = world();
  // Every registered action against every principal: the bootstrap secret runs bootstrap_issue and bootstrap_cancel
  // only, an enrollment runs enroll only, the operator's secret suspend and reinstate only (0004), and a credential
  // anything but those five. A refusal sends nothing. A lifecycle action (0004), a project action (0005, 0006) or a
  // scientific action (0007, 0008) that the runner lets a principal send is still refused by the database's shape rule
  // when its event lacks that action's fields, as this synthetic change does: the batch aborts, so it reads as unknown,
  // and nothing is written.
  const actions = d1.raw.prepare('SELECT action FROM coord_actions ORDER BY action').all().map((r) => r.action);
  assert.equal(actions.length, 49); // the nine of 0003, the six of 0004, the six of 0005, the five of 0006, the two of 0007,
  // the six of 0008, the seven of 0009, the three of 0010, the three of 0011, the one of 0012 and test_bump
  const lifecycle = ['reinstate', 'restrict', 'revoke_self', 'rotate', 'suspend', 'unrestrict'];
  const project = ['project_create', 'member_offer', 'offer_cancel', 'member_join', 'member_leave', 'member_remove',
    'project_code_issue', 'project_code_cancel', 'project_role_grant', 'project_role_revoke', 'project_role_renounce'];
  const science = ['subject_create', 'version_create', 'review', 'review_supersede', 'review_withdraw', 'consent_grant',
    'consent_withdraw', 'decide'];
  // 0009 (008F.1): the steward's execution actions are shaped too; the executor's own three are reserved to an executor
  // credential, whose principal executor-auth.test.js (EA9) runs against every action.
  // 0012 (009B): the steward's removal reissue likewise.
  const execution = ['executor_create', 'executor_revoke', 'effect_cancel', 'effect_requeue', 'removal_reissue'];
  // 0010 (008F.3): the source scope actions and the verification request are shaped too.
  const artifacts = ['artifact_source_assign', 'artifact_source_end', 'artifact_verify'];
  // 0011 (008F.4): the publication actions and the projection refresh are shaped too.
  const publication = ['publication_request', 'publication_withdraw', 'projection_refresh'];
  const shaped = [...lifecycle, ...project, ...science, ...execution, ...artifacts, ...publication];
  const own = { bootstrap: ['bootstrap_cancel', 'bootstrap_issue'], enrollment: ['enroll'], operator: ['reinstate', 'suspend'],
    executor: ['effect_claim', 'effect_observe', 'effect_report'] };
  const reserved = [...own.bootstrap, ...own.enrollment, ...own.operator, ...own.executor];
  for (const action of actions) {
    for (const [principal, spec, allowed] of [
      ['bootstrap', bump(BOOTSTRAP, nonce(), { action, scope: KIND_A }), own.bootstrap.includes(action)],
      ['enrollment', bump(ENROLLMENT, nonce(), { action, scope: KIND_A, event: { subject: '@new_rid' }, values: { new_rid: newId('r') } }),
        own.enrollment.includes(action)],
      ['operator', bump(OPERATOR, nonce(), { action, scope: { scope: 'identity' } }), own.operator.includes(action)],
      ['credential', bump(actorCheck(await cred(), KIND_A), nonce(), { action }), !reserved.includes(action)]]) {
      d1.control.calls = 0;
      if (allowed) {
        const before = shaped.includes(action) ? d1.dump() : null;
        const out = await protectedChange(d1, spec);
        assert.equal(out.outcome, shaped.includes(action) ? 'unknown' : 'applied', `${principal} ${action}`);
        if (before) assert.equal(d1.dump(), before, `${principal} ${action}`);
      } else {
        await assert.rejects(protectedChange(d1, spec), TypeError, `${principal} ${action}`);
        assert.equal(d1.control.calls, 0, `${principal} ${action}`);
      }
    }
  }
  // Whole changes the database rules alone would accept, because they read the event's actor as authenticated.
  const w = world();
  const a = initialize(w, 'kind_a', A);
  const bound = code(w, { kind: 'kind_b', type: 'bootstrap', bound: B, role: 'steward' });
  const redeem = { action: 'bootstrap_redeem', nonce: nonce(), values: { r: B, c: bound, g: fresh('g') },
    event: { subject: '@r', role: "'steward'", code_id: '@c', grant_id: '@g' },
    effects: [
      { sql: `INSERT INTO coord_kind_init (kind, rid, code_id, event_id, at) SELECT ev.kind, ev.subject, ev.code_id, ev.id, ev.at FROM ${CURRENT}`, rows: 1 },
      { sql: 'INSERT INTO coord_roles (id, rid, role, kind, code_id, granted_at, grant_event) '
        + `SELECT ev.grant_id, ev.subject, ev.role, ev.kind, ev.code_id, ev.at, ev.id FROM ${CURRENT}`, rows: 1 },
      { sql: `UPDATE coord_codes SET state = 'redeemed', closed_at = ev.at, close_event = ev.id FROM ${CURRENT} AND coord_codes.id = ev.code_id`, rows: 1 }] };
  const end = (action) => ({ action, nonce: nonce(), values: { r: A, g: a.grant },
    event: { subject: '@r', role: "'steward'", grant_id: '@g' },
    effects: [{ sql: `UPDATE coord_roles SET ended_at = ev.at, end_event = ev.id FROM ${CURRENT} AND coord_roles.id = ev.grant_id`, rows: 1 }] });
  const KIND_B = { scope: 'kind', kind: 'kind_b' };
  const before = w.dump();
  for (const spec of [
    { ...redeem, by: ENROLLMENT, scope: KIND_B }, // B's bootstrap code, redeemed without B's credential (D2)
    { ...end('role_renounce'), by: ENROLLMENT, scope: KIND_A }, // A's grant, renounced as A without A's credential
    { ...end('role_revoke'), by: BOOTSTRAP, scope: KIND_A }, // the bootstrap secret acting as a steward
    { ...end('role_revoke'), by: OPERATOR, scope: { scope: 'identity' } }, // the operator's secret acting as a steward
    { ...redeem, by: OPERATOR, scope: { scope: 'identity' } }]) { // or redeeming a bootstrap code
    w.control.calls = 0;
    await assert.rejects(protectedChange(w, spec), TypeError, spec.action);
    assert.equal(w.control.calls, 0);
  }
  assert.equal(w.dump(), before);
  // With B's own credential, the same redemption is a mode B bootstrap, and applies.
  const applied = await protectedChange(w, { ...redeem, by: actorCheck(await cred(B), KIND_B) });
  assert.equal(applied.outcome, 'applied');
  assert.deepEqual({ ...get(w, "SELECT rid, code_id FROM coord_kind_init WHERE kind = 'kind_b'") }, { rid: B, code_id: bound });
});

// U: ids, codes, nonces, fingerprints, secrets

const framed = (domain, fields) => Buffer.concat([Buffer.from(domain), Buffer.from([0]), ...fields.flatMap((f) => {
  const b = Buffer.from(f, 'utf8');
  const len = Buffer.alloc(4);
  len.writeUInt32BE(b.length);
  return [len, b];
})]);
const shaBytes = (b) => createHash('sha256').update(b).digest('hex');

test('U1 ids: a prefix, _ and 32 lowercase hex digits from 16 random bytes; the same size as research ids', () => {
  assert.equal(ID_BYTES, RID_BYTES);
  for (const p of ['r', 'e', 'g', 'c', 'x', 's']) { // x_ restriction and s_ suspension: 0004
    const ids = new Set(Array.from({ length: 500 }, () => newId(p)));
    assert.equal(ids.size, 500);
    for (const id of ids) assert.match(id, new RegExp(`^${p}_[0-9a-f]{32}$`));
    assert.ok(isId(p, [...ids][0]));
  }
  for (const p of ['q', 'R', 'X', '', 'rr', undefined]) assert.throws(() => newId(p), TypeError);
  for (const bad of [`e_${'0'.repeat(31)}`, `e_${'0'.repeat(33)}`, `E_${'0'.repeat(32)}`, `e_${'A'.repeat(32)}`, ` e_${'0'.repeat(32)}`, null]) {
    assert.equal(isId('e', bad), false);
  }
  assert.equal(isId('g', newId('e')), false);
});

test('U2 codes: plsc1-{e,r,b}-<32 hex>, parsed strictly; the stored digest is a domain-separated SHA-256 of the text', async () => {
  for (const [type, letter] of [['enrollment', 'e'], ['role', 'r'], ['bootstrap', 'b']]) {
    const { text, digest } = await newCode(type);
    assert.match(text, new RegExp(`^plsc1-${letter}-[0-9a-f]{32}$`));
    assert.equal(parseCode(text), type);
    assert.equal(digest, shaBytes(framed('coord/v1/code', [text])));
    assert.equal(await codeDigest(text), digest);
    assert.notEqual(digest, sha(text)); // domain-separated, not the bare hash
  }
  const secret = '0123456789abcdef'.repeat(2);
  assert.notEqual(await codeDigest(`plsc1-e-${secret}`), await codeDigest(`plsc1-r-${secret}`)); // the type is bound
  for (const bad of [`plsc1-x-${secret}`, `plsc1-E-${secret}`, `plsc1-e-${secret.toUpperCase()}`, `plsc1-e-${secret}0`,
    `plsc1-e-${secret.slice(1)}`, ` plsc1-e-${secret}`, `plsc1-e-${secret}\n`, `plsc2-e-${secret}`, `plsc1_e_${secret}`, 42, null]) {
    assert.equal(parseCode(bad), null);
    assert.equal(await codeDigest(bad), null);
  }
  assert.equal(new Set(await Promise.all(Array.from({ length: 200 }, async () => (await newCode('role')).text))).size, 200);
  await assert.rejects(newCode('member'), TypeError);
});

test('U3 nonces: 32 lowercase hex digits; the request key and recovery commitment are separate digests of one nonce', async () => {
  const n = nonce();
  assert.equal(parseNonce(n), n);
  for (const bad of [n.toUpperCase(), n.slice(1), `${n}0`, ` ${n}`, `0x${n.slice(2)}`, 'g'.repeat(32), 42, null]) {
    assert.equal(parseNonce(bad), null);
    assert.throws(() => requestKey(bad), TypeError);
    assert.throws(() => recoveryCommitment(bad), TypeError);
  }
  assert.equal(await requestKey(n), shaBytes(framed('coord/v1/request-key', [n])));
  assert.equal(await recoveryCommitment(n), shaBytes(framed('coord/v1/recovery-commitment', [n])));
  assert.notEqual(await requestKey(n), await recoveryCommitment(n));
  assert.notEqual(await requestKey(n), sha(n));
});

test('U4 fingerprints: versioned and domain-separated; any change of action, principal, scope or parameter changes it', async () => {
  const base = { action: 'test_bump', principal: A, scope: 'kind:kind_a', params: { b: 'x', a: 1 } };
  const fp = await requestFingerprint(base);
  assert.equal(fp, shaBytes(framed('coord/v1/request-fingerprint', ['test_bump', A, 'kind:kind_a', 'a', 'i1', 'b', 'sx'])));
  assert.equal(await requestFingerprint({ ...base, params: { a: 1, b: 'x' } }), fp); // key order does not matter
  const variants = [{ action: 'test_bumps' }, { principal: B }, { principal: 'bootstrap' }, { principal: 'enrollment' },
    { principal: 'operator' },
    { scope: 'kind:kind_b' }, { scope: 'identity' }, { params: { b: 'x', a: 2 } }, { params: { b: 'x', a: '1' } },
    { params: { b: 'x' } }, { params: { b: 'x', a: 1, c: '' } }, { params: { b: 'xa', a: 1 } }];
  const all = await Promise.all(variants.map((v) => requestFingerprint({ ...base, ...v })));
  assert.equal(new Set([fp, ...all]).size, variants.length + 1);
  // Length prefixes keep field boundaries: moving a character between a name and its value changes the digest.
  assert.notEqual(await requestFingerprint({ ...base, params: { ab: 'c' } }), await requestFingerprint({ ...base, params: { a: 'bc' } }));
  for (const bad of [{ action: '' }, { action: 'Test' }, { principal: 'r_x' }, { principal: 'Operator' }, { principal: 'admin' },
    { scope: 'kind:' },
    { scope: 'kind:Kind' }, { scope: 'project:p' }, { params: null }, { params: [] }, { params: { B: 1 } }, { params: { a: 1.5 } },
    { params: { a: null } }, { params: { a: true } }, { params: { a: 'x'.repeat(1025) } }, { params: { a: '\uD800' } },
    { params: { a: `plsc1-r-${'0'.repeat(32)}` } }, { params: Object.create({ a: 1 }) }, { params: { [Symbol('s')]: 1 } }]) {
    assert.throws(() => requestFingerprint({ ...base, ...bad }), TypeError, JSON.stringify(bad));
  }
  // A handle may be 32 hex digits: it is a parameter like any other.
  await requestFingerprint({ ...base, params: { handle: 'abcdef0123456789abcdef0123456789' } });
});

test('U5 COORD secrets: the bootstrap and research secrets are each well formed and share no material with each other or WIRE', async () => {
  const other = sha('synthetic bootstrap secret, tests only');
  const bytes = Buffer.from(RS, 'hex');
  assert.deepEqual([...COORD_SECRETS], ['RESEARCH_TOKEN_SECRET', 'COORD_BOOTSTRAP_SECRET', 'COORD_OPERATOR_SECRET',
    'COORD_EXECUTOR_SECRET']); // IR11, EA2
  const both = { RESEARCH_TOKEN_SECRET: RS, COORD_BOOTSTRAP_SECRET: other };
  assert.deepEqual(Buffer.from(await coordKey(both, 'COORD_BOOTSTRAP_SECRET')).toString('hex'), other);
  assert.deepEqual(Buffer.from(await coordKey(both, 'RESEARCH_TOKEN_SECRET')).toString('hex'), RS);
  // The bootstrap secret alone is enough for it; a malformed one is null.
  assert.ok(await coordKey({ COORD_BOOTSTRAP_SECRET: other }, 'COORD_BOOTSTRAP_SECRET'));
  for (const bad of [undefined, '', RS.toUpperCase(), RS.slice(0, 62), `${RS}\n`, 42]) {
    assert.equal(await coordKey({ COORD_BOOTSTRAP_SECRET: bad }, 'COORD_BOOTSTRAP_SECRET'), null);
  }
  // Shared material in any reading refuses both, whichever is asked for.
  for (const shared of [RS, RS.toUpperCase(), bytes.toString('base64'), bytes.toString('base64url'), RS + '00'.repeat(8)]) {
    const env = { RESEARCH_TOKEN_SECRET: RS, COORD_BOOTSTRAP_SECRET: shared };
    if (/^[0-9a-f]+$/.test(shared)) assert.equal(await coordKey(env, 'COORD_BOOTSTRAP_SECRET'), null, shared);
    assert.equal(await coordKey(env, 'RESEARCH_TOKEN_SECRET'), null, shared);
  }
  for (const wire of ['TOKEN_HMAC_SECRET', 'ADMIN_KEY', 'INTAKE_KEY', 'MOTHERSHIP_SENDER_KEY', 'TURNSTILE_SECRET_KEY']) {
    assert.equal(await coordKey({ COORD_BOOTSTRAP_SECRET: other, [wire]: other }, 'COORD_BOOTSTRAP_SECRET'), null, wire);
    assert.equal(await coordKey({ COORD_BOOTSTRAP_SECRET: other, [wire]: Buffer.from(other, 'hex').toString('base64') },
      'COORD_BOOTSTRAP_SECRET'), null, wire);
  }
  for (const name of ['TOKEN_HMAC_SECRET', 'ADMIN_KEY', 'coord_bootstrap_secret', undefined]) {
    await assert.rejects(coordKey(both, name), TypeError);
  }
});

test('U6 digest framing vectors (COORD §10.1), fixed for clients: computed independently, never regenerated', async () => {
  const n = '000102030405060708090a0b0c0d0e0f';
  assert.equal(await requestKey(n), '70ef13059ae252c5456ee633e74851262ff772b48e36b62978f537282a6efe72');
  assert.equal(await recoveryCommitment(n), '25010263a1bcada21a8d4d282bca429f29e92308135cb83ee314acee7533ff1c');
  assert.equal(await codeDigest(`plsc1-e-${n}`), 'b5cf3b185d5bb835f64e2bb5c805b1230ecdfd1d0829f8ce31be7e84bd1263af');
  // A negative integer, an empty string and a value of seven UTF-8 bytes in five UTF-16 units; names in any order.
  const fp = { action: 'code_issue', principal: 'r_00112233445566778899aabbccddeeff', scope: 'kind:kind_a',
    params: { c: 'é😀', b: '', a: -12 } };
  assert.equal(await requestFingerprint(fp), 'c64795d669606447470903b9aae8e8183fae4209d86be78a616f4b3ba805d7da');
  assert.equal(framed('coord/v1/request-fingerprint', ['code_issue', fp.principal, 'kind:kind_a', 'a', 'i-12', 'b', 's', 'c', 'sé😀'])
    .toString('hex'), '636f6f72642f76312f726571756573742d66696e6765727072696e74000000000a636f64655f697373756500000022725f30303131'
    + '323233333434353536363737383839396161626263636464656566660000000b6b696e643a6b696e645f61000000016100000004692d3132'
    + '0000000162000000017300000001630000000773c3a9f09f9880');
  // An integer is written in its one decimal form: -0 is 0.
  assert.equal(await requestFingerprint({ ...fp, params: { a: -0 } }), await requestFingerprint({ ...fp, params: { a: 0 } }));
});

// L: limits

test('L1 a bound string is at most 1,024 UTF-8 bytes: exact boundaries in one-, two- and four-byte characters', async () => {
  const d1 = world();
  const db = store(d1);
  for (const v of ['x'.repeat(1024), 'é'.repeat(512), '😀'.repeat(256), 'x'.repeat(1020) + '😀', '']) {
    assert.deepEqual(await db.all(stmt('SELECT length(@v) AS n', { v })), [{ n: [...v].length }]);
  }
  for (const v of ['x'.repeat(1025), 'é'.repeat(512) + 'x', 'é'.repeat(513), '😀'.repeat(257), 'x'.repeat(1021) + '😀']) {
    assert.throws(() => stmt('SELECT @v', { v }), (e) => e instanceof StoreError && e.code === 'bad_statement');
  }
  // Only bound values: SQL text and numbers have their own limits.
  stmt(`SELECT '${'x'.repeat(5000)}', @n`, { n: Number.MAX_SAFE_INTEGER });
});

test('L2 a batch holds at most 16 statements, refused before any database call, for batch() and guarded() alike', async () => {
  const d1 = world();
  const db = store(d1);
  const list = (k) => Array.from({ length: k }, (_, i) => stmt('SELECT @i AS i', { i }));
  assert.equal((await db.batch(list(16))).length, 16);
  d1.control.calls = 0;
  await assert.rejects(db.batch(list(17)), (e) => e instanceof StoreError && e.code === 'bad_statement');
  const guarded = (k) => db.guarded('k', (attempt) => [
    stmt('INSERT INTO bumps (n) SELECT 0 WHERE @key IS NOT NULL AND @attempt IS NOT NULL', { key: 'k', attempt }),
    ...Array.from({ length: k - 1 }, () => stmt('SELECT @key, @attempt', { key: 'k', attempt }))]);
  await assert.rejects(guarded(17), (e) => e instanceof StoreError && e.code === 'bad_statement');
  assert.equal(d1.control.calls, 0);
  assert.equal((await guarded(16)).applied, true);
});

// Z: sources

test('Z1 the new modules: their imports, no logging or network, off every route, and only unixepoch() with no argument', () => {
  const dir = new URL('../public/_worker.js/', import.meta.url);
  const source = (f) => readFileSync(new URL(f, dir), 'utf8');
  const imports = (f) => [...source(f).matchAll(/from\s+['"]\.\/([\w.-]+)['"]/g)].map((m) => m[1]).sort();
  assert.deepEqual(imports('coord-ids.js'), []);
  assert.deepEqual(imports('coord-codes.js'), ['sign.js']);
  assert.deepEqual(imports('coord-keys.js'), ['sign.js']);
  assert.deepEqual(imports('coord-authority.js'), []);
  assert.deepEqual(imports('coord-op.js'), ['coord-authority.js', 'coord-codes.js', 'coord-ids.js', 'coord-store.js', 'coord.js',
    'executor-auth.js', 'research-auth.js']); // coord-authority.js: the restriction definition (0004); executor-auth.js: 008F.1
  assert.deepEqual(imports('coord-voids.js'), ['coord-op.js']); // 008D.1
  const NEW = ['coord-ids.js', 'coord-codes.js', 'coord-keys.js', 'coord-authority.js', 'coord-op.js', 'coord-voids.js'];
  for (const f of NEW) assert.doesNotMatch(source(f), /console\.|\bfetch\(|RELAY_KV|headers\.get|bearer|Date\.now/, f);
  const reached = new Set();
  for (const todo = ['index.js']; todo.length;) {
    const f = todo.pop();
    if (reached.has(f)) continue;
    reached.add(f);
    for (const m of source(f).matchAll(/\bfrom\s+['"]\.\/([\w.-]+\.js)['"]/g)) todo.push(m[1]);
  }
  assert.ok(reached.has('relay.js'));
  for (const f of NEW) assert.ok(!reached.has(f), f);
  // The service clock is SQLite's unixepoch() with no argument, read inside the transaction; no other time function.
  const sql = [...NEW.map(source), ...['0003_enrollment_roles.sql', '0004_identity_lifecycle.sql']
    .map((f) => readFileSync(new URL(f, MIGRATIONS), 'utf8'))].join('\n');
  assert.doesNotMatch(sql, /unixepoch\(\s*[^)\s]|\b(datetime|julianday|strftime|date|time)\(|CURRENT_(TIME|DATE|TIMESTAMP)/i);
  assert.match(source('coord-op.js'), /unixepoch\(\)/);
  // No module writes a registry: kinds and actions come from migrations only.
  for (const f of readdirSync(dir)) assert.doesNotMatch(source(f), /\b(INSERT|REPLACE)\b[^;]*\bcoord_(kinds|actions)\b/i, f);
});

test('Z2 the schema objects of 0003, exactly, kept by 0004 but for the view it recreates; no stored value holds a code, nonce, commitment nonce or credential', async () => {
  const d1 = world();
  // 0003's objects, on a store migrated to 0003 only. 0004's own are listed exactly in IR1.
  const v3 = fakeD1({ migrate: false });
  for (const f of migrations().slice(0, 3)) v3.raw.exec(readFileSync(new URL(f, MIGRATIONS), 'utf8'));
  const named = (db, type) => db.raw.prepare("SELECT name, sql FROM sqlite_master WHERE type = ?1 AND name LIKE 'coord_%' "
    + 'ORDER BY name').all(type).map((r) => ({ ...r }));
  const objects = (type) => named(v3, type).map((r) => r.name);
  assert.deepEqual(objects('view'), ['coord_assert', 'coord_effective_roles']);
  assert.deepEqual(objects('index'), ['coord_roles_live']);
  const mine = objects('trigger').filter((t) => !t.startsWith('coord_identities_'));
  assert.deepEqual(mine, ['coord_actions_fixed', 'coord_actions_insert_fresh', 'coord_actions_no_delete', 'coord_assert_check',
    'coord_codes_close_matches', 'coord_codes_close_once', 'coord_codes_fixed', 'coord_codes_insert_fresh',
    'coord_codes_insert_matches', 'coord_codes_no_delete', 'coord_events_fixed', 'coord_events_insert_fresh',
    'coord_events_no_delete', 'coord_kind_init_fixed', 'coord_kind_init_insert_fresh', 'coord_kind_init_matches',
    'coord_kind_init_no_delete', 'coord_kinds_fixed', 'coord_kinds_insert_fresh', 'coord_kinds_no_delete',
    'coord_roles_end_matches', 'coord_roles_end_once', 'coord_roles_fixed', 'coord_roles_insert_fresh',
    'coord_roles_insert_matches', 'coord_roles_no_delete', 'coord_roles_no_executor']);
  assert.equal(objects('trigger').length - mine.length, 5); // 0002's, unchanged
  // 0004 keeps every trigger, index and view of 0002 and 0003 with its exact definition, except coord_effective_roles,
  // which it recreates with the same columns over the new restrictions (IR8). 0006 (008E.1b) replaces two of 0003's code
  // rules, coord_codes_insert_matches and coord_codes_close_matches, keeping their behaviour for every earlier action
  // (PX3 compares both on version 5 and version 6 stores). 0002's coord_restrictions is gone; the tables it adds columns
  // to keep their earlier columns first, in order.
  const after = new Map(['view', 'index', 'trigger', 'table'].flatMap((t) => named(d1, t).map((r) => [r.name, r.sql])));
  const replaced = ['coord_effective_roles', 'coord_codes_insert_matches', 'coord_codes_close_matches'];
  for (const type of ['view', 'index', 'trigger']) {
    for (const { name, sql } of named(v3, type)) if (!replaced.includes(name)) assert.equal(after.get(name), sql, name);
  }
  for (const name of replaced) assert.ok(after.has(name), name);
  const columns = (db, t) => db.raw.prepare(`SELECT name FROM pragma_table_info('${t}')`).all().map((c) => c.name);
  for (const { name } of named(v3, 'table')) {
    if (name === 'coord_restrictions') assert.ok(!after.has(name));
    else assert.deepEqual(columns(d1, name).slice(0, columns(v3, name).length), columns(v3, name), name);
  }
  // A run through every principal and outcome, then the whole dump: none of the secrets appear in it.
  const n1 = nonce();
  const recovery = nonce();
  const { text } = await newCode('enrollment');
  const tok = token(A, 1);
  const by = actorCheck(await cred(), KIND_A);
  await protectedChange(d1, bump(by, n1, { params: { target: 1, code: await codeDigest(text) },
    event: { commitment: '@commitment' }, values: { commitment: await recoveryCommitment(recovery) } }));
  await protectedChange(d1, bump(by, n1));
  await protectedChange(d1, boot(nonce(), { scope: KIND_A }));
  await protectedChange(d1, enrol(nonce(), { scope: KIND_A, event: { subject: '@new_rid' }, values: { new_rid: F } }));
  const dump = d1.dump();
  for (const secret of [n1, recovery, text, text.slice(8), tok, tok.split('.')[2], RS]) assert.ok(!dump.includes(secret));
  assert.ok(dump.includes(await recoveryCommitment(recovery)));
});

// (009B; 009A finding L3) The runner's textual checks cannot be passed by quoting: a double-quoted identifier or a
// schema-qualified name in any SQL of a change spec is refused before anything is sent.
test('U7 a quoted or schema-qualified identifier in a change spec is refused before the store is called', async () => {
  const syn = await import('./coord-synthetic.js');
  const xs = await import('./coord-execution-synthetic.js');
  const { protectedChange, CURRENT } = await import('../public/_worker.js/coord-op.js');
  const { executorCheck } = await import('../public/_worker.js/executor-auth.js');
  const { actorCheck } = await import('../public/_worker.js/research-auth.js');
  const d1 = await syn.world();
  const { xid } = await xs.executor(d1);
  const byX = executorCheck(await xs.xcred(xid), { scope: 'kind', kind: syn.K.owned });
  const byB = actorCheck(await syn.cred(syn.B), { scope: 'kind', kind: syn.K.owned });
  const producer = (table) => ({ action: 'effect_observe', by: byX, nonce: syn.nonce(),
    event: { executor_id: '@actor_xid', effect_id: `'f_${'1'.repeat(32)}'` },
    effects: [{ rows: 1, sql: `INSERT INTO ${table} (type, action) SELECT 'artifact_snapshot', 'review' FROM ${CURRENT}` }] });
  const event = (table) => ({ action: 'role_renounce', by: byB, nonce: syn.nonce(), event: { subject: '@actor_rid' },
    effects: [{ rows: 1, sql: `INSERT INTO ${table} (id) SELECT 'x' FROM ${CURRENT}` }] });
  const before = d1.dump();
  d1.control.calls = 0;
  for (const spec of [producer('"coord_effect_producers"'), producer('main.coord_effect_producers'),
    event('"coord_events"'), event('temp.coord_events'),
    { ...event('coord_roles'), checks: [{ error: 'x', sql: 'EXISTS (SELECT 1 FROM "coord_roles")' }] },
    { ...event('coord_roles'), post: ['EXISTS (SELECT 1 FROM main.coord_roles)'] }]) {
    await assert.rejects(protectedChange(d1, spec), TypeError);
  }
  assert.equal(d1.control.calls, 0);
  assert.equal(d1.dump(), before);
});
