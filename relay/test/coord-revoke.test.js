// Permanent self-revocation (008D.2) over the node:sqlite D1 fake (d1.js): history preserved (RV1), last-steward
// protection across kinds (RV2), irreversibility by every path (RV3), the expected version and generation (RV4), a
// restricted identity revokes itself (RV5), the whole database against the expected changes (RV6), stale requests and
// refusals that prove nothing (RV7), lost responses and atomicity at every statement (RV8), exact effects and
// post-conditions (RV9), competing removals (RV10), the identity itself only (RV11), what is stored and answered (RV12),
// the module's source (RV13), strict request fields with a named target refused (RV14), and a lift after revocation
// that restores nothing (RV15).
// Kinds kind_a to kind_d are synthetic, registered by these tests only; secrets, ids and handles are synthetic. Every
// world starts with kind_a initialized through the operations, its first steward A. Roles, codes, restrictions,
// suspensions, reinstatements and self-revocations go through the operations. Two states come from the event-backed
// fixtures (coord-states.js), each labelled where it is built: a rotated identity (rotation is 008D.3; that shows the
// state a rotation leaves, never the rotation operation), and a kind left with no effective steward.
// Evidence: node:sqlite and Node's WebCrypto, one call at a time. Nothing here ran on D1 or workerd, and no test shows
// behaviour under concurrent batches: competing requests are interleaved sequentially.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fakeD1 } from './d1.js';
import * as states from './coord-states.js';
import { recoveryCommitment, requestFingerprint } from '../public/_worker.js/coord-codes.js';
import { OPERATOR, protectedChange } from '../public/_worker.js/coord-op.js';
import { redeemBootstrapCode } from '../public/_worker.js/coord-bootstrap.js';
import { issueBootstrapCode, issueRoleCode, issueStewardEnrollmentCode } from '../public/_worker.js/coord-issue.js';
import { redeemRoleCode, renounceRole } from '../public/_worker.js/coord-roles.js';
import { enroll, recoverEnrollment } from '../public/_worker.js/coord-enroll.js';
import { liftRestriction, restrictIdentity } from '../public/_worker.js/coord-restrict.js';
import { reinstateIdentity, suspendIdentity } from '../public/_worker.js/coord-suspend.js';
import { revokeIdentity } from '../public/_worker.js/coord-revoke.js';
import { credential, identity } from '../public/_worker.js/research-auth.js';

const T0 = 1_700_000_000;
const sha = (s) => createHash('sha256').update(s).digest('hex');
const RS = sha('synthetic research token secret, revocation tests only');
const BS = sha('synthetic bootstrap secret, revocation tests only');
const OS = sha('synthetic operator secret, revocation tests only');
const ENV = Object.freeze({ RESEARCH_TOKEN_SECRET: RS, COORD_BOOTSTRAP_SECRET: BS, COORD_OPERATOR_SECRET: OS });
const rid = (s) => `r_${sha(`revocation test rid ${s}`).slice(0, 32)}`;
const [A, B, C, D, E, F] = ['a', 'b', 'c', 'd', 'e', 'f'].map(rid);
const [KIND_A, KIND_B, KIND_C, KIND_D] = ['kind_a', 'kind_b', 'kind_c', 'kind_d'];
const nonce = () => randomBytes(16).toString('hex');
const refused = (error) => ({ ok: false, error });
const UNKNOWN = refused('outcome_unknown');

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
const ident = (d1, r) => get(d1, 'SELECT tv, gen, status FROM coord_identities WHERE rid = ?1', r);
const sorted = (list) => [...list].sort();
const voidable = (d1, r, kind = null) => rows(d1, 'SELECT code_id FROM coord_voidable WHERE rid = ?1 AND kind IS ?2 ORDER BY code_id',
  r, kind).map((x) => x.code_id);
const effective = (d1, kind = KIND_A) => d1.raw.prepare("SELECT i.handle || ':' || r.role AS x FROM coord_effective_roles AS r "
  + 'JOIN coord_identities AS i ON i.rid = r.rid WHERE r.kind = ?1 ORDER BY x').all(kind).map((r) => r.x);
// Every table's rows, by table, to compare whole states.
const tables = (d1) => Object.fromEntries(rows(d1, "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
  .map(({ name }) => [name, rows(d1, `SELECT * FROM "${name}" ORDER BY 1`)]));

async function initialize(d1, kind, r) {
  const b = await issueBootstrapCode(d1, ENV, BS, { kind, rid: r, nonce: nonce() });
  const out = await redeemBootstrapCode(d1, await cred(r), { kind, code: b.external.code, nonce: nonce() });
  assert.equal(out.internal.outcome, 'applied');
  return out.internal.event.grant_id;
}
async function world() {
  const d1 = fakeD1({ schema: "INSERT INTO coord_kinds (kind) VALUES ('kind_a'), ('kind_b'), ('kind_c'), ('kind_d');" });
  d1.control.now = T0;
  for (const [r, h] of [[A, 'alice'], [B, 'bob'], [C, 'carol'], [D, 'dave'], [E, 'erin'], [F, 'frank']]) states.addIdentity(d1, r, h);
  d1.grantA = await initialize(d1, KIND_A, A);
  d1.control.calls = 0;
  return d1;
}
const applied = async (promise) => {
  const out = await promise;
  assert.equal(out.internal.outcome, 'applied', JSON.stringify(out.external));
  return out.external;
};
const roleCode = async (d1, by, r, role = 'reviewer', kind = KIND_A) =>
  applied(issueRoleCode(d1, await cred(by), { kind, rid: r, role, nonce: nonce() }));
const enrollCode = async (d1, by, kind = KIND_A) => applied(issueStewardEnrollmentCode(d1, await cred(by), { kind, nonce: nonce() }));
async function appoint(d1, issuer, r, role = 'reviewer', kind = KIND_A) {
  const code = await roleCode(d1, issuer, r, role, kind);
  const out = await redeemRoleCode(d1, await cred(r), { kind, code: code.code, nonce: nonce() });
  assert.equal(out.internal.outcome, 'applied', JSON.stringify(out.external));
  return out.internal.event.grant_id;
}
const revision = (d1, r, kind) => get(d1, 'SELECT count(*) + count(lifted_at) AS n FROM coord_kind_restrictions WHERE rid = ?1 AND kind = ?2',
  r, kind).n;
const restrict = async (d1, by, r, kind = KIND_A) => applied(restrictIdentity(d1, await cred(by), { kind, rid: r, reason: 'conduct',
  rev: revision(d1, r, kind), nonce: nonce() }));
const lift = async (d1, by, r, kind = KIND_A) => applied(liftRestriction(d1, await cred(by), { kind, rid: r, nonce: nonce(),
  restriction_id: get(d1, 'SELECT id FROM coord_kind_restrictions WHERE rid = ?1 AND kind = ?2 AND lifted_at IS NULL', r, kind).id }));
const suspend = (d1, r) => applied(suspendIdentity(d1, ENV, OS, { rid: r, reason: 'security', gen: ident(d1, r).gen, nonce: nonce() }));
const reinstate = (d1, r) => applied(reinstateIdentity(d1, ENV, OS, { rid: r, nonce: nonce(),
  suspension_id: get(d1, 'SELECT id FROM coord_suspensions WHERE rid = ?1 AND reinstated_at IS NULL', r).id }));
// The self-revocation, with the caller's credential version and its current generation unless the input names them.
async function revoke(d1, r, input = {}, tv = 1) {
  const x = { tv, nonce: nonce(), ...input };
  if (!('gen' in input)) x.gen = ident(d1, r)?.gen ?? 0;
  return revokeIdentity(d1, await cred(r, tv), x);
}

const losing = (d1) => ({ prepare: (s) => d1.prepare(s), batch: async (l) => { await d1.batch(l); throw new Error('lost'); } });
const unsent = (d1) => ({ prepare: (s) => d1.prepare(s), batch: async () => { throw new Error('unreachable'); } });
const late = (d1, first) => ({ prepare: (s) => d1.prepare(s), batch: async (l) => { await first(); return d1.batch(l); } });
const rewriting = (d1, change) => ({ prepare: (s) => d1.prepare(change(s)), batch: (l) => d1.batch(l) });
// rewriting, keeping the store's own message and the statement it stopped at when the batch aborts (the runner answers
// every abort as outcome_unknown): so a variant shows the rule that refused it, never an SQL error.
const recording = (d1, change, seen) => ({ prepare: (s) => d1.prepare(change(s)), batch: async (l) => {
  let at = 0;
  d1.control.between = (j) => { at = j; };
  try { return await d1.batch(l); } catch (e) { seen.push({ message: e.message, last: at === l.length - 1 }); throw e; } finally {
    d1.control.between = null;
  }
} });
// The runner's post-conditions refused it: the abort message of coord_assert, at the batch's last statement.
const POST_REFUSED = Object.freeze([{ message: 'coord_assert: a pre-commit invariant failed', last: true }]);
const inGuard = (change) => (s) => (/^(INSERT INTO coord_events|SELECT)\b/.test(s) ? change(s) : s);

async function unchanged(d1, run, expected, calls, why) {
  const before = d1.dump();
  d1.control.calls = 0;
  const out = await run();
  assert.deepEqual(out.external, expected, why);
  assert.equal(out.internal.ok, false, why);
  assert.equal(d1.dump(), before, why);
  if (calls !== undefined) assert.equal(d1.control.calls, calls, why);
  return out;
}

// Every other form of a valid request, each to be refused whole: a field missing; a field extra (each of `extras`, an
// unknown one, one with no value, a symbol key, a hidden one, an own __proto__ as JSON.parse makes it); the last field
// as an accessor (its reads are counted), hidden or inherited; and inputs that are not plain objects.
function otherForms(valid, extras) {
  const reads = { n: 0 };
  const names = Object.keys(valid);
  const last = names.at(-1);
  const without = (k) => Object.fromEntries(Object.entries(valid).filter(([n]) => n !== k));
  const marker = { zz_marker_field: 'zz_marker_value' };
  const forms = [
    ...names.map((k) => [`missing ${k}`, without(k)]),
    ...Object.entries({ ...extras, ...marker }).map(([k, v]) => [`extra ${k}`, { ...valid, [k]: v }]),
    ['extra with no value', { ...valid, zz_marker_field: undefined }],
    ['extra symbol', { ...valid, [Symbol('zz_marker_field')]: 'zz_marker_value' }],
    ['extra hidden', Object.defineProperty({ ...valid }, 'zz_marker_field', { value: 'zz_marker_value' })],
    ['extra own __proto__', JSON.parse(`{"__proto__":${JSON.stringify(marker)},${JSON.stringify(valid).slice(1)}`)],
    [`${last} an accessor`, Object.defineProperty(without(last), last, { enumerable: true, get: () => { reads.n += 1; return valid[last]; } })],
    [`${last} hidden`, Object.defineProperty(without(last), last, { value: valid[last] })],
    [`${last} inherited`, Object.assign(Object.create({ [last]: valid[last] }), without(last))],
    ['another prototype', Object.assign(Object.create({}), valid)],
    ['a class instance', Object.assign(new (class Shaped {})(), valid)],
    ['an array', Object.assign([], valid)],
    ['a map', new Map(Object.entries(valid))],
    ['a function', Object.assign(() => {}, valid)],
    ['JSON text', JSON.stringify(valid)],
    ...[null, undefined, 7, true, [], new Date(0)].map((x) => [`input ${Array.isArray(x) ? '[]' : String(x)}`, x]),
  ];
  return { forms, reads };
}
// bad_request with nothing supplied echoed, inside or out; no store call; every table as it was.
const BAD = Object.freeze({ ok: false, outcome: 'refused', error: 'bad_request' });
async function refusedWhole(d1, run, why) {
  const out = await unchanged(d1, run, refused('bad_request'), 0, why);
  assert.deepEqual(out.internal, BAD, why);
}

// C: a steward of kind_a (beside A) and a reviewer of kind_b (D its steward). A restriction in kind_b, since lifted,
// voided the steward code D had issued for C there (d1.early); C's codes in kind_a are live (d1.codes); another
// identity's suspension has ended. A history to keep.
async function historyWorld() {
  const d1 = await world();
  await initialize(d1, KIND_B, D);
  d1.gC = await appoint(d1, A, C, 'steward');
  d1.gCb = await appoint(d1, D, C, 'reviewer', KIND_B);
  d1.early = (await roleCode(d1, D, C, 'steward', KIND_B)).code_id;
  await restrict(d1, D, C, KIND_B);
  await lift(d1, D, C, KIND_B);
  d1.codes = sorted([(await enrollCode(d1, C)).code_id, (await roleCode(d1, C, E)).code_id, (await roleCode(d1, A, C)).code_id]);
  d1.other = (await enrollCode(d1, A)).code_id;
  await suspend(d1, F);
  await reinstate(d1, F);
  return d1;
}

test('RV1 self-revocation: one event voids the identity\'s codes and revokes it for good; its id, handle, grants, codes and history stay', async () => {
  const d1 = await historyWorld();
  const before = tables(d1);
  const n = nonce();
  const out = await revokeIdentity(d1, await cred(C), { tv: 1, gen: 0, nonce: n });
  assert.deepEqual(out.external, { ok: true, replay: false });
  const ev = out.internal.event;
  assert.deepEqual({ ...ev, id: null }, { id: null, at: T0, actor: C, subject: C, kind: null, role: null, code_id: null, grant_id: null,
    restriction_id: null, suspension_id: null, gen: 1, tv: 1, voided: 3, project_id: null, offer_id: null, membership_id: null,
    subject_id: null, version_id: null, digest: null,
    review_id: null, consent_id: null, decision_id: null, executor_id: null, effect_id: null, attempt_id: null, source_id: null,
    verification_id: null, publication_id: null });
  assert.deepEqual(get(d1, 'SELECT action, fingerprint FROM coord_events WHERE id = ?1', ev.id), { action: 'revoke_self',
    fingerprint: await requestFingerprint({ action: 'revoke_self', principal: C, scope: 'identity', params: { tv: 1, gen: 0 } }) });
  assert.deepEqual(get(d1, 'SELECT * FROM coord_identities WHERE rid = ?1', C), { rid: C, handle: 'carol', tv: 1, status: 'revoked',
    created_at: 0, gen: 1 });
  assert.deepEqual(rows(d1, 'SELECT code_id FROM coord_code_voids WHERE event_id = ?1 ORDER BY code_id', ev.id).map((x) => x.code_id), d1.codes);
  assert.deepEqual(voidable(d1, C), []);
  // Grants stay recorded and live (L20), counting nowhere; codes stay outstanding; the restriction, the other
  // identity's suspension, every earlier event and every unrelated code are as they were.
  const after = tables(d1);
  assert.deepEqual(after.coord_roles, before.coord_roles);
  assert.deepEqual(after.coord_codes, before.coord_codes);
  for (const t of ['coord_kind_restrictions', 'coord_suspensions', 'coord_kind_init']) assert.deepEqual(after[t], before[t], t);
  assert.deepEqual(after.coord_events.filter((e) => e.id !== ev.id), before.coord_events);
  assert.equal(count(d1, 'coord_events', `actor = '${C}'`), 5); // two redemptions, two issuances, this event: its credit stays
  assert.deepEqual([effective(d1), effective(d1, KIND_B)], [['alice:steward'], ['dave:steward']]);
  assert.equal(count(d1, 'coord_code_voids', `code_id = '${d1.other}'`), 0);
  // The code the restriction voided keeps its one void, by the restriction: nothing is voided twice.
  assert.deepEqual(rows(d1, 'SELECT e.action FROM coord_code_voids AS v JOIN coord_events AS e ON e.id = v.event_id WHERE v.code_id = ?1',
    d1.early), [{ action: 'restrict' }]);
  // The handle stays reserved.
  const code = (await enrollCode(d1, A)).code;
  await unchanged(d1, async () => enroll(d1, ENV, new Headers(), { code, handle: 'carol', nonce: nonce(),
    commitment: await recoveryCommitment(nonce()) }), refused('handle_taken'));
});

test('RV2 self-revocation: refused whole when any kind would lose its last effective steward; a kind with none already blocks nothing', async () => {
  const d1 = await world();
  await appoint(d1, A, C, 'steward');
  await initialize(d1, KIND_B, C);
  // kind_d: C restricted there by D, then D suspended by the fixture (labelled: a state the operations refuse).
  await initialize(d1, KIND_D, D);
  await appoint(d1, D, C, 'steward', KIND_D);
  await restrict(d1, D, C, KIND_D);
  states.suspend(d1, D);
  const codes = sorted([(await enrollCode(d1, C)).code_id, (await enrollCode(d1, C, KIND_B)).code_id]);
  await unchanged(d1, () => revoke(d1, C), refused('last_steward'));
  assert.deepEqual(voidable(d1, C), codes);
  const guard = /NOT EXISTS \(SELECT 1 FROM coord_effective_roles AS mine WHERE mine\.rid = \?\d+ AND mine\.role = 'steward' AND NOT EXISTS \(SELECT 1 FROM coord_effective_roles AS other WHERE other\.kind = mine\.kind AND other\.role = 'steward' AND other\.rid IS NOT \?\d+\)\)/g;
  await unchanged(d1, async () => revokeIdentity(rewriting(d1, inGuard((s) => s.replace(guard, '1'))), await cred(C),
    { tv: 1, gen: 0, nonce: nonce() }), UNKNOWN);
  await appoint(d1, C, E, 'steward', KIND_B);
  assert.deepEqual(await applied(revoke(d1, C)), { ok: true, replay: false });
  assert.deepEqual([effective(d1), effective(d1, KIND_B), effective(d1, KIND_D)], [['alice:steward'], ['erin:steward'], []]);
  assert.equal(count(d1, 'coord_code_voids'), 2);
});

test('RV3 self-revocation is irreversible: no operation, rule or credential version brings the identity back', async () => {
  const d1 = await world();
  await initialize(d1, KIND_B, D);
  const recovery = nonce();
  const code = (await enrollCode(d1, A)).code;
  const g = await applied(enroll(d1, ENV, new Headers(), { code, handle: 'gail', nonce: nonce(), commitment: await recoveryCommitment(recovery) }));
  const forG = await roleCode(d1, A, g.rid);
  states.rotate(d1, g.rid); // fixture: rotation is 008D.3; the identity is at version 2
  await applied(revoke(d1, g.rid, {}, 2));
  assert.deepEqual(ident(d1, g.rid), { tv: 2, gen: 1, status: 'revoked' });
  // Every credential version: the superseded one outdated, the current one revoked, a later one unknown.
  for (const [tv, status, error] of [[1, 401, 'credential_outdated'], [2, 401, 'identity_revoked'], [3, 401, 'unauthorized']]) {
    const res = await identity(await cred(g.rid, tv), { scope: 'identity' }, d1);
    assert.deepEqual([res.status, await res.json()], [status, refused(error)], String(tv));
  }
  await unchanged(d1, () => revoke(d1, g.rid, {}, 2), refused('identity_revoked'));
  await unchanged(d1, async () => redeemRoleCode(d1, await cred(g.rid, 2), { kind: KIND_A, code: forG.code, nonce: nonce() }), refused('identity_revoked'));
  // The operator cannot reinstate it (it has no suspension) or suspend it; no steward can restrict it.
  await unchanged(d1, () => suspendIdentity(d1, ENV, OS, { rid: g.rid, reason: 'security', gen: 1, nonce: nonce() }), refused('target_revoked'));
  await unchanged(d1, () => reinstateIdentity(d1, ENV, OS, { rid: g.rid, suspension_id: `s_${'1'.repeat(32)}`, nonce: nonce() }),
    refused('suspension_not_found'));
  await unchanged(d1, async () => restrictIdentity(d1, await cred(D), { kind: KIND_B, rid: g.rid, reason: 'conduct', rev: 0, nonce: nonce() }),
    refused('target_ineligible'));
  // Recovery is gone, and the database refuses any status change, with or without an event.
  assert.deepEqual((await recoverEnrollment(d1, ENV, new Headers(), { code, handle: 'gail', recovery })).external, refused('recovery_unavailable'));
  for (const sql of [`UPDATE coord_identities SET status = 'active' WHERE rid = '${g.rid}'`,
    `UPDATE coord_identities SET status = 'active', gen = 2 WHERE rid = '${g.rid}'`,
    `UPDATE coord_identities SET status = 'suspended', gen = 2 WHERE rid = '${g.rid}'`, `DELETE FROM coord_identities WHERE rid = '${g.rid}'`]) {
    const before = d1.dump();
    assert.throws(() => d1.raw.exec(sql), /coord_identities/, sql);
    assert.equal(d1.dump(), before);
  }
  assert.throws(() => states.suspend(d1, g.rid), /coord_/);
  assert.deepEqual(ident(d1, g.rid), { tv: 2, gen: 1, status: 'revoked' });
});

test('RV4 self-revocation: the credential version and generation it names must be the current ones; the form is checked first', async () => {
  const d1 = await world();
  // Before any store call: a malformed tv, gen or nonce, or a tv other than the credential's.
  for (const input of [{ tv: 2 }, { tv: 0 }, { tv: '1' }, { tv: 1.5 }, { tv: -1 }, { tv: undefined }, { tv: null }, { tv: 1n },
    ...[-1, 1.5, '0', null, undefined, Number.MAX_SAFE_INTEGER + 1, NaN].map((gen) => ({ gen })), { nonce: 'x' }, { nonce: undefined }]) {
    const why = Object.entries(input).map(([k, v]) => `${k}=${String(v)}`).join();
    await unchanged(d1, () => revoke(d1, C, input), refused('bad_request'), 0, why);
  }
  for (const gen of [1, 2, 999]) await unchanged(d1, () => revoke(d1, C, { gen }), refused('state_changed'), undefined, `gen ${gen}`);
  // Rotated (fixture: rotation is 008D.3): the superseded credential is refused inside the transaction; the current applies.
  states.rotate(d1, C);
  await unchanged(d1, () => revoke(d1, C, {}, 1), refused('credential_outdated'));
  await unchanged(d1, () => revoke(d1, C, { tv: 1 }, 2), refused('bad_request'), 0);
  await unchanged(d1, () => revoke(d1, C, {}, 3), refused('unauthorized'));
  const out = await revoke(d1, C, {}, 2);
  assert.deepEqual([out.internal.event.tv, out.internal.event.gen], [2, 1]);
  assert.deepEqual(ident(d1, C), { tv: 2, gen: 1, status: 'revoked' });
});

test('RV5 self-revocation: a restriction does not block it, and the restriction stays recorded and live', async () => {
  const d1 = await world();
  await initialize(d1, KIND_B, D);
  await appoint(d1, A, C, 'steward');
  await appoint(d1, A, B, 'steward');
  const x = await restrict(d1, A, C);
  await restrict(d1, D, C, KIND_B);
  assert.deepEqual(await applied(revoke(d1, C)), { ok: true, replay: false });
  assert.equal(get(d1, 'SELECT lifted_at FROM coord_kind_restrictions WHERE id = ?1', x.restriction_id).lifted_at, null);
  assert.equal(count(d1, 'coord_kind_restrictions', `rid = '${C}' AND lifted_at IS NULL`), 2);
  // A restricted identity is not counted as a steward in its kind, so it does not count for last-steward protection
  // there: C was restricted in kind_a, so revoking C checked nothing in kind_a.
  assert.deepEqual(effective(d1), ['alice:steward', 'bob:steward']);
});

test('RV6 self-revocation changes exactly one identity row, adds one event and its voids, and nothing else', async () => {
  const d1 = await historyWorld();
  const before = tables(d1);
  await applied(revoke(d1, C));
  const after = tables(d1);
  const changed = Object.keys(after).filter((t) => JSON.stringify(after[t]) !== JSON.stringify(before[t])).sort();
  assert.deepEqual(changed, ['coord_code_voids', 'coord_events', 'coord_identities']);
  const ev = after.coord_events.find((e) => !before.coord_events.some((b) => b.id === e.id));
  assert.equal(after.coord_events.length, before.coord_events.length + 1);
  assert.deepEqual(after.coord_code_voids.filter((v) => v.event_id !== ev.id), before.coord_code_voids);
  assert.deepEqual(after.coord_code_voids.filter((v) => v.event_id === ev.id).map((v) => [v.code_id, v.at]).sort(),
    d1.codes.map((c) => [c, T0]));
  const expected = before.coord_identities.map((i) => (i.rid === C ? { ...i, status: 'revoked', gen: i.gen + 1 } : i));
  assert.deepEqual(after.coord_identities, expected);
});

test('RV7 self-revocation: a request left unresolved across a suspension and reinstatement is stale; a refused retry proves nothing', async () => {
  const d1 = await world();
  const pending = { tv: 1, gen: 0, nonce: nonce() };
  assert.deepEqual((await revokeIdentity(unsent(d1), await cred(C), pending)).external, UNKNOWN);
  // Suspended meanwhile: the retry is refused although the request never committed.
  await suspend(d1, C);
  await unchanged(d1, async () => revokeIdentity(d1, await cred(C), pending), refused('identity_suspended'));
  assert.deepEqual(ident(d1, C), { tv: 1, gen: 1, status: 'suspended' });
  // Reinstated in the same second: the version is unchanged, the generation is not, so the request is stale.
  await reinstate(d1, C);
  await unchanged(d1, async () => revokeIdentity(d1, await cred(C), pending), refused('state_changed'));
  assert.equal(count(d1, 'coord_events', `at <> ${T0}`), 0);
  // Rebuilt against the current state it is a new request, with a new nonce, and applies.
  assert.deepEqual(await applied(revokeIdentity(d1, await cred(C), { tv: 1, gen: 2, nonce: nonce() })), { ok: true, replay: false });
  assert.deepEqual(ident(d1, C), { tv: 1, gen: 3, status: 'revoked' });
});

test('RV8 self-revocation: a failure at any statement rolls everything back; a lost response is never acknowledged, and never applied twice', async () => {
  const d1 = await world();
  await appoint(d1, A, C, 'steward');
  await appoint(d1, A, B, 'steward');
  await enrollCode(d1, C);
  await roleCode(d1, C, D);
  const n = nonce();
  const op = async () => revokeIdentity(d1, await cred(C), { tv: 1, gen: 0, nonce: n });
  for (let at = 1; at < 7; at += 1) {
    d1.control.between = (j) => { if (j === at) throw new Error('injected'); };
    await unchanged(d1, op, UNKNOWN, undefined, `at ${at}`);
  }
  let seen = 0;
  d1.control.between = (j) => { seen = Math.max(seen, j + 1); };
  assert.equal((await op()).internal.outcome, 'applied');
  d1.control.between = null;
  assert.equal(seen, 7);
  // The identical request after the commit: refused by the caller's status, never acknowledged (L16), never applied.
  await unchanged(d1, op, refused('identity_revoked'));
  // Never reached the store: the identical request applies once. Lost after commit: the retry is refused, and the
  // revocation it committed stays, with one event.
  const unsentReq = { tv: 1, gen: 0, nonce: nonce() };
  assert.deepEqual((await revokeIdentity(unsent(d1), await cred(D), unsentReq)).external, UNKNOWN);
  assert.equal((await revokeIdentity(d1, await cred(D), unsentReq)).internal.outcome, 'applied');
  const lostReq = { tv: 1, gen: 0, nonce: nonce() };
  assert.deepEqual((await revokeIdentity(losing(d1), await cred(E), lostReq)).external, UNKNOWN);
  await unchanged(d1, async () => revokeIdentity(d1, await cred(E), lostReq), refused('identity_revoked'));
  assert.equal(count(d1, 'coord_events', "action = 'revoke_self'"), 3);
  assert.deepEqual(ident(d1, E), { tv: 1, gen: 1, status: 'revoked' });
});

test('RV9 self-revocation: the void count is exact, and the status, generation and version are checked before commit', async () => {
  const d1 = await world();
  await initialize(d1, KIND_B, D);
  await appoint(d1, A, C, 'steward');
  await appoint(d1, D, C, 'steward', KIND_B);
  await enrollCode(d1, C);
  await enrollCode(d1, C, KIND_B);
  await roleCode(d1, A, C);
  const run = async (edit) => revokeIdentity(rewriting(d1, edit), await cred(C), { tv: 1, gen: 0, nonce: nonce() });
  const guardCount = /\(SELECT count\(\*\) FROM coord_voidable WHERE rid = (\?\d+) AND kind IS NULL\)/;
  const shorter = (s) => s.replace('AND v.kind IS ev.kind', 'AND v.kind IS ev.kind AND v.code_id <> (SELECT min(code_id) FROM coord_voidable '
    + 'WHERE kind IS NULL AND rid = ev.subject)');
  const variants = [
    ['no void', (s) => s.replace('AND v.kind IS ev.kind', 'AND v.kind IS ev.kind AND 0')],
    ['one short', shorter],
    ['a count of 0', (s) => s.replace(guardCount, '0')],
    ['a count one more', (s) => s.replace(guardCount, '(SELECT count(*) + 1 FROM coord_voidable WHERE rid = $1 AND kind IS NULL)')],
  ];
  for (const [why, edit] of variants) await unchanged(d1, () => run(edit), UNKNOWN, undefined, why);
  d1.raw.exec('DROP TRIGGER coord_code_voids_insert_matches; DROP TRIGGER coord_identities_transition; '
    + 'DROP TRIGGER coord_identities_revoked_final');
  // The version moved by one, so 0002's step rule allows it. Qualified: in UPDATE ... FROM an unqualified tv is ambiguous
  // (coord_events has one), an SQL error that stops the batch before any rule is reached.
  const moved = (s) => s.replace("SET status = 'revoked', gen = ev.gen", "SET status = 'revoked', gen = ev.gen, tv = coord_identities.tv + 1");
  for (const [why, edit] of [...variants,
    ['both short alike', (s) => shorter(s).replace(guardCount, '(SELECT count(*) - 1 FROM coord_voidable WHERE rid = $1 AND kind IS NULL)')],
    ['the generation left', (s) => s.replace("SET status = 'revoked', gen = ev.gen", "SET status = 'revoked'")],
    ['the version moved', moved],
    ['another status', (s) => s.replace("SET status = 'revoked', gen = ev.gen", "SET status = 'suspended', gen = ev.gen")]]) {
    await unchanged(d1, () => run(edit), UNKNOWN, undefined, `runner: ${why}`);
  }
  // The moved version, valid SQL, reaches the post-condition, which refuses it.
  const seen = [];
  await unchanged(d1, async () => revokeIdentity(recording(d1, moved, seen), await cred(C), { tv: 1, gen: 0, nonce: nonce() }), UNKNOWN,
    undefined, 'runner: the version moved, its reason');
  assert.deepEqual(seen, POST_REFUSED);
  assert.equal((await run((s) => s)).internal.outcome, 'applied');
  assert.equal(count(d1, 'coord_code_voids'), 3);
});

test('RV10 self-revocation: competing removals of a kind\'s stewards, interleaved, always leave it an effective steward', async () => {
  const pair = async () => { const w = await world(); w.gC = await appoint(w, A, C, 'steward'); return w; };
  const afterFirst = async (w, first) => revokeIdentity(late(w, first), await cred(C), { tv: 1, gen: 0, nonce: nonce() });
  let w = await pair();
  let out = await afterFirst(w, () => suspend(w, A)); // the operator suspends A first
  assert.deepEqual(out.external, refused('last_steward'));
  assert.deepEqual(effective(w), ['carol:steward']);
  w = await pair();
  out = await afterFirst(w, async () => applied(revoke(w, A))); // A revokes itself first
  assert.deepEqual(out.external, refused('last_steward'));
  w = await pair();
  out = await afterFirst(w, async () => applied(renounceRole(w, await cred(A), { kind: KIND_A, role: 'steward', grant_id: w.grantA,
    nonce: nonce() })));
  assert.deepEqual(out.external, refused('last_steward'));
  // A restricts C first: C is no effective steward of kind_a, so its revocation leaves kind_a as it is, and applies.
  w = await pair();
  out = await afterFirst(w, () => restrict(w, A, C));
  assert.equal(out.internal.outcome, 'applied');
  assert.deepEqual(effective(w), ['alice:steward']);
});

test('RV11 self-revocation acts on the caller alone: no target is named, and no steward or operator revokes another identity', async () => {
  const d1 = await world();
  await appoint(d1, A, B, 'steward');
  // The operator's principal never runs it, before any store call.
  d1.control.calls = 0;
  await assert.rejects(protectedChange(d1, { action: 'revoke_self', by: OPERATOR, scope: { scope: 'identity' }, nonce: nonce(),
    event: { subject: `'${C}'` }, effects: [{ rows: 1, sql: 'UPDATE coord_identities SET status = status FROM coord_events AS ev '
      + 'WHERE ev.key = @key AND ev.attempt = @attempt' }] }), TypeError);
  assert.equal(d1.control.calls, 0);
  // A steward's request is its own revocation: rewritten to name another identity as the subject, the database refuses
  // it (an identity revokes only itself) and nothing changes.
  await unchanged(d1, async () => revokeIdentity(rewriting(d1, (s) => (s.startsWith('INSERT INTO coord_events')
    ? s.replace(/^(INSERT INTO coord_events \([^)]*\) SELECT \?\d+, \?\d+, \?\d+, \?\d+, clock\.now, \?\d+, \?\d+, )\(\?\d+\)/, `$1('${C}')`) : s)),
  await cred(A), { tv: 1, gen: 0, nonce: nonce() }), UNKNOWN);
  assert.deepEqual([ident(d1, A).status, ident(d1, C).status], ['active', 'active']);
  // The request has no target field: the caller is the subject. A request that names a target is refused (RV14).
  const out = await revokeIdentity(d1, await cred(B), { tv: 1, gen: 0, nonce: nonce() });
  assert.deepEqual([out.internal.event.actor, out.internal.event.subject], [B, B]);
  assert.deepEqual([ident(d1, A).status, ident(d1, B).status, ident(d1, C).status], ['active', 'revoked', 'active']);
});

test('RV12 self-revocation: nothing secret is stored or answered, and refusals are fixed', async () => {
  const d1 = await world();
  const seen = [];
  const nonces = [];
  const keep = async (promise) => { const out = await promise; seen.push(out); return out; };
  const n = () => { const x = nonce(); nonces.push(x); return x; };
  await keep(revokeIdentity(d1, await cred(C), { tv: 1, gen: 1, nonce: n() })); // refused
  await keep(revokeIdentity(d1, await cred(C), { tv: 1, gen: 0, nonce: n() }));
  await keep(revokeIdentity(d1, await cred(C), { tv: 1, gen: 1, nonce: n() })); // refused
  const dump = d1.dump();
  for (const s of [RS, BS, OS, token(C), token(C).split('.')[2], ...nonces]) {
    assert.ok(!dump.includes(s));
    for (const out of seen) assert.ok(!JSON.stringify(out).includes(s));
  }
  assert.deepEqual(seen.map((o) => o.external), [refused('state_changed'), { ok: true, replay: false }, refused('identity_revoked')]);
});

test('RV13 coord-revoke.js: its imports, credential only, its one action, no target, no logging or other clocks, off every route', () => {
  const dir = new URL('../public/_worker.js/', import.meta.url);
  const source = (f) => readFileSync(new URL(f, dir), 'utf8');
  const text = source('coord-revoke.js');
  assert.deepEqual([...text.matchAll(/from\s+['"]\.\/([\w.-]+)['"]/g)].map((m) => m[1]).sort(), ['coord-authority.js', 'coord-codes.js',
    'coord-fields.js', 'coord-op.js', 'coord-voids.js', 'research-auth.js']);
  assert.doesNotMatch(text, /console\.|\bfetch\(|RELAY_KV|headers\.get|\bbearer\(|Date\.now|RESEARCH_TOKEN_SECRET|plsr1|COORD_\w+_SECRET/);
  assert.doesNotMatch(text, /\bOR\s+(IGNORE|REPLACE)\b|ON\s+CONFLICT|\bREPLACE\s+INTO/i);
  assert.doesNotMatch(text, /unixepoch\(|\b(datetime|julianday|strftime|date|time)\(|CURRENT_(TIME|DATE|TIMESTAMP)/i);
  assert.doesNotMatch(text, /\bBOOTSTRAP\b|\bENROLLMENT\b|\bOPERATOR\b|credentialMinter|@rid\b/);
  assert.deepEqual([...text.matchAll(/action: '(\w+)'/g)].map((m) => m[1]), ['revoke_self']);
  assert.match(text, /const by = actorCheck\(cred, \{ scope: 'identity' \}\);/);
  assert.ok(text.split('\n').length <= 300);
  const reached = new Set();
  for (const todo = ['index.js']; todo.length;) {
    const f = todo.pop();
    if (reached.has(f)) continue;
    reached.add(f);
    for (const m of source(f).matchAll(/\bfrom\s+['"]\.\/([\w.-]+\.js)['"]/g)) todo.push(m[1]);
  }
  assert.ok(reached.has('relay.js') && reached.has('coord.js'));
  assert.ok(!reached.has('coord-revoke.js'));
});

test('RV14 self-revocation: exactly {tv, gen, nonce}; a rid (the caller\'s own included), any other extra field, a missing field or another form is refused whole before any store call', async () => {
  const d1 = await world();
  const cc = await cred(C);
  const valid = { tv: 1, gen: 0, nonce: nonce() };
  // A named target is never read as the caller: its own rid, another identity's, a malformed one, or one with no value.
  for (const target of [C, A, 'r_1', undefined, null]) {
    await refusedWhole(d1, () => revokeIdentity(d1, cc, { ...valid, rid: target }), `rid ${String(target)}`);
  }
  // Other target, scope, record, revision and actor fields, and every other form.
  const revoking = otherForms(valid, { subject: C, target: A, kind: KIND_A, scope: 'identity', restriction_id: `x_${'0'.repeat(32)}`,
    suspension_id: `s_${'0'.repeat(32)}`, reason: 'other', rev: 0, actor_rid: C, actor_tv: 1 });
  for (const [why, input] of revoking.forms) await refusedWhole(d1, () => revokeIdentity(d1, cc, input), why);
  assert.equal(revoking.reads.n, 0); // the accessor was never read
  assert.deepEqual([ident(d1, A), ident(d1, C)], [{ tv: 1, gen: 0, status: 'active' }, { tv: 1, gen: 0, status: 'active' }]);
  // Sent exactly, as a JSON body parses, with the same nonce: the caller alone is revoked, so no refused request left
  // anything behind, and the fingerprint covers the request's own fields only.
  const out = await revokeIdentity(d1, cc, JSON.parse(JSON.stringify(valid)));
  assert.deepEqual(out.external, { ok: true, replay: false });
  assert.deepEqual([out.internal.event.actor, out.internal.event.subject], [C, C]);
  assert.equal(get(d1, 'SELECT fingerprint FROM coord_events WHERE id = ?1', out.internal.event.id).fingerprint,
    await requestFingerprint({ action: 'revoke_self', principal: C, scope: 'identity', params: { tv: 1, gen: 0 } }));
  assert.deepEqual([ident(d1, A).status, ident(d1, C).status], ['active', 'revoked']);
});

test('RV15 lifting a revoked identity\'s restriction applies, and restores no status, credential, authority, voided code or recovery', async () => {
  const d1 = await world();
  await initialize(d1, KIND_B, D);
  // G: enrolled with a recovery commitment; a steward of kind_a beside A, and a reviewer of kind_b.
  const recovery = nonce();
  const code = (await enrollCode(d1, A)).code;
  const g = (await applied(enroll(d1, ENV, new Headers(), { code, handle: 'gail', nonce: nonce(),
    commitment: await recoveryCommitment(recovery) }))).rid;
  const grants = [await appoint(d1, A, g, 'steward'), await appoint(d1, D, g, 'reviewer', KIND_B)];
  const issued = await roleCode(d1, g, E); // G's code in kind_a: the restriction voids it
  const bound = await roleCode(d1, D, g, 'steward', KIND_B); // a code for G in kind_b: the revocation voids it
  const x = (await restrict(d1, A, g)).restriction_id;
  // Restricted in kind_a only: enrollment recovery stays open (L9), and G is a reviewer of kind_b.
  assert.equal((await recoverEnrollment(d1, ENV, new Headers(), { code, handle: 'gail', recovery })).external.ok, true);
  assert.deepEqual(effective(d1, KIND_B), ['dave:steward', 'gail:reviewer']);
  await applied(revoke(d1, g));
  assert.deepEqual(rows(d1, 'SELECT code_id FROM coord_code_voids ORDER BY code_id').map((v) => v.code_id),
    sorted([issued.code_id, bound.code_id]));
  // A steward of kind_a lifts the restriction: it applies whatever the target's status, and changes only the record and
  // one event. Its acknowledgement changes nothing.
  const lifting = { kind: KIND_A, rid: g, restriction_id: x, nonce: nonce() };
  const before = tables(d1);
  const out = await liftRestriction(d1, await cred(A), lifting);
  assert.deepEqual(out.external, { ok: true, replay: false, kind: KIND_A, rid: g, restriction_id: x });
  const after = tables(d1);
  assert.deepEqual(Object.keys(after).filter((t) => JSON.stringify(after[t]) !== JSON.stringify(before[t])).sort(),
    ['coord_events', 'coord_kind_restrictions']);
  assert.equal(after.coord_events.length, before.coord_events.length + 1);
  const lifted = d1.dump();
  const ack = await liftRestriction(d1, await cred(A), { ...lifting });
  assert.deepEqual(ack.external, { ok: true, replay: true, kind: KIND_A, rid: g, restriction_id: x });
  assert.equal(d1.dump(), lifted);
  // Status: revoked for good, at the same generation and credential version.
  assert.deepEqual(ident(d1, g), { tv: 1, gen: 1, status: 'revoked' });
  // Credentials: refused at identity scope and in the kind.
  for (const scope of [{ scope: 'identity' }, { scope: 'kind', kind: KIND_A }]) {
    const res = await identity(await cred(g), scope, d1);
    assert.deepEqual([res.status, await res.json()], [401, refused('identity_revoked')], JSON.stringify(scope));
  }
  // Authority: its grants were never ended (L20) and still count nowhere.
  assert.deepEqual(rows(d1, 'SELECT id, ended_at FROM coord_roles WHERE rid = ?1 ORDER BY id', g),
    sorted(grants).map((id) => ({ id, ended_at: null })));
  assert.equal(count(d1, 'coord_effective_roles', `rid = '${g}'`), 0);
  assert.deepEqual([effective(d1), effective(d1, KIND_B)], [['alice:steward'], ['dave:steward']]);
  // Voided codes: still void, and the one G issued never redeems.
  await unchanged(d1, async () => redeemRoleCode(d1, await cred(E), { kind: KIND_A, code: issued.code, nonce: nonce() }),
    refused('code_invalid'));
  // Recovery: still gone. Nothing can move the identity again.
  assert.deepEqual((await recoverEnrollment(d1, ENV, new Headers(), { code, handle: 'gail', recovery })).external,
    refused('recovery_unavailable'));
  await unchanged(d1, () => suspendIdentity(d1, ENV, OS, { rid: g, reason: 'security', gen: 1, nonce: nonce() }), refused('target_revoked'));
  await unchanged(d1, () => revoke(d1, g), refused('identity_revoked'));
  assert.deepEqual(ident(d1, g), { tv: 1, gen: 1, status: 'revoked' });
});
