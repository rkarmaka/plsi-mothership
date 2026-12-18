// Global suspension and reinstatement by the operator (008D.2) over the node:sqlite D1 fake (d1.js): the suspension's
// voids across every kind (SU1), the operator's authentication and its separation from the bootstrap secret (SU2),
// last-steward protection across kinds (SU3), the target, reason, expected generation and form (SU4), reinstatement by
// exact id (SU5), every operation refused while suspended (SU6), competing removals (SU7), replays and stale requests
// (SU8), eligibility across a credential rotation (SU9), enrollment recovery ended for good (SU10), atomicity at every
// statement and lost responses (SU11), exact effects and post-conditions (SU12), what is stored and answered (SU13),
// the module's source (SU14), and strict request fields after the operator's secret (SU15).
// Kinds kind_a to kind_d are synthetic, registered by these tests only (kind_c is never initialized); secrets, ids and
// handles are synthetic. Every world starts with kind_a initialized through the operations, its first steward A. Roles,
// codes, restrictions, suspensions, reinstatements and self-revocations go through the operations. Two states come
// from the event-backed fixtures (coord-states.js), each labelled where it is built: a rotated identity (rotation is
// 008D.3; that shows the state a rotation leaves, never the rotation operation), and a kind left with no effective
// steward, which the operations refuse to produce.
// Evidence: node:sqlite and Node's WebCrypto, one call at a time. Nothing here ran on D1 or workerd, and no test shows
// behaviour under concurrent batches: competing requests are interleaved sequentially.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fakeD1 } from './d1.js';
import * as states from './coord-states.js';
import { COORD } from '../public/_worker.js/config.js';
import { recoveryCommitment, requestFingerprint } from '../public/_worker.js/coord-codes.js';
import { isId } from '../public/_worker.js/coord-ids.js';
import { redeemBootstrapCode } from '../public/_worker.js/coord-bootstrap.js';
import { cancelOperatorCode, cancelStewardCode, issueBootstrapCode, issueOperatorEnrollmentCode, issueRoleCode,
  issueStewardEnrollmentCode } from '../public/_worker.js/coord-issue.js';
import { redeemRoleCode, renounceRole, revokeRole } from '../public/_worker.js/coord-roles.js';
import { enroll, recoverEnrollment } from '../public/_worker.js/coord-enroll.js';
import { liftRestriction, restrictIdentity } from '../public/_worker.js/coord-restrict.js';
import { operatorRefusal, reinstateIdentity, suspendIdentity } from '../public/_worker.js/coord-suspend.js';
import { revokeIdentity } from '../public/_worker.js/coord-revoke.js';
import { credential, identity } from '../public/_worker.js/research-auth.js';

const T0 = 1_700_000_000;
const sha = (s) => createHash('sha256').update(s).digest('hex');
const RS = sha('synthetic research token secret, suspension tests only');
const BS = sha('synthetic bootstrap secret, suspension tests only');
const OS = sha('synthetic operator secret, suspension tests only');
const ENV = Object.freeze({ RESEARCH_TOKEN_SECRET: RS, COORD_BOOTSTRAP_SECRET: BS, COORD_OPERATOR_SECRET: OS });
const rid = (s) => `r_${sha(`suspension test rid ${s}`).slice(0, 32)}`;
const [A, B, C, D, E, F, G] = ['a', 'b', 'c', 'd', 'e', 'f', 'g'].map(rid);
const [KIND_A, KIND_B, KIND_C, KIND_D] = ['kind_a', 'kind_b', 'kind_c', 'kind_d'];
const nonce = () => randomBytes(16).toString('hex');
const refused = (error) => ({ ok: false, error });
const UNKNOWN = refused('outcome_unknown');
// No scope, role, code, grant or restriction on an operator event, and no project field (migration 0005, 008E.1a).
const NO_SCOPE_FIELDS = Object.freeze({ kind: null, role: null, code_id: null, grant_id: null, restriction_id: null,
  project_id: null, offer_id: null, membership_id: null, subject_id: null, version_id: null, digest: null,
  review_id: null, consent_id: null, decision_id: null, executor_id: null, effect_id: null, attempt_id: null, source_id: null,
    verification_id: null, publication_id: null });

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
const voidsOf = (d1, eventId) => rows(d1, 'SELECT code_id FROM coord_code_voids WHERE event_id = ?1 ORDER BY code_id', eventId)
  .map((x) => x.code_id);
const voidable = (d1, r, kind = null) => rows(d1, 'SELECT code_id FROM coord_voidable WHERE rid = ?1 AND kind IS ?2 ORDER BY code_id',
  r, kind).map((x) => x.code_id);
const effective = (d1, kind = KIND_A) => d1.raw.prepare("SELECT i.handle || ':' || r.role AS x FROM coord_effective_roles AS r "
  + 'JOIN coord_identities AS i ON i.rid = r.rid WHERE r.kind = ?1 ORDER BY x').all(kind).map((r) => r.x);
const liveGrant = (d1, r, role, kind = KIND_A) =>
  get(d1, 'SELECT id FROM coord_roles WHERE rid = ?1 AND role = ?2 AND kind = ?3 AND ended_at IS NULL', r, role, kind)?.id ?? null;
// The identity's live suspension, as the operator's identity read will give it.
const liveSuspension = (d1, r) => get(d1, 'SELECT id FROM coord_suspensions WHERE rid = ?1 AND reinstated_at IS NULL', r)?.id ?? null;
const NO_SUSPENSION = `s_${'0'.repeat(32)}`;

async function initialize(d1, kind, r) {
  const b = await issueBootstrapCode(d1, ENV, BS, { kind, rid: r, nonce: nonce() });
  const out = await redeemBootstrapCode(d1, await cred(r), { kind, code: b.external.code, nonce: nonce() });
  assert.equal(out.internal.outcome, 'applied');
  return out.internal.event.grant_id;
}
async function world() {
  const d1 = fakeD1({ schema: "INSERT INTO coord_kinds (kind) VALUES ('kind_a'), ('kind_b'), ('kind_c'), ('kind_d');" });
  d1.control.now = T0;
  for (const [r, h] of [[A, 'alice'], [B, 'bob'], [C, 'carol'], [D, 'dave'], [E, 'erin'], [F, 'frank'], [G, 'gina']]) {
    states.addIdentity(d1, r, h);
  }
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

// The operations, each with a fresh nonce unless the input names one. A suspension expects the identity's current
// generation unless the input names `gen` (even undefined); a reinstatement names the live suspension unless the input
// names `suspension_id`: what the operator reads before it sends.
function suspend(d1, input = {}, secret = OS, env = ENV) {
  const x = { reason: 'security', nonce: nonce(), ...input };
  if (!('gen' in input)) x.gen = (typeof x.rid === 'string' && ident(d1, x.rid)?.gen) || 0;
  return suspendIdentity(d1, env, secret, x);
}
function reinstate(d1, input = {}, secret = OS, env = ENV) {
  const x = { nonce: nonce(), ...input };
  if (!('suspension_id' in input)) x.suspension_id = (typeof x.rid === 'string' && liveSuspension(d1, x.rid)) || NO_SUSPENSION;
  return reinstateIdentity(d1, env, secret, x);
}
const restrict = async (d1, by, r, kind = KIND_A) => applied(restrictIdentity(d1, await cred(by), { kind, rid: r, reason: 'conduct',
  rev: get(d1, 'SELECT count(*) + count(lifted_at) AS n FROM coord_kind_restrictions WHERE rid = ?1 AND kind = ?2', r, kind).n, nonce: nonce() }));
const revokeSelf = async (d1, r, tv = 1) => revokeIdentity(d1, await cred(r, tv), { tv, gen: ident(d1, r).gen, nonce: nonce() });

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

function fixDraw(n) {
  const real = crypto.getRandomValues.bind(crypto);
  let i = 0;
  crypto.getRandomValues = (a) => { i += 1; return i === n ? a.fill(7) : real(a); };
  return () => { delete crypto.getRandomValues; };
}
async function withDraw(n, run) {
  const restore = fixDraw(n);
  try { return await run(); } finally { restore(); }
}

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

test('SU1 suspend: one operator event voids the identity\'s codes in every kind, records the suspension and moves it to suspended', async () => {
  const d1 = await world();
  await initialize(d1, KIND_B, D);
  // C's first steward grant in kind_a issued a code and then ended: that code is dead already and is never voided.
  const g0 = await appoint(d1, A, C, 'steward');
  const dead = (await enrollCode(d1, C)).code_id;
  await applied(revokeRole(d1, await cred(A), { kind: KIND_A, rid: C, role: 'steward', grant_id: g0, nonce: nonce() }));
  await appoint(d1, A, C, 'steward');
  await appoint(d1, D, C, 'steward', KIND_B);
  const x = {
    dead,
    ea: (await enrollCode(d1, C)).code_id,
    ra: (await roleCode(d1, C, E)).code_id,
    qa: (await roleCode(d1, A, C)).code_id, // bound to C
    eb: (await enrollCode(d1, C, KIND_B)).code_id,
    bc: (await applied(issueBootstrapCode(d1, ENV, BS, { kind: KIND_C, rid: C, nonce: nonce() }))).code_id, // bound to C
    oc: (await applied(issueOperatorEnrollmentCode(d1, ENV, BS, { kind: KIND_C, nonce: nonce() }))).code_id, // bound to nobody
    aa: (await enrollCode(d1, A)).code_id, // another steward's
  };
  const outstanding = count(d1, 'coord_codes', "state = 'outstanding'");
  const out = await suspendIdentity(d1, ENV, OS, { rid: C, reason: 'security', gen: 0, nonce: nonce() });
  const answer = out.external;
  assert.deepEqual(Object.keys(answer).sort(), ['ok', 'replay', 'rid', 'suspension_id']);
  assert.deepEqual({ ...answer, suspension_id: null }, { ok: true, replay: false, rid: C, suspension_id: null });
  assert.ok(isId('s', answer.suspension_id));
  const ev = out.internal.event;
  assert.deepEqual({ ...ev, id: null }, { id: null, at: T0, actor: 'operator', subject: C, ...NO_SCOPE_FIELDS,
    suspension_id: answer.suspension_id, gen: 1, tv: 1, voided: 5 });
  assert.deepEqual(get(d1, 'SELECT action, fingerprint FROM coord_events WHERE id = ?1', ev.id), { action: 'suspend',
    fingerprint: await requestFingerprint({ action: 'suspend', principal: 'operator', scope: 'identity',
      params: { rid: C, reason: 'security', gen: 0 } }) });
  assert.deepEqual(rows(d1, 'SELECT * FROM coord_suspensions'), [{ id: answer.suspension_id, rid: C, reason: 'security',
    suspended_at: T0, suspend_event: ev.id, reinstated_at: null, reinstate_event: null }]);
  assert.deepEqual(ident(d1, C), { tv: 1, gen: 1, status: 'suspended' }); // the version kept, the generation once
  assert.deepEqual(voidsOf(d1, ev.id), sorted([x.ea, x.ra, x.qa, x.eb, x.bc]));
  assert.deepEqual(voidable(d1, C), []);
  assert.equal(count(d1, 'coord_code_voids', `code_id IN ('${x.oc}', '${x.aa}', '${x.dead}')`), 0); // never voided
  assert.equal(count(d1, 'coord_codes', "state = 'outstanding'"), outstanding);
  // No grant ends (L20): C's two live steward grants stay live, and simply do not count while it is suspended.
  assert.equal(count(d1, 'coord_roles', `rid = '${C}' AND ended_at IS NULL`), 2);
  assert.equal(count(d1, 'coord_roles', `rid = '${C}'`), 3);
  assert.deepEqual([effective(d1), effective(d1, KIND_B)], [['alice:steward'], ['dave:steward']]);
});

test('SU2 the operator\'s secret: checked before anything is read, fails closed, and is never the bootstrap secret or any other', async () => {
  const d1 = await world();
  await appoint(d1, A, C, 'steward');
  states.addIdentity(d1, rid('s'), 'sam');
  const s = await applied(suspend(d1, { rid: rid('s') }));
  const calls = [ // the operations themselves: a helper's default secret would stand in for an absent one
    (secret, env) => suspendIdentity(d1, env, secret, { rid: C, reason: 'security', gen: 0, nonce: nonce() }),
    (secret, env) => reinstateIdentity(d1, env, secret, { rid: rid('s'), suspension_id: s.suspension_id, nonce: nonce() }),
    // A malformed request is not read before the secret is: still the authentication refusal.
    (secret, env) => suspendIdentity(d1, env, secret, { rid: 'bad', gen: -1 }),
    (secret, env) => reinstateIdentity(d1, env, secret, null),
  ];
  const each = async (secret, env, error, why) => {
    for (const [i, run] of calls.entries()) await unchanged(d1, () => run(secret, env), refused(error), 0, `${why} ${i}`);
  };
  for (const presented of [BS, RS, OS.toUpperCase(), OS.slice(1), `${OS} `, '', undefined, null, 7, 'x'.repeat(257), '\uD800']) {
    await each(presented, ENV, 'unauthorized', String(presented));
  }
  // Missing, malformed or sharing key material with another COORD or WIRE secret: every call, the right secret included.
  for (const env of [{ ...ENV, COORD_OPERATOR_SECRET: undefined }, { ...ENV, COORD_OPERATOR_SECRET: 'short' },
    { ...ENV, COORD_OPERATOR_SECRET: OS.toUpperCase() }, { ...ENV, COORD_OPERATOR_SECRET: BS }, { ...ENV, COORD_OPERATOR_SECRET: RS },
    { ...ENV, TOKEN_HMAC_SECRET: OS }, { ...ENV, ADMIN_KEY: Buffer.from(OS, 'hex').toString('base64') }]) {
    await each(OS, env, 'coord_not_configured', JSON.stringify(Object.keys(env)));
    await each(env.COORD_OPERATOR_SECRET, env, 'coord_not_configured', 'its own value');
  }
  // A crypto failure is coord_unavailable, never a pass.
  const subtle = globalThis.crypto.subtle;
  subtle.digest = async () => { throw new Error('boom'); };
  try {
    await each(OS, ENV, 'coord_unavailable', 'crypto');
    for (const run of calls) assert.equal((await run(OS, ENV)).internal.outcome, 'unavailable'); // nothing was sent
    assert.equal(await operatorRefusal(ENV, OS), 'coord_unavailable');
  } finally {
    delete subtle.digest;
  }
  assert.equal(await operatorRefusal(ENV, OS), null);
  // Separation: the operator's secret runs no bootstrap operation, and the bootstrap secret no operator one. A shared
  // value disables both.
  const opCode = await applied(issueOperatorEnrollmentCode(d1, ENV, BS, { kind: KIND_B, nonce: nonce() }));
  for (const run of [() => issueOperatorEnrollmentCode(d1, ENV, OS, { kind: KIND_B, nonce: nonce() }),
    () => issueBootstrapCode(d1, ENV, OS, { kind: KIND_B, rid: C, nonce: nonce() }),
    () => cancelOperatorCode(d1, ENV, OS, { kind: KIND_B, code_id: opCode.code_id, nonce: nonce() })]) {
    await unchanged(d1, run, refused('unauthorized'), 0);
  }
  const shared = { ...ENV, COORD_OPERATOR_SECRET: BS };
  await unchanged(d1, () => issueOperatorEnrollmentCode(d1, shared, BS, { kind: KIND_B, nonce: nonce() }), refused('coord_not_configured'), 0);
  // With the right secret, the same calls apply.
  await applied(suspend(d1, { rid: C }));
  await applied(reinstate(d1, { rid: rid('s') }));
});

test('SU3 suspend: refused whole when any kind would lose its last effective steward; a kind with none already blocks nothing', async () => {
  const d1 = await world();
  // kind_a: A and C effective stewards. kind_b: C its only one. kind_d: C restricted there by D, then D suspended by
  // the fixture (labelled: a state the operations refuse), so kind_d has no effective steward and C is not one.
  await appoint(d1, A, C, 'steward');
  await initialize(d1, KIND_B, C);
  await initialize(d1, KIND_D, D);
  await appoint(d1, D, C, 'steward', KIND_D);
  await restrict(d1, D, C, KIND_D);
  states.suspend(d1, D);
  assert.deepEqual(effective(d1, KIND_D), []);
  const codes = [(await enrollCode(d1, C)).code_id, (await enrollCode(d1, C, KIND_B)).code_id];
  await unchanged(d1, () => suspend(d1, { rid: C }), refused('last_steward'));
  assert.deepEqual(voidable(d1, C), sorted(codes)); // no void either
  // The guard blinded in the guard and its diagnosis: the post-condition still refuses to commit.
  const guard = /NOT EXISTS \(SELECT 1 FROM coord_effective_roles AS mine WHERE mine\.rid = \?\d+ AND mine\.role = 'steward' AND NOT EXISTS \(SELECT 1 FROM coord_effective_roles AS other WHERE other\.kind = mine\.kind AND other\.role = 'steward' AND other\.rid IS NOT \?\d+\)\)/g;
  await unchanged(d1, () => suspendIdentity(rewriting(d1, inGuard((s) => s.replace(guard, '1'))), ENV, OS,
    { rid: C, reason: 'security', gen: 0, nonce: nonce() }), UNKNOWN);
  // A second effective steward in kind_b: it applies, voiding both codes at once. kind_d (no effective steward, C
  // restricted there) never blocked it, and nothing restores kind_d.
  await appoint(d1, C, E, 'steward', KIND_B);
  const out = await applied(suspend(d1, { rid: C }));
  assert.deepEqual(voidsOf(d1, get(d1, 'SELECT suspend_event AS e FROM coord_suspensions WHERE id = ?1', out.suspension_id).e), sorted(codes));
  assert.deepEqual([effective(d1), effective(d1, KIND_B), effective(d1, KIND_D)], [['alice:steward'], ['erin:steward'], []]);
});

test('SU4 suspend: the target, the reason, the expected generation and the form; a refusal changes nothing', async () => {
  const d1 = await world();
  for (const input of [{ rid: 'r_1' }, { rid: undefined }, { rid: C.toUpperCase() }, { nonce: 'x' }, { nonce: undefined },
    ...['', 'Security', 'secu rity', 'security1', 'a'.repeat(33), 1, null, undefined, ['security']].map((reason) => ({ reason })),
    ...[-1, 1.5, '0', null, undefined, Number.MAX_SAFE_INTEGER + 1, NaN, Infinity, 2n].map((gen) => ({ gen }))]) {
    const why = Object.entries(input).map(([k, v]) => `${k}=${String(v)}`).join();
    await unchanged(d1, () => suspend(d1, { rid: C, ...input }), refused('bad_request'), 0, why);
  }
  for (const reason of ['spam', 'inactive', 'error', 'a'.repeat(32), 'security_']) {
    await unchanged(d1, () => suspend(d1, { rid: C, reason }), refused('reason_unsupported'), 0, reason);
  }
  assert.deepEqual(COORD.reasons.suspension, ['security', 'conduct', 'legal', 'holder_request', 'other']);
  await unchanged(d1, () => suspend(d1, { rid: rid('nobody') }), refused('target_unknown'));
  assert.equal((await revokeSelf(d1, F)).internal.outcome, 'applied');
  await unchanged(d1, () => suspend(d1, { rid: F }), refused('target_revoked'));
  // The expected generation: a mismatch is state_changed; the current one of a suspended identity, already_suspended.
  for (const gen of [1, 2, 999]) await unchanged(d1, () => suspend(d1, { rid: C, gen }), refused('state_changed'), undefined, `gen ${gen}`);
  await applied(suspend(d1, { rid: C, gen: 0 }));
  await unchanged(d1, () => suspend(d1, { rid: C, gen: 1 }), refused('already_suspended'));
  for (const gen of [0, 2]) await unchanged(d1, () => suspend(d1, { rid: C, gen }), refused('state_changed'));
  // A restricted identity may be suspended: a restriction never moves the generation.
  await restrict(d1, A, E);
  await applied(suspend(d1, { rid: E, gen: 0 }));
  // Every listed reason is accepted and recorded on its record; each suspension and reinstatement moves the generation on.
  for (const [i, reason] of COORD.reasons.suspension.entries()) {
    const s = await applied(suspend(d1, { rid: D, reason, gen: 2 * i }));
    assert.equal(get(d1, 'SELECT reason FROM coord_suspensions WHERE id = ?1', s.suspension_id).reason, reason);
    await applied(reinstate(d1, { rid: D }));
  }
  assert.deepEqual(ident(d1, D), { tv: 1, gen: 2 * COORD.reasons.suspension.length, status: 'active' });
  // A suspension id already taken: id_collision, nothing written (the first draw of the operation is its id).
  await withDraw(1, () => applied(suspend(d1, { rid: G })));
  await applied(reinstate(d1, { rid: G }));
  await unchanged(d1, () => withDraw(1, () => suspend(d1, { rid: G })), refused('id_collision'));
});

test('SU5 reinstate: exactly the named live suspension; grants never ended count again; nothing ended or voided is restored', async () => {
  const d1 = await world();
  await initialize(d1, KIND_B, D);
  const gCa = await appoint(d1, A, C, 'steward');
  await appoint(d1, D, C, 'steward', KIND_B);
  const ec = await enrollCode(d1, C);
  await restrict(d1, D, C, KIND_B); // restricted in kind_b before the suspension
  const s1 = (await applied(suspend(d1, { rid: C }))).suspension_id;
  await applied(revokeRole(d1, await cred(A), { kind: KIND_A, rid: C, role: 'steward', grant_id: gCa, nonce: nonce() })); // ended meanwhile
  await applied(suspend(d1, { rid: E }));
  const sE = liveSuspension(d1, E);
  // The form, before any store call; then another identity's suspension, an unknown one: suspension_not_found.
  for (const input of [{ suspension_id: undefined }, { suspension_id: 's_1' }, { suspension_id: s1.replace('s_', 'x_') },
    { suspension_id: s1.toUpperCase() }, { rid: 'r_1' }, { nonce: 7 }]) {
    await unchanged(d1, () => reinstate(d1, { rid: C, suspension_id: s1, ...input }), refused('bad_request'), 0, JSON.stringify(input));
  }
  for (const [input, why] of [[{ suspension_id: sE }, 'E\'s'], [{ suspension_id: NO_SUSPENSION }, 'none'],
    [{ rid: E, suspension_id: s1 }, 'C\'s named for E']]) {
    await unchanged(d1, () => reinstate(d1, { rid: C, ...input }), refused('suspension_not_found'), undefined, why);
  }
  const n = nonce();
  const out = await reinstateIdentity(d1, ENV, OS, { rid: C, suspension_id: s1, nonce: n });
  assert.deepEqual(out.external, { ok: true, replay: false, rid: C, suspension_id: s1 });
  const ev = out.internal.event;
  assert.deepEqual({ ...ev, id: null }, { id: null, at: T0, actor: 'operator', subject: C, ...NO_SCOPE_FIELDS, suspension_id: s1,
    gen: 2, tv: 1, voided: null });
  assert.deepEqual(get(d1, 'SELECT action, fingerprint FROM coord_events WHERE id = ?1', ev.id), { action: 'reinstate',
    fingerprint: await requestFingerprint({ action: 'reinstate', principal: 'operator', scope: 'identity', params: { rid: C, suspension_id: s1 } }) });
  assert.deepEqual(get(d1, 'SELECT reinstated_at, reinstate_event FROM coord_suspensions WHERE id = ?1', s1), { reinstated_at: T0,
    reinstate_event: ev.id });
  assert.deepEqual(ident(d1, C), { tv: 1, gen: 2, status: 'active' });
  assert.equal(liveSuspension(d1, E), sE); // E's untouched
  // The ended grant stays ended; the kind_b grant, never ended, counts once its restriction is lifted; the code stays void.
  assert.equal(liveGrant(d1, C, 'steward'), null);
  assert.deepEqual([effective(d1), effective(d1, KIND_B)], [['alice:steward'], ['dave:steward']]);
  await applied(liftRestriction(d1, await cred(D), { kind: KIND_B, rid: C, nonce: nonce(),
    restriction_id: get(d1, 'SELECT id FROM coord_kind_restrictions WHERE rid = ?1 AND lifted_at IS NULL', C).id }));
  assert.deepEqual(effective(d1, KIND_B), ['carol:steward', 'dave:steward']);
  assert.equal(count(d1, 'coord_code_voids', `code_id = '${ec.code_id}'`), 1);
  await unchanged(d1, async () => enroll(d1, ENV, new Headers(), { code: ec.code, handle: 'hopeful', nonce: nonce(),
    commitment: await recoveryCommitment(nonce()) }), refused('code_invalid'));
  // Ended already: suspension_not_found. The same nonce with another suspension: request_reused.
  await unchanged(d1, () => reinstate(d1, { rid: C, suspension_id: s1 }), refused('suspension_not_found'));
  await unchanged(d1, () => reinstate(d1, { rid: E, suspension_id: sE, nonce: n }), refused('request_reused'));
  // A revoked identity has no live suspension, so it is never reinstated (SU4 and the revocation tests show the rest).
  assert.equal(count(d1, 'coord_suspensions', 'reinstated_at IS NULL'), 1);
});

test('SU6 suspend: while suspended, every operation and read of the identity is refused, in every kind', async () => {
  const d1 = await world();
  await initialize(d1, KIND_B, D);
  const gC = await appoint(d1, A, C, 'steward');
  await appoint(d1, D, C, 'steward', KIND_B);
  const code = await roleCode(d1, C, E);
  const forC = await roleCode(d1, D, C, 'reviewer', KIND_B);
  await applied(suspend(d1, { rid: C }));
  const ops = [
    async () => restrictIdentity(d1, await cred(C), { kind: KIND_A, rid: E, reason: 'conduct', rev: 0, nonce: nonce() }),
    async () => liftRestriction(d1, await cred(C), { kind: KIND_A, rid: E, restriction_id: `x_${'1'.repeat(32)}`, nonce: nonce() }),
    async () => revokeIdentity(d1, await cred(C), { tv: 1, gen: 1, nonce: nonce() }),
    async () => issueRoleCode(d1, await cred(C), { kind: KIND_A, rid: F, role: 'reviewer', nonce: nonce() }),
    async () => issueStewardEnrollmentCode(d1, await cred(C), { kind: KIND_B, nonce: nonce() }),
    async () => cancelStewardCode(d1, await cred(C), { kind: KIND_A, code_id: code.code_id, nonce: nonce() }),
    async () => revokeRole(d1, await cred(C), { kind: KIND_A, rid: A, role: 'steward', grant_id: d1.grantA, nonce: nonce() }),
    async () => renounceRole(d1, await cred(C), { kind: KIND_A, role: 'steward', grant_id: gC, nonce: nonce() }),
    async () => redeemRoleCode(d1, await cred(C), { kind: KIND_B, code: forC.code, nonce: nonce() }),
  ];
  for (const [i, op] of ops.entries()) await unchanged(d1, op, refused('identity_suspended'), undefined, String(i));
  for (const scope of [{ scope: 'identity' }, { scope: 'kind', kind: KIND_A }, { scope: 'kind', kind: KIND_B }]) {
    const res = await identity(await cred(C), scope, d1);
    assert.equal(res.status, 403);
    assert.deepEqual(await res.json(), refused('identity_suspended'));
  }
  await applied(reinstate(d1, { rid: C }));
  assert.equal((await identity(await cred(C), { scope: 'identity' }, d1)).rid, C); // its credential works again
});

test('SU7 suspend: competing removals of a kind\'s stewards, interleaved, always leave it an effective steward', async () => {
  const pair = async () => { const w = await world(); w.gB = await appoint(w, A, B, 'steward'); return w; };
  const afterFirst = async (w, first) => suspendIdentity(late(w, first), ENV, OS, { rid: A, reason: 'security', gen: 0, nonce: nonce() });
  // B revokes itself first: A is then the last, so the suspension is refused.
  let w = await pair();
  let out = await afterFirst(w, async () => assert.equal((await revokeSelf(w, B)).internal.outcome, 'applied'));
  assert.deepEqual(out.external, refused('last_steward'));
  assert.deepEqual(effective(w), ['alice:steward']);
  // B renounces first.
  w = await pair();
  out = await afterFirst(w, async () => applied(renounceRole(w, await cred(B), { kind: KIND_A, role: 'steward', grant_id: w.gB, nonce: nonce() })));
  assert.deepEqual(out.external, refused('last_steward'));
  // A restricts B first: B is no effective steward, so A is the last.
  w = await pair();
  out = await afterFirst(w, () => restrict(w, A, B));
  assert.deepEqual(out.external, refused('last_steward'));
  assert.deepEqual(effective(w), ['alice:steward']);
  // B is suspended first: A is the last.
  w = await pair();
  out = await afterFirst(w, () => applied(suspend(w, { rid: B })));
  assert.deepEqual(out.external, refused('last_steward'));
  assert.deepEqual(effective(w), ['alice:steward']);
  // B revokes A's steward grant first: A is no steward, so the suspension applies and B remains.
  w = await pair();
  out = await afterFirst(w, async () => applied(revokeRole(w, await cred(B), { kind: KIND_A, rid: A, role: 'steward', grant_id: w.grantA,
    nonce: nonce() })));
  assert.equal(out.internal.outcome, 'applied');
  assert.deepEqual(effective(w), ['bob:steward']);
});

test('SU8 suspend and reinstate: replays need the operator\'s secret now, name their own record, and never touch a newer one; stale ones never apply', async () => {
  const d1 = await world();
  // A suspension committed, its answer lost: the identical request is acknowledged with its record.
  const first = { rid: C, reason: 'security', gen: 0, nonce: nonce() };
  assert.deepEqual((await suspendIdentity(losing(d1), ENV, OS, first)).external, UNKNOWN);
  const s1 = liveSuspension(d1, C);
  const events = count(d1, 'coord_events');
  assert.deepEqual((await suspendIdentity(d1, ENV, OS, first)).external, { ok: true, replay: true, rid: C, suspension_id: s1 });
  assert.equal(count(d1, 'coord_events'), events);
  // Only under the operator's current authentication; a refused acknowledgement undoes nothing.
  await unchanged(d1, () => suspendIdentity(d1, ENV, BS, first), refused('unauthorized'), 0);
  await unchanged(d1, () => suspendIdentity(d1, { ...ENV, COORD_OPERATOR_SECRET: undefined }, OS, first), refused('coord_not_configured'), 0);
  assert.equal(liveSuspension(d1, C), s1);
  // A reinstatement committed, its answer lost; then a new suspension (s2). Both replays name their own record.
  const back = { rid: C, suspension_id: s1, nonce: nonce() };
  assert.deepEqual((await reinstateIdentity(losing(d1), ENV, OS, back)).external, UNKNOWN);
  const s2 = (await applied(suspend(d1, { rid: C, gen: 2 }))).suspension_id;
  assert.deepEqual((await suspendIdentity(d1, ENV, OS, first)).external, { ok: true, replay: true, rid: C, suspension_id: s1 });
  assert.deepEqual((await reinstateIdentity(d1, ENV, OS, back)).external, { ok: true, replay: true, rid: C, suspension_id: s1 });
  assert.deepEqual([liveSuspension(d1, C), ident(d1, C)], [s2, { tv: 1, gen: 3, status: 'suspended' }]);
  // The same nonce with anything else: request_reused.
  for (const changed of [{ gen: 3 }, { reason: 'legal' }, { rid: D }]) {
    await unchanged(d1, () => suspendIdentity(d1, ENV, OS, { ...first, ...changed }), refused('request_reused'), undefined, JSON.stringify(changed));
  }
  await unchanged(d1, () => reinstateIdentity(d1, ENV, OS, { ...back, suspension_id: s2 }), refused('request_reused'));
  // Stale: a suspension left unresolved at generation 0, across a suspension and a reinstatement in the same second.
  const stale = { rid: D, reason: 'conduct', gen: 0, nonce: nonce() };
  assert.deepEqual((await suspendIdentity(unsent(d1), ENV, OS, stale)).external, UNKNOWN);
  await applied(suspend(d1, { rid: D }));
  await applied(reinstate(d1, { rid: D }));
  await unchanged(d1, () => suspendIdentity(d1, ENV, OS, stale), refused('state_changed'));
  assert.deepEqual(ident(d1, D), { tv: 1, gen: 2, status: 'active' });
  // Stale: a reinstatement left unresolved; its suspension is ended by another request and D is suspended again.
  const sD = (await applied(suspend(d1, { rid: D }))).suspension_id;
  const staleBack = { rid: D, suspension_id: sD, nonce: nonce() };
  assert.deepEqual((await reinstateIdentity(unsent(d1), ENV, OS, staleBack)).external, UNKNOWN);
  await applied(reinstate(d1, { rid: D }));
  const sD2 = (await applied(suspend(d1, { rid: D }))).suspension_id;
  await unchanged(d1, () => reinstateIdentity(d1, ENV, OS, staleBack), refused('suspension_not_found'));
  assert.deepEqual([liveSuspension(d1, D), ident(d1, D).status], [sD2, 'suspended']);
  assert.equal(count(d1, 'coord_events', `at <> ${T0}`), 0); // every change in one second
});

test('SU9 suspend: a credential rotation never makes the operator\'s pending suspension stale; reinstatement restores the current credential', async () => {
  const d1 = await world();
  const pending = { rid: C, reason: 'security', gen: 0, nonce: nonce() };
  assert.deepEqual((await suspendIdentity(unsent(d1), ENV, OS, pending)).external, UNKNOWN);
  states.rotate(d1, C); // fixture: rotation is 008D.3; it moves the version, never the generation
  assert.deepEqual(ident(d1, C), { tv: 2, gen: 0, status: 'active' });
  const out = await suspendIdentity(d1, ENV, OS, pending);
  assert.equal(out.internal.outcome, 'applied');
  assert.deepEqual([out.internal.event.gen, out.internal.event.tv], [1, 2]);
  assert.deepEqual(ident(d1, C), { tv: 2, gen: 1, status: 'suspended' });
  // Reinstated, its current ordinary credential works again, a stolen copy of it included; the superseded one does not.
  await applied(reinstate(d1, { rid: C }));
  assert.deepEqual(ident(d1, C), { tv: 2, gen: 2, status: 'active' });
  assert.equal((await identity(await cred(C, 2), { scope: 'identity' }, d1)).tv, 2);
  const old = await identity(await cred(C, 1), { scope: 'identity' }, d1);
  assert.deepEqual([old.status, await old.json()], [401, refused('credential_outdated')]);
});

test('SU10 suspend: an earlier enrollment recovery ends for good, even reinstated in the same second inside the window', async () => {
  const d1 = await world();
  const code = (await enrollCode(d1, A)).code;
  const recovery = nonce();
  const enrolled = await applied(enroll(d1, ENV, new Headers(), { code, handle: 'gail', nonce: nonce(),
    commitment: await recoveryCommitment(recovery) }));
  const recover = () => recoverEnrollment(d1, ENV, new Headers(), { code, handle: 'gail', recovery });
  assert.equal((await recover()).external.rid, enrolled.rid);
  await applied(suspend(d1, { rid: enrolled.rid }));
  await applied(reinstate(d1, { rid: enrolled.rid }));
  for (const at of [T0, T0 + COORD.recovery - 1]) {
    d1.control.now = at;
    assert.deepEqual((await recover()).external, refused('recovery_unavailable'));
  }
  // The credential enrollment gave still works: reinstatement restores ordinary use, never the recovery.
  assert.equal((await identity(await cred(enrolled.rid), { scope: 'identity' }, d1)).rid, enrolled.rid);
});

test('SU11 suspend and reinstate: a failure at any statement rolls everything back; unsent and lost requests resolve with the identical request', async () => {
  const d1 = await world();
  await appoint(d1, A, C, 'steward');
  await appoint(d1, A, B, 'steward');
  await enrollCode(d1, C);
  await roleCode(d1, C, D);
  let s; // the suspension the reinstatement names, read once after the suspension applied
  const requests = [
    ['suspend', ((n) => () => suspendIdentity(d1, ENV, OS, { rid: C, reason: 'security', gen: 0, nonce: n }))(nonce()), 9],
    ['reinstate', ((n) => () => reinstateIdentity(d1, ENV, OS, { rid: C, suspension_id: (s ??= liveSuspension(d1, C)), nonce: n }))(nonce()), 7],
  ];
  for (const [why, op, statements] of requests) {
    for (let at = 1; at < statements; at += 1) {
      d1.control.between = (j) => { if (j === at) throw new Error('injected'); };
      await unchanged(d1, op, UNKNOWN, undefined, `${why} at ${at}`);
    }
    let seen = 0;
    d1.control.between = (j) => { seen = Math.max(seen, j + 1); };
    assert.equal((await op()).internal.outcome, 'applied', why);
    d1.control.between = null;
    assert.equal(seen, statements, `${why} statement count`);
    assert.equal((await op()).internal.outcome, 'replayed', why);
  }
  assert.deepEqual(ident(d1, C), { tv: 1, gen: 2, status: 'active' });
  assert.equal(count(d1, 'coord_code_voids'), 2);
  for (const [binding, outcome] of [[unsent, 'applied'], [losing, 'replayed']]) {
    const request = { rid: E, reason: 'other', gen: ident(d1, E).gen, nonce: nonce() };
    assert.deepEqual((await suspendIdentity(binding(d1), ENV, OS, request)).external, UNKNOWN);
    assert.equal((await suspendIdentity(d1, ENV, OS, request)).internal.outcome, outcome);
    await applied(reinstate(d1, { rid: E }));
  }
  assert.deepEqual(ident(d1, E), { tv: 1, gen: 4, status: 'active' });
});

test('SU12 suspend and reinstate: void counts are exact, and the status, generation and version are checked before commit', async () => {
  const d1 = await world();
  await initialize(d1, KIND_B, D);
  await appoint(d1, A, C, 'steward');
  await appoint(d1, D, C, 'steward', KIND_B);
  await enrollCode(d1, C);
  await enrollCode(d1, C, KIND_B);
  await roleCode(d1, A, C);
  const run = (edit) => suspendIdentity(rewriting(d1, edit), ENV, OS, { rid: C, reason: 'security', gen: 0, nonce: nonce() });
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
  // Labelled: 0004's void, record and identity rules dropped; the runner's counted effects and post-conditions still
  // abort each, including a transition that leaves the generation or moves the version.
  d1.raw.exec('DROP TRIGGER coord_code_voids_insert_matches; DROP TRIGGER coord_suspensions_insert_matches; '
    + 'DROP TRIGGER coord_identities_transition; DROP TRIGGER coord_suspensions_end_matches');
  // The version moved by one, so 0002's step rule allows it. Qualified: in UPDATE ... FROM an unqualified tv is ambiguous
  // (coord_events has one), an SQL error that stops the batch before any rule is reached.
  const moved = (to) => (s) => s.replace(`SET status = '${to}', gen = ev.gen`, `SET status = '${to}', gen = ev.gen, tv = coord_identities.tv + 1`);
  for (const [why, edit] of [...variants,
    ['both short alike', (s) => shorter(s).replace(guardCount, '(SELECT count(*) - 1 FROM coord_voidable WHERE rid = $1 AND kind IS NULL)')],
    ['the generation left', (s) => s.replace("SET status = 'suspended', gen = ev.gen", "SET status = 'suspended'")],
    ['the generation twice', (s) => s.replace("SET status = 'suspended', gen = ev.gen", "SET status = 'suspended', gen = ev.gen + 1")],
    ['the version moved', moved('suspended')],
    ['another status', (s) => s.replace("SET status = 'suspended', gen = ev.gen", "SET status = 'revoked', gen = ev.gen")],
    ['another reason recorded', (s) => s.replace(/ev\.subject, \?\d+, ev\.at, ev\.id/, "ev.subject, 'other', ev.at, ev.id")],
    ['another time recorded', (s) => s.replace(/ev\.subject, (\?\d+), ev\.at, ev\.id/, 'ev.subject, $1, ev.at + 1, ev.id')]]) {
    await unchanged(d1, () => run(edit), UNKNOWN, undefined, `runner: ${why}`);
  }
  // The moved version, valid SQL, reaches the post-condition, which refuses it.
  const seen = [];
  await unchanged(d1, () => suspendIdentity(recording(d1, moved('suspended'), seen), ENV, OS, { rid: C, reason: 'security', gen: 0,
    nonce: nonce() }), UNKNOWN, undefined, 'runner: the version moved, its reason');
  assert.deepEqual(seen, POST_REFUSED);
  const out = await applied(run((s) => s));
  assert.equal(count(d1, 'coord_code_voids'), 3);
  const back = (edit) => reinstateIdentity(rewriting(d1, edit), ENV, OS, { rid: C, suspension_id: out.suspension_id, nonce: nonce() });
  for (const [why, edit] of [['the generation left', (s) => s.replace("SET status = 'active', gen = ev.gen", "SET status = 'active'")],
    ['the version moved', moved('active')],
    ['the record left live', (s) => s.replace('SET reinstated_at = ev.at, reinstate_event = ev.id', 'SET reason = reason')]]) {
    await unchanged(d1, () => back(edit), UNKNOWN, undefined, `reinstate: ${why}`);
  }
  const back2 = [];
  await unchanged(d1, () => reinstateIdentity(recording(d1, moved('active'), back2), ENV, OS, { rid: C, suspension_id: out.suspension_id,
    nonce: nonce() }), UNKNOWN, undefined, 'reinstate: the version moved, its reason');
  assert.deepEqual(back2, POST_REFUSED);
  assert.equal((await back((s) => s)).internal.outcome, 'applied');
  assert.deepEqual(ident(d1, C), { tv: 1, gen: 2, status: 'active' });
});

test('SU13 suspend and reinstate: the operator\'s secret, nonces and reasons are never answered; the reason is stored on its record only', async () => {
  const d1 = await world();
  const seen = [];
  const nonces = [];
  const keep = async (promise) => { const out = await promise; seen.push(out); return out; };
  const n = () => { const x = nonce(); nonces.push(x); return x; };
  const s = (await keep(suspendIdentity(d1, ENV, OS, { rid: C, reason: 'holder_request', gen: 0, nonce: n() }))).external.suspension_id;
  await keep(suspendIdentity(d1, ENV, OS, { rid: C, reason: 'holder_request', gen: 1, nonce: n() })); // refused
  await keep(suspendIdentity(d1, ENV, `${OS.slice(0, -1)}0`, { rid: C, reason: 'legal', gen: 1, nonce: n() })); // refused
  await keep(reinstateIdentity(d1, ENV, OS, { rid: C, suspension_id: s, nonce: n() }));
  await keep(reinstateIdentity(d1, ENV, OS, { rid: C, suspension_id: s, nonce: n() })); // refused
  const dump = d1.dump();
  for (const secret of [RS, BS, OS, OS.slice(0, 32), ...nonces]) {
    assert.ok(!dump.includes(secret));
    for (const out of seen) assert.ok(!JSON.stringify(out).includes(secret));
  }
  for (const out of seen) assert.ok(!/holder_request|legal/.test(JSON.stringify(out)));
  assert.deepEqual(seen.filter((o) => !o.internal.ok).map((o) => o.external),
    [refused('already_suspended'), refused('unauthorized'), refused('suspension_not_found')]);
  for (const out of seen.filter((o) => o.internal.ok)) assert.deepEqual(Object.keys(out.external).sort(), ['ok', 'replay', 'rid', 'suspension_id']);
  assert.deepEqual(rows(d1, 'SELECT reason FROM coord_suspensions'), [{ reason: 'holder_request' }]);
  assert.ok(!rows(d1, "SELECT name FROM pragma_table_info('coord_events')").some((c) => /reason/.test(c.name)));
});

test('SU14 coord-suspend.js: its imports, the operator alone, its two actions, its secret named once, no logging or other clocks, off every route', () => {
  const dir = new URL('../public/_worker.js/', import.meta.url);
  const source = (f) => readFileSync(new URL(f, dir), 'utf8');
  const text = source('coord-suspend.js');
  assert.deepEqual([...text.matchAll(/from\s+['"]\.\/([\w.-]+)['"]/g)].map((m) => m[1]).sort(), ['config.js', 'coord-authority.js',
    'coord-codes.js', 'coord-fields.js', 'coord-ids.js', 'coord-keys.js', 'coord-op.js', 'coord-voids.js']); // no research credential
  assert.doesNotMatch(text, /console\.|\bfetch\(|RELAY_KV|headers\.get|\bbearer\(|Date\.now|RESEARCH_TOKEN_SECRET|plsr1|COORD_BOOTSTRAP_SECRET/);
  assert.doesNotMatch(text, /\bOR\s+(IGNORE|REPLACE)\b|ON\s+CONFLICT|\bREPLACE\s+INTO/i);
  assert.doesNotMatch(text, /unixepoch\(|\b(datetime|julianday|strftime|date|time)\(|CURRENT_(TIME|DATE|TIMESTAMP)/i);
  assert.doesNotMatch(text, /\bBOOTSTRAP\b|\bENROLLMENT\b|actorCheck|credentialMinter/);
  assert.deepEqual([...text.matchAll(/action: '(\w+)'/g)].map((m) => m[1]).sort(), ['reinstate', 'suspend']);
  assert.equal([...text.matchAll(/by: OPERATOR, scope: IDENTITY/g)].length, 2);
  assert.equal([...text.matchAll(/'COORD_OPERATOR_SECRET'/g)].length, 1);
  assert.ok(text.split('\n').length <= 300);
  const reached = new Set();
  for (const todo = ['index.js']; todo.length;) {
    const f = todo.pop();
    if (reached.has(f)) continue;
    reached.add(f);
    for (const m of source(f).matchAll(/\bfrom\s+['"]\.\/([\w.-]+\.js)['"]/g)) todo.push(m[1]);
  }
  assert.ok(reached.has('relay.js') && reached.has('coord.js'));
  assert.ok(!reached.has('coord-suspend.js'));
});

test('SU15 suspend and reinstate: the operator\'s secret first, then exactly the request\'s fields; any other form is refused whole before any store call', async () => {
  const d1 = await world();
  const valid = { rid: C, reason: 'security', gen: 0, nonce: nonce() };
  // Scope, version, revision, record and actor fields a suspension does not have.
  const suspending = otherForms(valid, { kind: KIND_A, scope: 'kind', tv: 1, rev: 0, suspension_id: NO_SUSPENSION,
    restriction_id: `x_${'0'.repeat(32)}`, subject: D, actor: 'operator' });
  const reinstating = { rid: C, suspension_id: NO_SUSPENSION, nonce: nonce() };
  const early = otherForms(reinstating, { gen: 1 });
  // A proxy counts every look at an input.
  let looks = 0;
  const watched = (target) => new Proxy(target, Object.fromEntries(['get', 'has', 'ownKeys', 'getOwnPropertyDescriptor',
    'getPrototypeOf'].map((trap) => [trap, (...a) => { looks += 1; return Reflect[trap](...a); }])));
  // A wrong, absent or unconfigured secret: the authentication refusal for every form, and no input is ever looked at.
  for (const [secret, env, error] of [[BS, ENV, 'unauthorized'], [undefined, ENV, 'unauthorized'],
    [OS, { ...ENV, COORD_OPERATOR_SECRET: undefined }, 'coord_not_configured']]) {
    for (const [why, input] of suspending.forms) {
      await unchanged(d1, () => suspendIdentity(d1, env, secret, input), refused(error), 0, `${error}: ${why}`);
    }
    for (const [why, input] of early.forms) {
      await unchanged(d1, () => reinstateIdentity(d1, env, secret, input), refused(error), 0, `${error}: ${why}`);
    }
    await unchanged(d1, () => suspendIdentity(d1, env, secret, watched({ ...valid })), refused(error), 0, error);
    await unchanged(d1, () => reinstateIdentity(d1, env, secret, watched({ ...reinstating })), refused(error), 0, error);
  }
  assert.deepEqual([looks, suspending.reads.n, early.reads.n], [0, 0, 0]);
  // Authenticated: every other form is bad_request; the input is now looked at, and an extra field is still refused.
  for (const [why, input] of suspending.forms) await refusedWhole(d1, () => suspendIdentity(d1, ENV, OS, input), why);
  await refusedWhole(d1, () => suspendIdentity(d1, ENV, OS, watched({ ...valid, zz_marker_field: 1 })), 'watched');
  assert.ok(looks > 0);
  assert.equal(suspending.reads.n, 0);
  // Sent exactly, as a JSON body parses, with the same nonce: it applies, so no refused request left anything behind,
  // and the fingerprint covers the request's own fields only.
  const out = await suspendIdentity(d1, ENV, OS, JSON.parse(JSON.stringify(valid)));
  assert.equal(out.internal.outcome, 'applied', JSON.stringify(out.external));
  assert.equal(count(d1, 'coord_events', "action = 'suspend'"), 1);
  assert.equal(get(d1, 'SELECT fingerprint FROM coord_events WHERE id = ?1', out.internal.event.id).fingerprint,
    await requestFingerprint({ action: 'suspend', principal: 'operator', scope: 'identity', params: { rid: C, reason: 'security', gen: 0 } }));
  const s = out.external.suspension_id;
  // The reinstatement: its record named by id, never a generation, reason or scope.
  const ending = { rid: C, suspension_id: s, nonce: nonce() };
  const ends = otherForms(ending, { gen: 1, reason: 'security', kind: KIND_A, scope: 'identity', tv: 1,
    restriction_id: `x_${'0'.repeat(32)}`, subject: D, actor: 'operator' });
  for (const [why, input] of ends.forms) await refusedWhole(d1, () => reinstateIdentity(d1, ENV, OS, input), why);
  assert.equal(ends.reads.n, 0);
  assert.deepEqual([liveSuspension(d1, C), ident(d1, C)], [s, { tv: 1, gen: 1, status: 'suspended' }]);
  // A frozen object with no prototype and exactly the fields is a plain request: it applies, with the same nonce.
  const back = await reinstateIdentity(d1, ENV, OS, Object.freeze(Object.assign(Object.create(null), ending)));
  assert.deepEqual(back.external, { ok: true, replay: false, rid: C, suspension_id: s });
  assert.deepEqual([liveSuspension(d1, C), ident(d1, C)], [null, { tv: 1, gen: 2, status: 'active' }]);
});
