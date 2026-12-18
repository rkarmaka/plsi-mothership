// Kind restriction and its lift (008D.2) over the node:sqlite D1 fake (d1.js): the restriction's event, voids and
// record (RS1), the caller's authority and standing (RS2), the target, reason, expected revision and form (RS3),
// last-steward protection and competing removals (RS4), lifting by exact id (RS5), voids that never revive (RS6), replays
// under current authority (RS7), identity-wide operations left open (RS8), what is stored and answered (RS9), stale
// requests and committed replays across later changes (RS10, RS11), atomicity at every statement and lost responses
// (RS12), exact void counts and post-conditions (RS13), the module's source (RS14), and strict request fields (RS15).
// Kinds kind_a to kind_c are synthetic, registered by these tests only (kind_c is never initialized); secrets, ids and
// handles are synthetic. Every world starts with kind_a initialized through the operations, its first steward A. Roles,
// codes, restrictions, lifts, suspensions, reinstatements and self-revocations go through the operations. Rotation is
// 008D.3: where a test needs a rotated identity it uses the event-backed fixture (coord-states.js) and says so. That
// shows the state a rotation leaves, never the rotation operation.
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
import { cancelStewardCode, issueBootstrapCode, issueRoleCode, issueStewardEnrollmentCode }
  from '../public/_worker.js/coord-issue.js';
import { redeemRoleCode, revokeRole } from '../public/_worker.js/coord-roles.js';
import { enroll, recoverEnrollment } from '../public/_worker.js/coord-enroll.js';
import { liftRestriction, restrictIdentity } from '../public/_worker.js/coord-restrict.js';
import { reinstateIdentity, suspendIdentity } from '../public/_worker.js/coord-suspend.js';
import { revokeIdentity } from '../public/_worker.js/coord-revoke.js';
import { credential, identity } from '../public/_worker.js/research-auth.js';

const T0 = 1_700_000_000;
const sha = (s) => createHash('sha256').update(s).digest('hex');
const RS = sha('synthetic research token secret, restriction tests only');
const BS = sha('synthetic bootstrap secret, restriction tests only');
const OS = sha('synthetic operator secret, restriction tests only');
const ENV = Object.freeze({ RESEARCH_TOKEN_SECRET: RS, COORD_BOOTSTRAP_SECRET: BS, COORD_OPERATOR_SECRET: OS });
const rid = (s) => `r_${sha(`restriction test rid ${s}`).slice(0, 32)}`;
const [A, B, C, D, E, F] = ['a', 'b', 'c', 'd', 'e', 'f'].map(rid);
const [KIND_A, KIND_B, KIND_C] = ['kind_a', 'kind_b', 'kind_c'];
const nonce = () => randomBytes(16).toString('hex');
const refused = (error) => ({ ok: false, error });
const UNKNOWN = refused('outcome_unknown');
// The lifecycle fields of a restriction or lift event (migration 0004): no suspension, generation or version; and no
// project field (migration 0005, 008E.1a).
const NO_IDENTITY_FIELDS = Object.freeze({ role: null, code_id: null, grant_id: null, suspension_id: null, gen: null, tv: null,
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
const state = (d1, codeId) => get(d1, 'SELECT state FROM coord_codes WHERE id = ?1', codeId).state;
// The effective roles of a kind, as handle:role, sorted.
const effective = (d1, kind = KIND_A) => d1.raw.prepare("SELECT i.handle || ':' || r.role AS x FROM coord_effective_roles AS r "
  + 'JOIN coord_identities AS i ON i.rid = r.rid WHERE r.kind = ?1 ORDER BY x').all(kind).map((r) => r.x);
const liveGrant = (d1, r, role, kind = KIND_A) =>
  get(d1, 'SELECT id FROM coord_roles WHERE rid = ?1 AND role = ?2 AND kind = ?3 AND ended_at IS NULL', r, role, kind)?.id ?? null;
// The target's restriction revision in the kind, and its live restriction there, as an authorized read will give them.
const revision = (d1, r, kind = KIND_A) => get(d1, 'SELECT count(*) + count(lifted_at) AS n FROM coord_kind_restrictions '
  + 'WHERE rid = ?1 AND kind = ?2', r, kind).n;
const live = (d1, r, kind = KIND_A) => get(d1, 'SELECT id FROM coord_kind_restrictions WHERE rid = ?1 AND kind = ?2 '
  + 'AND lifted_at IS NULL', r, kind)?.id ?? null;
const NO_RESTRICTION = `x_${'0'.repeat(32)}`;

async function initialize(d1, kind, r) {
  const b = await issueBootstrapCode(d1, ENV, BS, { kind, rid: r, nonce: nonce() });
  const out = await redeemBootstrapCode(d1, await cred(r), { kind, code: b.external.code, nonce: nonce() });
  assert.equal(out.internal.outcome, 'applied');
  return out.internal.event.grant_id;
}
async function world() {
  const d1 = fakeD1({ schema: "INSERT INTO coord_kinds (kind) VALUES ('kind_a'), ('kind_b'), ('kind_c');" });
  d1.control.now = T0;
  for (const [r, h] of [[A, 'alice'], [B, 'bob'], [C, 'carol'], [D, 'dave'], [E, 'erin'], [F, 'frank']]) states.addIdentity(d1, r, h);
  d1.grantA = await initialize(d1, KIND_A, A);
  d1.control.calls = 0;
  return d1;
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
const enrolling = async (d1, code, handle) => {
  const recovery = nonce();
  const req = { code, handle, nonce: nonce(), commitment: await recoveryCommitment(recovery) };
  const out = await enroll(d1, ENV, new Headers(), req);
  assert.equal(out.internal.outcome, 'applied', JSON.stringify(out.external));
  return { rid: out.external.rid, recovery: { code, handle, recovery } };
};

// The operations, each with a fresh nonce unless the input names one. A restriction expects the target's current
// revision unless the input names `rev` (even undefined); a lift names the target's live restriction unless the input
// names `restriction_id`: what a client reads before it sends.
async function restrict(d1, by, input = {}, tv = 1) {
  const x = { kind: KIND_A, reason: 'conduct', nonce: nonce(), ...input };
  if (!('rev' in input)) x.rev = typeof x.rid === 'string' && typeof x.kind === 'string' ? revision(d1, x.rid, x.kind) : 0;
  return restrictIdentity(d1, await cred(by, tv), x);
}
async function lift(d1, by, input = {}, tv = 1) {
  const x = { kind: KIND_A, nonce: nonce(), ...input };
  if (!('restriction_id' in input)) {
    x.restriction_id = (typeof x.rid === 'string' && typeof x.kind === 'string' && live(d1, x.rid, x.kind)) || NO_RESTRICTION;
  }
  return liftRestriction(d1, await cred(by, tv), x);
}
const applied = async (promise) => {
  const out = await promise;
  assert.equal(out.internal.outcome, 'applied', JSON.stringify(out.external));
  return out.external;
};
const suspend = (d1, r) => applied(suspendIdentity(d1, ENV, OS, { rid: r, reason: 'security', gen: ident(d1, r).gen, nonce: nonce() }));
const reinstate = (d1, r) => applied(reinstateIdentity(d1, ENV, OS, { rid: r, nonce: nonce(),
  suspension_id: get(d1, 'SELECT id FROM coord_suspensions WHERE rid = ?1 AND reinstated_at IS NULL', r).id }));
const revokeSelf = async (d1, r, tv = 1) => applied(revokeIdentity(d1, await cred(r, tv), { tv, gen: ident(d1, r).gen, nonce: nonce() }));

// Bindings: a response lost after commit, a call that never reached the store, a competitor that commits after the
// operation's checks before the store and before its batch runs, and one that rewrites the SQL the operation sends.
const losing = (d1) => ({ prepare: (s) => d1.prepare(s), batch: async (l) => { await d1.batch(l); throw new Error('lost'); } });
const unsent = (d1) => ({ prepare: (s) => d1.prepare(s), batch: async () => { throw new Error('unreachable'); } });
const late = (d1, first) => ({ prepare: (s) => d1.prepare(s), batch: async (l) => { await first(); return d1.batch(l); } });
const rewriting = (d1, change) => ({ prepare: (s) => d1.prepare(change(s)), batch: (l) => d1.batch(l) });
// Rewrites the guard and its diagnosis only, never an effect or the post-conditions.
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

// A refusal: its fixed answer, every table as it was (so no event), and optionally the number of store calls.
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

test('RS1 restrict: one event voids the target\'s codes in the kind, then records the restriction; nothing outside the kind changes', async () => {
  const d1 = await world();
  await initialize(d1, KIND_B, D);
  await appoint(d1, A, C, 'steward');
  await appoint(d1, D, C, 'steward', KIND_B);
  const x = {
    ea: (await enrollCode(d1, C)).code_id, // through C's live grant in kind_a
    ra: (await roleCode(d1, C, E)).code_id, // likewise, bound to E
    qa: (await roleCode(d1, A, C)).code_id, // bound to C, through A's grant
    eb: (await enrollCode(d1, C, KIND_B)).code_id, // kind_b: untouched
    aa: (await enrollCode(d1, A)).code_id, // another steward's
  };
  const outstanding = count(d1, 'coord_codes', "state = 'outstanding'");
  assert.equal(outstanding, 5);
  const n = nonce();
  const out = await restrictIdentity(d1, await cred(A), { kind: KIND_A, rid: C, reason: 'conduct', rev: 0, nonce: n });
  const answer = out.external;
  assert.deepEqual(Object.keys(answer).sort(), ['kind', 'ok', 'replay', 'restriction_id', 'rid']);
  assert.deepEqual({ ...answer, restriction_id: null }, { ok: true, replay: false, kind: KIND_A, rid: C, restriction_id: null });
  assert.ok(isId('x', answer.restriction_id));
  const ev = out.internal.event;
  assert.deepEqual({ ...ev, id: null }, { id: null, at: T0, actor: A, subject: C, kind: KIND_A, ...NO_IDENTITY_FIELDS,
    restriction_id: answer.restriction_id, voided: 3 });
  assert.deepEqual(get(d1, 'SELECT action, fingerprint FROM coord_events WHERE id = ?1', ev.id), { action: 'restrict',
    fingerprint: await requestFingerprint({ action: 'restrict', principal: A, scope: 'kind:kind_a',
      params: { rid: C, reason: 'conduct', rev: 0 } }) });
  // The record, made by the event after its voids, with the reason; the voids, exactly C's set in kind_a, at its time.
  assert.deepEqual(rows(d1, 'SELECT * FROM coord_kind_restrictions'), [{ id: answer.restriction_id, rid: C, kind: KIND_A,
    reason: 'conduct', restricted_at: T0, restrict_event: ev.id, lifted_at: null, lift_event: null }]);
  assert.deepEqual(voidsOf(d1, ev.id), sorted([x.ea, x.ra, x.qa]));
  assert.deepEqual(rows(d1, 'SELECT DISTINCT at, event_id FROM coord_code_voids'), [{ at: T0, event_id: ev.id }]);
  assert.deepEqual(voidable(d1, C, KIND_A), []);
  // Codes keep their state; kind_b and another steward's codes are untouched.
  assert.equal(count(d1, 'coord_codes', "state = 'outstanding'"), outstanding);
  assert.deepEqual(voidable(d1, C, KIND_B), [x.eb]);
  assert.equal(count(d1, 'coord_code_voids', `code_id IN ('${x.eb}', '${x.aa}')`), 0);
  // C's authority goes in kind_a only; its grants stay recorded and live; its identity-wide state is untouched.
  assert.deepEqual(effective(d1), ['alice:steward']);
  assert.deepEqual(effective(d1, KIND_B), ['carol:steward', 'dave:steward']);
  assert.equal(count(d1, 'coord_roles', `rid = '${C}' AND ended_at IS NULL`), 2);
  assert.deepEqual(ident(d1, C), { tv: 1, gen: 0, status: 'active' });
  assert.equal(revision(d1, C), 1);
  assert.equal(revision(d1, C, KIND_B), 0);
});

test('RS2 restrict and lift: only an effective steward of the kind, current, active and unrestricted there; never across kinds', async () => {
  const d1 = await world();
  await initialize(d1, KIND_B, D);
  await appoint(d1, A, B); // a reviewer of kind_a
  await appoint(d1, A, F, 'steward'); // a second steward of kind_a
  const refusals = (target, lifting) => [
    [(by, i) => (lifting ? lift(d1, by, { rid: target, ...i }) : restrict(d1, by, { rid: target, ...i })), B, {}, 'not_steward'], // a reviewer
    [(by, i) => (lifting ? lift(d1, by, { rid: target, ...i }) : restrict(d1, by, { rid: target, ...i })), E, {}, 'not_steward'], // no role
    [(by, i) => (lifting ? lift(d1, by, { rid: target, ...i }) : restrict(d1, by, { rid: target, ...i })), D, {}, 'not_steward'], // another kind's
    [(by, i) => (lifting ? lift(d1, by, { rid: target, ...i }) : restrict(d1, by, { rid: target, ...i })), A, { kind: KIND_B }, 'not_steward'],
    // kind_c is registered but not initialized: nobody is a steward there.
    [(by, i) => (lifting ? lift(d1, by, { rid: target, ...i }) : restrict(d1, by, { rid: target, ...i })), A, { kind: KIND_C }, 'not_steward'],
    [(by, i) => (lifting ? lift(d1, by, { rid: target, ...i }) : restrict(d1, by, { rid: target, ...i })), A, { kind: 'kind_z' }, 'kind_unsupported'],
  ];
  for (const [run, by, input, error] of refusals(C, false)) await unchanged(d1, () => run(by, input), refused(error), undefined, `restrict ${error}`);
  const x = (await applied(restrict(d1, A, { rid: C }))).restriction_id;
  for (const [run, by, input, error] of refusals(C, true)) {
    await unchanged(d1, () => run(by, { restriction_id: x, ...input }), refused(error), undefined, `lift ${error}`);
  }
  // A restriction in kind_a binds D there only: D still restricts in kind_b, where it is a steward.
  await applied(restrict(d1, A, { rid: D }));
  await applied(restrict(d1, D, { rid: E, kind: KIND_B }));
  // The caller's own standing, inside the transaction. Restricted in kind_a by F: refused there.
  const own = await applied(restrict(d1, F, { rid: A }));
  await unchanged(d1, () => restrict(d1, A, { rid: E }), refused('identity_restricted'));
  await unchanged(d1, () => lift(d1, A, { rid: C }), refused('identity_restricted'));
  await unchanged(d1, () => lift(d1, A, { rid: A, restriction_id: own.restriction_id }), refused('identity_restricted')); // nor its own
  await applied(lift(d1, F, { rid: A }));
  // Suspended by the operator, then reinstated.
  await suspend(d1, A);
  await unchanged(d1, () => restrict(d1, A, { rid: E }), refused('identity_suspended'));
  await unchanged(d1, () => lift(d1, A, { rid: C }), refused('identity_suspended'));
  await reinstate(d1, A);
  // Rotated (fixture: rotation is 008D.3): the superseded credential is refused, the current one acts.
  states.rotate(d1, A);
  await unchanged(d1, () => restrict(d1, A, { rid: E }), refused('credential_outdated'));
  await unchanged(d1, () => lift(d1, A, { rid: C }), refused('credential_outdated'));
  await unchanged(d1, () => restrict(d1, A, { rid: E }, 3), refused('unauthorized'));
  await applied(restrict(d1, A, { rid: E }, 2));
  // Permanently revoked.
  await revokeSelf(d1, A, 2);
  await unchanged(d1, () => lift(d1, A, { rid: C }, 2), refused('identity_revoked'));
  await unchanged(d1, () => restrict(d1, A, { rid: B }, 2), refused('identity_revoked'));
  assert.deepEqual(effective(d1), ['bob:reviewer', 'frank:steward']);
  assert.equal(live(d1, C), x); // nothing above lifted it
});

test('RS3 restrict: the target, the reason, the expected revision and the form; a refusal changes nothing', async () => {
  const d1 = await world();
  await appoint(d1, A, B, 'steward');
  // The form, before any store call: kind, rid, reason format, revision and nonce; then a reason not on the list.
  const form = [
    ...[{ kind: 'Kind_A' }, { kind: undefined }, { kind: 'a'.repeat(33) }, { rid: 'r_1' }, { rid: undefined }, { rid: C.toUpperCase() },
      { nonce: 'x' }, { nonce: undefined }, { nonce: nonce().toUpperCase() }],
    ...['', 'Conduct', 'con duct', 'conduct1', 'a'.repeat(33), 1, null, undefined, ['conduct'], 'conduct\n']
      .map((reason) => ({ reason })),
    ...[-1, 1.5, '0', null, undefined, Number.MAX_SAFE_INTEGER + 1, NaN, Infinity, 2n].map((rev) => ({ rev })),
  ];
  for (const input of form) {
    const why = Object.entries(input).map(([k, v]) => `${k}=${String(v)}`).join();
    await unchanged(d1, () => restrict(d1, A, { rid: C, ...input }), refused('bad_request'), 0, why);
  }
  // Well formed but not on the restriction list: refused before any store call. The suspension list is a separate one.
  for (const reason of ['spam', 'legal', 'holder_request', 'a'.repeat(32), 'conduct_']) {
    await unchanged(d1, () => restrict(d1, A, { rid: C, reason }), refused('reason_unsupported'), 0, reason);
  }
  assert.deepEqual(COORD.reasons.restriction, ['conduct', 'security', 'inactive', 'error', 'other']);
  // The target: never the caller, an existing identity, and not permanently revoked (L15).
  await unchanged(d1, () => restrict(d1, A, { rid: A }), refused('target_self'));
  await unchanged(d1, () => restrict(d1, A, { rid: rid('nobody') }), refused('target_ineligible'));
  await revokeSelf(d1, F);
  await unchanged(d1, () => restrict(d1, A, { rid: F }), refused('target_ineligible'));
  // A suspended identity may be restricted: its codes were voided by its suspension, so this voids none.
  await suspend(d1, E);
  const onSuspended = await restrict(d1, A, { rid: E });
  assert.equal(onSuspended.internal.outcome, 'applied');
  assert.equal(onSuspended.internal.event.voided, 0);
  // The expected revision: a mismatch is state_changed; the current one while restricted is already_restricted.
  for (const rev of [1, 2, 999]) await unchanged(d1, () => restrict(d1, A, { rid: C, rev }), refused('state_changed'), undefined, `rev ${rev}`);
  await applied(restrict(d1, A, { rid: C, rev: 0 }));
  await unchanged(d1, () => restrict(d1, B, { rid: C, rev: 1 }), refused('already_restricted'));
  for (const rev of [0, 2]) await unchanged(d1, () => restrict(d1, B, { rid: C, rev }), refused('state_changed'));
  // Every listed reason is accepted and recorded on the record; each restriction and each lift moves the revision on.
  for (const [i, reason] of COORD.reasons.restriction.entries()) {
    const r = await applied(restrict(d1, B, { rid: D, reason, rev: 2 * i }));
    assert.equal(get(d1, 'SELECT reason FROM coord_kind_restrictions WHERE id = ?1', r.restriction_id).reason, reason);
    await applied(lift(d1, A, { rid: D }));
  }
  assert.equal(revision(d1, D), 2 * COORD.reasons.restriction.length);
  // A restriction id already taken: id_collision, nothing written (the first draw of the operation is its id).
  await withDraw(1, () => applied(restrict(d1, A, { rid: D })));
  await applied(lift(d1, A, { rid: D }));
  await unchanged(d1, () => withDraw(1, () => restrict(d1, A, { rid: D })), refused('id_collision'));
});

test('RS4 restrict: the last effective steward is never restricted, by an explicit guard and a post-condition; competing removals interleaved', async () => {
  // The guard is implied by the ones before it (the caller is an effective steward other than the target), so it is
  // reached here with the steward check blinded in the guard and its diagnosis: E, no steward, against A, the only one.
  const d1 = await world();
  const steward = /EXISTS \(SELECT 1 FROM coord_effective_roles WHERE rid = \?\d+ AND role = 'steward' AND kind = \?\d+\)/g;
  const remains = /EXISTS \(SELECT 1 FROM coord_effective_roles WHERE kind = \?\d+ AND role = 'steward' AND rid IS NOT \?\d+\)/g;
  const noSteward = rewriting(d1, inGuard((s) => s.replace(steward, '1')));
  await unchanged(d1, async () => restrictIdentity(noSteward, await cred(E), { kind: KIND_A, rid: A, reason: 'conduct', rev: 0, nonce: nonce() }),
    refused('last_steward'));
  // Both blinded in the guard: the post-condition still refuses to commit a kind with no effective steward.
  const blind = rewriting(d1, inGuard((s) => s.replace(steward, '1').replace(remains, '1')));
  await unchanged(d1, async () => restrictIdentity(blind, await cred(E), { kind: KIND_A, rid: A, reason: 'conduct', rev: 0, nonce: nonce() }),
    UNKNOWN);
  assert.deepEqual(effective(d1), ['alice:steward']);
  // Competing removals, interleaved: each change's guards read the state the other left.
  const pair = async () => { const w = await world(); w.gB = await appoint(w, A, B, 'steward'); return w; };
  let w = await pair();
  let first;
  // Each restricts the other: the second caller is restricted by then.
  let second = await restrictIdentity(late(w, async () => { first = await restrict(w, A, { rid: B }); }), await cred(B),
    { kind: KIND_A, rid: A, reason: 'conduct', rev: 0, nonce: nonce() });
  assert.equal(first.internal.outcome, 'applied');
  assert.deepEqual(second.external, refused('identity_restricted'));
  assert.deepEqual(effective(w), ['alice:steward']);
  // A restricts B while B revokes A's steward grant: B first, so A is no steward by then.
  w = await pair();
  second = await restrictIdentity(late(w, async () => {
    first = await revokeRole(w, await cred(B), { kind: KIND_A, rid: A, role: 'steward', grant_id: w.grantA, nonce: nonce() });
  }), await cred(A), { kind: KIND_A, rid: B, reason: 'conduct', rev: 0, nonce: nonce() });
  assert.equal(first.internal.outcome, 'applied');
  assert.deepEqual(second.external, refused('not_steward'));
  assert.deepEqual(effective(w), ['bob:steward']);
  // Two stewards restrict the same target, both built against revision 0: the second finds the state changed.
  w = await pair();
  second = await restrictIdentity(late(w, async () => { first = await restrict(w, B, { rid: C, rev: 0 }); }), await cred(A),
    { kind: KIND_A, rid: C, reason: 'security', rev: 0, nonce: nonce() });
  assert.equal(first.internal.outcome, 'applied');
  assert.deepEqual(second.external, refused('state_changed'));
  assert.deepEqual(rows(w, 'SELECT reason FROM coord_kind_restrictions'), [{ reason: 'conduct' }]);
  // The operator suspends B while A restricts B: the suspension first, so B's revision is unchanged and A applies.
  w = await pair();
  const x = await restrictIdentity(late(w, async () => {
    first = await suspendIdentity(w, ENV, OS, { rid: B, reason: 'security', gen: 0, nonce: nonce() });
  }), await cred(A), { kind: KIND_A, rid: B, reason: 'conduct', rev: 0, nonce: nonce() });
  assert.equal(first.internal.outcome, 'applied');
  assert.equal(x.internal.outcome, 'applied');
  assert.deepEqual(effective(w), ['alice:steward']);
});

test('RS5 lift: exactly the named live restriction, by any steward of the kind; a foreign, lifted or reused request lifts nothing', async () => {
  const d1 = await world();
  await initialize(d1, KIND_B, D);
  await appoint(d1, A, B, 'steward');
  const x1 = (await applied(restrict(d1, A, { rid: C }))).restriction_id;
  const xb = (await applied(restrict(d1, D, { rid: C, kind: KIND_B }))).restriction_id;
  const xe = (await applied(restrict(d1, A, { rid: E }))).restriction_id;
  // The form, before any store call: a missing or malformed restriction id among them.
  for (const input of [{ restriction_id: undefined }, { restriction_id: 'x_1' }, { restriction_id: x1.replace('x_', 's_') },
    { restriction_id: x1.toUpperCase() }, { restriction_id: x1.slice(0, -1) }, { rid: 'r_1' }, { kind: 'Kind_A' }, { nonce: 1 }]) {
    await unchanged(d1, () => lift(d1, A, { rid: C, restriction_id: x1, ...input }), refused('bad_request'), 0, JSON.stringify(input));
  }
  // Another identity's restriction, C's in another kind, or no restriction at all: restriction_not_found.
  for (const [input, why] of [[{ restriction_id: xe }, 'E\'s'], [{ restriction_id: xb }, 'kind_b\'s'],
    [{ restriction_id: NO_RESTRICTION }, 'none'], [{ rid: E, restriction_id: x1 }, 'C\'s named for E']]) {
    await unchanged(d1, () => lift(d1, A, { rid: C, ...input }), refused('restriction_not_found'), undefined, why);
  }
  // B lifts A's restriction of C: one event, exactly that record lifted and kept; the other restrictions stay live.
  const n = nonce();
  const out = await lift(d1, B, { rid: C, restriction_id: x1, nonce: n });
  assert.deepEqual(out.external, { ok: true, replay: false, kind: KIND_A, rid: C, restriction_id: x1 });
  const ev = out.internal.event;
  assert.deepEqual({ ...ev, id: null }, { id: null, at: T0, actor: B, subject: C, kind: KIND_A, ...NO_IDENTITY_FIELDS,
    restriction_id: x1, voided: null });
  assert.deepEqual(get(d1, 'SELECT action, fingerprint FROM coord_events WHERE id = ?1', ev.id), { action: 'unrestrict',
    fingerprint: await requestFingerprint({ action: 'unrestrict', principal: B, scope: 'kind:kind_a', params: { rid: C, restriction_id: x1 } }) });
  const record = get(d1, 'SELECT * FROM coord_kind_restrictions WHERE id = ?1', x1);
  assert.deepEqual({ ...record, restrict_event: null }, { id: x1, rid: C, kind: KIND_A, reason: 'conduct', restricted_at: T0,
    restrict_event: null, lifted_at: T0, lift_event: ev.id });
  assert.deepEqual([live(d1, C), live(d1, C, KIND_B), live(d1, E)], [null, xb, xe]);
  assert.equal(revision(d1, C), 2);
  // Lifted already: restriction_not_found. The same nonce with another restriction: request_reused.
  await unchanged(d1, () => lift(d1, A, { rid: C, restriction_id: x1 }), refused('restriction_not_found'));
  await unchanged(d1, () => lift(d1, B, { rid: E, restriction_id: xe, nonce: n }), refused('request_reused'));
  await unchanged(d1, () => lift(d1, A, { rid: C, restriction_id: x1, nonce: n }), refused('request_reused')); // another caller
  assert.equal(live(d1, E), xe);
  // Lifting leaves the kind's authority as the view computes it: E has no role, B and A are stewards.
  assert.deepEqual(effective(d1), ['alice:steward', 'bob:steward']);
});

test('RS6 restrict: voided codes never revive after the lift; they still count and may be cancelled; other codes are untouched', async () => {
  const d1 = await world();
  await appoint(d1, A, C, 'steward');
  const ec = await enrollCode(d1, C); // through C's grant
  const rc = await roleCode(d1, C, D); // through C's grant, bound to D
  const qc = await roleCode(d1, A, C); // bound to C
  const ea = await enrollCode(d1, A); // A's, unrelated
  const r = await applied(restrict(d1, A, { rid: C }));
  assert.deepEqual(voidsOf(d1, get(d1, 'SELECT restrict_event AS e FROM coord_kind_restrictions WHERE id = ?1', r.restriction_id).e),
    sorted([ec.code_id, rc.code_id, qc.code_id]));
  await applied(lift(d1, A, { rid: C }));
  assert.deepEqual(effective(d1), ['alice:steward', 'carol:steward']); // C's authority is back, its codes are not
  const enrolment = async (code) => enroll(d1, ENV, new Headers(), { code, handle: `h${nonce().slice(0, 8)}`, nonce: nonce(),
    commitment: await recoveryCommitment(nonce()) });
  await unchanged(d1, () => enrolment(ec.code), refused('code_invalid'));
  await unchanged(d1, async () => redeemRoleCode(d1, await cred(D), { kind: KIND_A, code: rc.code, nonce: nonce() }), refused('code_invalid'));
  await unchanged(d1, async () => redeemRoleCode(d1, await cred(C), { kind: KIND_A, code: qc.code, nonce: nonce() }), refused('code_invalid'));
  assert.equal((await enrolment(ea.code)).internal.outcome, 'applied'); // unrelated: redeems
  // Still outstanding and still counted (L3): C's grant holds ec, so nine more fill its quota.
  for (const c of [ec, rc, qc]) assert.equal(state(d1, c.code_id), 'outstanding');
  for (let i = 1; i < COORD.quota.enrollmentPerGrant; i += 1) await enrollCode(d1, C);
  await unchanged(d1, async () => issueStewardEnrollmentCode(d1, await cred(C), { kind: KIND_A, nonce: nonce() }), refused('code_quota'));
  // D's one role-code limit holds rc.
  await unchanged(d1, async () => issueRoleCode(d1, await cred(C), { kind: KIND_A, rid: D, role: 'reviewer', nonce: nonce() }),
    refused('code_outstanding'));
  // Cancelling a voided code frees its place; the void stays recorded.
  for (const c of [ec, rc]) {
    assert.equal((await cancelStewardCode(d1, await cred(A), { kind: KIND_A, code_id: c.code_id, nonce: nonce() })).internal.outcome, 'applied');
    assert.equal(state(d1, c.code_id), 'cancelled');
  }
  await enrollCode(d1, C);
  await roleCode(d1, C, D);
  assert.equal(count(d1, 'coord_code_voids'), 3);
});

test('RS7 restrict and lift: a replay is answered from its event under current standing and stewardship; a refused one undoes nothing', async () => {
  const d1 = await world();
  await appoint(d1, A, B, 'steward');
  await appoint(d1, A, F, 'steward');
  const n1 = nonce();
  const n2 = nonce();
  const restricting = { kind: KIND_A, rid: C, reason: 'conduct', rev: 0, nonce: n1 };
  const lost = await restrictIdentity(losing(d1), await cred(A), restricting);
  assert.deepEqual(lost.external, UNKNOWN);
  const x1 = live(d1, C);
  const lifting = { kind: KIND_A, rid: C, restriction_id: x1, nonce: n2 };
  assert.deepEqual((await liftRestriction(losing(d1), await cred(A), lifting)).external, UNKNOWN);
  const ops = [async (tv) => restrictIdentity(d1, await cred(A, tv), restricting), async (tv) => liftRestriction(d1, await cred(A, tv), lifting)];
  const answer = { ok: true, replay: true, kind: KIND_A, rid: C, restriction_id: x1 };
  const events = count(d1, 'coord_events');
  const committed = () => {
    assert.deepEqual(get(d1, 'SELECT lifted_at IS NOT NULL AS lifted, restrict_event IS NOT NULL AS made FROM coord_kind_restrictions WHERE id = ?1', x1),
      { lifted: 1, made: 1 });
    assert.equal(count(d1, 'coord_kind_restrictions', `rid = '${C}'`), 1);
  };
  for (const op of ops) assert.deepEqual((await op(1)).external, answer);
  assert.equal(count(d1, 'coord_events'), events); // no second event
  committed();
  const standing = async (error, tv = 1) => {
    for (const [i, op] of ops.entries()) await unchanged(d1, () => op(tv), refused(error), undefined, `${error} ${i}`);
    committed(); // a refused acknowledgement leaves the earlier change in place
  };
  await applied(restrict(d1, B, { rid: A }));
  await standing('identity_restricted');
  await applied(lift(d1, B, { rid: A }));
  for (const op of ops) assert.deepEqual((await op(1)).external, answer);
  await suspend(d1, A);
  await standing('identity_suspended');
  await reinstate(d1, A);
  states.rotate(d1, A); // fixture: rotation is 008D.3
  await standing('credential_outdated');
  for (const op of ops) assert.deepEqual((await op(2)).external, answer); // the same request, with the current credential
  // A historical event never establishes present authority: once A is no steward, neither change is acknowledged.
  assert.equal((await revokeRole(d1, await cred(B), { kind: KIND_A, rid: A, role: 'steward', grant_id: d1.grantA, nonce: nonce() }))
    .internal.outcome, 'applied');
  await standing('not_steward', 2);
  assert.equal(liveGrant(d1, A, 'steward'), null); // nothing restored
  await revokeSelf(d1, A, 2);
  await standing('identity_revoked', 2);
  assert.equal(count(d1, 'coord_events', "action IN ('restrict', 'unrestrict')"), 4); // A's two, B's of A and its lift
});

test('RS8 restrict: identity-wide operations stay open to a restricted identity: reads, enrollment recovery, the operator, self-revocation', async () => {
  const d1 = await world();
  await initialize(d1, KIND_B, D);
  const g = await enrolling(d1, (await enrollCode(d1, A)).code, 'gail');
  await applied(restrict(d1, A, { rid: g.rid }));
  const read = async (scope) => identity(await cred(g.rid), scope, d1);
  assert.equal((await read({ scope: 'identity' })).rid, g.rid);
  assert.equal((await read({ scope: 'kind', kind: KIND_B })).rid, g.rid);
  const inKind = await read({ scope: 'kind', kind: KIND_A });
  assert.equal(inKind.status, 403);
  assert.deepEqual(await inKind.json(), refused('identity_restricted'));
  // The generation is untouched, so enrollment recovery still works (L9) and the operator's suspension is not stale.
  assert.deepEqual(ident(d1, g.rid), { tv: 1, gen: 0, status: 'active' });
  assert.equal((await recoverEnrollment(d1, ENV, new Headers(), g.recovery)).external.rid, g.rid);
  assert.equal((await suspendIdentity(d1, ENV, OS, { rid: g.rid, reason: 'conduct', gen: 0, nonce: nonce() })).internal.outcome, 'applied');
  await reinstate(d1, g.rid);
  // Self-revocation is not kind-scoped: the restriction does not block it, and its record stays live afterwards.
  const x = live(d1, g.rid);
  assert.equal((await revokeIdentity(d1, await cred(g.rid), { tv: 1, gen: 2, nonce: nonce() })).internal.outcome, 'applied');
  assert.equal(live(d1, g.rid), x);
  // Rotation is 008D.3: that a restriction leaves it open (L9) is tested there.
});

test('RS9 restrict and lift: no nonce, credential, secret or reason is answered; the reason is stored on its record only; refusals are fixed', async () => {
  const d1 = await world();
  const seen = [];
  const nonces = [];
  const keep = async (promise) => { const out = await promise; seen.push(out); return out; };
  const n = () => { const x = nonce(); nonces.push(x); return x; };
  const x = (await keep(restrictIdentity(d1, await cred(A), { kind: KIND_A, rid: C, reason: 'security', rev: 0, nonce: n() })))
    .external.restriction_id;
  await keep(restrictIdentity(d1, await cred(A), { kind: KIND_A, rid: C, reason: 'security', rev: 1, nonce: n() })); // refused
  await keep(liftRestriction(d1, await cred(A), { kind: KIND_A, rid: C, restriction_id: x, nonce: n() }));
  await keep(liftRestriction(d1, await cred(A), { kind: KIND_A, rid: C, restriction_id: x, nonce: n() })); // refused
  await keep(restrictIdentity(d1, await cred(A), { kind: KIND_A, rid: C, reason: 'spam', rev: 2, nonce: n() })); // refused
  const dump = d1.dump();
  for (const s of [RS, BS, OS, ...[A, C].flatMap((r) => [token(r), token(r).split('.')[2]]), ...nonces]) {
    assert.ok(!dump.includes(s));
    for (const out of seen) assert.ok(!JSON.stringify(out).includes(s));
  }
  for (const out of seen) assert.ok(!JSON.stringify(out).includes('security'));
  assert.deepEqual(seen.filter((o) => !o.internal.ok).map((o) => o.external),
    [refused('already_restricted'), refused('restriction_not_found'), refused('reason_unsupported')]);
  for (const out of seen.filter((o) => o.internal.ok)) {
    assert.deepEqual(Object.keys(out.external).sort(), ['kind', 'ok', 'replay', 'restriction_id', 'rid']);
  }
  // The reason is on the record, never on an event: coord_events has no reason column.
  assert.ok(!rows(d1, "SELECT name FROM pragma_table_info('coord_events')").some((c) => /reason/.test(c.name)));
  assert.deepEqual(rows(d1, 'SELECT reason FROM coord_kind_restrictions'), [{ reason: 'security' }]);
});

test('RS10 restrict: a request left unresolved across a restriction and a lift in the same second is stale and never applies', async () => {
  const d1 = await world();
  await appoint(d1, A, B, 'steward');
  const n = nonce();
  const request = { kind: KIND_A, rid: C, reason: 'conduct', rev: 0, nonce: n };
  assert.deepEqual((await restrictIdentity(unsent(d1), await cred(A), request)).external, UNKNOWN);
  await applied(restrict(d1, B, { rid: C }));
  await applied(lift(d1, B, { rid: C }));
  assert.equal(revision(d1, C), 2);
  assert.equal(count(d1, 'coord_events', `at <> ${T0}`), 0); // every change in one second
  await unchanged(d1, async () => restrictIdentity(d1, await cred(A), request), refused('state_changed'));
  // Rebuilt against the current state it is a new request, with a new nonce, and applies.
  const now = await applied(restrict(d1, A, { rid: C, rev: 2 }));
  assert.equal(live(d1, C), now.restriction_id);
});

test('RS11 restrict and lift: a committed request is acknowledged with its own record after later changes; a stale lift never ends a replacement', async () => {
  const d1 = await world();
  await appoint(d1, A, B, 'steward');
  // A's restriction committed, its answer lost; B lifts it and restricts C again.
  const n1 = nonce();
  const first = { kind: KIND_A, rid: C, reason: 'conduct', rev: 0, nonce: n1 };
  assert.deepEqual((await restrictIdentity(losing(d1), await cred(A), first)).external, UNKNOWN);
  const x1 = get(d1, 'SELECT id FROM coord_kind_restrictions').id;
  await applied(lift(d1, B, { rid: C }));
  const x2 = (await applied(restrict(d1, B, { rid: C }))).restriction_id;
  const again = await restrictIdentity(d1, await cred(A), first);
  assert.deepEqual(again.external, { ok: true, replay: true, kind: KIND_A, rid: C, restriction_id: x1 });
  assert.equal(live(d1, C), x2); // untouched
  assert.equal(revision(d1, C), 3);
  await unchanged(d1, async () => restrictIdentity(d1, await cred(A), { ...first, rev: 3 }), refused('request_reused'));
  await unchanged(d1, async () => restrictIdentity(d1, await cred(A), { ...first, reason: 'error' }), refused('request_reused'));
  // An unresolved lift of x2; meanwhile B lifts x2 and restricts C again (x3). Sent again: x3 stays.
  const n2 = nonce();
  const stale = { kind: KIND_A, rid: C, restriction_id: x2, nonce: n2 };
  assert.deepEqual((await liftRestriction(unsent(d1), await cred(A), stale)).external, UNKNOWN);
  await applied(lift(d1, B, { rid: C }));
  const x3 = (await applied(restrict(d1, B, { rid: C }))).restriction_id;
  await unchanged(d1, async () => liftRestriction(d1, await cred(A), stale), refused('restriction_not_found'));
  assert.equal(live(d1, C), x3);
  // A lift of x3 committed with its answer lost; B restricts C again (x4). Sent again: acknowledged naming x3; x4 stays.
  const n3 = nonce();
  const lifting = { kind: KIND_A, rid: C, restriction_id: x3, nonce: n3 };
  assert.deepEqual((await liftRestriction(losing(d1), await cred(A), lifting)).external, UNKNOWN);
  const x4 = (await applied(restrict(d1, B, { rid: C }))).restriction_id;
  assert.deepEqual((await liftRestriction(d1, await cred(A), lifting)).external,
    { ok: true, replay: true, kind: KIND_A, rid: C, restriction_id: x3 });
  assert.equal(live(d1, C), x4);
  await unchanged(d1, async () => liftRestriction(d1, await cred(A), { ...lifting, restriction_id: x4 }), refused('request_reused'));
  assert.equal(new Set([x1, x2, x3, x4]).size, 4);
});

test('RS12 restrict and lift: a failure at any statement rolls everything back; unsent and lost requests resolve with the identical request', async () => {
  const d1 = await world();
  await appoint(d1, A, C, 'steward');
  await enrollCode(d1, C);
  await roleCode(d1, C, D);
  const n = { restrict: nonce(), lift: nonce() };
  let x; // the restriction the lift names, read once (after the restriction applied), as a client reads it
  const requests = [
    ['restrict', async () => restrictIdentity(d1, await cred(A), { kind: KIND_A, rid: C, reason: 'conduct', rev: 0, nonce: n.restrict }), 7],
    ['lift', async () => liftRestriction(d1, await cred(A), { kind: KIND_A, rid: C, restriction_id: (x ??= live(d1, C)), nonce: n.lift }), 5],
  ];
  for (const [why, op, statements] of requests) {
    for (let at = 1; at < statements; at += 1) { // the guard is statement 0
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
  assert.equal(count(d1, 'coord_code_voids'), 2);
  // Never reached the store: the identical request applies once. Lost after commit: it is acknowledged, never applied again.
  for (const [binding, outcome] of [[unsent, 'applied'], [losing, 'replayed']]) {
    const m = nonce();
    const rev = revision(d1, E); // read once, before the first send
    const send = async (b) => restrictIdentity(b, await cred(A), { kind: KIND_A, rid: E, reason: 'inactive', rev, nonce: m });
    assert.deepEqual((await send(binding(d1))).external, UNKNOWN);
    const out = await send(d1);
    assert.equal(out.internal.outcome, outcome);
    await applied(lift(d1, A, { rid: E }));
  }
  assert.equal(count(d1, 'coord_events', "action = 'restrict'"), 3);
});

test('RS13 restrict: the void count is exact; a missing, short or excess void, or a code left, aborts before commit', async () => {
  const d1 = await world();
  await initialize(d1, KIND_B, D);
  await appoint(d1, A, C, 'steward');
  await appoint(d1, D, C, 'steward', KIND_B);
  await enrollCode(d1, C);
  await roleCode(d1, C, E);
  await roleCode(d1, A, C);
  const outside = (await enrollCode(d1, C, KIND_B)).code_id; // C's, of kind_b: outside the set
  const run = async (edit) => restrictIdentity(rewriting(d1, edit), await cred(A), { kind: KIND_A, rid: C, reason: 'conduct', rev: 0, nonce: nonce() });
  const shorter = (s) => s.replace('AND v.kind IS ev.kind', 'AND v.kind IS ev.kind AND v.code_id <> (SELECT min(code_id) FROM coord_voidable '
    + 'WHERE kind IS ev.kind AND rid = ev.subject)');
  const guardCount = /\(SELECT count\(\*\) FROM coord_voidable WHERE rid = (\?\d+) AND kind = (\?\d+)\)/;
  const extra = (s) => (s.startsWith('INSERT INTO coord_code_voids') ? `${s} UNION ALL SELECT c.id, ev.id, ev.at FROM coord_codes AS c, `
    + `${s.match(/coord_events AS ev WHERE ev\.key = \?\d+ AND ev\.attempt = \?\d+/)[0]} AND c.id = '${outside}'` : s);
  const variants = [
    ['no void', (s) => s.replace('AND v.kind IS ev.kind', 'AND v.kind IS ev.kind AND 0')],
    ['one short', shorter],
    ['a count of 0', (s) => s.replace(guardCount, '0')],
    ['a count one more', (s) => s.replace(guardCount, '(SELECT count(*) + 1 FROM coord_voidable WHERE rid = $1 AND kind = $2)')],
    ['one more, outside the set', extra],
  ];
  for (const [why, edit] of variants) await unchanged(d1, () => run(edit), UNKNOWN, undefined, why);
  // Labelled: with 0004's void and record rules dropped, the runner's own checks still abort each: the counted effect,
  // and the post-condition for a short void with a matching short count (a code left).
  d1.raw.exec('DROP TRIGGER coord_code_voids_insert_matches; DROP TRIGGER coord_kind_restrictions_insert_matches');
  // A record of another reason, identity or time is one row, so only the post-condition sees it.
  for (const [why, edit] of [...variants, ['both short alike', (s) => shorter(s).replace(guardCount,
    '(SELECT count(*) - 1 FROM coord_voidable WHERE rid = $1 AND kind = $2)')],
  ['another reason', (s) => s.replace(/ev\.kind, \?\d+, ev\.at, ev\.id/, "ev.kind, 'other', ev.at, ev.id")],
  ['another identity', (s) => s.replace('SELECT ev.restriction_id, ev.subject, ev.kind', 'SELECT ev.restriction_id, ev.actor, ev.kind')],
  ['another time', (s) => s.replace(/ev\.kind, (\?\d+), ev\.at, ev\.id/, 'ev.kind, $1, ev.at + 1, ev.id')]]) {
    await unchanged(d1, () => run(edit), UNKNOWN, undefined, `runner: ${why}`);
  }
  const out = await run((s) => s);
  assert.equal(out.internal.outcome, 'applied');
  assert.equal(out.internal.event.voided, 3);
  assert.equal(count(d1, 'coord_code_voids'), 3);
  assert.equal(count(d1, 'coord_code_voids', `code_id = '${outside}'`), 0);
});

test('RS14 coord-restrict.js: its imports, credential only, its two actions, no logging, network, other clocks or conflict clauses, off every route', () => {
  const dir = new URL('../public/_worker.js/', import.meta.url);
  const source = (f) => readFileSync(new URL(f, dir), 'utf8');
  const text = source('coord-restrict.js');
  assert.deepEqual([...text.matchAll(/from\s+['"]\.\/([\w.-]+)['"]/g)].map((m) => m[1]).sort(), ['config.js', 'coord-authority.js',
    'coord-codes.js', 'coord-fields.js', 'coord-ids.js', 'coord-op.js', 'coord-voids.js', 'research-auth.js']);
  assert.doesNotMatch(text, /console\.|\bfetch\(|RELAY_KV|headers\.get|\bbearer\(|Date\.now|RESEARCH_TOKEN_SECRET|plsr1|COORD_\w+_SECRET/);
  assert.doesNotMatch(text, /\bOR\s+(IGNORE|REPLACE)\b|ON\s+CONFLICT|\bREPLACE\s+INTO/i);
  assert.doesNotMatch(text, /unixepoch\(|\b(datetime|julianday|strftime|date|time)\(|CURRENT_(TIME|DATE|TIMESTAMP)/i);
  assert.doesNotMatch(text, /\bBOOTSTRAP\b|\bENROLLMENT\b|\bOPERATOR\b/);
  assert.deepEqual([...text.matchAll(/action: '(\w+)'/g)].map((m) => m[1]).sort(), ['restrict', 'unrestrict']);
  assert.equal([...text.matchAll(/by: actorCheck\(cred, \{ scope: 'kind', kind \}\)/g)].length, 2);
  assert.ok(text.split('\n').length <= 300);
  const reached = new Set();
  for (const todo = ['index.js']; todo.length;) {
    const f = todo.pop();
    if (reached.has(f)) continue;
    reached.add(f);
    for (const m of source(f).matchAll(/\bfrom\s+['"]\.\/([\w.-]+\.js)['"]/g)) todo.push(m[1]);
  }
  assert.ok(reached.has('relay.js') && reached.has('coord.js'));
  assert.ok(!reached.has('coord-restrict.js'));
});

test('RS15 restrict and lift: exactly the request\'s fields; a field missing or extra, or another form, is refused whole before any store call', async () => {
  const d1 = await world();
  await appoint(d1, A, B, 'steward');
  const ca = await cred(A);
  const valid = { kind: KIND_A, rid: C, reason: 'conduct', rev: 0, nonce: nonce() };
  // Generation, version, record, scope and actor fields a restriction does not have.
  const restricting = otherForms(valid, { gen: 0, tv: 1, restriction_id: NO_RESTRICTION, suspension_id: `s_${'0'.repeat(32)}`,
    scope: 'identity', subject: D, actor_rid: B, role: 'steward' });
  for (const [why, input] of restricting.forms) await refusedWhole(d1, () => restrictIdentity(d1, ca, input), why);
  assert.equal(restricting.reads.n, 0); // the accessor was never read
  // Sent exactly, as a JSON body parses, with the same nonce: it applies, so no refused request left anything behind,
  // and the fingerprint covers the request's own fields only.
  const out = await restrictIdentity(d1, ca, JSON.parse(JSON.stringify(valid)));
  assert.equal(out.internal.outcome, 'applied', JSON.stringify(out.external));
  assert.equal(count(d1, 'coord_events', "action = 'restrict'"), 1);
  assert.equal(get(d1, 'SELECT fingerprint FROM coord_events WHERE id = ?1', out.internal.event.id).fingerprint,
    await requestFingerprint({ action: 'restrict', principal: A, scope: 'kind:kind_a', params: { rid: C, reason: 'conduct', rev: 0 } }));
  const x = out.external.restriction_id;
  // The lift: its record named by id, never a revision, reason or other scope.
  const lifting = { kind: KIND_A, rid: C, restriction_id: x, nonce: nonce() };
  const lifts = otherForms(lifting, { rev: 1, reason: 'conduct', gen: 0, tv: 1, suspension_id: `s_${'0'.repeat(32)}`,
    scope: 'identity', subject: D, actor_rid: B });
  for (const [why, input] of lifts.forms) await refusedWhole(d1, () => liftRestriction(d1, ca, input), why);
  assert.equal(lifts.reads.n, 0);
  assert.equal(live(d1, C), x);
  // A frozen object with no prototype and exactly the fields is a plain request: the lift applies, with the same nonce.
  const lifted = await liftRestriction(d1, ca, Object.freeze(Object.assign(Object.create(null), lifting)));
  assert.deepEqual(lifted.external, { ok: true, replay: false, kind: KIND_A, rid: C, restriction_id: x });
  assert.equal(live(d1, C), null);
});
