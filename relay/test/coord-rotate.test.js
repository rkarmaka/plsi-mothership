// Credential rotation and its commit-reveal recovery (008D.3) over the node:sqlite D1 fake (d1.js): the rotation's
// event and version step (RO1), the superseded credential refused everywhere (RO2), who may rotate (RO3), the form,
// strict fields, expected state and minting (RO4), version bounds (RO5), commitments (RO6), stale requests (RO7),
// atomicity and pre-commit checks (RO8), competing changes (RO9), lost responses (RO10), recovery's proof and
// credential (RO11), recovery ended by lifecycle changes (RO12), the recovery window (RO13), integrity and what is
// stored and answered (RO14), the integrity of the answer (RO15), principals and the module's source (RO16), the
// shared strict-field check (RO17), and the key that authenticated the credential being the key that mints (RO18).
// Kinds kind_a to kind_c are synthetic, registered by these tests only (kind_c is never initialized); secrets, ids and
// handles are synthetic. Every world starts with kind_a initialized through the operations, its first steward A. Roles,
// codes, restrictions, suspensions, reinstatements, revocations and rotations go through the operations. A state
// written otherwise is labelled where it is built.
// Evidence: node:sqlite and Node's WebCrypto, one call at a time. Nothing here ran on D1 or workerd, and no test shows
// behaviour under concurrent batches: competing requests are interleaved sequentially.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac, randomBytes, randomUUID } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { fakeD1 } from './d1.js';
import { recoveryCommitment, requestFingerprint, requestKey } from '../public/_worker.js/coord-codes.js';
import { BOOTSTRAP, ENROLLMENT, OPERATOR, protectedChange } from '../public/_worker.js/coord-op.js';
import { exactly } from '../public/_worker.js/coord-fields.js';
import { redeemBootstrapCode } from '../public/_worker.js/coord-bootstrap.js';
import { cancelStewardCode, issueBootstrapCode, issueRoleCode, issueStewardEnrollmentCode }
  from '../public/_worker.js/coord-issue.js';
import { redeemRoleCode, renounceRole, revokeRole } from '../public/_worker.js/coord-roles.js';
import { enroll, recoverEnrollment } from '../public/_worker.js/coord-enroll.js';
import { liftRestriction, restrictIdentity } from '../public/_worker.js/coord-restrict.js';
import { reinstateIdentity, suspendIdentity } from '../public/_worker.js/coord-suspend.js';
import { revokeIdentity } from '../public/_worker.js/coord-revoke.js';
import { recoverRotation, rotateCredential } from '../public/_worker.js/coord-rotate.js';
import { TV_MAX, credential, credentialOf, identity, successorMinter } from '../public/_worker.js/research-auth.js';

const T0 = 1_700_000_000;
const sha = (s) => createHash('sha256').update(s).digest('hex');
const RS = sha('synthetic research token secret, rotation tests only');
const RS2 = sha('a second synthetic research token secret, rotation tests only');
const BS = sha('synthetic bootstrap secret, rotation tests only');
const OS = sha('synthetic operator secret, rotation tests only');
const ENV = Object.freeze({ RESEARCH_TOKEN_SECRET: RS, COORD_BOOTSTRAP_SECRET: BS, COORD_OPERATOR_SECRET: OS });
const rid = (s) => `r_${sha(`rotation test rid ${s}`).slice(0, 32)}`;
const [A, B, C, D, E, F] = ['a', 'b', 'c', 'd', 'e', 'f'].map(rid);
const [KIND_A, KIND_B, KIND_C] = ['kind_a', 'kind_b', 'kind_c'];
const GEN_MAX = 999_999_999_999_999;
const nonce = () => randomBytes(16).toString('hex');
const refused = (error) => ({ ok: false, error });
const UNKNOWN = refused('outcome_unknown');
const INCONSISTENT = refused('coord_inconsistent');
const NO_RECOVERY = refused('recovery_unavailable');

const b64 = (s) => Buffer.from(s).toString('base64url');
const macWith = (secret, msg) => createHmac('sha256', Buffer.from(secret, 'hex')).update(msg).digest('base64url');
// The credential for (r, tv), derived here independently of the worker's minter.
const token = (r, tv = 1, secret = RS) => `plsr1.${b64(`${r}:${tv}`)}.${macWith(secret, `v1r:${r}:${tv}`)}`;
const bearerOf = (t) => new Request('https://relay.test/coord/x', { headers: { authorization: `Bearer ${t}` } });
async function cred(r, tv = 1) {
  const c = await credential(bearerOf(token(r, tv)), ENV);
  assert.ok(!(c instanceof Response));
  return c;
}
const get = (d1, sql, ...v) => { const r = d1.raw.prepare(sql).get(...v); return r && { ...r }; };
const rows = (d1, sql, ...v) => d1.raw.prepare(sql).all(...v).map((r) => ({ ...r }));
const count = (d1, table, where = '1') => get(d1, `SELECT count(*) AS n FROM ${table} WHERE ${where}`).n;
const ident = (d1, r) => get(d1, 'SELECT tv, gen, status FROM coord_identities WHERE rid = ?1', r);
const current = (d1, r) => cred(r, ident(d1, r).tv);
// Every table's rows, by table, to compare whole states.
const tables = (d1) => Object.fromEntries(rows(d1, "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
  .map(({ name }) => [name, rows(d1, `SELECT * FROM "${name}" ORDER BY 1`)]));
const changedTables = (before, after) => Object.keys(after)
  .filter((t) => JSON.stringify(after[t]) !== JSON.stringify(before[t])).sort();

function addIdentity(d1, r, handle) { // as enrollment leaves an identity: active, version 1, generation 0
  d1.raw.prepare("INSERT INTO coord_identities (rid, handle, tv, status, created_at) VALUES (?1, ?2, 1, 'active', 0)")
    .run(r, handle);
}
async function initialize(d1, kind, r) {
  const b = await issueBootstrapCode(d1, ENV, BS, { kind, rid: r, nonce: nonce() });
  const out = await redeemBootstrapCode(d1, await current(d1, r), { kind, code: b.external.code, nonce: nonce() });
  assert.equal(out.internal.outcome, 'applied');
  return out.internal.event.grant_id;
}
async function world() {
  const d1 = fakeD1({ schema: "INSERT INTO coord_kinds (kind) VALUES ('kind_a'), ('kind_b'), ('kind_c');" });
  d1.control.now = T0;
  for (const [r, h] of [[A, 'alice'], [B, 'bob'], [C, 'carol'], [D, 'dave'], [E, 'erin'], [F, 'frank']]) addIdentity(d1, r, h);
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
  applied(issueRoleCode(d1, await current(d1, by), { kind, rid: r, role, nonce: nonce() }));
const enrollCode = async (d1, by, kind = KIND_A) => applied(issueStewardEnrollmentCode(d1, await current(d1, by), { kind, nonce: nonce() }));
async function appoint(d1, issuer, r, role = 'reviewer', kind = KIND_A) {
  const code = await roleCode(d1, issuer, r, role, kind);
  const out = await redeemRoleCode(d1, await current(d1, r), { kind, code: code.code, nonce: nonce() });
  assert.equal(out.internal.outcome, 'applied', JSON.stringify(out.external));
  return out.internal.event.grant_id;
}
const revision = (d1, r, kind) => get(d1, 'SELECT count(*) + count(lifted_at) AS n FROM coord_kind_restrictions WHERE rid = ?1 AND kind = ?2',
  r, kind).n;
const restrict = async (d1, by, r, kind = KIND_A) => applied(restrictIdentity(d1, await current(d1, by), { kind, rid: r, reason: 'conduct',
  rev: revision(d1, r, kind), nonce: nonce() }));
const suspend = (d1, r) => applied(suspendIdentity(d1, ENV, OS, { rid: r, reason: 'security', gen: ident(d1, r).gen, nonce: nonce() }));
const reinstate = (d1, r) => applied(reinstateIdentity(d1, ENV, OS, { rid: r, nonce: nonce(),
  suspension_id: get(d1, 'SELECT id FROM coord_suspensions WHERE rid = ?1 AND reinstated_at IS NULL', r).id }));
const revoke = async (d1, r) => applied(revokeIdentity(d1, await current(d1, r), { tv: ident(d1, r).tv, gen: ident(d1, r).gen,
  nonce: nonce() }));

// A rotation request as the client builds it: the version of its credential and the generation it read, a fresh
// recovery nonce's commitment and a fresh request nonce. The client keeps the recovery nonce beside it.
async function request(d1, r) {
  const recovery = nonce();
  const { tv, gen } = ident(d1, r);
  return { recovery, input: { tv, gen, commitment: await recoveryCommitment(recovery), nonce: nonce() } };
}
// Sends it with r's credential at the request's version, through binding (the store unless named).
const send = async (d1, r, req, binding = d1, env = ENV) => rotateCredential(binding, env, await cred(r, req.input.tv), { ...req.input });
async function rotated(d1, r) {
  const req = await request(d1, r);
  const out = await send(d1, r, req);
  assert.equal(out.internal.outcome, 'applied', JSON.stringify(out.external));
  return { ...req, out, credential: out.external.credential };
}
const recover = async (d1, r, tv, recovery, binding = d1, env = ENV) => recoverRotation(binding, env, await cred(r, tv), { recovery });

// Bindings: a response lost after commit, a call that never reached the store, a competitor that commits after the
// operation's checks before the store and before its batch runs, and one that rewrites the SQL the operation sends.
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
const inGuard = (change) => (s) => (s.startsWith('INSERT INTO coord_events') ? change(s) : s);
const inDiagnosis = (change) => (s) => (s.startsWith('SELECT coalesce(') ? change(s) : s);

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
async function withFailing(name, run) { // the crypto implementation's `name` throws while run() runs
  const subtle = globalThis.crypto.subtle;
  subtle[name] = async () => { throw new Error('boom'); };
  try { return await run(); } finally { delete subtle[name]; }
}

test('RO1 rotate: one event moves the version on by one, keeps the generation and status, and changes nothing else; the answer carries the new credential', async () => {
  const d1 = await world();
  await initialize(d1, KIND_B, D);
  // C: a steward of kind_a beside A, restricted in kind_b, with a code it issued and a code issued for it.
  await appoint(d1, A, C, 'steward');
  await appoint(d1, A, B, 'steward');
  await roleCode(d1, C, E);
  await roleCode(d1, A, C, 'reviewer');
  await restrict(d1, D, C, KIND_B);
  const req = await request(d1, C);
  const before = tables(d1);
  const out = await send(d1, C, req);
  const after = tables(d1);
  assert.deepEqual(out.external, { ok: true, replay: false, tv: 2, credential: token(C, 2) });
  assert.deepEqual(changedTables(before, after), ['coord_events', 'coord_identities']);
  assert.deepEqual(after.coord_identities, before.coord_identities.map((i) => (i.rid === C ? { ...i, tv: 2 } : i)));
  assert.equal(after.coord_events.length, before.coord_events.length + 1);
  const ev = get(d1, 'SELECT * FROM coord_events WHERE id = ?1', out.internal.event.id);
  assert.deepEqual({ ...ev, id: null, attempt: null }, { id: null, key: await requestKey(req.input.nonce), attempt: null,
    fingerprint: await requestFingerprint({ action: 'rotate', principal: C, scope: 'identity', params: { tv: 1, gen: 0,
      commitment: req.input.commitment } }),
    at: T0, actor: C, action: 'rotate', subject: C, kind: null, role: null, code_id: null, grant_id: null,
    commitment: req.input.commitment, restriction_id: null, suspension_id: null, gen: 0, tv: 2, voided: null, project_id: null, offer_id: null, membership_id: null,
    subject_id: null, version_id: null, digest: null,
    review_id: null, consent_id: null, decision_id: null, executor_id: null, effect_id: null, attempt_id: null, source_id: null,
    verification_id: null, publication_id: null });
  // The new credential authenticates; the internal answer never holds it.
  const fresh = await credential(bearerOf(out.external.credential), ENV);
  assert.deepEqual({ ...fresh }, { rid: C, tv: 2 });
  assert.equal((await identity(fresh, { scope: 'identity' }, d1)).tv, 2);
  assert.ok(!JSON.stringify(out.internal).includes(out.external.credential));
  await roleCode(d1, C, F); // and acts
  // The kind_b restriction is still live: C is refused there with its new credential too.
  const there = await identity(fresh, { scope: 'kind', kind: KIND_B }, d1);
  assert.deepEqual([there.status, await there.json()], [403, refused('identity_restricted')]);
});

test('RO2 rotate: from the commit on, every ordinary operation and read refuses the superseded credential, and one two versions behind', async () => {
  const d1 = await world();
  const gC = await appoint(d1, A, C, 'steward');
  const gB = await appoint(d1, A, B, 'steward');
  const codeC = (await enrollCode(d1, C)).code_id;
  const forC = await roleCode(d1, A, C, 'reviewer');
  const x = (await restrict(d1, A, E)).restriction_id;
  const boot = (await issueBootstrapCode(d1, ENV, BS, { kind: KIND_C, rid: C, nonce: nonce() })).external.code;
  await rotated(d1, C);
  const ops = (c, tv) => [
    ['rotate', () => rotateCredential(d1, ENV, c, { tv, gen: 0, commitment: sha(nonce()), nonce: nonce() })],
    ['revoke itself', () => revokeIdentity(d1, c, { tv, gen: 0, nonce: nonce() })],
    ['restrict', () => restrictIdentity(d1, c, { kind: KIND_A, rid: F, reason: 'conduct', rev: 0, nonce: nonce() })],
    ['lift', () => liftRestriction(d1, c, { kind: KIND_A, rid: E, restriction_id: x, nonce: nonce() })],
    ['issue a role code', () => issueRoleCode(d1, c, { kind: KIND_A, rid: F, role: 'reviewer', nonce: nonce() })],
    ['issue an enrollment code', () => issueStewardEnrollmentCode(d1, c, { kind: KIND_A, nonce: nonce() })],
    ['cancel a code', () => cancelStewardCode(d1, c, { kind: KIND_A, code_id: codeC, nonce: nonce() })],
    ['redeem a role code', () => redeemRoleCode(d1, c, { kind: KIND_A, code: forC.code, nonce: nonce() })],
    ['revoke a role', () => revokeRole(d1, c, { kind: KIND_A, rid: B, role: 'steward', grant_id: gB, nonce: nonce() })],
    ['renounce a role', () => renounceRole(d1, c, { kind: KIND_A, role: 'steward', grant_id: gC, nonce: nonce() })],
    ['redeem a bootstrap code', () => redeemBootstrapCode(d1, c, { kind: KIND_C, code: boot, nonce: nonce() })],
  ];
  const everywhere = async (tv) => {
    const c = await cred(C, tv);
    for (const [why, run] of ops(c, tv)) await unchanged(d1, run, refused('credential_outdated'), undefined, `${why} at ${tv}`);
    for (const scope of [{ scope: 'identity' }, { scope: 'kind', kind: KIND_A }]) {
      const res = await identity(c, scope, d1);
      assert.deepEqual([res.status, await res.json()], [401, refused('credential_outdated')], `read at ${tv}`);
    }
  };
  await everywhere(1);
  await rotated(d1, C);
  await everywhere(1); // two versions behind
  await everywhere(2);
  // The current credential works.
  assert.equal((await identity(await cred(C, 3), { scope: 'identity' }, d1)).tv, 3);
  await roleCode(d1, C, F);
});

test('RO3 rotate: a restricted identity rotates; a suspended, revoked or unknown one, or a version above the stored one, is refused and nothing changes', async () => {
  const d1 = await world();
  await initialize(d1, KIND_B, B);
  await restrict(d1, A, C);
  await restrict(d1, B, C, KIND_B);
  const r = await rotated(d1, C); // restrictions in two kinds: an identity-wide operation is not blocked (L9)
  assert.equal(r.out.external.tv, 2);
  assert.equal(count(d1, 'coord_kind_restrictions', `rid = '${C}' AND lifted_at IS NULL`), 2);
  await suspend(d1, D);
  await unchanged(d1, async () => send(d1, D, await request(d1, D)), refused('identity_suspended'));
  await revoke(d1, E);
  await unchanged(d1, async () => send(d1, E, await request(d1, E)), refused('identity_revoked'));
  const nobody = rid('nobody');
  await unchanged(d1, async () => rotateCredential(d1, ENV, await cred(nobody), { tv: 1, gen: 0, commitment: sha(nonce()), nonce: nonce() }),
    refused('unauthorized'));
  // A correctly signed credential above the stored version (C is at 2): unauthorized, as every operation answers it.
  await unchanged(d1, async () => rotateCredential(d1, ENV, await cred(C, 3), { tv: 3, gen: 0, commitment: sha(nonce()), nonce: nonce() }),
    refused('unauthorized'));
  // Reinstated, at its new generation, D rotates.
  await reinstate(d1, D);
  const back = await rotated(d1, D);
  assert.deepEqual([back.out.internal.event.gen, ident(d1, D)], [2, { tv: 2, gen: 2, status: 'active' }]);
});

test('RO4 rotate: the form and its strict fields before any store call; the expected version and generation; minting before anything is sent', async () => {
  const d1 = await world();
  const cc = await cred(C);
  const commitment = await recoveryCommitment(nonce());
  const valid = { tv: 1, gen: 0, commitment, nonce: nonce() };
  // Strict fields: target, scope, record, revision, recovery and credential fields a rotation does not have.
  const { forms, reads } = otherForms(valid, { rid: C, subject: C, kind: KIND_A, scope: 'identity', rev: 0,
    suspension_id: `s_${'0'.repeat(32)}`, recovery: nonce(), credential: token(C, 2), actor_tv: 1 });
  for (const [why, input] of forms) await refusedWhole(d1, () => rotateCredential(d1, ENV, cc, input), why);
  assert.equal(reads.n, 0);
  // Malformed values, a version other than the credential's, and the commitment of the request nonce.
  const n = nonce();
  for (const over of [
    ...[0, -1, 1.5, '1', null, undefined, 1n, Number.NaN, 2, TV_MAX, TV_MAX + 1].map((tv) => ({ tv })),
    ...[-1, 1.5, '0', null, undefined, GEN_MAX + 1, Number.NaN, Infinity].map((gen) => ({ gen })),
    ...['x', commitment.toUpperCase(), commitment.slice(1), `${commitment}0`, null, 1, undefined].map((c) => ({ commitment: c })),
    ...['x', n.toUpperCase(), undefined, 1].map((v) => ({ nonce: v })),
    { nonce: n, commitment: await recoveryCommitment(n) },
  ]) {
    await refusedWhole(d1, () => rotateCredential(d1, ENV, cc, { ...valid, ...over }),
      Object.entries(over).map(([k, v]) => `${k}=${String(v)}`).join());
  }
  // The expected generation, checked inside the transaction once the credential holds.
  for (const gen of [1, 2, GEN_MAX]) {
    await unchanged(d1, () => rotateCredential(d1, ENV, cc, { ...valid, gen, nonce: nonce() }), refused('state_changed'), undefined, `gen ${gen}`);
  }
  // Minting comes first: without a usable research secret, or when the crypto fails, nothing is sent.
  for (const env of [{ ...ENV, RESEARCH_TOKEN_SECRET: undefined }, { ...ENV, RESEARCH_TOKEN_SECRET: 'short' },
    { ...ENV, RESEARCH_TOKEN_SECRET: BS }, { ...ENV, TOKEN_HMAC_SECRET: RS }]) {
    await unchanged(d1, () => rotateCredential(d1, env, cc, { ...valid, nonce: nonce() }), refused('coord_not_configured'), 0,
      JSON.stringify(Object.keys(env)));
  }
  const failed = await withFailing('sign', () => rotateCredential(d1, ENV, cc, { ...valid, nonce: nonce() }));
  assert.deepEqual([failed.internal.outcome, failed.external], ['unavailable', refused('coord_unavailable')]);
  assert.equal(ident(d1, C).tv, 1);
  // A caller-built credential is never accepted, before anything is sent.
  d1.control.calls = 0;
  await assert.rejects(rotateCredential(d1, ENV, { rid: C, tv: 1 }, valid), TypeError);
  await assert.rejects(rotateCredential(d1, ENV, Object.freeze({ ...cc }), valid), TypeError);
  assert.equal(d1.control.calls, 0);
  // The valid request applies, with the nonce no refusal consumed.
  assert.deepEqual((await rotateCredential(d1, ENV, cc, valid)).external, { ok: true, replay: false, tv: 2, credential: token(C, 2) });
});

test('RO5 rotate: versions stop at TV_MAX: the last rotation reaches it, and none goes past it (labelled: the version set with 0004\'s transition rule and 0002\'s version step dropped, then restored)', async () => {
  const d1 = await world();
  const rules = ['coord_identities_transition', 'coord_identities_tv_step']
    .map((n) => get(d1, 'SELECT sql FROM sqlite_master WHERE name = ?1', n).sql);
  d1.raw.exec('DROP TRIGGER coord_identities_transition; DROP TRIGGER coord_identities_tv_step');
  d1.raw.prepare('UPDATE coord_identities SET tv = ?1 WHERE rid = ?2').run(TV_MAX - 1, C);
  for (const r of rules) d1.raw.exec(r);
  const last = await rotated(d1, C);
  assert.deepEqual(last.out.external, { ok: true, replay: false, tv: TV_MAX, credential: token(C, TV_MAX) });
  assert.deepEqual(ident(d1, C), { tv: TV_MAX, gen: 0, status: 'active' });
  // At the last version: refused before anything is sent, and there is no rotation to recover from it.
  await refusedWhole(d1, async () => send(d1, C, await request(d1, C)), 'past the last version');
  await unchanged(d1, () => recover(d1, C, TV_MAX, nonce()), NO_RECOVERY);
  assert.deepEqual((await recover(d1, C, TV_MAX - 1, last.recovery)).external, { ok: true, tv: TV_MAX, credential: token(C, TV_MAX) });
});

test('RO6 commitments: one recovery nonce opens one recovery: a commitment on an enrollment or a rotation is refused by both; a credential that does not hold probes nothing', async () => {
  const d1 = await world();
  const seen = [];
  const keep = async (promise) => { const out = await promise; seen.push(out); return out; };
  // G's enrollment carries cG.
  const gRecovery = nonce();
  const cG = await recoveryCommitment(gRecovery);
  const g = (await applied(enroll(d1, ENV, new Headers(), { code: (await enrollCode(d1, A)).code, handle: 'gail', nonce: nonce(),
    commitment: cG }))).rid;
  const reuse = async (r, c) => keep(rotateCredential(d1, ENV, await current(d1, r), { tv: ident(d1, r).tv, gen: ident(d1, r).gen,
    commitment: c, nonce: nonce() }));
  await unchanged(d1, () => reuse(C, cG), refused('commitment_reused'));
  await unchanged(d1, () => reuse(g, cG), refused('commitment_reused')); // G's own enrollment commitment, too
  // C's rotation carries c1: refused for C's next rotation, for D's, and for an enrollment.
  const first = await rotated(d1, C);
  const c1 = first.input.commitment;
  await unchanged(d1, () => reuse(C, c1), refused('commitment_reused'));
  await unchanged(d1, () => reuse(D, c1), refused('commitment_reused'));
  const code = (await enrollCode(d1, A)).code;
  await unchanged(d1, async () => keep(enroll(d1, ENV, new Headers(), { code, handle: 'hana', nonce: nonce(), commitment: c1 })),
    refused('commitment_reused'));
  // Without a credential that holds, the same answer whatever the commitment: no probe of stored commitments.
  await suspend(d1, D);
  for (const c of [c1, cG, sha(nonce())]) {
    await unchanged(d1, async () => keep(rotateCredential(d1, ENV, await cred(C, 1), { tv: 1, gen: 0, commitment: c, nonce: nonce() })),
      refused('credential_outdated'));
    await unchanged(d1, () => reuse(D, c), refused('identity_suspended'));
  }
  // A fresh commitment applies; no answer carries a commitment.
  await rotated(d1, C);
  for (const out of seen) for (const c of [c1, cG]) assert.ok(!JSON.stringify(out).includes(c));
  assert.equal(count(d1, 'coord_events', 'commitment IS NOT NULL'), 3);
});

test('RO7 rotate: a request left unresolved across a suspension and a reinstatement is state_changed, never applied, even in the same second: unsent or rolled back', async () => {
  for (const [mode, through] of [['unsent', (d1) => unsent(d1)], ['rolled back mid-batch', (d1) => {
    d1.control.between = (j) => { if (j === 3) { d1.control.between = null; throw new Error('injected'); } };
    return d1;
  }]]) {
    const d1 = await world();
    const req = await request(d1, C);
    await unchanged(d1, () => send(d1, C, req, through(d1)), UNKNOWN, undefined, mode);
    // Suspended and reinstated in the same second: the version stays 1, the generation moves to 2.
    await suspend(d1, C);
    await reinstate(d1, C);
    assert.deepEqual(ident(d1, C), { tv: 1, gen: 2, status: 'active' });
    // The identical request, with its nonce, version and generation: refused, the version unchanged.
    await unchanged(d1, () => send(d1, C, req), refused('state_changed'), undefined, mode);
    await unchanged(d1, () => recover(d1, C, 1, req.recovery), NO_RECOVERY, undefined, mode);
    // One built now applies.
    const now = await rotated(d1, C);
    assert.deepEqual([now.out.internal.event.gen, ident(d1, C)], [2, { tv: 2, gen: 2, status: 'active' }]);
  }
});

test('RO8 rotate: a failure at any statement rolls everything back; a missing or excess version step or a wrong event aborts before commit', async () => {
  const d1 = await world();
  const req = await request(d1, C);
  for (let at = 1; at < 5; at += 1) {
    d1.control.between = (j) => { if (j === at) throw new Error('injected'); };
    await unchanged(d1, () => send(d1, C, req), UNKNOWN, undefined, `at ${at}`);
  }
  let seen = 0;
  d1.control.between = (j) => { seen = Math.max(seen, j + 1); };
  assert.equal((await send(d1, C, req)).internal.outcome, 'applied');
  d1.control.between = null;
  assert.equal(seen, 5); // the guard, the diagnosis, the step, its count, the post-conditions
  // Wrong effects or events, on D: with 0004's rules, and again with its transition rule and 0002's version step dropped
  // (labelled), when only the runner's counts and post-conditions stand.
  const run = async (edit) => send(d1, D, await request(d1, D), rewriting(d1, edit));
  const step = (to) => (s) => s.replace('SET tv = ev.tv FROM', `SET ${to} FROM`);
  const variants = [
    ['no step', (s) => s.replace('AND coord_identities.tv + 1 = ev.tv', 'AND coord_identities.tv + 1 = ev.tv AND 0')],
    ['every identity stepped', (s) => s.replace('AND coord_identities.rid = ev.subject ', '')],
    ['a step of two', step('tv = ev.tv + 1')],
    // Qualified: in UPDATE ... FROM an unqualified gen is ambiguous (coord_events has one), an error, not a test.
    ['the generation moved', step('tv = ev.tv, gen = coord_identities.gen + 1')],
    ['another status', step("tv = ev.tv, status = 'suspended'")],
    // The version is followed by the event's later columns, all NULL for a rotation (voided; 0005's project fields).
    ['the event at the version after next', inGuard((s) => s.replace(/\((\?\d+) \+ 1\), NULL((?:, NULL)*) FROM/,
      '($1 + 2), NULL$2 FROM'))],
    ['the event with another commitment', inGuard((s) => s.replace(/(\(\?\d+\), NULL, NULL, NULL, NULL, )\(\?\d+\)/, `$1('${'ab'.repeat(32)}')`))],
  ];
  for (const [why, edit] of variants) await unchanged(d1, () => run(edit), UNKNOWN, undefined, why);
  d1.raw.exec('DROP TRIGGER coord_identities_transition; DROP TRIGGER coord_identities_tv_step');
  for (const [why, edit] of variants) await unchanged(d1, () => run(edit), UNKNOWN, undefined, `runner: ${why}`);
  // Labelled: 0004's event-shape rule dropped as well, so only the post-conditions check this attempt's event before the
  // version step commits: an event with another action, or with another commitment, is refused there.
  d1.raw.exec('DROP TRIGGER coord_events_lifecycle_shape');
  for (const [why, edit] of [
    ['the event with another action', inGuard((s) => s.replace(
      /^(INSERT INTO coord_events \([^)]*\) SELECT \?\d+, \?\d+, \?\d+, \?\d+, clock\.now, \?\d+, )\?\d+/, "$1'revoke_self'"))],
    variants.find(([w]) => w === 'the event with another commitment')]) {
    const seen = [];
    await unchanged(d1, async () => send(d1, D, await request(d1, D), recording(d1, edit, seen)), UNKNOWN, undefined, `post: ${why}`);
    assert.deepEqual(seen, POST_REFUSED, why);
  }
  assert.equal((await run((s) => s)).internal.outcome, 'applied');
  assert.deepEqual([ident(d1, C), ident(d1, D)], [{ tv: 2, gen: 0, status: 'active' }, { tv: 2, gen: 0, status: 'active' }]);
});

test('RO9 rotate: competing changes, interleaved: two rotations from one credential advance it once; a suspension or a revocation first refuses it; a restriction first does not', async () => {
  const d1 = await world();
  const [r1, r2] = [await request(d1, C), await request(d1, C)];
  const out = await send(d1, C, r2, late(d1, async () => applied(send(d1, C, r1))));
  assert.deepEqual(out.external, refused('credential_outdated'));
  assert.deepEqual([ident(d1, C), count(d1, 'coord_events', `action = 'rotate' AND subject = '${C}'`)], [{ tv: 2, gen: 0, status: 'active' }, 1]);
  assert.deepEqual((await recover(d1, C, 1, r1.recovery)).external, { ok: true, tv: 2, credential: token(C, 2) });
  assert.deepEqual((await recover(d1, C, 1, r2.recovery)).external, NO_RECOVERY);
  for (const [r, first, error] of [[D, () => suspend(d1, D), 'identity_suspended'], [E, () => revoke(d1, E), 'identity_revoked']]) {
    const req = await request(d1, r);
    assert.deepEqual((await send(d1, r, req, late(d1, first))).external, refused(error));
    assert.equal(ident(d1, r).tv, 1);
  }
  const req = await request(d1, F);
  assert.equal((await send(d1, F, req, late(d1, () => restrict(d1, A, F)))).internal.outcome, 'applied');
});

test('RO10 lost responses: never sent, rolled back, or lost after commit: recovery and the identical request reconcile each, and a credential leaves only for a committed rotation', async () => {
  const d1 = await world();
  // Never sent, or rolled back: nothing committed, so nothing to recover, and the identical request applies once.
  for (const [r, mode, through] of [[C, 'unsent', () => unsent(d1)], [D, 'rolled back', () => {
    d1.control.between = (j) => { if (j === 2) { d1.control.between = null; throw new Error('injected'); } };
    return d1;
  }]]) {
    const req = await request(d1, r);
    const out = await unchanged(d1, () => send(d1, r, req, through()), UNKNOWN, undefined, mode);
    assert.ok(!('credential' in out.external));
    await unchanged(d1, () => recover(d1, r, 1, req.recovery), NO_RECOVERY, undefined, mode);
    assert.deepEqual((await send(d1, r, req)).external, { ok: true, replay: false, tv: 2, credential: token(r, 2) }, mode);
  }
  // Lost after commit: the version moved; recovery gives the credential the answer would have carried.
  const req = await request(d1, E);
  const lost = await send(d1, E, req, losing(d1));
  assert.deepEqual(lost.external, UNKNOWN);
  assert.equal(ident(d1, E).tv, 2);
  const recovered = await recover(d1, E, 1, req.recovery);
  assert.deepEqual(recovered.external, { ok: true, tv: 2, credential: token(E, 2) });
  // The identical request is refused: the superseded credential no longer holds. That alone does not say which
  // rotation committed, and it never advances the version again.
  await unchanged(d1, () => send(d1, E, req), refused('credential_outdated'));
  assert.equal(count(d1, 'coord_events', `action = 'rotate' AND subject = '${E}'`), 1);
  // After the window, recovery is unavailable although the rotation committed: that refusal proves nothing either.
  d1.control.now = T0 + 900;
  await unchanged(d1, () => recover(d1, E, 1, req.recovery), NO_RECOVERY);
  assert.equal(ident(d1, E).tv, 2);
});

test('RO11 recovery: only the superseded credential and its own proof, giving the very credential of the rotation\'s answer, and nothing else; repeatable with no change', async () => {
  const d1 = await world();
  const c = await rotated(d1, C);
  const d = await rotated(d1, D);
  // The answer: exactly ok, tv and the credential the rotation's own answer carried; the internal answer has none.
  const ok = await recover(d1, C, 1, c.recovery);
  assert.deepEqual(ok.external, { ok: true, tv: 2, credential: c.credential });
  assert.deepEqual(Object.keys(ok.external), ['ok', 'tv', 'credential']);
  assert.deepEqual(ok.internal, { ok: true, outcome: 'recovered', rid: C, tv: 2 });
  // Repeated within the window: the same credential each time, one read each (one statement), and nothing changes.
  const dump = d1.dump();
  for (let i = 0; i < 3; i += 1) {
    d1.control.calls = 0;
    assert.deepEqual((await recover(d1, C, 1, c.recovery)).external, ok.external);
    assert.equal(d1.control.calls, 2); // one prepared statement, read once
  }
  assert.equal(d1.dump(), dump);
  // Every mismatch is the one refusal: a wrong nonce, another identity's proof or credential, the current credential
  // instead of the superseded one, and an identity that never rotated.
  for (const [r, tv, recovery, why] of [[C, 1, nonce(), 'wrong nonce'], [C, 1, d.recovery, 'D\'s proof'],
    [D, 1, c.recovery, 'C\'s proof on D'], [C, 2, c.recovery, 'the current credential'], [E, 1, nonce(), 'no rotation'],
    [E, 1, c.recovery, 'no rotation, C\'s proof']]) {
    await unchanged(d1, () => recover(d1, r, tv, recovery), NO_RECOVERY, 2, why);
  }
  // A later rotation ends it; the later one's proof works for its own superseded credential only, and a credential two
  // versions behind recovers nothing.
  const c2 = await rotated(d1, C);
  for (const [tv, recovery, why] of [[1, c.recovery, 'superseded twice'], [1, c2.recovery, 'two behind with the new proof'],
    [3, c2.recovery, 'the current credential']]) {
    await unchanged(d1, () => recover(d1, C, tv, recovery), NO_RECOVERY, 2, why);
  }
  assert.deepEqual((await recover(d1, C, 2, c2.recovery)).external, { ok: true, tv: 3, credential: c2.credential });
  // Forged or built by the caller: the credential check refuses a forgery, and recovery accepts no object it did not make.
  const forged = await credential(bearerOf(token(D, 1, RS2)), ENV);
  assert.deepEqual([forged.status, await forged.json()], [401, refused('unauthorized')]);
  d1.control.calls = 0;
  await assert.rejects(recoverRotation(d1, ENV, { rid: D, tv: 1 }, { recovery: d.recovery }), TypeError);
  await assert.rejects(recoverRotation(d1, ENV, Object.freeze({ ...(await cred(D, 1)) }), { recovery: d.recovery }), TypeError);
  assert.equal(d1.control.calls, 0);
  // The accessor gives a branded credential's own fields as a new frozen object, and refuses anything else.
  const branded = await cred(D, 1);
  const fields = credentialOf(branded);
  assert.deepEqual({ ...fields }, { rid: D, tv: 1 });
  assert.ok(Object.isFrozen(fields) && fields !== branded);
  for (const x of [{ rid: D, tv: 1 }, null, undefined, 'x', fields]) assert.throws(() => credentialOf(x), TypeError);
  // Strict fields and form, before anything is read.
  const dc = await cred(D, 1);
  const { forms, reads } = otherForms({ recovery: d.recovery }, { nonce: nonce(), tv: 1, rid: D, commitment: d.input.commitment,
    credential: d.credential });
  for (const [why, input] of forms) await refusedWhole(d1, () => recoverRotation(d1, ENV, dc, input), why);
  for (const recovery of ['x', d.recovery.toUpperCase(), undefined, null, 1]) {
    await refusedWhole(d1, () => recoverRotation(d1, ENV, dc, { recovery }), String(recovery));
  }
  assert.equal(reads.n, 0);
  // The schema and the research secret: a mismatch, a missing or changed secret, a failing crypto.
  for (const env of [{ ...ENV, RESEARCH_TOKEN_SECRET: undefined }, { ...ENV, RESEARCH_TOKEN_SECRET: OS }]) {
    await unchanged(d1, () => recover(d1, D, 1, d.recovery, d1, env), refused('coord_not_configured'), 0);
  }
  const changed = await credential(bearerOf(token(D, 1)), { ...ENV, RESEARCH_TOKEN_SECRET: RS2 });
  assert.deepEqual([changed.status, await changed.json()], [401, refused('unauthorized')]); // signed with the old secret
  for (const name of ['sign', 'digest']) {
    const out = await withFailing(name, () => recoverRotation(d1, ENV, dc, { recovery: d.recovery }));
    assert.deepEqual([out.internal.outcome, out.external], ['unavailable', refused('coord_unavailable')], name);
  }
  d1.raw.exec('INSERT INTO coord_schema (version) VALUES (12)');
  await unchanged(d1, () => recover(d1, D, 1, d.recovery), refused('coord_schema_mismatch'));
  d1.raw.exec('DELETE FROM coord_schema WHERE version = 12');
  assert.deepEqual((await recover(d1, D, 1, d.recovery)).external, { ok: true, tv: 2, credential: d.credential });
});

test('RO12 recovery: a suspension ends it for good, even reinstated in the same second inside the window; a revocation ends it; a kind restriction does not', async () => {
  const d1 = await world();
  await initialize(d1, KIND_B, B);
  const c = await rotated(d1, C);
  await suspend(d1, C);
  await unchanged(d1, () => recover(d1, C, 1, c.recovery), NO_RECOVERY, undefined, 'suspended');
  await reinstate(d1, C); // same second, inside the window: version 2 again current, active, generation 2
  assert.deepEqual(ident(d1, C), { tv: 2, gen: 2, status: 'active' });
  await unchanged(d1, () => recover(d1, C, 1, c.recovery), NO_RECOVERY, undefined, 'reinstated');
  const d = await rotated(d1, D);
  await revoke(d1, D);
  await unchanged(d1, () => recover(d1, D, 1, d.recovery), NO_RECOVERY, undefined, 'revoked');
  const e = await rotated(d1, E);
  await restrict(d1, A, E);
  await restrict(d1, B, E, KIND_B);
  assert.deepEqual((await recover(d1, E, 1, e.recovery)).external, { ok: true, tv: 2, credential: e.credential });
});

test('RO13 recovery: the window holds while at <= now < at + 900 on the service clock, and a clock that reads before the commit is refused', async () => {
  const d1 = await world();
  const c = await rotated(d1, C); // at T0
  const at = async (t) => { d1.control.now = t; return (await recover(d1, C, 1, c.recovery)).external; };
  const OK = { ok: true, tv: 2, credential: c.credential };
  assert.deepEqual(await at(T0), OK);
  assert.deepEqual(await at(T0 + 899), OK);
  assert.deepEqual(await at(T0 + 900), NO_RECOVERY);
  assert.deepEqual(await at(T0 + 100_000), NO_RECOVERY);
  assert.deepEqual(await at(T0 - 1), NO_RECOVERY);
  // A read stores nothing: a clock set back inside the window is not noticed (the documented clock-rollback limit).
  assert.deepEqual(await at(T0 + 1), OK);
});

test('RO14 integrity: enrollment recovery ends at the first rotation; nothing secret is stored or answered', async () => {
  const d1 = await world();
  const recovery = nonce();
  const code = (await enrollCode(d1, A)).code;
  const g = (await applied(enroll(d1, ENV, new Headers(), { code, handle: 'gail', nonce: nonce(),
    commitment: await recoveryCommitment(recovery) }))).rid;
  const enrolled = { code, handle: 'gail', recovery };
  assert.equal((await recoverEnrollment(d1, ENV, new Headers(), enrolled)).external.ok, true);
  const r = await rotated(d1, g);
  assert.deepEqual((await recoverEnrollment(d1, ENV, new Headers(), enrolled)).external, NO_RECOVERY);
  // What is stored and answered across rotations, refusals and recoveries.
  const seen = [r.out];
  const keep = async (promise) => { const out = await promise; seen.push(out); return out; };
  const c = await request(d1, C);
  await keep(send(d1, C, c));
  await keep(send(d1, C, c)); // refused: outdated
  await keep(recover(d1, C, 1, c.recovery));
  await keep(recover(d1, C, 1, nonce())); // refused
  await keep(recover(d1, g, 1, r.recovery));
  const dump = d1.dump();
  const secrets = [RS, BS, OS, recovery, r.recovery, c.recovery, r.input.nonce, c.input.nonce, token(g, 1), token(g, 2), token(C, 1),
    token(C, 2), token(C, 2).split('.')[2]];
  for (const s of secrets) assert.ok(!dump.includes(s), 'stored');
  const events = rows(d1, "SELECT id, key, fingerprint, attempt, commitment FROM coord_events WHERE action = 'rotate'");
  for (const out of seen) {
    const text = JSON.stringify(out);
    for (const s of [RS, BS, OS, recovery, r.recovery, c.recovery, r.input.nonce, c.input.nonce]) assert.ok(!text.includes(s));
    for (const e of events) for (const v of Object.values(e)) assert.ok(!JSON.stringify(out.external).includes(v));
    for (const v of [r.input.commitment, c.input.commitment]) assert.ok(!text.includes(v));
    assert.ok(!JSON.stringify(out.internal).includes('plsr1'));
  }
});

test('RO15 the answer: a credential leaves only when the committed event is exactly the rotation intended; any discrepancy, or a replay, is inconsistent', async () => {
  const d1 = await world();
  // The diagnosis rewritten to report another version, generation, actor or subject than the event committed: the
  // rotation committed, yet no credential leaves; recovery is the way back to it.
  const other = `'${F}'`;
  for (const [r, why, edit] of [[B, 'version', (s) => s.replace('prior.tv AS ev_tv', 'prior.tv + 1 AS ev_tv')],
    [C, 'generation', (s) => s.replace('prior.gen AS ev_gen', 'prior.gen + 1 AS ev_gen')],
    [D, 'actor', (s) => s.replace('prior.actor AS ev_actor', `${other} AS ev_actor`)],
    [E, 'subject', (s) => s.replace('prior.subject AS ev_subject', `${other} AS ev_subject`)]]) {
    const req = await request(d1, r);
    const out = await send(d1, r, req, rewriting(d1, inDiagnosis(edit)));
    assert.deepEqual([out.internal.outcome, out.external], ['inconsistent', INCONSISTENT], why);
    assert.equal(ident(d1, r).tv, 2, why);
    assert.deepEqual((await recover(d1, r, 1, req.recovery)).external, { ok: true, tv: 2, credential: token(r, 2) }, why);
  }
  // An unexpected replay (labelled: a rotation event with this request's own key and fingerprint while the version
  // stayed, which only a restore or an out-of-band write leaves): nothing is applied and no credential leaves.
  const req = await request(d1, F);
  const ev = { id: `e_${randomBytes(16).toString('hex')}`, key: await requestKey(req.input.nonce),
    fingerprint: await requestFingerprint({ action: 'rotate', principal: F, scope: 'identity', params: { tv: 1, gen: 0,
      commitment: req.input.commitment } }), attempt: randomUUID(), at: T0, actor: F, action: 'rotate', subject: F, gen: 0, tv: 2,
    commitment: req.input.commitment };
  d1.raw.prepare(`INSERT INTO coord_events (${Object.keys(ev).join(', ')}) VALUES (${Object.keys(ev).map((_, i) => `?${i + 1}`).join(', ')})`)
    .run(...Object.values(ev));
  const out = await unchanged(d1, () => send(d1, F, req), INCONSISTENT);
  assert.equal(out.internal.outcome, 'inconsistent');
  assert.equal(ident(d1, F).tv, 1);
});

test('RO16 principals and source: only a credential rotates, itself; coord-rotate.js imports, names and reaches nothing more than it needs, off every route', async () => {
  const d1 = await world();
  // No other principal runs a rotation, before any store call.
  d1.control.calls = 0;
  for (const by of [OPERATOR, BOOTSTRAP, ENROLLMENT]) {
    await assert.rejects(protectedChange(d1, { action: 'rotate', by, scope: { scope: 'identity' }, nonce: nonce(),
      event: { subject: `'${C}'` }, effects: [{ rows: 1, sql: 'UPDATE coord_identities SET tv = tv FROM coord_events AS ev '
        + 'WHERE ev.key = @key AND ev.attempt = @attempt' }] }), TypeError);
  }
  assert.equal(d1.control.calls, 0);
  // Rewritten to name another identity as the subject, the database refuses it (an identity rotates only itself).
  await unchanged(d1, async () => send(d1, A, await request(d1, A), rewriting(d1, inGuard((s) => s.replace(
    /^(INSERT INTO coord_events \([^)]*\) SELECT \?\d+, \?\d+, \?\d+, \?\d+, clock\.now, \?\d+, \?\d+, )\(\?\d+\)/, `$1('${C}')`)))), UNKNOWN);
  assert.deepEqual([ident(d1, A).tv, ident(d1, C).tv], [1, 1]);
  const dir = new URL('../public/_worker.js/', import.meta.url);
  const source = (f) => readFileSync(new URL(f, dir), 'utf8');
  const text = source('coord-rotate.js');
  assert.deepEqual([...text.matchAll(/from\s+['"]\.\/([\w.-]+)['"]/g)].map((m) => m[1]).sort(), ['config.js', 'coord-authority.js',
    'coord-codes.js', 'coord-fields.js', 'coord-op.js', 'coord-store.js', 'coord.js', 'research-auth.js']);
  assert.doesNotMatch(text, /console\.|\bfetch\(|RELAY_KV|headers\.get|\bbearer\(|Date\.now|RESEARCH_TOKEN_SECRET|plsr1|COORD_\w+_SECRET/);
  assert.doesNotMatch(text, /\bOR\s+(IGNORE|REPLACE)\b|ON\s+CONFLICT|\bREPLACE\s+INTO/i);
  // The service clock only, read once in recovery's one query; the rotation's time is the runner's.
  assert.doesNotMatch(text, /unixepoch\((?!\))|\b(datetime|julianday|strftime|date|time)\(|CURRENT_(TIME|DATE|TIMESTAMP)/i);
  assert.equal(text.split('unixepoch()').length - 1, 1);
  assert.doesNotMatch(text, /\bBOOTSTRAP\b|\bENROLLMENT\b|\bOPERATOR\b/);
  assert.doesNotMatch(text.slice(0, text.indexOf('const RECOVERY')), /@rid\b/); // a rotation names no target
  assert.deepEqual([...text.matchAll(/action: '(\w+)'/g)].map((m) => m[1]), ['rotate']);
  assert.match(text, /const by = actorCheck\(cred, \{ scope: 'identity' \}\);/);
  // The accessor of a superseded credential: defined in research-auth.js, used by recovery alone.
  assert.equal(text.split('credentialOf(').length - 1, 1);
  assert.ok(text.indexOf('credentialOf(cred)') > text.indexOf('export async function recoverRotation'));
  for (const f of readdirSync(dir)) {
    assert.equal(/credentialOf/.test(source(f)), ['research-auth.js', 'coord-rotate.js'].includes(f), f);
    assert.equal(/successorMinter/.test(source(f)), ['research-auth.js', 'coord-rotate.js'].includes(f), f);
    assert.equal(/\bSIGNATURES\b/.test(source(f)), f === 'research-auth.js', f);
  }
  // Both operations mint through successorMinter, never through the enrollment minter.
  assert.doesNotMatch(text, /credentialMinter/);
  assert.equal(text.split('await successorMinter(env, cred)').length - 1, 2);
  // The signatures: set by credential() alone, read by successorMinter() alone, never exported.
  const auth = source('research-auth.js');
  assert.equal(auth.split('SIGNATURES.set(').length - 1, 1);
  assert.ok(auth.indexOf('SIGNATURES.set(') > auth.indexOf('export async function credential('));
  assert.ok(auth.indexOf('SIGNATURES.set(') < auth.indexOf('function branded('));
  assert.equal(auth.split('SIGNATURES.get(').length - 1, 1);
  assert.ok(auth.indexOf('SIGNATURES.get(') > auth.indexOf('export async function successorMinter('));
  assert.doesNotMatch(auth, /export\s+(const|let|var)\s+SIGNATURES|export\s*\{[^}]*\bSIGNATURES\b/);
  assert.ok(text.split('\n').length <= 300);
  const reached = new Set();
  for (const todo = ['index.js']; todo.length;) {
    const f = todo.pop();
    if (reached.has(f)) continue;
    reached.add(f);
    for (const m of source(f).matchAll(/\bfrom\s+['"]\.\/([\w.-]+\.js)['"]/g)) todo.push(m[1]);
  }
  assert.ok(reached.has('relay.js') && reached.has('coord.js'));
  for (const f of ['coord-rotate.js', 'coord-fields.js', 'research-auth.js']) assert.ok(!reached.has(f), f);
});

test('RO17 coord-fields.js: the one strict-field check, shared by every operation since 008D.2, with no copy left', () => {
  const valid = { tv: 1, gen: 0, commitment: 'c', nonce: 'n' };
  const names = Object.keys(valid);
  // Accepted: a plain object, one with no prototype, a frozen one, a JSON body; the order of the names is free.
  for (const input of [{ ...valid }, Object.assign(Object.create(null), valid), Object.freeze({ ...valid }),
    JSON.parse(JSON.stringify(valid))]) {
    assert.equal(exactly(input, names), true);
    assert.equal(exactly(input, [...names].reverse()), true);
  }
  // Refused: every other form; an accessor is never invoked.
  const { forms, reads } = otherForms(valid, { rid: 'r', kind: 'k' });
  for (const [why, input] of forms) assert.equal(exactly(input, names), false, why);
  assert.equal(reads.n, 0);
  assert.equal(exactly({}, []), true);
  assert.equal(exactly({ a: 1 }, []), false);
  // The source: no imports in coord-fields.js; each strict operation imports it and keeps no local copy.
  const dir = new URL('../public/_worker.js/', import.meta.url);
  const source = (f) => readFileSync(new URL(f, dir), 'utf8');
  assert.doesNotMatch(source('coord-fields.js'), /\bimport\b|console\.|\bfetch\(/);
  for (const f of ['coord-restrict.js', 'coord-suspend.js', 'coord-revoke.js', 'coord-rotate.js']) {
    assert.match(source(f), /^import \{ exactly \} from '\.\/coord-fields\.js';$/m, f);
  }
  for (const f of readdirSync(dir).filter((x) => x !== 'coord-fields.js')) {
    assert.doesNotMatch(source(f), /\b(const|function|let|var)\s+exactly\b|Reflect\.ownKeys/, f);
  }
});

test('RO18 keys: a credential authenticated with one research secret yields no successor under another, in rotation and recovery alike, and changes nothing; the same effective key mints', async () => {
  const d1 = await world();
  const ENV_B = Object.freeze({ ...ENV, RESEARCH_TOKEN_SECRET: RS2 });
  const credUnder = async (r, tv, secret, env) => {
    const c = await credential(bearerOf(token(r, tv, secret)), env);
    assert.ok(!(c instanceof Response));
    return c;
  };
  const rotateReq = async (r) => { const req = await request(d1, r); return { ...req, input: { ...req.input } }; };
  const UNAUTHORIZED = Object.freeze({ ok: false, outcome: 'refused', error: 'unauthorized' });
  const seen = [];
  const keep = async (promise) => { const out = await promise; seen.push(out); return out; };
  // Rotation: C's credential, authenticated with secret A, presented with an env holding secret B. Refused before any
  // store call: no event, no version step, no credential.
  const cA = await cred(C);
  const req = await rotateReq(C);
  let out = await unchanged(d1, () => keep(rotateCredential(d1, ENV_B, cA, req.input)), refused('unauthorized'), 0, 'rotate: A then B');
  assert.deepEqual(out.internal, UNAUTHORIZED);
  // The other way round: authenticated with B (where B is the configured secret), minted with A.
  const cB = await credUnder(D, 1, RS2, ENV_B);
  out = await unchanged(d1, async () => keep(rotateCredential(d1, ENV, cB, (await rotateReq(D)).input)), refused('unauthorized'), 0,
    'rotate: B then A');
  assert.deepEqual(out.internal, UNAUTHORIZED);
  // The request whose key did not match was never sent: the same request, with the same credential and the env that
  // authenticated it, applies.
  assert.deepEqual((await rotateCredential(d1, ENV, cA, req.input)).external, { ok: true, replay: false, tv: 2, credential: token(C, 2) });
  // Recovery of an otherwise eligible committed rotation (E's, lost after commit): refused under the other key before
  // anything is read, and it still recovers with the key that authenticated the credential.
  const e = await rotateReq(E);
  assert.deepEqual((await send(d1, E, e, losing(d1))).external, UNKNOWN);
  assert.deepEqual(ident(d1, E), { tv: 2, gen: 0, status: 'active' });
  out = await unchanged(d1, async () => keep(recoverRotation(d1, ENV_B, await cred(E, 1), { recovery: e.recovery })), refused('unauthorized'),
    0, 'recover: A then B');
  assert.deepEqual(out.internal, UNAUTHORIZED);
  const eB = await credUnder(E, 1, RS2, ENV_B);
  out = await unchanged(d1, () => keep(recoverRotation(d1, ENV, eB, { recovery: e.recovery })), refused('unauthorized'), 0, 'recover: B then A');
  assert.deepEqual(out.internal, UNAUTHORIZED);
  assert.deepEqual((await recover(d1, E, 1, e.recovery)).external, { ok: true, tv: 2, credential: token(E, 2) });
  // Nothing of either secret, the presented signature or a credential is answered by a key refusal.
  for (const o of seen) {
    const text = JSON.stringify(o);
    for (const x of [RS, RS2, token(C, 1).split('.')[2], token(D, 1, RS2).split('.')[2], token(E, 1).split('.')[2], 'plsr1']) {
      assert.ok(!text.includes(x));
    }
  }
  // The same effective key mints: another env object with the same secret, and a secret HMAC treats as the same key
  // (zero padding, as coordKey compares secrets), which credential() itself accepts the token under.
  const F1 = await cred(F);
  const PADDED = Object.freeze({ ...ENV, RESEARCH_TOKEN_SECRET: `${RS}00` });
  const f = await rotateReq(F);
  assert.deepEqual((await rotateCredential(d1, PADDED, F1, f.input)).external, { ok: true, replay: false, tv: 2, credential: token(F, 2) });
  assert.deepEqual((await recoverRotation(d1, { ...ENV }, await credUnder(F, 1, RS, PADDED), { recovery: f.recovery })).external,
    { ok: true, tv: 2, credential: token(F, 2) });
  // Missing, malformed or reused key configuration still fails closed in both, before any store call; a failing crypto
  // implementation is unavailable.
  const cC = await cred(C, 2);
  const cE = await cred(E, 1);
  for (const env of [{ ...ENV, RESEARCH_TOKEN_SECRET: undefined }, { ...ENV, RESEARCH_TOKEN_SECRET: '' },
    { ...ENV, RESEARCH_TOKEN_SECRET: 'short' }, { ...ENV, RESEARCH_TOKEN_SECRET: RS.toUpperCase() },
    { ...ENV, RESEARCH_TOKEN_SECRET: `${RS}0` }, { ...ENV, RESEARCH_TOKEN_SECRET: RS.repeat(3) },
    { ...ENV, RESEARCH_TOKEN_SECRET: BS }, { ...ENV, COORD_OPERATOR_SECRET: RS }, { ...ENV, TOKEN_HMAC_SECRET: RS },
    { ...ENV, ADMIN_KEY: Buffer.from(RS, 'hex').toString('base64') }]) {
    const why = JSON.stringify(Object.keys(env));
    await unchanged(d1, async () => rotateCredential(d1, env, cC, (await rotateReq(C)).input), refused('coord_not_configured'), 0, why);
    await unchanged(d1, () => recoverRotation(d1, env, cE, { recovery: e.recovery }), refused('coord_not_configured'), 0, why);
  }
  for (const name of ['importKey', 'sign']) {
    const r1 = await withFailing(name, async () => rotateCredential(d1, ENV, cC, (await rotateReq(C)).input));
    const r2 = await withFailing(name, () => recoverRotation(d1, ENV, cE, { recovery: e.recovery }));
    for (const r of [r1, r2]) assert.deepEqual([r.internal.outcome, r.external], ['unavailable', refused('coord_unavailable')], name);
  }
  assert.deepEqual([ident(d1, C), ident(d1, E)], [{ tv: 2, gen: 0, status: 'active' }, { tv: 2, gen: 0, status: 'active' }]);
  // Copied, forged or caller-built credentials: no object credential() did not make passes, under either key, before any
  // store call; a token forged with another secret, or with its signature altered, does not authenticate.
  d1.control.calls = 0;
  const copies = [{ rid: C, tv: 2 }, Object.freeze({ ...cC }), structuredClone(cC), Object.create(cC), new Proxy(cC, {}),
    Object.freeze(Object.assign(Object.create(null), cC))];
  for (const c of copies) {
    for (const env of [ENV, ENV_B]) {
      await assert.rejects(rotateCredential(d1, env, c, { tv: 2, gen: 0, commitment: sha(nonce()), nonce: nonce() }), TypeError);
      await assert.rejects(recoverRotation(d1, env, c, { recovery: e.recovery }), TypeError);
      await assert.rejects(successorMinter(env, c), TypeError);
    }
  }
  assert.equal(d1.control.calls, 0);
  const t = token(C, 2);
  for (const forged of [token(C, 2, RS2), `${t.slice(0, -1)}${t.endsWith('A') ? 'B' : 'A'}`, `${t.split('.').slice(0, 2).join('.')}.${'A'.repeat(43)}`]) {
    const res = await credential(bearerOf(forged), ENV);
    assert.deepEqual([res.status, await res.json()], [401, refused('unauthorized')]);
  }
  // The binding is private: a credential is still exactly {rid, tv}, and the accessor and the minter give nothing more.
  for (const c of [cC, credentialOf(cC)]) {
    assert.deepEqual(Reflect.ownKeys(c), ['rid', 'tv']);
    assert.deepEqual(JSON.parse(JSON.stringify(c)), { rid: C, tv: 2 });
  }
  const mint = await successorMinter(ENV, cC);
  assert.ok(typeof mint === 'function' && Object.isFrozen(mint) && mint.length === 0);
  assert.equal(await mint(), token(C, 3));
  assert.equal(await successorMinter(ENV_B, cC), 'unauthorized');
  assert.equal(await successorMinter({ ...ENV, RESEARCH_TOKEN_SECRET: undefined }, cC), 'coord_not_configured');
  // At TV_MAX there is no successor: the minter refuses to mint past it.
  const last = await successorMinter(ENV, await cred(C, TV_MAX));
  await assert.rejects(last(), TypeError);
});
