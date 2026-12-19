// Bootstrap (008C.2) over the node:sqlite D1 fake (d1.js): the bootstrap secret (BA), the operator's issuance (BI) and
// cancellation (BC) of operator codes, mode B redemption (BR), lost responses and pre-commit aborts (BL), and the
// sources (BZ). Kinds kind_a and kind_b are synthetic, registered by these tests only; secrets, ids and handles are
// synthetic. State is built through the operations themselves; identity status, credential versions and restrictions
// through their events (coord-states.js, migration 0004); raw SQL only sets the schema version.
// Evidence: node:sqlite and Node's WebCrypto, one call at a time. Nothing here ran on D1 or workerd, and no test shows
// behaviour under concurrent batches: competing requests are interleaved sequentially.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac, randomBytes } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { MIGRATIONS, fakeD1 } from './d1.js';
import * as states from './coord-states.js';
import { ADMIN, INSTALL_ID, call, fakeEnv } from './fake.js';
import { COORD } from '../public/_worker.js/config.js';
import { codeDigest, parseCode } from '../public/_worker.js/coord-codes.js';
import { isId, newId } from '../public/_worker.js/coord-ids.js';
import { bootstrapRefusal, redeemBootstrapCode } from '../public/_worker.js/coord-bootstrap.js';
import { cancelOperatorCode, issueBootstrapCode, issueOperatorEnrollmentCode, issueStewardEnrollmentCode }
  from '../public/_worker.js/coord-issue.js';
import { credential } from '../public/_worker.js/research-auth.js';

const T0 = 1_700_000_000;
const sha = (s) => createHash('sha256').update(s).digest('hex');
const RS = sha('synthetic research token secret, bootstrap tests only');
const BS = sha('synthetic bootstrap secret, tests only');
const ENV = Object.freeze({ RESEARCH_TOKEN_SECRET: RS, COORD_BOOTSTRAP_SECRET: BS });
const rid = (s) => `r_${sha(`bootstrap test rid ${s}`).slice(0, 32)}`;
const [A, B, C] = ['a', 'b', 'c'].map(rid);
const nonce = () => randomBytes(16).toString('hex');
const KIND_A = 'kind_a';

function world() {
  const d1 = fakeD1({ schema: "INSERT INTO coord_kinds (kind) VALUES ('kind_a'), ('kind_b');" });
  d1.control.now = T0;
  const add = d1.raw.prepare("INSERT INTO coord_identities (rid, handle, tv, status, created_at) VALUES (?1, ?2, 1, 'active', 0)");
  for (const [r, h] of [[A, 'alice'], [B, 'bob'], [C, 'carol']]) add.run(r, h);
  d1.control.calls = 0;
  return d1;
}
const b64 = (s) => Buffer.from(s).toString('base64url');
const mac = (msg) => createHmac('sha256', Buffer.from(RS, 'hex')).update(msg).digest('base64url');
const token = (r, tv = 1) => `plsr1.${b64(`${r}:${tv}`)}.${mac(`v1r:${r}:${tv}`)}`;
async function cred(r = A, tv = 1) {
  const c = await credential(new Request('https://relay.test/coord/x', { headers: { authorization: `Bearer ${token(r, tv)}` } }), ENV);
  assert.ok(!(c instanceof Response));
  return c;
}
const get = (d1, sql, ...v) => { const r = d1.raw.prepare(sql).get(...v); return r && { ...r }; };
const count = (d1, table, where = '1') => get(d1, `SELECT count(*) AS n FROM ${table} WHERE ${where}`).n;
const exec = (d1, sql) => d1.raw.exec(sql);
const refused = (error) => ({ ok: false, error });
// The lifecycle fields every event reports (migration 0004): none for the 008C actions.
// The 0004 lifecycle fields and the 0005 project fields (008E.1a): null on every 008C event.
const NO_LIFECYCLE = Object.freeze({ restriction_id: null, suspension_id: null, gen: null, tv: null, voided: null,
  project_id: null, offer_id: null, membership_id: null, subject_id: null, version_id: null, digest: null,
  review_id: null, consent_id: null, decision_id: null, executor_id: null, effect_id: null, attempt_id: null, source_id: null,
    verification_id: null, publication_id: null });

const opEnroll = (d1, input = {}, secret = BS, env = ENV) =>
  issueOperatorEnrollmentCode(d1, env, secret, { kind: KIND_A, nonce: nonce(), ...input });
const opBoot = (d1, input = {}, secret = BS, env = ENV) =>
  issueBootstrapCode(d1, env, secret, { kind: KIND_A, rid: A, nonce: nonce(), ...input });
const opCancel = (d1, input = {}, secret = BS, env = ENV) =>
  cancelOperatorCode(d1, env, secret, { kind: KIND_A, nonce: nonce(), ...input });
const redeem = async (d1, code, input = {}, by = A, tv = 1) =>
  redeemBootstrapCode(d1, await cred(by, tv), { kind: KIND_A, code, nonce: nonce(), ...input });

async function initialize(d1, kind, r) {
  const b = await opBoot(d1, { kind, rid: r });
  assert.equal(b.internal.outcome, 'applied');
  const out = await redeem(d1, b.external.code, { kind }, r);
  assert.equal(out.internal.outcome, 'applied');
  return { code: b.external.code, code_id: b.external.code_id, grant: out.internal.event.grant_id };
}

// Bindings: a response lost after commit, a call that never reached the store, and a competitor that commits after
// the operation's own checks before the store and before its batch runs.
const losing = (d1) => ({ prepare: (s) => d1.prepare(s), batch: async (l) => { await d1.batch(l); throw new Error('lost'); } });
const unsent = (d1) => ({ prepare: (s) => d1.prepare(s), batch: async () => { throw new Error('unreachable'); } });
const late = (d1, first) => ({ prepare: (s) => d1.prepare(s), batch: async (l) => { await first(); return d1.batch(l); } });

// A refusal: its fixed answer, every table as it was, no event; optionally the number of store calls.
async function unchanged(d1, run, expected, calls) {
  const before = d1.dump();
  d1.control.calls = 0;
  const out = await run();
  assert.deepEqual(out.external, expected);
  assert.equal(out.internal.ok, false);
  assert.equal(d1.dump(), before);
  if (calls !== undefined) assert.equal(d1.control.calls, calls);
  return out;
}

// BA: the bootstrap secret

test('BA1 only the configured bootstrap secret authenticates; anything else is unauthorized before any store call', async () => {
  assert.equal(await bootstrapRefusal(ENV, BS), null);
  for (const presented of [undefined, null, 0, {}, [BS], Buffer.from(BS, 'hex'), '', BS.toUpperCase(), ` ${BS}`, `${BS}\n`,
    BS.slice(0, -1), `${BS}0`, sha('another'), RS, `Bearer ${BS}`, 'x'.repeat(257), `${BS.slice(0, 63)}\ud800`]) {
    assert.equal(await bootstrapRefusal(ENV, presented), 'unauthorized', String(presented));
  }
  const d1 = world();
  const ops = [(s) => issueOperatorEnrollmentCode(d1, ENV, s, { kind: KIND_A, nonce: nonce() }),
    (s) => issueBootstrapCode(d1, ENV, s, { kind: KIND_A, rid: A, nonce: nonce() }),
    (s) => cancelOperatorCode(d1, ENV, s, { kind: KIND_A, code_id: newId('c'), nonce: nonce() })];
  for (const op of ops) {
    for (const s of [sha('wrong'), undefined, null, RS]) await unchanged(d1, () => op(s), refused('unauthorized'), 0);
  }
  // Authentication comes before the request's form: a bad request without the secret is still unauthorized.
  await unchanged(d1, () => opEnroll(d1, { kind: 'Bad' }, 'nope'), refused('unauthorized'), 0);
});

test('BA2 a missing, malformed or reused COORD_BOOTSTRAP_SECRET fails closed for every presented value', async () => {
  const hex = Buffer.from(BS, 'hex');
  const bad = [{ RESEARCH_TOKEN_SECRET: RS }, { ...ENV, COORD_BOOTSTRAP_SECRET: '' }, { ...ENV, COORD_BOOTSTRAP_SECRET: 'ab'.repeat(31) },
    { ...ENV, COORD_BOOTSTRAP_SECRET: BS.toUpperCase() }, { ...ENV, COORD_BOOTSTRAP_SECRET: `${BS}a` },
    { ...ENV, COORD_BOOTSTRAP_SECRET: 'zz'.repeat(32) }, { ...ENV, COORD_BOOTSTRAP_SECRET: 'ab'.repeat(65) },
    { ...ENV, COORD_BOOTSTRAP_SECRET: RS }, { ...ENV, ADMIN_KEY: BS }, { ...ENV, TOKEN_HMAC_SECRET: hex.toString('base64') },
    { ...ENV, MOTHERSHIP_SENDER_KEY: BS.toUpperCase() }];
  for (const env of bad) {
    for (const presented of [env.COORD_BOOTSTRAP_SECRET, BS, 'x']) {
      assert.equal(await bootstrapRefusal(env, presented), 'coord_not_configured', JSON.stringify(env));
    }
    const d1 = world();
    for (const op of [opEnroll, opBoot]) {
      await unchanged(d1, () => op(d1, {}, env.COORD_BOOTSTRAP_SECRET ?? BS, env), refused('coord_not_configured'), 0);
    }
  }
});

test('BA3 a failure of the crypto implementation is coord_unavailable with no store call, and names no secret', async () => {
  const subtle = globalThis.crypto.subtle;
  subtle.digest = async () => { throw new Error(`boom ${BS}`); };
  try {
    for (const env of [ENV, { ...ENV, TURNSTILE_SECRET_KEY: 'k'.repeat(65) }]) { // the reuse check hashes a long secret
      assert.equal(await bootstrapRefusal(env, BS), 'coord_unavailable');
      const d1 = world();
      const out = await unchanged(d1, () => opEnroll(d1, {}, BS, env), refused('coord_unavailable'), 0);
      assert.equal(out.internal.outcome, 'unavailable');
      assert.ok(!JSON.stringify(out).includes(BS));
    }
  } finally {
    delete subtle.digest;
  }
  assert.equal(await bootstrapRefusal(ENV, BS), null);
});

test('BA4 the bootstrap secret is no research credential, no WIRE key and no authority beyond operator codes', async () => {
  const bearing = (t) => new Request('https://relay.test/coord/x', { headers: { authorization: `Bearer ${t}` } });
  const asCredential = await credential(bearing(BS), ENV);
  assert.equal(asCredential.status, 401);
  assert.deepEqual(await asCredential.json(), { ok: false, error: 'unauthorized' });
  const wire = fakeEnv({ COORD_BOOTSTRAP_SECRET: BS });
  assert.equal((await call(wire, 'POST', '/admin/revoke', { body: { id: INSTALL_ID }, token: BS })).status, 401);
  assert.equal((await call(wire, 'POST', '/admin/revoke', { body: { id: INSTALL_ID }, token: ADMIN })).status, 200);
  // Redemption takes the bound identity's credential, never the secret or a principal object.
  const d1 = world();
  const b = await opBoot(d1);
  for (const by of [BS, { principal: 'bootstrap' }, { rid: A, tv: 1 }]) {
    await assert.rejects(redeemBootstrapCode(d1, by, { kind: KIND_A, code: b.external.code, nonce: nonce() }), TypeError);
  }
  // Once the kind is initialized, the secret can issue nothing for it, and cannot touch a steward's code.
  const init = await initialize(d1, 'kind_b', C);
  const steward = await issueStewardEnrollmentCode(d1, await cred(C), { kind: 'kind_b', nonce: nonce() });
  assert.equal(steward.internal.outcome, 'applied');
  await unchanged(d1, () => opEnroll(d1, { kind: 'kind_b' }), refused('kind_initialized'));
  await unchanged(d1, () => opBoot(d1, { kind: 'kind_b', rid: B }), refused('kind_initialized'));
  await unchanged(d1, () => opCancel(d1, { kind: 'kind_b', code_id: steward.external.code_id }), refused('code_not_found'));
  await unchanged(d1, () => opCancel(d1, { kind: 'kind_b', code_id: init.code_id }), refused('code_closed'));
});

// BI: the operator's issuance

test('BI1 an operator enrollment code: the code once, its digest stored under a random id, one bootstrap_issue event', async () => {
  const d1 = world();
  const out = await opEnroll(d1);
  const x = out.external;
  assert.deepEqual(Object.keys(x).sort(), ['code', 'code_id', 'expires_at', 'ok', 'replay']);
  assert.equal(x.ok, true);
  assert.equal(x.replay, false);
  assert.equal(parseCode(x.code), 'enrollment');
  assert.ok(isId('c', x.code_id));
  assert.equal(x.expires_at, T0 + COORD.ttl.enrollment);
  const ev = out.internal.event;
  assert.deepEqual(get(d1, 'SELECT * FROM coord_codes'), { id: x.code_id, digest: await codeDigest(x.code), type: 'enrollment',
    kind: KIND_A, role: null, rid: null, issuer_grant: null, issue_event: ev.id, issued_at: T0, expires_at: T0 + COORD.ttl.enrollment,
    state: 'outstanding', closed_at: null, close_event: null, project_id: null });
  assert.deepEqual(get(d1, 'SELECT actor, action, subject, kind, role, code_id, grant_id, commitment, at FROM coord_events'),
    { actor: 'bootstrap', action: 'bootstrap_issue', subject: null, kind: KIND_A, role: null, code_id: x.code_id, grant_id: null,
      commitment: null, at: T0 });
  assert.ok(!d1.dump().includes(x.code) && !d1.dump().includes(x.code.slice(8)));
  assert.notEqual((await opEnroll(d1)).external.code, x.code);
  assert.equal(count(d1, 'coord_events'), 2);
});

test('BI2 a bootstrap code is bound at issuance to one existing identity, as steward, for 24 hours', async () => {
  const d1 = world();
  const out = await opBoot(d1, { rid: B });
  assert.equal(parseCode(out.external.code), 'bootstrap');
  assert.equal(out.external.expires_at, T0 + COORD.ttl.bootstrap);
  assert.deepEqual(get(d1, 'SELECT type, kind, role, rid, issuer_grant, expires_at, state FROM coord_codes'),
    { type: 'bootstrap', kind: KIND_A, role: 'steward', rid: B, issuer_grant: null, expires_at: T0 + COORD.ttl.bootstrap,
      state: 'outstanding' });
  assert.deepEqual(get(d1, 'SELECT actor, action, subject, role FROM coord_events'),
    { actor: 'bootstrap', action: 'bootstrap_issue', subject: B, role: 'steward' });
  assert.equal(count(d1, 'coord_kind_init') + count(d1, 'coord_roles'), 0); // issuance initializes nothing
});

test('BI3 issuance refusals change nothing: kind, initialization, bound identity, schema and the request form', async () => {
  const d1 = world();
  await initialize(d1, 'kind_b', C);
  states.suspend(d1, B);
  const cases = [
    [() => opEnroll(d1, { kind: 'kind_z' }), 'kind_unsupported'], [() => opBoot(d1, { kind: 'kind_z' }), 'kind_unsupported'],
    [() => opEnroll(d1, { kind: 'kind_b' }), 'kind_initialized'], [() => opBoot(d1, { kind: 'kind_b', rid: A }), 'kind_initialized'],
    [() => opBoot(d1, { rid: rid('nobody') }), 'target_ineligible'], [() => opBoot(d1, { rid: B }), 'target_ineligible'],
  ];
  for (const [run, error] of cases) await unchanged(d1, run, refused(error));
  for (const input of [{ kind: 'Kind_a' }, { kind: 'kind-a' }, { kind: '' }, { kind: undefined }, { nonce: 'x' },
    { nonce: nonce().toUpperCase() }, { rid: 'r_123' }, { rid: A.toUpperCase() }, { rid: newId('c') }]) {
    await unchanged(d1, () => opBoot(d1, input), refused('bad_request'), 0);
  }
  await unchanged(d1, () => issueOperatorEnrollmentCode(d1, ENV, BS, null), refused('bad_request'), 0);
  // Revoked: ineligible. Restricted in this kind: impossible, since a bootstrap code's kind is not initialized and a
  // restriction needs an initialized kind (0004), so the schema refuses that state. Restricted in another kind only
  // (C, kind_b's only steward: a restriction the operation would refuse, built by the fixture): eligible.
  states.reinstate(d1, B);
  states.revoke(d1, B);
  await unchanged(d1, () => opBoot(d1, { rid: B }), refused('target_ineligible'));
  assert.throws(() => states.restrict(d1, A, KIND_A), /FOREIGN KEY/);
  states.restrict(d1, C, 'kind_b');
  assert.equal((await opBoot(d1, { rid: C })).internal.outcome, 'applied');
  // The exact schema is checked inside the transaction, first.
  exec(d1, 'INSERT INTO coord_schema (version) VALUES (13)');
  await unchanged(d1, () => opEnroll(d1, { kind: 'kind_z' }), refused('coord_schema_mismatch'));
});

test('BI4 quotas count outstanding codes per kind and type, expired or not, until they are cancelled', async () => {
  const d1 = world();
  const first = [];
  for (let i = 0; i < COORD.quota.operatorEnrollmentPerKind; i += 1) first.push((await opEnroll(d1)).external);
  await unchanged(d1, () => opEnroll(d1), refused('code_quota'));
  for (let i = 0; i < COORD.quota.bootstrapPerKind; i += 1) assert.equal((await opBoot(d1)).internal.outcome, 'applied');
  await unchanged(d1, () => opBoot(d1, { rid: B }), refused('code_quota'));
  assert.equal((await opEnroll(d1, { kind: 'kind_b' })).internal.outcome, 'applied'); // another kind
  d1.control.now = T0 + COORD.ttl.enrollment + 1; // every code has expired and still counts
  await unchanged(d1, () => opEnroll(d1), refused('code_quota'));
  assert.equal((await opCancel(d1, { code_id: first[0].code_id })).internal.outcome, 'applied');
  assert.equal((await opEnroll(d1)).internal.outcome, 'applied');
  await unchanged(d1, () => opEnroll(d1), refused('code_quota'));
  assert.deepEqual([COORD.quota.operatorEnrollmentPerKind, COORD.quota.bootstrapPerKind], [3, 3]);
});

test('BI5 the same request nonce with any other issuance parameter, principal or action is request_reused', async () => {
  const d1 = world();
  const n = nonce();
  assert.equal((await opBoot(d1, { nonce: n })).internal.outcome, 'applied');
  await unchanged(d1, () => opBoot(d1, { nonce: n, rid: B }), refused('request_reused'));
  await unchanged(d1, () => opBoot(d1, { nonce: n, kind: 'kind_b' }), refused('request_reused'));
  await unchanged(d1, () => opEnroll(d1, { nonce: n }), refused('request_reused')); // another type, same action
  await unchanged(d1, () => opCancel(d1, { nonce: n, code_id: get(d1, 'SELECT id FROM coord_codes').id }), refused('request_reused'));
  assert.deepEqual((await opBoot(d1, { nonce: n })).external.replay, true);
});

// BC: the operator's cancellation

test('BC1 the operator cancels operator codes, expired or not, also after the kind is initialized; nothing else', async () => {
  const d1 = world();
  const e = (await opEnroll(d1)).external;
  const b = (await opBoot(d1, { rid: B })).external;
  const out = await opCancel(d1, { code_id: e.code_id });
  assert.deepEqual(out.external, { ok: true, replay: false, code_id: e.code_id });
  assert.deepEqual(get(d1, 'SELECT state, closed_at, close_event FROM coord_codes WHERE id = ?1', e.code_id),
    { state: 'cancelled', closed_at: T0, close_event: out.internal.event.id });
  assert.deepEqual(get(d1, 'SELECT actor, action, kind, code_id FROM coord_events WHERE id = ?1', out.internal.event.id),
    { actor: 'bootstrap', action: 'bootstrap_cancel', kind: KIND_A, code_id: e.code_id });
  await unchanged(d1, () => opCancel(d1, { code_id: e.code_id }), refused('code_closed'));
  await unchanged(d1, () => opCancel(d1, { code_id: newId('c') }), refused('code_not_found'));
  await unchanged(d1, () => opCancel(d1, { kind: 'kind_b', code_id: b.code_id }), refused('code_not_found')); // another kind
  await unchanged(d1, () => opCancel(d1, { kind: 'kind_z', code_id: b.code_id }), refused('kind_unsupported'));
  await unchanged(d1, () => opCancel(d1, { code_id: 'c_1' }), refused('bad_request'), 0);
  // An expired code is cancelled like any other; a cancelled bootstrap code initializes nothing.
  d1.control.now = T0 + COORD.ttl.bootstrap;
  assert.equal((await opCancel(d1, { code_id: b.code_id })).internal.outcome, 'applied');
  await unchanged(d1, () => redeem(d1, b.code, {}, B), refused('code_invalid'));
  // After initialization: no issuance, but outstanding operator codes still cancel and never redeem, and the identical
  // issuance request is still answered with the code's id: the operator keeps the authority to cancel it.
  const leftNonce = nonce();
  const left = (await opEnroll(d1, { nonce: leftNonce })).external;
  const init = await initialize(d1, KIND_A, A);
  await unchanged(d1, () => opEnroll(d1), refused('kind_initialized'));
  assert.deepEqual((await opEnroll(d1, { nonce: leftNonce })).external, { ok: true, replay: true, code_id: left.code_id });
  assert.equal(get(d1, 'SELECT state FROM coord_codes WHERE id = ?1', left.code_id).state, 'outstanding'); // untouched
  assert.equal((await opCancel(d1, { code_id: left.code_id })).internal.outcome, 'applied');
  await unchanged(d1, () => opCancel(d1, { code_id: init.code_id }), refused('code_closed')); // the redeemed one
});

// BR: mode B redemption

test('BR1 redemption initializes the kind for good: one event, the initialization, one steward grant, the code spent', async () => {
  const d1 = world();
  const b = (await opBoot(d1)).external;
  d1.control.now = T0 + 60;
  const before = { events: count(d1, 'coord_events'), identities: count(d1, 'coord_identities') };
  const out = await redeem(d1, b.code);
  // The answer names the steward grant it created: the one stored grant.
  assert.deepEqual(out.external, { ok: true, replay: false, kind: KIND_A, role: 'steward', grant_id: get(d1, 'SELECT id FROM coord_roles').id });
  const ev = out.internal.event;
  assert.deepEqual({ ...ev, id: null, grant_id: null }, { id: null, at: T0 + 60, actor: A, subject: A, kind: KIND_A, role: 'steward',
    code_id: b.code_id, grant_id: null, ...NO_LIFECYCLE });
  assert.ok(isId('g', ev.grant_id));
  assert.deepEqual(get(d1, 'SELECT * FROM coord_kind_init'), { kind: KIND_A, rid: A, code_id: b.code_id, event_id: ev.id, at: T0 + 60 });
  assert.deepEqual(get(d1, 'SELECT * FROM coord_roles'), { id: ev.grant_id, rid: A, role: 'steward', kind: KIND_A, code_id: b.code_id,
    granted_at: T0 + 60, grant_event: ev.id, ended_at: null, end_event: null });
  assert.deepEqual(get(d1, 'SELECT state, closed_at, close_event FROM coord_codes'), { state: 'redeemed', closed_at: T0 + 60, close_event: ev.id });
  assert.deepEqual(get(d1, 'SELECT * FROM coord_effective_roles'), { grant_id: ev.grant_id, rid: A, role: 'steward', kind: KIND_A });
  assert.deepEqual({ events: count(d1, 'coord_events'), identities: count(d1, 'coord_identities') },
    { events: before.events + 1, identities: before.identities }); // one event; no identity created
});

test('BR2 a refused redemption changes nothing and leaves the code outstanding: code, identity, kind and actor checks', async () => {
  const d1 = world();
  const forA = (await opBoot(d1)).external;
  const forB = (await opBoot(d1, { rid: B })).external;
  const elsewhere = (await opBoot(d1, { kind: 'kind_b' })).external;
  const enrollment = (await opEnroll(d1)).external;
  const cases = [
    [() => redeem(d1, forB.code), 'code_invalid'], // bound to another identity
    [() => redeem(d1, forA.code, {}, B), 'code_invalid'],
    [() => redeem(d1, elsewhere.code), 'code_invalid'], // a code of another kind
    [() => redeem(d1, `plsc1-b-${'0'.repeat(32)}`), 'code_invalid'], // unknown
    [() => redeem(d1, enrollment.code), 'code_invalid'], // another type
    [() => redeem(d1, forA.code.toUpperCase()), 'code_invalid'],
    [() => redeem(d1, forA.code, { kind: 'kind_z' }), 'kind_unsupported'],
    [() => redeem(d1, forA.code, { kind: 'Kind' }), 'bad_request'],
    [() => redeem(d1, forA.code, { nonce: 'n' }), 'bad_request'],
  ];
  for (const [run, error] of cases) await unchanged(d1, run, refused(error));
  // The actor's current credential version and status, inside the transaction. A kind restriction never applies here:
  // a bootstrap code's kind is not initialized, and a restriction needs an initialized kind (0004).
  for (const [change, error, tv] of [[() => states.rotate(d1, A), 'credential_outdated', 1],
    [() => states.suspend(d1, A), 'identity_suspended', 2]]) {
    change();
    await unchanged(d1, () => redeem(d1, forA.code, {}, A, tv), refused(error));
  }
  states.reinstate(d1, A);
  assert.throws(() => states.restrict(d1, A, KIND_A), /FOREIGN KEY/);
  states.revoke(d1, A);
  await unchanged(d1, () => redeem(d1, forA.code, {}, A, 2), refused('identity_revoked'));
  await unchanged(d1, () => redeem(d1, forA.code, {}, A, 3), refused('unauthorized'));
  assert.equal(count(d1, 'coord_codes', "state = 'outstanding'"), 4);
  // Expiry, exactly: one second before it redeems; at expires_at it does not.
  const w = world();
  const code = (await opBoot(w)).external;
  w.control.now = code.expires_at;
  await unchanged(w, () => redeem(w, code.code), refused('code_invalid'));
  w.control.now = code.expires_at - 1;
  assert.equal((await redeem(w, code.code)).internal.outcome, 'applied');
  // A spent code, and a schema that is not exactly 1..3.
  await unchanged(w, () => redeem(w, code.code), refused('code_invalid'));
  exec(w, 'DELETE FROM coord_schema WHERE version = 2');
  await unchanged(w, () => redeem(w, code.code), refused('coord_schema_mismatch'));
});

test('BR3 competing bootstraps: one initializes; the other is refused, initializes nothing and stays outstanding', async () => {
  const d1 = world();
  const forA = (await opBoot(d1)).external;
  const forB = (await opBoot(d1, { rid: B })).external;
  // B's request passed every check before the store; A's redemption commits just before B's batch runs.
  let first;
  const competing = late(d1, async () => { first = await redeem(d1, forA.code); });
  const second = await redeemBootstrapCode(competing, await cred(B), { kind: KIND_A, code: forB.code, nonce: nonce() });
  assert.equal(first.internal.outcome, 'applied');
  assert.deepEqual(second.external, refused('kind_initialized'));
  assert.equal(count(d1, 'coord_kind_init'), 1);
  assert.equal(count(d1, 'coord_roles'), 1);
  assert.equal(get(d1, 'SELECT rid FROM coord_effective_roles').rid, A);
  assert.equal(get(d1, 'SELECT state FROM coord_codes WHERE id = ?1', forB.code_id).state, 'outstanding');
  // An outstanding bootstrap code never reopens an initialized kind, at any time before its expiry.
  d1.control.now = forB.expires_at - 1;
  await unchanged(d1, () => redeem(d1, forB.code, {}, B), refused('kind_initialized'));
  // The same code twice, from the bound identity: the second spends nothing and grants nothing.
  const w = world();
  const code = (await opBoot(w)).external;
  let one;
  const twice = await redeemBootstrapCode(late(w, async () => { one = await redeem(w, code.code); }), await cred(A),
    { kind: KIND_A, code: code.code, nonce: nonce() });
  assert.equal(one.internal.outcome, 'applied');
  assert.deepEqual(twice.external, refused('code_invalid'));
  assert.equal(count(w, 'coord_roles'), 1);
  assert.equal(count(w, 'coord_events', "action = 'bootstrap_redeem'"), 1);
});

test('BR4 the identical redemption again is answered from its event while the redeemer is still current; never re-applied', async () => {
  const d1 = world();
  const code = (await opBoot(d1)).external;
  const n = nonce();
  const input = { kind: KIND_A, code: code.code, nonce: n };
  const first = await redeemBootstrapCode(d1, await cred(), input);
  d1.control.now = T0 + 10 * 86400; // ordinary replays have no window
  const again = await redeemBootstrapCode(d1, await cred(), input);
  assert.equal(again.internal.outcome, 'replayed');
  assert.deepEqual(again.internal.event, first.internal.event);
  assert.deepEqual(again.external, { ok: true, replay: true, kind: KIND_A, role: 'steward', grant_id: first.external.grant_id });
  assert.equal(first.external.grant_id, get(d1, 'SELECT id FROM coord_roles').id);
  assert.equal(count(d1, 'coord_roles'), 1);
  assert.equal(count(d1, 'coord_events'), 2);
  // The same nonce with anything else changed is request_reused, whoever sends it.
  const other = (await opBoot(d1, { kind: 'kind_b' })).external;
  for (const [by, changed] of [[A, { code: other.code }], [A, { kind: 'kind_b', code: other.code }], [B, {}]]) {
    await unchanged(d1, async () => redeemBootstrapCode(d1, await cred(by), { ...input, ...changed }), refused('request_reused'));
  }
  // A historical event grants nothing now: the replay needs the redeemer's current credential and standing. (A is the
  // kind's only steward: a restriction the operation would refuse, built by the fixture.)
  states.restrict(d1, A, KIND_A);
  await unchanged(d1, async () => redeemBootstrapCode(d1, await cred(), input), refused('identity_restricted'));
  states.lift(d1, A, KIND_A);
  states.rotate(d1, A);
  await unchanged(d1, async () => redeemBootstrapCode(d1, await cred(A, 1), input), refused('credential_outdated'));
  assert.equal((await redeemBootstrapCode(d1, await cred(A, 2), input)).internal.outcome, 'replayed');
});

// BL: lost responses, pre-commit aborts, audit atomicity

test('BL1 lost responses: the identical request reconciles each operator change and redemption, never applying twice', async () => {
  const d1 = world();
  const reconcile = async (run, shape) => {
    const n = nonce();
    const lost = await run(losing(d1), n);
    assert.deepEqual(lost.external, refused('outcome_unknown'));
    assert.equal(lost.internal.outcome, 'unknown');
    const events = count(d1, 'coord_events');
    const again = await run(d1, n);
    assert.equal(again.internal.outcome, 'replayed');
    assert.deepEqual(Object.keys(again.external).sort(), shape);
    assert.equal(count(d1, 'coord_events'), events); // the lost attempt's event, and no other
    return again;
  };
  const issued = await reconcile((b, n) => issueOperatorEnrollmentCode(b, ENV, BS, { kind: KIND_A, nonce: n }), ['code_id', 'ok', 'replay']);
  assert.equal(count(d1, 'coord_codes'), 1); // the original code id, never the code: it is not stored and not drawn again
  assert.equal(issued.external.code_id, get(d1, 'SELECT id FROM coord_codes').id);
  const boot = await reconcile((b, n) => issueBootstrapCode(b, ENV, BS, { kind: KIND_A, rid: A, nonce: n }), ['code_id', 'ok', 'replay']);
  await reconcile((b, n) => cancelOperatorCode(b, ENV, BS, { kind: KIND_A, code_id: issued.external.code_id, nonce: n }),
    ['code_id', 'ok', 'replay']);
  // The bootstrap code's text was lost with its response: the operator cancels it and issues another (D5).
  assert.equal((await opCancel(d1, { code_id: boot.external.code_id })).internal.outcome, 'applied');
  const fresh = (await opBoot(d1)).external;
  const redeemed = await reconcile(async (b, n) => redeemBootstrapCode(b, await cred(), { kind: KIND_A, code: fresh.code, nonce: n }),
    ['grant_id', 'kind', 'ok', 'replay', 'role']);
  assert.equal(count(d1, 'coord_roles'), 1);
  assert.equal(redeemed.external.grant_id, get(d1, 'SELECT id FROM coord_roles').id); // the grant the lost redemption made
  assert.equal(count(d1, 'coord_kind_init'), 1);
  // Never sent: the identical request applies, once.
  const w = world();
  const n = nonce();
  assert.deepEqual((await issueOperatorEnrollmentCode(unsent(w), ENV, BS, { kind: KIND_A, nonce: n })).external, refused('outcome_unknown'));
  assert.equal(count(w, 'coord_events'), 0);
  assert.equal((await issueOperatorEnrollmentCode(w, ENV, BS, { kind: KIND_A, nonce: n })).internal.outcome, 'applied');
  assert.equal((await issueOperatorEnrollmentCode(w, ENV, BS, { kind: KIND_A, nonce: n })).internal.outcome, 'replayed');
  // A replayed issuance still needs the secret: authentication comes before anything else.
  await unchanged(w, () => issueOperatorEnrollmentCode(w, ENV, sha('wrong'), { kind: KIND_A, nonce: n }), refused('unauthorized'), 0);
  assert.equal(count(w, 'coord_codes'), 1);
});

test('BL2 a failure inside the batch rolls back the event and every effect; a missing effect aborts before commit', async () => {
  const d1 = world();
  const code = (await opBoot(d1)).external;
  const n = nonce();
  const input = async () => [await cred(), { kind: KIND_A, code: code.code, nonce: n }];
  // A failure at each later statement of the redemption batch (the guard is statement 0).
  for (let at = 1; at < 9; at += 1) {
    d1.control.between = (i) => { if (i === at) throw new Error('injected'); };
    const out = await unchanged(d1, async () => redeemBootstrapCode(d1, ...(await input())), refused('outcome_unknown'));
    assert.equal(out.internal.outcome, 'unknown');
  }
  d1.control.between = null;
  // A defective effect that changes no row: its count assertion aborts the batch, and the event goes with it.
  const missing = { prepare: (s) => d1.prepare(s.replace('coord_codes.id = ev.code_id', 'coord_codes.id = ev.id')),
    batch: (l) => d1.batch(l) };
  await unchanged(d1, async () => redeemBootstrapCode(missing, ...(await input())), refused('outcome_unknown'));
  const issueMissing = { prepare: (s) => d1.prepare(s.replace("FROM coord_events AS ev WHERE ev.key", "FROM coord_events AS ev WHERE 0 AND ev.key")),
    batch: (l) => d1.batch(l) };
  await unchanged(d1, () => issueOperatorEnrollmentCode(issueMissing, ENV, BS, { kind: KIND_A, nonce: nonce() }), refused('outcome_unknown'));
  // A stored digest other than the issued code's: one row, every rule satisfied, so only the post-condition sees that
  // the code handed out could never redeem.
  const otherDigest = { prepare: (s) => {
    const p = d1.prepare(s);
    // The insert's first named value is @digest.
    return s.startsWith('INSERT INTO coord_codes') ? { ...p, bind: (digest, ...rest) => p.bind(sha(digest), ...rest) } : p;
  }, batch: (l) => d1.batch(l) };
  await unchanged(d1, () => issueOperatorEnrollmentCode(otherDigest, ENV, BS, { kind: KIND_A, nonce: nonce() }), refused('outcome_unknown'));
  // The identical request then applies, once.
  assert.equal((await redeemBootstrapCode(d1, ...(await input()))).internal.outcome, 'applied');
  assert.equal(count(d1, 'coord_events', "action = 'bootstrap_redeem'"), 1);
});

test('BL3 the redemption post-conditions hold on their own: with 0003\'s grant rule dropped, a grant of another role aborts', async () => {
  // As if the platform did not enforce that trigger (P1): the post-conditions still refuse to commit a first "steward"
  // grant that is not one.
  const d1 = world();
  const code = (await opBoot(d1)).external;
  exec(d1, 'DROP TRIGGER coord_roles_insert_matches');
  const reviewer = { prepare: (s) => d1.prepare(s.replace('ev.subject, ev.role, ev.kind', "ev.subject, 'reviewer', ev.kind")),
    batch: (l) => d1.batch(l) };
  const out = await unchanged(d1, async () => redeemBootstrapCode(reviewer, await cred(), { kind: KIND_A, code: code.code, nonce: nonce() }),
    refused('outcome_unknown'));
  assert.equal(out.internal.outcome, 'unknown');
  assert.equal(get(d1, 'SELECT state FROM coord_codes').state, 'outstanding');
  assert.equal((await redeem(d1, code.code)).internal.outcome, 'applied');
});

// BZ: sources

test('BZ1 the 008C.2 modules: imports, no logging or network, off every route; BOOTSTRAP and ENROLLMENT each in one module', () => {
  const dir = new URL('../public/_worker.js/', import.meta.url);
  const source = (f) => readFileSync(new URL(f, dir), 'utf8');
  const imports = (f) => [...source(f).matchAll(/from\s+['"]\.\/([\w.-]+)['"]/g)].map((m) => m[1]).sort();
  const MODULES = ['coord-bootstrap.js', 'coord-issue.js', 'coord-enroll.js'];
  assert.deepEqual(imports('coord-bootstrap.js'), ['coord-authority.js', 'coord-codes.js', 'coord-ids.js', 'coord-keys.js',
    'coord-op.js', 'coord-voids.js', 'research-auth.js']); // 008D.1: the secret check moved to coord-keys.js; voids
  assert.deepEqual(imports('coord-issue.js'), ['config.js', 'coord-authority.js', 'coord-bootstrap.js', 'coord-codes.js',
    'coord-ids.js', 'coord-op.js', 'research-auth.js']);
  assert.deepEqual(imports('coord-enroll.js'), ['config.js', 'coord-authority.js', 'coord-codes.js', 'coord-ids.js',
    'coord-op.js', 'coord-store.js', 'coord-voids.js', 'coord.js', 'research-auth.js']);
  for (const f of MODULES) {
    assert.doesNotMatch(source(f), /console\.|\bfetch\(|RELAY_KV|headers\.get|\bbearer\(|Date\.now|RESEARCH_TOKEN_SECRET|plsr1/, f);
    // Duplicates are errors, never silent no-ops: no conflict clause or REPLACE anywhere in the operations' SQL.
    assert.doesNotMatch(source(f), /\bOR\s+(IGNORE|REPLACE)\b|ON\s+CONFLICT|\bREPLACE\s+INTO/i, f);
    assert.doesNotMatch(source(f), /unixepoch\(\s*[^)\s]|\b(datetime|julianday|strftime|date|time)\(|CURRENT_(TIME|DATE|TIMESTAMP)/i, f);
  }
  const reached = new Set();
  for (const todo = ['index.js']; todo.length;) {
    const f = todo.pop();
    if (reached.has(f)) continue;
    reached.add(f);
    for (const m of source(f).matchAll(/\bfrom\s+['"]\.\/([\w.-]+\.js)['"]/g)) todo.push(m[1]);
  }
  assert.ok(reached.has('relay.js') && reached.has('coord.js'));
  for (const f of MODULES) assert.ok(!reached.has(f), f);
  // The principals without a credential: only the operator module acts as BOOTSTRAP, after bootstrapRefusal(), and
  // only the enrollment module as ENROLLMENT. Only coord-keys.js and coord-bootstrap.js read the bootstrap secret.
  for (const f of readdirSync(dir).filter((x) => x !== 'coord-op.js')) {
    assert.equal(/\bBOOTSTRAP\b/.test(source(f)), f === 'coord-issue.js', f);
    assert.equal(/\bENROLLMENT\b/.test(source(f)), f === 'coord-enroll.js', f);
    assert.equal(/['"]COORD_BOOTSTRAP_SECRET['"]|\.COORD_BOOTSTRAP_SECRET/.test(source(f)), ['coord-keys.js', 'coord-bootstrap.js'].includes(f), f);
  }
  const issue = source('coord-issue.js');
  for (const name of ['issueOperatorEnrollmentCode', 'issueBootstrapCode', 'cancelOperatorCode']) {
    const body = issue.slice(issue.indexOf(`export async function ${name}(`));
    assert.match(body.slice(0, body.indexOf('\n}\n')), /^ {2}const stop = await operator\(env, secret, input,[\s\S]*?\n {2}if \(stop\) return stop;\n/m, name);
  }
  assert.equal([...issue.matchAll(/by: BOOTSTRAP/g)].length, 3);
  // No module writes a registry, and the migrations stay as committed: 008C.2 adds none, 008D.1 adds 0004 (IR1), 008E.1a
  // adds 0005 (PJ12), 008E.1b adds 0006 (PX1), 008E.2 adds 0007 (SX1), 008E.3 adds 0008 (DX1), 008F.1 adds 0009
  // (XR1).
  assert.deepEqual(readdirSync(MIGRATIONS).filter((f) => f.endsWith('.sql')),
    ['0001_coord_schema.sql', '0002_research_identity.sql', '0003_enrollment_roles.sql', '0004_identity_lifecycle.sql',
      '0005_projects_membership.sql', '0006_project_roles.sql', '0007_subjects_versions.sql',
      '0008_reviews_consent_decisions.sql', '0009_executors_outbox.sql',
      '0010_artifact_verification.sql', '0011_publications.sql', '0012_audit_corrections.sql']);
});
