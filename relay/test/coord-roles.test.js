// Role administration (008C.3) over the node:sqlite D1 fake (d1.js): role-code issuance (RI) and cancellation (RC),
// redemption (RR), revocation (RV), renunciation (RN), the caller's standing (RA), last-steward protection (RS), lost
// responses, pre-commit aborts and audit atomicity (RL), exact grant targeting (RX), and what is stored, answered and
// imported (RZ). Kinds kind_a
// and kind_b are synthetic, registered by these tests only; secrets, ids and handles are synthetic. Every world starts
// with kind_a initialized through the operations, its first steward A; every grant is made and ended through the
// operations. Identity status, restrictions and credential versions go through their events (coord-states.js,
// migration 0004); raw SQL only sets the schema version and adds plain identities.
// Evidence: node:sqlite and Node's WebCrypto, one call at a time. Nothing here ran on D1 or workerd, and no test shows
// behaviour under concurrent batches: competing requests are interleaved sequentially.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac, randomBytes } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { MIGRATIONS, fakeD1 } from './d1.js';
import * as states from './coord-states.js';
import { COORD } from '../public/_worker.js/config.js';
import { codeDigest, parseCode } from '../public/_worker.js/coord-codes.js';
import { isId } from '../public/_worker.js/coord-ids.js';
import { redeemBootstrapCode } from '../public/_worker.js/coord-bootstrap.js';
import { cancelOperatorCode, cancelStewardCode, issueBootstrapCode, issueRoleCode, issueStewardEnrollmentCode }
  from '../public/_worker.js/coord-issue.js';
import { redeemRoleCode, renounceRole, revokeRole } from '../public/_worker.js/coord-roles.js';
import { credential } from '../public/_worker.js/research-auth.js';

const T0 = 1_700_000_000;
const sha = (s) => createHash('sha256').update(s).digest('hex');
const RS = sha('synthetic research token secret, role tests only');
const BS = sha('synthetic bootstrap secret, role tests only');
const ENV = Object.freeze({ RESEARCH_TOKEN_SECRET: RS, COORD_BOOTSTRAP_SECRET: BS });
const rid = (s) => `r_${sha(`roles test rid ${s}`).slice(0, 32)}`;
const [A, B, C, D, E] = ['a', 'b', 'c', 'd', 'e'].map(rid);
const nonce = () => randomBytes(16).toString('hex');
const KIND_A = 'kind_a';
const KIND_B = 'kind_b';
const refused = (error) => ({ ok: false, error });
// The lifecycle fields every event reports (migration 0004): none for the 008C actions.
// The 0004 lifecycle fields and the 0005 project fields (008E.1a): null on every 008C event.
const NO_LIFECYCLE = Object.freeze({ restriction_id: null, suspension_id: null, gen: null, tv: null, voided: null,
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
const count = (d1, table, where = '1') => get(d1, `SELECT count(*) AS n FROM ${table} WHERE ${where}`).n;
const exec = (d1, sql) => d1.raw.exec(sql);
const state = (d1, codeId) => get(d1, 'SELECT state FROM coord_codes WHERE id = ?1', codeId).state;
const addIdentity = (d1, r, handle) => d1.raw.prepare(
  "INSERT INTO coord_identities (rid, handle, tv, status, created_at) VALUES (?1, ?2, 1, 'active', 0)").run(r, handle);
// The effective roles of a kind, as handle:role, sorted.
const effective = (d1, kind = KIND_A) => d1.raw.prepare("SELECT i.handle || ':' || r.role AS x FROM coord_effective_roles AS r "
  + 'JOIN coord_identities AS i ON i.rid = r.rid WHERE r.kind = ?1 ORDER BY x').all(kind).map((r) => r.x);
const liveGrant = (d1, r, role, kind = KIND_A) =>
  get(d1, 'SELECT id FROM coord_roles WHERE rid = ?1 AND role = ?2 AND kind = ?3 AND ended_at IS NULL', r, role, kind)?.id ?? null;
// A well-formed grant id that names no grant.
const NO_GRANT = `g_${'0'.repeat(32)}`;
// The grant a revocation or renunciation targets when the input names none: the holder's grant of the role in the kind
// that is live when the request is built, as a client finds it by reading the roles first; NO_GRANT when there is none.
const current = (d1, r, role, kind) =>
  ([r, role, kind].every((v) => typeof v === 'string') && liveGrant(d1, r, role, kind)) || NO_GRANT;

async function initialize(d1, kind, r) {
  const b = await issueBootstrapCode(d1, ENV, BS, { kind, rid: r, nonce: nonce() });
  const out = await redeemBootstrapCode(d1, await cred(r), { kind, code: b.external.code, nonce: nonce() });
  assert.equal(out.internal.outcome, 'applied');
  return out.internal.event.grant_id;
}
async function world() {
  const d1 = fakeD1({ schema: "INSERT INTO coord_kinds (kind) VALUES ('kind_a'), ('kind_b');" });
  d1.control.now = T0;
  for (const [r, h] of [[A, 'alice'], [B, 'bob'], [C, 'carol'], [D, 'dave'], [E, 'erin']]) addIdentity(d1, r, h);
  d1.grantA = await initialize(d1, KIND_A, A);
  d1.control.calls = 0;
  return d1;
}

// The operations, each with a fresh request nonce unless the input names one. A revocation or renunciation targets the
// grant the input names (grant_id, even undefined), else the holder's current one (above).
const issue = async (d1, by, input) => issueRoleCode(d1, await cred(by), { kind: KIND_A, role: 'reviewer', nonce: nonce(), ...input });
const redeem = async (d1, by, code, input = {}, tv = 1) =>
  redeemRoleCode(d1, await cred(by, tv), { kind: KIND_A, code, nonce: nonce(), ...input });
async function revoke(d1, by, input) {
  const x = { kind: KIND_A, role: 'reviewer', nonce: nonce(), ...input };
  return revokeRole(d1, await cred(by), { grant_id: current(d1, x.rid, x.role, x.kind), ...x });
}
async function renounce(d1, by, input = {}) {
  const x = { kind: KIND_A, role: 'reviewer', nonce: nonce(), ...input };
  return renounceRole(d1, await cred(by), { grant_id: current(d1, by, x.role, x.kind), ...x });
}
const cancel = async (d1, by, codeId, kind = KIND_A) => cancelStewardCode(d1, await cred(by), { kind, code_id: codeId, nonce: nonce() });

// r receives the role through the operations: a code from the issuer, redeemed by r. The new grant's id.
async function appoint(d1, issuer, r, role = 'reviewer', kind = KIND_A) {
  const code = await issue(d1, issuer, { rid: r, role, kind });
  assert.equal(code.internal.outcome, 'applied', JSON.stringify(code.external));
  const out = await redeem(d1, r, code.external.code, { kind });
  assert.equal(out.internal.outcome, 'applied', JSON.stringify(out.external));
  return out.internal.event.grant_id;
}

// Bindings: a response lost after commit, a call that never reached the store, a competitor that commits after the
// operation's checks before the store and before its batch runs, and one that rewrites the SQL the operation sends.
const losing = (d1) => ({ prepare: (s) => d1.prepare(s), batch: async (l) => { await d1.batch(l); throw new Error('lost'); } });
const unsent = (d1) => ({ prepare: (s) => d1.prepare(s), batch: async () => { throw new Error('unreachable'); } });
const late = (d1, first) => ({ prepare: (s) => d1.prepare(s), batch: async (l) => { await first(l); return d1.batch(l); } });
// A failure inside the batch after the guard and the diagnosis, before the first effect: the store rolls it all back.
const midBatch = (d1) => ({ prepare: (s) => d1.prepare(s), batch: async (l) => {
  d1.control.between = (j) => { if (j === 2) throw new Error('injected'); };
  try { return await d1.batch(l); } finally { d1.control.between = null; }
} });
const rewriting = (d1, change) => ({ prepare: (s) => d1.prepare(change(s)), batch: (l) => d1.batch(l) });

// The n-th draw from the platform CSPRNG (1-based) during the next operation is fixed; every other draw stays random.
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

// RI: role-code issuance

test('RI1 an effective steward issues steward and reviewer codes bound to one identity, role and kind, through their grant, for 72 hours', async () => {
  const d1 = await world();
  d1.control.now = T0 + 5;
  const texts = [];
  for (const [target, role] of [[B, 'reviewer'], [C, 'steward']]) {
    const out = await issue(d1, A, { rid: target, role });
    const x = out.external;
    texts.push(x.code);
    assert.deepEqual(Object.keys(x).sort(), ['code', 'code_id', 'expires_at', 'ok', 'replay']);
    assert.equal(x.replay, false);
    assert.equal(parseCode(x.code), 'role');
    assert.ok(isId('c', x.code_id));
    assert.equal(x.expires_at, T0 + 5 + 72 * 3600);
    const ev = out.internal.event;
    assert.deepEqual(get(d1, 'SELECT * FROM coord_codes WHERE id = ?1', x.code_id), { id: x.code_id, digest: await codeDigest(x.code),
      type: 'role', kind: KIND_A, role, rid: target, issuer_grant: d1.grantA, issue_event: ev.id, issued_at: T0 + 5,
      expires_at: T0 + 5 + COORD.ttl.role, state: 'outstanding', closed_at: null, close_event: null, project_id: null });
    assert.deepEqual({ ...ev, id: null }, { id: null, at: T0 + 5, actor: A, subject: target, kind: KIND_A, role,
      code_id: x.code_id, grant_id: d1.grantA, ...NO_LIFECYCLE });
    assert.equal(get(d1, 'SELECT action FROM coord_events WHERE id = ?1', ev.id).action, 'code_issue');
  }
  assert.equal(COORD.ttl.role, 72 * 3600);
  assert.equal(count(d1, 'coord_roles'), 1); // issuing grants nothing
  assert.deepEqual(effective(d1), ['alice:steward']);
  for (const t of texts) assert.ok(!d1.dump().includes(t) && !d1.dump().includes(t.slice(8)));
});

test('RI2 issuance refusals change nothing: authority, kind, self, target, role held, unsupported roles and the request form', async () => {
  const d1 = await world();
  await initialize(d1, KIND_B, D);
  await appoint(d1, A, B); // B: a reviewer of kind_a
  const cases = [
    [() => issue(d1, B, { rid: C }), 'not_steward'], // a reviewer
    [() => issue(d1, C, { rid: E }), 'not_steward'], // no role at all
    [() => issue(d1, D, { rid: C }), 'not_steward'], // a steward of another kind
    [() => issue(d1, A, { rid: C, kind: KIND_B }), 'not_steward'], // A in a kind it does not steward
    [() => issue(d1, A, { rid: C, kind: 'kind_z' }), 'kind_unsupported'],
    [() => issue(d1, A, { rid: A }), 'target_self'],
    [() => issue(d1, A, { rid: A, role: 'steward' }), 'target_self'],
    [() => issue(d1, A, { rid: rid('nobody') }), 'target_ineligible'],
    [() => issue(d1, A, { rid: B }), 'role_held'],
    [() => issue(d1, B, { rid: B }), 'not_steward'], // authority first
  ];
  for (const [run, error] of cases) await unchanged(d1, run, refused(error), undefined, error);
  // The target's status and its restriction in this kind; a restriction in another kind only does not matter.
  states.suspend(d1, C);
  await unchanged(d1, () => issue(d1, A, { rid: C }), refused('target_ineligible'));
  states.reinstate(d1, C);
  states.revoke(d1, C);
  await unchanged(d1, () => issue(d1, A, { rid: C, role: 'steward' }), refused('target_ineligible'));
  states.restrict(d1, E, KIND_A);
  await unchanged(d1, () => issue(d1, A, { rid: E }), refused('target_ineligible'));
  // D is kind_b's only steward: a restriction the operation would refuse, built by the fixture.
  states.restrict(d1, D, KIND_B);
  assert.equal((await issue(d1, A, { rid: D })).internal.outcome, 'applied');
  assert.equal((await issue(d1, A, { rid: B, role: 'steward' })).internal.outcome, 'applied'); // another role than B holds
  // Before any store call: the request's form, then the role. No executor code (O8).
  for (const role of ['executor', 'owner', 'Steward', '', undefined, null, 1]) {
    await unchanged(d1, () => issue(d1, A, { rid: C, role }), refused('role_unsupported'), 0, String(role));
  }
  for (const input of [{ kind: 'Kind_a' }, { kind: '' }, { rid: 'r_1' }, { rid: B.toUpperCase() }, { rid: undefined },
    { rid: `c_${B.slice(2)}` }, { nonce: 'x' }, { nonce: nonce().toUpperCase() }, { role: 'executor', kind: 'Bad' }]) {
    await unchanged(d1, () => issue(d1, A, { rid: C, ...input }), refused('bad_request'), 0, JSON.stringify(input));
  }
  await unchanged(d1, async () => issueRoleCode(d1, await cred(A), null), refused('bad_request'), 0);
  await assert.rejects(issueRoleCode(d1, { rid: A, tv: 1 }, { kind: KIND_A, rid: C, role: 'reviewer', nonce: nonce() }), TypeError);
});

test('RI3 one outstanding role code per identity, role and kind, from any issuer, expired or not; cancelling frees it', async () => {
  const d1 = await world();
  await appoint(d1, A, C, 'steward');
  const first = (await issue(d1, A, { rid: B })).external;
  await unchanged(d1, () => issue(d1, A, { rid: B }), refused('code_outstanding'));
  await unchanged(d1, () => issue(d1, C, { rid: B }), refused('code_outstanding')); // another issuer
  assert.equal((await issue(d1, A, { rid: B, role: 'steward' })).internal.outcome, 'applied'); // another role
  await initialize(d1, KIND_B, D);
  assert.equal((await issue(d1, D, { rid: B, kind: KIND_B })).internal.outcome, 'applied'); // another kind
  d1.control.now = first.expires_at; // expired: it never redeems, and it still counts
  await unchanged(d1, () => redeem(d1, B, first.code), refused('code_invalid'));
  await unchanged(d1, () => issue(d1, A, { rid: B }), refused('code_outstanding'));
  assert.equal((await cancel(d1, C, first.code_id)).internal.outcome, 'applied'); // any steward of the kind
  assert.equal((await issue(d1, A, { rid: B })).internal.outcome, 'applied');
  await unchanged(d1, () => issue(d1, A, { rid: B }), refused('code_outstanding'));
  assert.equal(COORD.quota.rolePerTarget, 1); // COORD §4.5 (D4): at most one
});

test('RI4 each steward grant has at most rolePerGrant outstanding role codes, expired or not; a new grant has its own', async () => {
  const d1 = await world();
  await appoint(d1, A, C, 'steward');
  const t = Array.from({ length: 12 }, (_, i) => rid(`target ${i}`));
  t.forEach((r, i) => addIdentity(d1, r, `target-${i}`));
  const codes = [];
  for (let i = 0; i < COORD.quota.rolePerGrant - 1; i += 1) codes.push((await issue(d1, A, { rid: t[i] })).external);
  codes.push((await issue(d1, A, { rid: t[9], role: 'steward' })).external); // steward codes count too: the 10th
  assert.ok(codes.every((x) => x.ok));
  await unchanged(d1, () => issue(d1, A, { rid: t[10] }), refused('code_quota'));
  assert.equal((await issueStewardEnrollmentCode(d1, await cred(A), { kind: KIND_A, nonce: nonce() })).internal.outcome,
    'applied'); // enrollment codes have their own quota
  assert.equal((await issue(d1, C, { rid: t[10] })).internal.outcome, 'applied'); // another grant
  d1.control.now = T0 + COORD.ttl.role + 1; // all expired; all still count
  await unchanged(d1, () => issue(d1, A, { rid: t[11] }), refused('code_quota'));
  assert.equal((await cancel(d1, C, codes[0].code_id)).internal.outcome, 'applied');
  assert.equal((await issue(d1, A, { rid: t[11] })).internal.outcome, 'applied');
  await unchanged(d1, () => issue(d1, A, { rid: t[0] }), refused('code_quota'));
  // Appointed again with a new grant: the old grant's codes count against it alone, and are dead (RR4).
  assert.equal((await revoke(d1, C, { rid: A, role: 'steward' })).internal.outcome, 'applied');
  const again = await appoint(d1, C, A, 'steward');
  assert.notEqual(again, d1.grantA);
  assert.equal((await issue(d1, A, { rid: t[0] })).internal.outcome, 'applied');
  assert.equal(COORD.quota.rolePerGrant, 10);
});

test('RI5 the identical issuance again returns the code id, never the code, while the issuer is an effective steward', async () => {
  const d1 = await world();
  await appoint(d1, A, C, 'steward');
  const n = nonce();
  const ask = async (by = A, tv = 1, input = {}) =>
    issueRoleCode(d1, await cred(by, tv), { kind: KIND_A, rid: B, role: 'reviewer', nonce: n, ...input });
  const first = await ask();
  const events = count(d1, 'coord_events');
  const again = await ask();
  assert.deepEqual(again.external, { ok: true, replay: true, code_id: first.external.code_id });
  assert.deepEqual(again.internal.event, first.internal.event);
  assert.equal(count(d1, 'coord_codes', `type = 'role' AND rid = '${B}'`), 1);
  assert.equal(count(d1, 'coord_events'), events);
  // The nonce with any other parameter, principal or action is request_reused.
  for (const [by, input] of [[A, { rid: E }], [A, { role: 'steward' }], [A, { kind: KIND_B }], [C, {}]]) {
    await unchanged(d1, () => ask(by, 1, input), refused('request_reused'), undefined, JSON.stringify(input));
  }
  await unchanged(d1, async () => issueStewardEnrollmentCode(d1, await cred(A), { kind: KIND_A, nonce: n }), refused('request_reused'));
  await unchanged(d1, async () => revokeRole(d1, await cred(A), { kind: KIND_A, rid: B, role: 'reviewer', grant_id: NO_GRANT, nonce: n }),
    refused('request_reused'));
  // A historical event grants nothing now: the issuer's current standing, steward authority and credential version.
  states.restrict(d1, A, KIND_A);
  await unchanged(d1, () => ask(), refused('identity_restricted'));
  states.lift(d1, A, KIND_A);
  assert.equal((await revoke(d1, C, { rid: A, role: 'steward' })).internal.outcome, 'applied');
  await unchanged(d1, () => ask(), refused('not_steward'));
  await appoint(d1, C, A, 'steward'); // a steward again, through a new grant: it may cancel the code (D5)
  assert.deepEqual((await ask()).external, again.external);
  states.rotate(d1, A);
  await unchanged(d1, () => ask(A, 1), refused('credential_outdated'));
  assert.deepEqual((await ask(A, 2)).external, again.external);
});

test('RI6 a drawn code id, code digest or grant id already taken is refused as id_collision, changing nothing', async () => {
  const d1 = await world();
  // Issuance draws the code text, then its id: the second draw fixed makes two codes share an id, the first a digest.
  assert.equal((await withDraw(2, () => issue(d1, A, { rid: C }))).internal.outcome, 'applied');
  await unchanged(d1, () => withDraw(2, () => issue(d1, A, { rid: D })), refused('id_collision'));
  assert.equal((await withDraw(1, () => issue(d1, A, { rid: D }))).internal.outcome, 'applied');
  await unchanged(d1, () => withDraw(1, () => issue(d1, A, { rid: E })), refused('id_collision'));
  // Redemption draws the grant id first.
  const forB = (await issue(d1, A, { rid: B })).external;
  const forE = (await issue(d1, A, { rid: E })).external;
  const one = await withDraw(1, () => redeem(d1, B, forB.code));
  assert.equal(one.internal.event.grant_id, `g_${'07'.repeat(16)}`);
  await unchanged(d1, () => withDraw(1, () => redeem(d1, E, forE.code)), refused('id_collision'));
  assert.equal(state(d1, forE.code_id), 'outstanding');
  assert.equal((await redeem(d1, E, forE.code)).internal.outcome, 'applied');
});

// RC: cancelling a role code (the 008C.2 steward cancellation)

test('RC1 any effective steward of the kind cancels a role code, expired or not; a cancelled code never redeems', async () => {
  const d1 = await world();
  await appoint(d1, A, C, 'steward');
  await initialize(d1, KIND_B, D);
  const code = (await issue(d1, A, { rid: B })).external;
  await unchanged(d1, () => cancel(d1, B, code.code_id), refused('not_steward')); // its target
  await unchanged(d1, () => cancel(d1, D, code.code_id), refused('not_steward')); // a steward of another kind
  await unchanged(d1, () => cancel(d1, D, code.code_id, KIND_B), refused('code_not_found')); // not of D's kind
  await unchanged(d1, () => cancelOperatorCode(d1, ENV, BS, { kind: KIND_A, code_id: code.code_id, nonce: nonce() }),
    refused('code_not_found')); // never the operator's
  const out = await cancel(d1, C, code.code_id); // a steward other than its issuer
  assert.deepEqual(out.external, { ok: true, replay: false, code_id: code.code_id });
  assert.deepEqual(get(d1, 'SELECT state, closed_at, close_event FROM coord_codes WHERE id = ?1', code.code_id),
    { state: 'cancelled', closed_at: T0, close_event: out.internal.event.id });
  assert.deepEqual(get(d1, 'SELECT actor, action, kind, code_id, subject, role FROM coord_events WHERE id = ?1', out.internal.event.id),
    { actor: C, action: 'code_cancel', kind: KIND_A, code_id: code.code_id, subject: null, role: null });
  await unchanged(d1, () => redeem(d1, B, code.code), refused('code_invalid'));
  await unchanged(d1, () => cancel(d1, A, code.code_id), refused('code_closed'));
  // Expired: cancelled like any other. Redeemed: closed.
  const next = (await issue(d1, A, { rid: B })).external;
  d1.control.now = next.expires_at + 1;
  assert.equal((await cancel(d1, A, next.code_id)).internal.outcome, 'applied');
  const used = (await issue(d1, A, { rid: E })).external;
  assert.equal((await redeem(d1, E, used.code)).internal.outcome, 'applied');
  await unchanged(d1, () => cancel(d1, A, used.code_id), refused('code_closed'));
});

// RR: redemption

test('RR1 the bound identity redeems: one event, its grant of the code\'s role, the code spent; no identity created', async () => {
  const d1 = await world();
  const code = (await issue(d1, A, { rid: B, role: 'steward' })).external;
  d1.control.now = T0 + 60;
  const before = { events: count(d1, 'coord_events'), identities: count(d1, 'coord_identities'), init: count(d1, 'coord_kind_init') };
  const out = await redeem(d1, B, code.code);
  assert.deepEqual(out.external, { ok: true, replay: false, kind: KIND_A, role: 'steward', grant_id: liveGrant(d1, B, 'steward') });
  const ev = out.internal.event;
  assert.deepEqual({ ...ev, id: null, grant_id: null }, { id: null, at: T0 + 60, actor: B, subject: B, kind: KIND_A, role: 'steward',
    code_id: code.code_id, grant_id: null, ...NO_LIFECYCLE });
  assert.ok(isId('g', ev.grant_id));
  assert.equal(get(d1, 'SELECT action FROM coord_events WHERE id = ?1', ev.id).action, 'role_grant');
  assert.deepEqual(get(d1, 'SELECT * FROM coord_roles WHERE id = ?1', ev.grant_id), { id: ev.grant_id, rid: B, role: 'steward',
    kind: KIND_A, code_id: code.code_id, granted_at: T0 + 60, grant_event: ev.id, ended_at: null, end_event: null });
  assert.deepEqual(get(d1, 'SELECT state, closed_at, close_event FROM coord_codes WHERE id = ?1', code.code_id),
    { state: 'redeemed', closed_at: T0 + 60, close_event: ev.id });
  assert.deepEqual(effective(d1), ['alice:steward', 'bob:steward']);
  assert.deepEqual({ events: count(d1, 'coord_events'), identities: count(d1, 'coord_identities'), init: count(d1, 'coord_kind_init') },
    { ...before, events: before.events + 1 });
  // A reviewer code grants the reviewer role, never more.
  const rev = (await issue(d1, A, { rid: C })).external;
  assert.deepEqual((await redeem(d1, C, rev.code)).external,
    { ok: true, replay: false, kind: KIND_A, role: 'reviewer', grant_id: liveGrant(d1, C, 'reviewer') });
  assert.deepEqual(effective(d1), ['alice:steward', 'bob:steward', 'carol:reviewer']);
});

test('RR2 a refused redemption changes nothing and leaves the code outstanding: code, identity, scope, expiry, form', async () => {
  const d1 = await world();
  await initialize(d1, KIND_B, D);
  const forB = (await issue(d1, A, { rid: B })).external;
  const elsewhere = (await issue(d1, D, { rid: B, kind: KIND_B })).external;
  const enrollment = (await issueStewardEnrollmentCode(d1, await cred(A), { kind: KIND_A, nonce: nonce() })).external;
  const cases = [
    [() => redeem(d1, C, forB.code), 'code_invalid', undefined], // bound to another identity
    [() => redeem(d1, A, forB.code), 'code_invalid', undefined], // its issuer
    [() => redeem(d1, B, elsewhere.code), 'code_invalid', undefined], // a code of another kind
    [() => redeem(d1, B, forB.code, { kind: KIND_B }), 'code_invalid', undefined], // in another kind's scope
    [() => redeem(d1, B, `plsc1-r-${'0'.repeat(32)}`), 'code_invalid', undefined], // unknown
    [() => redeem(d1, B, enrollment.code), 'code_invalid', 0], // another type
    [() => redeem(d1, B, forB.code.toUpperCase()), 'code_invalid', 0],
    [() => redeem(d1, B, undefined), 'code_invalid', 0],
    [() => redeem(d1, B, forB.code, { kind: 'kind_z' }), 'kind_unsupported', undefined],
    [() => redeem(d1, B, forB.code, { kind: 'Kind' }), 'bad_request', 0],
    [() => redeem(d1, B, forB.code, { nonce: 'n' }), 'bad_request', 0],
  ];
  for (const [run, error, calls] of cases) await unchanged(d1, run, refused(error), calls, error);
  await assert.rejects(redeemRoleCode(d1, { rid: B, tv: 1 }, { kind: KIND_A, code: forB.code, nonce: nonce() }), TypeError);
  assert.equal(count(d1, 'coord_codes', "type = 'role' AND state = 'outstanding'"), 2);
  // Expiry, exactly: at expires_at it does not redeem; one second before, it does; then it is spent.
  d1.control.now = forB.expires_at;
  await unchanged(d1, () => redeem(d1, B, forB.code), refused('code_invalid'));
  d1.control.now = forB.expires_at - 1;
  assert.equal((await redeem(d1, B, forB.code)).internal.outcome, 'applied');
  await unchanged(d1, () => redeem(d1, B, forB.code), refused('code_invalid'));
  // The exact schema, first.
  exec(d1, 'INSERT INTO coord_schema (version) VALUES (13)');
  await unchanged(d1, () => redeem(d1, B, elsewhere.code, { kind: KIND_B }), refused('coord_schema_mismatch'));
});

test('RR3 a code for a role the redeemer holds is refused and stays outstanding (reached only past the issuance rule)', async () => {
  const d1 = await world();
  // Issuance never leaves two outstanding codes for one identity, role and kind; blinding that count lets the test reach
  // the redemption's own guard, which COORD §4.5 requires on its own.
  const blind = rewriting(d1, (s) => s.replaceAll("type = 'role' AND rid = ", "type = 'none' AND rid = "));
  const one = (await issue(d1, A, { rid: B })).external;
  const two = (await issueRoleCode(blind, await cred(A), { kind: KIND_A, rid: B, role: 'reviewer', nonce: nonce() })).external;
  assert.ok(two.ok);
  assert.equal((await redeem(d1, B, one.code)).internal.outcome, 'applied');
  await unchanged(d1, () => redeem(d1, B, two.code), refused('role_held'));
  assert.equal(state(d1, two.code_id), 'outstanding');
  assert.equal((await renounce(d1, B)).internal.outcome, 'applied');
  assert.equal((await redeem(d1, B, two.code)).internal.outcome, 'applied'); // no longer held
  assert.equal(count(d1, 'coord_roles', `rid = '${B}'`), 2);
});

test('RR4 a code redeems only while its issuing grant is effective; an ended grant never revives, even after re-appointment', async () => {
  const d1 = await world();
  await appoint(d1, A, C, 'steward');
  const byC = (await issue(d1, C, { rid: B })).external;
  const byC2 = (await issue(d1, C, { rid: E, role: 'steward' })).external;
  // The issuer restricted in the kind, then suspended: not effective, so the code is invalid and stays outstanding. The
  // restriction also voided both codes for good (0004; IR6 shows they never redeem again).
  states.restrict(d1, C, KIND_A);
  await unchanged(d1, () => redeem(d1, B, byC.code), refused('code_invalid'));
  states.lift(d1, C, KIND_A);
  states.suspend(d1, C);
  await unchanged(d1, () => redeem(d1, E, byC2.code), refused('code_invalid'));
  states.reinstate(d1, C);
  // The issuing grant revoked; the issuer appointed again with a new grant: its old codes stay dead.
  const oldGrant = liveGrant(d1, C, 'steward');
  assert.equal((await revoke(d1, A, { rid: C, role: 'steward' })).internal.outcome, 'applied');
  await unchanged(d1, () => redeem(d1, B, byC.code), refused('code_invalid'));
  const newGrant = await appoint(d1, A, C, 'steward');
  assert.notEqual(newGrant, oldGrant);
  for (const [r, x] of [[B, byC], [E, byC2]]) await unchanged(d1, () => redeem(d1, r, x.code), refused('code_invalid'));
  assert.deepEqual([state(d1, byC.code_id), state(d1, byC2.code_id)], ['outstanding', 'outstanding']);
  // Nothing cancels them automatically: a dead code still holds its target's place until a steward cancels it.
  await unchanged(d1, () => issue(d1, C, { rid: B }), refused('code_outstanding'));
  assert.equal((await cancel(d1, C, byC.code_id)).internal.outcome, 'applied');
  const fresh = (await issue(d1, C, { rid: B })).external;
  // A renounced issuing grant: the same.
  assert.equal((await renounce(d1, C, { role: 'steward' })).internal.outcome, 'applied');
  await unchanged(d1, () => redeem(d1, B, fresh.code), refused('code_invalid'));
  assert.deepEqual(effective(d1), ['alice:steward']);
});

test('RR5 competing redemptions: one grant from one code; a cancellation or the issuer\'s revocation first leaves nothing', async () => {
  const d1 = await world();
  const code = (await issue(d1, A, { rid: B })).external;
  let first;
  const second = await redeemRoleCode(late(d1, async () => { first = await redeem(d1, B, code.code); }), await cred(B),
    { kind: KIND_A, code: code.code, nonce: nonce() });
  assert.equal(first.internal.outcome, 'applied');
  assert.deepEqual(second.external, refused('code_invalid'));
  assert.equal(count(d1, 'coord_roles', `rid = '${B}'`), 1);
  assert.equal(count(d1, 'coord_events', "action = 'role_grant'"), 1);
  // A cancellation commits first: the redemption grants nothing.
  const forE = (await issue(d1, A, { rid: E })).external;
  let cancelled;
  const lost = await redeemRoleCode(late(d1, async () => { cancelled = await cancel(d1, A, forE.code_id); }), await cred(E),
    { kind: KIND_A, code: forE.code, nonce: nonce() });
  assert.equal(cancelled.internal.outcome, 'applied');
  assert.deepEqual(lost.external, refused('code_invalid'));
  assert.equal(liveGrant(d1, E, 'reviewer'), null);
  // The issuer's grant is revoked first: the redemption grants nothing.
  await appoint(d1, A, C, 'steward');
  const byC = (await issue(d1, C, { rid: D })).external;
  let revoked;
  const stale = await redeemRoleCode(late(d1, async () => { revoked = await revoke(d1, A, { rid: C, role: 'steward' }); }),
    await cred(D), { kind: KIND_A, code: byC.code, nonce: nonce() });
  assert.equal(revoked.internal.outcome, 'applied');
  assert.deepEqual(stale.external, refused('code_invalid'));
  assert.equal(liveGrant(d1, D, 'reviewer'), null);
  assert.equal(state(d1, byC.code_id), 'outstanding');
});

test('RR6 the identical redemption is answered from its event while the redeemer is current; never applied again', async () => {
  const d1 = await world();
  await initialize(d1, KIND_B, D);
  const code = (await issue(d1, A, { rid: B })).external;
  const n = nonce();
  const ask = async (by = B, tv = 1, input = {}) => redeemRoleCode(d1, await cred(by, tv), { kind: KIND_A, code: code.code, nonce: n, ...input });
  const first = await ask();
  const granted = liveGrant(d1, B, 'reviewer');
  d1.control.now = T0 + 10 * 86400; // ordinary replays have no window
  const again = await ask();
  assert.equal(again.internal.outcome, 'replayed');
  assert.deepEqual(again.internal.event, first.internal.event);
  assert.deepEqual(again.external, { ok: true, replay: true, kind: KIND_A, role: 'reviewer', grant_id: granted });
  assert.equal(count(d1, 'coord_events', "action = 'role_grant'"), 1);
  // The nonce with any other code, kind or principal is request_reused.
  const other = (await issue(d1, D, { rid: B, kind: KIND_B })).external;
  for (const [by, input] of [[B, { code: other.code }], [B, { kind: KIND_B, code: other.code }], [C, {}]]) {
    await unchanged(d1, () => ask(by, 1, input), refused('request_reused'));
  }
  // Acknowledging needs the redeemer's current standing, never the grant it made: after renouncing, it is still answered
  // and grants nothing again.
  assert.equal((await renounce(d1, B)).internal.outcome, 'applied');
  const after = await ask();
  assert.equal(after.internal.outcome, 'replayed');
  assert.equal(after.external.grant_id, granted); // the grant it made, ended since
  assert.equal(liveGrant(d1, B, 'reviewer'), null);
  states.restrict(d1, B, KIND_A);
  await unchanged(d1, () => ask(), refused('identity_restricted'));
  states.lift(d1, B, KIND_A);
  states.rotate(d1, B);
  await unchanged(d1, () => ask(B, 1), refused('credential_outdated'));
  assert.equal((await ask(B, 2)).internal.outcome, 'replayed');
  assert.equal(count(d1, 'coord_roles', `rid = '${B}'`), 1);
});

// RV: revocation

test('RV1 an effective steward revokes another identity\'s role: one event, exactly that grant ended and kept', async () => {
  const d1 = await world();
  const gB = await appoint(d1, A, B);
  const gC = await appoint(d1, A, C, 'steward');
  await initialize(d1, KIND_B, D);
  const gBb = await appoint(d1, D, B, 'reviewer', KIND_B); // B's other grants: the same role in another kind,
  const gBs = await appoint(d1, A, B, 'steward'); // and another role in this kind
  const grants = count(d1, 'coord_roles');
  d1.control.now = T0 + 30;
  const out = await revoke(d1, A, { rid: B, grant_id: gB });
  assert.deepEqual(out.external, { ok: true, replay: false, kind: KIND_A, rid: B, role: 'reviewer', grant_id: gB });
  const ev = out.internal.event;
  assert.deepEqual({ ...ev, id: null }, { id: null, at: T0 + 30, actor: A, subject: B, kind: KIND_A, role: 'reviewer', code_id: null,
    grant_id: gB, ...NO_LIFECYCLE });
  assert.equal(get(d1, 'SELECT action FROM coord_events WHERE id = ?1', ev.id).action, 'role_revoke');
  assert.deepEqual(get(d1, 'SELECT rid, role, kind, ended_at, end_event FROM coord_roles WHERE id = ?1', gB),
    { rid: B, role: 'reviewer', kind: KIND_A, ended_at: T0 + 30, end_event: ev.id });
  assert.equal(count(d1, 'coord_roles'), grants); // ended grants stay recorded
  assert.equal(count(d1, 'coord_roles', 'ended_at IS NOT NULL'), 1);
  assert.deepEqual([liveGrant(d1, B, 'reviewer', KIND_B), liveGrant(d1, B, 'steward')], [gBb, gBs]);
  assert.deepEqual(effective(d1), ['alice:steward', 'bob:steward', 'carol:steward']);
  await unchanged(d1, () => revoke(d1, A, { rid: B, grant_id: gB }), refused('grant_not_found')); // already ended
  // A steward, while another effective steward remains (the revoker itself).
  assert.equal((await revoke(d1, C, { rid: A, role: 'steward' })).internal.event.grant_id, d1.grantA);
  assert.deepEqual(effective(d1), ['bob:steward', 'carol:steward']);
  assert.equal(liveGrant(d1, C, 'steward'), gC);
});

test('RV2 revocation refusals change nothing: authority, kind, self, the target grant, unsupported roles and the form', async () => {
  const d1 = await world();
  await initialize(d1, KIND_B, D);
  await appoint(d1, A, B);
  await appoint(d1, A, C, 'steward');
  const cases = [
    [() => revoke(d1, B, { rid: C, role: 'steward' }), 'not_steward'], // a reviewer
    [() => revoke(d1, E, { rid: B }), 'not_steward'], // no role
    [() => revoke(d1, D, { rid: B }), 'not_steward'], // a steward of another kind
    [() => revoke(d1, D, { rid: B, kind: KIND_B }), 'grant_not_found'], // its own kind: B holds nothing there
    [() => revoke(d1, B, { rid: B }), 'not_steward'], // a holder revoking itself: authority first
    [() => revoke(d1, A, { rid: A, role: 'steward' }), 'target_self'],
    [() => revoke(d1, A, { rid: A }), 'target_self'],
    [() => revoke(d1, A, { rid: B, role: 'steward' }), 'grant_not_found'], // another role than B holds
    [() => revoke(d1, A, { rid: E }), 'grant_not_found'],
    [() => revoke(d1, A, { rid: rid('nobody') }), 'grant_not_found'],
    [() => revoke(d1, A, { rid: B, kind: 'kind_z' }), 'kind_unsupported'],
  ];
  for (const [run, error] of cases) await unchanged(d1, run, refused(error), undefined, error);
  for (const role of ['executor', 'owner', undefined]) {
    await unchanged(d1, () => revoke(d1, A, { rid: B, role }), refused('role_unsupported'), 0, String(role));
  }
  for (const input of [{ kind: 'Kind' }, { rid: 'r_1' }, { rid: undefined }, { nonce: 'x' }]) {
    await unchanged(d1, () => revoke(d1, A, { rid: B, ...input }), refused('bad_request'), 0, JSON.stringify(input));
  }
  await assert.rejects(revokeRole(d1, { rid: A, tv: 1 }, { kind: KIND_A, rid: B, role: 'reviewer', grant_id: liveGrant(d1, B, 'reviewer'),
    nonce: nonce() }), TypeError);
  assert.deepEqual(effective(d1), ['alice:steward', 'bob:reviewer', 'carol:steward']);
});

test('RV3 removing an ineffective steward leaves the effective ones; an effective steward is removed only while another remains', async () => {
  const d1 = await world();
  await appoint(d1, A, C, 'steward');
  await appoint(d1, A, E, 'steward');
  // C suspended and E restricted here: stored live steward grants that do not count. A, the only effective steward,
  // removes both; the kind keeps A.
  states.suspend(d1, C);
  states.restrict(d1, E, KIND_A);
  assert.deepEqual(effective(d1), ['alice:steward']);
  assert.equal(count(d1, 'coord_roles', "role = 'steward' AND ended_at IS NULL"), 3);
  for (const r of [C, E]) assert.equal((await revoke(d1, A, { rid: r, role: 'steward' })).internal.outcome, 'applied');
  assert.deepEqual(effective(d1), ['alice:steward']);
  // A permanently revoked identity's grant is revoked like any other.
  await appoint(d1, A, D, 'steward');
  states.revoke(d1, D);
  assert.equal((await revoke(d1, A, { rid: D, role: 'steward' })).internal.outcome, 'applied');
  // An effective steward removed by another: B joins, A removes B, and A stays. A, now the last, can end its own grant
  // by neither operation.
  await appoint(d1, A, B, 'steward');
  assert.deepEqual(effective(d1), ['alice:steward', 'bob:steward']);
  assert.equal((await revoke(d1, A, { rid: B, role: 'steward' })).internal.outcome, 'applied');
  await unchanged(d1, () => revoke(d1, A, { rid: A, role: 'steward' }), refused('target_self'));
  await unchanged(d1, () => renounce(d1, A, { role: 'steward' }), refused('last_steward'));
  assert.deepEqual(effective(d1), ['alice:steward']);
});

test('RV4 the identical revocation is answered from its event while the revoker is still a steward; it ends nothing again', async () => {
  const d1 = await world();
  await appoint(d1, A, C, 'steward');
  const gB = await appoint(d1, A, B);
  const n = nonce();
  const ask = async (by = A, tv = 1, input = {}) => revokeRole(d1, await cred(by, tv),
    { kind: KIND_A, rid: B, role: 'reviewer', grant_id: gB, nonce: n, ...input });
  const first = await ask();
  const again = await ask();
  assert.equal(again.internal.outcome, 'replayed');
  assert.deepEqual(again.internal.event, first.internal.event);
  assert.deepEqual(again.external, { ok: true, replay: true, kind: KIND_A, rid: B, role: 'reviewer', grant_id: gB });
  // B appointed again: the identical request still answers the first revocation, naming the grant it ended, and leaves
  // the new grant live.
  const g2 = await appoint(d1, C, B);
  const later = await ask();
  assert.equal(later.internal.outcome, 'replayed');
  assert.equal(later.external.grant_id, gB);
  assert.equal(liveGrant(d1, B, 'reviewer'), g2);
  assert.equal(count(d1, 'coord_events', "action = 'role_revoke'"), 1);
  // The nonce with any other target, the new grant's id included, or another caller is request_reused.
  for (const [by, input] of [[A, { rid: E }], [A, { role: 'steward' }], [A, { grant_id: g2 }], [A, { grant_id: NO_GRANT }], [C, {}]]) {
    await unchanged(d1, () => ask(by, 1, input), refused('request_reused'), undefined, JSON.stringify(input));
  }
  await unchanged(d1, async () => renounceRole(d1, await cred(A), { kind: KIND_A, role: 'reviewer', grant_id: gB, nonce: n }),
    refused('request_reused'));
  // A historical event grants nothing now: the revoker must still be an effective steward of the kind, and current.
  assert.equal((await revoke(d1, C, { rid: A, role: 'steward' })).internal.outcome, 'applied');
  await unchanged(d1, () => ask(), refused('not_steward'));
  await appoint(d1, C, A, 'steward');
  assert.equal((await ask()).internal.outcome, 'replayed');
  states.restrict(d1, A, KIND_A);
  await unchanged(d1, () => ask(), refused('identity_restricted'));
});

// RN: renunciation

test('RN1 a holder renounces its own role: one event, exactly its grant ended; a steward only while another remains', async () => {
  const d1 = await world();
  const gB = await appoint(d1, A, B);
  d1.control.now = T0 + 40;
  const out = await renounce(d1, B, { grant_id: gB });
  assert.deepEqual(out.external, { ok: true, replay: false, kind: KIND_A, role: 'reviewer', grant_id: gB });
  const ev = out.internal.event;
  assert.deepEqual({ ...ev, id: null }, { id: null, at: T0 + 40, actor: B, subject: B, kind: KIND_A, role: 'reviewer', code_id: null,
    grant_id: gB, ...NO_LIFECYCLE });
  assert.equal(get(d1, 'SELECT action FROM coord_events WHERE id = ?1', ev.id).action, 'role_renounce');
  assert.deepEqual(get(d1, 'SELECT ended_at, end_event FROM coord_roles WHERE id = ?1', gB), { ended_at: T0 + 40, end_event: ev.id });
  await initialize(d1, KIND_B, D);
  await appoint(d1, D, B, 'reviewer', KIND_B);
  const cases = [
    [() => renounce(d1, B, { grant_id: gB }), 'grant_not_found'], // already ended
    [() => renounce(d1, B, { role: 'steward' }), 'grant_not_found'], // never held
    [() => renounce(d1, E), 'grant_not_found'],
    [() => renounce(d1, D), 'grant_not_found'], // D holds a steward grant in kind_b only
    [() => renounce(d1, A), 'grant_not_found'], // A holds steward here, not reviewer
    [() => renounce(d1, A, { kind: KIND_B, role: 'steward' }), 'grant_not_found'], // A's grant is in kind_a only
    [() => renounce(d1, A, { role: 'steward' }), 'last_steward'],
    [() => renounce(d1, B, { kind: 'kind_z' }), 'kind_unsupported'],
  ];
  for (const [run, error] of cases) await unchanged(d1, run, refused(error), undefined, error);
  for (const role of ['executor', 'owner', undefined]) await unchanged(d1, () => renounce(d1, A, { role }), refused('role_unsupported'), 0);
  for (const input of [{ kind: 'Kind' }, { nonce: 'x' }]) await unchanged(d1, () => renounce(d1, A, input), refused('bad_request'), 0);
  await assert.rejects(renounceRole(d1, { rid: A, tv: 1 }, { kind: KIND_A, role: 'steward', grant_id: d1.grantA, nonce: nonce() }),
    TypeError);
  assert.equal(liveGrant(d1, B, 'reviewer', KIND_B) !== null, true); // the other kind's grant is untouched
  await appoint(d1, A, C, 'steward');
  assert.equal((await renounce(d1, A, { role: 'steward' })).internal.outcome, 'applied'); // C remains
  assert.deepEqual(effective(d1), ['carol:steward']);
  await unchanged(d1, () => renounce(d1, C, { role: 'steward' }), refused('last_steward'));
});

test('RN2 the last effective steward never renounces: suspended, restricted and revoked stewards are not counted', async () => {
  const d1 = await world();
  await appoint(d1, A, C, 'steward');
  await appoint(d1, A, E, 'steward');
  await appoint(d1, A, D, 'steward');
  states.suspend(d1, C);
  states.revoke(d1, D);
  states.restrict(d1, E, KIND_A);
  assert.equal(count(d1, 'coord_roles', "role = 'steward' AND ended_at IS NULL"), 4); // four stored, one effective
  await unchanged(d1, () => renounce(d1, A, { role: 'steward' }), refused('last_steward'));
  // Ineffective stewards cannot renounce either: their standing is refused first, and their grants stay live.
  await unchanged(d1, () => renounce(d1, C, { role: 'steward' }), refused('identity_suspended'));
  await unchanged(d1, () => renounce(d1, E, { role: 'steward' }), refused('identity_restricted'));
  // E restricted in another kind only counts again: A may renounce, and E is then the last. (A restriction needs an
  // initialized kind (0004): B initializes kind_b. E restricted there by the fixture, as a steward of kind_b would.)
  await initialize(d1, KIND_B, B);
  states.lift(d1, E, KIND_A);
  states.restrict(d1, E, KIND_B);
  assert.equal((await renounce(d1, A, { role: 'steward' })).internal.outcome, 'applied');
  assert.deepEqual(effective(d1), ['erin:steward']);
  await unchanged(d1, () => renounce(d1, E, { role: 'steward' }), refused('last_steward'));
  // A reviewer renounces whatever the stewards' state: the guard concerns the steward role only.
  await appoint(d1, E, B);
  states.suspend(d1, E); // E is the kind's last effective steward: a suspension the operation would refuse (§5)
  assert.deepEqual(effective(d1), ['bob:reviewer']);
  assert.equal((await renounce(d1, B)).internal.outcome, 'applied');
});

test('RN3 a renunciation is acknowledged without the role it ended; it restores and ends nothing, and needs current standing', async () => {
  const d1 = await world();
  const gC = await appoint(d1, A, C, 'steward');
  const gB = await appoint(d1, A, B);
  const n = nonce();
  const ask = async (by = B, tv = 1, input = {}) => renounceRole(d1, await cred(by, tv),
    { kind: KIND_A, role: 'reviewer', grant_id: gB, nonce: n, ...input });
  const first = await ask();
  assert.equal(first.internal.outcome, 'applied');
  // To apply, B needed its effective grant; that grant ended with the change. A fresh request is refused for want of it,
  // while the identical one is acknowledged from the event: authentication and standing only, no role.
  await unchanged(d1, () => renounce(d1, B, { grant_id: gB }), refused('grant_not_found'));
  const again = await ask();
  assert.equal(again.internal.outcome, 'replayed');
  assert.deepEqual(again.internal.event, first.internal.event);
  assert.deepEqual(again.external, { ok: true, replay: true, kind: KIND_A, role: 'reviewer', grant_id: gB });
  // Appointed again: the identical renunciation names the grant it ended and does not end the new one.
  const g2 = await appoint(d1, A, B);
  const later = await ask();
  assert.equal(later.internal.outcome, 'replayed');
  assert.equal(later.external.grant_id, gB);
  assert.equal(liveGrant(d1, B, 'reviewer'), g2);
  assert.equal(count(d1, 'coord_events', "action = 'role_renounce'"), 1);
  for (const [by, input] of [[B, { role: 'steward' }], [B, { kind: KIND_B }], [B, { grant_id: g2 }], [B, { grant_id: NO_GRANT }], [A, {}],
    [C, {}]]) {
    await unchanged(d1, () => ask(by, 1, input), refused('request_reused'), undefined, JSON.stringify(input));
  }
  // A historical event grants nothing: the holder's current credential, status and standing in the kind.
  for (const [change, error, tv] of [[() => states.restrict(d1, B, KIND_A), 'identity_restricted', 1],
    [() => { states.lift(d1, B, KIND_A); states.suspend(d1, B); }, 'identity_suspended', 1],
    [() => { states.reinstate(d1, B); states.rotate(d1, B); }, 'credential_outdated', 1]]) {
    change();
    await unchanged(d1, () => ask(B, tv), refused(error));
  }
  assert.equal((await ask(B, 2)).internal.outcome, 'replayed');
  // A steward's renunciation: the last-steward guard decides whether it applies, never whether it is acknowledged. It
  // is acknowledged while A is the kind's last steward, and still once A is suspended, leaving the kind with no
  // effective steward at all: a state the suspension operation would refuse (§5), built by the fixture.
  const m = nonce();
  const stewardAsk = async () => renounceRole(d1, await cred(C), { kind: KIND_A, role: 'steward', grant_id: gC, nonce: m });
  assert.equal((await stewardAsk()).internal.outcome, 'applied');
  await unchanged(d1, () => renounce(d1, A, { role: 'steward' }), refused('last_steward'));
  assert.equal((await stewardAsk()).internal.outcome, 'replayed');
  assert.deepEqual(effective(d1), ['alice:steward', 'bob:reviewer']);
  states.suspend(d1, A);
  const acknowledged = await stewardAsk();
  assert.equal(acknowledged.internal.outcome, 'replayed');
  assert.equal(acknowledged.external.grant_id, gC);
  assert.deepEqual(effective(d1), ['bob:reviewer']);
  assert.equal(liveGrant(d1, C, 'steward'), null); // nothing restored
});

// RA: the caller's standing, in every operation

test('RA1 every operation checks the caller\'s credential version, status and restriction inside its transaction', async () => {
  const setup = async () => {
    const d1 = await world();
    await appoint(d1, A, C, 'steward');
    d1.gB = await appoint(d1, A, B); // revoked below
    d1.code = (await issue(d1, A, { rid: E })).external; // redeemed below
    d1.spare = (await issue(d1, A, { rid: B, role: 'steward' })).external; // cancelled below
    return d1;
  };
  const ops = (d1, tv) => [
    async () => issueRoleCode(d1, await cred(A, tv), { kind: KIND_A, rid: D, role: 'reviewer', nonce: nonce() }),
    async () => cancelStewardCode(d1, await cred(A, tv), { kind: KIND_A, code_id: d1.spare.code_id, nonce: nonce() }),
    async () => redeemRoleCode(d1, await cred(E, tv), { kind: KIND_A, code: d1.code.code, nonce: nonce() }),
    async () => revokeRole(d1, await cred(A, tv), { kind: KIND_A, rid: B, role: 'reviewer', grant_id: d1.gB, nonce: nonce() }),
    async () => renounceRole(d1, await cred(A, tv), { kind: KIND_A, role: 'steward', grant_id: d1.grantA, nonce: nonce() }),
  ];
  const d1 = await setup();
  const both = (write) => () => { for (const r of [A, E]) write(r); };
  for (const [change, tv, error] of [[both((r) => states.rotate(d1, r)), 1, 'credential_outdated'],
    [both((r) => states.restrict(d1, r, KIND_A)), 2, 'identity_restricted'],
    [both((r) => { states.lift(d1, r, KIND_A); states.suspend(d1, r); }), 2, 'identity_suspended'],
    [null, 3, 'unauthorized'], // a version above the stored one
    [both((r) => { states.reinstate(d1, r); states.revoke(d1, r); }), 2, 'identity_revoked']]) {
    if (change) change();
    for (const [i, op] of ops(d1, tv).entries()) await unchanged(d1, op, refused(error), undefined, `${error} ${i}`);
  }
  // A restriction in another kind does not apply: each operation runs. (A restriction needs an initialized kind: D
  // initializes kind_b.)
  const w = await setup();
  await initialize(w, KIND_B, D);
  for (const r of [A, E]) states.restrict(w, r, KIND_B);
  for (const op of ops(w, 1)) {
    const out = await op();
    assert.equal(out.internal.outcome, 'applied', JSON.stringify(out.external));
  }
  // The exact schema comes first.
  const s = await setup();
  exec(s, 'INSERT INTO coord_schema (version) VALUES (13)');
  for (const op of ops(s, 1)) await unchanged(s, op, refused('coord_schema_mismatch'));
});

test('RA2 every replay needs the caller\'s current standing, and stewardship where it applies; a refused one undoes nothing', async () => {
  const d1 = await world();
  await appoint(d1, A, C, 'steward');
  const gB = await appoint(d1, A, B); // revoked below
  const gD = await appoint(d1, A, D); // renounced below
  const code = (await issue(d1, A, { rid: E })).external; // redeemed below
  const spare = (await issue(d1, A, { rid: B, role: 'steward' })).external; // cancelled below
  const ops = [A, A, E, A, D].map((by, i) => [by, nonce(), [
    async (tv, n) => issueRoleCode(d1, await cred(A, tv), { kind: KIND_A, rid: D, role: 'steward', nonce: n }),
    async (tv, n) => cancelStewardCode(d1, await cred(A, tv), { kind: KIND_A, code_id: spare.code_id, nonce: n }),
    async (tv, n) => redeemRoleCode(d1, await cred(E, tv), { kind: KIND_A, code: code.code, nonce: n }),
    async (tv, n) => revokeRole(d1, await cred(A, tv), { kind: KIND_A, rid: B, role: 'reviewer', grant_id: gB, nonce: n }),
    async (tv, n) => renounceRole(d1, await cred(D, tv), { kind: KIND_A, role: 'reviewer', grant_id: gD, nonce: n }),
  ][i]]);
  const answers = [];
  for (const [, n, op] of ops) {
    const out = await op(1, n);
    assert.equal(out.internal.outcome, 'applied', JSON.stringify(out.external));
    answers.push({ ...out.external, replay: true, code: undefined, expires_at: undefined });
  }
  const strip = (x) => JSON.parse(JSON.stringify(x)); // drops the undefined fields
  const committed = () => {
    assert.deepEqual([liveGrant(d1, B, 'reviewer'), liveGrant(d1, D, 'reviewer'), state(d1, spare.code_id), state(d1, code.code_id)],
      [null, null, 'cancelled', 'redeemed']);
    assert.ok(liveGrant(d1, E, 'reviewer') !== null);
    assert.deepEqual(get(d1, 'SELECT ended_at IS NOT NULL AS b, (SELECT ended_at IS NOT NULL FROM coord_roles WHERE id = ?2) AS d '
      + 'FROM coord_roles WHERE id = ?1', gB, gD), { b: 1, d: 1 });
  };
  committed();
  const callers = (write) => () => { for (const r of [A, E, D]) write(r); };
  const standing = (change, tv, error) => async () => {
    change();
    for (const [i, [, n, op]] of ops.entries()) await unchanged(d1, () => op(tv, n), refused(error), undefined, `${error} ${i}`);
    committed(); // a refused acknowledgement leaves the earlier change in place
  };
  // Each standing the runner checks, for every caller at once, set through its events as 008D will. Permanent
  // revocation is final (migration 0002), so it comes last.
  await standing(callers((r) => states.restrict(d1, r, KIND_A)), 1, 'identity_restricted')();
  await standing(callers((r) => { states.lift(d1, r, KIND_A); states.suspend(d1, r); }), 1, 'identity_suspended')();
  await standing(callers((r) => { states.reinstate(d1, r); states.rotate(d1, r); }), 1, 'credential_outdated')();
  for (const [i, [, n, op]] of ops.entries()) assert.deepEqual(strip((await op(2, n)).external), strip(answers[i]), `current ${i}`);
  // A historical event never establishes present authority: once A is no longer a steward, A's issuance, cancellation
  // and revocation are no longer acknowledged. The redemption and the renunciation need no role and still are.
  assert.equal((await revoke(d1, C, { rid: A, role: 'steward' })).internal.outcome, 'applied');
  for (const [i, [by, n, op]] of ops.entries()) {
    if (by === A) await unchanged(d1, () => op(2, n), refused('not_steward'), undefined, `former steward ${i}`);
    else assert.deepEqual(strip((await op(2, n)).external), strip(answers[i]), `no role needed ${i}`);
  }
  committed();
  assert.equal(liveGrant(d1, A, 'steward'), null); // nothing restored
  await standing(callers((r) => states.revoke(d1, r)), 2, 'identity_revoked')();
});

// RS: last-steward protection under competing removals

test('RS1 competing removals of a kind\'s two stewards, interleaved: one succeeds and the kind keeps an effective steward', async () => {
  const kept = (d1) => count(d1, 'coord_effective_roles', "kind = 'kind_a' AND role = 'steward'");
  const pair = async () => { const d1 = await world(); d1.gC = await appoint(d1, A, C, 'steward'); return d1; };
  // Both renounce.
  let d1 = await pair();
  let first;
  let second = await renounceRole(late(d1, async () => { first = await renounce(d1, A, { role: 'steward' }); }), await cred(C),
    { kind: KIND_A, role: 'steward', grant_id: d1.gC, nonce: nonce() });
  assert.equal(first.internal.outcome, 'applied');
  assert.deepEqual(second.external, refused('last_steward'));
  assert.deepEqual(effective(d1), ['carol:steward']);
  // Each revokes the other.
  d1 = await pair();
  second = await revokeRole(late(d1, async () => { first = await revoke(d1, A, { rid: C, role: 'steward' }); }), await cred(C),
    { kind: KIND_A, rid: A, role: 'steward', grant_id: d1.grantA, nonce: nonce() });
  assert.equal(first.internal.outcome, 'applied');
  assert.deepEqual(second.external, refused('not_steward'));
  assert.deepEqual(effective(d1), ['alice:steward']);
  // One renounces while the other revokes it.
  d1 = await pair();
  second = await revokeRole(late(d1, async () => { first = await renounce(d1, A, { role: 'steward' }); }), await cred(C),
    { kind: KIND_A, rid: A, role: 'steward', grant_id: d1.grantA, nonce: nonce() });
  assert.equal(first.internal.outcome, 'applied');
  assert.deepEqual(second.external, refused('grant_not_found'));
  assert.deepEqual(effective(d1), ['carol:steward']);
  // The other steward loses its standing (as 008D or the operator would) between the checks and the batch.
  d1 = await pair();
  second = await renounceRole(late(d1, async () => states.restrict(d1, C, KIND_A)),
    await cred(A), { kind: KIND_A, role: 'steward', grant_id: d1.grantA, nonce: nonce() });
  assert.deepEqual(second.external, refused('last_steward'));
  assert.deepEqual(effective(d1), ['alice:steward']);
  assert.equal(kept(d1), 1);
});

// RL: lost responses, pre-commit aborts, audit atomicity

test('RL1 lost responses: the identical request reconciles every role operation, never applying twice', async () => {
  const d1 = await world();
  const gC = await appoint(d1, A, C, 'steward');
  const reconcile = async (run, shape) => {
    const n = nonce();
    const lost = await run(losing(d1), n);
    assert.deepEqual(lost.external, refused('outcome_unknown'));
    assert.equal(lost.internal.outcome, 'unknown');
    const events = count(d1, 'coord_events');
    const again = await run(d1, n);
    assert.equal(again.internal.outcome, 'replayed');
    assert.deepEqual(Object.keys(again.external).sort(), shape);
    assert.equal(again.external.replay, true);
    assert.equal(count(d1, 'coord_events'), events); // the lost attempt's event, and no other
    return again;
  };
  const issued = await reconcile(async (b, n) => issueRoleCode(b, await cred(A), { kind: KIND_A, rid: B, role: 'reviewer', nonce: n }),
    ['code_id', 'ok', 'replay']);
  assert.equal(count(d1, 'coord_codes', `type = 'role' AND rid = '${B}'`), 1); // the code id, never the code: it is not stored
  // The code's text was lost with its response: cancel it, then issue another (D5).
  await reconcile(async (b, n) => cancelStewardCode(b, await cred(C), { kind: KIND_A, code_id: issued.external.code_id, nonce: n }),
    ['code_id', 'ok', 'replay']);
  const code = (await issue(d1, A, { rid: B })).external;
  const redeemed = await reconcile(async (b, n) => redeemRoleCode(b, await cred(B), { kind: KIND_A, code: code.code, nonce: n }),
    ['grant_id', 'kind', 'ok', 'replay', 'role']);
  assert.equal(count(d1, 'coord_roles', `rid = '${B}'`), 1);
  const gB = liveGrant(d1, B, 'reviewer');
  assert.equal(redeemed.external.grant_id, gB); // the grant the lost redemption made
  const revoked = await reconcile(async (b, n) => revokeRole(b, await cred(A), { kind: KIND_A, rid: B, role: 'reviewer', grant_id: gB, nonce: n }),
    ['grant_id', 'kind', 'ok', 'replay', 'rid', 'role']);
  assert.equal(revoked.external.grant_id, gB);
  const gB2 = await appoint(d1, A, B);
  const renounced = await reconcile(async (b, n) => renounceRole(b, await cred(B), { kind: KIND_A, role: 'reviewer', grant_id: gB2, nonce: n }),
    ['grant_id', 'kind', 'ok', 'replay', 'role']);
  assert.equal(renounced.external.grant_id, gB2);
  await reconcile(async (b, n) => renounceRole(b, await cred(C), { kind: KIND_A, role: 'steward', grant_id: gC, nonce: n }),
    ['grant_id', 'kind', 'ok', 'replay', 'role']);
  assert.deepEqual(effective(d1), ['alice:steward']);
  assert.equal(count(d1, 'coord_roles', `rid = '${B}'`), 2);
});

test('RL2 a request that never reached the store applies once when sent again; a fresh nonce after a commit misleads', async () => {
  const d1 = await world();
  const gC = await appoint(d1, A, C, 'steward');
  const gD = await appoint(d1, A, D);
  const code = (await issue(d1, A, { rid: E })).external;
  const runs = [
    async (b, n) => issueRoleCode(b, await cred(A), { kind: KIND_A, rid: B, role: 'reviewer', nonce: n }),
    async (b, n) => cancelStewardCode(b, await cred(C), { kind: KIND_A, code_id: get(d1, `SELECT id FROM coord_codes WHERE rid = '${B}'`).id, nonce: n }),
    async (b, n) => redeemRoleCode(b, await cred(E), { kind: KIND_A, code: code.code, nonce: n }),
    async (b, n) => revokeRole(b, await cred(A), { kind: KIND_A, rid: D, role: 'reviewer', grant_id: gD, nonce: n }),
    async (b, n) => renounceRole(b, await cred(C), { kind: KIND_A, role: 'steward', grant_id: gC, nonce: n }),
  ];
  for (const [i, run] of runs.entries()) {
    const n = nonce();
    await unchanged(d1, () => run(unsent(d1), n), refused('outcome_unknown'), undefined, `unsent ${i}`);
    assert.equal((await run(d1, n)).internal.outcome, 'applied', `applied ${i}`);
    assert.equal((await run(d1, n)).internal.outcome, 'replayed', `replayed ${i}`);
  }
  // After a lost commit a fresh nonce never applies twice, but its refusal reads as if nothing had happened; only the
  // identical request tells the caller that the change committed.
  const w = await world();
  const forB = (await issue(w, A, { rid: B })).external;
  const n = nonce();
  const send = async (b, x) => redeemRoleCode(b, await cred(B), { kind: KIND_A, code: forB.code, nonce: x });
  assert.equal((await send(losing(w), n)).internal.outcome, 'unknown');
  await unchanged(w, () => send(w, nonce()), refused('code_invalid'));
  assert.equal((await send(w, n)).internal.outcome, 'replayed');
  const m = nonce();
  const issuing = async (b, x) => issueRoleCode(b, await cred(A), { kind: KIND_A, rid: C, role: 'reviewer', nonce: x });
  assert.equal((await issuing(losing(w), m)).internal.outcome, 'unknown');
  await unchanged(w, () => issuing(w, nonce()), refused('code_outstanding'));
  assert.equal((await issuing(w, m)).external.code_id, get(w, `SELECT id FROM coord_codes WHERE rid = '${C}'`).id);
});

test('RL3 a failure anywhere in the batch rolls back the event and every effect; the identical request then applies once', async () => {
  const d1 = await world();
  const gC = await appoint(d1, A, C, 'steward');
  const gD = await appoint(d1, A, D);
  const code = (await issue(d1, A, { rid: B })).external;
  const ops = [
    [async (n) => issueRoleCode(d1, await cred(A), { kind: KIND_A, rid: E, role: 'reviewer', nonce: n }), 5],
    [async (n) => redeemRoleCode(d1, await cred(B), { kind: KIND_A, code: code.code, nonce: n }), 7],
    [async (n) => revokeRole(d1, await cred(A), { kind: KIND_A, rid: D, role: 'reviewer', grant_id: gD, nonce: n }), 5],
    [async (n) => renounceRole(d1, await cred(C), { kind: KIND_A, role: 'steward', grant_id: gC, nonce: n }), 5],
  ];
  for (const [i, [op, statements]] of ops.entries()) {
    const n = nonce();
    for (let at = 1; at < statements; at += 1) { // the guard is statement 0
      d1.control.between = (j) => { if (j === at) throw new Error('injected'); };
      await unchanged(d1, () => op(n), refused('outcome_unknown'), undefined, `${i} at ${at}`);
    }
    let seen = 0;
    d1.control.between = (j) => { seen = Math.max(seen, j + 1); };
    assert.equal((await op(n)).internal.outcome, 'applied', String(i));
    assert.equal(seen, statements, `${i} statement count`);
    d1.control.between = null;
  }
  assert.equal(count(d1, 'coord_events', "action IN ('role_grant', 'role_revoke', 'role_renounce')"), 5); // 2 appointments + 3
});

test('RL4 missing or excess effects abort before commit, even with 0003\'s rules dropped; so do false post-conditions', async () => {
  const d1 = await world();
  await appoint(d1, A, C, 'steward');
  const gD = await appoint(d1, A, D);
  const code = (await issue(d1, A, { rid: B })).external;
  const other = (await issue(d1, A, { rid: E })).external; // a second outstanding code, for the excess case
  const unknown = refused('outcome_unknown');
  const redeemB = async (b) => redeemRoleCode(b, await cred(B), { kind: KIND_A, code: code.code, nonce: nonce() });
  const revokeD = async (b) => revokeRole(b, await cred(A), { kind: KIND_A, rid: D, role: 'reviewer', grant_id: gD, nonce: nonce() });
  // Missing: the grant inserts nothing; the code closes nothing; the ending ends nothing.
  await unchanged(d1, () => redeemB(rewriting(d1, (s) => (s.startsWith('INSERT INTO coord_roles') ? s.replace('WHERE ev.key', 'WHERE 0 AND ev.key') : s))), unknown);
  await unchanged(d1, () => redeemB(rewriting(d1, (s) => s.replace('coord_codes.id = ev.code_id', 'coord_codes.id = ev.id'))), unknown);
  await unchanged(d1, () => revokeD(rewriting(d1, (s) => s.replace('coord_roles.id = ev.grant_id', 'coord_roles.id = ev.id'))), unknown);
  // With the rules that would refuse them dropped (as if the platform did not enforce them, P1): closing every
  // outstanding code of the kind, or ending every live grant of it, still aborts (the unique closing and ending event,
  // and the row counts); ending one grant, the revoker's own instead of the target's, is one row, so only the
  // post-condition sees it.
  exec(d1, 'DROP TRIGGER coord_codes_close_matches; DROP TRIGGER coord_roles_end_matches');
  await unchanged(d1, () => redeemB(rewriting(d1, (s) => s.replace('coord_codes.id = ev.code_id', 'coord_codes.kind = ev.kind'))), unknown);
  await unchanged(d1, () => revokeD(rewriting(d1, (s) => s.replace('coord_roles.id = ev.grant_id', 'coord_roles.kind = ev.kind'))), unknown);
  await unchanged(d1, () => revokeD(rewriting(d1, (s) => s.replace('coord_roles.id = ev.grant_id', 'coord_roles.rid = ev.actor'))), unknown);
  assert.equal(state(d1, other.code_id), 'outstanding');
  // The last-steward guard blinded in the guard and its diagnosis: the post-condition still refuses to commit a kind
  // with no effective steward. C is restricted, so A is the only effective steward.
  const blind = rewriting(d1, (s) => s.replace(/EXISTS \(SELECT 1 FROM coord_effective_roles WHERE kind = \?\d+ AND role = 'steward' AND rid IS NOT \?\d+\)/g, '1'));
  states.restrict(d1, C, KIND_A);
  await unchanged(d1, async () => renounceRole(blind, await cred(A), { kind: KIND_A, role: 'steward', grant_id: d1.grantA, nonce: nonce() }),
    unknown);
  states.lift(d1, C, KIND_A);
  // With 0003's grant and code rules dropped, a grant of another role, or a code bound to another role: each one row,
  // so only the post-conditions see them.
  exec(d1, 'DROP TRIGGER coord_roles_insert_matches; DROP TRIGGER coord_codes_insert_matches');
  await unchanged(d1, () => redeemB(rewriting(d1, (s) => s.replace('ev.subject, ev.role, ev.kind', "ev.subject, 'steward', ev.kind"))), unknown);
  await unchanged(d1, async () => issueRoleCode(rewriting(d1, (s) => s.replace('ev.kind, ev.role, ev.subject', "ev.kind, 'steward', ev.subject")),
    await cred(A), { kind: KIND_A, rid: C, role: 'reviewer', nonce: nonce() }), unknown);
  assert.equal((await redeemB(d1)).internal.outcome, 'applied');
});

test('RL5 an ending that committed with its response lost never ends the replacement grant when sent again', async () => {
  for (const [name, by, send, answer] of [
    ['revocation', A, async (b, n, g) => revokeRole(b, await cred(A), { kind: KIND_A, rid: B, role: 'reviewer', grant_id: g, nonce: n }),
      { rid: B }],
    ['renunciation', B, async (b, n, g) => renounceRole(b, await cred(B), { kind: KIND_A, role: 'reviewer', grant_id: g, nonce: n }), {}]]) {
    const d1 = await world();
    await appoint(d1, A, C, 'steward');
    const first = await appoint(d1, A, B);
    const n = nonce();
    // 1. The request for the first grant commits, and its response is lost: it ended that grant.
    assert.deepEqual((await send(losing(d1), n, first)).external, refused('outcome_unknown'), name);
    assert.ok(get(d1, 'SELECT ended_at FROM coord_roles WHERE id = ?1', first).ended_at !== null, name);
    // 2. B receives a replacement grant, from another steward.
    const replacement = await appoint(d1, C, B);
    assert.notEqual(replacement, first);
    // 3. The identical request is answered from the first event: its acknowledgement names the first grant, no event is
    // added, and nothing changes.
    const before = d1.dump();
    const events = count(d1, 'coord_events');
    const again = await send(d1, n, first);
    assert.equal(again.internal.outcome, 'replayed', name);
    assert.deepEqual(again.external, { ok: true, replay: true, kind: KIND_A, ...answer, role: 'reviewer', grant_id: first }, name);
    assert.equal(again.internal.event.grant_id, first, name);
    assert.equal(again.internal.event.actor, by, name);
    assert.equal(count(d1, 'coord_events'), events, name);
    assert.equal(d1.dump(), before, name);
    assert.equal(liveGrant(d1, B, 'reviewer'), replacement, name);
    // 4. The same nonce naming the replacement instead is another request: request_reused, and the replacement stays.
    await unchanged(d1, () => send(d1, n, replacement), refused('request_reused'), undefined, name);
    assert.equal(liveGrant(d1, B, 'reviewer'), replacement, name);
  }
});

// RX: exact grant targeting. A revocation or renunciation names the grant it ends; its id is in the fingerprint.

// The endings of B's reviewer grant g: A's revocation, or B's renunciation; each with how g ends independently of that
// request (C revokes it, or A does).
const ENDINGS = [
  ['revocation', async (b, n, g) => revokeRole(b, await cred(A), { kind: KIND_A, rid: B, role: 'reviewer', grant_id: g, nonce: n }),
    (d1, g) => revoke(d1, C, { rid: B, grant_id: g })],
  ['renunciation', async (b, n, g) => renounceRole(b, await cred(B), { kind: KIND_A, role: 'reviewer', grant_id: g, nonce: n }),
    (d1, g) => revoke(d1, A, { rid: B, grant_id: g })],
];

test('RX1 an unresolved ending sent again with its nonce, after its grant ended and a replacement was made, is refused and ends nothing', async () => {
  for (const [name, send, endElsewhere] of ENDINGS) {
    for (const [fault, bind] of [['never reached the store', unsent], ['rolled back mid-batch', midBatch]]) {
      const why = `${name}, ${fault}`;
      const d1 = await world();
      await appoint(d1, A, C, 'steward');
      const gA = await appoint(d1, A, B);
      const n = nonce();
      // 1, 2. The request for grant A fails before commit: the caller sees an unknown outcome, and nothing committed.
      await unchanged(d1, () => send(bind(d1), n, gA), refused('outcome_unknown'), undefined, why);
      // 3. Grant A ends independently, through another authorized operation.
      const ended = await endElsewhere(d1, gA);
      assert.equal(ended.internal.outcome, 'applied', why);
      assert.equal(liveGrant(d1, B, 'reviewer'), null, why);
      // 4. B receives a replacement grant B.
      const gB = await appoint(d1, A, B);
      assert.notEqual(gB, gA, why);
      // 5. The original request, with its original nonce and grant A's id: refused, every table as it was, B live.
      await unchanged(d1, () => send(d1, n, gA), refused('grant_not_found'), undefined, why);
      assert.equal(liveGrant(d1, B, 'reviewer'), gB, why);
      assert.deepEqual(get(d1, 'SELECT ended_at, end_event FROM coord_roles WHERE id = ?1', gB), { ended_at: null, end_event: null }, why);
      assert.equal(get(d1, 'SELECT end_event FROM coord_roles WHERE id = ?1', gA).end_event, ended.internal.event.id, why);
    }
  }
});

test('RX2 a missing or malformed grant id is bad_request before any store call, for either ending', async () => {
  const d1 = await world();
  const gB = await appoint(d1, A, B);
  const hex = gB.slice(2);
  const malformed = [undefined, null, '', 1, [gB], { id: gB }, 'g_1', gB.toUpperCase(), `G_${hex}`, `g-${hex}`, ` ${gB}`, `${gB} `,
    `${gB}0`, gB.slice(0, -1), `r_${hex}`, `c_${hex}`, `e_${hex}`, `g_${hex.slice(0, -1)}z`];
  for (const g of malformed) {
    const why = JSON.stringify(g) ?? String(g);
    await unchanged(d1, () => revoke(d1, A, { rid: B, grant_id: g }), refused('bad_request'), 0, `revocation ${why}`);
    await unchanged(d1, () => renounce(d1, B, { grant_id: g }), refused('bad_request'), 0, `renunciation ${why}`);
  }
  // Absent altogether, and before the role: a malformed id with an unsupported role is bad_request.
  await unchanged(d1, async () => revokeRole(d1, await cred(A), { kind: KIND_A, rid: B, role: 'reviewer', nonce: nonce() }),
    refused('bad_request'), 0);
  await unchanged(d1, async () => renounceRole(d1, await cred(B), { kind: KIND_A, role: 'reviewer', nonce: nonce() }), refused('bad_request'), 0);
  await unchanged(d1, () => revoke(d1, A, { rid: B, role: 'executor', grant_id: 'g_1' }), refused('bad_request'), 0);
  await unchanged(d1, () => renounce(d1, B, { role: 'executor', grant_id: 'g_1' }), refused('bad_request'), 0);
  assert.equal(liveGrant(d1, B, 'reviewer'), gB);
});

test('RX3 a grant id of another identity, role or kind, or of no grant, is grant_not_found and ends nothing, for either ending', async () => {
  const d1 = await world();
  const gC = await appoint(d1, A, C, 'steward');
  const gB = await appoint(d1, A, B); // the target: B's reviewer grant in kind_a
  const gBs = await appoint(d1, A, B, 'steward'); // B's grant of another role
  const gE = await appoint(d1, A, E); // another identity's grant of the same role
  await initialize(d1, KIND_B, D);
  const gBb = await appoint(d1, D, B, 'reviewer', KIND_B); // B's grant of the same role in another kind
  for (const [what, g] of [['another identity', gE], ['another role', gBs], ['another kind', gBb], ['another identity and role', gC],
    ['the revoker\'s own', d1.grantA], ['no grant', NO_GRANT]]) {
    await unchanged(d1, () => revoke(d1, A, { rid: B, grant_id: g }), refused('grant_not_found'), undefined, `revocation: ${what}`);
    await unchanged(d1, () => renounce(d1, B, { grant_id: g }), refused('grant_not_found'), undefined, `renunciation: ${what}`);
  }
  // The target's own id, named for another identity, role or kind.
  for (const [what, run] of [['identity', () => revoke(d1, A, { rid: E, grant_id: gB })],
    ['role', () => revoke(d1, A, { rid: B, role: 'steward', grant_id: gB })],
    ['kind', () => revoke(d1, D, { rid: B, kind: KIND_B, grant_id: gB })],
    ['role, renounced', () => renounce(d1, B, { role: 'steward', grant_id: gB })],
    ['kind, renounced', () => renounce(d1, B, { kind: KIND_B, grant_id: gB })]]) {
    await unchanged(d1, run, refused('grant_not_found'), undefined, what);
  }
  assert.deepEqual([liveGrant(d1, B, 'reviewer'), liveGrant(d1, B, 'steward'), liveGrant(d1, E, 'reviewer'), liveGrant(d1, B, 'reviewer', KIND_B)],
    [gB, gBs, gE, gBb]);
  // The exact ids end exactly their grants.
  assert.equal((await revoke(d1, A, { rid: B, grant_id: gB })).external.grant_id, gB);
  assert.equal((await renounce(d1, B, { kind: KIND_B, grant_id: gBb })).external.grant_id, gBb);
  assert.deepEqual([liveGrant(d1, B, 'reviewer'), liveGrant(d1, B, 'reviewer', KIND_B), liveGrant(d1, B, 'steward'), liveGrant(d1, E, 'reviewer'),
    liveGrant(d1, C, 'steward')], [null, null, gBs, gE, gC]);
});

test('RX4 exact targeting keeps ownership: nobody renounces another\'s grant, and no steward revokes its own by naming another', async () => {
  const d1 = await world();
  const gC = await appoint(d1, A, C, 'steward');
  const gB = await appoint(d1, A, B);
  const gE = await appoint(d1, A, E);
  const before = effective(d1);
  // Renouncing another identity's grant, as a steward or as a holder of the same role, with or without naming the
  // holder (a renunciation takes no rid: its holder is always the authenticated caller).
  for (const [by, g, extra] of [[A, gB, {}], [A, gB, { rid: B }], [C, d1.grantA, { role: 'steward' }],
    [C, d1.grantA, { role: 'steward', rid: A }], [E, gB, {}], [B, gE, { rid: E }]]) {
    await unchanged(d1, () => renounce(d1, by, { grant_id: g, ...extra }), refused('grant_not_found'), undefined, `${by} ${g}`);
  }
  // A steward's own grant, named for itself (target_self) or for another identity (grant_not_found).
  await unchanged(d1, () => revoke(d1, A, { rid: A, role: 'steward', grant_id: d1.grantA }), refused('target_self'));
  await unchanged(d1, () => revoke(d1, A, { rid: C, role: 'steward', grant_id: d1.grantA }), refused('grant_not_found'));
  await unchanged(d1, () => revoke(d1, A, { rid: B, role: 'steward', grant_id: d1.grantA }), refused('grant_not_found'));
  // A holder who is no steward revokes nothing, its own grant included: authority first.
  await unchanged(d1, () => revoke(d1, B, { rid: B, grant_id: gB }), refused('not_steward'));
  await unchanged(d1, () => revoke(d1, B, { rid: E, grant_id: gE }), refused('not_steward'));
  // A restricted holder renounces nothing in that kind, even with its exact grant (D7).
  states.restrict(d1, B, KIND_A);
  await unchanged(d1, () => renounce(d1, B, { grant_id: gB }), refused('identity_restricted'));
  states.lift(d1, B, KIND_A);
  assert.deepEqual(effective(d1), before);
  assert.deepEqual([liveGrant(d1, B, 'reviewer'), liveGrant(d1, E, 'reviewer'), liveGrant(d1, C, 'steward')], [gB, gE, gC]);
});

test('RX5 last-steward protection with exact targeting: a named steward grant ends only while another effective steward remains', async () => {
  const d1 = await world();
  await unchanged(d1, () => renounce(d1, A, { role: 'steward', grant_id: d1.grantA }), refused('last_steward')); // A alone
  // C restricted: a stored live steward grant that does not count. Its exact grant is removed; A stays.
  const gC = await appoint(d1, A, C, 'steward');
  states.restrict(d1, C, KIND_A);
  await unchanged(d1, () => renounce(d1, A, { role: 'steward', grant_id: d1.grantA }), refused('last_steward'));
  assert.equal((await revoke(d1, A, { rid: C, role: 'steward', grant_id: gC })).external.grant_id, gC);
  states.lift(d1, C, KIND_A);
  assert.deepEqual(effective(d1), ['alice:steward']);
  // C appointed again: the old grant's id ends nothing; the new one ends C's role while A remains, and A is last again.
  const gC2 = await appoint(d1, A, C, 'steward');
  await unchanged(d1, () => renounce(d1, C, { role: 'steward', grant_id: gC }), refused('grant_not_found'));
  await unchanged(d1, () => revoke(d1, A, { rid: C, role: 'steward', grant_id: gC }), refused('grant_not_found'));
  assert.equal((await renounce(d1, C, { role: 'steward', grant_id: gC2 })).external.grant_id, gC2);
  await unchanged(d1, () => renounce(d1, A, { role: 'steward', grant_id: d1.grantA }), refused('last_steward'));
  // Two effective stewards: one ends its exact grant, and the other is then the last.
  const gC3 = await appoint(d1, A, C, 'steward');
  assert.equal((await renounce(d1, A, { role: 'steward', grant_id: d1.grantA })).external.grant_id, d1.grantA);
  await unchanged(d1, () => renounce(d1, C, { role: 'steward', grant_id: gC3 }), refused('last_steward'));
  assert.deepEqual(effective(d1), ['carol:steward']);
  assert.equal(liveGrant(d1, C, 'steward'), gC3);
});

test('RX6 a redemption replay, of a role code or a bootstrap code, names the grant it made, never a replacement', async () => {
  const d1 = await world();
  // A role code: redeemed, the grant revoked, B appointed again.
  const code = (await issue(d1, A, { rid: B })).external;
  const n = nonce();
  const redeemB = async () => redeemRoleCode(d1, await cred(B), { kind: KIND_A, code: code.code, nonce: n });
  const g1 = (await redeemB()).external.grant_id;
  assert.equal(g1, liveGrant(d1, B, 'reviewer'));
  assert.equal((await revoke(d1, A, { rid: B, grant_id: g1 })).internal.outcome, 'applied');
  const g2 = await appoint(d1, A, B);
  let before = d1.dump();
  assert.deepEqual((await redeemB()).external, { ok: true, replay: true, kind: KIND_A, role: 'reviewer', grant_id: g1 });
  assert.equal(d1.dump(), before); // no event, nothing changed
  assert.equal(liveGrant(d1, B, 'reviewer'), g2);
  // A bootstrap code of kind_b: D its first steward; E appointed; D renounces; E appoints D again.
  const boot = (await issueBootstrapCode(d1, ENV, BS, { kind: KIND_B, rid: D, nonce: nonce() })).external;
  const m = nonce();
  const redeemD = async () => redeemBootstrapCode(d1, await cred(D), { kind: KIND_B, code: boot.code, nonce: m });
  const first = (await redeemD()).external.grant_id;
  assert.equal(first, liveGrant(d1, D, 'steward', KIND_B));
  await appoint(d1, D, E, 'steward', KIND_B);
  assert.equal((await renounce(d1, D, { kind: KIND_B, role: 'steward', grant_id: first })).internal.outcome, 'applied');
  const second = await appoint(d1, E, D, 'steward', KIND_B);
  before = d1.dump();
  assert.deepEqual((await redeemD()).external, { ok: true, replay: true, kind: KIND_B, role: 'steward', grant_id: first });
  assert.equal(d1.dump(), before);
  assert.equal(liveGrant(d1, D, 'steward', KIND_B), second);
});

// RZ: what is stored, answered and imported

test('RZ1 no code, nonce, credential or secret is stored or answered beyond the issuance answer; refusals are fixed', async () => {
  const d1 = await world();
  const seen = [];
  const keep = (out) => { seen.push(out); return out; };
  const nonces = [];
  const n = () => { const x = nonce(); nonces.push(x); return x; };
  const gC = await appoint(d1, A, C, 'steward');
  const code = keep(await issueRoleCode(d1, await cred(A), { kind: KIND_A, rid: B, role: 'reviewer', nonce: n() })).external.code;
  const gB = keep(await redeemRoleCode(d1, await cred(B), { kind: KIND_A, code, nonce: n() })).external.grant_id;
  keep(await redeemRoleCode(d1, await cred(B), { kind: KIND_A, code, nonce: n() })); // refused
  keep(await revokeRole(d1, await cred(A), { kind: KIND_A, rid: B, role: 'reviewer', grant_id: gB, nonce: n() }));
  keep(await revokeRole(d1, await cred(A), { kind: KIND_A, rid: B, role: 'reviewer', grant_id: gB, nonce: n() })); // refused
  keep(await renounceRole(d1, await cred(C), { kind: KIND_A, role: 'steward', grant_id: gC, nonce: n() }));
  keep(await renounceRole(d1, await cred(A), { kind: KIND_A, role: 'steward', grant_id: d1.grantA, nonce: n() })); // refused
  const dump = d1.dump();
  const secrets = [code, code.slice(8), RS, BS, ...[A, B, C].flatMap((r) => [token(r), token(r).split('.')[2]]), ...nonces];
  for (const s of secrets) {
    assert.ok(!dump.includes(s));
    for (const out of seen.slice(1)) assert.ok(!JSON.stringify(out).includes(s));
  }
  assert.ok(!JSON.stringify(seen[0].internal).includes(code)); // the text only in the first issuance's external answer
  assert.deepEqual(seen.filter((o) => !o.internal.ok).map((o) => o.external),
    [refused('code_invalid'), refused('grant_not_found'), refused('last_steward')]); // fixed codes, nothing else
  for (const out of seen.filter((o) => o.internal.ok)) {
    assert.ok(Object.keys(out.external).every((k) => ['ok', 'replay', 'code', 'code_id', 'expires_at', 'kind', 'rid', 'role', 'grant_id']
      .includes(k)));
  }
  // A grant id is answered only by the operations that made or ended that grant, and only on success.
  assert.deepEqual(seen.filter((o) => 'grant_id' in o.external).map((o) => o.external.grant_id), [gB, gB, gC]);
});

test('RZ2 coord-roles.js: its imports, no logging, network or other clocks, no conflict clauses, off every route, credential only', () => {
  const dir = new URL('../public/_worker.js/', import.meta.url);
  const source = (f) => readFileSync(new URL(f, dir), 'utf8');
  const imports = (f) => [...source(f).matchAll(/from\s+['"]\.\/([\w.-]+)['"]/g)].map((m) => m[1]).sort();
  const roles = source('coord-roles.js');
  assert.deepEqual(imports('coord-roles.js'), ['coord-authority.js', 'coord-codes.js', 'coord-ids.js', 'coord-op.js', 'coord-voids.js',
    'research-auth.js']); // coord-voids.js: 008D.1
  assert.deepEqual(imports('coord-issue.js'), ['config.js', 'coord-authority.js', 'coord-bootstrap.js', 'coord-codes.js',
    'coord-ids.js', 'coord-op.js', 'research-auth.js']); // unchanged by role codes
  for (const f of ['coord-roles.js', 'coord-issue.js']) {
    assert.doesNotMatch(source(f), /console\.|\bfetch\(|RELAY_KV|headers\.get|\bbearer\(|Date\.now|RESEARCH_TOKEN_SECRET|plsr1/, f);
    assert.doesNotMatch(source(f), /\bOR\s+(IGNORE|REPLACE)\b|ON\s+CONFLICT|\bREPLACE\s+INTO/i, f);
    assert.doesNotMatch(source(f), /unixepoch\(\s*[^)\s]|\b(datetime|julianday|strftime|date|time)\(|CURRENT_(TIME|DATE|TIMESTAMP)/i, f);
    assert.ok(source(f).split('\n').length <= 300, `${f} stays within the 300-line soft limit`);
  }
  // Only a research credential acts here, for the three role actions; never the bootstrap secret or an enrollment.
  assert.doesNotMatch(roles, /\bBOOTSTRAP\b|\bENROLLMENT\b|COORD_BOOTSTRAP_SECRET|credentialMinter/);
  assert.deepEqual([...roles.matchAll(/action: '(\w+)'/g)].map((m) => m[1]).sort(), ['role_grant', 'role_renounce', 'role_revoke']);
  assert.equal([...roles.matchAll(/by: actorCheck\(cred, \{ scope: 'kind', kind \}\)/g)].length + [...roles.matchAll(/const by = actorCheck\(cred, \{ scope: 'kind', kind \}\);/g)].length, 3);
  const reached = new Set();
  for (const todo = ['index.js']; todo.length;) {
    const f = todo.pop();
    if (reached.has(f)) continue;
    reached.add(f);
    for (const m of source(f).matchAll(/\bfrom\s+['"]\.\/([\w.-]+\.js)['"]/g)) todo.push(m[1]);
  }
  assert.ok(reached.has('relay.js') && reached.has('coord.js'));
  assert.ok(!reached.has('coord-roles.js') && !reached.has('coord-issue.js'));
  // 008C.3 adds no migration; 008D.1 adds 0004 (IR1); 008E.1a adds 0005 (PJ12); 008E.1b adds 0006 (PX1); 008E.2 adds
  // 0007 (SX1); 008E.3 adds 0008 (DX1); 008F.1 adds 0009 (XR1).
  assert.deepEqual(readdirSync(MIGRATIONS).filter((f) => f.endsWith('.sql')),
    ['0001_coord_schema.sql', '0002_research_identity.sql', '0003_enrollment_roles.sql', '0004_identity_lifecycle.sql',
      '0005_projects_membership.sql', '0006_project_roles.sql', '0007_subjects_versions.sql',
      '0008_reviews_consent_decisions.sql', '0009_executors_outbox.sql',
      '0010_artifact_verification.sql', '0011_publications.sql', '0012_audit_corrections.sql']);
});
