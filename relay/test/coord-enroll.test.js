// Enrollment (008C.2) over the node:sqlite D1 fake (d1.js): the credential minter (EM), steward issuance (EI) and
// cancellation (EC) of enrollment codes, enrollment (EN), commit-reveal recovery (ER), lost responses and pre-commit
// aborts (EL), and what is stored and answered (EZ). Kinds kind_a and kind_b are synthetic, registered by these tests
// only; secrets, ids and handles are synthetic. Every world starts with kind_a initialized through the operations, its
// first steward S. Raw SQL appoints a second steward and ends grants (role administration is 008C.3); status,
// restrictions and versions go through their events (coord-states.js, migration 0004).
// Evidence: node:sqlite and Node's WebCrypto, one call at a time. Nothing here ran on D1 or workerd, and no test shows
// behaviour under concurrent batches: competing requests are interleaved sequentially.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac, randomBytes, randomUUID } from 'node:crypto';
import { fakeD1 } from './d1.js';
import * as states from './coord-states.js';
import { COORD } from '../public/_worker.js/config.js';
import { codeDigest, newCode, recoveryCommitment, requestFingerprint, requestKey } from '../public/_worker.js/coord-codes.js';
import { isId, newId } from '../public/_worker.js/coord-ids.js';
import { redeemBootstrapCode } from '../public/_worker.js/coord-bootstrap.js';
import { cancelOperatorCode, cancelStewardCode, issueBootstrapCode, issueOperatorEnrollmentCode, issueStewardEnrollmentCode }
  from '../public/_worker.js/coord-issue.js';
import { enroll, recoverEnrollment } from '../public/_worker.js/coord-enroll.js';
import { credential, credentialMinter, identity } from '../public/_worker.js/research-auth.js';

const T0 = 1_700_000_000;
const sha = (s) => createHash('sha256').update(s).digest('hex');
const RS = sha('synthetic research token secret, enrollment tests only');
const BS = sha('synthetic bootstrap secret, enrollment tests only');
const ENV = Object.freeze({ RESEARCH_TOKEN_SECRET: RS, COORD_BOOTSTRAP_SECRET: BS });
const rid = (s) => `r_${sha(`enroll test rid ${s}`).slice(0, 32)}`;
const [S, T, U] = ['s', 't', 'u'].map(rid);
const nonce = () => randomBytes(16).toString('hex');
const KIND_A = 'kind_a';
const NONE = () => new Headers();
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
const bearing = (t) => new Request('https://relay.test/coord/x', { headers: { authorization: `Bearer ${t}` } });
async function cred(r = S, tv = 1) {
  const c = await credential(bearing(token(r, tv)), ENV);
  assert.ok(!(c instanceof Response));
  return c;
}
const get = (d1, sql, ...v) => { const r = d1.raw.prepare(sql).get(...v); return r && { ...r }; };
const count = (d1, table, where = '1') => get(d1, `SELECT count(*) AS n FROM ${table} WHERE ${where}`).n;
const exec = (d1, sql) => d1.raw.exec(sql);
const state = (d1, codeId) => get(d1, 'SELECT state FROM coord_codes WHERE id = ?1', codeId).state;

const opBoot = (d1, kind, r) => issueBootstrapCode(d1, ENV, BS, { kind, rid: r, nonce: nonce() });
const opEnroll = (d1, kind = KIND_A) => issueOperatorEnrollmentCode(d1, ENV, BS, { kind, nonce: nonce() });
const stewardCode = async (d1, by = S, kind = KIND_A) => issueStewardEnrollmentCode(d1, await cred(by), { kind, nonce: nonce() });
const stewardCancel = async (d1, codeId, by = S, kind = KIND_A) =>
  cancelStewardCode(d1, await cred(by), { kind, code_id: codeId, nonce: nonce() });

async function initialize(d1, kind, r) {
  const b = await opBoot(d1, kind, r);
  const out = await redeemBootstrapCode(d1, await cred(r), { kind, code: b.external.code, nonce: nonce() });
  assert.equal(out.internal.outcome, 'applied');
  return out.internal.event.grant_id;
}
async function world() {
  const d1 = fakeD1({ schema: "INSERT INTO coord_kinds (kind) VALUES ('kind_a'), ('kind_b');" });
  d1.control.now = T0;
  const add = d1.raw.prepare("INSERT INTO coord_identities (rid, handle, tv, status, created_at) VALUES (?1, ?2, 1, 'active', 0)");
  for (const [r, h] of [[S, 'sam'], [T, 'tess'], [U, 'uma']]) add.run(r, h);
  d1.grantS = await initialize(d1, KIND_A, S);
  d1.control.calls = 0;
  return d1;
}

// An enrollment request: a fresh request nonce and recovery nonce; the commitment of the recovery nonce.
async function request(code, handle = 'newbie') {
  const recovery = nonce();
  return { code, handle, nonce: nonce(), recovery, commitment: await recoveryCommitment(recovery) };
}
const enrolling = (d1, req, headers = NONE()) => enroll(d1, ENV, headers,
  { code: req.code, handle: req.handle, commitment: req.commitment, nonce: req.nonce });
const recovering = (d1, req, headers = NONE()) => recoverEnrollment(d1, ENV, headers,
  { code: req.code, handle: req.handle, recovery: req.recovery });

// Raw fixtures for 008C.3 and 008D state: events first, then their rows, as the integrity rules require.
let seq = 0;
const fresh = (p) => `${p}_${sha(`enroll fixture ${p} ${seq++}`).slice(0, 32)}`;
function rawEvent(d1, action, fields) {
  const e = { id: fresh('e'), key: sha(`fixture key ${seq++}`), fingerprint: sha('fixture'), attempt: randomUUID(),
    at: d1.control.now, actor: 'bootstrap', action, ...fields };
  const names = Object.keys(e);
  d1.raw.prepare(`INSERT INTO coord_events (${names.join(', ')}) VALUES (${names.map((_, i) => `?${i + 1}`).join(', ')})`)
    .run(...Object.values(e));
  return e;
}
function appoint(d1, issuer, issuerGrant, r, kind = KIND_A, { code = fresh('c'), digest = sha(`digest ${code}`), grant = fresh('g') } = {}) {
  const issued = rawEvent(d1, 'code_issue', { actor: issuer, kind, role: 'steward', subject: r, code_id: code, grant_id: issuerGrant });
  d1.raw.prepare('INSERT INTO coord_codes (id, digest, type, kind, role, rid, issuer_grant, issue_event, issued_at, expires_at, state) '
    + "VALUES (?1, ?2, 'role', ?3, 'steward', ?4, ?5, ?6, ?7, ?8, 'outstanding')")
    .run(code, digest, kind, r, issuerGrant, issued.id, issued.at, issued.at + COORD.ttl.role);
  const e = rawEvent(d1, 'role_grant', { actor: r, subject: r, kind, role: 'steward', code_id: code, grant_id: grant });
  d1.raw.prepare('INSERT INTO coord_roles (id, rid, role, kind, code_id, granted_at, grant_event) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)')
    .run(grant, r, 'steward', kind, code, e.at, e.id);
  d1.raw.prepare("UPDATE coord_codes SET state = 'redeemed', closed_at = ?1, close_event = ?2 WHERE id = ?3").run(e.at, e.id, code);
  return grant;
}
function endGrant(d1, grant, actor) {
  const g = get(d1, 'SELECT rid, role, kind FROM coord_roles WHERE id = ?1', grant);
  const e = rawEvent(d1, actor === g.rid ? 'role_renounce' : 'role_revoke',
    { actor, subject: g.rid, kind: g.kind, role: g.role, grant_id: grant });
  d1.raw.prepare('UPDATE coord_roles SET ended_at = ?1, end_event = ?2 WHERE id = ?3').run(e.at, e.id, grant);
}

const losing = (d1) => ({ prepare: (s) => d1.prepare(s), batch: async (l) => { await d1.batch(l); throw new Error('lost'); } });
const unsent = (d1) => ({ prepare: (s) => d1.prepare(s), batch: async () => { throw new Error('unreachable'); } });
const late = (d1, first) => ({ prepare: (s) => d1.prepare(s), batch: async (l) => { await first(l); return d1.batch(l); } });
const readOnly = (d1) => ({ prepare: (s) => d1.prepare(s), batch: async () => { throw new Error('recovery never writes'); } });

async function unchanged(d1, run, expected, calls, why) {
  const before = d1.dump();
  d1.control.calls = 0;
  const out = await run();
  assert.deepEqual(out.external, expected, why);
  assert.equal(out.internal.ok, false);
  assert.equal(d1.dump(), before);
  if (calls !== undefined) assert.equal(d1.control.calls, calls);
  return out;
}

// EM: the credential minter

test('EM1 the minter: null without a usable research secret; tokens equal to an independent HMAC that credential() accepts', async () => {
  for (const env of [{}, { RESEARCH_TOKEN_SECRET: 'ab'.repeat(31) }, { RESEARCH_TOKEN_SECRET: RS.toUpperCase() },
    { RESEARCH_TOKEN_SECRET: RS, COORD_BOOTSTRAP_SECRET: RS }, { RESEARCH_TOKEN_SECRET: RS, ADMIN_KEY: RS }]) {
    assert.equal(await credentialMinter(env), null, JSON.stringify(env));
  }
  const mint = await credentialMinter(ENV);
  assert.ok(Object.isFrozen(mint));
  for (const [r, tv] of [[S, 1], [T, 2], [U, 999_999_999_999_999]]) {
    const t = await mint(r, tv);
    assert.equal(t, token(r, tv));
    assert.deepEqual({ ...(await credential(bearing(t), ENV)) }, { rid: r, tv });
  }
  for (const [r, tv] of [[S, 0], [S, -1], [S, 1.5], [S, '1'], [S, 1e15], [S, NaN], ['r_1', 1], [S.toUpperCase(), 1],
    [newId('c'), 1], [undefined, 1], [`${S}:1`, 1]]) {
    await assert.rejects(mint(r, tv), TypeError, `${r} ${tv}`);
  }
});

// EI: steward issuance

test('EI1 an effective steward issues enrollment codes through their grant; anyone else is refused, changing nothing', async () => {
  const d1 = await world();
  d1.control.now = T0 + 7;
  const out = await stewardCode(d1);
  assert.deepEqual(Object.keys(out.external).sort(), ['code', 'code_id', 'expires_at', 'ok', 'replay']);
  assert.equal(out.external.expires_at, T0 + 7 + COORD.ttl.enrollment);
  assert.deepEqual(get(d1, 'SELECT type, kind, role, rid, issuer_grant, issue_event, state FROM coord_codes WHERE id = ?1',
    out.external.code_id), { type: 'enrollment', kind: KIND_A, role: null, rid: null, issuer_grant: d1.grantS,
    issue_event: out.internal.event.id, state: 'outstanding' });
  assert.deepEqual({ ...out.internal.event, id: null }, { id: null, at: T0 + 7, actor: S, subject: null, kind: KIND_A, role: null,
    code_id: out.external.code_id, grant_id: d1.grantS, ...NO_LIFECYCLE });
  await initialize(d1, 'kind_b', T);
  await unchanged(d1, () => stewardCode(d1, U), refused('not_steward'));
  await unchanged(d1, () => stewardCode(d1, T), refused('not_steward')); // a steward of another kind
  await unchanged(d1, () => stewardCode(d1, S, 'kind_b'), refused('not_steward'));
  await unchanged(d1, () => stewardCode(d1, S, 'kind_z'), refused('kind_unsupported'));
  await unchanged(d1, async () => issueStewardEnrollmentCode(d1, await cred(), { kind: 'Kind', nonce: nonce() }), refused('bad_request'), 0);
  await unchanged(d1, async () => issueStewardEnrollmentCode(d1, await cred(), { kind: KIND_A, nonce: 'x' }), refused('bad_request'), 0);
  await assert.rejects(issueStewardEnrollmentCode(d1, { rid: S, tv: 1 }, { kind: KIND_A, nonce: nonce() }), TypeError);
  // S is kind_a's only steward: a restriction and a suspension the operations would refuse, built by the fixture.
  states.restrict(d1, S, KIND_A);
  await unchanged(d1, () => stewardCode(d1), refused('identity_restricted'));
  states.lift(d1, S, KIND_A);
  states.suspend(d1, S);
  await unchanged(d1, () => stewardCode(d1), refused('identity_suspended'));
});

test('EI2 the quota counts each grant\'s outstanding codes, expired or not; cancelling frees it; a new grant has its own', async () => {
  const d1 = await world();
  const codes = [];
  for (let i = 0; i < COORD.quota.enrollmentPerGrant; i += 1) codes.push((await stewardCode(d1)).external);
  await unchanged(d1, () => stewardCode(d1), refused('code_quota'));
  const grantT = appoint(d1, S, d1.grantS, T);
  assert.equal((await stewardCode(d1, T)).internal.outcome, 'applied'); // another grant
  d1.control.now = T0 + COORD.ttl.enrollment;
  await unchanged(d1, () => stewardCode(d1), refused('code_quota'));
  assert.equal((await stewardCancel(d1, codes[0].code_id, T)).internal.outcome, 'applied');
  assert.equal((await stewardCode(d1)).internal.outcome, 'applied');
  await unchanged(d1, () => stewardCode(d1), refused('code_quota'));
  // Re-appointed with a new grant: the old grant's codes count against it alone, and are dead (EN3).
  endGrant(d1, d1.grantS, T);
  appoint(d1, T, grantT, S);
  assert.equal((await stewardCode(d1)).internal.outcome, 'applied');
  assert.equal(COORD.quota.enrollmentPerGrant, 10);
});

test('EI3 the identical issuance again returns the code id, never the code, while the issuer is still a steward', async () => {
  const d1 = await world();
  const n = nonce();
  const ask = async () => issueStewardEnrollmentCode(d1, await cred(), { kind: KIND_A, nonce: n });
  const first = await ask();
  const again = await ask();
  assert.deepEqual(again.external, { ok: true, replay: true, code_id: first.external.code_id });
  assert.equal(count(d1, 'coord_codes', "type = 'enrollment'"), 1);
  // The same nonce from anyone else is request_reused: the request key comes before the operation's checks.
  await unchanged(d1, async () => issueStewardEnrollmentCode(d1, await cred(T), { kind: KIND_A, nonce: n }), refused('request_reused'));
  const grantT = appoint(d1, S, d1.grantS, T);
  await unchanged(d1, async () => issueStewardEnrollmentCode(d1, await cred(T), { kind: KIND_A, nonce: n }), refused('request_reused'));
  // A historical event grants nothing now: the issuer's current credential, standing and steward authority are checked.
  for (const [change, error, tv] of [[() => states.restrict(d1, S, KIND_A), 'identity_restricted', 1],
    [() => { states.lift(d1, S, KIND_A); states.suspend(d1, S); }, 'identity_suspended', 1],
    [() => { states.reinstate(d1, S); states.rotate(d1, S); }, 'credential_outdated', 1]]) {
    change();
    await unchanged(d1, async () => issueStewardEnrollmentCode(d1, await cred(S, tv), { kind: KIND_A, nonce: n }), refused(error));
  }
  const askNow = async () => issueStewardEnrollmentCode(d1, await cred(S, 2), { kind: KIND_A, nonce: n });
  assert.deepEqual((await askNow()).external, again.external);
  endGrant(d1, d1.grantS, T);
  await unchanged(d1, askNow, refused('not_steward'));
  appoint(d1, T, grantT, S);
  assert.deepEqual((await askNow()).external, again.external); // a steward again, through a new grant
});

test('EI4 a drawn id or digest already taken is refused as id_collision before anything is written, never left to a rule', async () => {
  const d1 = await world();
  // The competitor takes exactly what the operation drew, after its checks before the store and before its batch.
  const drawn = (l, test) => l.flatMap((s) => s.values).find((v) => typeof v === 'string' && test(v));
  const insertOf = (l) => l.find((s) => s.sql.startsWith('INSERT INTO coord_codes'));
  const codeId = await issueStewardEnrollmentCode(late(d1, (l) => appoint(d1, S, d1.grantS, T, KIND_A,
    { code: drawn(l, (v) => isId('c', v)) })), await cred(), { kind: KIND_A, nonce: nonce() });
  assert.deepEqual(codeId.external, refused('id_collision'));
  const digest = await issueStewardEnrollmentCode(late(d1, (l) => appoint(d1, S, d1.grantS, U, KIND_A,
    { digest: insertOf(l).values[0] })), await cred(), { kind: KIND_A, nonce: nonce() });
  assert.deepEqual(digest.external, refused('id_collision'));
  assert.equal(count(d1, 'coord_codes', "type = 'enrollment'"), 0);
  // A bootstrap redemption whose drawn grant id is taken: nothing initialized, the code still outstanding.
  const boot = (await opBoot(d1, 'kind_b', T)).external;
  states.addIdentity(d1, rid('v'), 'vera');
  const grantTaken = await redeemBootstrapCode(late(d1, (l) => appoint(d1, S, d1.grantS, rid('v'), KIND_A,
    { grant: drawn(l, (v) => isId('g', v)) })), await cred(T), { kind: 'kind_b', code: boot.code, nonce: nonce() });
  assert.deepEqual(grantTaken.external, refused('id_collision'));
  assert.equal(count(d1, 'coord_kind_init', "kind = 'kind_b'"), 0);
  assert.equal(state(d1, boot.code_id), 'outstanding');
});

// EC: steward cancellation

test('EC1 any effective steward of the kind cancels a steward code; non-stewards learn nothing; operator codes are not theirs', async () => {
  const d1 = await world();
  const operatorCode = (await opEnroll(d1, 'kind_b')).external;
  await initialize(d1, 'kind_b', U);
  const mine = (await stewardCode(d1)).external;
  const elsewhere = (await stewardCode(d1, U, 'kind_b')).external;
  appoint(d1, S, d1.grantS, T);
  const out = await stewardCancel(d1, mine.code_id, T);
  assert.deepEqual(out.external, { ok: true, replay: false, code_id: mine.code_id });
  assert.deepEqual({ actor: out.internal.event.actor, kind: out.internal.event.kind, code_id: out.internal.event.code_id },
    { actor: T, kind: KIND_A, code_id: mine.code_id });
  assert.equal(get(d1, 'SELECT action FROM coord_events WHERE id = ?1', out.internal.event.id).action, 'code_cancel');
  assert.equal(state(d1, mine.code_id), 'cancelled');
  await unchanged(d1, () => stewardCancel(d1, mine.code_id), refused('code_closed'));
  await unchanged(d1, () => stewardCancel(d1, newId('c')), refused('code_not_found'));
  await unchanged(d1, () => stewardCancel(d1, elsewhere.code_id), refused('code_not_found')); // another kind's code
  await unchanged(d1, () => stewardCancel(d1, operatorCode.code_id, U, 'kind_b'), refused('code_not_found'));
  // A non-steward gets the same answer for an outstanding code, a closed code and no code at all.
  const fresh2 = (await stewardCode(d1)).external;
  for (const id of [fresh2.code_id, mine.code_id, newId('c'), elsewhere.code_id]) {
    await unchanged(d1, () => stewardCancel(d1, id, U), refused('not_steward'));
  }
  await unchanged(d1, async () => cancelStewardCode(d1, await cred(), { kind: KIND_A, code_id: 'c_x', nonce: nonce() }),
    refused('bad_request'), 0);
  assert.equal((await cancelOperatorCode(d1, ENV, BS, { kind: 'kind_b', code_id: operatorCode.code_id, nonce: nonce() }))
    .internal.outcome, 'applied');
  states.restrict(d1, S, KIND_A);
  await unchanged(d1, () => stewardCancel(d1, fresh2.code_id), refused('identity_restricted'));
});

// EN: enrollment

test('EN1 enrollment creates exactly one active identity at version 1 with no role, spends the code, and returns its credential', async () => {
  const d1 = await world();
  const code = (await stewardCode(d1)).external;
  const req = await request(code.code);
  d1.control.now = T0 + 5;
  const before = { identities: count(d1, 'coord_identities'), events: count(d1, 'coord_events'), roles: count(d1, 'coord_roles') };
  const out = await enrolling(d1, req);
  const x = out.external;
  assert.deepEqual(Object.keys(x).sort(), ['credential', 'handle', 'ok', 'replay', 'rid']);
  assert.equal(x.replay, false);
  assert.ok(isId('r', x.rid) && ![S, T, U].includes(x.rid));
  assert.equal(x.credential, token(x.rid, 1));
  assert.deepEqual(get(d1, 'SELECT * FROM coord_identities WHERE rid = ?1', x.rid),
    { rid: x.rid, handle: 'newbie', tv: 1, status: 'active', created_at: T0 + 5, gen: 0 });
  const ev = out.internal.event;
  assert.deepEqual({ ...ev, id: null }, { id: null, at: T0 + 5, actor: x.rid, subject: x.rid, kind: KIND_A, role: null,
    code_id: code.code_id, grant_id: null, ...NO_LIFECYCLE });
  const row = get(d1, 'SELECT action, key, fingerprint, commitment FROM coord_events WHERE id = ?1', ev.id);
  const digest = await codeDigest(code.code);
  assert.deepEqual(row, { action: 'enroll', key: await requestKey(req.nonce), commitment: req.commitment,
    fingerprint: await requestFingerprint({ action: 'enroll', principal: 'enrollment', scope: 'identity',
      params: { code_digest: digest, handle: 'newbie', commitment: req.commitment } }) });
  assert.deepEqual(get(d1, 'SELECT state, closed_at, close_event FROM coord_codes WHERE id = ?1', code.code_id),
    { state: 'redeemed', closed_at: T0 + 5, close_event: ev.id });
  assert.deepEqual({ identities: count(d1, 'coord_identities'), events: count(d1, 'coord_events'), roles: count(d1, 'coord_roles') },
    { identities: before.identities + 1, events: before.events + 1, roles: before.roles });
  assert.equal(count(d1, 'coord_effective_roles', `rid = '${x.rid}'`) + count(d1, 'coord_kind_init', `rid = '${x.rid}'`), 0);
  // The credential works, for the whole identity, and nothing else was granted.
  const c = await credential(bearing(x.credential), ENV);
  assert.deepEqual({ ...(await identity(c, { scope: 'identity' }, d1)) }, { rid: x.rid, handle: 'newbie', tv: 1, status: 'active' });
  // An operator code, for a kind not yet initialized: the same, in that kind; still no role, and no initialization.
  const op = (await opEnroll(d1, 'kind_b')).external;
  const second = await enrolling(d1, await request(op.code, 'second'));
  assert.equal(second.internal.event.kind, 'kind_b');
  assert.equal(count(d1, 'coord_kind_init', "kind = 'kind_b'") + count(d1, 'coord_roles', "kind = 'kind_b'"), 0);
});

test('EN2 any Authorization header is refused unread, before anything else, and the code stays unspent', async () => {
  const d1 = await world();
  const code = (await stewardCode(d1)).external;
  const req = await request(code.code);
  states.revoke(d1, U);
  for (const value of [`Bearer ${token(T)}`, `Bearer ${token(U)}`, 'Bearer garbage', 'Basic eDp5', '', `Bearer ${BS}`]) {
    const headers = new Headers({ authorization: value });
    await unchanged(d1, () => enrolling(d1, req, headers), refused('credential_not_allowed'), 0);
    await unchanged(d1, () => enroll(d1, ENV, headers, null), refused('credential_not_allowed'), 0);
    await unchanged(d1, () => recovering(d1, req, headers), refused('credential_not_allowed'), 0);
  }
  // Only real Headers, whose lookup ignores case: a Map keyed 'Authorization' would answer has('authorization') false.
  for (const headers of [undefined, {}, { authorization: 'x' }, new Request('https://relay.test/'),
    new Map([['Authorization', 'Bearer x']]), { has: () => false }]) {
    await assert.rejects(enroll(d1, ENV, headers, req), TypeError);
    await assert.rejects(recoverEnrollment(d1, ENV, headers, req), TypeError);
  }
  assert.equal(state(d1, code.code_id), 'outstanding');
  assert.equal((await enrolling(d1, req)).internal.outcome, 'applied');
});

test('EN3 every code failure is the same code_invalid, whatever the handle, and changes nothing', async () => {
  const d1 = await world();
  const fail = async (code, why) => {
    for (const handle of ['sam', 'freehandle']) { // taken or free: the same answer
      await unchanged(d1, async () => enrolling(d1, await request(code, handle)), refused('code_invalid'), undefined, why);
    }
  };
  await fail(`plsc1-e-${'0'.repeat(32)}`, 'unknown');
  await fail((await newCode('enrollment')).text, 'never issued');
  await fail(`plsc1-e-${'0'.repeat(31)}`, 'malformed');
  await fail((await newCode('bootstrap')).text, 'another type');
  const issued = (await stewardCode(d1)).external;
  await fail(issued.code.toUpperCase(), 'another spelling');
  await fail(issued.code.replace('plsc1-e-', 'plsc1-r-'), 'another type letter');
  // Cancelled; spent; expired at exactly expires_at (one second before, it redeems).
  const cancelled = (await stewardCode(d1)).external;
  await stewardCancel(d1, cancelled.code_id);
  await fail(cancelled.code, 'cancelled');
  assert.equal((await enrolling(d1, await request(issued.code, 'first'))).internal.outcome, 'applied');
  await fail(issued.code, 'spent');
  const expiring = (await stewardCode(d1)).external;
  d1.control.now = expiring.expires_at;
  await fail(expiring.code, 'expired');
  d1.control.now = expiring.expires_at - 1;
  assert.equal((await enrolling(d1, await request(expiring.code, 'justintime'))).internal.outcome, 'applied');
  // An operator code once its kind is initialized, even though it was issued before.
  const early = (await opEnroll(d1, 'kind_b')).external;
  await initialize(d1, 'kind_b', U);
  await fail(early.code, 'operator code, kind initialized');
  assert.equal(state(d1, early.code_id), 'outstanding');
  // A steward code whose issuer is no longer an effective steward: restricted, suspended, revoked, or its grant ended
  // (dead for good, even after the issuer is appointed again). A restriction or suspension voids the issuer's codes
  // (008D, migration 0004), so they stay invalid once it is lifted; a code issued after the lift redeems.
  const grantT = appoint(d1, S, d1.grantS, T);
  for (const [why, apply, undo] of [
    ['restricted', () => states.restrict(d1, S, KIND_A), () => states.lift(d1, S, KIND_A)],
    ['suspended', () => states.suspend(d1, S), () => states.reinstate(d1, S)]]) {
    const code = (await stewardCode(d1)).external;
    apply();
    await fail(code.code, why);
    undo();
    await fail(code.code, `${why}, then lifted: void for good`);
    const after = (await stewardCode(d1)).external;
    assert.equal((await enrolling(d1, await request(after.code, `back${seq++}`))).internal.outcome, 'applied'); // the grant lived
  }
  const stale = (await stewardCode(d1)).external;
  endGrant(d1, d1.grantS, T);
  await fail(stale.code, 'grant ended');
  appoint(d1, T, grantT, S);
  await fail(stale.code, 'grant ended, issuer re-appointed');
  const revokedIssuer = (await stewardCode(d1, T)).external;
  states.revoke(d1, T);
  await fail(revokedIssuer.code, 'issuer revoked');
});

test('EN4 handle_taken only for a valid code, leaving it unspent; the handle is checked inside the transaction', async () => {
  const d1 = await world();
  const code = (await stewardCode(d1)).external;
  for (const handle of ['sam', 'tess']) await unchanged(d1, async () => enrolling(d1, await request(code.code, handle)), refused('handle_taken'));
  assert.equal(state(d1, code.code_id), 'outstanding');
  // Two codes, one handle: the second request passed its own checks before the store, the first commits just before it.
  const other = (await stewardCode(d1)).external;
  const req = await request(other.code, 'wanted');
  let first;
  const second = await enroll(late(d1, async () => { first = await enrolling(d1, await request(code.code, 'wanted')); }), ENV, NONE(),
    { code: req.code, handle: req.handle, commitment: req.commitment, nonce: req.nonce });
  assert.equal(first.internal.outcome, 'applied');
  assert.deepEqual(second.external, refused('handle_taken'));
  assert.equal(state(d1, other.code_id), 'outstanding');
  assert.equal(count(d1, 'coord_identities', "handle = 'wanted'"), 1);
  // The drawn research id is checked too: one taken between the checks before the store and the batch is refused.
  const squat = await enroll(late(d1, async (l) => {
    const drawn = l.flatMap((s) => s.values).find((v) => typeof v === 'string' && isId('r', v) && !get(d1,
      'SELECT 1 AS x FROM coord_identities WHERE rid = ?1', v));
    states.addIdentity(d1, drawn, 'squatter');
  }), ENV, NONE(), { code: other.code, handle: 'unique', commitment: req.commitment, nonce: nonce() });
  assert.deepEqual(squat.external, refused('id_collision'));
  assert.equal(state(d1, other.code_id), 'outstanding');
});

test('EN5 a malformed request is bad_request before any store call; so is a commitment made from the request nonce', async () => {
  const d1 = await world();
  const code = (await stewardCode(d1)).external;
  const good = await request(code.code);
  const cases = [{ nonce: 'x' }, { nonce: good.nonce.toUpperCase() }, { nonce: undefined }, { handle: 'ab' }, { handle: 'a'.repeat(33) },
    { handle: 'Newbie' }, { handle: 'a@b.example' }, { handle: 'new bie' }, { handle: undefined }, { handle: 7 },
    { commitment: good.commitment.toUpperCase() }, { commitment: good.commitment.slice(1) }, { commitment: good.recovery },
    { commitment: undefined }, { commitment: await recoveryCommitment(good.nonce) }];
  for (const changed of cases) {
    await unchanged(d1, () => enrolling(d1, { ...good, ...changed }), refused('bad_request'), 0);
  }
  await unchanged(d1, () => enroll(d1, ENV, NONE(), null), refused('bad_request'), 0);
  assert.equal((await enrolling(d1, good)).internal.outcome, 'applied');
});

test('EN6 no usable research secret refuses before anything is sent; a crypto failure is coord_unavailable', async () => {
  const d1 = await world();
  const code = (await stewardCode(d1)).external;
  const req = await request(code.code);
  for (const env of [{}, { RESEARCH_TOKEN_SECRET: 'short' }, { RESEARCH_TOKEN_SECRET: RS, COORD_BOOTSTRAP_SECRET: RS }]) {
    await unchanged(d1, () => enroll(d1, env, NONE(), req), refused('coord_not_configured'), 0);
    await unchanged(d1, () => recoverEnrollment(d1, env, NONE(), req), refused('coord_not_configured'), 0);
  }
  const subtle = globalThis.crypto.subtle;
  for (const method of ['importKey', 'sign', 'digest']) {
    subtle[method] = async () => { throw new Error(`boom ${RS}`); };
    try {
      const out = await unchanged(d1, () => enrolling(d1, req), refused('coord_unavailable'), 0);
      assert.equal(out.internal.outcome, 'unavailable');
      assert.ok(!JSON.stringify(out).includes(RS));
    } finally {
      delete subtle[method];
    }
  }
  assert.equal(state(d1, code.code_id), 'outstanding');
  assert.equal((await enrolling(d1, req)).internal.outcome, 'applied');
});

test('EN7 the identical submission after a commit says only that it committed: no research id, no credential', async () => {
  const d1 = await world();
  const code = (await stewardCode(d1)).external;
  const req = await request(code.code);
  const first = await enrolling(d1, req);
  d1.control.now = T0 + 86400; // no window for this answer, and it carries nothing to protect
  const again = await enrolling(d1, req);
  assert.deepEqual(again.external, { ok: true, replay: true });
  assert.equal(again.internal.outcome, 'replayed');
  assert.equal(again.internal.event.subject, first.external.rid); // the relay knows it; the caller is not told
  assert.ok(!JSON.stringify(again.external).includes(first.external.rid));
  assert.equal(count(d1, 'coord_identities', "handle = 'newbie'"), 1);
  for (const changed of [{ handle: 'other' }, { commitment: await recoveryCommitment(nonce()) },
    { code: (await stewardCode(d1)).external.code }]) {
    await unchanged(d1, () => enrolling(d1, { ...req, ...changed }), refused('request_reused'));
  }
  await unchanged(d1, () => enrolling(d1, { ...req, nonce: nonce() }), refused('code_invalid')); // a new request: spent
  exec(d1, 'INSERT INTO coord_schema (version) VALUES (13)');
  await unchanged(d1, () => enrolling(d1, req), refused('coord_schema_mismatch'));
});

test('EN8 competing intents, sequentially: the same code twice, and an issuer that loses eligibility before the batch', async () => {
  const d1 = await world();
  const code = (await stewardCode(d1)).external;
  let first;
  const req = await request(code.code, 'one');
  const second = await enroll(late(d1, async () => { first = await enrolling(d1, await request(code.code, 'two')); }), ENV, NONE(),
    { code: req.code, handle: req.handle, commitment: req.commitment, nonce: req.nonce });
  assert.equal(first.internal.outcome, 'applied');
  assert.deepEqual(second.external, refused('code_invalid'));
  assert.equal(count(d1, 'coord_events', "action = 'enroll'"), 1);
  // The kind of an operator code is initialized after the request's checks before the store.
  const op = (await opEnroll(d1, 'kind_b')).external;
  const opReq = await request(op.code, 'late');
  const out = await enroll(late(d1, () => initialize(d1, 'kind_b', U)), ENV, NONE(),
    { code: opReq.code, handle: opReq.handle, commitment: opReq.commitment, nonce: opReq.nonce });
  assert.deepEqual(out.external, refused('code_invalid'));
  assert.equal(state(d1, op.code_id), 'outstanding');
  // The issuer's grant ends after the request's checks before the store.
  appoint(d1, S, d1.grantS, T);
  const stale = (await stewardCode(d1)).external;
  const staleReq = await request(stale.code, 'stale');
  const refusedLate = await enroll(late(d1, () => endGrant(d1, d1.grantS, T)), ENV, NONE(),
    { code: staleReq.code, handle: staleReq.handle, commitment: staleReq.commitment, nonce: staleReq.nonce });
  assert.deepEqual(refusedLate.external, refused('code_invalid'));
});

// ER: recovery

test('ER1 recovery returns the committed identity\'s credential, writes nothing, and only while at <= now < at + 900', async () => {
  const d1 = await world();
  const code = (await stewardCode(d1)).external;
  const req = await request(code.code);
  d1.control.now = T0 + 100;
  const enrolled = (await enrolling(d1, req)).external;
  const at = get(d1, "SELECT at FROM coord_events WHERE action = 'enroll'").at;
  assert.equal(at, T0 + 100);
  assert.equal(COORD.recovery, 900);
  const before = d1.dump();
  // Exactly at the committed event, within it, and at +899: recovered.
  for (const now of [at, at + 500, at + 899]) {
    d1.control.now = now;
    const out = await recovering(readOnly(d1), req); // a batch() would throw: recovery is one read
    assert.deepEqual(out.external, { ok: true, rid: enrolled.rid, credential: enrolled.credential });
    assert.deepEqual(out.internal, { ok: true, outcome: 'recovered', rid: enrolled.rid });
  }
  // Before the committed event, at +900 and after: refused, the same way.
  for (const now of [at - 1, at - 100, T0, at + 900, at + 901, at + 86400]) {
    d1.control.now = now;
    await unchanged(d1, () => recovering(d1, req), refused('recovery_unavailable'), undefined, String(now - at));
  }
  // A clock that goes back after the window has closed, to before the commit, does not reopen it.
  d1.control.now = at + 1000;
  await unchanged(d1, () => recovering(d1, req), refused('recovery_unavailable'));
  d1.control.now = at - 1;
  await unchanged(d1, () => recovering(d1, req), refused('recovery_unavailable'));
  assert.equal(d1.dump(), before); // no event, no spend, no extension: the window ends where it ended
  d1.control.now = T0 + 100 + 899;
  d1.control.calls = 0;
  assert.equal((await recovering(d1, req)).external.ok, true);
  assert.equal(d1.control.calls, 2); // one prepared statement, read once
});

test('ER2 every ineligible recovery is the same recovery_unavailable and changes nothing', async () => {
  const d1 = await world();
  const enrolled = async (code, handle) => {
    const req = await request(code, handle);
    assert.equal((await enrolling(d1, req)).internal.outcome, 'applied');
    return req;
  };
  const req = await enrolled((await stewardCode(d1)).external.code, 'target');
  const other = await enrolled((await stewardCode(d1)).external.code, 'other');
  const outstanding = (await stewardCode(d1)).external.code;
  const cancelledCode = (await stewardCode(d1)).external;
  await stewardCancel(d1, cancelledCode.code_id);
  const none = refused('recovery_unavailable');
  for (const changed of [{ recovery: nonce() }, { recovery: req.nonce }, { handle: 'other' }, { handle: 'sam' }, { handle: 'nobody' },
    { code: other.code }, { code: outstanding }, { code: cancelledCode.code }, { code: (await newCode('enrollment')).text },
    { code: `plsc1-b-${req.code.slice(8)}` }, { code: 'plsc1-e-x' }, { recovery: other.recovery }]) {
    await unchanged(d1, () => recovering(d1, { ...req, ...changed }), none);
  }
  // Each change of state after the commit ends recovery: a new credential version, suspension, revocation.
  const ridOf = (handle) => get(d1, 'SELECT rid FROM coord_identities WHERE handle = ?1', handle).rid;
  states.rotate(d1, ridOf('target'));
  states.suspend(d1, ridOf('other'));
  await unchanged(d1, () => recovering(d1, req), none);
  await unchanged(d1, () => recovering(d1, other), none);
  const third = await enrolled((await stewardCode(d1)).external.code, 'third');
  states.revoke(d1, ridOf('third'));
  await unchanged(d1, () => recovering(d1, third), none);
  // The issuer's conditions are checked again: the steward's grant has ended; an operator code's kind is initialized.
  const fourth = await enrolled((await stewardCode(d1)).external.code, 'fourth');
  appoint(d1, S, d1.grantS, T);
  assert.equal((await recovering(d1, fourth)).external.ok, true);
  endGrant(d1, d1.grantS, T);
  await unchanged(d1, () => recovering(d1, fourth), none);
  const viaOperator = await enrolled((await opEnroll(d1, 'kind_b')).external.code, 'operatorcode');
  assert.equal((await recovering(d1, viaOperator)).external.ok, true);
  await initialize(d1, 'kind_b', U);
  await unchanged(d1, () => recovering(d1, viaOperator), none);
  // A kind restriction does not end it: enrollment and its credential concern the whole identity (D7).
  const fifth = await enrolled((await stewardCode(d1, T)).external.code, 'fifth');
  const fifthRid = ridOf('fifth');
  states.restrict(d1, fifthRid, KIND_A);
  assert.equal((await recovering(d1, fifth)).external.rid, fifthRid);
});

test('ER3 recovery never applies an enrollment: without a committed one it is refused, and the code stays outstanding', async () => {
  const d1 = await world();
  const code = (await stewardCode(d1)).external;
  const req = await request(code.code, 'sam'); // taken: the enrollment is refused
  await unchanged(d1, () => enrolling(d1, req), refused('handle_taken'));
  await unchanged(d1, () => recovering(d1, req), refused('recovery_unavailable'));
  const lost = await request(code.code, 'lost');
  await enroll(unsent(d1), ENV, NONE(), { code: lost.code, handle: lost.handle, commitment: lost.commitment, nonce: lost.nonce });
  await unchanged(d1, () => recovering(d1, lost), refused('recovery_unavailable')); // never sent: nothing to recover
  assert.equal(state(d1, code.code_id), 'outstanding');
  const ok = await request(code.code, 'fine');
  const done = await enrolling(d1, ok);
  assert.equal((await recovering(d1, ok)).external.credential, done.external.credential);
});

test('ER4 recovery fails closed: store failure, a lost read, an inexact schema, bad requests', async () => {
  const d1 = await world();
  const req = await request((await stewardCode(d1)).external.code);
  const done = await enrolling(d1, req);
  d1.control.down = true;
  await unchanged(d1, () => recovering(d1, req), refused('coord_unavailable'));
  d1.control.down = false;
  const lostRead = { prepare: (sql) => {
    const p = d1.prepare(sql);
    return { ...p, bind: (...v) => ({ ...p.bind(...v), all: async () => { await p.bind(...v).all(); throw new Error('lost'); } }) };
  }, batch: (l) => d1.batch(l) };
  await unchanged(d1, () => recovering(lostRead, req), refused('coord_unavailable'));
  assert.equal((await recovering(d1, req)).external.credential, done.external.credential); // a read: asking again is safe
  const garbled = { prepare: (sql) => ({ bind: () => ({ all: async () => ({ results: [{ schema_ok: 'x', rid: null }], meta: { changes: 0 } }) }) }),
    batch: () => { throw new Error('no'); } };
  await unchanged(d1, () => recovering(garbled, req), refused('coord_unavailable'));
  for (const changed of [{ recovery: 'x' }, { handle: 'A' }, { handle: undefined }]) {
    await unchanged(d1, () => recovering(d1, { ...req, ...changed }), refused('bad_request'), 0);
  }
  exec(d1, 'INSERT INTO coord_schema (version) VALUES (13)');
  await unchanged(d1, () => recovering(d1, req), refused('coord_schema_mismatch'));
});

// EL: lost responses and pre-commit aborts

test('EL1 a lost enrollment response: the identical request reconciles without a credential; recovery delivers it, once created', async () => {
  const d1 = await world();
  const code = (await stewardCode(d1)).external;
  const req = await request(code.code);
  const identities = count(d1, 'coord_identities');
  const lost = await enroll(losing(d1), ENV, NONE(), { code: req.code, handle: req.handle, commitment: req.commitment, nonce: req.nonce });
  assert.deepEqual(lost.external, refused('outcome_unknown'));
  assert.equal(count(d1, 'coord_identities'), identities + 1); // it committed
  const again = await enrolling(d1, req);
  assert.deepEqual(again.external, { ok: true, replay: true });
  const created = get(d1, "SELECT rid FROM coord_identities WHERE handle = 'newbie'").rid;
  const recovered = await recovering(d1, req);
  assert.deepEqual(recovered.external, { ok: true, rid: created, credential: token(created, 1) });
  assert.equal(count(d1, 'coord_identities'), identities + 1);
  assert.equal(count(d1, 'coord_events', "action = 'enroll'"), 1);
  // Never sent: the identical request applies, once, and answers with the credential.
  const code2 = (await stewardCode(d1)).external;
  const req2 = await request(code2.code, 'second');
  assert.deepEqual((await enroll(unsent(d1), ENV, NONE(), { code: req2.code, handle: req2.handle, commitment: req2.commitment,
    nonce: req2.nonce })).external, refused('outcome_unknown'));
  const applied = await enrolling(d1, req2);
  assert.equal(applied.external.replay, false);
  assert.equal(applied.external.credential, token(applied.external.rid, 1));
  assert.equal(count(d1, 'coord_identities'), identities + 2);
});

test('EL2 lost steward issuance and cancellation responses reconcile from their events, never re-applying', async () => {
  const d1 = await world();
  const n = nonce();
  const lost = await issueStewardEnrollmentCode(losing(d1), await cred(), { kind: KIND_A, nonce: n });
  assert.deepEqual(lost.external, refused('outcome_unknown'));
  const again = await issueStewardEnrollmentCode(d1, await cred(), { kind: KIND_A, nonce: n });
  assert.deepEqual(Object.keys(again.external).sort(), ['code_id', 'ok', 'replay']);
  assert.equal(count(d1, 'coord_codes', "type = 'enrollment'"), 1);
  const n2 = nonce();
  const input = { kind: KIND_A, code_id: again.external.code_id, nonce: n2 };
  assert.equal((await cancelStewardCode(losing(d1), await cred(), input)).internal.outcome, 'unknown');
  assert.deepEqual((await cancelStewardCode(d1, await cred(), input)).external, { ok: true, replay: true, code_id: input.code_id });
  assert.equal(count(d1, 'coord_events', "action = 'code_cancel'"), 1);
  // The cancellation's replay, too, needs current standing and steward authority.
  // S is kind_a's only steward: a restriction the operation would refuse, built by the fixture.
  states.restrict(d1, S, KIND_A);
  await unchanged(d1, async () => cancelStewardCode(d1, await cred(), input), refused('identity_restricted'));
  states.lift(d1, S, KIND_A);
  endGrant(d1, d1.grantS, T);
  await unchanged(d1, async () => cancelStewardCode(d1, await cred(), input), refused('not_steward'));
});

test('EL3 a defective or failing enrollment batch rolls back whole: missing, excessive or mismatched effects abort before commit', async () => {
  const d1 = await world();
  const code = (await stewardCode(d1)).external;
  const req = await request(code.code);
  const send = (binding) => enroll(binding, ENV, NONE(), { code: req.code, handle: req.handle, commitment: req.commitment, nonce: req.nonce });
  const tampered = (edit, bind = (v) => v) => ({ prepare: (sql) => {
    const p = d1.prepare(edit(sql));
    return sql.startsWith('INSERT INTO coord_identities') ? { ...p, bind: (...v) => p.bind(...bind(v)) } : p;
  }, batch: (l) => d1.batch(l) });
  const identityInsert = (from, to) => (sql) => (sql.startsWith('INSERT INTO coord_identities') ? sql.replace(from, to) : sql);
  for (const binding of [
    tampered((sql) => sql.replace('coord_codes.id = ev.code_id', 'coord_codes.id = ev.id')), // the code is not closed
    tampered(identityInsert('FROM coord_events AS ev WHERE', 'FROM coord_events AS ev WHERE 0 AND')), // no identity
    tampered(identityInsert('FROM coord_events AS ev WHERE', 'FROM coord_events AS ev, (SELECT 1 UNION ALL SELECT 2) WHERE')), // two
    // Another handle than the one requested: only the post-condition sees it (the closing rule checks only that an
    // identity with the event's subject exists).
    tampered((sql) => sql, (v) => v.map((x) => (x === req.handle ? 'mallory' : x))),
  ]) {
    const out = await unchanged(d1, () => send(binding), refused('outcome_unknown'));
    assert.equal(out.internal.outcome, 'unknown');
  }
  for (let at = 1; at < 7; at += 1) {
    d1.control.between = (i) => { if (i === at) throw new Error('injected'); };
    await unchanged(d1, () => send(d1), refused('outcome_unknown'));
  }
  d1.control.between = null;
  assert.equal(state(d1, code.code_id), 'outstanding');
  assert.equal((await send(d1)).internal.outcome, 'applied'); // the identical request, once nothing committed
  assert.equal(count(d1, 'coord_identities', "handle = 'mallory'"), 0);
});

test('EL4 a code or credential leaves only with the event of this attempt: a mismatch after commit is inconsistent, never released', async () => {
  const d1 = await world();
  // The store commits and answers, but the diagnosis names another subject or code id: a defect found after commit.
  const altered = (field, value) => ({ prepare: (s) => d1.prepare(s), batch: async (l) => {
    const out = await d1.batch(l);
    if (out[1]?.results?.[0]) out[1].results[0][field] = value;
    return out;
  } });
  const code = (await stewardCode(d1)).external;
  const req = await request(code.code);
  const out = await enroll(altered('ev_subject', U), ENV, NONE(), { code: req.code, handle: req.handle, commitment: req.commitment,
    nonce: req.nonce });
  assert.deepEqual(out.external, refused('coord_inconsistent'));
  assert.deepEqual(out.internal, { ok: false, outcome: 'inconsistent', violation: 'bad_event' });
  assert.equal(count(d1, 'coord_identities', "handle = 'newbie'"), 1); // it committed: reported, never retried as unknown
  const issued = await issueStewardEnrollmentCode(altered('ev_code_id', newId('c')), await cred(), { kind: KIND_A, nonce: nonce() });
  assert.deepEqual(issued.external, refused('coord_inconsistent'));
  assert.ok(!JSON.stringify(issued).includes('plsc1-'));
});

// EZ: what is stored and what is answered

test('EZ1 no code, nonce, recovery nonce, credential or secret is stored; answers keep internal ids internal', async () => {
  const d1 = await world();
  const secrets = [RS, BS];
  const results = [];
  const keep = (r) => { results.push(r); return r; };
  const op = keep(await opEnroll(d1, 'kind_b'));
  const steward = keep(await stewardCode(d1));
  for (const code of [op.external.code, steward.external.code]) {
    const req = await request(code, `h${seq++}`);
    const out = keep(await enrolling(d1, req));
    keep(await enrolling(d1, req));
    keep(await recovering(d1, req));
    keep(await enrolling(d1, { ...req, nonce: nonce() }));
    secrets.push(code, code.slice(8), req.nonce, req.recovery, out.external.credential, out.external.credential.split('.')[2]);
    assert.ok(d1.dump().includes(req.commitment)); // the commitment is stored, never its nonce
  }
  const boot = keep(await opBoot(d1, 'kind_b', U));
  secrets.push(boot.external.code);
  keep(await redeemBootstrapCode(d1, await cred(U), { kind: 'kind_b', code: boot.external.code, nonce: nonce() }));
  keep(await stewardCancel(d1, keep(await stewardCode(d1)).external.code_id));
  const dump = d1.dump();
  for (const s of secrets) assert.ok(!dump.includes(s), 'stored a secret');
  const events = d1.raw.prepare('SELECT id, key, fingerprint, attempt FROM coord_events').all().flatMap((e) => Object.values(e));
  for (const r of results) {
    const external = JSON.stringify(r.external);
    // A failure answers its code and nothing else: a credential minted for an enrollment that did not apply never leaves.
    if (!r.external.ok) assert.deepEqual(Object.keys(r.external).sort(), ['error', 'ok']);
    assert.ok(r.external.ok || !external.includes('plsr1.'));
    for (const v of events) assert.ok(!external.includes(v), 'an internal id in an answer');
    assert.doesNotMatch(external, /"e_|attempt|fingerprint|violation|"key"/);
    const internal = JSON.stringify(r.internal);
    for (const s of secrets) assert.ok(!internal.includes(s), 'a secret in an internal result');
    assert.ok(Object.isFrozen(r) && Object.isFrozen(r.internal) && Object.isFrozen(r.external));
  }
});
