// Executor credentials and the executor principal (008F.1; contracts/COORD.md §4.10): the plsx1 credential's strict
// parsing and its own signing domain (EA1), its secret and that secret's separation (EA2), research credentials refused
// as executor credentials (EA3) and executor credentials refused as research credentials and by every kind of
// operation (EA4), an executor id never usable as a research identity (EA5), the branded executor check (EA6) and its
// truth inside a transaction (EA7), the refusal precedence (EA8), the runner's principal partition over every
// registered action (EA9), the runner with an executor principal, through a labelled synthetic probe change that
// stands in for 008F.2's operations (EA10), and a revoked or expired executor refused for each of its three actions
// (EA12). Secrets, ids and kinds are synthetic. Evidence: node:sqlite and Node's WebCrypto only; nothing here ran on
// workerd.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { A, B, BS, DOMAINS, ENV, K, OS, S, applied, cred, get, nonce, project, refused, rid, rows, sha, token, unchanged,
  withoutCheck, world } from './coord-synthetic.js';
import { DAY, XENV, XS, bearerRequest, createX, executor, revokeX, xcred, xtoken } from './coord-execution-synthetic.js';
import { XTV_MAX, executorCheck, executorCredential, executorMinter, executorRefusal, isExecutorCheck, scopedTo }
  from '../public/_worker.js/executor-auth.js';
import { actorCheck, credential, identity } from '../public/_worker.js/research-auth.js';
import { COORD_SECRETS, coordKey } from '../public/_worker.js/coord-keys.js';
import { CURRENT, protectedChange } from '../public/_worker.js/coord-op.js';
import { requestFingerprint } from '../public/_worker.js/coord-codes.js';
import { newId } from '../public/_worker.js/coord-ids.js';
import { createProject } from '../public/_worker.js/coord-projects.js';
import { issueStewardEnrollmentCode } from '../public/_worker.js/coord-issue.js';
import { withdrawConsent } from '../public/_worker.js/coord-consent.js';
import { revokeIdentity } from '../public/_worker.js/coord-revoke.js';
import { createExecutor, revokeExecutor } from '../public/_worker.js/coord-executors.js';

const X1 = `r_${'1'.repeat(32)}`;
const status = async (r, code, error) => {
  assert.ok(r instanceof Response, `expected a ${code} Response`);
  assert.equal(r.status, code);
  assert.deepEqual(await r.json(), { ok: false, error });
};

test('EA1 plsx1: one spelling of (xid, tv) signed under its own domain; every malformed or foreign token is the same 401', async () => {
  const mint = await executorMinter(XENV);
  const t = await mint(X1, 1);
  assert.equal(t, xtoken(X1, 1)); // the definition: plsx1.<b64url(xid:tv)>.<b64url(HMAC(secret, "v1x:" + xid + ":" + tv))>
  const c = await executorCredential(bearerRequest(t), XENV);
  assert.deepEqual({ ...c }, { xid: X1, tv: 1 });
  assert.ok(Object.isFrozen(c));
  assert.deepEqual({ ...(await executorCredential(bearerRequest(await mint(X1, XTV_MAX)), XENV)) }, { xid: X1, tv: XTV_MAX });
  for (const bad of [0, -1, 1.5, XTV_MAX + 1, '1']) await assert.rejects(mint(X1, bad), TypeError, String(bad));
  for (const bad of ['r_ABC', `r_${'g'.repeat(32)}`, `e_${'1'.repeat(32)}`, `r_${'1'.repeat(31)}`, null]) {
    await assert.rejects(mint(bad, 1), TypeError, String(bad));
  }
  const [, payload, sig] = t.split('.');
  assert.match(Buffer.from(`${X1}:12`).toString('base64'), /=$/); // a payload whose base64 is padded
  const flip = (s) => (s[0] === 'A' ? 'B' : 'A') + s.slice(1);
  const b64 = (s) => Buffer.from(s).toString('base64url');
  const forged = {
    'research prefix': `plsr1.${payload}.${sig}`, 'no prefix': `${payload}.${sig}`, 'upper prefix': `PLSX1.${payload}.${sig}`,
    'padded payload': `plsx1.${Buffer.from(`${X1}:12`).toString('base64')}.${xtoken(X1, 12).split('.')[2]}`,
    'padded signature': `${t}=`,
    'altered signature': `plsx1.${payload}.${flip(sig)}`, 'altered payload': `plsx1.${b64(`${X1.slice(0, -1)}2:1`)}.${sig}`,
    'research domain': xtoken(X1, 1, { domain: 'v1r:' }), 'no domain': xtoken(X1, 1, { domain: '' }),
    'research secret': xtoken(X1, 1, { secret: ENV.RESEARCH_TOKEN_SECRET }), 'bootstrap secret': xtoken(X1, 1, { secret: BS }),
    'operator secret': xtoken(X1, 1, { secret: OS }), 'another secret': xtoken(X1, 1, { secret: sha('another') }),
    'version 0': xtoken(X1, 0), 'version 01': xtoken(X1, '01'), 'version too high': xtoken(X1, XTV_MAX + 1),
    'upper hex id': xtoken(X1.replace('r_1', 'r_A'), 1), 'event id': xtoken(`e_${'1'.repeat(32)}`, 1),
    'research token': token(A), 'extra part': `${t}.x`, 'inner space': t.replace('.', '. '), empty: '',
  };
  for (const [why, bad] of Object.entries(forged)) {
    const r = await executorCredential(bearerRequest(bad), XENV);
    assert.ok(r instanceof Response, why);
    await status(r, 401, 'unauthorized');
  }
  await status(await executorCredential(bearerRequest(undefined), XENV), 401, 'unauthorized');
  // Spare low bits of the last base64url character (37 payload bytes leave four): the same bytes in a second spelling,
  // correctly signed, are refused.
  const [, p12, s12] = xtoken(X1, 12).split('.');
  const ALPHA = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const spare = p12.slice(0, -1) + ALPHA[ALPHA.indexOf(p12.at(-1)) ^ 1];
  assert.notEqual(spare, p12);
  assert.equal(Buffer.from(spare, 'base64url').toString(), Buffer.from(p12, 'base64url').toString());
  assert.deepEqual({ ...(await executorCredential(bearerRequest(`plsx1.${p12}.${s12}`), XENV)) }, { xid: X1, tv: 12 });
  await status(await executorCredential(bearerRequest(`plsx1.${spare}.${s12}`), XENV), 401, 'unauthorized');
});

test('EA2 COORD_EXECUTOR_SECRET: a COORD secret of its own, sharing no key material with any other in any reading', async () => {
  assert.deepEqual([...COORD_SECRETS], ['RESEARCH_TOKEN_SECRET', 'COORD_BOOTSTRAP_SECRET', 'COORD_OPERATOR_SECRET',
    'COORD_EXECUTOR_SECRET']);
  assert.equal(Buffer.from(await coordKey(XENV, 'COORD_EXECUTOR_SECRET')).toString('hex'), XS);
  const t = xtoken(X1, 1);
  const reused = (value) => ({ ...XENV, COORD_EXECUTOR_SECRET: value });
  const hexOf = (s) => Buffer.from(s, 'hex');
  const cases = {
    missing: { ...ENV }, malformed: reused('not hex'), short: reused('ab'.repeat(31)), upper: reused(XS.toUpperCase()),
    'equal to the research secret': reused(ENV.RESEARCH_TOKEN_SECRET), 'equal to the bootstrap secret': reused(BS),
    'equal to the operator secret': reused(OS), 'equal to a WIRE secret': { ...XENV, TOKEN_HMAC_SECRET: XS },
    'the admin key as hex': { ...XENV, ADMIN_KEY: XS.toUpperCase() },
    'the intake key as base64': { ...XENV, INTAKE_KEY: hexOf(XS).toString('base64') },
    'the sender key as base64url': { ...XENV, MOTHERSHIP_SENDER_KEY: hexOf(XS).toString('base64url') },
    'the research secret as raw bytes': { ...XENV, RESEARCH_TOKEN_SECRET: XS },
  };
  for (const [why, env] of Object.entries(cases)) {
    assert.equal(await coordKey(env, 'COORD_EXECUTOR_SECRET'), null, why);
    assert.equal(await executorMinter(env), null, why);
    // 503 before the header is read: every token fails closed alike.
    for (const r of [bearerRequest(t), bearerRequest('garbage'), bearerRequest(undefined)]) {
      await status(await executorCredential(r, env), 503, 'coord_not_configured');
    }
  }
  // The separation runs both ways: an executor secret equal to another COORD secret disables that one too.
  for (const other of ['RESEARCH_TOKEN_SECRET', 'COORD_BOOTSTRAP_SECRET', 'COORD_OPERATOR_SECRET']) {
    assert.equal(await coordKey({ ...ENV, COORD_EXECUTOR_SECRET: ENV[other] }, other), null, other);
    assert.ok(await coordKey(XENV, other), other);
  }
  // A token minted under one executor secret never verifies under another.
  const other = { ...XENV, COORD_EXECUTOR_SECRET: sha('a second synthetic executor secret') };
  await status(await executorCredential(bearerRequest(t), other), 401, 'unauthorized');
});

test('EA3 research credentials are refused as executor credentials: at the header, at the check and as objects', async () => {
  const research = await cred(A);
  // A research token, valid as such, is not an executor token; neither is one in the executor format signed for research.
  await status(await executorCredential(bearerRequest(token(A)), XENV), 401, 'unauthorized');
  await status(await executorCredential(bearerRequest(xtoken(A, 1, { secret: ENV.RESEARCH_TOKEN_SECRET, domain: 'v1r:' })),
    XENV), 401, 'unauthorized');
  // The executor check takes only what executorCredential() made.
  const kind = { scope: 'kind', kind: K.owned };
  for (const fake of [research, { ...research }, { xid: A, tv: 1 }, Object.freeze({ xid: X1, tv: 1 }), null, undefined]) {
    assert.throws(() => executorCheck(fake, kind), TypeError);
  }
  assert.equal(isExecutorCheck(actorCheck(research, kind)), false);
  // The research path never yields an executor principal: the runner treats an actorCheck() as a research identity,
  // which runs none of the executor's actions (EA9).
});

test('EA4 executor credentials are refused as research credentials, and every kind of operation refuses them before the store', async () => {
  const d1 = await world();
  const { xid, token: t } = await executor(d1);
  const xc = await executorCredential(bearerRequest(t), XENV);
  // At the header: the research check refuses the executor token, and a research token of the executor's id (which
  // only a holder of the research secret could mint) names no research identity.
  await status(await credential(bearerRequest(t), ENV), 401, 'unauthorized');
  assert.throws(() => actorCheck(xc, { scope: 'kind', kind: K.owned }), TypeError);
  await assert.rejects(identity(xc, { scope: 'identity' }, d1), TypeError);
  // Operations of every family, each with a valid request: the credential is refused before any store call.
  const p = await project(d1, A);
  const ops = {
    'steward code issuance': () => issueStewardEnrollmentCode(d1, xc, { kind: K.owned, nonce: nonce() }),
    'project creation': () => createProject(d1, DOMAINS, xc, { kind: K.owned, nonce: nonce() }),
    'consent withdrawal': () => withdrawConsent(d1, DOMAINS, xc, { kind: K.owned, project_id: p,
      consent_id: newId('n'), nonce: nonce() }),
    'identity revocation': () => revokeIdentity(d1, xc, { tv: 1, gen: 0, nonce: nonce() }),
    'executor creation': () => createExecutor(d1, XENV, xc, { kind: K.owned, name: 'self', types: ['projection_sync'],
      nonce: nonce() }),
    'executor revocation': () => revokeExecutor(d1, xc, { kind: K.owned, executor_id: xid, nonce: nonce() }),
  };
  for (const [why, run] of Object.entries(ops)) {
    const before = d1.dump();
    d1.control.calls = 0;
    await assert.rejects(run(), TypeError, why);
    assert.equal(d1.control.calls, 0, why);
    assert.equal(d1.dump(), before, why);
  }
});

test('EA5 an executor id is never a research identity because its syntax matches r_: no identity, no read, no change', async () => {
  const d1 = await world();
  const { xid } = await executor(d1);
  // A research credential for the executor's id: it parses (the signature alone), names no identity, and every check
  // made in a read or a change refuses it, changing nothing.
  const asResearch = await cred(xid);
  await status(await identity(asResearch, { scope: 'identity' }, d1), 401, 'unauthorized');
  await status(await identity(asResearch, { scope: 'kind', kind: K.owned }, d1), 401, 'unauthorized');
  await unchanged(d1, () => createProject(d1, DOMAINS, asResearch, { kind: K.owned, nonce: nonce() }), refused('unauthorized'));
  await unchanged(d1, () => revokeIdentity(d1, asResearch, { tv: 1, gen: 0, nonce: nonce() }), refused('unauthorized'));
  await unchanged(d1, () => createX(d1, xid), refused('unauthorized'));
  assert.equal(get(d1, 'SELECT count(*) AS n FROM coord_identities WHERE rid = ?1', xid).n, 0);
});

test('EA6 executorCheck: one explicit kind scope; frozen, branded, reserved names; scopedTo builds over a row alias only', async () => {
  const xc = await xcred(X1);
  const check = executorCheck(xc, { scope: 'kind', kind: K.owned });
  assert.ok(isExecutorCheck(check) && Object.isFrozen(check) && Object.isFrozen(check.values));
  assert.deepEqual({ ...check.values }, { actor_xid: X1, actor_xtv: 1, actor_kind: K.owned });
  assert.equal(isExecutorCheck({ ...check }), false);
  for (const scope of [{ scope: 'identity' }, { scope: 'kind' }, { scope: 'kind', kind: 'Bad' }, { kind: K.owned },
    { scope: 'kind', kind: K.owned, extra: 1 }, null, undefined, 'kind', Object.assign(Object.create({}), { scope: 'kind', kind: K.owned })]) {
    assert.throws(() => executorCheck(xc, scope), TypeError, JSON.stringify(scope));
  }
  assert.deepEqual(check.bind({ a: 1 }), { a: 1, actor_xid: X1, actor_xtv: 1, actor_kind: K.owned });
  for (const own of [{ actor_xid: A }, { actor_kind: 'x' }, { actor_rid: A }, null]) assert.throws(() => check.bind(own), TypeError);
  assert.match(scopedTo('f'), /sx\.kind = f\.kind AND st\.type = f\.type/);
  for (const bad of ['f.x', '1f', "f' OR 1", '', null]) assert.throws(() => scopedTo(bad), TypeError, String(bad));
});

test('EA7 the executor check inside a transaction: live, current version, the change\'s kind, unrevoked and unexpired by the service clock', async () => {
  const d1 = await world();
  const { xid, expires_at: expires } = await executor(d1);
  const { xid: gone } = await executor(d1);
  await applied(revokeX(d1, A, gone));
  const holds = async (id, tv, kind, now) => {
    const c = executorCheck(await xcred(id, tv), { scope: 'kind', kind });
    const names = { ...c.values, now };
    const sql = `SELECT ${c.sql.replace(/@(\w+)/g, (_, n) => `:${n}`)} AS ok FROM (SELECT :now AS now) AS clock`;
    return d1.raw.prepare(sql).get(Object.fromEntries(Object.entries(names).map(([k, v]) => [`:${k}`, v]))).ok;
  };
  assert.equal(await holds(xid, 1, K.owned, expires - 1), 1);
  assert.equal(await holds(xid, 1, K.owned, expires), 0, 'expired at expires_at');
  assert.equal(await holds(xid, 2, K.owned, expires - 1), 0, 'another version');
  assert.equal(await holds(xid, 1, K.shared, expires - 1), 0, 'another kind');
  assert.equal(await holds(gone, 1, K.owned, expires - 1), 0, 'revoked');
  assert.equal(await holds(X1, 1, K.owned, expires - 1), 0, 'no such executor');
  assert.equal(await holds(A, 1, K.owned, expires - 1), 0, 'a research identity');
  assert.equal(expires - get(d1, 'SELECT created_at FROM coord_executors WHERE id = ?1', xid).created_at, 90 * DAY);
});

test('EA8 executorRefusal: one precedence; never null for a failing row', () => {
  const ok = { tv: 1, kind: 'k', revoked: false, expired: false };
  assert.equal(executorRefusal(ok, 1, 'k'), null);
  for (const [row, tv, kind, error, code] of [
    [undefined, 1, 'k', 'unauthorized', 401], [ok, 2, 'k', 'unauthorized', 401], [{ ...ok, tv: 2 }, 1, 'k', 'credential_outdated', 401],
    [{ ...ok, revoked: true, expired: true }, 1, 'other', 'executor_revoked', 401],
    [{ ...ok, expired: true }, 1, 'other', 'executor_expired', 401], [ok, 1, 'other', 'executor_scope', 403],
    [{ ...ok, tv: 2, revoked: true }, 1, 'k', 'credential_outdated', 401]]) {
    assert.deepEqual(executorRefusal(row, tv, kind), [error, code], JSON.stringify([row, tv, kind]));
  }
});

test('EA9 the runner: an executor runs effect_claim, effect_report and effect_observe only; no other principal runs them', async () => {
  const d1 = await world();
  const xc = await xcred(X1);
  const xcheck = executorCheck(xc, { scope: 'kind', kind: K.owned });
  const actions = rows(d1, 'SELECT action FROM coord_actions ORDER BY action').map((r) => r.action);
  const own = ['effect_claim', 'effect_observe', 'effect_report'];
  assert.equal(actions.length, 48); // 0010 adds three (008F.3), 0011 three (008F.4), 0012 one (009B)
  assert.ok(own.every((a) => actions.includes(a)));
  const spec = (action, by, extra = {}) => ({ action, by, nonce: nonce(), effects: [{ rows: 0,
    sql: `UPDATE coord_kinds SET kind = coord_kinds.kind FROM ${CURRENT} AND 0` }], ...extra });
  for (const action of actions.filter((a) => !own.includes(a))) {
    d1.control.calls = 0;
    await assert.rejects(protectedChange(d1, spec(action, xcheck)), TypeError, action);
    assert.equal(d1.control.calls, 0, action);
  }
  const research = actorCheck(await cred(A), { scope: 'kind', kind: K.owned });
  for (const action of own) {
    await assert.rejects(protectedChange(d1, spec(action, research)), TypeError, action);
    // An executor check carries its own scope; and an executor never writes intent or executors.
    await assert.rejects(protectedChange(d1, spec(action, xcheck, { scope: { scope: 'kind', kind: K.owned } })), TypeError);
    for (const target of ['coord_effects', 'coord_effect_producers', 'coord_executors', 'coord_executor_types']) {
      for (const verb of ['INSERT INTO', 'INSERT OR REPLACE INTO', 'INSERT OR IGNORE INTO', 'REPLACE INTO', 'insert  into']) {
        const sql = `${verb} ${target} (id) SELECT ev.id FROM ${CURRENT}`;
        await assert.rejects(protectedChange(d1, spec(action, xcheck, { effects: [{ rows: 1, sql }] })), TypeError,
          `${verb} ${target}`);
      }
    }
    assert.equal(d1.control.calls, 0, action);
  }
  // The fingerprint's principal carries the executor marker, so an executor's request never matches a research one's.
  const base = { action: 'effect_observe', scope: `kind:${K.owned}`, params: {} };
  assert.notEqual(await requestFingerprint({ ...base, principal: `executor:${X1}` }), await requestFingerprint({ ...base, principal: X1 }));
  for (const bad of ['executor:', 'executor:r_x', `executor:${X1}x`, `executor${X1}`, `executor::${X1}`, `Executor:${X1}`,
    `executor:${X1.toUpperCase()}`, `x:${X1}`]) {
    assert.throws(() => requestFingerprint({ ...base, principal: bad }), TypeError, bad);
  }
});

// LABELLED SYNTHETIC PROBE: a change by an executor principal through the runner, standing in for 008F.2's operations.
// Its one effect writes a row of a test-only table; it touches no effect, attempt or observation. Its event is an
// effect_observe naming a synthetic effect id (0009's shape rule asks for one), and nothing else reads it.
async function probe(d1, xcheck, { n = nonce(), binding = d1, f = `f_${'9'.repeat(32)}` } = {}) {
  return protectedChange(binding, { action: 'effect_observe', by: xcheck, nonce: n, params: { f }, values: { f },
    event: { executor_id: '@actor_xid', effect_id: '@f' },
    effects: [{ rows: 1, sql: `INSERT INTO syn_probe (event) SELECT ev.id FROM ${CURRENT}` }] });
}

test('EA10 the runner with an executor principal: applied, replayed and refused in one precedence, inside the transaction; the database backs the guard', async () => {
  const d1 = await world();
  d1.raw.exec('CREATE TABLE syn_probe (event TEXT NOT NULL)');
  const { xid, token: t, expires_at: expires } = await executor(d1, { types: ['projection_sync'] });
  const check = async (kind = K.owned, tok = t) => executorCheck(await executorCredential(bearerRequest(tok), XENV),
    { scope: 'kind', kind });
  const n = nonce();
  const out = await probe(d1, await check(), { n });
  assert.equal(out.outcome, 'applied');
  const ev = get(d1, 'SELECT * FROM coord_events WHERE id = ?1', out.event.id);
  assert.deepEqual({ actor: ev.actor, action: ev.action, kind: ev.kind, executor_id: ev.executor_id, subject: ev.subject,
    grant_id: ev.grant_id, effect_id: ev.effect_id }, { actor: xid, action: 'effect_observe', kind: K.owned,
    executor_id: xid, subject: null, grant_id: null, effect_id: `f_${'9'.repeat(32)}` });
  assert.equal(ev.fingerprint, await requestFingerprint({ action: 'effect_observe', principal: `executor:${xid}`,
    scope: `kind:${K.owned}`, params: { f: `f_${'9'.repeat(32)}` } }));
  assert.equal((await probe(d1, await check(), { n })).outcome, 'replayed');
  // Refusals, each changing nothing: an unknown executor; a version above the stored one; another kind; expired; revoked.
  const mint = await executorMinter(XENV);
  const forms = [
    ['unknown', await check(K.owned, await mint(X1, 1)), 'unauthorized'],
    ['version 2', await check(K.owned, await mint(xid, 2)), 'unauthorized'],
    ['another kind', await check(K.shared), 'executor_scope'],
  ];
  const quiet = async (c, error, why) => {
    const before = d1.dump();
    const o = await probe(d1, c);
    assert.deepEqual([o.outcome, o.error], ['refused', error], why);
    assert.equal(d1.dump(), before, why);
  };
  for (const [why, c, error] of forms) await quiet(c, error, why);
  d1.control.now = expires;
  await quiet(await check(), 'executor_expired', 'at expires_at');
  // A replay needs current authentication too: after revocation the committed request is refused, not acknowledged.
  d1.control.now = expires - 10;
  await applied(revokeX(d1, A, xid));
  const late = await probe(d1, await check(), { n });
  assert.deepEqual([late.outcome, late.error], ['refused', 'executor_revoked']);
  // Defence in depth: with the guard's executor check removed, migration 0009's event rule still refuses the revoked
  // executor's event; the batch aborts whole (outcome unknown) and nothing is written.
  const before = d1.dump();
  const bypass = await probe(d1, await check(), { binding: { prepare: (s) => d1.prepare(withoutCheck(/coord_executors/)(s)),
    batch: (l) => d1.batch(l) } });
  assert.equal(bypass.outcome, 'unknown');
  assert.equal(d1.dump(), before);
});

test('EA11 sources: the executor and research credential modules import nothing from each other; the executor secret and prefix are named only where they are used', () => {
  const dir = new URL('../public/_worker.js/', import.meta.url);
  const source = (f) => readFileSync(new URL(f, dir), 'utf8');
  assert.doesNotMatch(source('executor-auth.js'), /research-auth|RESEARCH_TOKEN_SECRET|plsr1|'v1r:'/);
  assert.doesNotMatch(source('research-auth.js'), /executor-auth|COORD_EXECUTOR_SECRET|plsx1|'v1x:'/);
  for (const f of readdirSync(dir)) {
    assert.equal(/COORD_EXECUTOR_SECRET/.test(source(f)), ['coord-keys.js', 'executor-auth.js'].includes(f), f);
    assert.equal(/plsx1/.test(source(f)), f === 'executor-auth.js', f);
  }
  assert.ok(S && B && rid);
});

test('EA12 a revoked or expired executor claims, reports and observes nothing through its credential: refused in the guard, nothing written; the database refuses each without the guard', async () => {
  const d1 = await world();
  d1.raw.exec('CREATE TABLE syn_probe (event TEXT NOT NULL)');
  const live = await executor(d1, { name: 'live' });
  const gone = await executor(d1, { name: 'gone' });
  await applied(revokeX(d1, A, gone.xid));
  // LABELLED SYNTHETIC PROBE for each executor action (008F.2's operations do not exist yet): one test-only row.
  const act = async (action, xid, binding = d1) => protectedChange(binding, { action,
    by: executorCheck(await xcred(xid), { scope: 'kind', kind: K.owned }), nonce: nonce(), params: {},
    values: { f: `f_${'9'.repeat(32)}`, a: newId('a') }, event: { executor_id: '@actor_xid', effect_id: '@f', attempt_id: '@a' },
    effects: [{ rows: 1, sql: `INSERT INTO syn_probe (event) SELECT ev.id FROM ${CURRENT}` }] });
  const bypass = { prepare: (s) => d1.prepare(withoutCheck(/coord_executors/)(s)), batch: (l) => d1.batch(l) };
  const refusedAll = async (xid, error) => {
    for (const action of ['effect_claim', 'effect_report', 'effect_observe']) {
      const before = d1.dump();
      const r = await act(action, xid);
      assert.deepEqual([r.outcome, r.error], ['refused', error], action);
      assert.equal(d1.dump(), before, action);
      assert.equal((await act(action, xid, bypass)).outcome, 'unknown', `${action}: the database alone`);
      assert.equal(d1.dump(), before, action);
    }
  };
  for (const action of ['effect_claim', 'effect_report', 'effect_observe']) {
    assert.equal((await act(action, live.xid)).outcome, 'applied', `${action}: a live executor`);
  }
  await refusedAll(gone.xid, 'executor_revoked');
  d1.control.now = live.expires_at;
  await refusedAll(live.xid, 'executor_expired');
  assert.equal(get(d1, 'SELECT count(*) AS n FROM syn_probe').n, 3);
});
