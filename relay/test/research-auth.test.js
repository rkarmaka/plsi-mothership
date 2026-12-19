// Research credentials (public/_worker.js/research-auth.js) and migration 0002 over the node:sqlite D1 fake (d1.js).
// A: the plsr1 credential and RESEARCH_TOKEN_SECRET. I: the read-time identity check. P: actorCheck inside a guarded
// change, with a non-idempotent effect. T: the schema's rules and triggers. W: separation from WIRE. Every secret,
// research id and handle is synthetic, and tokens are built with Node's own HMAC, independently of the module.
// Identities start active at version 1 (migration 0004); other statuses, versions and restrictions are built through
// their events (coord-states.js), in kinds gazette and other_kind, which coord-states.js registers and initializes.
// Evidence: node:sqlite and Node's WebCrypto only; no workerd run and no deployed D1.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { ADMIN, INTAKE, PID, SECRET, SENDER, call, fakeEnv, installToken, professionalToken } from './fake.js';
import { MIGRATIONS, fakeD1 } from './d1.js';
import * as states from './coord-states.js';
import { StoreError, stmt, store } from '../public/_worker.js/coord-store.js';
import { RID_BYTES, RID_HEX, TOKEN_LENGTH, TV_MAX, actorCheck, credential, identity }
  from '../public/_worker.js/research-auth.js';

const sha = (s) => createHash('sha256').update(s).digest('hex');
const RSECRET = sha('synthetic research token secret, tests only'); // 32 bytes as lowercase hex
const OTHER_KEY = sha('another synthetic secret');
const rid = (n) => `r_${sha(`rid ${n}`).slice(0, RID_HEX)}`;
const A = rid('a');
const B = rid('b');
const b64 = (s) => Buffer.from(s).toString('base64url');
const mac = (msg, key = RSECRET) => createHmac('sha256', Buffer.from(key, 'hex')).update(msg).digest('base64url');
const token = (r, tv, key = RSECRET) => `plsr1.${b64(`${r}:${tv}`)}.${mac(`v1r:${r}:${tv}`, key)}`;
// A token whose payload is `text`, signed over exactly that text: only the payload's form can be wrong.
const signedText = (text) => `plsr1.${b64(text)}.${mac(`v1r:${text}`)}`;
const env = (extra = {}) => fakeEnv({ RESEARCH_TOKEN_SECRET: RSECRET, ...extra });
const request = (authorization) => new Request('https://relay.test/coord/x',
  { headers: authorization === undefined ? {} : { authorization } });
const bearing = (t) => request(`Bearer ${t}`);
const IDENTITY = { scope: 'identity' };
const GAZETTE = { scope: 'kind', kind: 'gazette' };

// Every refusal body is exactly {ok: false, error}: it names no id, handle, reason, token, secret or store text.
async function refused(res, status, error) {
  assert.ok(res instanceof Response, `expected a ${status} ${error} Response`);
  assert.equal(res.status, status);
  assert.equal(res.headers.get('content-type'), 'application/json');
  assert.equal(res.headers.get('cache-control'), 'no-store');
  assert.equal(await res.text(), JSON.stringify({ ok: false, error }));
}

const SCHEMA = `
  CREATE TABLE ledger (key TEXT PRIMARY KEY, attempt TEXT NOT NULL UNIQUE) STRICT;
  CREATE TABLE counter (id TEXT PRIMARY KEY, n INTEGER NOT NULL) STRICT;
  CREATE TABLE audit (seq INTEGER PRIMARY KEY, key TEXT NOT NULL, actor TEXT NOT NULL) STRICT;
  INSERT INTO counter VALUES ('c', 0);`;
// rows: [rid, handle, tv, status]. Each identity starts active at version 1, takes its restrictions, rotates to tv
// and then reaches its status, through events.
function open(rows = [[A, 'alice', 1, 'active']], restrictions = []) {
  const d1 = fakeD1({ schema: SCHEMA });
  for (const [r, handle] of rows) states.addIdentity(d1, r, handle);
  for (const [r, kind] of restrictions) restrict(d1, r, kind);
  for (const [r, , tv, status] of rows) {
    states.rotateTo(d1, r, tv);
    if (status === 'suspended') states.suspend(d1, r);
    if (status === 'revoked') states.revoke(d1, r);
  }
  d1.control.calls = 0;
  return d1;
}
function restrict(d1, r, kind) {
  if (!d1.raw.prepare('SELECT 1 AS x FROM coord_kind_init WHERE kind = ?1').get(kind)) states.initKind(d1, kind);
  states.restrict(d1, r, kind);
}
// A change of A's state between a read and a change, through its event.
const AS = { rotated: (d1) => states.rotate(d1, A), suspended: (d1) => states.suspend(d1, A),
  revoked: (d1) => states.revoke(d1, A) };
const counter = (d1) => d1.raw.prepare("SELECT n FROM counter WHERE id = 'c'").get().n;
async function cred(r = A, tv = 1) {
  const c = await credential(bearing(token(r, tv)), env());
  assert.ok(!(c instanceof Response), 'a valid credential');
  return c;
}

// A: the credential and the secret

test('A1 a valid credential is a frozen {rid, tv}, read with no store call; the bounds follow from the id format', async () => {
  const d1 = open();
  for (const tv of [1, 7, 42, TV_MAX]) {
    const c = await credential(bearing(token(A, tv)), env({ COORD_DB: d1 }));
    assert.deepEqual(Object.keys(c), ['rid', 'tv']);
    assert.deepEqual({ ...c }, { rid: A, tv });
    assert.ok(Object.isFrozen(c));
    assert.throws(() => { c.tv = tv + 1; }, TypeError);
  }
  assert.equal(d1.control.calls, 0);
  // COORD §3.1: r_ and 32 hex digits (16 bytes, 34 characters); tv up to 15 digits. The token lengths are derived
  // from these, not fixed separately: a payload of 36 to 50 bytes (48 to 67 characters) and a 43-character signature.
  assert.equal(RID_BYTES, 16);
  assert.equal(RID_HEX, 32);
  assert.equal(A.length, 34);
  assert.equal(TV_MAX, 999_999_999_999_999);
  assert.ok(Number.isSafeInteger(TV_MAX) && !Number.isSafeInteger(TV_MAX * 10));
  assert.deepEqual(TOKEN_LENGTH, [token(A, 1).length, token(A, TV_MAX).length]);
  assert.deepEqual(TOKEN_LENGTH, [98, 117]);
  const one = await cred();
  assert.notEqual(one, await cred()); // a fresh object per request
});

test('A2 a missing, malformed or wrongly signed credential is 401 unauthorized with no store call', async () => {
  const d1 = open();
  const e = env({ COORD_DB: d1 });
  const good = token(A, 1);
  const [, p, s] = good.split('.');
  const headers = [undefined, '', 'Bearer', 'Bearer ', `Basic ${good}`, `Bearer ${good} x`, good];
  const values = [
    `plsr2.${p}.${s}`, `PLSR1.${p}.${s}`, `plsi1.${p}.${s}`, `plsp1.${p}.${s}`, 'plsr1', `plsr1.${p}`, `plsr1.${p}.${s}.x`,
    `plsr1..${s}`, `plsr1.${p}.`, `.${p}.${s}`, `plsr1.${p}=.${s}`, `plsr1.${p}==.${s}`, `plsr1.${p}.${s}=`,
    `plsr1.${p.slice(0, -1)}.${s}`, `plsr1.${p}A.${s}`, `plsr1.${p}.${s.slice(0, -1)}`, `plsr1.${p}.${s}A`,
    `plsr1.${p}.${s.toUpperCase()}`, `plsr1.${p.toLowerCase()}.${s}`, `plsr1.${p}.${s}`.replace('plsr1.', 'plsr1. '),
    // the payload's text, signed over exactly that text
    ...[`r_${A.slice(2).toUpperCase()}:1`, `R_${A.slice(2)}:1`, `${A.slice(0, -1)}:1`, `${A}0:1`, `x_${A.slice(2)}:1`,
      `${A.slice(2)}:1`, `r-${A.slice(2)}:1`, `${A}:0`, `${A}:01`, `${A}:-1`, `${A}:+1`, `${A}:1.0`, `${A}:1e3`,
      `${A}: 1`, `${A}:1 `, `${A}:0x1`, `${A}:${'9'.repeat(16)}`, `${A}:1:2`, `${A}:`, ':1', A, `${A}:1\n`,
      `${A}\u0000:1`, `${A}:١`, `r_${'é'.repeat(12)}:1`, `${A};1`, ` ${A}:1`].map(signedText),
    // the signature: another key, another tv or rid, no domain prefix, a WIRE prefix, the WIRE secret as key
    `plsr1.${p}.${mac(`v1r:${A}:1`, OTHER_KEY)}`, `plsr1.${p}.${mac(`v1r:${A}:2`)}`, `plsr1.${p}.${mac(`v1r:${B}:1`)}`,
    `plsr1.${p}.${mac(`${A}:1`)}`, `plsr1.${p}.${mac(`v1:${A}:1`)}`, `plsr1.${p}.${mac(`v1p:${A}:1`)}`,
    `plsr1.${p}.${createHmac('sha256', SECRET).update(`v1r:${A}:1`).digest('base64url')}`,
    `plsr1.${b64(`${A}:2`)}.${s}`, `plsr1.${b64(`${B}:1`)}.${s}`, `plsr1.${p}.${mac('')}`,
  ];
  const all = [...headers, ...values.map((v) => `Bearer ${v}`)];
  for (const h of all) await refused(await credential(request(h), e), 401, 'unauthorized');
  assert.equal(d1.control.calls, 0);
  assert.ok(!((await credential(bearing(good), e)) instanceof Response)); // the control still passes
});

// Flip the lowest bit of the last character: it is a spare bit, so a lenient decoder reads the same bytes.
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
function respell(text) {
  assert.ok([2, 3].includes(text.length % 4), 'the last character has spare bits');
  const out = text.slice(0, -1) + ALPHABET[ALPHABET.indexOf(text.at(-1)) ^ 1];
  assert.notEqual(out, text);
  assert.deepEqual(Buffer.from(out, 'base64url'), Buffer.from(text, 'base64url'));
  return out;
}

test('A3 a second spelling of the same bytes is refused, in the payload and in the signature independently', async () => {
  const e = env();
  const spare = [];
  for (const tv of [1, 12, 123]) { // payloads of 36, 37 and 38 bytes: 0, 4 and 2 spare bits
    const [, p, s] = token(A, tv).split('.');
    assert.ok(!((await credential(bearing(`plsr1.${p}.${s}`), e)) instanceof Response));
    if (p.length % 4) {
      spare.push(tv);
      await refused(await credential(bearing(`plsr1.${respell(p)}.${s}`), e), 401, 'unauthorized');
    }
    await refused(await credential(bearing(`plsr1.${p}.${respell(s)}`), e), 401, 'unauthorized');
  }
  assert.deepEqual(spare, [12, 123]); // both spare-bit widths of the payload were exercised
  // The standard base64 alphabet. A valid payload's ASCII text never encodes to '-' or '_', so '+' and '/' there are
  // simply refused; a signature can hold '-' or '_', and its standard spelling of the same bytes is refused too.
  const [, p, s] = token(A, 1).split('.');
  for (const c of ['+', '/']) await refused(await credential(bearing(`plsr1.${c}${p.slice(1)}.${s}`), e), 401, 'unauthorized');
  const tv = Array.from({ length: 200 }, (_, i) => i + 1).find((i) => /[-_]/.test(token(A, i).split('.')[2]));
  const [, p2, s2] = token(A, tv).split('.');
  const std = s2.replace(/-/g, '+').replace(/_/g, '/');
  assert.notEqual(std, s2);
  assert.deepEqual(Buffer.from(std, 'base64'), Buffer.from(s2, 'base64url'));
  assert.ok(!((await credential(bearing(`plsr1.${p2}.${s2}`), e)) instanceof Response));
  await refused(await credential(bearing(`plsr1.${p2}.${std}`), e), 401, 'unauthorized');
});

const hexOf = (s) => Buffer.from(s).toString('hex');
test('A4 a missing, malformed or reused RESEARCH_TOKEN_SECRET is 503 coord_not_configured before the header is read', async () => {
  const bytes = Buffer.from(RSECRET, 'hex');
  const wire32 = 'synthetic-wire-hmac-secret-32chr'; // 32 bytes: the research key would be its UTF-8 bytes
  const wire70 = 'synthetic-wire-hmac-secret-that-is-longer-than-the-sixty-four-byte-hmac';
  // HMAC zero-pads a short key and hashes a long one, so these pairs are the same key in effect (checked with Node).
  const padded = hexOf(wire32) + '00'.repeat(8);
  const hashed = sha(wire70);
  const same = (k1, k2) => createHmac('sha256', k1).update('m').digest('hex') === createHmac('sha256', k2).update('m').digest('hex');
  assert.ok(same(Buffer.from(padded, 'hex'), wire32) && same(Buffer.from(hashed, 'hex'), wire70));
  const configs = [
    { RESEARCH_TOKEN_SECRET: undefined }, { RESEARCH_TOKEN_SECRET: '' }, { RESEARCH_TOKEN_SECRET: 42 },
    { RESEARCH_TOKEN_SECRET: bytes }, { RESEARCH_TOKEN_SECRET: RSECRET.slice(0, 62) }, { RESEARCH_TOKEN_SECRET: RSECRET.slice(0, 63) },
    { RESEARCH_TOKEN_SECRET: RSECRET.repeat(2) + 'ab' }, { RESEARCH_TOKEN_SECRET: RSECRET.toUpperCase() },
    { RESEARCH_TOKEN_SECRET: RSECRET.replace(/[a-f]/, (c) => c.toUpperCase()) }, { RESEARCH_TOKEN_SECRET: ` ${RSECRET}` },
    { RESEARCH_TOKEN_SECRET: `${RSECRET}\n` }, { RESEARCH_TOKEN_SECRET: `0x${RSECRET}` },
    { RESEARCH_TOKEN_SECRET: bytes.toString('base64url') }, { RESEARCH_TOKEN_SECRET: bytes.toString('base64') },
    { RESEARCH_TOKEN_SECRET: `${RSECRET.slice(0, -1)}g` },
    // reuse: the same text, the same bytes in another encoding, or the same HMAC key in effect
    ...['TOKEN_HMAC_SECRET', 'ADMIN_KEY', 'INTAKE_KEY', 'MOTHERSHIP_SENDER_KEY', 'TURNSTILE_SECRET_KEY'].flatMap((name) => [
      { [name]: RSECRET }, { [name]: RSECRET.toUpperCase() }, { [name]: bytes.toString('base64') },
      { [name]: bytes.toString('base64url') }, { [name]: bytes.toString('base64').replace(/=+$/, '') }]),
    { TOKEN_HMAC_SECRET: wire32, RESEARCH_TOKEN_SECRET: hexOf(wire32) },
    { TOKEN_HMAC_SECRET: wire32, RESEARCH_TOKEN_SECRET: padded },
    { TOKEN_HMAC_SECRET: wire70, RESEARCH_TOKEN_SECRET: hashed },
    { ADMIN_KEY: wire32, RESEARCH_TOKEN_SECRET: padded },
  ];
  for (const extra of configs) {
    const d1 = open();
    const e = env({ COORD_DB: d1, ...extra });
    for (const h of [`Bearer ${token(A, 1)}`, 'Bearer garbage', undefined]) {
      await refused(await credential(request(h), e), 503, 'coord_not_configured');
    }
    assert.equal(d1.control.calls, 0);
  }
  // Accepted: 32 to 64 bytes as lowercase hex, with or without the other secrets set. The format says nothing about
  // entropy: 32 zero bytes pass, and only the operator's generation makes a secret random.
  const accepted = [RSECRET, sha('x') + sha('y'), '00'.repeat(32), hexOf(wire32)];
  for (const key of accepted) {
    const tok = token(A, 1, key);
    for (const extra of [{}, { TOKEN_HMAC_SECRET: undefined, ADMIN_KEY: undefined, INTAKE_KEY: undefined,
      MOTHERSHIP_SENDER_KEY: undefined, TURNSTILE_SECRET_KEY: undefined }]) {
      const c = await credential(bearing(tok), env({ RESEARCH_TOKEN_SECRET: key, ...extra }));
      assert.deepEqual({ ...c }, { rid: A, tv: 1 }, key);
    }
  }
  // A token signed with one research secret is refused under another.
  await refused(await credential(bearing(token(A, 1, sha('x') + sha('y'))), env()), 401, 'unauthorized');
});

test('A5 a failure of the crypto implementation is 503 coord_unavailable, with no store call and no message', async () => {
  const subtle = globalThis.crypto.subtle;
  for (const method of ['importKey', 'sign', 'digest']) {
    subtle[method] = async () => { throw new Error(`boom ${RSECRET}`); };
    try {
      const d1 = open();
      // digest runs only for another secret over 64 bytes
      const e = env({ COORD_DB: d1, TURNSTILE_SECRET_KEY: 'k'.repeat(65) });
      await refused(await credential(bearing(token(A, 1)), e), 503, 'coord_unavailable');
      assert.equal(d1.control.calls, 0);
    } finally {
      delete subtle[method];
    }
  }
  assert.ok(!((await credential(bearing(token(A, 1)), env())) instanceof Response));
});

test('A6 a research id is r_ and 32 lowercase hex digits (128 bits) in credential() and in the schema alike', async () => {
  const d1 = open([]);
  const add = d1.raw.prepare("INSERT INTO coord_identities (rid, handle, tv, status, created_at) VALUES (?1, ?2, 1, 'active', 0)");
  let n = 0;
  const handle = () => `id${String(n++).padStart(3, '0')}`;
  // Accepted: ids drawn as enrollment will draw them (16 random bytes as lowercase hex) and the extremes. Node builds
  // each token, the module verifies it, and the schema stores the id.
  const valid = [...Array.from({ length: 8 }, () => `r_${randomBytes(RID_BYTES).toString('hex')}`),
    `r_${'0'.repeat(32)}`, `r_${'f'.repeat(32)}`, A, B];
  for (const r of valid) {
    assert.equal(r.length, 34);
    assert.deepEqual({ ...(await credential(bearing(token(r, 1)), env({ COORD_DB: d1 }))) }, { rid: r, tv: 1 });
    add.run(r, handle());
  }
  // Refused by both: the former 96-bit form, every other length, and malformed ids, each in a correctly signed token.
  const h = sha('lengths').repeat(2);
  const bad = [`r_${h.slice(0, 24)}`, ...[1, 16, 23, 25, 31, 33, 40, 48, 64].map((k) => `r_${h.slice(0, k)}`),
    `r_${h.slice(0, 32).toUpperCase()}`, `r_${h.slice(0, 31)}G`, `r_${h.slice(0, 31)}é`, `r_${h.slice(0, 31)} `,
    `r-${h.slice(0, 32)}`, `R_${h.slice(0, 32)}`, `r__${h.slice(0, 31)}`, `rr${h.slice(0, 32)}`, h.slice(0, 34),
    `r_${h.slice(0, 32)}\n`, ''];
  // Short, middling and longest versions: with a long tv a short id still fits the token's length bounds, so the
  // payload pattern itself must refuse it.
  for (const r of bad) {
    for (const tv of [1, 123456789, TV_MAX]) {
      await refused(await credential(bearing(signedText(`${r}:${tv}`)), env({ COORD_DB: d1 })), 401, 'unauthorized');
    }
    assert.throws(() => add.run(r, handle()), /constraint/, JSON.stringify(r));
  }
  assert.equal(d1.control.calls, 0);
  assert.equal(d1.raw.prepare('SELECT count(*) AS n FROM coord_identities').get().n, valid.length);
});

test('A7 RESEARCH_TOKEN_SECRET shares no material with COORD_BOOTSTRAP_SECRET, in any reading: 503 before the header', async () => {
  const bytes = Buffer.from(RSECRET, 'hex');
  // The same text, the same bytes in another encoding, or the same HMAC key in effect (zero padding).
  for (const shared of [RSECRET, RSECRET.toUpperCase(), bytes.toString('base64'), bytes.toString('base64url'),
    bytes.toString('base64').replace(/=+$/, ''), RSECRET + '00'.repeat(8)]) {
    const d1 = open();
    const e = env({ COORD_DB: d1, COORD_BOOTSTRAP_SECRET: shared });
    for (const h of [`Bearer ${token(A, 1)}`, 'Bearer garbage', undefined]) {
      await refused(await credential(request(h), e), 503, 'coord_not_configured');
    }
    assert.equal(d1.control.calls, 0);
  }
  // A distinct bootstrap secret, well formed or not, leaves research credentials as they were.
  for (const distinct of [OTHER_KEY, 'not a hex secret', '', undefined]) {
    const c = await credential(bearing(token(A, 1)), env({ COORD_BOOTSTRAP_SECRET: distinct }));
    assert.deepEqual({ ...c }, { rid: A, tv: 1 });
  }
});

// I: the read-time identity check

test('I1 identity(): outcomes and their precedence; a valid signature is needed before the store is read', async () => {
  const cases = [
    // [rows, restrictions, credential tv, scope, expected]
    [[[A, 'alice', 1, 'active']], [], 1, IDENTITY, 'ok'],
    [[[A, 'alice', 1, 'active']], [], 1, GAZETTE, 'ok'],
    [[[A, 'alice', 1, 'active']], [[A, 'gazette']], 1, IDENTITY, 'ok'], // identity scope: kind restrictions do not apply
    [[[A, 'alice', 1, 'active']], [[A, 'other_kind']], 1, GAZETTE, 'ok'],
    [[[B, 'bob', 1, 'active']], [], 1, IDENTITY, [401, 'unauthorized']], // unknown identity
    [[[A, 'alice', 1, 'active']], [], 2, IDENTITY, [401, 'unauthorized']], // a version never issued
    [[[A, 'alice', 1, 'revoked']], [[A, 'gazette']], 2, GAZETTE, [401, 'unauthorized']],
    [[[A, 'alice', 2, 'active']], [], 1, IDENTITY, [401, 'credential_outdated']],
    [[[A, 'alice', 2, 'revoked']], [], 1, IDENTITY, [401, 'credential_outdated']], // says nothing of the status
    [[[A, 'alice', 2, 'suspended']], [], 1, IDENTITY, [401, 'credential_outdated']],
    [[[A, 'alice', 2, 'active']], [[A, 'gazette']], 1, GAZETTE, [401, 'credential_outdated']],
    [[[A, 'alice', 1, 'revoked']], [], 1, IDENTITY, [401, 'identity_revoked']],
    [[[A, 'alice', 1, 'revoked']], [[A, 'gazette']], 1, GAZETTE, [401, 'identity_revoked']],
    [[[A, 'alice', 1, 'suspended']], [], 1, IDENTITY, [403, 'identity_suspended']],
    [[[A, 'alice', 1, 'suspended']], [[A, 'gazette']], 1, GAZETTE, [403, 'identity_suspended']],
    [[[A, 'alice', 1, 'active']], [[A, 'gazette']], 1, GAZETTE, [403, 'identity_restricted']],
  ];
  for (const [rows, restrictions, tv, scope, expected] of cases) {
    const d1 = open(rows, restrictions);
    const before = d1.dump();
    const c = await cred(A, tv);
    assert.equal(d1.control.calls, 0);
    const got = await identity(c, scope, d1);
    if (expected === 'ok') {
      assert.deepEqual({ ...got }, { rid: A, handle: 'alice', tv, status: 'active' });
      assert.ok(Object.isFrozen(got));
      assert.throws(() => actorCheck(got, IDENTITY), TypeError); // a read result is not a credential
    } else {
      await refused(got, ...expected);
    }
    assert.equal(d1.dump(), before, 'a read writes nothing');
  }
});

test('I2 identity(): an inexact schema, a store failure or an unreadable row fails closed with a fixed code', async () => {
  for (const list of [[1], [2], [1, 2], [1, 2, 3], [1, 2, 3, 4], [1, 2, 3, 4, 5], [1, 2, 3, 4, 5, 6],
    [1, 2, 3, 4, 5, 6, 7], [1, 2, 3, 4, 5, 6, 7, 8], [1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
    [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11], [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13], [],
    [1, 3], [1, 2, 4]]) {
    for (const rows of [[[A, 'alice', 1, 'active']], [[A, 'alice', 1, 'revoked']], []]) {
      const d1 = open(rows);
      d1.raw.exec('DELETE FROM coord_schema');
      for (const v of list) d1.raw.prepare('INSERT INTO coord_schema (version) VALUES (?1)').run(v);
      await refused(await identity(await cred(), IDENTITY, d1), 503, 'coord_schema_mismatch');
    }
  }
  const v1only = fakeD1({ migrate: false, schema: readFileSync(new URL('0001_coord_schema.sql', MIGRATIONS), 'utf8') });
  const down = open();
  down.control.down = true;
  const unreadable = { prepare: () => ({ bind: () => ({}) }), batch: async () => [{ results: 'rows' }] };
  for (const db of [v1only, down, unreadable, {}, undefined]) {
    await refused(await identity(await cred(), GAZETTE, db), 503, 'coord_unavailable');
  }
  // A row the schema would refuse is unreadable, not an identity.
  const stub = (row) => ({
    prepare: (sql) => ({ bind: () => ({ sql }) }),
    batch: async (list) => list.map(({ sql }) => ({ meta: { changes: 0 }, results: sql.includes('coord_schema')
      ? [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12].map((version) => ({ version })) : sql.includes('coord_identities')
        ? [].concat(row) : [] })),
  });
  const good = { rid: A, handle: 'alice', tv: 1, status: 'active' };
  assert.deepEqual({ ...(await identity(await cred(), IDENTITY, stub(good))) }, good);
  for (const row of [{ ...good, rid: B }, { ...good, tv: '1' }, { ...good, tv: 0 }, { ...good, tv: 1.5 },
    { ...good, status: 'Active' }, { ...good, handle: null }, null, [good, good]]) {
    await refused(await identity(await cred(), IDENTITY, stub(row)), 503, 'coord_unavailable');
  }
});

// P: actorCheck in a protected change

const NOT_CREDENTIALS = async () => {
  const c = await cred();
  const read = await identity(c, IDENTITY, open());
  return [{ rid: A, tv: 1 }, { ...c }, Object.assign({}, c), structuredClone(c), JSON.parse(JSON.stringify(c)),
    Object.create(c), new Proxy(c, {}), read, await credential(bearing('x'), env()), null, undefined, A,
    { rid: A, tv: 1, actor_rid: A }];
};

test('P1 only a credential from credential() is accepted: copies, read results and body objects are refused', async () => {
  for (const fake of await NOT_CREDENTIALS()) {
    assert.throws(() => actorCheck(fake, IDENTITY), (e) => e instanceof TypeError && !e.message.includes(A));
    const d1 = open();
    await assert.rejects(identity(fake, IDENTITY, d1), TypeError);
    assert.equal(d1.control.calls, 0);
  }
});

test('P2 the scope is explicit: identity-wide or one valid kind; anything else is refused before the store', async () => {
  const c = await cred();
  const bad = [undefined, null, {}, 'identity', ['identity'], { scope: undefined }, { scope: 'IDENTITY' },
    { scope: 'identity', kind: 'gazette' }, { scope: 'identity', kind: undefined }, { scope: 'identity', extra: 1 },
    { scope: 'kind' }, { scope: 'kind', kind: undefined }, { scope: 'kind', kind: '' }, { scope: 'kind', kind: 'Gazette' },
    { scope: 'kind', kind: 'gaz-ette' }, { scope: 'kind', kind: '1kind' }, { scope: 'kind', kind: '_kind' },
    { scope: 'kind', kind: 'k'.repeat(33) }, { scope: 'kind', kind: 7 }, { scope: 'kind', kind: ['gazette'] },
    { kind: 'gazette' }, { scope: 'kind', kind: 'gazette', extra: 1 }, { scope: 'project', kind: 'gazette' },
    { scope: 'global' }, Object.create(IDENTITY), Object.create(GAZETTE), new (class { scope = 'identity'; })(),
    new Map([['scope', 'identity']])];
  for (const scope of bad) {
    assert.throws(() => actorCheck(c, scope), TypeError, JSON.stringify(scope));
    const d1 = open();
    await assert.rejects(identity(c, scope, d1), TypeError);
    assert.equal(d1.control.calls, 0);
  }
  for (const scope of [IDENTITY, Object.assign(Object.create(null), IDENTITY)]) {
    const check = actorCheck(c, scope);
    assert.equal(check.sql, "(EXISTS (SELECT 1 FROM coord_identities WHERE rid = @actor_rid AND tv = @actor_tv AND status = 'active'))");
    assert.deepEqual({ ...check.values }, { actor_rid: A, actor_tv: 1 });
    assert.ok(Object.isFrozen(check) && Object.isFrozen(check.values));
  }
  for (const kind of ['gazette', 'k', 'k'.repeat(32), 'geroprotectors_v2']) {
    const check = actorCheck(c, { kind, scope: 'kind' });
    assert.match(check.sql, /^\(EXISTS .* AND NOT EXISTS \(SELECT 1 FROM coord_kind_restrictions WHERE rid = @actor_rid AND kind = @actor_kind AND lifted_at IS NULL\)\)$/);
    assert.deepEqual({ ...check.values }, { actor_rid: A, actor_tv: 1, actor_kind: kind });
  }
});

test('P3 actor_ names are reserved: bind() refuses them, so a request value cannot stand in for the actor', async () => {
  const check = actorCheck(await cred(), GAZETTE);
  assert.deepEqual(check.bind({ key: 'k', attempt: 'a' }), { key: 'k', attempt: 'a', actor_rid: A, actor_tv: 1, actor_kind: 'gazette' });
  for (const own of [{ actor_rid: B }, { key: 'k', actor_tv: 9 }, { actor_kind: 'other' }, { actor_: 1 }, null, undefined]) {
    assert.throws(() => check.bind(own), TypeError);
  }
  // A Proxy that hides actor_rid from the refusal and shows it to the copy still cannot replace the actor: the
  // credential's values are written last.
  let reads = 0;
  const sly = new Proxy({ key: 'k', actor_rid: B }, {
    ownKeys: (target) => (reads++ ? Reflect.ownKeys(target) : ['key']),
  });
  const bound = check.bind(sly);
  assert.ok(reads >= 2, 'the proxy showed actor_rid to the copy');
  assert.deepEqual(bound, { key: 'k', actor_rid: A, actor_tv: 1, actor_kind: 'gazette' });
  // An operation that leaves the actor values out is refused by stmt() before anything is sent.
  assert.throws(() => stmt(`SELECT 1 WHERE ${check.sql}`, {}), (e) => e instanceof StoreError && e.code === 'bad_statement');
});

// The synthetic protected change: the guard holds the actor check; the effects (a counter increment and an audit row)
// act only where this attempt's guard row exists. Repeating an effect would show in the counter.
const MINE = 'EXISTS (SELECT 1 FROM ledger WHERE key = @key AND attempt = @attempt)';
const change = (c, scope, key) => (attempt) => {
  const actor = actorCheck(c, scope);
  return [
    stmt(`INSERT INTO ledger (key, attempt) SELECT @key, @attempt WHERE ${actor.sql} ON CONFLICT DO NOTHING`,
      actor.bind({ key, attempt })),
    stmt(`UPDATE counter SET n = n + 1 WHERE id = 'c' AND ${MINE}`, { key, attempt }),
    stmt(`INSERT INTO audit (key, actor) SELECT @key, @actor WHERE ${MINE}`, { key, attempt, actor: c.rid }),
  ];
};

test('P4 authenticated, then changed before the transaction: the guard sees the current state and the refusal changes nothing', async () => {
  const cases = [
    // [what happens between the read and the change, scope, applied]
    ['', IDENTITY, true],
    ['', GAZETTE, true],
    [AS.rotated, IDENTITY, false],
    [AS.rotated, GAZETTE, false],
    [AS.suspended, IDENTITY, false],
    [AS.suspended, GAZETTE, false],
    [AS.revoked, IDENTITY, false],
    [AS.revoked, GAZETTE, false],
    [['gazette'], GAZETTE, false],
    [['other_kind'], GAZETTE, true],
    [['gazette'], IDENTITY, true], // identity-wide: kind restrictions do not apply
    [['gazette', 'other_kind'], { scope: 'kind', kind: 'other_kind' }, false],
  ];
  for (const [between, scope, applied] of cases) {
    const d1 = open([[A, 'alice', 1, 'active'], [B, 'bob', 1, 'active']]);
    for (const kind of ['gazette', 'other_kind']) states.initKind(d1, kind);
    const c = await cred();
    assert.ok(!((await identity(c, scope, d1)) instanceof Response), 'the read-time check passed');
    if (Array.isArray(between)) for (const kind of between) restrict(d1, A, kind);
    else if (between) between(d1);
    const before = d1.dump();
    const r = await store(d1).guarded('op-1', change(c, scope, 'op-1'));
    assert.equal(r.applied, applied, `${between.name ?? between} ${JSON.stringify(scope)}`);
    if (applied) {
      assert.equal(counter(d1), 1);
      assert.deepEqual(d1.raw.prepare('SELECT key, actor FROM audit').all().map((x) => ({ ...x })), [{ key: 'op-1', actor: A }]);
    } else {
      assert.equal(d1.dump(), before, 'a refused change leaves every table as it was');
      assert.equal(counter(d1), 0);
    }
  }
});

test('P5 after a rotation the new credential acts and the old one stays refused; a replayed key applies once', async () => {
  const d1 = open();
  const old = await cred(A, 1);
  states.rotate(d1, A);
  await refused(await identity(old, IDENTITY, d1), 401, 'credential_outdated');
  assert.equal((await store(d1).guarded('k1', change(old, IDENTITY, 'k1'))).applied, false);
  const now = await cred(A, 2);
  assert.equal((await store(d1).guarded('k2', change(now, IDENTITY, 'k2'))).applied, true);
  assert.equal((await store(d1).guarded('k2', change(now, IDENTITY, 'k2'))).applied, false);
  assert.equal((await store(d1).guarded('k3', change(old, IDENTITY, 'k3'))).applied, false);
  assert.equal(counter(d1), 1);
  // Another identity's valid credential never acts as A: the actor is the credential's rid.
  const d2 = open([[A, 'alice', 1, 'suspended'], [B, 'bob', 1, 'active']]);
  assert.equal((await store(d2).guarded('k', change(await cred(B, 1), IDENTITY, 'k'))).applied, true);
  assert.deepEqual(d2.raw.prepare('SELECT actor FROM audit').all().map((x) => x.actor), [B]);
});

// T: the schema's rules and triggers

const identities = (d1) => JSON.stringify(d1.raw.prepare('SELECT * FROM coord_identities ORDER BY rid').all());

test('T1 columns and CHECKs: ids, handles, versions and statuses in their exact formats', () => {
  const d1 = open([]);
  const columns = (t) => d1.raw.prepare(`SELECT name FROM pragma_table_info('${t}')`).all().map((c) => c.name);
  assert.deepEqual(columns('coord_identities'), ['rid', 'handle', 'tv', 'status', 'created_at', 'gen']);
  // 0002's coord_restrictions is replaced by coord_kind_restrictions (0004); its formats are tested in IR3.
  assert.deepEqual(columns('coord_restrictions'), []);
  // Exceptional state, labelled: 0004's identity rules dropped, so a new row may hold any status and version and 0002's
  // CHECKs alone are tested. With the rules in place a new identity is active at version 1 (IR5).
  d1.raw.exec('DROP TRIGGER coord_identities_insert_initial');
  const add = d1.raw.prepare('INSERT INTO coord_identities (rid, handle, tv, status, created_at) VALUES (?1, ?2, ?3, ?4, ?5)');
  let n = 0;
  const fresh = () => `h${String(n++).padStart(3, '0')}`;
  const hex = 'a'.repeat(RID_HEX);
  for (const [r, h, tv, status, at] of [[`r_${hex}`, 'abc', 1, 'active', 0], [rid(1), 'a-b_c9', TV_MAX, 'suspended', 0],
    [rid(2), 'x'.repeat(32), 1, 'revoked', 1]]) {
    add.run(r, h, tv, status, at);
  }
  for (const r of [null, `r_${hex.slice(1)}`, `r_${hex}a`, `r_${hex.toUpperCase()}`, `R_${hex}`, `x_${hex}`,
    `r_${hex.slice(1)}g`, `r_${hex.slice(1)}é`, `r-${hex}`, '']) {
    assert.throws(() => add.run(r, fresh(), 1, 'active', 0), /constraint/, String(r));
  }
  for (const h of [null, 'ab', 'x'.repeat(33), 'Abc', 'a@b.c', 'a.bc', 'a bc', 'abé', 'ab^c', 'ab]c', 'ab*c', 'ab/c']) {
    assert.throws(() => add.run(rid(`h ${h}`), h, 1, 'active', 0), /constraint/, String(h));
  }
  for (const tv of [0, -1, TV_MAX + 1, 1.5, '1.5', 'x', null]) { // STRICT stores '1' as the integer 1, so it is valid
    assert.throws(() => add.run(rid(`tv ${tv}`), fresh(), tv, 'active', 0), /constraint|cannot store/, String(tv));
  }
  for (const s of ['Active', 'deleted', '', null]) assert.throws(() => add.run(rid(`s ${s}`), fresh(), 1, s, 0), /constraint/);
  assert.throws(() => add.run(rid('at'), fresh(), 1, 'active', -1), /constraint/);
  for (const gen of [-1, 1e15, 1.5, 'x', null]) {
    assert.throws(() => d1.raw.prepare('INSERT INTO coord_identities (rid, handle, tv, status, created_at, gen) '
      + "VALUES (?1, ?2, 1, 'active', 0, ?3)").run(rid(`gen ${gen}`), fresh(), gen), /constraint|cannot store/, String(gen));
  }
});

// The columns 0002 created: an insert that names them leaves gen to its default (0004), as enrollment's does.
const COLS = 'coord_identities (rid, handle, tv, status, created_at)';
const ATTACKS = (a, b) => [ // a: revoked at tv 3 (generation 1) with a restriction; b: active at tv 2
  `DELETE FROM coord_identities WHERE rid = '${a}'`,
  `UPDATE coord_identities SET rid = '${rid('z')}' WHERE rid = '${a}'`,
  `UPDATE coord_identities SET handle = 'renamed' WHERE rid = '${a}'`,
  `UPDATE coord_identities SET status = 'active' WHERE rid = '${a}'`,
  `UPDATE coord_identities SET status = 'suspended' WHERE rid = '${a}'`,
  `UPDATE coord_identities SET tv = 2 WHERE rid = '${a}'`,
  `UPDATE coord_identities SET tv = 5 WHERE rid = '${a}'`,
  `INSERT OR REPLACE INTO ${COLS} VALUES ('${a}', 'alice', 1, 'active', 0)`,
  `REPLACE INTO ${COLS} VALUES ('${a}', 'alice', 1, 'active', 0)`,
  `INSERT OR REPLACE INTO ${COLS} VALUES ('${rid('z')}', 'bob', 1, 'active', 0)`,
  `WITH v AS (SELECT 1) INSERT OR REPLACE INTO ${COLS} SELECT '${a}', 'alice', 1, 'active', 0 FROM v`,
  `INSERT INTO ${COLS} VALUES ('${a}', 'alice', 1, 'active', 0) ON CONFLICT (rid) DO UPDATE SET status = 'active'`,
  `INSERT INTO ${COLS} VALUES ('${a}', 'alice', 9, 'revoked', 0) ON CONFLICT (rid) DO UPDATE SET tv = 1`,
  `INSERT INTO ${COLS} VALUES ('${rid('z')}', 'bob', 1, 'active', 0) ON CONFLICT (handle) DO UPDATE SET rid = excluded.rid`,
  `INSERT INTO ${COLS} VALUES ('${a}', 'other', 1, 'active', 0) ON CONFLICT DO NOTHING`,
  `INSERT OR IGNORE INTO ${COLS} VALUES ('${a}', 'alice', 1, 'active', 0)`,
  `UPDATE OR REPLACE coord_identities SET handle = 'bob' WHERE rid = '${a}'`,
  `UPDATE OR REPLACE coord_identities SET status = 'active' WHERE rid = '${a}'`,
  `UPDATE OR IGNORE coord_identities SET status = 'active' WHERE rid = '${a}'`,
  `UPDATE coord_identities SET tv = 1 WHERE rid = '${b}'`,
  `UPDATE coord_identities SET tv = tv + 2 WHERE rid = '${b}'`,
  `DELETE FROM coord_identities`,
  // 0004: no status, version or generation change without its own event, whatever else changes with it.
  `UPDATE coord_identities SET status = 'active', gen = gen + 1 WHERE rid = '${a}'`,
  `UPDATE coord_identities SET gen = 0 WHERE rid = '${a}'`,
  `UPDATE coord_identities SET tv = tv + 1 WHERE rid = '${b}'`,
  `UPDATE coord_identities SET status = 'suspended', gen = gen + 1 WHERE rid = '${b}'`,
  `UPDATE coord_identities SET status = 'revoked', gen = gen + 1 WHERE rid = '${b}'`,
  `UPDATE coord_identities SET gen = gen + 1 WHERE rid = '${b}'`,
  `UPDATE OR REPLACE coord_identities SET tv = tv + 1 WHERE rid = '${b}'`,
  `INSERT INTO ${COLS} VALUES ('${rid('y')}', 'yan', 2, 'active', 0)`,
  `INSERT INTO ${COLS} VALUES ('${rid('y')}', 'yan', 1, 'suspended', 0)`,
  `INSERT INTO coord_identities (rid, handle, tv, status, created_at, gen) VALUES ('${rid('y')}', 'yan', 1, 'active', 0, 1)`,
];

test('T2 the triggers refuse deletion, rid and handle changes, leaving revoked, tv steps other than +1, and any state change without its event', () => {
  for (const recursive of [0, 1]) {
    for (const sql of ATTACKS(A, B)) {
      const d1 = open([[A, 'alice', 3, 'revoked'], [B, 'bob', 2, 'active']], [[A, 'gazette']]);
      d1.raw.exec(`PRAGMA recursive_triggers = ${recursive}`);
      assert.equal(d1.raw.prepare('PRAGMA recursive_triggers').get().recursive_triggers, recursive);
      const before = d1.dump();
      assert.throws(() => d1.raw.exec(sql), /coord_identities: /, sql);
      assert.equal(d1.dump(), before, sql);
    }
  }
});

test('T3 changes the rules allow: transitions through their events, updates that keep the state, and a new identity', () => {
  // 0004 refuses a raw status or version change (T2, IR5): each transition goes through its own event.
  const d1 = open([[A, 'alice', 1, 'active'], [B, 'bob', 1, 'active']]);
  const raw = (sql) => d1.raw.exec(`UPDATE coord_identities ${sql} WHERE rid = '${A}'`);
  states.suspend(d1, A);
  raw("SET status = 'suspended', tv = tv");
  states.reinstate(d1, A);
  states.rotate(d1, A);
  raw('SET tv = tv');
  raw('SET created_at = 5');
  states.rotate(d1, A);
  states.revoke(d1, A);
  raw("SET status = 'revoked', gen = gen");
  assert.deepEqual({ ...d1.raw.prepare(`SELECT tv, gen, status, created_at FROM coord_identities WHERE rid = '${A}'`).get() },
    { tv: 3, gen: 3, status: 'revoked', created_at: 5 });
  d1.raw.exec(`INSERT INTO ${COLS} VALUES ('${rid('c')}', 'carol', 1, 'active', 0)`);
  assert.equal(d1.raw.prepare('SELECT count(*) AS n FROM coord_identities').get().n, 3);
});

test('T4 without the insert rule, INSERT OR REPLACE would undo a revocation: a DELETE trigger alone does not protect', () => {
  // Control for T2: SQLite's REPLACE deletes the old row without firing its DELETE trigger while recursive_triggers
  // is off (the default), so the rule that refuses a taken rid or handle is what blocks it.
  const d1 = open([[A, 'alice', 3, 'revoked'], [B, 'bob', 1, 'active']]);
  d1.raw.exec('DROP TRIGGER coord_identities_insert_fresh');
  assert.equal(d1.raw.prepare('PRAGMA recursive_triggers').get().recursive_triggers, 0);
  d1.raw.exec(`INSERT OR REPLACE INTO ${COLS} VALUES ('${A}', 'alice', 1, 'active', 0)`);
  assert.deepEqual({ ...d1.raw.prepare(`SELECT tv, status FROM coord_identities WHERE rid = '${A}'`).get() }, { tv: 1, status: 'active' });
  d1.raw.exec(`INSERT OR REPLACE INTO ${COLS} VALUES ('${rid('z')}', 'bob', 1, 'active', 0)`);
  assert.equal(d1.raw.prepare(`SELECT count(*) AS n FROM coord_identities WHERE rid = '${B}'`).get().n, 0);
});

test('T5 through the store: REPLACE is refused before sending, INSERT OR REPLACE fails the batch and rolls it back', async () => {
  const d1 = open([[A, 'alice', 3, 'revoked']]);
  assert.throws(() => stmt(`REPLACE INTO ${COLS} VALUES ('x', 'y', 1, 'active', 0)`), StoreError);
  const before = d1.dump();
  await assert.rejects(store(d1).batch([
    stmt("UPDATE counter SET n = n + 1 WHERE id = 'c'"),
    stmt(`INSERT OR REPLACE INTO ${COLS} VALUES (@rid, 'alice', 1, 'active', 0)`, { rid: A }),
  ]), (e) => e instanceof StoreError && e.code === 'store_failed' && !e.message.includes('coord_identities'));
  assert.equal(d1.dump(), before);
  assert.equal(identities(d1), JSON.stringify([{ rid: A, handle: 'alice', tv: 3, status: 'revoked', created_at: 0, gen: 1 }]));
});

// W: separation from WIRE

async function snapshot(res) {
  const text = await res.text();
  return { status: res.status, type: res.headers.get('content-type'), body: res.headers.get('content-type') === 'application/json'
    ? Object.keys(JSON.parse(text)).sort().map((k) => `${k}:${k === 'error' ? JSON.parse(text)[k] : typeof JSON.parse(text)[k]}`) : text };
}

test('W1 credential() refuses every WIRE token, key and secret, and plsr1 tokens made with WIRE material', async () => {
  const d1 = open();
  const e = env({ COORD_DB: d1 });
  const [, p] = token(A, 1).split('.');
  const wire = [installToken(), professionalToken(), professionalToken({ scopes: ['findings:submit'] }), ADMIN, INTAKE,
    SENDER, SECRET, 'turnstile-secret', RSECRET, `plsr1.${p}.${createHmac('sha256', SECRET).update(`v1r:${A}:1`).digest('base64url')}`,
    `plsi1.${b64(PID)}.${mac(`v1:${PID}`)}`];
  for (const t of wire) await refused(await credential(bearing(t), e), 401, 'unauthorized');
  assert.equal(d1.control.calls, 0);
});

test('W2 WIRE routes refuse a valid plsr1 credential as any bad token, and answer the same with the research secret set', async () => {
  const research = token(A, 1);
  const plsi1WithResearchKey = `plsi1.${b64(PID)}.${mac(`v1:${PID}`)}`;
  const routes = [
    ['POST', '/relay', { body: { kind: 'plsi_contribution', schema_version: 4 } }],
    ['POST', '/ack', { body: { ticket: PID } }],
    ['POST', '/admin/publish', { body: { what: 'catalog', body: {} } }],
    ['POST', '/admin/body', { body: { ref: PID } }],
    ['POST', '/admin/revoke', { body: { id: PID } }],
  ];
  for (const [method, path, opts] of routes) {
    const bad = await snapshot(await call(env(), method, path, { ...opts, token: 'not-a-token' }));
    assert.equal(bad.status, 401, path);
    for (const t of [research, plsi1WithResearchKey]) {
      const e = env();
      assert.deepEqual(await snapshot(await call(e, method, path, { ...opts, token: t })), bad, path);
      assert.equal(e.RELAY_KV.data.size, 0, path);
    }
  }
  // With valid WIRE credentials the answers do not depend on RESEARCH_TOKEN_SECRET or COORD_DB.
  const wire = [
    ['POST', '/relay', { body: { kind: 'plsi_contribution', schema_version: 4 }, token: installToken() }],
    ['POST', '/relay', { body: { kind: 'nope' }, token: installToken() }],
    ['POST', '/ack', { body: { ticket: PID }, token: installToken() }],
    ['POST', '/admin/publish', { body: { what: 'catalog', body: {} }, token: ADMIN }], ['GET', '/public/catalog'],
    ['POST', '/admin/body', { body: { ref: PID }, token: INTAKE }], ['GET', '/coord/info'], ['GET', '/coord/whoami'],
  ];
  for (const [method, path, opts] of wire) {
    const without = await snapshot(await call(fakeEnv(), method, path, opts));
    const d1 = open();
    const withSecret = await snapshot(await call(env({ COORD_DB: d1 }), method, path, opts));
    if (path.startsWith('/coord')) assert.equal(without.status, 503);
    else assert.deepEqual(withSecret, without, path);
    if (path === '/coord/whoami') assert.equal(withSecret.status, 404); // no identity route exists
  }
});
