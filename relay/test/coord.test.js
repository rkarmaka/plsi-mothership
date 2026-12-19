// The /coord/* routes (public/_worker.js/coord.js) through worker.fetch, the migrations, and the new modules' sources.
// COORD_DB is the node:sqlite fake (d1.js): node:sqlite evidence only, with no workerd run and no deployed D1.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { ADMIN, INTAKE, PID, call, fakeEnv, installToken, professionalToken } from './fake.js';
import { MIGRATIONS, fakeD1, migrations } from './d1.js';
import { COORD_VERSION, SCHEMA_EXACT, SCHEMA_VERSION, schemaConsistent } from '../public/_worker.js/coord.js';

async function expectJson(res, status, body) {
  assert.equal(res.status, status);
  assert.equal(res.headers.get('content-type'), 'application/json');
  assert.equal(res.headers.get('cache-control'), 'no-store');
  assert.deepEqual(await res.json(), body);
}
const refusal = (error) => ({ ok: false, error });
const OTHER_METHODS = ['POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS'];
const UNKNOWN = ['/coord/x', '/coord/info/extra', '/coord/a/b/c', '/coord/admin/bootstrap', '/coord/whoami'];
const versions = (d1, list) => {
  d1.raw.exec('DELETE FROM coord_schema');
  for (const v of list) d1.raw.prepare('INSERT INTO coord_schema (version) VALUES (?1)').run(v);
};

const notAllowed = async (env) => {
  for (const method of OTHER_METHODS) {
    await expectJson(await call(env, method, '/coord/info'), 405, refusal('method_not_allowed'));
  }
};

test('C1 without COORD_DB every coordination path is 503 coord_not_configured; other methods on /coord/info 405', async () => {
  const env = fakeEnv();
  await expectJson(await call(env, 'GET', '/coord/info'), 503, refusal('coord_not_configured'));
  for (const path of UNKNOWN) {
    for (const method of ['GET', ...OTHER_METHODS]) {
      await expectJson(await call(env, method, path), 503, refusal('coord_not_configured'));
    }
  }
  await notAllowed(env);
});

test('C2 GET /coord/info on a migrated store: 200 with ok, coord_version and schema_version only', async () => {
  assert.equal(COORD_VERSION, 1);
  assert.equal(SCHEMA_VERSION, 12);
  const env = fakeEnv({ COORD_DB: fakeD1() });
  for (const path of ['/coord/info', '/coord/info/']) {
    await expectJson(await call(env, 'GET', path), 200, { ok: true, coord_version: 1, schema_version: 12 });
  }
  await notAllowed(env);
});

test('C3 /coord/info reads no credential and needs no KV: every Authorization header gets the same answer', async () => {
  const env = fakeEnv({ COORD_DB: fakeD1() });
  for (const token of [installToken(), professionalToken(), ADMIN, INTAKE, 'not-a-token']) {
    await expectJson(await call(env, 'GET', '/coord/info', { token }), 200, { ok: true, coord_version: 1, schema_version: 12 });
  }
  assert.equal(env.RELAY_KV.data.size, 0);
  const noKv = fakeEnv({ RELAY_KV: undefined, COORD_DB: fakeD1() });
  await expectJson(await call(noKv, 'GET', '/coord/info'), 200, { ok: true, coord_version: 1, schema_version: 12 });
});

test('C4 an empty, incomplete, newer or otherwise inconsistent version history is 503 coord_schema_mismatch', async () => {
  const d1 = fakeD1();
  const env = fakeEnv({ COORD_DB: d1 });
  for (const list of [[], [1], [2], [1, 2], [1, 2, 3], [1, 2, 3, 4], [1, 2, 3, 4, 5], [1, 2, 3, 4, 5, 6],
    [1, 2, 3, 4, 5, 6, 7], [1, 2, 3, 4, 5, 6, 7, 8], [1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
    [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11], [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13],
    [2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12], [1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12], [12]]) {
    versions(d1, list);
    await expectJson(await call(env, 'GET', '/coord/info'), 503, refusal('coord_schema_mismatch'));
  }
  versions(d1, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
  assert.equal((await call(env, 'GET', '/coord/info')).status, 200);
});

test('C5 schemaConsistent needs exactly 1..expected, not only the highest version', () => {
  assert.ok(schemaConsistent([1], 1));
  assert.ok(schemaConsistent([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12])); // SCHEMA_VERSION
  assert.equal(schemaConsistent([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]), false); // 0012 not applied
  assert.ok(schemaConsistent([1, 2, 3], 3));
  for (const [list, expected] of [[[], 1], [[2], 1], [[1, 2], 1], [[1, 1], 1], [['1'], 1], [[1.0001], 1], [[null], 1],
    [[1, 3], 3], [[2, 3], 3], [[1, 2], 3], [[1, 2, 3, 4], 3], [[3], 3], [[1, 3, 3], 3], [[0, 1, 2], 3]]) {
    assert.equal(schemaConsistent(list, expected), false, JSON.stringify([list, expected]));
  }
});

test('C6 a missing table, an unavailable store or an unreadable result: 503 coord_unavailable, no store text', async () => {
  const unreadable = { prepare: () => ({ bind: () => ({ all: async () => ({ results: 'rows' }) }) }) };
  const down = fakeD1();
  down.control.down = true;
  for (const db of [fakeD1({ migrate: false }), down, unreadable, {}]) {
    const res = await call(fakeEnv({ COORD_DB: db }), 'GET', '/coord/info');
    const text = await res.clone().text();
    await expectJson(res, 503, refusal('coord_unavailable'));
    assert.doesNotMatch(text, /D1_ERROR|no such table|coord_schema\b/);
  }
});

test('C7 a request never migrates: an unmigrated store stays without tables', async () => {
  const d1 = fakeD1({ migrate: false });
  const env = fakeEnv({ COORD_DB: d1 });
  for (const path of ['/coord/info', ...UNKNOWN]) await call(env, 'GET', path);
  assert.equal(d1.raw.prepare("SELECT count(*) AS n FROM sqlite_master").get().n, 0);
  const source = readFileSync(new URL('../public/_worker.js/coord.js', import.meta.url), 'utf8');
  assert.deepEqual([...source.matchAll(/stmt\('([^']*)'/g)].map((m) => m[1]),
    ['SELECT version FROM coord_schema ORDER BY version']);
});

test('C8 any other /coord/* path is a JSON 404 for every method once configured, and reads nothing', async () => {
  const d1 = fakeD1();
  const env = fakeEnv({ COORD_DB: d1 });
  for (const path of UNKNOWN) {
    for (const method of ['GET', 'HEAD', ...OTHER_METHODS]) {
      const res = await call(env, method, path);
      assert.equal(res.status, 404, `${method} ${path}`);
      assert.equal(res.headers.get('content-type'), 'application/json');
      if (method !== 'HEAD') assert.deepEqual(await res.json(), refusal('not_found'));
    }
  }
  assert.equal(d1.control.calls, 0);
});

// The WIRE routes and the static fallback, the same with or without COORD_DB. Random ids (codes, tickets, tokens) are
// compared by key and type only.
const WIRE = [
  ['GET', '/'], ['GET', '/join'], ['GET', '/pro'], ['GET', '/gazette'], ['GET', '/relay.css'], ['GET', '/nothing-here'],
  ['GET', '/coord'], ['GET', '/coord/'], ['GET', '/COORD/info'], ['GET', '/coordination/info'], ['POST', '/coord'],
  ['POST', '/join/issue', { body: { turnstileToken: 'join' } }], ['POST', '/join/issue', { body: { turnstileToken: 'bad' } }],
  ['GET', '/join/issue'], ['POST', '/enroll', { body: { code: 'x' } }],
  ['POST', '/pro/claim', { body: { turnstileToken: 'bad', invite: 'x' } }],
  ['POST', '/relay', { body: { kind: 'plsi_contribution', schema_version: 4 }, token: installToken() }],
  ['POST', '/relay', { body: { kind: 'nope' }, token: installToken() }], ['POST', '/relay', { body: {} }], ['GET', '/relay'],
  ['POST', '/ack', { body: { ticket: PID }, token: installToken() }], ['GET', '/public/catalog'],
  ['POST', '/admin/publish', { body: { what: 'catalog', body: {} }, token: ADMIN }], ['GET', '/public/catalog'],
  ['POST', '/admin/invite', { body: { role: 'researcher', scopes: ['releases:read'], days: 1 }, token: ADMIN }],
  ['POST', '/admin/revoke', { body: { id: PID }, token: ADMIN }],
  ['POST', '/admin/body', { body: { ref: PID }, token: INTAKE }],
  ['POST', '/admin/nope', { body: {}, token: ADMIN }], ['GET', '/admin/x'],
];
async function snapshot(res) {
  const headers = [...res.headers].sort();
  const text = await res.text();
  if (res.headers.get('content-type') !== 'application/json') return { status: res.status, headers, text };
  const body = JSON.parse(text);
  return { status: res.status, headers, ok: body.ok, error: body.error,
    shape: Object.keys(body).sort().map((k) => `${k}:${typeof body[k]}`) };
}

test('C9 WIRE routes and the static fallback answer the same with and without COORD_DB, never touching it', async () => {
  for (const base of [{}, { RELAY_KV: undefined }, { ENROLLMENT_OPEN: undefined }]) {
    const d1 = fakeD1();
    const without = fakeEnv(base);
    const withDb = fakeEnv({ ...base, COORD_DB: d1 });
    for (const [method, path, opts] of WIRE) {
      const a = await snapshot(await call(without, method, path, opts));
      const b = await snapshot(await call(withDb, method, path, opts));
      assert.deepEqual(b, a, `${method} ${path}`);
    }
    assert.equal(d1.control.calls, 0);
  }
});

test('C10 migrations: 0001 onwards with no gap, the last is SCHEMA_VERSION, and applying them records exactly 1..N', () => {
  const files = migrations();
  assert.deepEqual(files.map((f) => Number(f.slice(0, 4))), Array.from({ length: files.length }, (_, i) => i + 1));
  assert.equal(files.length, SCHEMA_VERSION);
  for (const [i, f] of files.entries()) {
    assert.match(f, /^\d{4}_[a-z0-9_]+\.sql$/);
    const text = readFileSync(new URL(f, MIGRATIONS), 'utf8');
    assert.match(text.trimEnd(), new RegExp(`INSERT INTO coord_schema \\(version\\) VALUES \\(${i + 1}\\);$`));
    assert.doesNotMatch(text, /\r|^﻿/);
  }
  const d1 = fakeD1();
  assert.deepEqual(d1.raw.prepare('SELECT version FROM coord_schema ORDER BY version').all().map((r) => r.version),
    Array.from({ length: SCHEMA_VERSION }, (_, i) => i + 1));
  const tables = d1.raw.prepare(`SELECT name, strict FROM pragma_table_list
    WHERE schema = 'main' AND type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`).all();
  assert.deepEqual(tables.map((t) => [t.name, t.strict]),
    [['coord_actions', 1], ['coord_artifact_rechecks', 1], ['coord_artifact_sources', 1],
      ['coord_artifact_verifications', 1], ['coord_code_voids', 1],
      ['coord_codes', 1], ['coord_consents', 1], ['coord_decision_artifacts', 1],
      ['coord_decision_evidence', 1], ['coord_decisions', 1], ['coord_effect_attempts', 1],
      ['coord_effect_observations', 1], ['coord_effect_producers', 1], ['coord_effects', 1], ['coord_events', 1],
      ['coord_executor_types', 1], ['coord_executors', 1], ['coord_identities', 1],
      ['coord_kind_init', 1], ['coord_kind_restrictions', 1], ['coord_kinds', 1], ['coord_member_offers', 1],
      ['coord_memberships', 1], ['coord_project_roles', 1], ['coord_projection_generations', 1],
      ['coord_projects', 1], ['coord_publication_evidence', 1], ['coord_publications', 1], ['coord_review_artifacts', 1],
      ['coord_reviews', 1], ['coord_roles', 1],
      ['coord_schema', 1], ['coord_subjects', 1], ['coord_suspensions', 1], ['coord_version_content', 1],
      ['coord_version_contributors', 1], ['coord_versions', 1]]);
  const insert = d1.raw.prepare('INSERT INTO coord_schema (version) VALUES (?1)');
  for (const bad of [0, -1, 'x', 1.5, 1]) assert.throws(() => insert.run(bad)); // 1: already recorded
});

test('C11 sources: no node: import in the worker, no token or admin code in the new modules, no logging, no SQL served', () => {
  const dir = new URL('../public/_worker.js/', import.meta.url);
  const source = (f) => readFileSync(new URL(f, dir), 'utf8');
  for (const f of readdirSync(dir)) assert.doesNotMatch(source(f), /from\s+['"]node:|import\(\s*['"]node:/, f);
  for (const f of ['coord.js', 'coord-store.js']) {
    const imports = [...source(f).matchAll(/from\s+['"]\.\/([\w.-]+)['"]/g)].map((m) => m[1]);
    assert.ok(imports.every((m) => ['http.js', 'sign.js', 'coord-store.js'].includes(m)), f);
    assert.doesNotMatch(source(f), /console\.|\bfetch\(|RELAY_KV|headers\.get|bearer/, f);
  }
  // research-auth.js reads the bearer header, but shares no token code, KV revocation or admin key check with WIRE.
  const auth = source('research-auth.js');
  const authImports = [...auth.matchAll(/from\s+['"]\.\/([\w.-]+)['"]/g)].map((m) => m[1]);
  assert.deepEqual(authImports.sort(), ['coord-authority.js', 'coord-keys.js', 'coord-store.js', 'coord.js', 'http.js', 'sign.js']);
  assert.doesNotMatch(auth, /console\.|\bfetch\(|RELAY_KV|[`'"]revoked:|\bhmac\(|unb64url/);
  // On no route yet. Only these COORD modules name the research credential: coord-keys.js checks its secret,
  // coord-op.js imports the actor check, the 008C.2, 008C.3, 008D.2, 008D.3, 008E.1a, 008E.1b, 008E.2 and 008E.3
  // credential operations import the actor check or the minter (and rotation recovery the accessor credentialOf, test RO16). None of them is reachable
  // from index.js, and only research-auth.js and coord-keys.js name the secret or the token format. coord-voids.js
  // (008D.1), coord-authority.js, the operator's coord-suspend.js (008D.2), which never touches a research credential,
  // the shared strict-field check coord-fields.js (008D.3), the static domain registry coord-domains.js (008E.1a),
  // the scientific content module coord-content.js (008E.2) and the scientific eligibility conditions
  // coord-eligibility.js (008E.3) are off every route too. 008F.2's steward controls and reads use the actor check too,
  // and so do 008F.3's source scopes and verification requests; its executor module coord-snapshots.js does not. 008F.4's
  // publication requests and withdrawals and the projection refresh use it (and consent withdrawal its withdrawal
  // check); its executor modules (rechecks, shares, the relay-side projection) do not. 009B's read of ineligible
  // publications uses it too.
  const operations = ['coord-bootstrap.js', 'coord-issue.js', 'coord-enroll.js', 'coord-roles.js', 'coord-restrict.js',
    'coord-revoke.js', 'coord-rotate.js', 'coord-projects.js', 'coord-membership.js', 'coord-project-roles.js',
    'coord-subjects.js', 'coord-reviews.js', 'coord-consent.js', 'coord-decisions.js', 'coord-executors.js',
    'coord-effect-controls.js', 'coord-effect-reads.js', 'coord-sources.js', 'coord-artifacts.js',
    'coord-publications.js', 'coord-generations.js', 'coord-publication-reads.js'];
  const users = ['research-auth.js', 'coord-keys.js', 'coord-op.js', ...operations];
  for (const f of readdirSync(dir).filter((x) => !users.includes(x))) {
    assert.doesNotMatch(source(f), /research-auth|RESEARCH_TOKEN_SECRET|plsr1/, f);
  }
  assert.doesNotMatch(source('coord-keys.js'), /research-auth|plsr1/);
  for (const f of ['coord-op.js', ...operations]) assert.doesNotMatch(source(f), /RESEARCH_TOKEN_SECRET|plsr1/, f);
  const reached = new Set();
  for (const todo = ['index.js']; todo.length;) {
    const f = todo.pop();
    if (reached.has(f)) continue;
    reached.add(f);
    for (const m of source(f).matchAll(/\bfrom\s+['"]\.\/([\w.-]+\.js)['"]/g)) todo.push(m[1]);
  }
  assert.ok(reached.has('coord.js') && reached.has('coord-store.js')); // the walk follows the real graph
  for (const f of [...users, 'coord-voids.js', 'coord-authority.js', 'coord-suspend.js', 'coord-fields.js',
    'coord-domains.js', 'coord-content.js', 'coord-eligibility.js', 'executor-auth.js', 'coord-effects.js',
    'coord-execution.js', 'coord-snapshots.js', 'coord-rechecks.js', 'coord-shares.js', 'coord-projection.js']) {
    assert.ok(!reached.has(f), f);
  }
  // The operator's secret (008D.1) is named only where it is checked and by the one module whose operations present it
  // (008D.2), which no route reaches.
  for (const f of readdirSync(dir)) {
    assert.equal(/COORD_OPERATOR_SECRET/.test(source(f)), ['coord-keys.js', 'coord-suspend.js'].includes(f), f);
  }
  const walk = (url) => readdirSync(url).flatMap((f) => {
    const child = new URL(f, url);
    return statSync(child).isDirectory() ? walk(new URL(`${f}/`, url)) : [f];
  });
  assert.deepEqual(walk(new URL('../public/', import.meta.url)).filter((f) => f.endsWith('.sql')), []);
});

test('C12 SCHEMA_EXACT, the check a protected change makes in its transaction, agrees with schemaConsistent', () => {
  const d1 = fakeD1();
  for (const list of [[], [1], [2], [3], [1, 2], [1, 2, 3], [1, 2, 3, 4], [1, 2, 3, 4, 5], [1, 2, 3, 4, 5, 6],
    [1, 2, 3, 4, 5, 6, 7], [1, 2, 3, 4, 5, 6, 7, 8], [1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
    [2, 3], [1, 3], [5], [6], [7], [8],
    [1, 2, 4], [2, 3, 4], [1, 2, 3, 5], [2, 3, 4, 5], [1, 2, 3, 4, 6], [2, 3, 4, 5, 6], [1, 2, 3, 4, 5, 7],
    [2, 3, 4, 5, 6, 7], [1, 2, 3, 4, 5, 6, 8], [2, 3, 4, 5, 6, 7, 8], [1, 2, 3, 4, 5, 6, 7, 9], [2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12], [1, 2, 3, 4, 5, 6, 7, 8, 9, 11], [2, 3, 4, 5, 6, 7, 8, 9, 10],
    [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13], [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 13], [2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12], [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]]) {
    versions(d1, list);
    const exact = d1.raw.prepare(`SELECT ${SCHEMA_EXACT} AS ok`).get().ok;
    assert.equal(exact === 1, schemaConsistent(list), JSON.stringify(list));
    assert.equal(exact === 1, JSON.stringify(list) === JSON.stringify([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]),
      JSON.stringify(list));
  }
});
