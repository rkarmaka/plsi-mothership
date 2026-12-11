// The coordination store (public/_worker.js/coord-store.js) over the node:sqlite D1 fake (d1.js). S: the statement
// builder. B: batches. G: the guarded change, with a non-idempotent counter so a repeated effect cannot hide. All of
// it is node:sqlite evidence, run one call at a time: it says nothing about deployed D1 or concurrent batches.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { CommittedViolation, StoreError, stmt, store } from '../public/_worker.js/coord-store.js';
import { fakeD1 } from './d1.js';

const SCHEMA = `
  CREATE TABLE ledger (key TEXT PRIMARY KEY, attempt TEXT NOT NULL UNIQUE) STRICT;
  CREATE TABLE counter (id TEXT PRIMARY KEY, n INTEGER NOT NULL) STRICT;
  CREATE TABLE audit (seq INTEGER PRIMARY KEY, key TEXT NOT NULL, attempt TEXT NOT NULL, action TEXT NOT NULL) STRICT;
  CREATE TABLE allowed (actor TEXT PRIMARY KEY) STRICT;
  CREATE TABLE codes (id TEXT PRIMARY KEY, used INTEGER NOT NULL) STRICT;
  CREATE TABLE capped (id TEXT PRIMARY KEY, v INTEGER NOT NULL CHECK (v <= 1)) STRICT;
  CREATE TABLE parent (id TEXT PRIMARY KEY) STRICT;
  CREATE TABLE child (id TEXT PRIMARY KEY, parent TEXT NOT NULL REFERENCES parent (id)) STRICT;
  INSERT INTO counter VALUES ('c', 0);
  INSERT INTO allowed VALUES ('alice');
  INSERT INTO codes VALUES ('k1', 0);
  INSERT INTO capped VALUES ('x', 1);
  INSERT INTO parent VALUES ('p1');`;
const open = () => {
  const d1 = fakeD1({ schema: SCHEMA });
  return { d1, db: store(d1) };
};
const counter = (d1) => d1.raw.prepare("SELECT n FROM counter WHERE id = 'c'").get().n;
const audits = (d1) => d1.raw.prepare('SELECT key, attempt FROM audit ORDER BY seq').all().map((r) => ({ ...r }));
const refused = (f) => assert.throws(f, (e) => e instanceof StoreError && e.code === 'bad_statement');
const rejects = (p, Class, code) => assert.rejects(p, (e) => e instanceof Class && e.code === code);

// A synthetic protected change: the guard records (key, attempt) only for an allowed actor and adds nothing on a
// replayed key; the effects act only where this attempt's row exists: a counter increment and an audit row.
const MINE = 'EXISTS (SELECT 1 FROM ledger WHERE key = @key AND attempt = @attempt)';
const GUARD = `INSERT INTO ledger (key, attempt) SELECT @key, @attempt
  WHERE EXISTS (SELECT 1 FROM allowed WHERE actor = @actor) ON CONFLICT DO NOTHING`;
const operation = (key, actor, extra = []) => (attempt) => [
  stmt(GUARD, { key, attempt, actor }),
  stmt(`UPDATE counter SET n = n + 1 WHERE id = 'c' AND ${MINE}`, { key, attempt }),
  stmt(`INSERT INTO audit (key, attempt, action) SELECT @key, @attempt, 'bump' WHERE ${MINE}`, { key, attempt }),
  ...extra.map((sql) => stmt(sql, { key, attempt })),
];

// S: the statement builder

test('S1 @name becomes ?N, a repeated name reuses its index, quoted text is left alone, the result is frozen', async () => {
  const s = stmt(`  select @b AS b, @a AS a, @b AS again, '@a: it''s $1 -- /*' AS lit, "x:y" WHERE id = @a`, { a: 'c', b: 2 });
  assert.equal(s.sql, `  select ?1 AS b, ?2 AS a, ?1 AS again, '@a: it''s $1 -- /*' AS lit, "x:y" WHERE id = ?2`);
  assert.deepEqual(s.params, [2, 'c']);
  assert.ok(Object.isFrozen(s) && Object.isFrozen(s.params));
  for (const sql of ['SELECT 1 AS one', 'INSERT INTO parent (id) VALUES (@a)', 'UPDATE counter SET n = @a',
    'DELETE FROM parent WHERE id = @a', 'WITH t AS (SELECT @a AS v) SELECT v FROM t', '\n\tWith t AS (SELECT 1) SELECT 1']) {
    stmt(sql, sql.includes('@a') ? { a: 1 } : {});
  }
  const { db } = open();
  assert.deepEqual(await db.all(stmt('SELECT @v AS a, @v AS b, @w AS c', { v: 'x', w: 3 })), [{ a: 'x', b: 'x', c: 3 }]);
});

test('S2 stmt refuses transaction control, schema changes and every other kind of statement', () => {
  for (const sql of ['BEGIN', 'BEGIN IMMEDIATE', 'COMMIT', 'END', 'ROLLBACK', 'SAVEPOINT s', 'RELEASE s',
    'PRAGMA foreign_keys = OFF', 'ATTACH DATABASE @f AS x', 'DETACH x', 'CREATE TABLE t (a)', 'DROP TABLE counter',
    'ALTER TABLE counter ADD b', 'VACUUM', 'REINDEX', 'ANALYZE', 'REPLACE INTO counter VALUES (1, 2)',
    'EXPLAIN SELECT 1', 'begin', '', '   ', '(SELECT 1)', '1', '-- note\nSELECT 1', '/* note */ SELECT 1']) {
    refused(() => stmt(sql, sql.includes('@f') ? { f: 'x' } : {}));
  }
});

test('S3 stmt refuses a second statement, and ; or ? anywhere, quoted or not', () => {
  for (const sql of ['SELECT 1; SELECT 2', 'SELECT 1;', 'SELECT 1; DROP TABLE counter', "SELECT ';'", 'SELECT ?',
    'SELECT ?1', "SELECT '?'"]) {
    refused(() => stmt(sql));
  }
});

test('S4 stmt refuses other parameter forms, comments, other quoting and an unclosed quote', () => {
  for (const sql of ['SELECT :x', 'SELECT $x', 'SELECT @', 'SELECT @1', 'SELECT @ x', 'SELECT 1 -- note',
    'SELECT 1 /* note */', 'SELECT `n` FROM counter', 'SELECT [n] FROM counter', "SELECT 'open", 'SELECT "open',
    "SELECT 'a''"]) {
    refused(() => stmt(sql));
  }
});

test('S5 stmt refuses a missing or unused value, and never binds one as NULL', () => {
  refused(() => stmt('SELECT @a, @b', { a: 1 }));
  refused(() => stmt('SELECT @a'));
  refused(() => stmt('SELECT @a', { a: 1, b: 2 }));
  refused(() => stmt('SELECT 1', { a: 1 }));
  refused(() => stmt('SELECT @a', { a: undefined }));
  refused(() => stmt('SELECT @toString', {}));
  refused(() => stmt('SELECT @a', Object.create({ a: 1 })));
  for (const values of [null, [], new Map([['a', 1]]), 'a', 1, new (class { a = 1; })()]) {
    refused(() => stmt('SELECT @a', values));
  }
  refused(() => stmt(42));
  assert.deepEqual(stmt('SELECT @a', Object.assign(Object.create(null), { a: null })).params, [null]);
});

test('S6 stmt accepts null, well-formed strings and finite numbers (safe when whole), refusing other values', async () => {
  const good = [null, '', 'é😀', 0, -0, 1.5, -2.25, Number.MAX_SAFE_INTEGER, -Number.MAX_SAFE_INTEGER, 1e-300];
  for (const v of good) assert.deepEqual(stmt('SELECT @v', { v }).params, [v]);
  for (const v of [undefined, true, false, 10n, {}, [], new Date(0), new Uint8Array(1), () => 1, Symbol('s'), NaN,
    Infinity, -Infinity, 2 ** 53, -(2 ** 53), 1e300, 'a\uD800b', '\uDC00']) {
    refused(() => stmt('SELECT @v', { v }));
  }
  refused(() => stmt("SELECT '\uD800'"));
  const { db } = open();
  for (const v of ['', 'é😀', Number.MAX_SAFE_INTEGER, 1.5]) {
    assert.deepEqual(await db.all(stmt('SELECT @v AS v', { v })), [{ v }]);
  }
});

test('S7 limits: 100 distinct names and 100,000 bytes of SQL as sent', () => {
  const names = (n) => Array.from({ length: n }, (_, i) => `n${i}`);
  const of = (list) => Object.fromEntries(list.map((k) => [k, 1]));
  stmt(`SELECT ${names(100).map((k) => `@${k}`).join(', ')}`, of(names(100)));
  refused(() => stmt(`SELECT ${names(101).map((k) => `@${k}`).join(', ')}`, of(names(101))));
  assert.equal(stmt(`SELECT ${Array(300).fill('@a').join(', ')}`, { a: 1 }).params.length, 1);
  const padded = (bytes, head = 'SELECT ') => `${head}'${'x'.repeat(bytes - head.length - 2)}'`;
  assert.equal(stmt(padded(100_000)).sql.length, 100_000);
  refused(() => stmt(padded(100_001)));
  refused(() => stmt(`SELECT '${'é'.repeat(50_000)}'`)); // 50,009 characters, 100,009 bytes
  // Ten names: '@j' (2 bytes) is sent as '?10' (3 bytes), so the limit applies to the translated text.
  const ten = 'SELECT @a,@b,@c,@d,@e,@f,@g,@h,@i,@j, ';
  const values = of('abcdefghij'.split(''));
  assert.equal(stmt(padded(99_999, ten), values).sql.length, 100_000);
  refused(() => stmt(padded(100_000, ten), values));
});

test('S8 a refusal or failure has one fixed message and never the SQL, a name, a value or the store text', async () => {
  const errors = [];
  const keep = (f) => { try { f(); } catch (e) { errors.push(e); } };
  keep(() => stmt("SELECT @secret_name, 'SECRET-SQL'", { secret_name: 'SECRET-VALUE', other: 'SECRET-VALUE' }));
  keep(() => stmt("SELECT 'SECRET-SQL'; DROP TABLE secret_name"));
  keep(() => stmt('SELECT @secret_name', { secret_name: 'SECRET-VALUE\uD800' }));
  const { d1, db } = open();
  d1.control.down = true;
  await db.all(stmt("SELECT 'SECRET-SQL' AS v")).catch((e) => errors.push(e));
  assert.equal(errors.length, 4);
  for (const e of errors) {
    assert.ok(e instanceof StoreError);
    const fixed = { bad_statement: 'statement refused before reaching the store',
      store_failed: 'the store call failed; the outcome is unknown' };
    assert.equal(e.message, fixed[e.code]);
    assert.equal(e.cause, undefined);
    assert.doesNotMatch(`${e.stack}${JSON.stringify(e)}`, /SECRET|secret_name|D1_ERROR|unavailable/);
  }
});

// B: batches

test('B1 the store takes only statements built by stmt(), refusing anything else before any database call', async () => {
  const { d1, db } = open();
  const real = stmt('SELECT 1 AS one');
  const forged = [{ sql: 'SELECT 1', params: [] }, Object.freeze({ ...real }),
    Object.freeze({ sql: real.sql, params: real.params })];
  const calls = d1.control.calls;
  for (const s of forged) {
    await rejects(db.all(s), StoreError, 'bad_statement');
    await rejects(db.batch([real, s]), StoreError, 'bad_statement');
    await rejects(db.guarded('k', () => [s]), StoreError, 'bad_statement');
  }
  for (const list of [[], 'SELECT 1', undefined, [real, null]]) await rejects(db.batch(list), StoreError, 'bad_statement');
  assert.equal(d1.control.calls, calls);
  assert.deepEqual(await db.all(real), [{ one: 1 }]);
});

test('B2 all() returns rows; batch() returns rows and changes for each statement, in order', async () => {
  const { db } = open();
  const out = await db.batch([
    stmt('INSERT INTO parent (id) VALUES (@id)', { id: 'p2' }),
    stmt("UPDATE counter SET n = n + 5 WHERE id = 'c'"),
    stmt("SELECT n FROM counter WHERE id = 'c'"),
    stmt('INSERT INTO child (id, parent) VALUES (@id, @p) RETURNING id, parent', { id: 'k', p: 'p2' }),
    stmt("DELETE FROM parent WHERE id = 'nobody'"),
  ]);
  assert.deepEqual(out, [{ rows: [], changes: 1 }, { rows: [], changes: 1 }, { rows: [{ n: 5 }], changes: 0 },
    { rows: [{ id: 'k', parent: 'p2' }], changes: 1 }, { rows: [], changes: 0 }]);
  assert.deepEqual(await db.all(stmt('SELECT id FROM parent ORDER BY id')), [{ id: 'p1' }, { id: 'p2' }]);
});

test('B3 a failing statement rolls back every earlier statement of its batch (constraint and foreign key)', async () => {
  const { d1, db } = open();
  const before = d1.dump();
  const write = [stmt("UPDATE counter SET n = n + 1 WHERE id = 'c'"), stmt("INSERT INTO parent (id) VALUES ('p9')")];
  const failing = [stmt("UPDATE capped SET v = v + 1 WHERE id = 'x'"), // CHECK
    stmt("INSERT INTO child (id, parent) VALUES ('k', 'missing')")]; // foreign key
  for (const bad of failing) {
    for (const list of [[...write, bad], [write[0], bad, write[1]], [bad, ...write]]) {
      await assert.rejects(db.batch(list), (e) => e instanceof StoreError && e.code === 'store_failed'
        && !(e instanceof CommittedViolation));
      assert.equal(d1.dump(), before);
    }
  }
});

test('B4 an unavailable store is store_failed and changes nothing', async () => {
  const { d1, db } = open();
  const before = d1.dump();
  d1.control.down = true;
  await rejects(db.all(stmt('SELECT 1 AS one')), StoreError, 'store_failed');
  await rejects(db.batch([stmt("UPDATE counter SET n = 1 WHERE id = 'c'")]), StoreError, 'store_failed');
  await rejects(db.guarded('op1', operation('op1', 'alice')), StoreError, 'store_failed');
  await rejects(store(undefined).all(stmt('SELECT 1 AS one')), StoreError, 'store_failed');
  assert.equal(d1.dump(), before);
});

test('B5 a success with an unreadable result is a CommittedViolation (bad_result), never store_failed', async () => {
  const binding = (allResult, batchResult) => ({
    prepare: () => ({ bind: () => ({ all: async () => allResult }) }),
    batch: async () => batchResult,
  });
  const one = stmt('SELECT 1 AS one');
  for (const r of [undefined, {}, { results: null, meta: { changes: 0 } }, { results: [], meta: {} }]) {
    await rejects(store(binding(r)).all(one), CommittedViolation, 'bad_result');
  }
  const ok = { results: [], meta: { changes: 0 } };
  for (const r of [undefined, {}, [], [ok, ok], [{ results: [], meta: { changes: -1 } }],
    [{ results: [], meta: { changes: 1.5 } }], [{ results: [], meta: { changes: '1' } }], [{ meta: { changes: 0 } }]]) {
    await assert.rejects(store(binding(ok, r)).batch([one]), (e) => e instanceof CommittedViolation
      && e.code === 'bad_result' && !(e instanceof StoreError));
  }
});

test('B6 the fake is stricter than node:sqlite: one statement, exact bindings, no transaction control', async () => {
  const { d1 } = open();
  const run = (sql, ...v) => d1.prepare(sql).bind(...v).all();
  await assert.rejects(run('SELECT 1; SELECT 2'), /one statement/);
  await assert.rejects(run('SELECT ?1, ?2', 'x'), /wrong number/);
  await assert.rejects(run('SELECT ?1', 'x', 'y'), /wrong number/);
  for (const sql of ['BEGIN', 'COMMIT', 'END', 'ROLLBACK', 'SAVEPOINT s', 'RELEASE s']) {
    await assert.rejects(run(sql), /transaction/);
  }
  assert.equal(d1.raw.prepare('PRAGMA foreign_keys').get().foreign_keys, 1);
  d1.raw.prepare("UPDATE counter SET n = n + 1 WHERE id = 'c'").run();
  assert.equal(d1.raw.prepare("SELECT n FROM counter").run().changes, 1); // node:sqlite's stale count for a SELECT
  assert.deepEqual((await run("SELECT n FROM counter")).meta, { changes: 0 }); // the fake's
  assert.throws(() => d1.raw.prepare('UPDATE counter SET n = ?1').run(3.5), /cannot store REAL value in INTEGER/);
  d1.raw.prepare('UPDATE counter SET n = ?1').run(3); // node:sqlite binds 3 as REAL; STRICT stores INTEGER
  assert.equal(d1.raw.prepare('SELECT typeof(n) AS t FROM counter').get().t, 'integer');
});

// G: the guarded change (D-SA-1 as corrected)

test('G1 a new operation applies its guard and every effect exactly once, with a fresh attempt', async () => {
  const { d1, db } = open();
  const { applied, results } = await db.guarded('op1', operation('op1', 'alice'));
  assert.equal(applied, true);
  assert.deepEqual(results.map((r) => r.changes), [1, 1, 1]);
  assert.equal(counter(d1), 1);
  const [row] = d1.raw.prepare('SELECT key, attempt FROM ledger').all();
  assert.equal(row.key, 'op1');
  assert.match(row.attempt, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  assert.deepEqual(audits(d1), [{ key: 'op1', attempt: row.attempt }]);
});

test('G2 repeating a logical operation applies no further effect', async () => {
  const { d1, db } = open();
  await db.guarded('op1', operation('op1', 'alice'));
  const after = d1.dump();
  for (let i = 0; i < 3; i += 1) {
    const { applied, results } = await db.guarded('op1', operation('op1', 'alice'));
    assert.equal(applied, false);
    assert.deepEqual(results.map((r) => r.changes), [0, 0, 0]);
  }
  assert.equal(d1.dump(), after);
  assert.equal(counter(d1), 1);
});

test('G3 a fresh operation that fails its checks leaves all state unchanged', async () => {
  const { d1, db } = open();
  const before = d1.dump();
  assert.equal((await db.guarded('op2', operation('op2', 'mallory'))).applied, false);
  assert.equal(d1.dump(), before);
});

test('G4 an earlier successful guard does not authorize a later refused attempt (authorization withdrawn)', async () => {
  const { d1, db } = open();
  await db.guarded('op1', operation('op1', 'alice'));
  d1.raw.exec("DELETE FROM allowed WHERE actor = 'alice'");
  const before = d1.dump();
  assert.equal((await db.guarded('op1', operation('op1', 'alice'))).applied, false); // the replayed key
  assert.equal((await db.guarded('op3', operation('op3', 'alice'))).applied, false); // a fresh key
  assert.equal(d1.dump(), before);
  assert.equal(counter(d1), 1);
});

test('G5 a failure after the guard added its row rolls the whole batch back, guard row included', async () => {
  const { d1, db } = open();
  const before = d1.dump();
  for (const extra of [`UPDATE capped SET v = v + 1 WHERE id = 'x' AND ${MINE}`,
    `INSERT INTO child (id, parent) SELECT @key, 'missing' WHERE ${MINE}`]) {
    await assert.rejects(db.guarded('op1', operation('op1', 'alice', [extra])),
      (e) => e instanceof StoreError && e.code === 'store_failed');
    assert.equal(d1.dump(), before);
  }
  assert.equal((await db.guarded('op1', operation('op1', 'alice'))).applied, true); // the key was never spent
});

test('G6 two operations both read the state as eligible beforehand: the guard in the batch refuses the second', async () => {
  // Sequential node:sqlite calls only: this is not evidence about concurrent batches on deployed D1 (gate P2).
  const { d1, db } = open();
  const read = async () => (await db.all(stmt("SELECT used FROM codes WHERE id = 'k1'")))[0].used;
  assert.deepEqual([await read(), await read()], [0, 0]);
  const redeem = (key) => (attempt) => [
    stmt(`INSERT INTO ledger (key, attempt) SELECT @key, @attempt
      WHERE EXISTS (SELECT 1 FROM codes WHERE id = 'k1' AND used = 0) ON CONFLICT DO NOTHING`, { key, attempt }),
    stmt(`UPDATE codes SET used = 1 WHERE id = 'k1' AND ${MINE}`, { key, attempt }),
    stmt(`UPDATE counter SET n = n + 1 WHERE id = 'c' AND ${MINE}`, { key, attempt }),
  ];
  assert.equal((await db.guarded('redeem-a', redeem('redeem-a'))).applied, true);
  const after = d1.dump();
  assert.equal((await db.guarded('redeem-b', redeem('redeem-b'))).applied, false);
  assert.equal(d1.dump(), after);
  assert.equal(counter(d1), 1);
});

test('G7 regression: effects conditioned on the key alone repeat on replay; guarded() refuses them unsent', async () => {
  // The Phase A pattern, run through batch() to show the defect: the guard adds nothing, yet the effects still see
  // the row an earlier call left, so a replay and even a refused attempt increment again.
  const { d1, db } = open();
  const BY_KEY = 'EXISTS (SELECT 1 FROM ledger WHERE key = @key)';
  const keyOnly = (key, actor) => (attempt) => [
    stmt(GUARD, { key, attempt, actor }),
    stmt(`UPDATE counter SET n = n + 1 WHERE id = 'c' AND ${BY_KEY}`, { key }),
    stmt(`INSERT INTO audit (key, attempt, action) SELECT @key, @attempt, 'bump' WHERE ${BY_KEY}`, { key, attempt }),
  ];
  const results = [];
  for (const actor of ['alice', 'alice', 'mallory']) {
    results.push((await db.batch(keyOnly('op1', actor)(crypto.randomUUID()))).map((r) => r.changes));
  }
  assert.deepEqual(results, [[1, 1, 1], [0, 1, 1], [0, 1, 1]]);
  assert.equal(counter(d1), 3);
  assert.equal(audits(d1).length, 3);
  const before = d1.dump();
  const calls = d1.control.calls;
  await rejects(db.guarded('op1', keyOnly('op1', 'alice')), StoreError, 'bad_statement');
  assert.equal(d1.control.calls, calls);
  assert.equal(d1.dump(), before);
});

test('G8 the attempt is new on every call, and every statement must bind exactly this key and this attempt', async () => {
  const { d1, db } = open();
  const seen = [];
  for (const key of ['op1', 'op2']) {
    await db.guarded(key, (attempt) => {
      seen.push(attempt);
      return operation(key, 'alice')(attempt);
    });
  }
  assert.equal(new Set(seen).size, 2);
  const calls = d1.control.calls;
  const old = seen[0];
  const bad = [
    (a) => [stmt(GUARD, { key: 'op9', attempt: a, actor: 'alice' })], // another key
    (a) => [stmt(GUARD, { key: 'op1', attempt: old, actor: 'alice' })], // an earlier attempt
    (a) => [operation('op1', 'alice')(a)[0], operation('op1', 'alice')(old)[1]], // an effect with an earlier attempt
    (a) => [operation('op1', 'alice')(a)[0], // an effect without @key
      stmt('UPDATE counter SET n = n + 1 WHERE EXISTS (SELECT 1 FROM ledger WHERE attempt = @attempt)', { attempt: a })],
    (a) => [stmt('UPDATE ledger SET attempt = @attempt WHERE key = @key', { key: 'op1', attempt: a })], // not an INSERT
    (a) => [stmt('SELECT @key, @attempt', { key: 'op1', attempt: a })],
    (a) => [stmt('WITH t AS (SELECT 1) INSERT INTO ledger (key, attempt) SELECT @key, @attempt FROM t',
      { key: 'op1', attempt: a })],
    () => [],
    () => 'not a list',
  ];
  for (const build of bad) await rejects(db.guarded('op1', build), StoreError, 'bad_statement');
  for (const key of ['', 1, null, undefined, ['op1']]) {
    await rejects(db.guarded(key, operation('op1', 'alice')), StoreError, 'bad_statement');
  }
  await rejects(db.guarded('op1', 'not a function'), StoreError, 'bad_statement');
  assert.equal(d1.control.calls, calls);
});

test('G9 an effect binding the attempt without using it passes the checks; the diagnostic reports it after commit', async () => {
  // Binding @key and @attempt does not prove an effect is conditioned on its guard. When the guard refuses, the
  // diagnostic reports the committed change; it cannot undo it. When the guard applies, nothing can tell.
  const { d1, db } = open();
  const sloppy = (key, actor) => (attempt) => [
    stmt(GUARD, { key, attempt, actor }),
    stmt("UPDATE counter SET n = n + 1 WHERE id = 'c' AND @key IS NOT NULL AND @attempt IS NOT NULL", { key, attempt }),
  ];
  await assert.rejects(db.guarded('op1', sloppy('op1', 'mallory')), (e) => e instanceof CommittedViolation
    && e.code === 'unguarded_effect' && !(e instanceof StoreError));
  assert.equal(counter(d1), 1); // committed
  assert.equal((await db.guarded('op2', sloppy('op2', 'alice'))).applied, true);
  assert.equal(counter(d1), 2);
});

test('G10 a guard that adds more than one row is reported after commit as guard_rows', async () => {
  const { d1, db } = open();
  await assert.rejects(db.guarded('op1', (attempt) => [stmt(
    `INSERT INTO ledger (key, attempt) SELECT @key || x, @attempt || x
      FROM (SELECT '-1' AS x UNION ALL SELECT '-2') WHERE true`,
    { key: 'op1', attempt },
  )]), (e) => e instanceof CommittedViolation && e.code === 'guard_rows');
  assert.equal(d1.raw.prepare('SELECT count(*) AS n FROM ledger').get().n, 2); // committed
});

test('G11 a SELECT effect never counts as an unguarded change, whatever count the store reports for it', async () => {
  const { d1 } = open();
  const stale = { // reports a count for every SELECT, as node:sqlite's own run() does; what D1 reports is unverified
    prepare: (sql) => d1.prepare(sql),
    batch: async (list) => (await d1.batch(list)).map((r, i) => (
      /^\s*SELECT/i.test(list[i].sql) ? { ...r, meta: { changes: 7 } } : r)),
  };
  const { applied, results } = await store(stale).guarded('op1', (attempt) => [
    stmt(GUARD, { key: 'op1', attempt, actor: 'mallory' }),
    stmt(`SELECT n FROM counter WHERE ${MINE}`, { key: 'op1', attempt }),
  ]);
  assert.equal(applied, false);
  assert.deepEqual(results.map((r) => r.changes), [0, 7]);
});
