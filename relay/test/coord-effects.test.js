// The transactional outbox (008F.1; contracts/COORD.md §4.10; 008F Phase A F4, F5, F18): the builder (EF1); a change
// whose intent it writes, through the runner alone (EF2); the same statement inside real operations, a version's
// creation (EF3) and the maximal decision with two counted outbox statements, a 16-statement budget experiment (EF4);
// failure at every statement position (EF2, EF3, EF4, EF13); missing, excessive, duplicated and misdirected effects,
// each caught before commit, by the count assertion, the post-conditions and the database each on its own (EF5);
// replays and lost responses without a duplicate (EF6, EF13); no executor and no production action creates intent
// (EF7); parameters copied from the stored declaration only, no URL locator, and the snapshot bound (EF8, EF9); the
// staged types (EF10); the exact intended set against every defective statement, each at its own condition (EF12); the
// composition contract, one outbox result per change, with the maximal decision in 13 statements (EF13).
// LABELLED SYNTHETIC: every producer here is a test's (coord-execution-synthetic.js), registered in the test's own store;
// migration 0009 registers none. Kinds, ids and content are synthetic. Evidence: node:sqlite only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { A, B, C, D, K, S, UNKNOWN, applied, appoint, appointP, consentC, count, decideD, doc, get, liveConsents, losing,
  modRev, nonce, okReviews, project, reviewR, rows, subjectS, versionS, withDraw, world } from './coord-synthetic.js';
import { executor, insertRow, outboxWorld, producing, refusedBy, registerProducer, split, syntheticProducer } from
  './coord-execution-synthetic.js';
import { EFFECT_TYPES, MAX_SNAPSHOTS, outbox } from '../public/_worker.js/coord-effects.js';
import { CURRENT } from '../public/_worker.js/coord-op.js';
import { isId, newId } from '../public/_worker.js/coord-ids.js';
import { randomBytes, randomUUID } from 'node:crypto';

const ID = (n) => `${'A'.repeat(20)}${String(n).padStart(4, '0')}`;
const art = (n, over = {}) => ({ name: `a${n}.csv`, locator: `drive:file/${ID(n)}`, bytes_sha256: (n % 10).toString().repeat(64),
  bytes: 100 + n, media_type: 'text/csv', ...over });
const content = (n, over) => doc({ title: `finding ${n}`, ...(n ? { artifacts: Array.from({ length: n }, (_, i) => art(i + 1, over)) } : {}) });
const effects = (d1, where = '1') => rows(d1, `SELECT * FROM coord_effects WHERE ${where} ORDER BY type, artifact`);
const counting = (inner, sizes) => ({ prepare: (s) => inner.prepare(s), batch: (l) => { sizes.push(l.length); return inner.batch(l); } });
const fresh = (e) => ({ state: e.state, attempts: e.attempts, attempt: e.attempt, result: e.result, not_before: e.not_before,
  updated_at: e.updated_at, last_event: e.last_event });

// A store where version creation produces snapshots and a sync (LABELLED registrations), with a project of A's.
async function versionWorld() {
  const d1 = await outboxWorld();
  registerProducer(d1, 'artifact_snapshot', 'version_create');
  registerProducer(d1, 'projection_sync', 'version_create');
  const p = await project(d1, A);
  const s = await applied(subjectS(d1, A, p, content(0)));
  return { d1, p, o: s.subject_id, v1: s.version_id };
}
const successor = (d1, w, n, { parts = [outbox(['artifact_snapshot', 'projection_sync'])], seen = {}, nonce: m = nonce(),
  binding, over } = {}) => versionS(d1, A, w.p, w.o, get(d1, 'SELECT id FROM coord_versions WHERE subject_id = ?1 ORDER BY n DESC LIMIT 1', w.o).id,
  content(n, over), { nonce: m, binding: binding ?? producing(d1, parts, seen) });

test('EF1 the builder: a fixed type list; one statement over authoritative rows; drawn ids; nothing from a request', () => {
  assert.deepEqual([...EFFECT_TYPES], ['artifact_snapshot', 'projection_sync', 'snapshot_share', 'snapshot_unshare']);
  for (const bad of [[], ['snapshot_share'], ['snapshot_unshare'], ['projection_sync', 'artifact_snapshot'],
    ['projection_sync', 'projection_sync'], ['publish'], 'projection_sync', null, undefined]) {
    assert.throws(() => outbox(bad), { name: 'TypeError', message: 'distinct effect types the outbox writes, in order' },
      JSON.stringify(bad));
  }
  const box = outbox(['artifact_snapshot', 'projection_sync']);
  assert.ok(Object.isFrozen(box) && Object.isFrozen(box.effect) && Object.isFrozen(box.values) && Object.isFrozen(box.post));
  assert.deepEqual(Object.keys(box.values).sort(), ['outbox_snapshot_ids', 'outbox_sync_id']);
  const ids = JSON.parse(box.values.outbox_snapshot_ids);
  assert.equal(ids.length, MAX_SNAPSHOTS);
  assert.equal(MAX_SNAPSHOTS, 25);
  assert.ok([...ids, box.values.outbox_sync_id].every((i) => isId('f', i)));
  assert.equal(new Set([...ids, box.values.outbox_sync_id]).size, 26);
  assert.ok(Buffer.byteLength(box.values.outbox_snapshot_ids) <= 1024);
  // One INSERT ... SELECT into coord_effects, reading this attempt's event, naming only its own drawn values: no
  // request, domain or executor value can become a parameter.
  assert.match(box.effect.sql, /^INSERT INTO coord_effects \(/);
  assert.equal(box.effect.sql.split(' UNION ALL ').length, 2);
  assert.ok(box.effect.sql.includes(CURRENT));
  const names = (sql) => [...new Set([...sql.matchAll(/@(\w+)/g)].map((m) => m[1]))].sort();
  assert.deepEqual(names(box.effect.sql), ['attempt', 'key', 'outbox_snapshot_ids', 'outbox_sync_id']);
  assert.deepEqual(names([box.effect.rows, ...box.post, ...box.checks.map((c) => c.sql)].join(' ')),
    ['attempt', 'key', 'outbox_snapshot_ids', 'outbox_sync_id']);
  assert.doesNotMatch(box.effect.sql, /https?:|token|secret|credential|email/i);
  assert.deepEqual(box.checks.map((c) => c.error), ['id_collision']);
  assert.notEqual(outbox(['projection_sync']).values.outbox_sync_id, outbox(['projection_sync']).values.outbox_sync_id);
});

test('EF2 through the runner alone: one event, one effect tied to it, exact; refused, replayed or failed at any statement, never a second or a stray one', async () => {
  const d1 = await outboxWorld();
  const sizes = [];
  const out = await syntheticProducer(d1, A, { binding: counting(d1, sizes) });
  assert.equal(out.outcome, 'applied');
  assert.deepEqual(sizes, [5]); // guard, diagnosis, the outbox statement and its count, the post-conditions
  const ev = get(d1, "SELECT * FROM coord_events WHERE action = 'syn_outbox'");
  const [f] = effects(d1);
  assert.deepEqual(f, { id: f.id, type: 'projection_sync', kind: K.owned, project_id: null, subject_id: null, version_id: null,
    artifact: null, locator: null, expected_sha256: null, expected_bytes: null, media_type: null, created_at: ev.at,
    create_event: ev.id, state: 'pending', attempts: 0, attempt: null, not_before: ev.at, result: null, updated_at: ev.at,
    last_event: ev.id });
  // The same request again: answered from its event, no second effect. A refused change creates none.
  const n = nonce();
  await syntheticProducer(d1, A, { nonce: n, binding: losing(d1) });
  assert.equal(count(d1, 'coord_effects'), 2);
  assert.equal((await syntheticProducer(d1, A, { nonce: n })).outcome, 'replayed');
  assert.equal(count(d1, 'coord_effects'), 2);
  for (const [why, by] of [['no role', B], ['a steward of another kind', S]]) {
    const before = d1.dump();
    const o = await syntheticProducer(d1, by);
    assert.deepEqual([o.outcome, o.error], ['refused', 'not_steward'], why);
    assert.equal(d1.dump(), before, why);
  }
  // A failure at every statement position leaves neither the event nor the effect.
  for (let at = 1; at < 5; at += 1) {
    const before = d1.dump();
    d1.control.between = (i) => { if (i === at) throw new Error('fail'); };
    try { assert.equal((await syntheticProducer(d1, A)).outcome, 'unknown', `at ${at}`); } finally { d1.control.between = null; }
    assert.equal(d1.dump(), before, `at ${at}`);
  }
  // A drawn id already an effect's: refused id_collision by the outbox's own check, nothing written.
  await withDraw(1, () => syntheticProducer(d1, A));
  const before = d1.dump();
  const o = await withDraw(1, () => syntheticProducer(d1, A));
  assert.deepEqual([o.outcome, o.error], ['refused', 'id_collision']);
  assert.equal(d1.dump(), before);
  // A change of an action no migration registered for the type creates nothing: snapshots need a version.
  const before2 = d1.dump();
  assert.equal((await syntheticProducer(d1, A, { types: ['artifact_snapshot'] })).outcome, 'unknown');
  assert.equal(d1.dump(), before2);
});

test('EF3 inside a real operation: a version and its intent commit together, each declared reference exactly once, in the version\'s exact scope', async () => {
  const w = await versionWorld();
  const { d1 } = w;
  const seen = {};
  const out = await applied(successor(d1, w, 3, { seen }));
  assert.equal(seen.count, 11); // version creation's 9, and one outbox statement with its count
  const ev = get(d1, "SELECT * FROM coord_events WHERE action = 'version_create' AND version_id = ?1", out.version_id);
  const snaps = effects(d1, "type = 'artifact_snapshot'");
  assert.deepEqual(snaps.map((e) => [e.artifact, e.locator, e.expected_sha256, e.expected_bytes, e.media_type]),
    [1, 2, 3].map((i) => [art(i).name, art(i).locator, art(i).bytes_sha256, art(i).bytes, art(i).media_type]));
  for (const e of [...snaps, ...effects(d1, "type = 'projection_sync'")]) {
    assert.equal(e.create_event, ev.id);
    assert.equal(e.kind, K.owned);
    assert.deepEqual(fresh(e), { state: 'pending', attempts: 0, attempt: null, result: null, not_before: ev.at, updated_at: ev.at,
      last_event: ev.id });
  }
  assert.ok(snaps.every((e) => e.project_id === w.p && e.subject_id === w.o && e.version_id === out.version_id));
  assert.equal(count(d1, 'coord_effects', "type = 'projection_sync'"), 1);
  // A version declaring nothing writes the sync alone; the statement's count says so.
  await applied(successor(d1, w, 0));
  assert.equal(count(d1, 'coord_effects'), 5);
  // A failure at each of the 11 statements leaves no version and no effect.
  for (let at = 1; at < 11; at += 1) {
    const before = d1.dump();
    d1.control.between = (i) => { if (i === at) throw new Error('fail'); };
    try { assert.deepEqual((await successor(d1, w, 2)).external, UNKNOWN, `at ${at}`); } finally { d1.control.between = null; }
    assert.equal(d1.dump(), before, `at ${at}`);
  }
});

// A syn_lab acceptance (008E.4): two domain records, so 11 statements. B owns the project and creates the version, C
// reviews it as a kind reviewer, D decides as the project's steward; B consents.
async function labAcceptance(d1) {
  const lab = { kind: K.lab };
  const gC = await appoint(d1, A, C, 'reviewer', K.lab);
  const p = await project(d1, B, K.lab);
  const gD = await appointP(d1, A, p, D, 'steward', K.lab);
  const v = (await applied(subjectS(d1, B, p, content(0), lab))).version_id;
  await applied(reviewR(d1, C, p, v, gC, lab));
  await applied(consentC(d1, B, p, v, { ...lab, agreement: 'syn_lab/1' }));
  return { p, v, gD, lab };
}

// A statement-budget and rollback experiment, not the outbox contract (that is EF13: one outbox statement, 13). F18 asked
// that the maximal decision plus two counted outbox statements fit in 16: split() (LABELLED, test-only) writes ONE outbox
// result's intent as two counted statements under that one result's conditions, so the change still has a single
// exact-set authority. It commits, with the one effect the decided version allows (the snapshot statement counts 0).
test('EF4 the budget (F18): the maximal decision, 11 statements, with two counted outbox statements is 15 of 16; a failure at any of the 15 undoes both; a third is over the limit', async () => {
  const run = async (parts, { at } = {}) => {
    const d1 = await outboxWorld({ domains: true });
    registerProducer(d1, 'artifact_snapshot', 'decide');
    registerProducer(d1, 'projection_sync', 'decide');
    const x = await labAcceptance(d1);
    const plain = [];
    const before = d1.dump();
    const seen = {};
    if (at !== undefined) d1.control.between = (i) => { if (i === at) throw new Error('fail'); };
    try {
      const out = await decideD(d1, D, x.p, x.v, x.gD, { ...x.lab, binding: counting(producing(d1, parts, seen), plain) });
      return { d1, out, seen, plain, before };
    } finally { d1.control.between = null; }
  };
  // Two outbox statements, each with its own count (the version declares no artifact: the snapshot statement counts 0),
  // and one set of conditions over both (split(): one outbox result, one authority).
  const pair = () => split(outbox(['artifact_snapshot', 'projection_sync']));
  assert.equal(pair().length, 2);
  const two = await run(pair());
  assert.equal(two.out.internal.outcome, 'applied');
  assert.deepEqual(two.plain, [11]); // the decision as the runner built it
  assert.equal(two.seen.count, 15); // as sent: 11 + 2 + 2, one post-condition statement
  assert.equal(count(two.d1, 'coord_decisions'), 1);
  assert.equal(count(two.d1, 'dom_syn_lab_accepted') + count(two.d1, 'dom_syn_lab_outcomes'), 2);
  assert.deepEqual(effects(two.d1).map((e) => [e.type, e.create_event]),
    [['projection_sync', get(two.d1, "SELECT id FROM coord_events WHERE action = 'decide'").id]]);
  // The one-statement form of F18: both types in one statement, 13.
  const one = await run([outbox(['artifact_snapshot', 'projection_sync'])]);
  assert.equal(one.out.internal.outcome, 'applied');
  assert.equal(one.seen.count, 13);
  // A failure at each of the 15 statements: no decision, no domain record, no effect, no event.
  for (let at = 1; at < 15; at += 1) {
    const r = await run(pair(), { at });
    assert.deepEqual(r.out.external, UNKNOWN, `at ${at}`);
    assert.equal(r.d1.dump(), r.before, `at ${at}`);
  }
  // A third counted statement would make 17: refused before the store, nothing written.
  const three = await run([...pair(), outbox(['projection_sync'])]);
  assert.deepEqual(three.out.external, UNKNOWN);
  assert.equal(three.seen.count, 17);
  assert.equal(three.d1.dump(), three.before);
  // Two independent outbox results in one change contradict each other (each says the effects are exactly its own):
  // the change aborts whole, the safe direction. A producer writes one outbox statement (F18).
  const clash = await run([outbox(['artifact_snapshot']), outbox(['projection_sync'])]);
  assert.deepEqual(clash.out.external, UNKNOWN);
  assert.equal(clash.d1.dump(), clash.before);
});

test('EF5 a missing, extra, duplicated or misdirected effect aborts its whole change: the count, the post-conditions and the database each refuse it alone', async () => {
  const w = await versionWorld();
  const { d1 } = w;
  // Rewrites of the outbox statement (SQL as the producer would send it, before translation), and which layer catches it.
  const variant = (name, rewrite, post = (p) => p, rows = (r) => r) => {
    const box = outbox(['artifact_snapshot', 'projection_sync']);
    const changed = rewrite(box.effect.sql);
    assert.notEqual(changed, box.effect.sql, `${name}: the rewrite applies`);
    return { ...box, effect: { sql: changed, rows: rows(box.effect.rows) }, post: post(box.post) };
  };
  const cases = [
    ['one reference left out (count)', variant('a', (s) => s.replace('AND ids.key = a.key', "AND ids.key = a.key AND a.key > 0"))],
    ['each reference twice, count adjusted (database: one effect per target and event)', variant('b',
      (s) => s.replace('AND ids.key = a.key', 'AND (ids.key = a.key OR ids.key = a.key + 10)'), (p) => p,
      (r) => r.replace('(SELECT v.artifacts', '(SELECT 2 * v.artifacts'))],
    ['a second sync, count adjusted (database: one effect per target and event)', variant('c',
      (s) => `${s} UNION ALL ${s.split(' UNION ALL ')[1].replace('@outbox_sync_id', "'f_' || lower(hex(randomblob(16)))")}`,
      (p) => p, (r) => `${r} + 1`)],
    ['another kind (database: scope)', variant('d', (s) => s.replace("'projection_sync', ev.kind", "'projection_sync', 'syn_shared'"))],
    ['another version\'s reference (database: declared)', variant('e', (s) => s.replace("json_extract(a.value, '$.bytes'),",
      "json_extract(a.value, '$.bytes') + 1,"))],
    ['a sync id not drawn (post-conditions)', variant('f', (s) => s.replace('SELECT @outbox_sync_id,', "SELECT 'f_' || lower(hex(randomblob(16))),"))],
    ['a snapshot id not drawn (post-condition: the drawn ids alone)', variant('g', (s) => s.replace('SELECT ids.value,',
      "SELECT 'f_' || lower(hex(randomblob(16))),"))],
  ];
  for (const [why, part] of cases) {
    const before = d1.dump();
    const out = await successor(d1, w, 2, { parts: [part] });
    // Safety probe: a defective outbox statement that commits means nothing in the transaction stopped it.
    if (out.internal.outcome !== 'unknown') console.log(`${why}: committed (safety probe)`);
    assert.deepEqual(out.external, UNKNOWN, why);
    assert.equal(d1.dump(), before, why);
  }
  // The post-conditions alone: in a LABELLED store whose database scope and declaration rules were dropped, a
  // misdirected kind and an altered parameter are still refused before commit.
  const w2 = await versionWorld();
  w2.d1.raw.exec('DROP TRIGGER coord_effects_insert_matches; DROP TRIGGER coord_effects_declared');
  for (const i of [3, 4]) {
    const before = w2.d1.dump();
    assert.deepEqual((await successor(w2.d1, w2, 2, { parts: [cases[i][1]] })).external, UNKNOWN, cases[i][0]);
    assert.equal(w2.d1.dump(), before, cases[i][0]);
  }
  // ... and the same parts with their post-conditions accepted there: the dropped rules were what refused them above.
  for (const i of [3, 4]) {
    const o = await successor(w2.d1, w2, i, { parts: [{ ...cases[i][1], post: [] }] });
    assert.equal(o.internal.outcome, 'applied', cases[i][0]);
  }
  // And a misdirected kind with the post-conditions removed is refused by the database alone.
  const bare = { ...cases[3][1], post: [] };
  const before = d1.dump();
  assert.deepEqual((await successor(d1, w, 2, { parts: [bare] })).external, UNKNOWN);
  assert.equal(d1.dump(), before);
});

test('EF6 a lost response and the identical request: one version, one set of effects; a request reused with other content is refused', async () => {
  const w = await versionWorld();
  const { d1 } = w;
  const n = nonce();
  const parts = [outbox(['artifact_snapshot', 'projection_sync'])];
  const lost = await successor(d1, w, 2, { nonce: n, binding: { prepare: (s) => d1.prepare(s),
    batch: async (l) => { await producing(d1, parts).batch(l); throw new Error('lost'); } } });
  assert.deepEqual(lost.external, UNKNOWN);
  assert.equal(count(d1, 'coord_effects'), 3);
  const head = get(d1, 'SELECT id FROM coord_versions WHERE subject_id = ?1 ORDER BY n DESC LIMIT 1', w.o).id;
  // The identical request after the commit: replayed, and the outbox statement inside it writes nothing (its count is 0).
  const again = await versionS(d1, A, w.p, w.o, get(d1, 'SELECT parent FROM coord_versions WHERE id = ?1', head).parent, content(2),
    { nonce: n, binding: producing(d1, [outbox(['artifact_snapshot', 'projection_sync'])]) });
  assert.equal(again.internal.outcome, 'replayed');
  assert.equal(count(d1, 'coord_effects'), 3);
  assert.equal(count(d1, 'coord_versions', `subject_id = '${w.o}'`), 2);
});

test('EF7 no executor and no production action creates intent: an executor\'s event is refused as a producer, 0009 registers none, nothing produces', async () => {
  const w = await versionWorld();
  const { d1 } = w;
  const { xid } = await executor(d1);
  // LABELLED raw state: an executor's event (as 008F.2's operations would write one), and a producer registration of
  // that action, which no migration makes. The database still refuses an effect created by it.
  const ev = { id: newId('e'), key: randomBytes(32).toString('hex'), fingerprint: randomBytes(32).toString('hex'),
    attempt: randomUUID(), at: 1_700_000_000, actor: xid, action: 'effect_observe', kind: K.owned, executor_id: xid,
    effect_id: newId('f') };
  insertRow(d1, 'coord_events', ev);
  registerProducer(d1, 'projection_sync', 'effect_observe');
  const effect = { id: newId('f'), type: 'projection_sync', kind: K.owned, created_at: ev.at, create_event: ev.id, state: 'pending',
    attempts: 0, not_before: ev.at, updated_at: ev.at, last_event: ev.id };
  refusedBy(d1, 'coord_effects: an executor creates no effect', () => insertRow(d1, 'coord_effects', effect), 'an executor\'s event');
  // A fresh store: no producer at all, so every effect is refused, whatever its event.
  const fresh = await world();
  assert.equal(count(fresh, 'coord_effect_producers'), 0);
  const p = await project(fresh, A);
  const box = outbox(['projection_sync']);
  const before = fresh.dump();
  assert.deepEqual((await subjectS(fresh, A, p, content(0), { binding: producing(fresh, [box]) })).external, UNKNOWN);
  assert.equal(fresh.dump(), before);
});

test('EF11 sources: no production module calls the builder, writes the registry or inserts an effect; 0009 registers no producer', () => {
  const dir = new URL('../public/_worker.js/', import.meta.url);
  for (const f of readdirSync(dir)) {
    const code = readFileSync(new URL(f, dir), 'utf8').split('\n').filter((l) => !l.trimStart().startsWith('//')).join('\n');
    assert.equal(/\boutbox\(/.test(code), f === 'coord-effects.js', f);
    assert.doesNotMatch(code, /\b(INSERT|REPLACE)\b[^;]*\bcoord_effect_producers\b/i, f);
    assert.equal(/INSERT INTO coord_effects\b/.test(code), f === 'coord-effects.js', f);
  }
  assert.doesNotMatch(readFileSync(new URL('../migrations/0009_executors_outbox.sql', import.meta.url), 'utf8'),
    /INSERT INTO coord_effect_producers/);
});

test('EF8 parameters come from the stored declaration only: a URL or any other locator class never becomes an effect', async () => {
  const w = await versionWorld();
  const { d1 } = w;
  for (const locator of ['https://drive.google.com/file/d/x', 'drive:folder/AAAAAAAAAAAAAAAAAAAA', 'drive:file/short',
    `drive:file/${'A'.repeat(81)}`, 'drive:file/AAAAAAAAAAAAAAAAAAA!', 'file:///etc/passwd', 'DRIVE:FILE/AAAAAAAAAAAAAAAAAAAA']) {
    const before = d1.dump();
    assert.deepEqual((await successor(d1, w, 1, { over: { locator } })).external, UNKNOWN, locator);
    assert.equal(d1.dump(), before, locator);
  }
  // Without the outbox, the same version is accepted as content (the declaration is opaque to the relay, 008E.2).
  await applied(successor(d1, w, 1, { over: { locator: 'https://example.test/x' }, parts: [outbox(['projection_sync'])] }));
  // The shortest and longest Drive ids are accepted.
  for (const id of ['A'.repeat(20), `${'a'.repeat(78)}-_`]) {
    await applied(successor(d1, w, 1, { over: { locator: `drive:file/${id}` } }));
  }
});

test('EF9 at most 25 snapshots per statement: a version declaring 26 references gets no partial intent; its change aborts whole', async () => {
  const w = await versionWorld();
  const { d1 } = w;
  await applied(successor(d1, w, 25));
  assert.equal(count(d1, 'coord_effects', "type = 'artifact_snapshot'"), 25);
  const before = d1.dump();
  assert.deepEqual((await successor(d1, w, 26)).external, UNKNOWN);
  assert.equal(d1.dump(), before);
});

test('EF10 snapshot_share and snapshot_unshare: in the fixed list, refused by the builder and by the database until their scope exists', async () => {
  const d1 = await outboxWorld();
  for (const type of ['snapshot_share', 'snapshot_unshare']) {
    assert.ok(EFFECT_TYPES.includes(type));
    assert.throws(() => outbox([type]), { name: 'TypeError', message: 'distinct effect types the outbox writes, in order' });
    registerProducer(d1, type, 'syn_outbox');
  }
  assert.equal((await syntheticProducer(d1, A)).outcome, 'applied');
  const ev = get(d1, "SELECT * FROM coord_events WHERE action = 'syn_outbox'");
  for (const type of ['snapshot_share', 'snapshot_unshare']) {
    const row = { id: newId('f'), type, kind: K.owned, created_at: ev.at, create_event: ev.id, state: 'pending', attempts: 0,
      not_before: ev.at, updated_at: ev.at, last_event: ev.id };
    refusedBy(d1, 'coord_effects: snapshot_share and snapshot_unshare are not available yet', () => insertRow(d1, 'coord_effects', row), type);
  }
});

// Where a successor's batch with the outbox `part` stopped: 'post' (the post-condition statement), 'count' (the outbox's
// count assertion), 'db: <message>' (a database rule at the outbox statement), or 'applied'. The store is unchanged
// unless it applied. Each call declares its own sizes, so no successor repeats its parent (no_change).
let sizes = 5000;
async function stopped(w, n, part) {
  sizes += 1;
  const over = { bytes: sizes };
  const seen = {};
  const log = {};
  const inner = producing(w.d1, [part], seen);
  const binding = { prepare: inner.prepare, batch: async (l) => {
    let last = 0;
    w.d1.control.between = (i) => { last = i; };
    try { return await inner.batch(l); } catch (e) { Object.assign(log, { at: last, msg: e.message }); throw e; } finally {
      w.d1.control.between = null;
    }
  } };
  const before = w.d1.dump();
  const out = await successor(w.d1, w, n, { binding, over });
  if (out.internal.outcome === 'applied') return 'applied';
  assert.deepEqual(out.external, UNKNOWN);
  assert.equal(w.d1.dump(), before);
  const asserted = log.msg.includes('coord_assert: a pre-commit invariant failed');
  if (log.at === seen.count - 1 && asserted) return 'post';
  if (log.at === seen.count - 2 && asserted) return 'count';
  if (log.at === seen.count - 3 && !asserted) return `db: ${log.msg.replace(/^.*?(coord_\w+: )/, '$1')}`;
  return `elsewhere (${log.at} of ${seen.count}): ${log.msg}`;
}

test('EF12 the exact intended set: every defective outbox statement is refused before commit at its own condition; each is otherwise valid', async () => {
  const w = await versionWorld();
  const { d1 } = w;
  const POSITION = 'f.id = (SELECT ids.value FROM json_each(@outbox_snapshot_ids) AS ids WHERE ids.key = a.key) AND ';
  const both = () => outbox(['artifact_snapshot', 'projection_sync']);
  // A defective part: the statement rewritten (asserted to apply), its count and its post-conditions as given.
  const part = (box, rewrite, { rows = (r) => r, post = (p) => p } = {}) => {
    const sql = rewrite(box.effect.sql);
    assert.notEqual(sql, box.effect.sql, 'the rewrite applies');
    return { ...box, effect: { sql, rows: rows(box.effect.rows) }, post: post([...box.post]) };
  };
  const unpositioned = (p) => p.map((c) => c.replace(POSITION, ''));
  // Conditions picked by what they say, never by position, so a mutant that removes one leaves the others found.
  const isCount = (c) => c.startsWith('(SELECT count(*) FROM coord_effects AS f,');
  const isSnapshot = (c) => c.includes("f.type = 'artifact_snapshot'");
  const isSync = (c) => c.includes("f.type = 'projection_sync'");
  const dropping = (...which) => (p) => p.filter((c) => !which.some((w) => w(c)));
  const sync = (sql, change) => { const [snap, s] = sql.split(' UNION ALL '); assert.ok(s); return `${snap} UNION ALL ${change(s)}`; };
  assert.ok(both().post.some((c) => isSnapshot(c) && c.includes(POSITION)), 'each snapshot is bound to the id drawn at its position');
  // An earlier producing event of the same kind with no effect yet (e2): a successor created without the outbox, made
  // afresh before each case.
  let e2;
  const freshE2 = async () => {
    sizes += 1;
    await applied(versionS(d1, A, w.p, w.o, get(d1, 'SELECT id FROM coord_versions WHERE subject_id = ?1 ORDER BY n DESC LIMIT 1',
      w.o).id, content(1, { bytes: sizes })));
    e2 = get(d1, "SELECT id FROM coord_events WHERE action = 'version_create' ORDER BY rowid DESC LIMIT 1").id;
    assert.equal(count(d1, 'coord_effects', `create_event = '${e2}'`), 0);
  };
  const ofE2 = (s) => s.replace('FROM coord_events AS ev WHERE ev.key = @key AND ev.attempt = @attempt',
    `FROM coord_events AS ev WHERE ev.id = '${e2}'`);
  // A further sync of that event, under an id of its own (not drawn).
  const extraE2 = (s) => ofE2(s.split(' UNION ALL ')[1]).replace('@outbox_sync_id', "'f_' || lower(hex(randomblob(16)))");
  const cases = [
    // [why, version references, the part, where it stops, the part with that condition removed (then it applies)]
    ['two drawn ids swapped (same count)', 2, () => part(both(), (s) => s.replace('AND ids.key = a.key', 'AND ids.key = 1 - a.key')),
      'post', () => part(both(), (s) => s.replace('AND ids.key = a.key', 'AND ids.key = 1 - a.key'), { post: unpositioned })],
    ['an unused drawn id (same count)', 2, () => part(both(), (s) => s.replace('AND ids.key = a.key', 'AND ids.key = a.key + 10')),
      'post', () => part(both(), (s) => s.replace('AND ids.key = a.key', 'AND ids.key = a.key + 10'), { post: unpositioned })],
    ['a snapshot id not drawn (same count)', 2, () => part(both(), (s) => s.replace('SELECT ids.value,',
      "SELECT 'f_' || lower(hex(randomblob(16))),")), 'post'],
    ['the sync\'s id and a snapshot\'s crossed, so each id names another type (same count)', 2, () => part(both(), (s) => sync(
      s.replace('SELECT ids.value,', 'SELECT CASE a.key WHEN 1 THEN @outbox_sync_id ELSE ids.value END,'),
      (x) => x.replace('SELECT @outbox_sync_id,', 'SELECT (SELECT value FROM json_each(@outbox_snapshot_ids) WHERE key = 1),'))),
    'post', () => part(both(), (s) => sync(s.replace('SELECT ids.value,', 'SELECT CASE a.key WHEN 1 THEN @outbox_sync_id ELSE ids.value END,'),
      (x) => x.replace('SELECT @outbox_sync_id,', 'SELECT (SELECT value FROM json_each(@outbox_snapshot_ids) WHERE key = 1),')),
    { post: dropping(isSnapshot, isSync) })],
    ['a snapshot under the sync\'s id instead of the sync (same count, another type)', 1, () => part(outbox(['projection_sync']),
      () => `${both().effect.sql.split(' UNION ALL ')[0].replace('SELECT ids.value,', 'SELECT @outbox_sync_id,')
        .replace(', json_each(@outbox_snapshot_ids) AS ids', '').replace('AND ids.key = a.key', 'AND a.key = 0')}`),
    'post', () => part(outbox(['projection_sync']), () => `${both().effect.sql.split(' UNION ALL ')[0].replace('SELECT ids.value,',
      'SELECT @outbox_sync_id,').replace(', json_each(@outbox_snapshot_ids) AS ids', '').replace('AND ids.key = a.key', 'AND a.key = 0')}`,
    { post: dropping(isSync) })],
    ['the sync written for another event instead of this one (same count)', 2, () => part(both(), (s) => sync(s, ofE2)), 'post',
      () => part(both(), (s) => sync(s, ofE2), { post: dropping(isCount, isSync) })],
    ['a reference left out', 2, () => part(both(), (s) => s.replace('AND ids.key = a.key', 'AND ids.key = a.key AND a.key > 0')), 'count'],
    ['an extra effect, for another event', 2, () => part(both(), (s) => `${s} UNION ALL ${extraE2(s)}`), 'count'],
    ['an extra effect of this event (a second sync)', 2, () => part(both(), (s) => `${s} UNION ALL ${s.split(' UNION ALL ')[1]
      .replace('@outbox_sync_id', "'f_' || lower(hex(randomblob(16)))")}`, { rows: (r) => `${r} + 1` }),
    'db: coord_effects: id taken, or the event already created this effect'],
    // (two rules refuse it: node:sqlite fires the later-created one first; the post-conditions alone, below)
    ['another version\'s scope', 2, () => part(both(), (s) => s.replace('v.subject_id, v.id, json_extract', 'v.subject_id, v.parent, json_extract')),
      ['db: coord_effects: a new effect matches a producing event and its scope',
        'db: coord_effects: a snapshot copies one reference its version declares']],
    ['another locator than declared', 2, () => part(both(), (s) => s.replace("json_extract(a.value, '$.locator'),",
      "'drive:file/B' || substr(json_extract(a.value, '$.locator'), 13),")), 'db: coord_effects: a snapshot copies one reference its version declares'],
    ['another declaration\'s name', 2, () => part(both(), (s) => s.replace("json_extract(a.value, '$.name'),",
      "json_extract(c.body, '$.artifacts[' || (1 - a.key) || '].name'),")), 'db: coord_effects: a snapshot copies one reference its version declares'],
  ];
  for (const [why, n, defective, where, control] of cases) {
    await freshE2();
    const got = await stopped(w, n, defective());
    assert.ok([].concat(where).includes(got), `${why}: ${got}`);
    if (control) assert.equal(await stopped(w, n, control()), 'applied', `${why}: otherwise valid`);
  }
  // The same scope and parameter defects with the database's scope and declaration rules dropped (LABELLED store): the
  // post-conditions alone refuse each, and accept it once the snapshot condition is removed.
  const w2 = await versionWorld();
  w2.d1.raw.exec('DROP TRIGGER coord_effects_insert_matches; DROP TRIGGER coord_effects_declared');
  const other = await project(w2.d1, A);
  for (const rewrite of [(s) => s.replace('v.subject_id, v.id, json_extract', 'v.subject_id, v.parent, json_extract'),
    (s) => s.replace(/('artifact_snapshot', ev\.kind, )[^,]+(, v\.subject_id)/, `$1'${other}'$2`),
    (s) => s.replace("json_extract(a.value, '$.locator'),", "'drive:file/B' || substr(json_extract(a.value, '$.locator'), 13),"),
    (s) => s.replace("json_extract(a.value, '$.media_type'),", "'text/plain',")]) {
    assert.equal(await stopped(w2, 2, part(both(), rewrite)), 'post', rewrite.toString());
    assert.equal(await stopped(w2, 2, part(both(), rewrite, { post: dropping(isSnapshot) })), 'applied', rewrite.toString());
  }
  // LABELLED BOUNDARY, not a guarantee: an extra effect for another event with the statement's count raised to match is
  // outside every condition (they examine this event's effects; the database accepts an effect of any registered
  // producer's event at that event's time). The statement and its count come from one outbox() result: trusted code.
  await freshE2();
  assert.equal(await stopped(w, 2, part(both(), (s) => `${s} UNION ALL ${extraE2(s)}`, { rows: (r) => `${r} + 1` })), 'applied');
  assert.equal(count(d1, 'coord_effects', `create_event = '${e2}'`), 1);
});

test('EF13 the composition contract: one outbox result per producing change, one or several effects in its one statement under their drawn ids; the maximal decision with it is 13 statements, undone whole at each; a replay writes nothing', async () => {
  // Several effects through one statement: a version declaring three references gets exactly its four intended effects,
  // each under the id drawn for it, in 11 statements (version creation's 9, the outbox statement and its count).
  const w = await versionWorld();
  const box = outbox(['artifact_snapshot', 'projection_sync']);
  const seen = {};
  const made = await applied(successor(w.d1, w, 3, { parts: [box], seen }));
  assert.equal(seen.count, 11);
  const ev = get(w.d1, "SELECT id FROM coord_events WHERE action = 'version_create' AND version_id = ?1", made.version_id).id;
  const ids = JSON.parse(box.values.outbox_snapshot_ids);
  assert.deepEqual(rows(w.d1, 'SELECT id, type, artifact FROM coord_effects WHERE create_event = ?1 ORDER BY artifact', ev), [
    { id: box.values.outbox_sync_id, type: 'projection_sync', artifact: null },
    { id: ids[0], type: 'artifact_snapshot', artifact: 'a1.csv' }, { id: ids[1], type: 'artifact_snapshot', artifact: 'a2.csv' },
    { id: ids[2], type: 'artifact_snapshot', artifact: 'a3.csv' }]);
  // The maximal decision (a syn_lab acceptance, 11 statements) with its one outbox statement and count: 13 as sent. Its
  // version declares no artifact (syn_lab allows none, and 0008 accepts no artifact-bearing version until 008F.3), so the
  // snapshot part writes no row and its count says so: one effect, the sync.
  const lab = async () => {
    const d1 = await outboxWorld({ domains: true });
    registerProducer(d1, 'artifact_snapshot', 'decide');
    registerProducer(d1, 'projection_sync', 'decide');
    const x = await labAcceptance(d1);
    return { d1, x, decide: async (parts, opts = {}) => {
      const sent = {};
      const plain = [];
      const before = d1.dump();
      if (opts.at !== undefined) d1.control.between = (i) => { if (i === opts.at) throw new Error('fail'); };
      try {
        const out = await decideD(d1, D, x.p, x.v, x.gD, { ...x.lab, ...(opts.fixed ?? {}),
          binding: (opts.wrap ?? ((b) => b))(counting(producing(d1, parts, sent), plain)) });
        return { out, sent, plain, before };
      } finally { d1.control.between = null; }
    } };
  };
  const one = await lab();
  const decision = await one.decide([outbox(['artifact_snapshot', 'projection_sync'])]);
  assert.equal(decision.out.internal.outcome, 'applied');
  assert.deepEqual(decision.plain, [11]);
  assert.equal(decision.sent.count, 13);
  const decideEvent = get(one.d1, "SELECT id FROM coord_events WHERE action = 'decide'").id;
  assert.deepEqual(rows(one.d1, 'SELECT type, create_event FROM coord_effects'), [{ type: 'projection_sync', create_event: decideEvent }]);
  // A failure at each of the 13 statements: no decision, no domain record, no effect, no event.
  for (let at = 1; at < 13; at += 1) {
    const L = await lab();
    const r = await L.decide([outbox(['artifact_snapshot', 'projection_sync'])], { at });
    assert.deepEqual(r.out.external, UNKNOWN, `at ${at}`);
    assert.equal(r.sent.count, 13, `at ${at}`);
    assert.equal(L.d1.dump(), r.before, `at ${at}`);
  }
  // The same 13-statement decision, its response lost after commit; the identical request is answered from its event
  // and its outbox statement writes nothing (its count is 0): one decision, one effect.
  const again = await lab();
  const n = nonce();
  const fixed = { nonce: n, rev: modRev(again.d1, again.x.v), reviews: okReviews(again.d1, again.x.v, D),
    consents: liveConsents(again.d1, again.x.v) };
  const lost = await again.decide([outbox(['artifact_snapshot', 'projection_sync'])], { fixed,
    wrap: (b) => ({ prepare: b.prepare, batch: async (l) => { await b.batch(l); throw new Error('lost'); } }) });
  assert.deepEqual(lost.out.external, UNKNOWN);
  assert.equal(count(again.d1, 'coord_effects'), 1);
  const replay = await again.decide([outbox(['artifact_snapshot', 'projection_sync'])], { fixed });
  assert.equal(replay.out.internal.outcome, 'replayed');
  assert.equal(count(again.d1, 'coord_effects'), 1);
  assert.equal(count(again.d1, 'coord_decisions'), 1);
});
