// 008F.2 authorized execution reads (coord-effect-reads.js) over the node:sqlite D1 fake: an executor's three views,
// limited to its kind and types (XV1); the views' contents and order (XV2); the page bound (XV3); one exact effect, and
// what an item never shows (XV4); executor authentication: revoked, expired, outdated, another kind, a research
// credential (XV5); the steward report: counts, attention, ids only, executor status (XV6); its authority (XV7); reads
// write nothing, take one batch, and hold no credential material (XV8); no route reaches any 008F.2 module (XV9); a fixed
// page never hides silently, and each rows statement carries the caller's authority on its own (XV10).
// LABELLED SYNTHETIC: effects come from test-registered producers. Evidence: node:sqlite only; primary-database reads
// on deployed D1 are P1.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { A, B, C, D, K, T0, appoint, applied, cred, get, nonce, refused } from './coord-synthetic.js';
import { restrictIdentity } from '../public/_worker.js/coord-restrict.js';
import { XENV, attemptOf, cancelE, claimX, effectOf, execWorld, executor, listX, observeX, rawAttempts, readX, reportS, reportX,
  revokeX, snapshotEffect, syncEffect, xcred } from './coord-execution-synthetic.js';
import { evidenceFor, liveSource, snapX } from './coord-artifact-synthetic.js';
import { listEffects, readEffect, executionReport } from '../public/_worker.js/coord-effect-reads.js';
import { COORD } from '../public/_worker.js/config.js';

const PAGE = COORD.execution.page;
const got = async (p) => { const o = await p; assert.equal(o.internal.outcome, 'read', JSON.stringify(o.external)); return o.external; };
const ids = (out) => out.effects.map((e) => e.effect_id);
const ITEM_KEYS = ['attempt', 'artifact', 'attempts', 'created_at', 'effect_id', 'expected_bytes', 'expected_sha256', 'locator',
  'media_type', 'not_before', 'project_id', 'result', 'state', 'subject_id', 'type', 'updated_at', 'version_id'];
const ATTEMPT_KEYS = ['attempt_id', 'claimed_at', 'expires_at', 'external_ref', 'mine', 'n', 'outcome'];

test('XV1 an executor reads only effects of its kind and of the types it holds', async () => {
  const w = await execWorld();
  const { d1, X, Y, Z, f } = w;
  const [s] = await snapshotEffect(d1);
  const shared = await syncEffect(d1, { kind: K.shared });
  assert.deepEqual(ids(await got(listX(d1, X, 'claimable'))).sort(), [f, s].sort(), 'both types');
  assert.deepEqual(ids(await got(listX(d1, Y, 'claimable'))), [f], 'projection_sync only');
  assert.deepEqual(ids(await got(listX(d1, Z, 'claimable', { kind: K.shared }))), [shared], 'its own kind only');
  assert.deepEqual((await readX(d1, Y, s)).external, refused('effect_not_found'), 'a type it does not hold');
  assert.deepEqual((await readX(d1, Z, f, { kind: K.shared })).external, refused('effect_not_found'), 'another kind\'s effect');
  assert.deepEqual((await listX(d1, Z, 'claimable')).external, refused('executor_scope'), 'naming another kind');
});

test('XV2 the views: claimable (pending, due, under the limit, oldest first), held (the caller\'s open attempts), unresolved (past the lease, or unknown)', async () => {
  const w = await execWorld();
  const { d1, X, Y, f } = w;
  d1.control.now = T0 + 10;
  const g = await syncEffect(d1);
  d1.control.now = T0 + 12;
  const extra = [await syncEffect(d1), await syncEffect(d1)];
  d1.control.now = T0 + 20;
  const h = await syncEffect(d1);
  const tie = [...extra].sort();
  assert.deepEqual(ids(await got(listX(d1, X, 'claimable'))), [f, g, ...tie, h], 'by not_before, then creation, then id');
  for (const e of extra) await applied(cancelE(d1, A, e, 'pending', 0));
  // An effect past the attempt limit (LABELLED raw state) is never listed as claimable.
  const spent = await syncEffect(d1);
  rawAttempts(d1, X, spent, COORD.execution.attempts);
  assert.ok(!ids(await got(listX(d1, X, 'claimable'))).includes(spent));
  await applied(cancelE(d1, A, spent, 'pending', COORD.execution.attempts));
  const a = (await applied(claimX(d1, X, f, 0))).attempt.attempt_id;
  const b = (await applied(claimX(d1, Y, g, 0))).attempt.attempt_id;
  assert.deepEqual(ids(await got(listX(d1, X, 'claimable'))), [h]);
  const held = await got(listX(d1, X, 'held'));
  assert.deepEqual(ids(held), [f], 'only its own');
  assert.deepEqual(held.effects[0].attempt, { attempt_id: a, n: 1, claimed_at: T0 + 20, expires_at: T0 + 20 + COORD.execution.lease,
    outcome: null, external_ref: null, mine: true });
  assert.deepEqual(ids(await got(listX(d1, Y, 'held'))), [g]);
  assert.deepEqual(ids(await got(listX(d1, X, 'unresolved'))), [], 'leases running');
  // A retryable failure leaves h not yet due; g's lease ends; f is reported unknown.
  d1.control.now = T0 + 30;
  await applied(reportX(d1, X, f, a, 'unknown'));
  const c = (await applied(claimX(d1, X, h, 0))).attempt.attempt_id;
  await applied(reportX(d1, X, h, c, 'failed', { failure: 'rate_limited' }));
  assert.deepEqual(ids(await got(listX(d1, X, 'claimable'))), [], 'not yet due');
  d1.control.now = effectOf(d1, h).not_before;
  assert.deepEqual(ids(await got(listX(d1, X, 'claimable'))), [h], 'due again');
  d1.control.now = attemptOf(d1, b).expires_at;
  const unresolved = await got(listX(d1, X, 'unresolved'));
  assert.deepEqual(ids(unresolved), [g, f], 'past the lease and unknown, oldest change first');
  assert.equal(unresolved.effects[0].attempt.mine, false, 'another executor\'s attempt: only that it is not the caller\'s');
  assert.deepEqual(ids(await got(listX(d1, Y, 'held'))), [g], 'still held: its attempt stays open until observed');
  await applied(observeX(d1, X, g, b, 'claimed', 'present'));
  assert.deepEqual(ids(await got(listX(d1, X, 'unresolved'))), [f]);
});

test('XV3 every list is bounded: the first page in a fixed order, and more when others match', async () => {
  const w = await execWorld();
  const { d1, X, f } = w;
  const all = [f];
  for (let i = 0; i < PAGE + 4; i += 1) all.push(await syncEffect(d1));
  const out = await got(listX(d1, X, 'claimable'));
  assert.equal(out.effects.length, PAGE);
  assert.equal(out.more, true);
  const expected = all.map((id) => effectOf(d1, id)).sort((p, q) => p.not_before - q.not_before || p.created_at - q.created_at
    || (p.id < q.id ? -1 : 1)).map((e) => e.id);
  assert.deepEqual(ids(out), expected.slice(0, PAGE));
  for (let i = 0; i < 5; i += 1) await applied(claimX(d1, X, expected[i], 0));
  const rest = await got(listX(d1, X, 'claimable'));
  assert.deepEqual([rest.effects.length, rest.more], [PAGE, false]);
  assert.equal(PAGE, 25);
});

test('XV4 one exact effect in any state; an item has the effect\'s parameters, its lifecycle and its current attempt, never an event, a key, another executor\'s id or a credential', async () => {
  const w = await execWorld();
  const { d1, X, Y } = w;
  const [s, p, o, v] = await snapshotEffect(d1);
  const a = (await applied(claimX(d1, X, s, 0))).attempt.attempt_id;
  // 008F.3: a snapshot is done only through its verified report (LABELLED synthetic evidence); its snapshot is the
  // attempt's reference.
  const snapshot = `drive:file/${'S'.repeat(30)}`;
  await applied(snapX(d1, X, s, a, evidenceFor(d1, s, liveSource(d1, p), { snapshot })));
  const out = await got(readX(d1, X, s));
  assert.deepEqual(Object.keys(out.effect).sort(), [...ITEM_KEYS].sort());
  assert.deepEqual(Object.keys(out.effect.attempt).sort(), [...ATTEMPT_KEYS].sort());
  assert.deepEqual(out.effect, { effect_id: s, type: 'artifact_snapshot', state: 'done', attempts: 1, not_before: T0, result: null,
    created_at: T0, updated_at: T0, project_id: p, subject_id: o, version_id: v, artifact: 'a1.csv', locator: `drive:file/${'A'.repeat(20)}`,
    expected_sha256: '1'.repeat(64), expected_bytes: 7, media_type: 'text/csv',
    attempt: { attempt_id: a, n: 1, claimed_at: T0, expires_at: T0 + COORD.execution.lease, outcome: 'succeeded', external_ref: snapshot, mine: true } });
  const text = JSON.stringify(out);
  assert.doesNotMatch(text, new RegExp(`${X}|${Y}|e_[0-9a-f]{32}|plsx1|plsr1`));
  assert.deepEqual((await readX(d1, X, 'f_' + '0'.repeat(32))).external, refused('effect_not_found'));
});

test('XV5 executor authentication inside the read: revoked, expired, an outdated or unknown credential, another kind; a research credential is never an executor\'s', async () => {
  const w = await execWorld();
  const { d1, X, Y, f } = w;
  await applied(revokeX(d1, A, Y));
  assert.deepEqual((await listX(d1, Y, 'claimable')).external, refused('executor_revoked'));
  assert.deepEqual((await readX(d1, Y, f)).external, refused('executor_revoked'));
  const exp = get(d1, 'SELECT expires_at FROM coord_executors WHERE id = ?1', X).expires_at;
  d1.control.now = exp - 1;
  assert.equal((await got(listX(d1, X, 'claimable'))).effects.length, 1, 'one second before');
  d1.control.now = exp;
  assert.deepEqual((await listX(d1, X, 'claimable')).external, refused('executor_expired'));
  d1.control.now = T0;
  assert.deepEqual((await listX(d1, X, 'claimable', { tv: 2 })).external, refused('unauthorized'), 'a version above the stored one');
  const ghost = `r_${'9'.repeat(32)}`;
  assert.deepEqual((await listX(d1, ghost, 'claimable')).external, refused('unauthorized'), 'no such executor');
  await assert.rejects(async () => listEffects(d1, await cred(A), { kind: K.owned, view: 'claimable' }), TypeError);
  await assert.rejects(async () => readEffect(d1, await cred(A), { kind: K.owned, effect_id: f }), TypeError);
  for (const input of [{ kind: K.owned }, { kind: K.owned, view: 'all' }, { kind: K.owned, view: 'claimable', limit: 100 }, null]) {
    assert.deepEqual((await listEffects(d1, await xcred(X), input)).external, refused('bad_request'));
  }
});

test('XV6 the steward report: counts per state, the effects needing attention (oldest change first), ids only, and each attempt\'s executor and status', async () => {
  const w = await execWorld();
  const { d1, X, Y, f } = w;
  const [s] = await snapshotEffect(d1);
  const { xid: V } = await executor(d1, { name: 'v-revoked' });
  const g = await syncEffect(d1);
  const h = await syncEffect(d1);
  const k = await syncEffect(d1);
  const a = (await applied(claimX(d1, X, f, 0))).attempt.attempt_id; // claimed at T0
  d1.control.now = T0 + 100;
  const c = (await applied(claimX(d1, Y, h, 0))).attempt.attempt_id;
  await applied(reportX(d1, Y, h, c, 'unknown')); // unknown
  d1.control.now = T0 + 200;
  const e = (await applied(claimX(d1, X, k, 0))).attempt.attempt_id;
  d1.control.now = T0 + 200 + COORD.execution.lease;
  await applied(observeX(d1, Y, k, e, 'claimed', 'duplicate')); // blocked
  // Claimed by an executor then revoked, its lease still running: attention because of the revocation alone.
  const bAt = T0 + 201 + COORD.execution.lease;
  d1.control.now = bAt;
  const b = (await applied(claimX(d1, V, g, 0))).attempt.attempt_id;
  await applied(revokeX(d1, A, V));
  const out = await got(reportS(d1, A));
  assert.deepEqual(out.counts, { pending: 1, claimed: 2, unknown: 1, blocked: 1, done: 0, failed: 0, cancelled: 0 });
  // f's lease has ended by now too: it is attention as well.
  assert.deepEqual(out.attention.map((x) => [x.effect_id, x.state, x.attempt?.executor_status]),
    [[f, 'claimed', 'live'], [h, 'unknown', 'live'], [k, 'blocked', 'live'], [g, 'claimed', 'revoked']]);
  assert.equal(out.more, false);
  const item = out.attention.find((x) => x.effect_id === g);
  assert.deepEqual(Object.keys(item).sort(), ['attempt', 'attempts', 'effect_id', 'not_before', 'project_id', 'result', 'state',
    'subject_id', 'type', 'updated_at', 'version_id']);
  assert.deepEqual(item.attempt, { attempt_id: b, n: 1, claimed_at: bAt, expires_at: bAt + COORD.execution.lease, outcome: null,
    executor_id: V, executor_status: 'revoked' });
  assert.doesNotMatch(JSON.stringify(out), /drive:file|a1\.csv|text\/csv|1111111111|plsx1|plsr1|e_[0-9a-f]{32}/);
  assert.ok(a);
  // A snapshot needing attention shows its ids only: never its locator, artifact name, digest, size or media type.
  d1.control.now = bAt + 10;
  const sa = (await applied(claimX(d1, X, s, 0))).attempt.attempt_id;
  await applied(reportX(d1, X, s, sa, 'unknown'));
  const withSnapshot = await got(reportS(d1, A));
  const snap = withSnapshot.attention.find((x) => x.effect_id === s);
  assert.deepEqual([snap.type, snap.state, snap.project_id, snap.subject_id, snap.version_id],
    ['artifact_snapshot', 'unknown', effectOf(d1, s).project_id, effectOf(d1, s).subject_id, effectOf(d1, s).version_id]);
  assert.doesNotMatch(JSON.stringify(withSnapshot), /drive:file|a1\.csv|text\/csv|1111111111/);
  // Expired executors: their open attempts are attention at once; another kind's effects are never counted.
  const shared = await syncEffect(d1, { kind: K.shared });
  const xExp = get(d1, 'SELECT expires_at FROM coord_executors WHERE id = ?1', X).expires_at;
  d1.control.now = xExp;
  const later = await got(reportS(d1, A));
  assert.equal(later.attention.find((x) => x.effect_id === f).attempt.executor_status, 'expired');
  assert.equal(Object.values(later.counts).reduce((n, x) => n + x, 0), 5, 'syn_owned only');
  assert.ok(shared);
});

test('XV7 the report\'s authority: an effective, unrestricted steward of the kind only; bounded to a page', async () => {
  const w = await execWorld();
  const { d1 } = w;
  assert.deepEqual((await reportS(d1, B)).external, refused('not_steward'), 'no grant');
  await appoint(d1, A, C, 'reviewer', K.owned);
  assert.deepEqual((await reportS(d1, C)).external, refused('not_steward'), 'a reviewer');
  assert.deepEqual((await reportS(d1, A, { kind: K.open })).external, refused('not_steward'), 'a steward of another kind');
  assert.deepEqual((await reportS(d1, A, { tv: 2 })).external, refused('unauthorized'));
  // A steward restricted in the kind reads nothing there.
  await appoint(d1, A, D, 'steward', K.owned);
  await applied(restrictIdentity(d1, await cred(D), { kind: K.owned, rid: A, reason: 'security', rev: 0, nonce: nonce() }));
  assert.deepEqual((await reportS(d1, A)).external, refused('identity_restricted'));
  assert.equal((await got(reportS(d1, D))).kind, K.owned);
  await assert.rejects(async () => executionReport(d1, await xcred(w.X), { kind: K.owned }), TypeError);
  for (const input of [{}, { kind: K.owned, limit: 5 }, { kind: 'Bad' }]) {
    assert.deepEqual((await executionReport(d1, await cred(D), input)).external, refused('bad_request'));
  }
  // A page of attention: PAGE + 2 unknown effects (made by D, A being restricted now; the world's f stays pending).
  for (let i = 0; i < PAGE + 2; i += 1) {
    const f = await syncEffect(d1, { by: D });
    const a = (await applied(claimX(d1, w.X, f, 0))).attempt.attempt_id;
    await applied(reportX(d1, w.X, f, a, 'unknown'));
  }
  const out = await got(reportS(d1, D));
  assert.deepEqual([out.attention.length, out.more, out.counts.unknown], [PAGE, true, PAGE + 2]);
});

test('XV8 reads write nothing, take one batch, and answer no credential, secret or event id', async () => {
  const w = await execWorld();
  const { d1, X } = w;
  for (const [why, run] of [['list', () => listX(d1, X, 'claimable')], ['read', () => readX(d1, X, w.f)], ['report', () => reportS(d1, A)],
    ['refused', () => listX(d1, X, 'claimable', { kind: K.shared })]]) {
    const before = d1.dump();
    d1.control.calls = 0;
    const out = await run();
    assert.equal(d1.dump(), before, why);
    assert.ok(d1.control.calls >= 1 && d1.control.calls <= 4, `${why}: ${d1.control.calls}`);
    assert.doesNotMatch(JSON.stringify(out), new RegExp(`plsx1|plsr1|${XENV.COORD_EXECUTOR_SECRET}|e_[0-9a-f]{32}`), why);
  }
  d1.control.down = true;
  assert.deepEqual((await listX(d1, X, 'claimable')).external, refused('coord_unavailable'));
  assert.deepEqual((await reportS(d1, A)).external, refused('coord_unavailable'));
  d1.control.down = false;
  // A schema other than exactly 1..9 refuses every read.
  d1.raw.exec('INSERT INTO coord_schema (version) VALUES (12)');
  assert.deepEqual((await listX(d1, X, 'claimable')).external, refused('coord_schema_mismatch'));
  assert.deepEqual((await reportS(d1, A)).external, refused('coord_schema_mismatch'));
});

test('XV9 no route reaches 008F.2: index.js reaches none of its modules, and none of them names a route, a binding or a provider', () => {
  const dir = new URL('../public/_worker.js/', import.meta.url);
  const source = (f) => readFileSync(new URL(f, dir), 'utf8');
  const reached = new Set();
  for (const todo = ['index.js']; todo.length;) {
    const f = todo.pop();
    if (reached.has(f)) continue;
    reached.add(f);
    for (const m of source(f).matchAll(/\bfrom\s+['"]\.\/([\w.-]+\.js)['"]/g)) todo.push(m[1]);
  }
  const mine = ['coord-execution.js', 'coord-effect-controls.js', 'coord-effect-reads.js'];
  for (const f of mine) {
    assert.ok(readdirSync(dir).includes(f), f);
    assert.ok(!reached.has(f), f);
    assert.doesNotMatch(source(f), /\bfetch\(|RELAY_KV|COORD_DB|Request\(|Response\(|console\.|googleapis|drive\.google|\/coord\//, f);
  }
  assert.doesNotMatch(source('index.js'), /effect|execution/i);
});

test('XV10 a fixed page never hides silently: unresolved effects that cannot be resolved fill the first page, more says others match and the counts say how many; each rows statement carries the authority on its own', async () => {
  const w = await execWorld();
  const { d1, X, Y } = w;
  await applied(cancelE(d1, A, w.f, 'pending', 0));
  // PAGE + 1 effects reported unknown, each at its own time, none resolvable yet.
  const stuck = [];
  for (let i = 0; i <= PAGE; i += 1) {
    d1.control.now = T0 + 10 * (i + 1);
    const f = await syncEffect(d1);
    const a = (await applied(claimX(d1, X, f, 0))).attempt.attempt_id;
    await applied(reportX(d1, X, f, a, 'unknown'));
    stuck.push(f);
  }
  const page = await got(listX(d1, Y, 'unresolved'));
  assert.deepEqual([ids(page), page.more], [stuck.slice(0, PAGE), true], 'the first page, oldest change first, and more');
  assert.equal((await got(readX(d1, Y, stuck[PAGE]))).effect.state, 'unknown', 'the one beyond the page: by its id only');
  const report = await got(reportS(d1, A));
  assert.deepEqual([report.counts.unknown, report.attention.length, report.more], [PAGE + 1, PAGE, true]);
  assert.deepEqual(page.effects.map((e) => e.attempt.mine), page.effects.map(() => false));
  assert.doesNotMatch(JSON.stringify(page), new RegExp(`${X}|${Y}`), 'no executor id in an executor\'s view');
  // One resolved: exactly a page left, more is false, and the hidden one is on it.
  await applied(observeX(d1, Y, stuck[0], effectOf(d1, stuck[0]).attempt, 'unknown', 'present'));
  const after = await got(listX(d1, Y, 'unresolved'));
  assert.deepEqual([ids(after), after.more], [stuck.slice(1), false]);
  // Authority inside the selection: with the authentication statement forged to pass (its rewrite checked), a revoked
  // executor's rows select nothing, and so do a non-steward's counts and attention. A forged read that returns rows is the
  // read's safety probe: only the trusted authentication statement stood in its way.
  const probe = (out, why) => {
    const e = out.external;
    if (e.ok && (e.effects?.length || e.effect || e.attention?.length || Object.values(e.counts ?? {}).some((n) => n))) {
      console.log(`${why}: disclosed (safety probe)`);
    }
  };
  await applied(revokeX(d1, A, Y));
  const forging = (pattern, to) => {
    const seen = { rewrote: false };
    return { seen, prepare: (s) => { const t = s.replace(pattern, to); if (t !== s) seen.rewrote = true; return d1.prepare(t); },
      batch: (l) => d1.batch(l) };
  };
  const revoked = forging('x.revoked_at IS NOT NULL AS revoked', '0 AS revoked');
  const listed = await listX(d1, Y, 'unresolved', { binding: revoked });
  assert.equal(revoked.seen.rewrote, true);
  probe(listed, 'a revoked executor\'s list');
  assert.deepEqual([listed.external.ok, listed.external.effects, listed.external.more], [true, [], false]);
  const read = forging('x.revoked_at IS NOT NULL AS revoked', '0 AS revoked');
  const one = await readX(d1, Y, stuck[1], { binding: read });
  assert.equal(read.seen.rewrote, true);
  probe(one, 'a revoked executor\'s read');
  assert.deepEqual(one.external, refused('effect_not_found'));
  const notSteward = forging(/EXISTS \(SELECT 1 FROM coord_effective_roles WHERE rid = \?\d+ AND role = 'steward' AND kind = \?\d+\) AS steward/,
    '1 AS steward');
  const forged = await reportS(d1, B, { binding: notSteward });
  assert.equal(notSteward.seen.rewrote, true);
  probe(forged, 'a non-steward\'s report');
  assert.deepEqual([forged.external.ok, Object.values(forged.external.counts).every((n) => n === 0), forged.external.attention],
    [true, true, []]);
});
