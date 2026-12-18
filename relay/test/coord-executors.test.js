// Executor creation and revocation (008F.1; contracts/COORD.md §4.10; 008F Phase A F1 to F3): one event and exact rows
// for each, in 7 and 5 statements (EX1, EX7); the request's form and the secret, refused before the store (EX2); the
// exact steward authority, inside the transaction and by the database alone (EX3); names (EX4); the one id namespace of
// executors and research identities, with forced collisions in both directions, enrollment included (EX5); lost
// responses and replays, which never return the credential (EX6); a failure at every statement (EX7); revocation by any
// steward of the kind, exactly once, surviving the creator's grant (EX8); the 90-day lifetime (EX9); sources (EX10);
// the active-executor quota (EX11); a lost issuance response, then revocation and replacement (EX12). Kinds, ids, names
// and secrets are synthetic. Evidence: node:sqlite and Node's WebCrypto only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { A, B, C, D, E, ENV, K, S, appoint, appointP, applied, count, cred, get, losing, nonce, otherForms, project,
  refused, refusedWhole, rewriting, rows, unchanged, UNKNOWN, withDraw, withoutCheck, world } from './coord-synthetic.js';
import { DAY, XENV, bearerRequest, createX, executor, revokeX, xcred, xtoken } from './coord-execution-synthetic.js';
import { CURRENT, protectedChange } from '../public/_worker.js/coord-op.js';
import * as states from './coord-states.js';
import { createExecutor, revokeExecutor } from '../public/_worker.js/coord-executors.js';
import { executorCheck, executorCredential } from '../public/_worker.js/executor-auth.js';
import { renounceRole } from '../public/_worker.js/coord-roles.js';
import { issueStewardEnrollmentCode } from '../public/_worker.js/coord-issue.js';
import { enroll } from '../public/_worker.js/coord-enroll.js';
import { recoveryCommitment } from '../public/_worker.js/coord-codes.js';
import { COORD } from '../public/_worker.js/config.js';

const SEVEN = `r_${'07'.repeat(16)}`; // the id a draw made all 7s gives (withDraw)
const counting = (d1, seen) => ({ prepare: (s) => d1.prepare(s), batch: (l) => { seen.push(l.length); return d1.batch(l); } });
const grantOf = (d1, r, kind = K.owned) => get(d1, "SELECT id FROM coord_roles WHERE rid = ?1 AND kind = ?2 AND role = 'steward' "
  + 'AND ended_at IS NULL', r, kind)?.id;
const tables = (d1) => new Map(JSON.parse(d1.dump()));
// Every table but the named ones is exactly as before.
function onlyChanged(before, after, names) {
  for (const [t, r] of before) if (!names.includes(t)) assert.deepEqual(after.get(t), r, t);
}

test('EX1 an effective steward creates an executor: one event, the executor and its types, tied to it; the credential once; 7 statements', async () => {
  const d1 = await world();
  const before = tables(d1);
  const seen = [];
  const out = await createX(d1, A, { name: 'drive-1', types: ['artifact_snapshot', 'snapshot_share'], binding: counting(d1, seen) });
  assert.equal(out.internal.outcome, 'applied');
  assert.deepEqual(seen, [7]);
  const { executor_id: xid, credential: t, expires_at: exp } = out.external;
  assert.deepEqual(out.external, { ok: true, replay: false, kind: K.owned, executor_id: xid, name: 'drive-1',
    types: ['artifact_snapshot', 'snapshot_share'], expires_at: exp, credential: t });
  const ev = get(d1, "SELECT * FROM coord_events WHERE action = 'executor_create'");
  assert.deepEqual({ ...ev, id: null, key: null, fingerprint: null, attempt: null }, { id: null, key: null, fingerprint: null,
    attempt: null, at: ev.at, actor: A, action: 'executor_create', subject: null, kind: K.owned, role: 'steward', code_id: null,
    grant_id: grantOf(d1, A), commitment: null, restriction_id: null, suspension_id: null, gen: null, tv: null, voided: null,
    project_id: null, offer_id: null, membership_id: null, subject_id: null, version_id: null, digest: null, review_id: null,
    consent_id: null, decision_id: null, executor_id: xid, effect_id: null, attempt_id: null, source_id: null,
    verification_id: null, publication_id: null });
  assert.deepEqual(get(d1, 'SELECT * FROM coord_executors'), { id: xid, kind: K.owned, name: 'drive-1', tv: 1, types: 2,
    created_by: A, issuer_grant: grantOf(d1, A), created_at: ev.at, expires_at: ev.at + 90 * DAY, create_event: ev.id,
    revoked_at: null, revoke_event: null });
  assert.equal(exp, ev.at + 90 * DAY);
  assert.deepEqual(rows(d1, 'SELECT * FROM coord_executor_types ORDER BY type'), [
    { executor: xid, type: 'artifact_snapshot', create_event: ev.id }, { executor: xid, type: 'snapshot_share', create_event: ev.id }]);
  onlyChanged(before, tables(d1), ['coord_events', 'coord_executors', 'coord_executor_types']);
  // The credential is the executor's (version 1), stored nowhere, and works only in the executor's kind.
  const xc = await executorCredential(bearerRequest(t), XENV);
  assert.deepEqual({ ...xc }, { xid, tv: 1 });
  assert.equal(t, xtoken(xid, 1));
  const [, , sig] = t.split('.');
  assert.ok(!d1.dump().includes(t) && !d1.dump().includes(sig));
  assert.ok(executorCheck(xc, { scope: 'kind', kind: K.owned }));
  assert.equal(count(d1, 'coord_identities', `rid = '${xid}'`), 0);
});

test('EX2 the request form, the types and the secret are refused whole before any store call', async () => {
  const d1 = await world();
  const valid = { kind: K.owned, name: 'drive-1', types: ['projection_sync'], nonce: nonce() };
  const c = await cred(A);
  const { forms, reads } = otherForms(valid, { executor_id: `r_${'1'.repeat(32)}`, credential: 'x', tv: 1 });
  for (const [why, input] of forms) await refusedWhole(d1, () => createExecutor(d1, XENV, c, input), why);
  assert.equal(reads.n, 0);
  for (const [why, over] of [['empty types', { types: [] }], ['a duplicate type', { types: ['projection_sync', 'projection_sync'] }],
    ['types out of order', { types: ['projection_sync', 'artifact_snapshot'] }], ['an unknown type', { types: ['publish'] }],
    ['types as text', { types: 'projection_sync' }], ['a type with a space', { types: ['projection_sync '] }],
    ['five types', { types: ['artifact_snapshot', 'projection_sync', 'snapshot_share', 'snapshot_unshare', 'x'] }],
    ['a short name', { name: 'ab' }], ['a long name', { name: 'a'.repeat(33) }], ['an upper-case name', { name: 'Drive' }],
    ['a name with a dot', { name: 'drive.1' }], ['a bad kind', { kind: 'Syn' }], ['a bad nonce', { nonce: 'x' }]]) {
    await refusedWhole(d1, () => createExecutor(d1, XENV, c, { ...valid, ...over }), why);
  }
  for (const env of [ENV, { ...XENV, COORD_EXECUTOR_SECRET: ENV.RESEARCH_TOKEN_SECRET }, { ...XENV, COORD_EXECUTOR_SECRET: 'x' }]) {
    await unchanged(d1, () => createExecutor(d1, env, c, valid), refused('coord_not_configured'), 0);
  }
  const rvalid = { kind: K.owned, executor_id: `r_${'1'.repeat(32)}`, nonce: nonce() };
  const r = otherForms(rvalid, { name: 'x', types: [] });
  for (const [why, input] of r.forms) await refusedWhole(d1, () => revokeExecutor(d1, c, input), why);
  for (const over of [{ executor_id: `e_${'1'.repeat(32)}` }, { executor_id: 'r_x' }, { kind: 'Bad' }, { nonce: '' }]) {
    await refusedWhole(d1, () => revokeExecutor(d1, c, { ...rvalid, ...over }), JSON.stringify(over));
  }
});

test('EX3 only an effective steward of the kind, through its exact grant; the database refuses the rest on its own', async () => {
  const d1 = await world();
  await appoint(d1, A, C, 'reviewer', K.owned);
  const p = await project(d1, A);
  await appointP(d1, A, p, D, 'steward');
  for (const [why, by, kind, error] of [['a reviewer', C, K.owned, 'not_steward'], ['no role', B, K.owned, 'not_steward'],
    ['a project steward', D, K.owned, 'not_steward'], ['a steward of another kind', S, K.owned, 'not_steward'],
    ['an unregistered kind', A, 'syn_none', 'kind_unsupported'], ['a registered kind not initialized', A, K.fresh, 'not_steward']]) {
    await unchanged(d1, () => createX(d1, by, { kind }), refused(error), undefined, why);
  }
  // The runner's identity checks come first: a restricted, suspended, revoked or outdated steward is refused as such.
  await appoint(d1, A, B, 'steward', K.owned);
  states.restrict(d1, B, K.owned);
  await unchanged(d1, () => createX(d1, B), refused('identity_restricted'));
  states.liftAll(d1);
  await unchanged(d1, () => createX(d1, B, { tv: 2 }), refused('unauthorized'));
  states.suspend(d1, B);
  await unchanged(d1, () => createX(d1, B), refused('identity_suspended'));
  // Database alone: a guard without its steward check still cannot create an executor for a non-steward.
  const bypass = { prepare: (s) => d1.prepare(withoutCheck(/issuer\.grant_id IS NOT NULL/)(s)), batch: (l) => d1.batch(l) };
  await unchanged(d1, () => createX(d1, C, { binding: bypass }), UNKNOWN);
  // A steward who renounces can create no more (A remains the kind's steward).
  await appoint(d1, A, E, 'steward', K.owned);
  await applied(createX(d1, E));
  await applied(renounceRole(d1, await cred(E), { kind: K.owned, role: 'steward', grant_id: grantOf(d1, E), nonce: nonce() }));
  await unchanged(d1, () => createX(d1, E), refused('not_steward'));
});

test('EX4 names: a label unique in its kind for good, reusable in another kind; a revoked executor keeps its name', async () => {
  const d1 = await world();
  const { xid } = await executor(d1, { name: 'drive-1' });
  await unchanged(d1, () => createX(d1, A, { name: 'drive-1' }), refused('name_taken'));
  await applied(createX(d1, A, { name: 'drive-1', kind: K.shared }));
  await applied(revokeX(d1, A, xid));
  await unchanged(d1, () => createX(d1, A, { name: 'drive-1' }), refused('name_taken'));
});

test('EX5 one id namespace: a drawn executor id already an executor\'s or a research identity\'s, and an enrollment drawing an executor\'s, are id_collision', async () => {
  const d1 = await world();
  const first = await withDraw(1, () => createX(d1, A));
  assert.equal(first.external.executor_id, SEVEN);
  await unchanged(d1, () => withDraw(1, () => createX(d1, A)), refused('id_collision'));
  // A research identity holding the id an executor draws.
  const d2 = await world();
  states.addIdentity(d2, SEVEN, 'seven');
  await unchanged(d2, () => withDraw(1, () => createX(d2, A)), refused('id_collision'));
  // Enrollment drawing an existing executor's id: the same refusal as drawing an identity's.
  const code = (await applied(issueStewardEnrollmentCode(d1, await cred(A), { kind: K.owned, nonce: nonce() }))).code;
  const recovery = nonce();
  const req = { code, handle: 'newcomer', commitment: await recoveryCommitment(recovery), nonce: nonce() };
  await unchanged(d1, () => withDraw(1, () => enroll(d1, ENV, new Headers(), req)), refused('id_collision'));
  // With a fresh draw the same request enrolls, and the identity is not the executor.
  const ok = await applied(enroll(d1, ENV, new Headers(), req));
  assert.notEqual(ok.rid, SEVEN);
});

test('EX6 lost responses: the identical request is acknowledged with the executor\'s id, never its credential, while the steward is still one', async () => {
  const d1 = await world();
  const n = nonce();
  const lost = await createX(d1, A, { name: 'drive-1', nonce: n, binding: losing(d1) });
  assert.deepEqual(lost.external, UNKNOWN);
  const xid = get(d1, 'SELECT id FROM coord_executors').id;
  const again = await createX(d1, A, { name: 'drive-1', nonce: n });
  assert.equal(again.internal.outcome, 'replayed');
  assert.deepEqual(again.external, { ok: true, replay: true, kind: K.owned, executor_id: xid });
  assert.equal(count(d1, 'coord_executors'), 1);
  await unchanged(d1, () => createX(d1, A, { name: 'drive-2', nonce: n }), refused('request_reused'));
  // Revocation: lost, then acknowledged.
  const m = nonce();
  assert.deepEqual((await revokeX(d1, A, xid, { nonce: m, binding: losing(d1) })).external, UNKNOWN);
  assert.deepEqual((await revokeX(d1, A, xid, { nonce: m })).external, { ok: true, replay: true, kind: K.owned, executor_id: xid });
  // A replay needs current authority: once A is no steward of the kind, the committed request is refused.
  await appoint(d1, A, B, 'steward', K.owned);
  await applied(renounceRole(d1, await cred(A), { kind: K.owned, role: 'steward', grant_id: grantOf(d1, A), nonce: nonce() }));
  await unchanged(d1, () => createX(d1, A, { name: 'drive-1', nonce: n }), refused('not_steward'));
  await unchanged(d1, () => revokeX(d1, A, xid, { nonce: m }), refused('not_steward'));
});

test('EX7 a failure at every statement of creation (7) and revocation (5) leaves nothing; a defective effect aborts its change', async () => {
  const d1 = await world();
  for (let at = 1; at < 7; at += 1) {
    d1.control.between = (i) => { if (i === at) throw new Error('fail'); };
    try { await unchanged(d1, () => createX(d1, A, { name: `x-${at}` }), UNKNOWN, undefined, `create ${at}`); }
    finally { d1.control.between = null; }
  }
  const { xid } = await executor(d1);
  for (let at = 1; at < 5; at += 1) {
    d1.control.between = (i) => { if (i === at) throw new Error('fail'); };
    try { await unchanged(d1, () => revokeX(d1, A, xid), UNKNOWN, undefined, `revoke ${at}`); } finally { d1.control.between = null; }
  }
  // Defective statements, each caught before commit: one type fewer (its count assertion), another type than asked (the
  // exact-set post-condition), another expiry (the executor's post-condition).
  for (const [why, change] of [
    ['one type fewer', (s) => s.replace(/FROM json_each\((\?\d+)\) AS t,/, 'FROM (SELECT * FROM json_each($1) LIMIT 1) AS t,')],
    ['another type', (s) => s.replace('SELECT ev.executor_id, t.value, ev.id', "SELECT ev.executor_id, CASE t.key WHEN 0 THEN "
      + "'snapshot_unshare' ELSE t.value END, ev.id")],
    ['another expiry', (s) => s.replace(/ev\.at \+ (\?\d+), ev\.id FROM/, 'ev.at + $1 - 1, ev.id FROM')]]) {
    const binding = { prepare: (s) => d1.prepare(change(s)), batch: (l) => d1.batch(l) };
    const changed = [];
    const probe = { prepare: (s) => { if (change(s) !== s) changed.push(s); return d1.prepare(s); }, batch: () => { throw new Error('x'); } };
    await createX(d1, A, { binding: probe });
    assert.equal(changed.length, 1, `${why}: the rewrite applies`);
    const before = d1.dump();
    const out = await createX(d1, A, { binding, types: ['artifact_snapshot', 'projection_sync'] });
    // Safety probe: a defective statement that commits means nothing in the transaction stopped it.
    if (out.internal.outcome !== 'unknown') console.log(`${why}: committed (safety probe)`);
    assert.deepEqual(out.external, UNKNOWN, why);
    assert.equal(d1.dump(), before, why);
  }
  // One type more than asked: refused by its count assertion and by the database's declared-count seal alike.
  const more = (s) => s.replace(/FROM json_each\((\?\d+)\) AS t,/, "FROM (SELECT value FROM json_each($1) UNION ALL SELECT "
    + "'snapshot_unshare' AS value) AS t,");
  await unchanged(d1, () => createX(d1, A, { binding: rewriting(d1, more), types: ['projection_sync'] }), UNKNOWN, undefined,
    'one type more');
  // LABELLED BOUNDARY, not a guarantee: with the post-condition statement made true, another expiry within the 90-day cap
  // and another type in place of one asked for commit. The database knows the cap, the fixed type list and the declared
  // count, never the intended expiry or set: those two rest on the operation's own statements and post-conditions
  // (trusted code). One type fewer is still refused there, by its count assertion.
  const POST = 'INSERT INTO coord_assert (ok) SELECT NOT EXISTS (SELECT 1 FROM coord_events ';
  const postless = (change) => (s) => (s.startsWith(POST) ? s.replace('(ok) SELECT NOT EXISTS', '(ok) SELECT 1 OR NOT EXISTS')
    : change(s));
  const early = await applied(createX(d1, A, { binding: rewriting(d1, postless((s) => s.replace(/ev\.at \+ (\?\d+), ev\.id FROM/,
    'ev.at + $1 - 1, ev.id FROM'))) }));
  const row = get(d1, 'SELECT created_at, expires_at FROM coord_executors WHERE id = ?1', early.executor_id);
  assert.equal(row.expires_at - row.created_at, COORD.ttl.executor - 1);
  const swapped = await applied(createX(d1, A, { types: ['artifact_snapshot', 'projection_sync'], binding: rewriting(d1,
    postless((s) => s.replace('SELECT ev.executor_id, t.value, ev.id', "SELECT ev.executor_id, CASE t.key WHEN 0 THEN "
      + "'snapshot_unshare' ELSE t.value END, ev.id"))) }));
  assert.deepEqual(rows(d1, 'SELECT type FROM coord_executor_types WHERE executor = ?1 ORDER BY type', swapped.executor_id)
    .map((r) => r.type), ['projection_sync', 'snapshot_unshare']);
  await unchanged(d1, () => createX(d1, A, { types: ['artifact_snapshot', 'projection_sync'], binding: rewriting(d1,
    postless((s) => s.replace(/FROM json_each\((\?\d+)\) AS t,/, 'FROM (SELECT * FROM json_each($1) LIMIT 1) AS t,'))) }),
  UNKNOWN, undefined, 'one type fewer, by the count assertion alone');
});

test('EX8 revocation: any effective steward of the kind, the exact executor, once; it survives the end of its creator\'s grant', async () => {
  const d1 = await world();
  await appoint(d1, A, B, 'steward', K.owned);
  const { xid } = await executor(d1);
  const other = (await executor(d1, { kind: K.shared })).xid;
  // A's grant ends: the executor stays live, and B, another steward, revokes it.
  await applied(renounceRole(d1, await cred(A), { kind: K.owned, role: 'steward', grant_id: grantOf(d1, A), nonce: nonce() }));
  assert.equal(get(d1, 'SELECT revoked_at FROM coord_executors WHERE id = ?1', xid).revoked_at, null);
  await unchanged(d1, () => revokeX(d1, A, xid), refused('not_steward'));
  await unchanged(d1, () => revokeX(d1, B, other), refused('executor_not_found')); // syn_shared's, named in syn_owned
  await unchanged(d1, () => revokeX(d1, B, `r_${'1'.repeat(32)}`), refused('executor_not_found'));
  await unchanged(d1, () => revokeX(d1, B, B), refused('executor_not_found')); // a research identity is no executor
  const seen = [];
  const out = await applied(revokeX(d1, B, xid, { binding: counting(d1, seen) }));
  assert.deepEqual(seen, [5]);
  assert.deepEqual(out, { ok: true, replay: false, kind: K.owned, executor_id: xid });
  const ev = get(d1, "SELECT * FROM coord_events WHERE action = 'executor_revoke'");
  assert.deepEqual([ev.actor, ev.kind, ev.executor_id, ev.grant_id, ev.role, ev.subject], [B, K.owned, xid, grantOf(d1, B), 'steward', null]);
  const x = get(d1, 'SELECT revoked_at, revoke_event FROM coord_executors WHERE id = ?1', xid);
  assert.deepEqual(x, { revoked_at: ev.at, revoke_event: ev.id });
  await unchanged(d1, () => revokeX(d1, B, xid), refused('already_revoked'));
  // The database alone: a guard without its checks cannot revoke a revoked executor, nor by a non-steward.
  const bypass = (re) => ({ prepare: (s) => d1.prepare(withoutCheck(re)(s)), batch: (l) => d1.batch(l) });
  await unchanged(d1, () => revokeX(d1, B, xid, { binding: bypass(/x\.revoked_at IS NULL/) }), UNKNOWN);
  const live = (await executor(d1, { by: B })).xid;
  await unchanged(d1, () => revokeX(d1, C, live, { binding: bypass(/issuer\.grant_id IS NOT NULL/) }), UNKNOWN);
});

test('EX9 the lifetime: 90 days from creation, capped by the database; an expired executor may still be revoked', async () => {
  const d1 = await world();
  assert.equal(COORD.ttl.executor, 90 * DAY);
  const { xid, expires_at: exp } = await executor(d1);
  d1.control.now = exp + 1;
  await applied(revokeX(d1, A, xid));
  // A creation whose statement asks for one second more than 90 days is refused by the database: nothing is written.
  const longer = (s) => s.replace(/ev\.at \+ (\?\d+), ev\.id FROM/, 'ev.at + $1 + 1, ev.id FROM')
    .replace(/x\.expires_at = ev\.at \+ (\?\d+)/, 'x.expires_at = ev.at + $1 + 1');
  const seen = [];
  await createX(d1, A, { binding: { prepare: (s) => { if (longer(s) !== s) seen.push(s); return d1.prepare(s); },
    batch: () => { throw new Error('x'); } } });
  assert.equal(seen.length, 2); // the executor's insert and the post-condition
  const binding = { prepare: (s) => d1.prepare(longer(s)), batch: (l) => d1.batch(l) };
  await unchanged(d1, () => createX(d1, A, { binding }), UNKNOWN);
});

test('EX10 sources: coord-executors.js imports, no logging, network, clock or conflict clause, off every route, within 300 lines', () => {
  const dir = new URL('../public/_worker.js/', import.meta.url);
  const source = (f) => readFileSync(new URL(f, dir), 'utf8');
  const imports = (f) => [...source(f).matchAll(/from\s+['"]\.\/([\w.-]+)['"]/g)].map((m) => m[1]).sort();
  assert.deepEqual(imports('coord-executors.js'), ['config.js', 'coord-codes.js', 'coord-effects.js', 'coord-fields.js',
    'coord-ids.js', 'coord-issue.js', 'coord-op.js', 'executor-auth.js', 'research-auth.js']);
  assert.deepEqual(imports('executor-auth.js'), ['coord-keys.js', 'http.js', 'sign.js']);
  // (008F.4 final review) The share applicability at claim reads a publication's current standing.
  assert.deepEqual(imports('coord-effects.js'), ['coord-eligibility.js', 'coord-ids.js', 'coord-op.js']);
  for (const f of ['coord-executors.js', 'executor-auth.js', 'coord-effects.js']) {
    assert.doesNotMatch(source(f), /console\.|\bfetch\(|RELAY_KV|Date\.now|\bOR\s+(IGNORE|REPLACE)\b|ON\s+CONFLICT|REPLACE\s+INTO/i, f);
    assert.doesNotMatch(source(f), /unixepoch\(\s*[^)\s]|\b(datetime|julianday|strftime)\(/i, f);
    assert.ok(source(f).split('\n').length <= 300, f);
  }
  assert.doesNotMatch(source('coord-executors.js'), /\bBOOTSTRAP\b|\bENROLLMENT\b|\bOPERATOR\b/);
  const reached = new Set();
  for (const todo = ['index.js']; todo.length;) {
    const f = todo.pop();
    if (reached.has(f)) continue;
    reached.add(f);
    for (const m of source(f).matchAll(/\bfrom\s+['"]\.\/([\w.-]+\.js)['"]/g)) todo.push(m[1]);
  }
  assert.ok(reached.has('relay.js'));
  for (const f of ['coord-executors.js', 'executor-auth.js', 'coord-effects.js']) assert.ok(!reached.has(f), f);
});

test('EX11 the active-executor quota: 10 per kind, counted inside the creating transaction; revocation and expiry free a place; kinds apart; a replay takes none; a refusal or failure changes nothing', async () => {
  const d1 = await world();
  assert.equal(COORD.quota.executorsPerKind, 10);
  const active = (kind = K.owned) => count(d1, 'coord_executors', `kind = '${kind}' AND revoked_at IS NULL AND expires_at > ${d1.control.now}`);
  const t0 = 1_900_000_000;
  d1.control.now = t0;
  const first = [];
  for (let i = 0; i < 5; i += 1) first.push((await executor(d1, { name: `early-${i}` })).xid);
  d1.control.now = t0 + 100;
  for (let i = 0; i < 4; i += 1) await executor(d1, { name: `late-${i}` });
  // A failure at a statement of the tenth leaves its place free.
  d1.control.between = (i) => { if (i === 4) throw new Error('fail'); };
  try { await unchanged(d1, () => createX(d1, A, { name: 'tenth' }), UNKNOWN); } finally { d1.control.between = null; }
  assert.equal(active(), 9);
  // The tenth, its response lost; the identical request is acknowledged even at the quota, and takes no second place.
  const n = nonce();
  assert.deepEqual((await createX(d1, A, { name: 'tenth', nonce: n, binding: losing(d1) })).external, UNKNOWN);
  assert.equal(active(), 10);
  assert.equal((await createX(d1, A, { name: 'tenth', nonce: n })).internal.outcome, 'replayed');
  assert.equal(count(d1, 'coord_executors'), 10);
  // The eleventh is refused, changing nothing; a non-steward is refused as such first; another kind has its own ten.
  await unchanged(d1, () => createX(d1, A, { name: 'eleventh' }), refused('executor_quota'));
  await unchanged(d1, () => createX(d1, A, { name: 'early-0' }), refused('executor_quota'), undefined, 'before name_taken');
  await unchanged(d1, () => createX(d1, B, { name: 'eleventh' }), refused('not_steward'));
  for (let i = 0; i < 10; i += 1) await applied(createX(d1, A, { kind: K.shared, name: `shared-${i}` }));
  await unchanged(d1, () => createX(d1, A, { kind: K.shared, name: 'shared-10' }), refused('executor_quota'));
  // Revocation frees one place, kept as history.
  await applied(revokeX(d1, A, first[0]));
  await applied(createX(d1, A, { name: 'eleventh' }));
  await unchanged(d1, () => createX(d1, A, { name: 'twelfth' }), refused('executor_quota'));
  // Expiry frees the places of the four early ones still live (created at t0), and no more.
  d1.control.now = t0 + 90 * DAY;
  assert.equal(active(), 6);
  for (let i = 0; i < 4; i += 1) await applied(createX(d1, A, { name: `renewed-${i}` }));
  await unchanged(d1, () => createX(d1, A, { name: 'renewed-4' }), refused('executor_quota'));
  assert.equal(count(d1, 'coord_executors', `kind = '${K.owned}'`), 15); // every executor still recorded
  // Competing requests, each its own transaction: at one place left, one of three applies.
  await applied(revokeX(d1, A, get(d1, "SELECT id FROM coord_executors WHERE name = 'renewed-0'").id));
  const race = await Promise.all(['race-0', 'race-1', 'race-2'].map((name) => createX(d1, A, { name })));
  assert.deepEqual(race.map((o) => o.external.ok ? 'applied' : o.external.error).sort(),
    ['applied', 'executor_quota', 'executor_quota']);
  assert.equal(active(), 10);
  // The guard's quota check removed (a defective guard): the post-condition refuses the eleventh before commit.
  const bypass = rewriting(d1, withoutCheck(/revoked_at IS NULL AND expires_at > clock\.now\) </));
  const before = d1.dump();
  const over = await createX(d1, A, { name: 'race-3', binding: bypass });
  // Safety probe: the quota has no database rule, so a commit here means nothing in the transaction stopped it.
  if (over.internal.outcome !== 'unknown') console.log('quota bypass: committed (safety probe)');
  assert.deepEqual(over.external, UNKNOWN);
  assert.equal(d1.dump(), before);
});

test('EX12 a lost issuance response: the replay answers the id, never the credential; the steward revokes that executor and installs a replacement under a new id; the lost credential is refused', async () => {
  const d1 = await world();
  const n = nonce();
  assert.deepEqual((await createX(d1, A, { name: 'drive-1', nonce: n, binding: losing(d1) })).external, UNKNOWN);
  const lost = get(d1, 'SELECT id FROM coord_executors').id;
  const lostToken = xtoken(lost, 1); // what the lost response carried: never stored, never answered again
  const replay = await createX(d1, A, { name: 'drive-1', nonce: n });
  assert.equal(replay.internal.outcome, 'replayed');
  assert.deepEqual(replay.external, { ok: true, replay: true, kind: K.owned, executor_id: lost });
  assert.ok(!JSON.stringify(replay).includes(lostToken.split('.')[2]) && !JSON.stringify(replay).includes('plsx1'));
  // A probe change by an executor principal (LABELLED: it stands in for 008F.2's operations and writes nothing).
  const touch = async (xc) => protectedChange(d1, { action: 'effect_observe', by: executorCheck(xc, { scope: 'kind', kind: K.owned }),
    nonce: nonce(), params: {}, values: { f: `f_${'8'.repeat(32)}` }, event: { executor_id: '@actor_xid', effect_id: '@f' },
    effects: [{ rows: 0, sql: `UPDATE coord_kinds SET kind = coord_kinds.kind FROM ${CURRENT} AND 0` }] });
  assert.equal((await touch(await xcred(lost))).outcome, 'applied', 'the lost credential worked until revoked');
  await applied(revokeX(d1, A, lost));
  const replacement = await applied(createX(d1, A, { name: 'drive-2' }));
  assert.notEqual(replacement.executor_id, lost);
  assert.notEqual(replacement.credential, lostToken);
  assert.equal((await touch(await executorCredential(bearerRequest(replacement.credential), XENV))).outcome, 'applied');
  const before = d1.dump();
  const refusedLost = await touch(await xcred(lost));
  assert.deepEqual([refusedLost.outcome, refusedLost.error], ['refused', 'executor_revoked']);
  assert.equal(d1.dump(), before);
  // The earlier executor stays recorded, revoked, with its creation and its one action.
  assert.equal(count(d1, 'coord_events', `executor_id = '${lost}'`), 3); // its creation, its probe, its revocation
  assert.ok(get(d1, 'SELECT revoked_at FROM coord_executors WHERE id = ?1', lost).revoked_at !== null);
});
