// Lower-bound time checks (009B; 009A finding M1): a guard check that becomes true as time passes (a retry time reached,
// a lease ended, an executor expired out of the quota) can fail at the guard's clock reading and hold at the
// diagnosis's, one second later, as D1 reads the clock once per statement. The runner then answers that check's own
// refusal, nothing written, never coord_inconsistent (CK1-CK4); a guard that refuses while every check holds, with no
// clock to explain it, is still inconsistent (CK5). The earlier reading explains exactly one second and only a refusal
// (009B final review): two seconds stay inconsistent (CK6); a change committed at the boundary is applied and replayed,
// never a refusal (CK7); the guard decides on its own reading and upper bounds (credential expiry) are never read
// early (CK8); a failed store call stays outcome_unknown (CK9); a committed change is never a refusal, even when the
// store misreports its row counts (CK10). Evidence: node:sqlite, the clock moved by the fake between statements.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { A, ENV, cred, get, losing, nonce, refused, rewriting, sha, unchanged } from './coord-synthetic.js';
import { claimX, createX, effectOf, execWorld, executor, observeX, reportX } from './coord-execution-synthetic.js';
import { observeSync, pubWorld, runSync, syncOf, generationOf, refreshP } from './coord-publication-synthetic.js';
import { FakeKV } from './fake-kv.js';
import { rotateCredential } from '../public/_worker.js/coord-rotate.js';

// The clock moves by one second after the guard (statement 0), before the diagnosis (statement 1).
async function ticking(d1, run) {
  d1.control.between = (i) => { if (i === 1) d1.control.now += 1; };
  try { return await run(); } finally { d1.control.between = null; }
}

test('CK1 a claim one second before its retry time: effect_not_due, nothing written, even when the second turns inside the batch', async () => {
  const { d1, X, f } = await execWorld();
  const c = await applied(d1, claimX(d1, X, f, 0));
  await reportX(d1, X, f, c.attempt.attempt_id, 'failed', { failure: 'provider_unavailable' });
  d1.control.now = effectOf(d1, f).not_before - 1;
  await unchanged(d1, () => ticking(d1, () => claimX(d1, X, f, 1)), refused('effect_not_due'));
});

test('CK2 an observation one second before the lease ends: lease_active, even across the second', async () => {
  const { d1, X, f } = await execWorld();
  const c = await applied(d1, claimX(d1, X, f, 0));
  d1.control.now = c.attempt.expires_at - 1;
  await unchanged(d1, () => ticking(d1, () => observeX(d1, X, f, c.attempt.attempt_id, 'claimed', 'absent')),
    refused('lease_active'));
});

test('CK3 a projection observation one second before the lease ends: lease_active, even across the second', async () => {
  const d1 = await pubWorld();
  await applied(d1, refreshP(d1));
  const f = syncOf(d1, generationOf(d1)).id;
  const run = await runSync(d1, new FakeKV(), f, { report: false });
  d1.control.now = get(d1, 'SELECT expires_at FROM coord_effect_attempts WHERE id = ?1', run.attempt).expires_at - 1;
  await unchanged(d1, () => ticking(d1, () => observeSync(d1, f, 'claimed', 1, `sha256:${'a'.repeat(64)}`)), refused('lease_active'));
});

test('CK4 an executor creation while the earliest executor expires: executor_quota, even across the second', async () => {
  const { d1 } = await execWorld();
  d1.control.now += 100;
  for (let i = 0; i < 8; i += 1) await executor(d1, { name: `quota-${i}` });
  d1.control.now = get(d1, "SELECT min(expires_at) AS e FROM coord_executors WHERE kind = 'syn_owned'").e - 1;
  await unchanged(d1, () => ticking(d1, () => createX(d1, A, { name: 'one-more' })), refused('executor_quota'));
});

test('CK5 a guard that refuses while every check holds, with no lower-bound check to explain it, is still inconsistent', async () => {
  const { d1, X, f } = await execWorld();
  d1.control.now += 10; // every lower-bound check holds a second earlier too: no clock explains the refusal
  const before = d1.dump();
  const broken = rewriting(d1, (sql) => (sql.startsWith('INSERT INTO coord_events') ? `${sql} AND 0` : sql));
  const out = await claimX(d1, X, f, 0, { binding: broken });
  assert.deepEqual([out.internal.outcome, out.external.error], ['inconsistent', 'coord_inconsistent']);
  assert.equal(d1.dump(), before);
  // Without a tick, the same refusals as before (the lower-bound reading is only an explanation).
  const ok = await claimX(d1, X, f, 0);
  assert.equal(ok.internal.outcome, 'applied');
});

// A claim one second before the effect's retry time, with the clock moved by `step` seconds between statement 0 and 1.
async function dueSoon() {
  const { d1, X, f } = await execWorld();
  const c = await applied(d1, claimX(d1, X, f, 0));
  await reportX(d1, X, f, c.attempt.attempt_id, 'failed', { failure: 'provider_unavailable' });
  return { d1, X, f, due: effectOf(d1, f).not_before };
}
async function stepping(d1, step, run) {
  d1.control.between = (i) => { if (i === 1) d1.control.now += step; };
  try { return await run(); } finally { d1.control.between = null; }
}

test('CK6 the earlier reading explains one second only: two seconds between the guard and the diagnosis leave a refusal no reading explains, coord_inconsistent, nothing written', async () => {
  const { d1, X, f, due } = await dueSoon();
  d1.control.now = due - 1;
  const before = d1.dump();
  const out = await stepping(d1, 2, () => claimX(d1, X, f, 1));
  assert.deepEqual([out.internal.outcome, out.external.error], ['inconsistent', 'coord_inconsistent']);
  assert.equal(d1.dump(), before);
});

test('CK7 a change committed at the boundary is applied, never a refusal: the diagnosis reads the committed event\'s own time; a lost answer is outcome_unknown and the identical request is answered from the event across a tick', async () => {
  const { d1, X, f, due } = await dueSoon();
  d1.control.now = due;
  const out = await stepping(d1, 1, () => claimX(d1, X, f, 1));
  assert.equal(out.internal.outcome, 'applied', JSON.stringify(out.external));
  assert.deepEqual([out.internal.event.at, out.external.attempt.claimed_at], [due, due]);
  const b = await dueSoon();
  b.d1.control.now = b.due;
  const n = nonce();
  const lost = await claimX(b.d1, b.X, b.f, 1, { binding: losing(b.d1), n });
  assert.deepEqual([lost.internal.outcome, lost.external.error], ['unknown', 'outcome_unknown']);
  assert.equal(effectOf(b.d1, b.f).state, 'claimed', 'it committed');
  const dump = b.d1.dump();
  const again = await stepping(b.d1, 1, () => claimX(b.d1, b.X, b.f, 1, { n }));
  assert.deepEqual([again.internal.outcome, again.external.replay, again.external.attempt.claimed_at],
    ['replayed', true, b.due]);
  assert.equal(b.d1.dump(), dump);
});

test('CK8 the guard decides on its own reading: only the diagnosis carries the earlier reading, of lower-bound checks only; a credential expiring in the guard\'s second is refused across a tick, one valid in it claims with its lease ending at the expiry', async () => {
  const { d1, X, f, due } = await dueSoon();
  d1.control.now = due + 10;
  const seen = [];
  const watching = { prepare: (q) => { seen.push(q); return d1.prepare(q); }, batch: (l) => d1.batch(l) };
  await applied(d1, claimX(d1, X, f, 1, { binding: watching }));
  const guard = seen.find((q) => q.startsWith('INSERT INTO coord_events'));
  const diagnosis = seen.find((q) => q.startsWith('SELECT ') && q.includes('AS ev_mine'));
  assert.ok(guard.includes('(f.not_before <= clock.now)') && !guard.includes('early'), 'the guard reads its own clock');
  assert.ok(diagnosis.includes('f.not_before <= early.now') && diagnosis.includes('clock.now - 1 AS now'));
  assert.equal((diagnosis.match(/early\.now/g) ?? []).length, 1, 'one lower-bound check, read early once');
  // Credential expiry is an upper bound: never read early.
  const g = await dueSoon();
  const expires = get(g.d1, 'SELECT expires_at FROM coord_executors WHERE id = ?1', g.X).expires_at;
  g.d1.control.now = expires;
  await unchanged(g.d1, () => stepping(g.d1, 1, () => claimX(g.d1, g.X, g.f, 1)), refused('executor_expired'));
  g.d1.control.now = expires - 1;
  const ok = await stepping(g.d1, 1, () => claimX(g.d1, g.X, g.f, 1));
  assert.deepEqual([ok.internal.outcome, ok.external.attempt.expires_at], ['applied', expires]);
});

test('CK9 a store failure inside the batch at the boundary stays outcome_unknown, never a refusal, and writes nothing', async () => {
  const { d1, X, f, due } = await dueSoon();
  d1.control.now = due - 1;
  const before = d1.dump();
  d1.control.between = (i) => {
    if (i === 1) { d1.control.now += 1; throw new Error('D1_ERROR: network connection lost'); }
  };
  let out;
  try { out = await claimX(d1, X, f, 1); } finally { d1.control.between = null; }
  assert.deepEqual([out.internal.outcome, out.external.error], ['unknown', 'outcome_unknown']);
  assert.equal(d1.dump(), before);
});

// A store that commits the batch but reports no row changed (a platform defect): the guard reads as not applied.
const blind = (d1) => ({ prepare: (q) => d1.prepare(q),
  batch: async (l) => (await d1.batch(l)).map((r) => ({ ...r, meta: { ...r.meta, changes: 0 } })) });

test('CK10 a committed change is never answered as a refusal: with a store reporting no row changed after commit, a claim at its retry time across a tick and a credential rotation, which consumes its own actor\'s credential, are coord_inconsistent', async () => {
  const { d1, X, f, due } = await dueSoon();
  d1.control.now = due;
  const c = await stepping(d1, 1, () => claimX(d1, X, f, 1, { binding: blind(d1) }));
  assert.deepEqual([c.internal.outcome, c.external.error], ['inconsistent', 'coord_inconsistent']);
  assert.equal(effectOf(d1, f).state, 'claimed', 'it committed');
  const tv = get(d1, 'SELECT tv FROM coord_identities WHERE rid = ?1', A).tv;
  const r = await stepping(d1, 1, async () => rotateCredential(blind(d1), ENV, await cred(A, tv),
    { tv, gen: 0, commitment: sha(nonce()), nonce: nonce() }));
  assert.deepEqual([r.internal.outcome, r.external.error], ['inconsistent', 'coord_inconsistent']);
  assert.equal(get(d1, 'SELECT tv FROM coord_identities WHERE rid = ?1', A).tv, tv + 1, 'it committed');
});

async function applied(d1, promise) {
  const out = await promise;
  assert.equal(out.internal.outcome, 'applied', JSON.stringify(out.external));
  return out.external;
}
