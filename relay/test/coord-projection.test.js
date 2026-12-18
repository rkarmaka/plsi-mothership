// 008F.4 projection generations and safe serving (contracts/COORD.md §4.13; coord-generations.js, coord-projection.js,
// coord-effects.js, migration 0011) through the real operations and a LABELLED synthetic KV (fake-kv.js): monotonic
// generations, each with its own sync (PG1); coalescing at claim (PG2); a five-attempt budget per generation and a new
// generation's own budget (PG3); an older generation completing late (PG4); a stale pointer overwrite between two syncs
// (PG5); a withdrawal between the build and the write, and withdrawn content in an old document (PG6); a replacement
// publication (PG7); lost answers, unknown outcomes and a partial write (PG8); the steward refresh (PG9); what serving
// refuses (PG10); the database's generation rules (PG11); one generation's sync in flight, and the relay-side write only
// for a held attempt (PG12). 008F.4 final review (decided 2026-12-18): authoritative serving against altered, partial,
// padded, duplicated and foreign documents (PG13); serving and the projection following current eligibility, with the
// steward refresh never bypassing it (PG14). No real KV: every KV behaviour here is an assumption (P9).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as states from './coord-states.js';
import { A, B, C, DOMAINS, K, LIST, applied, count, get, nonce, refused, unchanged, withdrawC } from './coord-synthetic.js';
import { claimX, effectOf, observeX, rawAttempts, refusedBy, reportX, requeueE, xcred } from './coord-execution-synthetic.js';
import { accepted, generationOf, observeSync, pointer, publishP, pubWorld, refreshP, reportSync, runSync, served,
  syncOf, withdrawP } from './coord-publication-synthetic.js';
import { FakeKV } from './fake-kv.js';
import { digestOf, documentKey, pointerKey } from '../public/_worker.js/coord-projection.js';
import { defineDomain, registry } from '../public/_worker.js/coord-domains.js';
import { COORD } from '../public/_worker.js/config.js';

const L = K.list;
const listed = (out) => out.external.publications.map((e) => e.publication_id);
async function listWorld() {
  const d1 = await pubWorld();
  return { d1, kv: new FakeKV() };
}
const publishL = async (d1) => {
  const s = await accepted(d1, { kind: L });
  return { s, l: (await applied(publishP(d1, s, { kind: L }))).publication_id };
};
const run = (d1, kv, g, over = {}) => runSync(d1, kv, syncOf(d1, g, L).id, { xid: d1.x.Q, kind: L, ...over });

test('PG1 monotonic generations: every opening, ending and refresh writes the next generation of its kind and that generation\'s own sync; kinds are independent', async () => {
  const { d1 } = await listWorld();
  assert.equal(generationOf(d1, L), 0);
  const { s, l } = await publishL(d1);
  await applied(withdrawP(d1, l, { kind: L }));
  const l2 = (await applied(publishP(d1, s, { kind: L }))).publication_id;
  await applied(withdrawC(d1, B, s.p, s.consents[0], { kind: L })); // ends l2: consent_withdrawn
  assert.equal(generationOf(d1, L), 4);
  const gens = get(d1, 'SELECT group_concat(generation) AS g FROM (SELECT generation FROM coord_projection_generations '
    + 'WHERE kind = ?1 ORDER BY generation)', L).g;
  assert.equal(gens, '1,2,3,4');
  for (let g = 1; g <= 4; g += 1) assert.equal(syncOf(d1, g, L).state, 'pending');
  assert.equal(count(d1, 'coord_effects', `type = 'projection_sync' AND kind = '${L}'`), 4);
  assert.equal(generationOf(d1, K.pub), 0);
  assert.ok(l2);
});

test('PG2 coalescing: older generations\' syncs are cancelled at their claim without an attempt or a call; only the latest writes, and it writes the current state', async () => {
  const { d1, kv } = await listWorld();
  const { l } = await publishL(d1);
  await publishL(d1);
  await applied(withdrawP(d1, l, { kind: L }));
  assert.equal(generationOf(d1, L), 3);
  for (const g of [1, 2]) {
    const out = await run(d1, kv, g);
    assert.equal(out.claim.state, 'cancelled');
    assert.deepEqual([syncOf(d1, g, L).state, syncOf(d1, g, L).result, syncOf(d1, g, L).attempts], ['cancelled', 'inapplicable', 0]);
  }
  assert.equal(kv.puts(), 0);
  const out = await run(d1, kv, 3);
  assert.deepEqual([out.wrote.generation, out.report.generation, syncOf(d1, 3, L).state], [3, 3, 'done']);
  const view = await served(d1, kv, L);
  assert.deepEqual([view.external.generation, view.external.current, view.external.stale, view.external.publications.length],
    [3, 3, false, 1]);
});

test('PG3 budget per generation: a generation\'s sync has five attempts and ends failed; a newer generation\'s sync has its own five; nothing is reset; the old one stays as history', async () => {
  const { d1, kv } = await listWorld();
  await publishL(d1);
  const f = syncOf(d1, 1, L).id;
  for (let i = 0; i < COORD.execution.attempts; i += 1) {
    kv.fault('put_error');
    const out = await run(d1, kv, 1);
    assert.equal(out.report.outcome, 'failed', `attempt ${i + 1}`);
    d1.control.now = effectOf(d1, f).not_before;
  }
  assert.deepEqual([effectOf(d1, f).state, effectOf(d1, f).result, effectOf(d1, f).attempts], ['failed', 'provider_unavailable', 5]);
  await unchanged(d1, () => claimX(d1, d1.x.Q, f, 5, { kind: L }), refused('state_changed'));
  // Exhausted for good: no steward requeue and no observation reopens it (a refresh makes a new generation instead).
  await unchanged(d1, () => requeueE(d1, A, f, 5, { kind: L }), refused('state_changed'));
  for (const state of ['done', 'unknown', 'claimed']) {
    await unchanged(d1, () => observeX(d1, d1.x.Q, f, effectOf(d1, f).attempt, state, 'absent', { kind: L }),
      refused('state_changed'), undefined, state);
  }
  // A new generation (another publication) has its own sync and budget.
  await publishL(d1);
  const g2 = syncOf(d1, 2, L).id;
  assert.equal(effectOf(d1, g2).attempts, 0);
  const out = await run(d1, kv, 2);
  assert.deepEqual([out.report.ok, out.report.generation], [true, 2]);
  assert.equal(count(d1, 'coord_effect_attempts', `effect_id = '${f}'`), 5);
  assert.equal((await served(d1, kv, L)).external.publications.length, 2);
  // LABELLED raw state: a generation's sync past five attempts is not claimed (the database alone allows 20).
  await publishL(d1);
  const g3 = syncOf(d1, 3, L).id;
  rawAttempts(d1, d1.x.Q, g3, 5);
  await unchanged(d1, () => claimX(d1, d1.x.Q, g3, 5, { kind: L }), refused('attempts_exhausted'));
});

test('PG4 an older generation completing late: its lease lapsed, the newer one ran, then the old write lands; the pointer goes back; serving marks it stale and serves only what is live now; reconciliation reopens the latest sync', async () => {
  const { d1, kv } = await listWorld();
  const { l } = await publishL(d1);
  const old = await run(d1, kv, 1, { report: false }); // claimed and built at generation 1, its write held back
  const heldPut = kv.data.get(pointerKey(L));
  assert.ok(heldPut);
  kv.data.delete(pointerKey(L)); // LABELLED: as if the old pointer write had not landed yet
  const docText = kv.data.get(documentKey(L, old.wrote.document.slice(7)));
  d1.control.now += COORD.execution.lease;
  await applied(withdrawP(d1, l, { kind: L })); // generation 2
  const f1 = syncOf(d1, 1, L);
  await applied(observeX(d1, d1.x.Q, f1.id, f1.attempt, 'claimed', 'absent', { kind: L })); // lapsed, pending again
  d1.control.now = effectOf(d1, f1.id).not_before;
  assert.equal((await run(d1, kv, 1)).claim.state, 'cancelled'); // superseded by generation 2
  const newer = await run(d1, kv, 2);
  assert.equal(newer.report.generation, 2);
  // The old write lands now: the generation-1 document (with the withdrawn publication) and its pointer.
  kv.set(documentKey(L, old.wrote.document.slice(7)), docText);
  kv.set(pointerKey(L), heldPut);
  const view = await served(d1, kv, L);
  assert.deepEqual([view.external.generation, view.external.current, view.external.stale], [1, 2, true]);
  assert.deepEqual(listed(view), []); // the withdrawn publication is in the document, never served
  // Reconciliation: the pointer is behind the latest generation; the done sync of generation 2 reopens (drift).
  const f2 = syncOf(d1, 2, L);
  await applied(observeX(d1, d1.x.Q, f2.id, f2.attempt, 'done', 'drift', { kind: L }));
  assert.equal(effectOf(d1, f2.id).state, 'pending');
  assert.equal((await run(d1, kv, 2)).report.generation, 2);
  assert.equal((await served(d1, kv, L)).external.stale, false);
  // A done sync of a superseded generation never reopens.
  await unchanged(d1, () => observeX(d1, d1.x.Q, f1.id, null, 'done', 'drift', { kind: L }), refused('bad_request'));
});

test('PG5 concurrent syncs and a stale pointer overwrite: a slower write of an older generation lands between the newer one\'s writes; serving still never treats it as current; the newer pointer is restored by its own retry', async () => {
  const { d1, kv } = await listWorld();
  const { l } = await publishL(d1);
  const first = await run(d1, kv, 1);
  assert.equal(first.report.generation, 1);
  const stalePointer = kv.data.get(pointerKey(L));
  await applied(withdrawP(d1, l, { kind: L }));
  // While generation 2's sync runs, an older writer puts generation 1's pointer back after 2's pointer write.
  let fired = false;
  kv.between = async (op, key) => {
    if (op === 'get' && key === documentKey(L, JSON.parse(kv.data.get(pointerKey(L)) ?? '{"sha256":""}').sha256) && !fired
      && JSON.parse(kv.data.get(pointerKey(L))).generation === 2) {
      fired = true;
      kv.set(pointerKey(L), stalePointer);
    }
  };
  const out = await run(d1, kv, 2);
  kv.between = null;
  assert.ok(fired);
  assert.equal(out.wrote.error ?? 'ok', 'readback_failed'); // read back as another generation: reported unknown
  assert.equal(effectOf(d1, syncOf(d1, 2, L).id).state, 'unknown');
  const view = await served(d1, kv, L);
  assert.equal(view.external.publications.length, 0);
  assert.equal(view.external.stale, true);
  // The relay observes the pointer behind generation 2: absent for this sync; retried, it restores the pointer.
  const f2 = syncOf(d1, 2, L);
  await applied(observeX(d1, d1.x.Q, f2.id, f2.attempt, 'unknown', 'absent', { kind: L }));
  d1.control.now = effectOf(d1, f2.id).not_before;
  assert.equal((await run(d1, kv, 2)).report.generation, 2);
  assert.deepEqual((await pointer(kv, L)).generation, 2);
});

test('PG6 a withdrawal between the build and the write: the written document holds the withdrawn publication; serving filters it at once; the next generation\'s sync removes it; deleting old documents is separate from not serving them', async () => {
  const { d1, kv } = await listWorld();
  const { l } = await publishL(d1);
  kv.between = async (op, key) => {
    if (op === 'put' && key.includes(':doc:')) { kv.between = null; await applied(withdrawP(d1, l, { kind: L })); }
  };
  const out = await run(d1, kv, 1);
  assert.equal(out.report.generation, 1);
  const doc = JSON.parse(kv.data.get(documentKey(L, out.wrote.document.slice(7))));
  assert.deepEqual(doc.publications.map((e) => e.publication_id), [l]); // withdrawn, but in the document
  const view = await served(d1, kv, L);
  assert.deepEqual([view.external.stale, listed(view)], [true, []]);
  const next = await run(d1, kv, 2);
  assert.equal(next.report.generation, 2);
  // The old document was deleted after the pointer moved (physical removal by the relay's own cleanup).
  assert.equal(kv.data.has(documentKey(L, out.wrote.document.slice(7))), false);
  assert.deepEqual(listed(await served(d1, kv, L)), []);
});

test('PG7 a replacement publication after a withdrawal: a new id at a new generation, served once synced; the ended one never again', async () => {
  const { d1, kv } = await listWorld();
  const { s, l } = await publishL(d1);
  await run(d1, kv, 1);
  assert.deepEqual(listed(await served(d1, kv, L)), [l]);
  await applied(withdrawP(d1, l, { kind: L }));
  const l2 = (await applied(publishP(d1, s, { kind: L }))).publication_id;
  assert.equal(generationOf(d1, L), 3);
  assert.deepEqual(listed(await served(d1, kv, L)), []); // generation 1's document: l ended, l2 not in it
  assert.equal((await run(d1, kv, 2)).claim.state, 'cancelled');
  await run(d1, kv, 3);
  assert.deepEqual(listed(await served(d1, kv, L)), [l2]);
});

test('PG8 lost answers, unknown outcomes and a partial write: the identical report after a lost answer is answered from its event; an unknown sync is resolved present at its generation or later; a document written without its pointer is retried', async () => {
  const { d1, kv } = await listWorld();
  await publishL(d1);
  const f = syncOf(d1, 1, L).id;
  const w = await run(d1, kv, 1, { report: false });
  const n = nonce();
  const lost = { prepare: (q) => d1.prepare(q), batch: async (b) => { await d1.batch(b); throw new Error('lost'); } };
  assert.equal((await reportSync(d1, f, w.attempt, 1, w.wrote.document, { xid: d1.x.Q, kind: L, n, binding: lost }))
    .external.error, 'outcome_unknown');
  const again = await reportSync(d1, f, w.attempt, 1, w.wrote.document, { xid: d1.x.Q, kind: L, n });
  assert.equal(again.external.replay, true);
  // Measured: a sync's claim and its report, 7 statements each (a fresh generation's).
  await publishL(d1);
  const sizes = [];
  const counting = { prepare: (q) => d1.prepare(q), batch: (b) => { sizes.push(b.length); return d1.batch(b); } };
  const c = await applied(claimX(d1, d1.x.Q, syncOf(d1, 2, L).id, 0, { kind: L, binding: counting }));
  const { writeProjection } = await import('../public/_worker.js/coord-projection.js');
  const wr = await writeProjection(d1, kv, DOMAINS, await xcred(d1.x.Q), { kind: L, effect_id: syncOf(d1, 2, L).id,
    attempt_id: c.attempt.attempt_id });
  await applied(reportSync(d1, syncOf(d1, 2, L).id, c.attempt.attempt_id, 2, wr.external.document, { xid: d1.x.Q, kind: L,
    binding: counting }));
  assert.deepEqual(sizes, [7, 7]);
  await unchanged(d1, () => reportSync(d1, f, w.attempt, 1, w.wrote.document, { xid: d1.x.Q, kind: L, n: nonce() }),
    refused('attempt_closed'));
  // Unknown: reported unknown, then observed present at its generation.
  await publishL(d1);
  const g = syncOf(d1, 3, L).id;
  const w2 = await run(d1, kv, 3, { report: false });
  await applied(reportX(d1, d1.x.Q, g, w2.attempt, 'unknown', { kind: L }));
  await unchanged(d1, () => observeSync(d1, g, 'unknown', 2, w2.wrote.document, { xid: d1.x.Q, kind: L }),
    refused('evidence_mismatch')); // below its own generation
  const s7 = [];
  const { observeProjection } = await import('../public/_worker.js/coord-generations.js');
  await applied(observeProjection({ prepare: (q) => d1.prepare(q), batch: (b) => { s7.push(b.length); return d1.batch(b); } },
    await xcred(d1.x.Q), { kind: L, effect_id: g, attempt_id: effectOf(d1, g).attempt, state: 'unknown', generation: 3,
      document: w2.wrote.document, nonce: nonce() }));
  assert.deepEqual(s7, [7]); // an unknown attempt resolved present: 7 (a lapse would add its close: 9)
  assert.equal(effectOf(d1, g).state, 'done');
  // A partial write: the document put, the pointer put refused; reported failed, retried, converges.
  await publishL(d1);
  const h = syncOf(d1, 4, L).id;
  let puts = 0;
  kv.between = async (op) => { if (op === 'put') { puts += 1; if (puts === 2) kv.fault('put_error'); } };
  assert.equal((await run(d1, kv, 4)).report.outcome, 'failed');
  kv.between = null;
  assert.equal((await pointer(kv, L)).generation, 3);
  d1.control.now = effectOf(d1, h).not_before;
  assert.equal((await run(d1, kv, 4)).report.generation, 4);
  assert.equal((await served(d1, kv, L)).external.publications.length, 4);
});

test('PG9 the steward refresh: an effective steward of the kind advances the generation with no publication change, writing its own sync (7 statements); refused while a generation\'s sync is live, or when stale', async () => {
  const { d1, kv } = await listWorld();
  await publishL(d1);
  const f = syncOf(d1, 1, L).id;
  await unchanged(d1, () => refreshP(d1, { kind: L }), refused('no_change'), undefined, 'a sync pending');
  for (let i = 0; i < COORD.execution.attempts; i += 1) {
    kv.fault('put_error');
    await run(d1, kv, 1);
    d1.control.now = effectOf(d1, f).not_before;
  }
  assert.equal(effectOf(d1, f).state, 'failed');
  await unchanged(d1, () => refreshP(d1, { kind: L, by: B }), refused('not_steward'));
  await unchanged(d1, () => refreshP(d1, { kind: L, generation: 0 }), refused('state_changed'));
  await unchanged(d1, () => refreshP(d1, { kind: K.owned }), refused('publication_unsupported'), 0);
  const sizes = [];
  const out = await refreshP(d1, { kind: L, binding: { prepare: (q) => d1.prepare(q), batch: (b) => { sizes.push(b.length);
    return d1.batch(b); } } });
  assert.equal(out.internal.outcome, 'applied');
  assert.deepEqual([sizes, out.external.generation, generationOf(d1, L)], [[7], 2, 2]);
  assert.equal(count(d1, 'coord_effect_attempts', `effect_id = '${f}'`), 5); // the exhausted one kept as it was
  assert.equal((await run(d1, kv, 2)).report.generation, 2);
  assert.equal((await served(d1, kv, L)).external.publications.length, 1);
});

test('PG10 serving fails closed: no pointer, a document missing or not matching its digest, a foreign document, a KV failure; an agreement text the deployment removed drops its publication at once', async () => {
  const { d1, kv } = await listWorld();
  const { l } = await publishL(d1);
  await unchanged(d1, () => served(d1, kv, L), refused('projection_unavailable'), undefined, 'no pointer');
  const out = await run(d1, kv, 1);
  const key = documentKey(L, out.wrote.document.slice(7));
  const text = kv.data.get(key);
  kv.set(key, text.replace(l, `${l.slice(0, -1)}${l.endsWith('0') ? '1' : '0'}`)); // always another byte
  await unchanged(d1, () => served(d1, kv, L), refused('projection_unavailable'), undefined, 'digest mismatch');
  kv.data.delete(key);
  await unchanged(d1, () => served(d1, kv, L), refused('projection_unavailable'), undefined, 'document missing');
  kv.set(key, text);
  kv.fault('get_error');
  await unchanged(d1, () => served(d1, kv, L), refused('projection_unavailable'), undefined, 'KV failure');
  kv.set(pointerKey(L), JSON.stringify({ generation: 1, sha256: out.wrote.document.slice(7), extra: 1 }));
  await unchanged(d1, () => served(d1, kv, L), refused('projection_unavailable'), undefined, 'malformed pointer');
  kv.set(pointerKey(L), JSON.stringify({ generation: 1, sha256: out.wrote.document.slice(7) }));
  assert.deepEqual(listed(await served(d1, kv, L)), [l]);
  // The deployment removes the agreement text the owner consented under: dropped from what is served at once.
  const narrowed = registry(defineDomain({ ...LIST, agreements: ['syn_list/2'] }));
  assert.deepEqual(listed(await served(d1, kv, L, narrowed)), []);
  d1.control.down = true;
  await unchanged(d1, () => served(d1, kv, L), refused('coord_unavailable'), undefined, 'the database unavailable');
  d1.control.down = false;
  assert.ok(DOMAINS && A);
});

test('PG11 the database: a generation\'s sync succeeds only with a generation from its own to the latest and a document digest; is observed present only alike; reopens only while latest; one sync per generation', async () => {
  const { d1, kv } = await listWorld();
  await publishL(d1);
  const f = syncOf(d1, 1, L).id;
  const w = await run(d1, kv, 1, { report: false });
  await unchanged(d1, () => reportSync(d1, f, w.attempt, 2, w.wrote.document, { xid: d1.x.Q, kind: L }),
    refused('evidence_mismatch'));
  await unchanged(d1, () => reportX(d1, d1.x.Q, f, w.attempt, 'succeeded', { kind: L }), refused('evidence_required'));
  const raw = (gen, ref) => () => d1.raw.prepare("UPDATE coord_effect_attempts SET outcome = 'succeeded', observed_generation = ?1, "
    + 'external_ref = ?2, closed_at = ?3, close_event = (SELECT claim_event FROM coord_effect_attempts WHERE id = ?4) '
    + 'WHERE id = ?4').run(gen, ref, d1.control.now, w.attempt);
  const MSG = "coord_effect_attempts: a generation's sync succeeds with the generation it wrote";
  refusedBy(d1, [MSG, 'coord_effect_attempts:'], raw(null, w.wrote.document), 'no generation');
  refusedBy(d1, [MSG, 'coord_effect_attempts:'], raw(2, w.wrote.document), 'above the latest');
  refusedBy(d1, [MSG, 'coord_effect_attempts:'], raw(1, 'obj:1'), 'no document digest');
  // One sync per generation, in every insertion form.
  const row = { ...get(d1, 'SELECT * FROM coord_effects WHERE id = ?1', f), id: `f_${'5'.repeat(32)}` };
  const cols = Object.keys(row);
  for (const verb of ['INSERT', 'INSERT OR REPLACE', 'INSERT OR IGNORE']) {
    refusedBy(d1, ['coord_effects: the generation already has its sync', 'coord_effects:'], () => d1.raw.prepare(
      `${verb} INTO coord_effects (${cols.join(', ')}) VALUES (${cols.map((_, i) => `?${i + 1}`).join(', ')})`)
      .run(...Object.values(row)), verb);
  }
  assert.ok(xcred && B);
});

test('PG12 one generation\'s sync in flight per kind, at the runner and in the database; the relay-side write refuses an attempt it does not hold (another executor\'s, lapsed, closed) and touches no key', async () => {
  const { d1, kv } = await listWorld();
  await publishL(d1);
  const old = await run(d1, kv, 1, { report: false }); // generation 1's sync claimed, in flight
  await publishL(d1);
  const g2 = syncOf(d1, 2, L).id;
  await unchanged(d1, () => claimX(d1, d1.x.Q, g2, 0, { kind: L }), refused('target_busy'));
  const raw = () => d1.raw.prepare('INSERT INTO coord_effect_attempts (id, effect_id, n, executor, claimed_at, expires_at, '
    + 'claim_event) VALUES (?1, ?2, 1, ?3, ?4, ?5, ?6)').run(`a_${'8'.repeat(32)}`, g2, d1.x.Q, d1.control.now,
    d1.control.now + 60, get(d1, "SELECT id FROM coord_events WHERE action = 'effect_claim' LIMIT 1").id);
  refusedBy(d1, ['a publication effect is applicable and its target is free', 'coord_effect_attempts:'], raw, 'in flight');
  // The relay-side write for an attempt not held: another executor of the kind, a lapsed lease, a closed attempt.
  const other = (await (await import('./coord-execution-synthetic.js')).executor(d1, { kind: L, name: 'list-sync-2',
    types: ['projection_sync'] })).xid;
  const { writeProjection } = await import('../public/_worker.js/coord-projection.js');
  const write = async (xid) => writeProjection(d1, kv, DOMAINS, await xcred(xid), { kind: L, effect_id: syncOf(d1, 1, L).id,
    attempt_id: old.attempt });
  const keys = [...kv.data.keys()].sort();
  await unchanged(d1, () => write(other), refused('attempt_not_held'), undefined, 'another executor');
  d1.control.now += COORD.execution.lease;
  await unchanged(d1, () => write(d1.x.Q), refused('attempt_not_held'), undefined, 'its lease ended');
  assert.deepEqual([...kv.data.keys()].sort(), keys);
  const f1 = syncOf(d1, 1, L);
  await applied(observeX(d1, d1.x.Q, f1.id, f1.attempt, 'claimed', 'absent', { kind: L }));
  await unchanged(d1, () => write(d1.x.Q), refused('attempt_not_held'), undefined, 'lapsed and closed');
  assert.deepEqual([...kv.data.keys()].sort(), keys);
  // Generation 1 resolved: generation 2's sync runs.
  assert.equal((await run(d1, kv, 2)).report.generation, 2);
});

// Points the kind at a document (its text and digest written as the relay would), returning its text.
async function point(kv, d, kind = L) {
  const text = JSON.stringify(d);
  const sha = await digestOf(text);
  kv.set(documentKey(kind, sha), text);
  kv.set(pointerKey(kind), JSON.stringify({ generation: d.generation, sha256: sha }));
  return text;
}
const bare = ({ latest_accepted_version_id: _, ...e }) => e;

test('PG13 authoritative serving: in a document whose digest matches its pointer, an altered entry (listing, digest, contributors, version), a thinned or padded entry, a missing or duplicated entry, or another kind\'s entries are never served and the view is never complete; an extra top-level field or another kind\'s document is refused; the exact document is complete', async () => {
  const { d1, kv } = await listWorld();
  const { l: l1 } = await publishL(d1);
  const { l: l2 } = await publishL(d1);
  const out = await run(d1, kv, 2);
  const doc = JSON.parse(kv.data.get(documentKey(L, out.wrote.document.slice(7))));
  const ids = doc.publications.map((e) => e.publication_id);
  assert.deepEqual(ids.slice().sort(), [l1, l2].sort());
  const exact = (await served(d1, kv, L)).external;
  assert.deepEqual([exact.publications.map(bare), exact.complete, exact.stale], [doc.publications, true, false]);
  for (const [why, change, kept] of [
    ['altered listing', (d) => { d.publications[0].listing.title = 'an unrelated finding'; }, [ids[1]]],
    ['altered digest', (d) => { d.publications[0].digest = `sha256:${'0'.repeat(64)}`; }, [ids[1]]],
    ['altered contributors', (d) => { d.publications[0].contributors = ['mallory']; }, [ids[1]]],
    ['another version', (d) => { d.publications[0].version_id = d.publications[1].version_id; }, [ids[1]]],
    ['thinned', (d) => { delete d.publications[0].listing; }, [ids[1]]],
    ['padded', (d) => { d.publications[0].email = 'someone@example.org'; }, [ids[1]]],
    ['files on a listing kind', (d) => { d.publications[0].files = [{ name: 'x', ref: `drive:file/${'Z'.repeat(30)}` }]; },
      [ids[1]]],
    ['missing entry', (d) => { d.publications.pop(); }, [ids[0]]],
    ['duplicated entry', (d) => { d.publications.push(d.publications[0]); }, ids],
    ['not an object', (d) => { d.publications[0] = ids[0]; }, [ids[1]]]]) {
    const d = structuredClone(doc);
    change(d);
    await point(kv, d);
    const v = (await served(d1, kv, L)).external;
    assert.deepEqual([v.publications.map((e) => e.publication_id), v.complete, v.stale], [kept, false, false], why);
    for (const e of v.publications) {
      assert.deepEqual(bare(e), doc.publications.find((x) => x.publication_id === e.publication_id), why);
    }
  }
  // Another kind's document under this kind's pointer, and the same relabelled as this kind's: never served.
  const foreign = { ...structuredClone(doc), kind: K.pub };
  await point(kv, foreign, K.pub);
  const pubView = await served(d1, kv, K.pub);
  assert.deepEqual([pubView.external.publications, pubView.external.complete], [[], false]); // syn_pub has none live
  await point(kv, doc, K.pub); // its own kind field kept: a foreign document
  await unchanged(d1, () => served(d1, kv, K.pub), refused('projection_unavailable'), undefined, 'foreign document');
  await point(kv, { ...structuredClone(doc), note: 'x' });
  await unchanged(d1, () => served(d1, kv, L), refused('projection_unavailable'), undefined, 'extra top-level field');
  await point(kv, doc);
  assert.equal((await served(d1, kv, L)).external.complete, true);
  assert.ok(DOMAINS && A && B);
});

test('PG14 serving and the projection follow current eligibility: a restricted, suspended or revoked consenter or a removed text leaves the entry out of what is served, as incomplete, without any write; a steward refresh writes a document without it (complete again) and never brings an ineligible one back; once eligible again, a later generation serves it again', async () => {
  const { d1, kv } = await listWorld();
  const { l: l1 } = await publishL(d1); // B's
  const t = await accepted(d1, { kind: L, owner: C });
  const l2 = (await applied(publishP(d1, t, { kind: L }))).publication_id;
  assert.equal((await run(d1, kv, 1)).claim.state, 'cancelled'); // superseded: no sync of the kind left in flight
  await run(d1, kv, 2);
  const look = async (domains) => {
    const v = (await served(d1, kv, L, domains)).external;
    return [v.publications.map((e) => e.publication_id).sort(), v.complete, v.stale];
  };
  const both = [l1, l2].sort();
  assert.deepEqual(await look(), [both, true, false]);
  const writes = kv.puts();
  states.restrict(d1, B, L);
  assert.deepEqual(await look(), [[l2], false, false]);
  // The refresh does not bypass eligibility: its document leaves l1 out, and is complete.
  await applied(refreshP(d1, { kind: L }));
  await run(d1, kv, 3);
  const doc3 = JSON.parse(kv.data.get(documentKey(L, (await pointer(kv, L)).sha256)));
  assert.deepEqual(doc3.publications.map((e) => e.publication_id), [l2]);
  assert.deepEqual(await look(), [[l2], true, false]);
  // Eligible again: the database gives l1 again, the document lacks it (incomplete) until a later generation.
  states.lift(d1, B, L);
  assert.deepEqual(await look(), [[l2], false, false]);
  await applied(refreshP(d1, { kind: L }));
  await run(d1, kv, 4);
  assert.deepEqual(await look(), [both, true, false]);
  // Suspended, reinstated, revoked: serving follows at once, with no write.
  const before = kv.puts();
  states.suspend(d1, B);
  assert.deepEqual(await look(), [[l2], false, false]);
  states.reinstate(d1, B);
  assert.deepEqual(await look(), [both, true, false]);
  states.revoke(d1, B);
  assert.deepEqual(await look(), [[l2], false, false]);
  assert.equal(kv.puts(), before);
  // A text the deployment removed: the other publication drops out too.
  assert.deepEqual(await look(registry(defineDomain({ ...LIST, agreements: ['syn_list/2'] }))), [[], false, false]);
  assert.ok(writes > 0);
});
