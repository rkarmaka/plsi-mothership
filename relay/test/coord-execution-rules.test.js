// Migration 0009 (008F.1) over the node:sqlite D1 fake: its place, objects and text, and 0001 to 0008 byte for byte
// (XR1); its precondition (XR2); the principal partition and the shape of the execution events (XR3); executors and
// the one id namespace (XR4); executor types (XR5); the producer registry (XR6); effect insertion (XR7); every effect
// transition (XR8), attempt (XR9) and observation (XR10) rule, through 008F.2's batch layouts written by hand; foreign
// keys keeping executors out of every scientific and administrative record (XR11); taken keys in every insertion form
// (XR12); each lifecycle rule alone (XR13); attempts outstanding across revocation, expiry and replacement (XR14).
// LABELLED SYNTHETIC: raw SQL stands in for 008F.2's operations, a defective statement or a bypassed guard;
// none of it is an execution operation. Each refused row breaks the rule named and is checked against that rule's own
// message beside a positive control (the valid change accepted, then rolled back); where a row must break two rules,
// either message is accepted and the rule alone is shown with the other dropped. Evidence: node:sqlite only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fakeD1, migrations, MIGRATIONS } from './d1.js';
import { A, B, C, D, K, S, appoint, appointP, applied, cred, doc, get, nonce, project, rows, subjectS } from './coord-synthetic.js';
import { accepts, claimX, executor, insertRow, outboxWorld, producing, refusedBy, registerProducer, revokeX, syntheticProducer,
  without } from './coord-execution-synthetic.js';
import { evidenceFor, liveSource, snapX, sourced } from './coord-artifact-synthetic.js';
import * as states from './coord-states.js';
import { newId } from '../public/_worker.js/coord-ids.js';
import { SCHEMA_VERSION } from '../public/_worker.js/coord.js';
import { outbox } from '../public/_worker.js/coord-effects.js';
import { renounceRole } from '../public/_worker.js/coord-roles.js';

const MIGRATION = readFileSync(new URL('0009_executors_outbox.sql', MIGRATIONS), 'utf8');
const T0 = 1_700_000_000;
function migrated(n) {
  const db = fakeD1({ migrate: false });
  for (const f of migrations().slice(0, n)) db.raw.exec(readFileSync(new URL(f, MIGRATIONS), 'utf8'));
  return db;
}
const named = (db, type) => rows(db, "SELECT name, sql FROM sqlite_master WHERE type = ?1 AND name LIKE 'coord_%' ORDER BY name", type);
const run = (db, sql, ...v) => db.raw.prepare(sql).run(...v);
const now = (db) => get(db, 'SELECT unixepoch() AS t').t;
// A raw event, valid in every column the caller does not name.
function event(db, fields) {
  const e = { id: newId('e'), key: randomBytes(32).toString('hex'), fingerprint: randomBytes(32).toString('hex'),
    attempt: randomUUID(), at: now(db), ...fields };
  insertRow(db, 'coord_events', e);
  return e;
}
const MSG = {
  shape: 'coord_events: an execution field or actor outside', fresh: 'coord_events: an executor or attempt event already',
  xFresh: 'coord_executors: id, event or name already taken', xSpace: 'coord_executors: the id is a research identity',
  iSpace: 'coord_identities: the id is an executor', xMatch: 'coord_executors: a new executor is live',
  xAuth: 'coord_executors: created under an effective steward grant', xFixed: 'coord_executors: only the revocation fields',
  xOnce: 'coord_executors: an update revokes a live executor, once', xRevoke: 'coord_executors: a revocation matches',
  xDelete: 'coord_executors: never deleted', tFresh: 'coord_executor_types: the executor already has the type',
  tMatch: 'coord_executor_types: written by its executor', tSeal: 'coord_executor_types: no more types',
  pFresh: 'coord_effect_producers: already registered', fFresh: 'coord_effects: id taken, or the event already created',
  fInit: 'coord_effects: a new effect is pending', fMatch: 'coord_effects: a new effect matches a producing event',
  fExec: 'coord_effects: an executor creates no effect', fShape: 'coord_effects: a publication or generation field outside',
  fScope: 'coord_effects: a share or unshare matches its publication',
  fDecl: 'coord_effects: a snapshot copies one reference', fLoc: 'coord_effects: a locator is drive:file',
  fFixed: 'coord_effects: only the lifecycle fields change', fMove: 'coord_effects: a change is one allowed transition',
  aFresh: 'coord_effect_attempts: id, claim or number taken', aMatch: 'coord_effect_attempts: a new attempt is open',
  aScope: 'coord_effect_attempts: by a live executor scoped', aFixed: 'coord_effect_attempts: only the result fields',
  aOnce: 'coord_effect_attempts: an update closes an open attempt', aClose: 'coord_effect_attempts: a closed attempt is the current',
  oFresh: 'coord_effect_observations: the event already recorded', oMatch: 'coord_effect_observations: an observation matches',
  oScope: 'coord_effect_observations: by a live executor scoped', oFixed: 'coord_effect_observations: append-only',
  check: 'CHECK constraint failed', fk: 'FOREIGN KEY constraint failed', unique: 'UNIQUE constraint failed',
};

test('XR1 0009 applies after 0008 and records version 9; 0001 to 0008 are unedited; its objects exactly; nothing earlier replaced', () => {
  for (const [f, digest] of [['0001_coord_schema.sql', 'd355d8b1e976386956b893f872a0444f524c7d5aa1769d34bff26ca3e31f102a'],
    ['0002_research_identity.sql', '5b65396c9525b305bb5b0f0c7cdff13c7e8103ca00f2b32afce111c35e168621'],
    ['0003_enrollment_roles.sql', '3592498b165b3b8740a324402b083ea8a7da83d6bd5779a1668b03e7bffc5c58'],
    ['0004_identity_lifecycle.sql', '7c395dbac931f2590849d65400bbca4a7d9c762889b007e5f058781dfced6967'],
    ['0005_projects_membership.sql', 'ac650ab9396414b404bbee7c66081fb3d88f648a3407906c455ff8bd938045de'],
    ['0006_project_roles.sql', '42dbded9bdfc5babb066a962307c7753d6c3e3cc7100607a1151c83c4f1ba6c2'],
    ['0007_subjects_versions.sql', '17368475bf2ca9d204733376cee6f7e4805ebffee6b0b282c31e7543600ac8fd'],
    ['0008_reviews_consent_decisions.sql', 'c043f93dcbf5f7733ad7f1e0c347d64f1f2614e830b2f5bd5361d2e66a157b70']]) {
    assert.equal(createHash('sha256').update(readFileSync(new URL(f, MIGRATIONS))).digest('hex'), digest, f);
  }
  // The migration list up to 0009 (0010's test, coord-artifact-rules.test.js, pins the whole list, the schema version
  // and 0009's bytes, as each latest migration's test does).
  assert.deepEqual(migrations().slice(0, 9), ['0001_coord_schema.sql', '0002_research_identity.sql', '0003_enrollment_roles.sql',
    '0004_identity_lifecycle.sql', '0005_projects_membership.sql', '0006_project_roles.sql', '0007_subjects_versions.sql',
    '0008_reviews_consent_decisions.sql', '0009_executors_outbox.sql']);
  assert.ok(SCHEMA_VERSION >= 9);
  const [v8, v9] = [migrated(8), migrated(9)];
  assert.deepEqual(rows(v9, 'SELECT version FROM coord_schema ORDER BY version').map((r) => r.version), [1, 2, 3, 4, 5, 6, 7, 8, 9]);
  const added = (type) => named(v9, type).map((r) => r.name).filter((n) => !named(v8, type).some((r) => r.name === n));
  assert.deepEqual(added('table'), ['coord_effect_attempts', 'coord_effect_observations', 'coord_effect_producers',
    'coord_effects', 'coord_executor_types', 'coord_executors']);
  assert.deepEqual(added('view'), []);
  assert.deepEqual(added('index'), ['coord_effect_attempts_open', 'coord_effect_observations_effect', 'coord_effects_claimable',
    'coord_effects_per_event', 'coord_effects_version', 'coord_events_claim', 'coord_events_executor',
    'coord_events_executor_end', 'coord_events_report']);
  assert.deepEqual(added('trigger'), ['coord_effect_attempts_close_matches', 'coord_effect_attempts_close_once',
    'coord_effect_attempts_fixed', 'coord_effect_attempts_insert_fresh', 'coord_effect_attempts_insert_matches',
    'coord_effect_attempts_no_delete', 'coord_effect_attempts_scope', 'coord_effect_observations_fixed',
    'coord_effect_observations_insert_fresh', 'coord_effect_observations_insert_matches', 'coord_effect_observations_no_delete',
    'coord_effect_observations_scope', 'coord_effect_producers_fixed', 'coord_effect_producers_insert_fresh',
    'coord_effect_producers_no_delete', 'coord_effects_declared', 'coord_effects_fixed', 'coord_effects_insert_fresh',
    'coord_effects_insert_initial', 'coord_effects_insert_matches', 'coord_effects_locator', 'coord_effects_no_delete',
    'coord_effects_not_by_executor', 'coord_effects_staged', 'coord_effects_transition', 'coord_events_execution_fresh',
    'coord_events_execution_shape', 'coord_executor_types_complete', 'coord_executor_types_fixed',
    'coord_executor_types_insert_fresh', 'coord_executor_types_insert_matches', 'coord_executor_types_no_delete',
    'coord_executors_authority', 'coord_executors_fixed', 'coord_executors_insert_fresh', 'coord_executors_insert_matches',
    'coord_executors_namespace', 'coord_executors_no_delete', 'coord_executors_revoke_matches', 'coord_executors_revoke_once',
    'coord_identities_namespace']);
  for (const t of added('table')) assert.equal(get(v9, 'SELECT strict FROM pragma_table_list WHERE name = ?1', t).strict, 1, t);
  // Every earlier object keeps its exact definition; coord_events gains three columns; no rule is replaced.
  for (const type of ['table', 'view', 'index', 'trigger']) {
    const after = new Map(named(v9, type).map((r) => [r.name, r.sql]));
    for (const { name, sql } of named(v8, type)) {
      assert.ok(after.has(name), name);
      if (name !== 'coord_events') assert.equal(after.get(name), sql, name);
    }
  }
  const cols = (db, t) => rows(db, `SELECT name FROM pragma_table_info('${t}')`).map((c) => c.name);
  assert.deepEqual(cols(v9, 'coord_events'), [...cols(v8, 'coord_events'), 'executor_id', 'effect_id', 'attempt_id']);
  // The text: the precondition first; no kind, no producer, no time function; nothing written to an earlier table but the
  // actions, the assertion and the schema version; no DROP; no verification, publication, snapshot or task table.
  assert.ok(MIGRATION.indexOf('INSERT INTO coord_assert') < MIGRATION.indexOf('INSERT INTO coord_actions'));
  assert.doesNotMatch(MIGRATION, /INSERT INTO coord_kinds|INSERT INTO coord_effect_producers|unixepoch|\b(datetime|julianday|strftime|date|time)\(|CURRENT_(TIME|DATE|TIMESTAMP)/i);
  assert.deepEqual([...new Set([...MIGRATION.matchAll(/(?:INSERT INTO|(?<!BEFORE )UPDATE|DELETE FROM) (\w+)/g)].map((m) => m[1]))].sort(),
    ['coord_actions', 'coord_assert', 'coord_schema']);
  assert.doesNotMatch(MIGRATION, /\bDROP\b/);
  assert.doesNotMatch(MIGRATION, /CREATE (TABLE|VIEW) \w*(publi|verif|snapshot|projection|task|ticket|consent|review|decision)/i);
  assert.deepEqual(rows(v9, "SELECT action FROM coord_actions WHERE action GLOB 'e*' AND action NOT IN ('enroll') ORDER BY action")
    .map((r) => r.action), ['effect_cancel', 'effect_claim', 'effect_observe', 'effect_report', 'effect_requeue',
    'executor_create', 'executor_revoke']);
  assert.equal(get(v9, 'SELECT count(*) AS n FROM coord_effect_producers').n, 0);
});

test('XR2 0009 runs only over exactly version 8: on another version it aborts first and changes nothing', () => {
  for (const n of [7, 9]) {
    const db = migrated(n);
    const before = db.dump();
    assert.throws(() => db.raw.exec(MIGRATION), /coord_assert/);
    assert.equal(db.dump(), before, `over version ${n}`);
  }
});

// A world with an executor X (artifact_snapshot and projection_sync, syn_owned), a second one Y (projection_sync only),
// a third Z of syn_shared, and one pending projection_sync effect f, created by the synthetic producer.
async function execWorld() {
  const d1 = await outboxWorld();
  const X = (await executor(d1, { name: 'x-both' })).xid;
  const Y = (await executor(d1, { name: 'y-sync', types: ['projection_sync'] })).xid;
  const Z = (await executor(d1, { name: 'z-shared', kind: K.shared })).xid;
  assert.equal((await syntheticProducer(d1, A)).outcome, 'applied');
  const f = get(d1, "SELECT id FROM coord_effects WHERE type = 'projection_sync'").id;
  return { d1, X, Y, Z, f };
}
const xev = (d1, x, action, f, extra = {}) => event(d1, { actor: x, action, kind: K.owned, executor_id: x, effect_id: f, ...extra });
const steward = (d1, action, f, extra = {}) => event(d1, { actor: A, action, kind: K.owned, role: 'steward',
  grant_id: d1.grants.owned, effect_id: f, ...extra });
const effectOf = (d1, f) => get(d1, 'SELECT * FROM coord_effects WHERE id = ?1', f);
const attemptOf = (d1, a) => get(d1, 'SELECT * FROM coord_effect_attempts WHERE id = ?1', a);
// 008F.2's layouts, by hand. claim: the event, the attempt, the effect. Each step can be replaced to break one rule.
function claim(d1, x, f, { a = newId('a'), lease = 900, n, at, set = '' } = {}) {
  const e = xev(d1, x, 'effect_claim', f, { attempt_id: a, ...(at === undefined ? {} : { at }) });
  insertRow(d1, 'coord_effect_attempts', { id: a, effect_id: f, n: n ?? effectOf(d1, f).attempts + 1, executor: x,
    claimed_at: e.at, expires_at: e.at + lease, claim_event: e.id });
  run(d1, `UPDATE coord_effects SET state = 'claimed', attempts = attempts + 1, attempt = ?2, updated_at = ?3, last_event = ?4${set} `
    + 'WHERE id = ?1', f, a, e.at, e.id);
  return { e, a };
}
function report(d1, x, f, a, outcome, { failure = null, ref = null, state, result = null, notBefore } = {}) {
  const e = xev(d1, x, 'effect_report', f, { attempt_id: a });
  run(d1, 'UPDATE coord_effect_attempts SET outcome = ?2, failure = ?3, external_ref = ?4, closed_at = ?5, close_event = ?6 '
    + 'WHERE id = ?1', a, outcome, failure, ref, e.at, e.id);
  const to = state ?? { succeeded: 'done', unknown: 'unknown', failed: 'failed' }[outcome];
  run(d1, 'UPDATE coord_effects SET state = ?2, result = ?3, not_before = coalesce(?4, not_before), updated_at = ?5, '
    + 'last_event = ?6 WHERE id = ?1', f, to, to === 'failed' ? (result ?? failure) : result, notBefore ?? null, e.at, e.id);
  return e;
}
function observe(d1, x, f, { attempt = null, result = 'present', lapse = false, state, effectResult = null, notBefore } = {}) {
  const e = xev(d1, x, 'effect_observe', f, { attempt_id: attempt });
  insertRow(d1, 'coord_effect_observations', { event: e.id, effect_id: f, attempt_id: attempt, executor: x, result,
    observed_at: e.at });
  if (lapse) run(d1, "UPDATE coord_effect_attempts SET outcome = 'lapsed', closed_at = ?2, close_event = ?3 WHERE id = ?1", attempt, e.at, e.id);
  if (state) {
    run(d1, 'UPDATE coord_effects SET state = ?2, result = ?3, not_before = coalesce(?4, not_before), updated_at = ?5, '
      + 'last_event = ?6 WHERE id = ?1', f, state, effectResult, notBefore ?? null, e.at, e.id);
  }
  return e;
}
const moveBy = (d1, f, e, set, ...v) => run(d1, `UPDATE coord_effects SET ${set}, updated_at = ?2, last_event = ?3 WHERE id = ?1`,
  f, e.at, e.id, ...v);

test('XR3 the principal partition: an executor acts only in its three actions, live, unexpired and of its kind; no other actor does; each field to its own actions', async () => {
  const { d1, X, Z, f } = await execWorld();
  const actions = rows(d1, 'SELECT action FROM coord_actions ORDER BY action').map((r) => r.action);
  const own = ['effect_claim', 'effect_observe', 'effect_report'];
  // Positive control: a valid observation event of X's.
  accepts(d1, () => xev(d1, X, 'effect_observe', f));
  // An executor as the actor of every other action is refused; with the earlier shape rules dropped, by this rule alone.
  const earlier = ['coord_events_lifecycle_shape', 'coord_events_project_shape', 'coord_events_science_shape',
    'coord_events_artifact_shape', // 0010's (008F.3) too: its source actions need a source_id
    'coord_events_publication_shape']; // 0011's (008F.4) too: its publication actions need a publication_id and a grant
  for (const action of actions.filter((x) => !own.includes(x))) {
    refusedBy(d1, [MSG.shape, 'coord_events: a lifecycle field', 'coord_events: a project field', 'coord_events: a scientific field',
      'coord_events: a source or verification field', 'coord_events: a publication field'],
      () => event(d1, { actor: X, action, kind: K.owned }), action);
    assert.ok(without(d1, earlier, () => event(d1, { actor: X, action, kind: K.owned })).includes(MSG.shape), `${action}, alone`);
  }
  assert.equal(without(d1, earlier, () => event(d1, { actor: A, action: 'subject_create', kind: K.owned })), 'ok',
    'a research actor, the same row');
  // No research identity, bootstrap or operator is the actor of an executor action.
  for (const actor of [A, 'bootstrap', 'operator', `r_${'3'.repeat(32)}`]) {
    for (const action of own) {
      const row = () => event(d1, { actor, action, kind: K.owned, executor_id: actor, effect_id: f,
        attempt_id: action === 'effect_report' ? newId('a') : null });
      refusedBy(d1, [MSG.shape, 'coord_events: a lifecycle field'], row, `${actor} ${action}`);
      assert.ok(without(d1, 'coord_events_lifecycle_shape', row).includes(MSG.shape), `${actor} ${action}, alone`);
    }
  }
  // The executor's own events: executor_id is the actor, of the actor's kind, with no subject, role, grant, code or
  // commitment; a report names its attempt.
  for (const [why, extra] of [['executor_id another executor', { executor_id: Z }], ['executor_id missing', { executor_id: null }],
    ['another kind', { kind: K.shared }], ['a subject', { subject: A }], ['a role', { role: 'steward' }],
    ['a grant', { grant_id: d1.grants.owned }], ['no effect', { effect_id: null }]]) {
    refusedBy(d1, MSG.shape, () => xev(d1, X, 'effect_observe', f, extra), why);
  }
  refusedBy(d1, MSG.shape, () => xev(d1, X, 'effect_report', f), 'a report names its attempt');
  accepts(d1, () => xev(d1, X, 'effect_claim', f), 'a claim may start no attempt (an inapplicable effect)');
  // A revoked or expired executor is the actor of nothing.
  await applied(revokeX(d1, A, Z, { kind: K.shared }));
  refusedBy(d1, MSG.shape, () => event(d1, { actor: Z, action: 'effect_observe', kind: K.shared, executor_id: Z, effect_id: f }), 'revoked');
  const exp = get(d1, 'SELECT expires_at FROM coord_executors WHERE id = ?1', X).expires_at;
  refusedBy(d1, MSG.shape, () => xev(d1, X, 'effect_observe', f, { at: exp }), 'at its expiry');
  accepts(d1, () => xev(d1, X, 'effect_observe', f, { at: exp - 1 }), 'just before');
  // Steward actions: a research identity in a kind, role steward, a grant; executor_create/revoke name their target and
  // effect_cancel/requeue their effect; nothing else carries those fields.
  const target = `r_${'4'.repeat(32)}`;
  accepts(d1, () => event(d1, { actor: A, action: 'executor_create', kind: K.owned, role: 'steward', grant_id: d1.grants.owned,
    executor_id: target }));
  for (const [why, fields] of [['no target', { executor_id: null }], ['no grant', { grant_id: null }], ['another role', { role: 'reviewer' }],
    ['no kind', { kind: null }], ['itself as target', { executor_id: A }], ['an effect', { effect_id: f }], ['an attempt', { attempt_id: newId('a') }],
    ['a subject', { subject: B }], ['the operator', { actor: 'operator' }]]) {
    refusedBy(d1, [MSG.shape, 'coord_events: a lifecycle field'], () => event(d1, { actor: A, action: 'executor_create', kind: K.owned,
      role: 'steward', grant_id: d1.grants.owned, executor_id: target, ...fields }), why);
  }
  accepts(d1, () => steward(d1, 'effect_cancel', f));
  refusedBy(d1, MSG.shape, () => steward(d1, 'effect_cancel', null), 'cancel names its effect');
  refusedBy(d1, MSG.shape, () => steward(d1, 'effect_requeue', f, { executor_id: X }), 'requeue names no executor');
  // The new fields on an earlier action: refused.
  for (const fields of [{ executor_id: X }, { effect_id: f }, { attempt_id: newId('a') }]) {
    refusedBy(d1, MSG.shape, () => event(d1, { actor: A, action: 'project_create', kind: K.owned, project_id: newId('p'), ...fields }),
      JSON.stringify(fields));
  }
  // One create and one revoke event per executor, one claim and one report per attempt, in every insertion form.
  const a = newId('a');
  xev(d1, X, 'effect_claim', f, { attempt_id: a });
  for (const tail of ['', ' ON CONFLICT DO NOTHING']) {
    for (const verb of ['INSERT', 'INSERT OR REPLACE', 'INSERT OR IGNORE']) {
      refusedBy(d1, MSG.fresh, () => insertRow(d1, 'coord_events', { id: newId('e'), key: randomBytes(32).toString('hex'),
        fingerprint: randomBytes(32).toString('hex'), attempt: randomUUID(), at: now(d1), actor: X, action: 'effect_claim',
        kind: K.owned, executor_id: X, effect_id: f, attempt_id: a }, verb, tail), `${verb}${tail}`);
    }
  }
  const created = get(d1, "SELECT executor_id FROM coord_events WHERE action = 'executor_create' AND executor_id = ?1", X).executor_id;
  refusedBy(d1, MSG.fresh, () => event(d1, { actor: A, action: 'executor_create', kind: K.owned, role: 'steward',
    grant_id: d1.grants.owned, executor_id: created }), 'a second creation event');
});

// A raw executor row and its creating event, by A through A's syn_owned grant unless overridden.
function rawExecutor(d1, over = {}, ev = {}) {
  const id = over.id ?? `r_${randomBytes(16).toString('hex')}`;
  const e = event(d1, { actor: A, action: 'executor_create', kind: K.owned, role: 'steward', grant_id: d1.grants.owned,
    executor_id: id, ...ev });
  const row = { id, kind: K.owned, name: `n${randomBytes(4).toString('hex')}`, tv: 1, types: 1, created_by: A,
    issuer_grant: d1.grants.owned, created_at: e.at, expires_at: e.at + 7776000, create_event: e.id, ...over };
  insertRow(d1, 'coord_executors', row);
  return { row, e };
}

test('XR4 executors: fresh, live, at version 1, matching their creation by an effective steward of the kind; one namespace with research ids; revoked once by a steward of the kind', async () => {
  const { d1, X } = await execWorld();
  accepts(d1, () => rawExecutor(d1));
  for (const [why, over, msg] of [['revoked at creation', { revoked_at: T0, revoke_event: null }, [MSG.xMatch, MSG.check]],
    ['version 2', { tv: 2 }, MSG.xMatch], ['another kind than the event', { kind: K.shared }, [MSG.xMatch, MSG.xAuth]],
    ['another creator', { created_by: B }, [MSG.xMatch, MSG.xAuth]], ['another time', { created_at: T0 - 1, expires_at: T0 + 100 }, MSG.xMatch],
    ['90 days and a second', { expires_at: T0 + 7776001 }, MSG.check], ['expiring at creation', { expires_at: T0 }, MSG.check],
    ['five types', { types: 5 }, MSG.check], ['no types', { types: 0 }, MSG.check], ['a bad name', { name: 'A b' }, MSG.check]]) {
    refusedBy(d1, msg, () => rawExecutor(d1, over), why);
  }
  // The steward grant on the event and the row must be an effective steward grant of the creator in the kind.
  const gC = await appoint(d1, A, C, 'reviewer', K.owned);
  refusedBy(d1, MSG.xAuth, () => rawExecutor(d1, { created_by: C, issuer_grant: gC }, { actor: C, grant_id: gC }), 'a reviewer grant');
  refusedBy(d1, MSG.xAuth, () => rawExecutor(d1, { issuer_grant: d1.grants.shared }, { grant_id: d1.grants.shared }), 'another kind\'s grant');
  states.restrict(d1, A, K.owned);
  refusedBy(d1, MSG.xAuth, () => rawExecutor(d1), 'a restricted steward');
  states.liftAll(d1);
  accepts(d1, () => rawExecutor(d1));
  // The namespace, both ways and in every insertion form.
  const { row } = rawExecutor(d1);
  for (const verb of ['INSERT', 'INSERT OR REPLACE', 'INSERT OR IGNORE']) {
    refusedBy(d1, MSG.iSpace, () => insertRow(d1, 'coord_identities', { rid: row.id, handle: `h${randomBytes(3).toString('hex')}`,
      tv: 1, status: 'active', created_at: 0, gen: 0 }, verb), verb);
  }
  refusedBy(d1, [MSG.xSpace, MSG.xAuth, MSG.xMatch], () => rawExecutor(d1, { id: B }), 'a research id');
  assert.equal(without(d1, ['coord_executors_authority', 'coord_executors_insert_matches'], () => rawExecutor(d1, { id: B })).includes(MSG.xSpace), true);
  refusedBy(d1, [MSG.fresh, MSG.xFresh], () => rawExecutor(d1, { id: X }), 'a taken id');
  assert.ok(without(d1, 'coord_executors_insert_matches', () => rawExecutor(d1, { id: X },
    { executor_id: `r_${'6'.repeat(32)}` })).includes(MSG.xFresh), 'a taken id, the executors\' own rule');
  refusedBy(d1, MSG.xFresh, () => rawExecutor(d1, { name: row.name }), 'a taken name');
  accepts(d1, () => rawExecutor(d1, { name: row.name, kind: K.shared, issuer_grant: d1.grants.shared }, { kind: K.shared, grant_id: d1.grants.shared }));
  // Fixed fields, revocation once and matching, no delete.
  const revoke = (actor, grant, extra = {}) => event(d1, { actor, action: 'executor_revoke', kind: K.owned, role: 'steward',
    grant_id: grant, executor_id: row.id, ...extra });
  // Each fixed field, changed within an otherwise valid revocation: the fixed rule alone refuses it (or the column's own
  // CHECK or foreign key).
  for (const [col, v] of [['kind', K.shared], ['name', 'other'], ['tv', 2], ['types', 2], ['created_by', B], ['created_at', T0 + 1],
    ['expires_at', T0 + 10], ['create_event', get(d1, 'SELECT id FROM coord_events WHERE id <> ?1 LIMIT 1', row.create_event).id],
    ['issuer_grant', d1.grants.shared],
    ['id', `r_${'5'.repeat(32)}`]]) {
    refusedBy(d1, [MSG.xFixed, MSG.check, MSG.fk], () => { const e = revoke(A, d1.grants.owned);
      run(d1, `UPDATE coord_executors SET revoked_at = ?2, revoke_event = ?3, ${col} = ?4 WHERE id = ?1`, row.id, e.at, e.id, v); }, col);
  }
  refusedBy(d1, [MSG.xRevoke, MSG.xFixed], () => run(d1, "UPDATE coord_executors SET name = 'plain' WHERE id = ?1", row.id),
    'an update without its event');
  const end = (e, at = e.at) => run(d1, 'UPDATE coord_executors SET revoked_at = ?2, revoke_event = ?3 WHERE id = ?1', row.id, at, e.id);
  accepts(d1, () => end(revoke(A, d1.grants.owned)));
  await appoint(d1, A, B, 'steward', K.owned);
  const gB = get(d1, "SELECT id FROM coord_roles WHERE rid = ?1 AND role = 'steward' AND kind = ?2", B, K.owned).id;
  accepts(d1, () => end(revoke(B, gB)), 'any steward of the kind');
  for (const [why, mk] of [['a reviewer', () => revoke(C, gC)], ['another kind\'s steward', () => revoke(A, d1.grants.shared)],
    ['another executor', () => revoke(A, d1.grants.owned, { executor_id: X })], ['another time', () => revoke(A, d1.grants.owned)]]) {
    refusedBy(d1, MSG.xRevoke, () => { const e = mk(); end(e, why === 'another time' ? e.at + 1 : e.at); }, why);
  }
  end(revoke(A, d1.grants.owned));
  refusedBy(d1, [MSG.fresh, MSG.xOnce], () => end(revoke(B, gB)), 'a second revocation event');
  refusedBy(d1, MSG.xOnce, () => run(d1, 'UPDATE coord_executors SET revoked_at = revoked_at WHERE id = ?1', row.id), 'revoked once');
  refusedBy(d1, MSG.xDelete, () => run(d1, 'DELETE FROM coord_executors WHERE id = ?1', row.id));
  assert.ok(S && D);
});

test('XR5 executor types: written only by the executor\'s creation, no more than it declares, from the fixed list, never changed', async () => {
  const { d1, X } = await execWorld();
  const { row, e } = rawExecutor(d1, { types: 2 });
  const add = (type, ce = e.id, ex = row.id) => insertRow(d1, 'coord_executor_types', { executor: ex, type, create_event: ce });
  accepts(d1, () => { add('artifact_snapshot'); add('snapshot_share'); });
  refusedBy(d1, MSG.check, () => add('publish'), 'not a type');
  refusedBy(d1, MSG.tMatch, () => add('projection_sync', newId('e')), 'another event');
  add('artifact_snapshot');
  add('projection_sync');
  refusedBy(d1, [MSG.tSeal, MSG.tFresh], () => add('snapshot_share'), 'beyond the declared two');
  for (const verb of ['INSERT', 'INSERT OR REPLACE', 'INSERT OR IGNORE']) {
    refusedBy(d1, [MSG.tFresh, MSG.tSeal], () => insertRow(d1, 'coord_executor_types', { executor: row.id, type: 'projection_sync',
      create_event: e.id }, verb), verb);
  }
  assert.ok(without(d1, 'coord_executor_types_complete', () => add('snapshot_unshare')) === 'ok', 'the seal alone refused it');
  // X, created by the operation, is sealed too.
  refusedBy(d1, MSG.tSeal, () => insertRow(d1, 'coord_executor_types', { executor: X, type: 'snapshot_share',
    create_event: get(d1, 'SELECT create_event FROM coord_executors WHERE id = ?1', X).create_event }), 'a later type');
  refusedBy(d1, 'coord_executor_types: never changed', () => run(d1, "UPDATE coord_executor_types SET type = 'snapshot_share' WHERE executor = ?1", X));
  refusedBy(d1, 'coord_executor_types: never deleted', () => run(d1, 'DELETE FROM coord_executor_types WHERE executor = ?1', X));
});

test('XR6 the producer registry: empty after migration, each pair once, a type from the fixed list and a registered action, never changed', async () => {
  const d1 = migrated(9);
  assert.equal(get(d1, 'SELECT count(*) AS n FROM coord_effect_producers').n, 0);
  accepts(d1, () => registerProducer(d1, 'projection_sync', 'decide'));
  refusedBy(d1, MSG.check, () => registerProducer(d1, 'publish', 'decide'));
  refusedBy(d1, MSG.fk, () => registerProducer(d1, 'projection_sync', 'publication_request'));
  registerProducer(d1, 'projection_sync', 'decide');
  for (const verb of ['INSERT', 'INSERT OR REPLACE', 'INSERT OR IGNORE']) {
    refusedBy(d1, MSG.pFresh, () => insertRow(d1, 'coord_effect_producers', { type: 'projection_sync', action: 'decide' }, verb), verb);
  }
  refusedBy(d1, 'coord_effect_producers: never changed', () => run(d1, "UPDATE coord_effect_producers SET action = 'review'"));
  refusedBy(d1, 'coord_effect_producers: never deleted', () => run(d1, 'DELETE FROM coord_effect_producers'));
});

test('XR7 effect insertion: pending and fresh, from a registered producer\'s event in its exact scope, never an executor\'s; a snapshot is exactly a declared drive:file reference', async () => {
  const { d1, X } = await execWorld();
  const p = await project(d1, A);
  const ref = { name: 'a1.csv', locator: `drive:file/${'A'.repeat(20)}`, bytes_sha256: '1'.repeat(64), bytes: 7, media_type: 'text/csv' };
  const url = { ...ref, name: 'a2.csv', locator: 'https://example.test/a2' };
  // A subject whose content declares a reference. Since 008F.3 subject creation writes its own snapshot effect (0010),
  // and content can declare no URL (0010, and the relay first); so the raw rows below come from a LABELLED raw
  // artifact_verify event (a 0010 producer) in its scope, and 0010's per-reference and source rules, tested in
  // coord-artifact-rules.test.js, are dropped in this store so that 0009's insertion rules are seen alone, as before.
  await sourced(d1, p); // 008F.3 final review: artifact-bearing versions need a live source
  const s = await applied(subjectS(d1, A, p, doc({ title: 't', artifacts: [ref] })));
  d1.raw.exec('DROP TRIGGER coord_effects_snapshot_fresh; DROP INDEX coord_effects_snapshot_live; '
    + 'DROP TRIGGER coord_effects_snapshot_source');
  const se = event(d1, { actor: A, action: 'artifact_verify', kind: K.owned, project_id: p, version_id: s.version_id });
  // A second syn_outbox event (LABELLED raw), which has created no effect yet.
  const syncEv = event(d1, { actor: A, action: 'syn_outbox', kind: K.owned, grant_id: d1.grants.owned });
  const snap = (over = {}) => ({ id: newId('f'), type: 'artifact_snapshot', kind: K.owned, project_id: p, subject_id: s.subject_id,
    version_id: s.version_id, artifact: ref.name, locator: ref.locator, expected_sha256: ref.bytes_sha256, expected_bytes: ref.bytes,
    media_type: ref.media_type, created_at: se.at, create_event: se.id, state: 'pending', attempts: 0, not_before: se.at,
    updated_at: se.at, last_event: se.id, ...over });
  const sync = (over = {}) => ({ id: newId('f'), type: 'projection_sync', kind: K.owned, created_at: syncEv.at, create_event: syncEv.id,
    state: 'pending', attempts: 0, not_before: syncEv.at, updated_at: syncEv.at, last_event: syncEv.id, ...over });
  const put = (row, verb, tail) => () => insertRow(d1, 'coord_effects', row, verb, tail);
  accepts(d1, put(snap()));
  for (const [why, over, msg] of [
    ['claimed at creation', { state: 'claimed' }, MSG.fInit], ['attempted', { attempts: 1, attempt: newId('a') }, [MSG.fInit, MSG.fk, MSG.check]],
    ['a result', { result: 'x' }, [MSG.fInit, MSG.check]], ['a later not_before', { not_before: se.at + 1 }, MSG.fInit],
    ['another last event', { last_event: syncEv.id }, MSG.fInit], ['another kind', { kind: K.shared }, MSG.fMatch],
    ['another time', { created_at: se.at - 1, not_before: se.at - 1, updated_at: se.at - 1 }, MSG.fMatch],
    ['another project', { project_id: newId('p') }, [MSG.fMatch, MSG.fk]], ['another subject', { subject_id: newId('o') }, [MSG.fMatch, MSG.fk]],
    ['another name', { artifact: 'a3.csv' }, MSG.fDecl], ['another locator', { locator: `drive:file/${'B'.repeat(20)}` }, MSG.fDecl],
    ['another digest', { expected_sha256: '2'.repeat(64) }, MSG.fDecl], ['another size', { expected_bytes: 8 }, MSG.fDecl],
    ['another media type', { media_type: 'text/plain' }, MSG.fDecl], ['no locator', { locator: null }, [MSG.fDecl, MSG.check]],
    ['a URL locator', { locator: url.locator }, [MSG.fDecl, MSG.fLoc]]]) {
    refusedBy(d1, msg, put(snap(over)), why);
  }
  // The locator rule alone, with the declaration rule dropped (no declared reference can be a URL since 0010).
  assert.ok(without(d1, 'coord_effects_declared', put(snap({ locator: url.locator }))).includes(MSG.fLoc), 'the locator rule alone');
  assert.equal(without(d1, ['coord_effects_declared', 'coord_effects_locator'], put(snap({ locator: url.locator }))), 'ok',
    'only those two');
  assert.ok(url.name);
  // Another version of the same project and kind, declaring the same reference, than the producing event names.
  const s2 = await applied(subjectS(d1, A, p, doc({ title: 'other', artifacts: [ref] })));
  refusedBy(d1, MSG.fMatch, put(snap({ subject_id: s2.subject_id, version_id: s2.version_id })), 'another version than its event');
  // An action not registered for the type: the sync producer's event cannot create a snapshot, nor a decision event a sync.
  refusedBy(d1, MSG.fMatch, put(snap({ create_event: syncEv.id, last_event: syncEv.id, created_at: syncEv.at, not_before: syncEv.at,
    updated_at: syncEv.at })), 'syn_outbox is no snapshot producer');
  assert.ok(without(d1, 'coord_effects_declared', put(snap({ locator: null }))).includes(MSG.check), 'the type shape alone');
  accepts(d1, put(sync()));
  refusedBy(d1, MSG.check, put(sync({ project_id: p })), 'a sync names no project');
  refusedBy(d1, [MSG.check, MSG.fMatch, MSG.fShape], put(snap({ type: 'publish' })), 'not a type'); // 0011's shape rule too
  // An executor's event never creates an effect, even registered (0011 registers effect_observe for its integrity
  // ending's removals alone): refused by the executor rule, and on its own also by the generation rule.
  const xe = xev(d1, X, 'effect_observe', newId('f'));
  const fromX = put(sync({ create_event: xe.id, last_event: xe.id, created_at: xe.at, not_before: xe.at, updated_at: xe.at }));
  refusedBy(d1, [MSG.fExec, MSG.fShape], fromX, 'an executor\'s event');
  assert.ok(without(d1, 'coord_effects_publication_shape', fromX).includes(MSG.fExec), 'the executor rule alone');
  // Shares and unshares without their publication scope, even registered by a producer in the version's scope (0009's
  // staged refusal until 008F.4; since 0011 the shape and scope rules, each on its own).
  registerProducer(d1, 'snapshot_share', 'artifact_verify'); // the action of the producing event se (008F.3)
  registerProducer(d1, 'snapshot_unshare', 'artifact_verify');
  for (const type of ['snapshot_share', 'snapshot_unshare']) {
    const bare = put(snap({ type, locator: null, expected_sha256: null, expected_bytes: null, media_type: null }));
    refusedBy(d1, [MSG.fShape, MSG.fScope], bare, type);
    assert.ok(without(d1, 'coord_effects_publication_shape', bare).includes(MSG.fScope), `${type}: the scope rule alone`);
  }
  // One effect per type and target per event, and a taken id, in every insertion form.
  insertRow(d1, 'coord_effects', snap());
  for (const [verb, tail] of [['INSERT', ''], ['INSERT OR REPLACE', ''], ['INSERT OR IGNORE', ''], ['INSERT', ' ON CONFLICT DO NOTHING']]) {
    refusedBy(d1, MSG.fFresh, put(snap(), verb, tail), `${verb}${tail}`);
  }
  assert.ok(without(d1, 'coord_effects_insert_fresh', put(snap())).includes(MSG.unique), 'the index stands behind the rule');
  // A taken id for another target: REPLACE would delete the earlier effect silently; the rule refuses it first.
  const taken = get(d1, "SELECT id FROM coord_effects WHERE type = 'artifact_snapshot'").id;
  for (const verb of ['INSERT OR REPLACE', 'INSERT OR IGNORE']) {
    refusedBy(d1, MSG.fFresh, put(sync({ id: taken }), verb), `a taken id, ${verb}`);
  }
});

test('XR8 transitions: claim, report, observe, cancel and requeue, each along its own edges, by its own event, in its kind and type scope', async () => {
  const { d1, X, Y, Z, f } = await execWorld();
  // claim: pending -> claimed by X, attempt 1. A claim before not_before, out of scope or naming no new attempt is refused.
  accepts(d1, () => claim(d1, X, f));
  accepts(d1, () => claim(d1, Y, f), 'Y holds projection_sync');
  refusedBy(d1, [MSG.aScope, MSG.shape], () => claim(d1, Z, f), 'another kind\'s executor');
  refusedBy(d1, MSG.fMove, () => claim(d1, X, f, { set: ', attempts = attempts + 2' }), 'two attempts at once');
  refusedBy(d1, MSG.fMove, () => { const e = xev(d1, X, 'effect_claim', f, { attempt_id: newId('a') });
    moveBy(d1, f, e, "state = 'claimed', attempts = 1, attempt = ?4", newId('a')); }, 'an attempt the claim did not start');
  refusedBy(d1, MSG.fMove, () => { const e = steward(d1, 'effect_requeue', f); moveBy(d1, f, e, "state = 'claimed', attempts = 1"); }, 'by a steward');
  // claim of an inapplicable effect: pending -> cancelled ('inapplicable'), no attempt.
  accepts(d1, () => { const e = xev(d1, X, 'effect_claim', f); moveBy(d1, f, e, "state = 'cancelled', result = 'inapplicable'"); });
  refusedBy(d1, MSG.fMove, () => { const e = xev(d1, X, 'effect_claim', f); moveBy(d1, f, e, "state = 'cancelled', result = 'other'"); });
  refusedBy(d1, MSG.fMove, () => { const e = xev(d1, X, 'effect_claim', f, { attempt_id: newId('a') });
    moveBy(d1, f, e, "state = 'cancelled', result = 'inapplicable'"); }, 'with an attempt');
  // A claim of a pending effect not yet due (not_before ahead): refused by the attempt rule and the transition rule.
  const { a } = claim(d1, X, f);
  // report: only the current attempt, by its own executor, once.
  accepts(d1, () => report(d1, X, f, a, 'succeeded', { ref: 'drive-file-1' }));
  accepts(d1, () => report(d1, X, f, a, 'unknown'));
  accepts(d1, () => report(d1, X, f, a, 'failed', { failure: 'digest_mismatch' }));
  accepts(d1, () => report(d1, X, f, a, 'failed', { failure: 'rate_limited', state: 'pending', notBefore: now(d1) + 120 }));
  refusedBy(d1, MSG.fMove, () => report(d1, X, f, a, 'failed', { failure: 'rate_limited', state: 'pending', notBefore: now(d1) + 21601 }),
    'backoff beyond 6 hours');
  refusedBy(d1, MSG.fMove, () => report(d1, X, f, a, 'failed', { failure: 'rate_limited', result: 'other' }), 'another result');
  refusedBy(d1, MSG.fMove, () => report(d1, X, f, a, 'succeeded', { state: 'failed', result: 'x' }), 'succeeded but failed');
  refusedBy(d1, [MSG.aClose, MSG.shape], () => report(d1, Y, f, a, 'succeeded'), 'by another executor');
  refusedBy(d1, MSG.check, () => report(d1, X, f, a, 'succeeded', { failure: 'x' }), 'a failure code on success');
  refusedBy(d1, MSG.check, () => report(d1, X, f, a, 'failed', { ref: 'x', failure: 'y' }), 'a reference on failure');
  report(d1, X, f, a, 'failed', { failure: 'rate_limited', state: 'pending', notBefore: now(d1) });
  // A stale attempt (a) never acknowledges or moves the effect after a new claim (b).
  const { a: b } = claim(d1, X, f);
  refusedBy(d1, [MSG.fresh, MSG.aClose, MSG.aOnce], () => report(d1, X, f, a, 'succeeded'), 'the closed attempt');
  // A stale attempt's report: a second report event of the attempt is itself refused (one report per attempt), and an
  // observation naming the stale attempt cannot move the effect either.
  refusedBy(d1, [MSG.fresh, MSG.fMove], () => { const e = xev(d1, X, 'effect_report', f, { attempt_id: a });
    moveBy(d1, f, e, "state = 'done'"); }, 'a stale report moving the effect');
  refusedBy(d1, [MSG.oMatch, MSG.fMove], () => observe(d1, X, f, { attempt: a, result: 'present', state: 'done' }), 'a stale observation');
  refusedBy(d1, MSG.fMove, () => { const e = xev(d1, X, 'effect_report', f, { attempt_id: b }); moveBy(d1, f, e, "state = 'done'"); }, 'the attempt not closed by this report');
  // observe: an expired lease only through an observation that lapses the attempt.
  const exp = attemptOf(d1, b).expires_at;
  refusedBy(d1, MSG.aClose, () => observe(d1, Y, f, { attempt: b, lapse: true, state: 'pending' }), 'before the lease ends');
  d1.control.now = exp;
  for (const [result, state, effectResult] of [['present', 'done', null], ['absent', 'pending', null], ['absent', 'failed', 'attempts_exhausted'],
    ['conflict', 'blocked', 'conflict'], ['duplicate', 'blocked', 'duplicate'], ['drift', 'blocked', 'drift']]) {
    accepts(d1, () => observe(d1, Y, f, { attempt: b, result, lapse: true, state, effectResult,
      notBefore: state === 'pending' ? now(d1) : undefined }), `${result} -> ${state}`);
  }
  refusedBy(d1, MSG.fMove, () => observe(d1, Y, f, { attempt: b, result: 'absent', lapse: true, state: 'pending' }),
    'back to pending with a not_before in the past');
  refusedBy(d1, MSG.fMove, () => observe(d1, Y, f, { attempt: b, result: 'absent', lapse: true, state: 'done' }), 'absent is not done');
  refusedBy(d1, MSG.fMove, () => observe(d1, Y, f, { attempt: b, result: 'present', state: 'done' }), 'without lapsing the attempt');
  refusedBy(d1, MSG.fMove, () => observe(d1, Y, f, { attempt: b, result: 'conflict', lapse: true, state: 'blocked', effectResult: 'other' }));
  refusedBy(d1, [MSG.oMatch, MSG.aClose], () => observe(d1, Y, f, { attempt: a, lapse: true, state: 'pending' }), 'a stale attempt');
  refusedBy(d1, [MSG.oScope, MSG.shape], () => observe(d1, Z, f, { attempt: b, lapse: true, state: 'pending' }), 'out of scope');
  // A lapse to blocked, then the steward's controls: requeue and cancel, by an effective steward of the effect's kind.
  observe(d1, Y, f, { attempt: b, result: 'duplicate', lapse: true, state: 'blocked', effectResult: 'duplicate' });
  accepts(d1, () => moveBy(d1, f, steward(d1, 'effect_requeue', f), "state = 'pending', result = NULL, not_before = ?2"));
  accepts(d1, () => moveBy(d1, f, steward(d1, 'effect_cancel', f), "state = 'cancelled', result = 'cancelled'"));
  refusedBy(d1, MSG.fMove, () => moveBy(d1, f, steward(d1, 'effect_cancel', f), "state = 'cancelled', result = 'other'"));
  refusedBy(d1, MSG.fMove, () => moveBy(d1, f, steward(d1, 'effect_requeue', f, { grant_id: d1.grants.shared }),
    "state = 'pending', result = NULL, not_before = ?2"), 'another kind\'s grant');
  const gC = await appoint(d1, A, C, 'reviewer', K.owned);
  refusedBy(d1, MSG.fMove, () => moveBy(d1, f, event(d1, { actor: C, action: 'effect_cancel', kind: K.owned, role: 'steward',
    grant_id: gC, effect_id: f }), "state = 'cancelled', result = 'cancelled'"), 'a reviewer');
  refusedBy(d1, MSG.fMove, () => moveBy(d1, f, steward(d1, 'effect_requeue', f), "state = 'pending', result = NULL, not_before = ?2 + 1"),
    'requeued for later');
  // unknown, then resolved by observation of the closed attempt.
  moveBy(d1, f, steward(d1, 'effect_requeue', f), "state = 'pending', result = NULL, not_before = ?2");
  const { a: c } = claim(d1, X, f);
  report(d1, X, f, c, 'unknown');
  refusedBy(d1, MSG.fMove, () => { const e = xev(d1, X, 'effect_claim', f, { attempt_id: newId('a') }); moveBy(d1, f, e, "state = 'claimed'"); },
    'an unknown effect is never claimed');
  refusedBy(d1, MSG.fMove, () => moveBy(d1, f, steward(d1, 'effect_cancel', f), "state = 'cancelled', result = 'cancelled'"), 'nor cancelled');
  accepts(d1, () => observe(d1, X, f, { attempt: c, result: 'absent', state: 'pending', notBefore: now(d1) }));
  observe(d1, X, f, { attempt: c, result: 'present', state: 'done' });
  // done: final, but for drift or absence of an idempotent type, observed, back to pending.
  accepts(d1, () => observe(d1, Y, f, { attempt: c, result: 'drift', state: 'pending', notBefore: now(d1) }));
  accepts(d1, () => observe(d1, Y, f, { result: 'absent', state: 'pending', notBefore: now(d1) }), 'naming no attempt');
  refusedBy(d1, MSG.fMove, () => observe(d1, Y, f, { result: 'present', state: 'pending', notBefore: now(d1) }), 'present is no drift');
  refusedBy(d1, MSG.fMove, () => moveBy(d1, f, steward(d1, 'effect_cancel', f), "state = 'cancelled', result = 'cancelled'"), 'done is not cancelled');
  // Every change names a new event of this effect at that event's time; fixed fields never change; nothing is deleted.
  const last = get(d1, 'SELECT last_event, updated_at FROM coord_effects WHERE id = ?1', f);
  refusedBy(d1, MSG.fMove, () => run(d1, "UPDATE coord_effects SET state = 'pending' WHERE id = ?1", f), 'the same event');
  refusedBy(d1, MSG.fMove, () => { const e = xev(d1, Y, 'effect_observe', newId('f'), { attempt_id: null });
    moveBy(d1, f, e, "state = 'pending'"); }, 'an event of another effect');
  refusedBy(d1, MSG.fMove, () => { const e = steward(d1, 'effect_requeue', f); run(d1, "UPDATE coord_effects SET state = 'pending', "
    + 'updated_at = ?2, last_event = ?3 WHERE id = ?1', f, e.at + 1, e.id); }, 'another time');
  // Each fixed field, changed within an otherwise valid transition (a drift reopening): the fixed rule alone refuses it
  // (or the column's own CHECK or foreign key).
  for (const [col, v] of [['type', 'artifact_snapshot'], ['kind', K.shared], ['created_at', 1], ['create_event', last.last_event],
    ['project_id', newId('p')], ['artifact', 'x'], ['locator', 'drive:file/x'], ['expected_bytes', 1], ['expected_sha256', '0'.repeat(64)],
    ['media_type', 'text/x'], ['subject_id', newId('o')], ['version_id', newId('v')], ['id', newId('f')]]) {
    refusedBy(d1, [MSG.fFixed, MSG.check, MSG.fk], () => { const e = observe(d1, Y, f, { result: 'drift' });
      run(d1, `UPDATE coord_effects SET state = 'pending', not_before = ?2, updated_at = ?2, last_event = ?3, ${col} = ?4 WHERE id = ?1`,
        f, e.at, e.id, v); }, col);
  }
  accepts(d1, () => { const e = observe(d1, Y, f, { result: 'drift' });
    run(d1, "UPDATE coord_effects SET state = 'pending', not_before = ?2, updated_at = ?2, last_event = ?3 WHERE id = ?1", f, e.at, e.id); },
  'the same transition, fields kept');
  refusedBy(d1, 'coord_effects: never deleted', () => run(d1, 'DELETE FROM coord_effects WHERE id = ?1', f));
});

test('XR9 attempts: one per claim, numbered, one open per effect, by a live executor in scope; a lease of at most an hour; closed once, by the current attempt\'s own report or after expiry', async () => {
  const { d1, X, Y, f } = await execWorld();
  const att = (e, over = {}) => ({ id: e.attempt_id, effect_id: f, n: 1, executor: X, claimed_at: e.at, expires_at: e.at + 900,
    claim_event: e.id, ...over });
  const put = (over = {}, evOver = {}, verb = 'INSERT') => () => {
    const e = xev(d1, over.executor ?? X, 'effect_claim', f, { attempt_id: newId('a'), ...evOver });
    insertRow(d1, 'coord_effect_attempts', att(e, over), verb);
  };
  accepts(d1, put());
  for (const [why, over, msg] of [['number 2', { n: 2 }, MSG.aMatch], ['an hour and a second', { expires_at: T0 + 3601, claimed_at: T0 }, [MSG.aMatch, MSG.check]],
    ['no lease', { expires_at: T0, claimed_at: T0 }, [MSG.check, MSG.aMatch]], ['closed at claim', { outcome: 'unknown' }, [MSG.aMatch, MSG.check]],
    ['another executor than the actor', { executor: Y }, MSG.aMatch]]) {
    refusedBy(d1, msg, () => { const e = xev(d1, X, 'effect_claim', f, { attempt_id: newId('a') });
      insertRow(d1, 'coord_effect_attempts', att(e, over)); }, why);
  }
  // Scope: a revoked or expired executor, or one without the type, starts no attempt (the event rule refuses the actor
  // first for the first two; the attempt's own rule alone with it dropped).
  const snapOnly = (await executor(d1, { name: 'snap-only', types: ['artifact_snapshot'] })).xid;
  refusedBy(d1, MSG.aScope, put({ executor: snapOnly }), 'not scoped to projection_sync');
  await applied(revokeX(d1, A, Y));
  assert.ok(without(d1, 'coord_events_execution_shape', put({ executor: Y })).includes(MSG.aScope), 'revoked, the attempt rule alone');
  // The effect is claimable: pending and due.
  run(d1, 'UPDATE coord_effects SET not_before = not_before WHERE 0');
  const { a } = claim(d1, X, f);
  refusedBy(d1, [MSG.aFresh, MSG.aMatch], put({ n: 2 }), 'a second open attempt');
  for (const verb of ['INSERT OR REPLACE', 'INSERT OR IGNORE']) {
    refusedBy(d1, [MSG.aFresh, MSG.aMatch], put({ n: 2 }, {}, verb), verb);
  }
  // Fixed claim fields; close once; no delete.
  const e = xev(d1, X, 'effect_report', f, { attempt_id: a });
  // Each claim field, changed within an otherwise valid close: the fixed rule alone refuses it.
  for (const [col, v] of [['executor', Y], ['n', 2], ['expires_at', T0 + 1], ['claimed_at', T0 + 1], ['effect_id', newId('f')],
    ['claim_event', e.id], ['id', newId('a')]]) {
    refusedBy(d1, [MSG.aFixed, MSG.check, MSG.fk, MSG.unique], () => run(d1, "UPDATE coord_effect_attempts SET outcome = 'succeeded', "
      + `closed_at = ?2, close_event = ?3, ${col} = ?4 WHERE id = ?1`, a, e.at, e.id, v), col);
  }
  refusedBy(d1, [MSG.aClose, MSG.aOnce], () => run(d1, 'UPDATE coord_effect_attempts SET external_ref = NULL WHERE id = ?1', a),
    'an update that does not close');
  assert.ok(without(d1, 'coord_effect_attempts_close_matches', () => run(d1, 'UPDATE coord_effect_attempts SET external_ref = NULL '
    + 'WHERE id = ?1', a)).includes(MSG.aOnce), 'the close-once rule alone');
  const close = (outcome, ce = e, at = ce.at) => run(d1, 'UPDATE coord_effect_attempts SET outcome = ?2, closed_at = ?3, close_event = ?4 WHERE id = ?1',
    a, outcome, at, ce.id);
  accepts(d1, () => close('succeeded'));
  refusedBy(d1, MSG.aClose, () => close('lapsed'), 'a report does not lapse');
  refusedBy(d1, MSG.aClose, () => close('succeeded', e, e.at + 1), 'another time');
  refusedBy(d1, MSG.aClose, () => close('succeeded', xev(d1, X, 'effect_report', f, { attempt_id: newId('a') })), 'a report of another attempt');
  close('unknown');
  refusedBy(d1, [MSG.aClose, MSG.aOnce], () => close('succeeded', xev(d1, X, 'effect_report', newId('f'), { attempt_id: newId('a') })),
    'closed once');
  assert.ok(without(d1, 'coord_effect_attempts_close_matches', () => close('succeeded')).includes(MSG.aOnce), 'closed once, alone');
  refusedBy(d1, 'coord_effect_attempts: never deleted', () => run(d1, 'DELETE FROM coord_effect_attempts WHERE id = ?1', a));
  // At most 20 attempts per effect: after 20 claims, each failed to retry, a 21st claim is refused by the database.
  const { d1: d2, X: X2 } = await execWorld();
  const g = get(d2, "SELECT id FROM coord_effects WHERE type = 'projection_sync'").id;
  for (let i = 1; i <= 20; i += 1) {
    const c = claim(d2, X2, g);
    report(d2, X2, g, c.a, 'failed', { failure: 'rate_limited', state: 'pending', notBefore: now(d2) });
  }
  assert.equal(effectOf(d2, g).attempts, 20);
  refusedBy(d2, [MSG.check, MSG.aMatch, MSG.fMove], () => claim(d2, X2, g), 'a 21st attempt');
});

test('XR10 observations: one per event, matching it, naming the current attempt or none, by a live executor in scope; append-only', async () => {
  const { d1, X, Y, Z, f } = await execWorld();
  const { a } = claim(d1, X, f);
  const put = (x, over = {}, evOver = {}) => () => {
    const e = event(d1, { actor: x, action: 'effect_observe', kind: get(d1, 'SELECT kind FROM coord_executors WHERE id = ?1', x).kind,
      executor_id: x, effect_id: f, attempt_id: over.attempt_id === undefined ? a : over.attempt_id, ...evOver });
    insertRow(d1, 'coord_effect_observations', { event: e.id, effect_id: f, attempt_id: a, executor: x, result: 'present',
      observed_at: e.at, ...over });
  };
  accepts(d1, put(Y));
  accepts(d1, put(Y, { attempt_id: null }), 'about no attempt');
  for (const [why, x, over, msg] of [['another attempt', Y, { attempt_id: newId('a') }, [MSG.oMatch, MSG.fk]],
    ['another time', Y, { observed_at: T0 - 1 }, MSG.oMatch], ['another executor', Y, { executor: X }, MSG.oMatch],
    ['not a finding', Y, { result: 'gone' }, MSG.check], ['a bad detail', Y, { detail: 'Not A Code' }, MSG.check],
    ['another kind\'s executor', Z, {}, [MSG.oScope, MSG.shape]]]) {
    refusedBy(d1, msg, put(x, over), why);
  }
  const snapOnly = (await executor(d1, { name: 'snap-only', types: ['artifact_snapshot'] })).xid;
  refusedBy(d1, MSG.oScope, put(snapOnly), 'not scoped to the type');
  put(Y)();
  const o = get(d1, 'SELECT event FROM coord_effect_observations LIMIT 1').event;
  for (const verb of ['INSERT OR REPLACE', 'INSERT OR IGNORE']) {
    refusedBy(d1, MSG.oFresh, () => insertRow(d1, 'coord_effect_observations', { event: o, effect_id: f, attempt_id: a, executor: Y,
      result: 'absent', observed_at: T0 }, verb), verb);
  }
  refusedBy(d1, MSG.oFixed, () => run(d1, "UPDATE coord_effect_observations SET result = 'absent'"));
  refusedBy(d1, MSG.oFixed, () => run(d1, 'DELETE FROM coord_effect_observations'));
});

test('XR11 foreign keys keep an executor out of every scientific and administrative record; no earlier table references executors', async () => {
  const d1 = await outboxWorld();
  const { xid } = await executor(d1);
  const fks = [];
  for (const { name } of rows(d1, "SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'coord_%' ORDER BY name")) {
    for (const k of rows(d1, `SELECT * FROM pragma_foreign_key_list('${name}')`)) {
      if (['coord_identities', 'coord_executors'].includes(k.table)) fks.push(`${name}.${k.from}>${k.table}`);
    }
  }
  // Seventeen actor-bearing columns of 0002 to 0008 reference research identities, and 0010's source assigner (008F.3)
  // and 0011's publication requester (008F.4); only 0009's execution records, 0010's verifications and 0011's rechecks
  // reference executors, and an executor's creator is a research identity.
  const EXECUTION = /coord_(executors|executor_types|effect_attempts|effect_observations|artifact_verifications|artifact_rechecks)\./;
  assert.deepEqual(fks.filter((x) => !EXECUTION.test(x)), ['coord_artifact_sources.assigned_by>coord_identities',
    'coord_codes.rid>coord_identities', 'coord_consents.rid>coord_identities', 'coord_decisions.decider>coord_identities',
    'coord_kind_init.rid>coord_identities', 'coord_kind_restrictions.rid>coord_identities', 'coord_member_offers.issuer>coord_identities',
    'coord_member_offers.rid>coord_identities', 'coord_memberships.rid>coord_identities', 'coord_project_roles.rid>coord_identities',
    'coord_projects.created_by>coord_identities', 'coord_projects.owner>coord_identities',
    'coord_publications.requested_by>coord_identities', 'coord_reviews.reviewer>coord_identities',
    'coord_roles.rid>coord_identities', 'coord_subjects.created_by>coord_identities', 'coord_suspensions.rid>coord_identities',
    'coord_version_contributors.rid>coord_identities', 'coord_versions.created_by>coord_identities']);
  assert.deepEqual(fks.filter((x) => EXECUTION.test(x)),
    ['coord_artifact_rechecks.executor>coord_executors', 'coord_artifact_verifications.executor>coord_executors',
      'coord_effect_attempts.executor>coord_executors', 'coord_effect_observations.executor>coord_executors',
      'coord_executor_types.executor>coord_executors', 'coord_executors.created_by>coord_identities']);
  assert.equal(get(d1, 'PRAGMA foreign_keys').foreign_keys, 1);
  // Directly: with a table's own rules dropped, its foreign key alone refuses the executor where a research id passes.
  const triggers = rows(d1, "SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'coord_kind_restrictions'")
    .map((r) => r.name);
  const row = { id: newId('x'), rid: xid, kind: K.owned, reason: 'conduct', restricted_at: T0,
    restrict_event: get(d1, 'SELECT id FROM coord_events LIMIT 1').id };
  assert.ok(without(d1, triggers, () => insertRow(d1, 'coord_kind_restrictions', row)).includes(MSG.fk), 'an executor restricted');
  assert.equal(without(d1, triggers, () => insertRow(d1, 'coord_kind_restrictions', { ...row, rid: B })), 'ok', 'a research identity');
  assert.ok(appointP && D);
});

test('XR12 a full lifecycle through the hand-written layouts, then the whole store matches the transitions it saw; the operations leave rule-respecting rows', async () => {
  const { d1, X, f } = await execWorld();
  const { a } = claim(d1, X, f);
  report(d1, X, f, a, 'succeeded', { ref: 'kv-pointer' });
  const e = effectOf(d1, f);
  assert.deepEqual([e.state, e.attempts, e.attempt, e.result], ['done', 1, a, null]);
  assert.equal(attemptOf(d1, a).outcome, 'succeeded');
  const evs = rows(d1, 'SELECT action, actor, executor_id, attempt_id FROM coord_events WHERE effect_id = ?1 ORDER BY rowid', f);
  assert.deepEqual(evs, [{ action: 'effect_claim', actor: X, executor_id: X, attempt_id: a },
    { action: 'effect_report', actor: X, executor_id: X, attempt_id: a }]);
  // The synthetic producer's effect and its event: the producer is a research steward, never an executor.
  assert.equal(get(d1, 'SELECT actor FROM coord_events WHERE id = ?1', e.create_event).actor, A);
  assert.ok(producing && outbox && nonce && cred && renounceRole);
});

test('XR13 each lifecycle rule alone: fixed snapshot parameters, a claim before its time, one attempt per claim, a done snapshot never reopened, an event at its own time, attempts only of pending effects, no attempt closed before its claim, no stale observation, taken keys in every form', async () => {
  const { d1, X, Y, f } = await execWorld();
  // A snapshot effect: since 008F.3 subject creation produces it (0010; until then a LABELLED registration did).
  const p = await project(d1, A);
  const ref = { name: 'a1.csv', locator: `drive:file/${'A'.repeat(20)}`, bytes_sha256: '1'.repeat(64), bytes: 7, media_type: 'text/csv' };
  await sourced(d1, p); // 008F.3 final review: artifact-bearing versions need a live source
  await applied(subjectS(d1, A, p, doc({ title: 't', artifacts: [ref] })));
  const g = get(d1, "SELECT id FROM coord_effects WHERE type = 'artifact_snapshot'").id;
  // Each parameter and scope field of a snapshot, changed to a valid value within an otherwise valid cancellation.
  const other = await project(d1, A);
  for (const [col, v] of [['media_type', 'text/plain'], ['locator', `drive:file/${'B'.repeat(20)}`], ['artifact', 'b1.csv'],
    ['expected_sha256', '2'.repeat(64)], ['expected_bytes', 8], ['project_id', other], ['kind', K.shared], ['type', 'projection_sync']]) {
    refusedBy(d1, [MSG.fFixed, MSG.check], () => { const e = steward(d1, 'effect_cancel', g);
      run(d1, `UPDATE coord_effects SET state = 'cancelled', result = 'cancelled', updated_at = ?2, last_event = ?3, ${col} = ?4 WHERE id = ?1`,
        g, e.at, e.id, v); }, col);
    assert.ok(without(d1, 'coord_effects_transition', () => { const e = steward(d1, 'effect_cancel', g);
      run(d1, `UPDATE coord_effects SET state = 'cancelled', result = 'cancelled', updated_at = ?2, last_event = ?3, ${col} = ?4 WHERE id = ?1`,
        g, e.at, e.id, v); }).match(/coord_effects: only the lifecycle fields|CHECK constraint failed|FOREIGN KEY/), `${col}, the fixed rule`);
  }
  accepts(d1, () => moveBy(d1, g, steward(d1, 'effect_cancel', g), "state = 'cancelled', result = 'cancelled'"));
  // A done snapshot is final: drift is the verification's matter (008F.3), never a reopening. Since 008F.3 a snapshot is
  // done only through its verified report (0010), made here by the operations with LABELLED synthetic evidence.
  const s1 = (await applied(claimX(d1, X, g, 0))).attempt.attempt_id;
  await applied(snapX(d1, X, g, s1, evidenceFor(d1, g, liveSource(d1, p))));
  refusedBy(d1, MSG.fMove, () => observe(d1, X, g, { attempt: s1, result: 'drift', state: 'pending', notBefore: now(d1) }), 'a done snapshot');
  // A claim before not_before: as a cancellation (no attempt) and, with the attempt rule dropped, as a claim.
  const { a } = claim(d1, X, f);
  report(d1, X, f, a, 'failed', { failure: 'rate_limited', state: 'pending', notBefore: now(d1) + 600 });
  refusedBy(d1, MSG.fMove, () => moveBy(d1, f, xev(d1, X, 'effect_claim', f), "state = 'cancelled', result = 'inapplicable'"),
    'an inapplicable claim before not_before');
  refusedBy(d1, [MSG.aMatch, MSG.fMove], () => claim(d1, X, f), 'a claim before not_before');
  assert.ok(without(d1, 'coord_effect_attempts_insert_matches', () => claim(d1, X, f)).includes(MSG.fMove), 'the transition alone');
  // One attempt per claim: with the attempt's own number rule dropped, the transition still refuses two.
  d1.control.now = now(d1) + 600;
  // (In SQLite the last of two assignments to one column wins: the claim's own `attempts + 1` becomes `+ 2`.)
  assert.ok(without(d1, 'coord_effect_attempts_insert_matches', () => claim(d1, X, f, { n: effectOf(d1, f).attempts + 2,
    set: ', attempts = attempts + 2' })).includes(MSG.fMove), 'two attempts in one claim, the transition alone');
  // An event at another time than the change: a valid cancellation, stamped a second later.
  refusedBy(d1, MSG.fMove, () => { const e = steward(d1, 'effect_cancel', f);
    run(d1, "UPDATE coord_effects SET state = 'cancelled', result = 'cancelled', updated_at = ?2, last_event = ?3 WHERE id = ?1",
      f, e.at + 1, e.id); }, 'another time');
  // No attempt is closed before its claim moved the effect: an attempt of a pending effect, closed in the same batch.
  refusedBy(d1, MSG.aClose, () => {
    const b = newId('a');
    const ce = xev(d1, X, 'effect_claim', f, { attempt_id: b });
    insertRow(d1, 'coord_effect_attempts', { id: b, effect_id: f, n: effectOf(d1, f).attempts + 1, executor: X, claimed_at: ce.at,
      expires_at: ce.at + 900, claim_event: ce.id });
    const re = xev(d1, X, 'effect_report', f, { attempt_id: b });
    run(d1, "UPDATE coord_effect_attempts SET outcome = 'succeeded', closed_at = ?2, close_event = ?3 WHERE id = ?1", b, re.at, re.id);
  }, 'closing an attempt before the effect is claimed');
  // Attempts start only for a pending effect: never for an unknown or a done one.
  const { a: c } = claim(d1, X, f);
  report(d1, X, f, c, 'unknown');
  const attemptFor = (x) => () => { const b = newId('a'); const ce = xev(d1, x, 'effect_claim', f, { attempt_id: b });
    insertRow(d1, 'coord_effect_attempts', { id: b, effect_id: f, n: effectOf(d1, f).attempts + 1, executor: x, claimed_at: ce.at,
      expires_at: ce.at + 900, claim_event: ce.id }); };
  refusedBy(d1, MSG.aMatch, attemptFor(X), 'an attempt of an unknown effect');
  observe(d1, X, f, { attempt: c, result: 'present', state: 'done' });
  refusedBy(d1, MSG.aMatch, attemptFor(Y), 'an attempt of a done effect');
  // No observation names a stale attempt: after a new claim, the earlier attempt is not the effect's.
  observe(d1, Y, f, { attempt: c, result: 'drift', state: 'pending', notBefore: now(d1) });
  const { a: e2 } = claim(d1, X, f);
  refusedBy(d1, MSG.oMatch, () => { const oe = xev(d1, Y, 'effect_observe', f, { attempt_id: c });
    insertRow(d1, 'coord_effect_observations', { event: oe.id, effect_id: f, attempt_id: c, executor: Y, result: 'present',
      observed_at: oe.at }); }, 'an observation of a stale attempt');
  // A second open attempt in a replacing form: with the attempt's other rule dropped, its fresh rule refuses it.
  for (const verb of ['INSERT OR REPLACE', 'INSERT OR IGNORE']) {
    assert.ok(without(d1, ['coord_effect_attempts_insert_matches', 'coord_effect_attempts_scope'], () => {
      const b = newId('a'); const ce = xev(d1, X, 'effect_claim', f, { attempt_id: b });
      insertRow(d1, 'coord_effect_attempts', { id: b, effect_id: f, n: 9, executor: X, claimed_at: ce.at, expires_at: ce.at + 900,
        claim_event: ce.id }, verb); }).includes(MSG.aFresh), `a second open attempt, ${verb}`);
  }
  assert.ok(e2);
});

test('XR14 outstanding attempts: revocation and expiry end an executor\'s actions, never its records or the effect\'s state; an open attempt is resolved only by an observation after its lease, by a live executor in scope; a replacement has its own id and never acts as the earlier one', async () => {
  const { d1, X, f } = await execWorld();
  const { a } = claim(d1, X, f);
  const held = { effect: effectOf(d1, f), attempt: attemptOf(d1, a) };
  // Revocation, by the steward operation, while X's attempt is open: it moves no effect and closes no attempt, so it
  // says nothing about whether X's external operation happened.
  await applied(revokeX(d1, A, X));
  assert.deepEqual(effectOf(d1, f), held.effect);
  assert.deepEqual(attemptOf(d1, a), held.attempt);
  assert.notEqual(get(d1, 'SELECT revoked_at FROM coord_executors WHERE id = ?1', X).revoked_at, null);
  // X now reports, observes and claims nothing (by its credential: EA12; here the database alone).
  refusedBy(d1, MSG.shape, () => report(d1, X, f, a, 'succeeded'), 'a report by the revoked executor');
  refusedBy(d1, MSG.shape, () => xev(d1, X, 'effect_observe', f), 'an observation');
  refusedBy(d1, MSG.shape, () => xev(d1, X, 'effect_claim', f, { attempt_id: newId('a') }), 'a claim');
  // Its history stays: the executor and its attempt are never removed.
  refusedBy(d1, MSG.xDelete, () => run(d1, 'DELETE FROM coord_executors WHERE id = ?1', X));
  refusedBy(d1, 'coord_effect_attempts: never deleted', () => run(d1, 'DELETE FROM coord_effect_attempts WHERE id = ?1', a));
  // A replacement W, by the steward operation: a new id.
  const W = (await executor(d1, { name: 'w-replacement' })).xid;
  assert.notEqual(W, X);
  // Before the lease ends nothing resolves the open attempt: W cannot report it (only its own executor reports) or lapse
  // it; no steward cancels a claimed effect; no second attempt opens.
  refusedBy(d1, MSG.aClose, () => report(d1, W, f, a, 'succeeded'), 'the replacement reports the earlier attempt');
  refusedBy(d1, MSG.aClose, () => observe(d1, W, f, { attempt: a, result: 'absent', lapse: true, state: 'pending', notBefore: now(d1) }),
    'a lapse before the lease ends');
  refusedBy(d1, MSG.fMove, () => moveBy(d1, f, steward(d1, 'effect_cancel', f), "state = 'cancelled', result = 'cancelled'"),
    'a steward cancels the claimed effect');
  refusedBy(d1, [MSG.aFresh, MSG.aMatch], () => claim(d1, W, f), 'a second attempt while one is open');
  // W never speaks as X: not as its executor_id, and an attempt's executor never changes.
  refusedBy(d1, MSG.shape, () => event(d1, { actor: W, action: 'effect_report', kind: K.owned, executor_id: X, effect_id: f,
    attempt_id: a }), 'executor_id the earlier executor');
  refusedBy(d1, [MSG.aFixed, MSG.aOnce, MSG.aClose], () => run(d1, 'UPDATE coord_effect_attempts SET executor = ?2 WHERE id = ?1', a, W),
    'the attempt reassigned');
  // After the lease: W observes and lapses the attempt. The attempt keeps X as its executor and closes 'lapsed', never
  // 'succeeded': W acknowledges nothing in X's name, and the observation is W's own.
  d1.control.now = held.attempt.expires_at;
  const seen = observe(d1, W, f, { attempt: a, result: 'absent', lapse: true, state: 'pending', notBefore: now(d1) });
  const closed = attemptOf(d1, a);
  assert.deepEqual([closed.executor, closed.outcome, closed.close_event], [X, 'lapsed', seen.id]);
  assert.deepEqual(get(d1, 'SELECT executor, attempt_id, result FROM coord_effect_observations WHERE event = ?1', seen.id),
    { executor: W, attempt_id: a, result: 'absent' });
  assert.deepEqual([effectOf(d1, f).state, effectOf(d1, f).attempts, effectOf(d1, f).attempt], ['pending', 1, a]);
  // W claims anew: attempt 2, its own; it closes unknown.
  const { a: b } = claim(d1, W, f);
  assert.deepEqual([attemptOf(d1, b).executor, attemptOf(d1, b).n], [W, 2]);
  report(d1, W, f, b, 'unknown');
  // Expiry: W expires; the unknown effect waits, and an observation by a later executor V reconciles it, never W.
  const wExp = get(d1, 'SELECT expires_at FROM coord_executors WHERE id = ?1', W).expires_at;
  d1.control.now = wExp - 10;
  const V = (await executor(d1, { name: 'v-later' })).xid;
  d1.control.now = wExp;
  refusedBy(d1, MSG.shape, () => observe(d1, W, f, { attempt: b, result: 'present', state: 'done' }), 'the expired executor observes');
  assert.equal(effectOf(d1, f).state, 'unknown');
  observe(d1, V, f, { attempt: b, result: 'present', state: 'done' });
  assert.equal(effectOf(d1, f).state, 'done');
  // A lease may outlive its executor (0009 checks the executor at the claim's time only): V claims another effect in its
  // last minutes, cannot report once expired, and the attempt lapses by another executor's observation after the lease,
  // as a crashed executor's would.
  const vExp = get(d1, 'SELECT expires_at FROM coord_executors WHERE id = ?1', V).expires_at;
  d1.control.now = vExp - 100;
  const U = (await executor(d1, { name: 'u-later' })).xid;
  assert.equal((await syntheticProducer(d1, A)).outcome, 'applied');
  const f2 = get(d1, "SELECT id FROM coord_effects WHERE type = 'projection_sync' AND state = 'pending' ORDER BY rowid DESC LIMIT 1").id;
  const { a: c } = claim(d1, V, f2);
  assert.ok(attemptOf(d1, c).expires_at > vExp, 'the lease ends after its executor');
  d1.control.now = vExp;
  refusedBy(d1, MSG.shape, () => report(d1, V, f2, c, 'succeeded'), 'a report after the executor expired');
  d1.control.now = attemptOf(d1, c).expires_at;
  accepts(d1, () => observe(d1, U, f2, { attempt: c, result: 'present', lapse: true, state: 'done' }), 'lapsed by another executor');
  // Every executor and attempt remains recorded.
  assert.equal(get(d1, 'SELECT count(*) AS n FROM coord_executors').n, 6);
  assert.equal(get(d1, 'SELECT count(*) AS n FROM coord_effect_attempts').n, 3);
});
