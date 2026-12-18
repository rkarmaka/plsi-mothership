// Project creation (008E.1a, coord-projects.js) and migration 0005's project rules over the node:sqlite D1 fake:
// owner-led and communal creation (PJ1, PJ2), kinds (PJ3), ownership the client cannot choose (PJ4), the transactional
// quota (PJ5), the creator's standing and the principals (PJ6, PJ7), replays and lost responses (PJ8, PJ9), effects and
// post-conditions (PJ10), the integrity rules (PJ11, PJ13), the migration (PJ12, PJ17), the source (PJ14), strict request
// fields (PJ15), what is stored and answered (PJ16) and a drawn id already taken (PJ18). Kinds, domains, secrets, ids and
// handles are synthetic (coord-synthetic.js). Evidence: node:sqlite and Node's WebCrypto, one call at a time; competing
// requests are interleaved sequentially, never concurrent, so nothing here shows deployed D1 behaviour under concurrency.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { MIGRATIONS, fakeD1, migrations } from './d1.js';
import { COORD } from '../public/_worker.js/config.js';
import { SCHEMA_VERSION } from '../public/_worker.js/coord.js';
import { requestFingerprint, requestKey } from '../public/_worker.js/coord-codes.js';
import { isId, newId } from '../public/_worker.js/coord-ids.js';
import { BOOTSTRAP, CURRENT, ENROLLMENT, OPERATOR, protectedChange } from '../public/_worker.js/coord-op.js';
import { createProject } from '../public/_worker.js/coord-projects.js';
import { issueRoleCode } from '../public/_worker.js/coord-issue.js';
import { renounceRole, revokeRole } from '../public/_worker.js/coord-roles.js';
import { liftRestriction, restrictIdentity } from '../public/_worker.js/coord-restrict.js';
import { reinstateIdentity, suspendIdentity } from '../public/_worker.js/coord-suspend.js';
import { revokeIdentity } from '../public/_worker.js/coord-revoke.js';
import { actorCheck } from '../public/_worker.js/research-auth.js';
import * as states from './coord-states.js';
import { A, B, C, D, DOMAINS, E, ENV, G, K, OS, S, T0, UNKNOWN, applied, appoint, count, cred, get, ident, late, losing,
  nonce, otherForms, refused, refusedWhole, rewriting, rows, unchanged, unsent, withDraw, world } from './coord-synthetic.js';

const create = async (d1, by, kind = K.owned, tv = 1) => createProject(d1, DOMAINS, await cred(by, tv), { kind, nonce: nonce() });
const project = async (d1, by, kind = K.owned) => (await applied(create(d1, by, kind))).project_id;
const projectRow = (d1, id) => get(d1, 'SELECT * FROM coord_projects WHERE id = ?1', id);
const tables = (d1) => Object.fromEntries(rows(d1, "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
  .map(({ name }) => [name, rows(d1, `SELECT * FROM "${name}" ORDER BY 1`)]));
const changed = (before, after) => Object.keys(after).filter((t) => JSON.stringify(before[t]) !== JSON.stringify(after[t]));
// The 0004 lifecycle fields, null on every project event.
const NO_LIFECYCLE = Object.freeze({ role: null, code_id: null, grant_id: null, restriction_id: null, suspension_id: null,
  gen: null, tv: null, voided: null });
const inGuard = (change) => (s) => (/^(INSERT INTO coord_events|SELECT)\b/.test(s) ? change(s) : s);
const suspend = async (d1, r) => applied(suspendIdentity(d1, ENV, OS, { rid: r, reason: 'security', gen: ident(d1, r).gen, nonce: nonce() }));
const reinstate = async (d1, r) => applied(reinstateIdentity(d1, ENV, OS, { rid: r, nonce: nonce(),
  suspension_id: get(d1, 'SELECT id FROM coord_suspensions WHERE rid = ?1 AND reinstated_at IS NULL', r).id }));
const restriction = (d1, r, kind) => get(d1, 'SELECT count(*) + count(lifted_at) AS n FROM coord_kind_restrictions WHERE rid = ?1 '
  + 'AND kind = ?2', r, kind).n;
const restrict = async (d1, by, r, kind) => applied(restrictIdentity(d1, await cred(by), { kind, rid: r, reason: 'conduct',
  rev: restriction(d1, r, kind), nonce: nonce() }));
const lift = async (d1, by, r, kind) => applied(liftRestriction(d1, await cred(by), { kind, rid: r, nonce: nonce(),
  restriction_id: get(d1, 'SELECT id FROM coord_kind_restrictions WHERE rid = ?1 AND kind = ?2 AND lifted_at IS NULL', r, kind).id }));

test('PJ1 owner-led: one event and one project, owned by its creator, of the scope\'s kind; nothing else changes', async () => {
  const d1 = await world();
  const before = tables(d1);
  const n = nonce();
  const out = await createProject(d1, DOMAINS, await cred(B), { kind: K.owned, nonce: n });
  const answer = out.external;
  assert.deepEqual(Object.keys(answer).sort(), ['kind', 'ok', 'project_id', 'replay']);
  assert.deepEqual({ ...answer, project_id: null }, { ok: true, replay: false, kind: K.owned, project_id: null });
  assert.ok(isId('p', answer.project_id));
  const ev = out.internal.event;
  assert.deepEqual({ ...ev, id: null }, { id: null, at: T0, actor: B, subject: B, kind: K.owned, ...NO_LIFECYCLE,
    project_id: answer.project_id, offer_id: null, membership_id: null, subject_id: null, version_id: null, digest: null,
    review_id: null, consent_id: null, decision_id: null, executor_id: null, effect_id: null, attempt_id: null, source_id: null,
    verification_id: null, publication_id: null });
  assert.deepEqual(get(d1, 'SELECT action, key, fingerprint FROM coord_events WHERE id = ?1', ev.id), { action: 'project_create',
    key: await requestKey(n), fingerprint: await requestFingerprint({ action: 'project_create', principal: B,
      scope: `kind:${K.owned}`, params: {} }) });
  assert.deepEqual(projectRow(d1, answer.project_id), { id: answer.project_id, kind: K.owned, owner: B, created_by: B,
    created_at: T0, create_event: ev.id });
  assert.deepEqual(changed(before, tables(d1)), ['coord_events', 'coord_projects']);
  // Ownership confers no role and no membership.
  assert.equal(count(d1, 'coord_roles', `rid = '${B}'`), 0);
  assert.equal(count(d1, 'coord_memberships'), 0);
});

test('PJ2 communal: no owner, never a stand-in; only the domain\'s creators; the creator gains nothing; steward-created owner-led', async () => {
  const d1 = await world();
  await unchanged(d1, () => create(d1, B, K.open), refused('not_permitted'));
  await unchanged(d1, () => create(d1, A, K.open), refused('not_permitted')); // a steward of other kinds only
  const out = await applied(create(d1, S, K.open));
  const row = projectRow(d1, out.project_id);
  assert.deepEqual({ ...row, create_event: null }, { id: out.project_id, kind: K.open, owner: null, created_by: S, created_at: T0,
    create_event: null });
  assert.equal(get(d1, 'SELECT subject FROM coord_events WHERE id = ?1', row.create_event).subject, null);
  // A second steward creates too; neither creator owns or is a member of the other's or its own project.
  await appoint(d1, S, C, 'steward', K.open);
  const other = await project(d1, C, K.open);
  assert.equal(projectRow(d1, other).owner, null);
  assert.equal(count(d1, 'coord_memberships'), 0);
  // syn_shared: owner-led, kind stewards create, and the steward who creates owns it.
  await unchanged(d1, () => create(d1, B, K.shared), refused('not_permitted'));
  const shared = await project(d1, A, K.shared);
  assert.equal(projectRow(d1, shared).owner, A);
});

test('PJ3 kinds: no domain or unknown is kind_unsupported before the store; registered with a domain but not initialized is kind_uninitialized', async () => {
  const d1 = await world();
  for (const kind of [K.bare, 'syn_none']) await unchanged(d1, () => create(d1, B, kind), refused('kind_unsupported'), 0, kind);
  await unchanged(d1, () => create(d1, B, K.fresh), refused('kind_uninitialized'), undefined, K.fresh);
  // The database refuses a project in a kind that is not initialized whatever the guard says (coord_kind_init key).
  assert.throws(() => d1.raw.prepare('INSERT INTO coord_projects (id, kind, owner, created_by, created_at, create_event) '
    + 'VALUES (?1, ?2, ?3, ?3, ?4, ?5)').run(newId('p'), K.fresh, B, T0, newId('e')), /FOREIGN KEY|coord_projects/);
  assert.equal(count(d1, 'coord_projects'), 0);
});

test('PJ4 the client never chooses the owner or the policy: no such field exists, and one kind keeps one policy', async () => {
  const d1 = await world();
  for (const extra of [{ owner: C }, { owner: null }, { ownership: 'communal' }, { created_by: C }, { project_id: newId('p') },
    { subject: C }, { policy: 'communal' }, { domain: K.open }]) {
    await unchanged(d1, async () => createProject(d1, DOMAINS, await cred(B), { kind: K.owned, nonce: nonce(), ...extra }),
      refused('bad_request'), 0, JSON.stringify(extra));
  }
  const p = await project(d1, B);
  const q = await project(d1, S, K.open);
  assert.deepEqual([projectRow(d1, p).owner, projectRow(d1, q).owner], [B, null]);
  // The one-policy rule: a communal project in syn_owned, or an owner-led one in syn_open, is refused even with a
  // matching event (raw SQL standing in for a defective domain or caller).
  for (const [kind, owner, actor] of [[K.owned, null, C], [K.open, S, S]]) {
    const e = event(d1, { actor, action: 'project_create', kind, subject: owner, project_id: newId('p') });
    assert.throws(() => insertProject(d1, e, { owner }), /all owner-led or all communal/, kind);
  }
});

test('PJ5 the quota: 10 projects per creator per kind, all counted, checked inside the transaction and again before commit', async () => {
  assert.equal(COORD.quota.projectsPerCreator, 10);
  const d1 = await world();
  for (let i = 0; i < 9; i += 1) await project(d1, B);
  // A competitor fills the quota after this request's checks before the store: inside the transaction it is refused.
  const first = async () => applied(create(d1, B));
  const raced = await createProject(late(d1, first), DOMAINS, await cred(B), { kind: K.owned, nonce: nonce() });
  assert.deepEqual(raced.external, refused('project_quota'));
  assert.equal(count(d1, 'coord_projects', `created_by = '${B}'`), 10); // the competitor's tenth only
  assert.equal(count(d1, 'coord_events', `action = 'project_create' AND actor = '${B}'`), 10);
  await unchanged(d1, () => create(d1, B), refused('project_quota'));
  // Per creator and per kind: another creator, and the same creator in another kind, are unaffected.
  await project(d1, C);
  await appoint(d1, A, B, 'steward', K.shared);
  await project(d1, B, K.shared);
  // Every project counts: 008E.1a closes none, so the quota is never freed.
  assert.equal(count(d1, 'coord_projects', `created_by = '${B}' AND kind = '${K.owned}'`), 10);
  // With the guard's quota check loosened, the post-condition alone refuses the 11th before commit.
  const loose = inGuard((s) => s.replace(/(created_by = \?\d+\)) < (\?\d+)/, '$1 < $2 + 1'));
  await unchanged(d1, async () => createProject(rewriting(d1, loose), DOMAINS, await cred(B), { kind: K.owned, nonce: nonce() }),
    UNKNOWN, undefined, 'post-condition');
  assert.equal(count(d1, 'coord_projects', `created_by = '${B}' AND kind = '${K.owned}'`), 10);
});

test('PJ6 the creator\'s standing inside the transaction: outdated, restricted in the kind, suspended, revoked; menus read now', async () => {
  const d1 = await world();
  states.rotate(d1, C); // fixture: C's credential version 2
  await unchanged(d1, () => create(d1, C, K.owned, 1), refused('credential_outdated'));
  await unchanged(d1, () => create(d1, C, K.owned, 3), refused('unauthorized'));
  await applied(create(d1, C, K.owned, 2));
  await restrict(d1, A, D, K.owned);
  await unchanged(d1, () => create(d1, D), refused('identity_restricted'));
  await restrict(d1, A, D, K.shared);
  await lift(d1, A, D, K.owned);
  await project(d1, D); // a live restriction in syn_shared does not touch its standing in syn_owned
  await suspend(d1, E);
  await unchanged(d1, () => create(d1, E), refused('identity_suspended'));
  await reinstate(d1, E);
  await project(d1, E);
  await applied(revokeIdentity(d1, await cred(E), { tv: 1, gen: ident(d1, E).gen, nonce: nonce() }));
  await unchanged(d1, () => create(d1, E), refused('identity_revoked'));
  // A creation menu of kind stewards is read inside the transaction: a revoked, renounced or restricted steward is refused.
  const g = await appoint(d1, S, B, 'steward', K.open);
  await project(d1, B, K.open);
  await applied(revokeRole(d1, await cred(S), { kind: K.open, rid: B, role: 'steward', grant_id: g, nonce: nonce() }));
  await unchanged(d1, () => create(d1, B, K.open), refused('not_permitted'));
  const g2 = await appoint(d1, S, G, 'steward', K.open);
  await project(d1, G, K.open);
  await applied(renounceRole(d1, await cred(G), { kind: K.open, role: 'steward', grant_id: g2, nonce: nonce() }));
  await unchanged(d1, () => create(d1, G, K.open), refused('not_permitted'));
  await appoint(d1, S, G, 'steward', K.open); // appointed again (a new grant), then restricted in the kind
  await restrict(d1, S, G, K.open);
  await unchanged(d1, () => create(d1, G, K.open), refused('identity_restricted'));
});

test('PJ7 no operator, bootstrap or enrollment principal creates a project or runs a membership action; the database refuses such events too', async () => {
  const d1 = await world();
  const spec = (by, scope) => ({ action: 'project_create', by, scope, nonce: nonce(), values: { p: newId('p') },
    event: { project_id: '@p' }, effects: [{ rows: 1, sql: 'INSERT INTO coord_projects (id, kind, owner, created_by, created_at, '
      + `create_event) SELECT ev.project_id, ev.kind, NULL, ev.actor, ev.at, ev.id FROM ${CURRENT}` }] });
  const kind = { scope: 'kind', kind: K.open };
  for (const [why, s] of [['bootstrap', spec(BOOTSTRAP, kind)], ['operator', spec(OPERATOR, { scope: 'identity' })],
    ['enrollment', { ...spec(ENROLLMENT, kind), event: { project_id: '@p', subject: `'${A}'` } }]]) {
    d1.control.calls = 0;
    await assert.rejects(protectedChange(d1, s), TypeError, why);
    assert.equal(d1.control.calls, 0, why);
  }
  // The operations take a research credential only.
  for (const by of [BOOTSTRAP, OPERATOR, ENROLLMENT, { rid: B, tv: 1 }, actorCheck(await cred(B), { scope: 'kind', kind: K.owned })]) {
    await assert.rejects(createProject(d1, DOMAINS, by, { kind: K.owned, nonce: nonce() }), TypeError);
  }
  for (const actor of ['bootstrap', 'operator']) {
    assert.throws(() => event(d1, { actor, action: 'project_create', kind: K.open, project_id: newId('p') }),
      /outside its action's shape/, actor);
  }
  // The membership actions alike: the runner refuses each principal before any store call, and the database refuses
  // either secret as the actor of each (a join or leave names its actor as subject, which only a research id can be).
  for (const action of ['member_offer', 'offer_cancel', 'member_join', 'member_leave', 'member_remove']) {
    for (const [why, s] of [['bootstrap', spec(BOOTSTRAP, kind)], ['operator', spec(OPERATOR, { scope: 'identity' })],
      ['enrollment', { ...spec(ENROLLMENT, kind), event: { project_id: '@p', subject: `'${A}'` } }]]) {
      d1.control.calls = 0;
      await assert.rejects(protectedChange(d1, { ...s, action }), TypeError, `${why} ${action}`);
      assert.equal(d1.control.calls, 0, `${why} ${action}`);
    }
  }
  const shapes = { member_offer: { subject: C, offer_id: newId('i') }, offer_cancel: { subject: C, offer_id: newId('i') },
    member_join: { subject: C, offer_id: newId('i'), membership_id: newId('m') }, member_leave: { subject: C, membership_id: newId('m') },
    member_remove: { subject: C, membership_id: newId('m') } };
  for (const actor of ['bootstrap', 'operator']) {
    for (const [action, fields] of Object.entries(shapes)) {
      assert.throws(() => event(d1, { actor, action, kind: K.open, project_id: newId('p'), ...fields }), /outside its action's shape/,
        `${actor} ${action}`);
    }
  }
  assert.equal(count(d1, 'coord_projects'), 0);
  assert.equal(count(d1, 'coord_events', 'project_id IS NOT NULL'), 0);
});

test('PJ8 a replay is answered from its event under current authority; a refused retry undoes nothing', async () => {
  const d1 = await world();
  const g = await appoint(d1, S, B, 'steward', K.open);
  const req = { kind: K.open, nonce: nonce() };
  const first = await applied(createProject(d1, DOMAINS, await cred(B), req));
  const again = await createProject(d1, DOMAINS, await cred(B), { ...req });
  assert.deepEqual(again.external, { ...first, replay: true });
  assert.equal(count(d1, 'coord_events', "action = 'project_create'"), 1);
  // The same nonce with another kind is another request: request_reused, nothing created.
  await unchanged(d1, async () => createProject(d1, DOMAINS, await cred(B), { kind: K.owned, nonce: req.nonce }),
    refused('request_reused'));
  // The quota is consumed by the change, never a replay check: still acknowledged with the quota full.
  for (let i = 1; i < 10; i += 1) await project(d1, B, K.open);
  assert.deepEqual((await createProject(d1, DOMAINS, await cred(B), { ...req })).external, { ...first, replay: true });
  // Authority lost: the acknowledgement is refused, and the project stays.
  await applied(revokeRole(d1, await cred(S), { kind: K.open, rid: B, role: 'steward', grant_id: g, nonce: nonce() }));
  await unchanged(d1, async () => createProject(d1, DOMAINS, await cred(B), { ...req }), refused('not_permitted'));
  await restrict(d1, S, B, K.open);
  await unchanged(d1, async () => createProject(d1, DOMAINS, await cred(B), { ...req }), refused('identity_restricted'));
  assert.ok(projectRow(d1, first.project_id));
  // An owner-led creation is acknowledged while its creator authenticates (the menu is 'any').
  const owned = { kind: K.owned, nonce: nonce() };
  const p = await applied(createProject(d1, DOMAINS, await cred(C), owned));
  assert.deepEqual((await createProject(d1, DOMAINS, await cred(C), { ...owned })).external, { ...p, replay: true });
});

test('PJ9 a failure at any statement rolls everything back; unsent and lost requests resolve with the identical request', async () => {
  const d1 = await world();
  const req = { kind: K.owned, nonce: nonce() };
  const send = async (b = d1) => createProject(b, DOMAINS, await cred(B), { ...req });
  for (let at = 1; at < 5; at += 1) {
    d1.control.between = (j) => { if (j === at) throw new Error('injected'); };
    await unchanged(d1, send, UNKNOWN, undefined, `at ${at}`);
  }
  let seen = 0;
  d1.control.between = (j) => { seen = Math.max(seen, j + 1); };
  assert.equal((await send()).internal.outcome, 'applied');
  d1.control.between = null;
  assert.equal(seen, 5); // the guard, the diagnosis, the project, its count, the post-conditions
  assert.equal((await send()).internal.outcome, 'replayed');
  for (const [binding, outcome] of [[unsent, 'applied'], [losing, 'replayed']]) {
    const m = { kind: K.owned, nonce: nonce() };
    assert.deepEqual((await createProject(binding(d1), DOMAINS, await cred(C), { ...m })).external, UNKNOWN);
    assert.equal((await createProject(d1, DOMAINS, await cred(C), { ...m })).internal.outcome, outcome);
  }
  assert.equal(count(d1, 'coord_projects'), 3);
  assert.equal(count(d1, 'coord_events', "action = 'project_create'"), 3);
});

test('PJ10 a missing, doubled or wrong project aborts before commit, with 0005\'s rules and, labelled, with them dropped', async () => {
  const d1 = await world();
  const run = async (edit, by = B, kind = K.owned) => createProject(rewriting(d1, edit), DOMAINS, await cred(by), { kind, nonce: nonce() });
  const effect = (change) => (s) => (s.startsWith('INSERT INTO coord_projects') ? change(s) : s);
  const variants = [
    ['no project', effect((s) => `${s} AND 0`), B, K.owned],
    ['two projects', effect((s) => `${s} UNION ALL SELECT '${newId('p')}', ev.kind, ev.subject, ev.actor, ev.at, ev.id FROM `
      + `${s.match(/coord_events AS ev WHERE ev\.key = \?\d+ AND ev\.attempt = \?\d+/)[0]}`), B, K.owned],
    ['owner-led with no owner', effect((s) => s.replace('ev.kind, ev.subject, ev.actor', 'ev.kind, NULL, ev.actor')), B, K.owned],
    ['communal with an owner', effect((s) => s.replace('ev.kind, ev.subject, ev.actor', 'ev.kind, ev.actor, ev.actor')), S, K.open],
    ['another creator', effect((s) => s.replace('ev.subject, ev.actor, ev.at', `ev.subject, '${C}', ev.at`)), S, K.open],
    ['another kind', effect((s) => s.replace('ev.project_id, ev.kind,', `ev.project_id, '${K.shared}',`)), B, K.owned],
    ['another time', effect((s) => s.replace('ev.actor, ev.at, ev.id', 'ev.actor, ev.at + 1, ev.id')), B, K.owned],
  ];
  for (const [why, edit, by, kind] of variants) await unchanged(d1, () => run(edit, by, kind), UNKNOWN, undefined, why);
  d1.raw.exec('DROP TRIGGER coord_projects_insert_matches; DROP TRIGGER coord_projects_one_policy');
  for (const [why, edit, by, kind] of variants) await unchanged(d1, () => run(edit, by, kind), UNKNOWN, undefined, `runner: ${why}`);
  assert.equal((await run((s) => s)).internal.outcome, 'applied');
});

// Raw SQL standing in for a defective statement: an event with a fresh id, key and attempt at the service clock.
function event(d1, fields) {
  const e = { id: newId('e'), key: randomBytes(32).toString('hex'), fingerprint: randomBytes(32).toString('hex'), attempt: randomUUID(),
    at: get(d1, 'SELECT unixepoch() AS t').t, ...fields };
  const names = Object.keys(e);
  d1.raw.prepare(`INSERT INTO coord_events (${names.join(', ')}) VALUES (${names.map((_, i) => `?${i + 1}`).join(', ')})`)
    .run(...Object.values(e));
  return e;
}
function insertProject(d1, e, over = {}, verb = 'INSERT') {
  const row = { id: e.project_id, kind: e.kind, owner: e.subject ?? null, created_by: e.actor, created_at: e.at, create_event: e.id,
    ...over };
  const names = Object.keys(row);
  d1.raw.prepare(`${verb} INTO coord_projects (${names.join(', ')}) VALUES (${names.map((_, i) => `?${i + 1}`).join(', ')})`)
    .run(...Object.values(row));
}

test('PJ11 projects never change and are never deleted; each matches its own event; a taken key is refused in every form', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  const e = get(d1, 'SELECT * FROM coord_events WHERE project_id = ?1', p);
  for (const [col, value] of [['id', newId('p')], ['kind', K.shared], ['owner', C], ['owner', null], ['created_by', C],
    ['created_at', T0 + 1], ['create_event', newId('e')]]) {
    assert.throws(() => d1.raw.prepare(`UPDATE coord_projects SET ${col} = ?1 WHERE id = ?2`).run(value, p), /never changed/, col);
  }
  assert.throws(() => d1.raw.prepare('DELETE FROM coord_projects WHERE id = ?1').run(p), /never deleted/);
  for (const verb of ['INSERT', 'INSERT OR REPLACE', 'INSERT OR IGNORE', 'REPLACE']) {
    assert.throws(() => insertProject(d1, e, {}, verb), /already used/, verb);
  }
  // A new project must match its event: action, id, kind, creator, owner, time.
  const fresh = (fields = {}) => event(d1, { actor: C, action: 'project_create', kind: K.owned, subject: C, project_id: newId('p'),
    ...fields });
  for (const [why, mk, over] of [
    ['another id', fresh, { id: newId('p') }], ['another kind', fresh, { kind: K.shared }],
    ['another creator', fresh, { created_by: D, owner: D }],
    // syn_open holds no project yet, so its one-policy rule is silent: the event (no owner) refuses an owner.
    ['another owner', () => fresh({ actor: S, kind: K.open, subject: null }), { owner: S }],
    ['another time', fresh, { created_at: T0 + 1 }], ['no event', fresh, { create_event: newId('e') }],
    ['another action', () => ({ ...get(d1, 'SELECT * FROM coord_events WHERE action = ?1', 'bootstrap_redeem'), project_id: newId('p') }), {}]]) {
    const ev = mk();
    assert.throws(() => insertProject(d1, ev, over), /matches its creating event|FOREIGN KEY|owner = created_by/, why);
  }
  // The owner is the creator or nobody (CHECK); one creating event per project id (index and rule).
  const ev = fresh();
  assert.throws(() => insertProject(d1, ev, { owner: D }), /CHECK|matches/);
  assert.throws(() => event(d1, { actor: C, action: 'project_create', kind: K.owned, subject: C, project_id: p }), /already created/);
  assert.equal(count(d1, 'coord_projects'), 1);
});

const MIGRATION = readFileSync(new URL('0005_projects_membership.sql', MIGRATIONS), 'utf8');
function migrated(n) {
  const db = fakeD1({ migrate: false });
  for (const f of migrations().slice(0, n)) db.raw.exec(readFileSync(new URL(f, MIGRATIONS), 'utf8'));
  return db;
}

test('PJ12 0005 applies after 0004 and records version 5; 0001 to 0004 are unedited; its objects exactly; its text', () => {
  for (const [f, digest] of [['0001_coord_schema.sql', 'd355d8b1e976386956b893f872a0444f524c7d5aa1769d34bff26ca3e31f102a'],
    ['0002_research_identity.sql', '5b65396c9525b305bb5b0f0c7cdff13c7e8103ca00f2b32afce111c35e168621'],
    ['0003_enrollment_roles.sql', '3592498b165b3b8740a324402b083ea8a7da83d6bd5779a1668b03e7bffc5c58'],
    ['0004_identity_lifecycle.sql', '7c395dbac931f2590849d65400bbca4a7d9c762889b007e5f058781dfced6967']]) {
    assert.equal(createHash('sha256').update(readFileSync(new URL(f, MIGRATIONS))).digest('hex'), digest, f);
  }
  // 0005 is the fifth migration. The whole list and SCHEMA_VERSION exactly are pinned by the latest migration's own test
  // (008E.1b: PX1, 0006).
  assert.deepEqual(migrations().slice(0, 5), ['0001_coord_schema.sql', '0002_research_identity.sql', '0003_enrollment_roles.sql',
    '0004_identity_lifecycle.sql', '0005_projects_membership.sql']);
  assert.ok(SCHEMA_VERSION >= 5);
  const v4 = migrated(4);
  const v5 = migrated(5);
  const versions = (db) => rows(db, 'SELECT version FROM coord_schema ORDER BY version').map((r) => r.version);
  assert.deepEqual([versions(v4), versions(v5)], [[1, 2, 3, 4], [1, 2, 3, 4, 5]]);
  const named = (db, type) => rows(db, "SELECT name, sql FROM sqlite_master WHERE type = ?1 AND name LIKE 'coord_%' ORDER BY name", type);
  const added = (type) => named(v5, type).map((r) => r.name).filter((n) => !named(v4, type).some((r) => r.name === n));
  assert.deepEqual(added('table'), ['coord_member_offers', 'coord_memberships', 'coord_projects']);
  assert.deepEqual(added('view'), []);
  assert.deepEqual(added('index'), ['coord_events_membership', 'coord_events_offer', 'coord_events_project',
    'coord_member_offers_outstanding', 'coord_memberships_live', 'coord_projects_creator']);
  assert.deepEqual(added('trigger'), ['coord_events_project_fresh', 'coord_events_project_shape', 'coord_member_offers_close_matches',
    'coord_member_offers_close_once', 'coord_member_offers_fixed', 'coord_member_offers_insert_fresh',
    'coord_member_offers_insert_matches', 'coord_member_offers_no_delete', 'coord_memberships_end_matches',
    'coord_memberships_end_once', 'coord_memberships_fixed', 'coord_memberships_insert_fresh', 'coord_memberships_insert_matches',
    'coord_memberships_no_delete', 'coord_projects_fixed', 'coord_projects_insert_fresh', 'coord_projects_insert_matches',
    'coord_projects_no_delete', 'coord_projects_one_policy']);
  for (const t of added('table')) assert.equal(get(v5, `SELECT strict FROM pragma_table_list WHERE name = '${t}'`).strict, 1, t);
  // Every earlier object keeps its exact definition; coord_events gains three columns at its end, in this order.
  for (const type of ['table', 'view', 'index', 'trigger']) {
    const after = new Map(named(v5, type).map((r) => [r.name, r.sql]));
    for (const { name, sql } of named(v4, type)) if (name !== 'coord_events') assert.equal(after.get(name), sql, name);
  }
  const cols = (db) => rows(db, "SELECT name FROM pragma_table_info('coord_events')").map((c) => c.name);
  assert.deepEqual(cols(v5), [...cols(v4), 'project_id', 'offer_id', 'membership_id']);
  // The text: the precondition first, no kind, no time function, the version last.
  assert.ok(MIGRATION.indexOf('INSERT INTO coord_assert') < MIGRATION.indexOf('INSERT INTO coord_actions'));
  assert.doesNotMatch(MIGRATION, /INSERT INTO coord_kinds|unixepoch|\b(datetime|julianday|strftime|date|time)\(|CURRENT_(TIME|DATE|TIMESTAMP)/i);
  // No role, code or grant: nothing written to, altered on or triggered by the role and code tables, and nothing dropped.
  assert.doesNotMatch(MIGRATION, /(INSERT INTO|ALTER TABLE|ON) coord_(roles|codes|code_voids|kind_init)\b|\bDROP\b|project_role/);
});

test('PJ17 0005 runs only on a store exactly at version 4: over version 3, or a second time, it aborts first and changes nothing', () => {
  for (const n of [3, 5]) {
    const db = migrated(n);
    const before = JSON.stringify(rows(db, 'SELECT type, name, sql FROM sqlite_master ORDER BY name')) + db.dump();
    assert.throws(() => db.raw.exec(MIGRATION), /coord_assert/, `at ${n}`);
    assert.equal(JSON.stringify(rows(db, 'SELECT type, name, sql FROM sqlite_master ORDER BY name')) + db.dump(), before, `at ${n}`);
  }
});

test('PJ13 the event shape: project fields only on their own actions, a research actor, no role, code or commitment', async () => {
  const d1 = await world();
  const p = newId('p');
  const base = { actor: B, kind: K.owned };
  const bad = [
    ['project_id on a role event', { ...base, action: 'role_renounce', subject: B, role: 'reviewer', grant_id: newId('g'), project_id: p }],
    ['no project_id', { ...base, action: 'project_create', subject: B }],
    ['an offer id on a creation', { ...base, action: 'project_create', subject: B, project_id: p, offer_id: newId('i') }],
    ['a membership id on an offer', { ...base, action: 'member_offer', subject: C, project_id: p, offer_id: newId('i'),
      membership_id: newId('m') }],
    ['no offer id on an acceptance', { ...base, action: 'member_join', subject: B, project_id: p, membership_id: newId('m') }],
    ['an offer id on a leave', { ...base, action: 'member_leave', subject: B, project_id: p, offer_id: newId('i'), membership_id: newId('m') }],
    ['no kind', { actor: B, action: 'project_create', subject: B, project_id: p }],
    ['a role', { ...base, action: 'project_create', subject: B, project_id: p, role: 'steward' }],
    ['a code', { ...base, action: 'project_create', subject: B, project_id: p, code_id: newId('c') }],
    ['a commitment', { ...base, action: 'project_create', subject: B, project_id: p, commitment: randomBytes(32).toString('hex') }],
    ['a grant on an acceptance', { ...base, action: 'member_join', subject: B, project_id: p, offer_id: newId('i'), membership_id: newId('m'),
      grant_id: newId('g') }],
    ['another owner', { ...base, action: 'project_create', subject: C, project_id: p }],
    ['an offer to oneself', { ...base, action: 'member_offer', subject: B, project_id: p, offer_id: newId('i') }],
    ['an offer to nobody', { ...base, action: 'member_offer', project_id: p, offer_id: newId('i') }],
    ['a cancellation of nobody\'s', { ...base, action: 'offer_cancel', project_id: p, offer_id: newId('i') }],
    ['another joins', { ...base, action: 'member_join', subject: C, project_id: p, offer_id: newId('i'), membership_id: newId('m') }],
    ['another leaves', { ...base, action: 'member_leave', subject: C, project_id: p, membership_id: newId('m') }],
    ['self-removal', { ...base, action: 'member_remove', subject: B, project_id: p, membership_id: newId('m') }],
    ['bootstrap', { ...base, actor: 'bootstrap', action: 'project_create', project_id: p }],
  ];
  for (const [why, fields] of bad) assert.throws(() => event(d1, fields), /outside its action's shape/, why);
  assert.equal(count(d1, 'coord_events', 'project_id IS NOT NULL'), 0);
  // Each shape that holds, as the operations write it.
  for (const fields of [{ ...base, action: 'project_create', subject: B, project_id: newId('p') },
    { actor: S, kind: K.open, action: 'project_create', project_id: newId('p') },
    { ...base, action: 'member_offer', subject: C, project_id: p, offer_id: newId('i'), grant_id: newId('g') },
    { ...base, action: 'offer_cancel', subject: C, project_id: p, offer_id: newId('i') },
    { ...base, action: 'member_join', subject: B, project_id: p, offer_id: newId('i'), membership_id: newId('m') },
    { ...base, action: 'member_leave', subject: B, project_id: p, membership_id: newId('m') },
    { ...base, action: 'member_remove', subject: C, project_id: p, membership_id: newId('m') }]) event(d1, fields);
  assert.equal(count(d1, 'coord_events', 'project_id IS NOT NULL'), 7);
});

test('PJ14 coord-projects.js: its imports, credential only, one action, no logging, network, clocks or conflict clauses, off every route', () => {
  const dir = new URL('../public/_worker.js/', import.meta.url);
  const source = (f) => readFileSync(new URL(f, dir), 'utf8');
  const text = source('coord-projects.js');
  assert.deepEqual([...text.matchAll(/from\s+['"]\.\/([\w.-]+)['"]/g)].map((m) => m[1]).sort(), ['config.js', 'coord-authority.js',
    'coord-codes.js', 'coord-domains.js', 'coord-fields.js', 'coord-ids.js', 'coord-op.js', 'research-auth.js']);
  assert.doesNotMatch(text, /console\.|\bfetch\(|RELAY_KV|headers\.get|\bbearer\(|Date\.now|RESEARCH_TOKEN_SECRET|plsr1|COORD_\w+_SECRET|canon/);
  assert.doesNotMatch(text, /\bOR\s+(IGNORE|REPLACE)\b|ON\s+CONFLICT|\bREPLACE\s+INTO/i);
  assert.doesNotMatch(text, /unixepoch\(|\b(datetime|julianday|strftime|date|time)\(|CURRENT_(TIME|DATE|TIMESTAMP)/i);
  assert.doesNotMatch(text, /\bBOOTSTRAP\b|\bENROLLMENT\b|\bOPERATOR\b/);
  assert.deepEqual([...text.matchAll(/action: '(\w+)'/g)].map((m) => m[1]), ['project_create']);
  assert.equal([...text.matchAll(/by: actorCheck\(cred, \{ scope: 'kind', kind \}\)/g)].length, 1);
  assert.ok(text.split('\n').length <= 300);
});

test('PJ15 createProject: exactly {kind, nonce}; a field missing or extra, or another form, is refused whole before any store call', async () => {
  const d1 = await world();
  const b = await cred(B);
  const valid = { kind: K.owned, nonce: nonce() };
  const { forms, reads } = otherForms(valid, { owner: B, rid: B, project_id: newId('p'), scope: 'identity', actor_rid: C,
    ownership: 'communal', subject: C, rev: 0 });
  for (const [why, input] of forms) await refusedWhole(d1, () => createProject(d1, DOMAINS, b, input), why);
  assert.equal(reads.n, 0);
  for (const bad of [{ kind: 'Syn', nonce: valid.nonce }, { kind: K.owned, nonce: 'x' }, { kind: 7, nonce: valid.nonce },
    { kind: K.owned, nonce: valid.nonce.toUpperCase() }]) {
    await refusedWhole(d1, () => createProject(d1, DOMAINS, b, bad), JSON.stringify(bad));
  }
  const out = await createProject(d1, DOMAINS, b, JSON.parse(JSON.stringify(valid)));
  assert.equal(out.internal.outcome, 'applied');
  assert.equal(count(d1, 'coord_events', "action = 'project_create'"), 1);
});

test('PJ16 no nonce, credential, key, fingerprint, event id or attempt is answered or stored; refusals are fixed codes', async () => {
  const d1 = await world();
  const n = nonce();
  const out = await createProject(d1, DOMAINS, await cred(B), { kind: K.owned, nonce: n });
  const text = JSON.stringify(out.external);
  const ev = get(d1, 'SELECT * FROM coord_events WHERE project_id = ?1', out.external.project_id);
  for (const secret of [n, ev.key, ev.fingerprint, ev.attempt, ev.id, 'plsr1']) assert.ok(!text.includes(secret), secret);
  assert.ok(!d1.dump().includes(n));
  for (const run of [() => create(d1, B, K.open), () => create(d1, B, K.bare), () => create(d1, B, K.fresh)]) {
    const r = await run();
    assert.deepEqual(Object.keys(r.external).sort(), ['error', 'ok']);
    assert.match(r.external.error, /^[a-z_]+$/);
  }
});

test('PJ18 a drawn project id already taken is refused as id_collision before anything is written, never left to a rule', async () => {
  const d1 = await world();
  // The first draw of a creation is the project's id.
  const p = (await withDraw(1, () => applied(create(d1, B)))).project_id;
  assert.equal(p, `p_${'07'.repeat(16)}`);
  await unchanged(d1, () => withDraw(1, () => create(d1, C)), refused('id_collision'));
  await unchanged(d1, () => withDraw(1, () => create(d1, S, K.open)), refused('id_collision')); // in another kind too
  await applied(create(d1, C)); // a fresh draw applies
  assert.equal(count(d1, 'coord_projects'), 2);
});
