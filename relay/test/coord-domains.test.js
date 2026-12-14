// The static domain registry skeleton (008E.1a, coord-domains.js) over the node:sqlite D1 fake: what a definition may
// say (DM1, DM2), the registry and its lookup (DM3), the SQL the kernel builds from a menu (DM4), missing and unknown
// domain configuration failing closed for every operation (DM5), bypass attempts by a trusted caller's other registry
// or by a request (DM6), and the module's source (DM7). The kinds and domains are synthetic (coord-synthetic.js); no
// production kind is registered. Evidence: node:sqlite, one call at a time.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { allowed, defineDomain, domainFor, registry } from '../public/_worker.js/coord-domains.js';
import { createProject } from '../public/_worker.js/coord-projects.js';
import { acceptOffer, cancelOffer, leaveProject, offerMembership, removeMember }
  from '../public/_worker.js/coord-membership.js';
import { A, B, C, DOMAINS, K, OPEN, OWNED, S, SHARED, applied, count, cred, get, nonce, refused, unchanged, world }
  from './coord-synthetic.js';

const ID = (p) => `${p}_${'0'.repeat(32)}`;
const valid = () => ({ kind: 'syn_x', ownership: 'owner_led', create: ['any'], offer: ['owner'], remove: ['owner'] });

test('DM1 a definition: exactly kind, ownership and three menus; the result is frozen, branded and a copy', () => {
  const def = valid();
  const d = defineDomain(def);
  assert.ok(Object.isFrozen(d) && Object.isFrozen(d.create) && Object.isFrozen(d.offer) && Object.isFrozen(d.remove));
  assert.deepEqual({ ...d, create: [...d.create], offer: [...d.offer], remove: [...d.remove] }, def);
  def.create.push('kind_steward'); // the definition's own arrays are not kept
  assert.deepEqual([...d.create], ['any']);
  // Each synthetic domain as declared, communal ones without an owner entry.
  assert.deepEqual([OWNED, OPEN, SHARED].map((x) => [x.kind, x.ownership, [...x.create], [...x.offer], [...x.remove]]), [
    ['syn_owned', 'owner_led', ['any'], ['owner'], ['owner', 'kind_steward']],
    ['syn_open', 'communal', ['kind_steward'], ['kind_steward'], ['kind_steward']],
    ['syn_shared', 'owner_led', ['kind_steward'], ['owner', 'kind_steward'], ['owner']]]);
  // Every allowed combination defines; the menus are fixed lists.
  for (const create of [['any'], ['kind_steward'], ['any', 'kind_steward']]) {
    for (const offer of [['owner'], ['kind_steward'], ['kind_steward', 'owner']]) {
      defineDomain({ ...valid(), create, offer, remove: ['kind_steward'] });
    }
  }
  defineDomain({ kind: 'syn_y', ownership: 'communal', create: ['any'], offer: ['kind_steward'], remove: ['kind_steward'] });
});

test('DM2 a definition with SQL, guards, effects, code, another field or a malformed choice is refused at definition', () => {
  const refusedDef = (def, why) => assert.throws(() => defineDomain(def), TypeError, why);
  // Anything that could carry SQL, executable code or a policy the kernel does not own, as an extra field.
  for (const [k, v] of [['guards', { offer: [{ error: 'x', sql: '1' }] }], ['effects', []], ['sql', 'DELETE FROM coord_projects'],
    ['check', () => null], ['owner', A], ['policy', 'open'], ['qualifying', ['1']], ['outbox', []], ['admin', ['any']],
    ['subjectTypes', []], ['review', { minimum: 0 }]]) refusedDef({ ...valid(), [k]: v }, `extra ${k}`);
  for (const k of Object.keys(valid())) {
    const def = valid();
    delete def[k];
    refusedDef(def, `missing ${k}`);
  }
  refusedDef(Object.defineProperty(valid(), 'create', { enumerable: true, get: () => ['any'] }), 'an accessor');
  refusedDef(Object.assign(Object.create({ remove: ['owner'] }), (({ remove, ...rest }) => rest)(valid())), 'inherited');
  for (const x of [null, undefined, 'syn_x', [], new Map(Object.entries(valid())), Object.assign(new (class X {})(), valid())]) {
    refusedDef(x, String(x));
  }
  for (const kind of ['', 'Syn', '1syn', 'syn-x', 'a'.repeat(33), 7, null]) refusedDef({ ...valid(), kind }, `kind ${kind}`);
  for (const ownership of ['owner', 'shared', 'none', '', null, true]) refusedDef({ ...valid(), ownership }, `ownership ${ownership}`);
  for (const [op, menu] of [['create', []], ['create', ['owner']], ['create', ['any', 'any']], ['create', 'any'],
    ['create', ['admin']], ['offer', ['any']], ['offer', ['member']], ['offer', []], ['offer', [null]], ['remove', ['any']],
    ['remove', ['self']], ['remove', ['owner', 'owner']], ['remove', { 0: 'owner', length: 1 }]]) {
    refusedDef({ ...valid(), [op]: menu }, `${op} ${JSON.stringify(menu)}`);
  }
  // A communal domain has no owner to name.
  for (const [offer, remove] of [[['owner'], ['kind_steward']], [['kind_steward'], ['owner']], [['owner', 'kind_steward'],
    ['kind_steward']]]) refusedDef({ ...valid(), ownership: 'communal', offer, remove }, 'communal owner');
});

test('DM3 a registry holds branded domains only, one per kind; the lookup refuses a look-alike and answers null for no domain', () => {
  const d = defineDomain(valid());
  const reg = registry(d, OWNED);
  assert.ok(Object.isFrozen(reg) && Object.isFrozen(reg.kinds));
  assert.deepEqual([...reg.kinds], ['syn_owned', 'syn_x']);
  assert.equal(domainFor(reg, 'syn_x'), d);
  assert.equal(domainFor(reg, 'syn_open'), null);
  assert.equal(domainFor(registry(), 'syn_owned'), null);
  // A copy, a clone, a spread or a hand-built object is not a domain; the same kind twice is refused.
  for (const fake of [{ ...d }, structuredClone({ ...d, create: [...d.create], offer: [...d.offer], remove: [...d.remove] }),
    Object.create(d), Object.freeze({ ...valid() }), valid(), null]) {
    assert.throws(() => registry(fake), TypeError);
  }
  assert.throws(() => registry(OWNED, defineDomain({ ...valid(), kind: 'syn_owned' })), TypeError);
  // Only a registry from registry() is looked up: a look-alike, a copy or another object throws.
  const lookAlike = { kinds: ['syn_owned'], get: () => OWNED, syn_owned: OWNED };
  for (const fake of [lookAlike, { ...reg }, Object.create(reg), new Map([['syn_owned', OWNED]]), null, undefined]) {
    assert.throws(() => domainFor(fake, 'syn_owned'), TypeError);
  }
  // Its contents cannot be changed through what it exposes.
  assert.throws(() => { reg.kinds.push('syn_y'); }, TypeError);
  assert.throws(() => { reg.extra = 1; }, TypeError);
  assert.equal(domainFor(reg, 'syn_y'), null);
});

test('DM4 a menu becomes kernel SQL: the fixed entry conditions only, combined with OR; nothing else is accepted', () => {
  assert.equal(allowed(OWNED, 'create'), '((1))');
  assert.equal(allowed(OWNED, 'offer'), '((p.owner IS @actor_rid))');
  const steward = "(EXISTS (SELECT 1 FROM coord_effective_roles WHERE rid = @actor_rid AND role = 'steward' AND kind = @scope_kind))";
  assert.equal(allowed(OPEN, 'create'), `(${steward})`);
  assert.equal(allowed(OWNED, 'remove'), `((p.owner IS @actor_rid) OR ${steward})`);
  assert.equal(allowed(SHARED, 'offer'), `((p.owner IS @actor_rid) OR ${steward})`);
  for (const op of ['join', 'leave', 'accept', 'cancel', 'review', '', 'toString', '__proto__']) {
    assert.throws(() => allowed(OWNED, op), TypeError, op);
  }
  for (const d of [{ ...OWNED }, valid(), null]) assert.throws(() => allowed(d, 'create'), TypeError);
});

test('DM5 missing or unknown domain configuration fails closed for every operation, before or inside the transaction', async () => {
  const d1 = await world();
  const p = (await applied(createProject(d1, DOMAINS, await cred(B), { kind: K.owned, nonce: nonce() }))).project_id;
  const ops = (kind, project = p) => [
    ['create', (c, reg) => createProject(d1, reg, c, { kind, nonce: nonce() })],
    ['offer', (c, reg) => offerMembership(d1, reg, c, { kind, project_id: project, rid: C, rev: 0, nonce: nonce() })],
    ['cancel', (c, reg) => cancelOffer(d1, reg, c, { kind, project_id: project, offer_id: ID('i'), nonce: nonce() })],
    ['accept', (c, reg) => acceptOffer(d1, reg, c, { kind, project_id: project, offer_id: ID('i'), nonce: nonce() })],
    ['leave', (c, reg) => leaveProject(d1, reg, c, { kind, project_id: project, membership_id: ID('m'), nonce: nonce() })],
    ['remove', (c, reg) => removeMember(d1, reg, c, { kind, project_id: project, rid: C, membership_id: ID('m'), nonce: nonce() })],
  ];
  const b = await cred(B);
  // syn_bare is registered and initialized but has no domain; syn_none is in neither the registry nor coord_kinds; an
  // empty registry, or one without the kind, knows no domain at all. Each is refused before any store call.
  for (const [kind, reg] of [[K.bare, DOMAINS], ['syn_none', DOMAINS], [K.owned, registry()], [K.owned, registry(OPEN, SHARED)]]) {
    for (const [why, run] of ops(kind)) await unchanged(d1, () => run(b, reg), refused('kind_unsupported'), 0, `${kind} ${why}`);
  }
  // A domain for a kind that coord_kinds does not hold: the runner refuses inside the transaction, changing nothing.
  const ghost = registry(defineDomain({ ...valid(), kind: 'syn_ghost' }));
  for (const [why, run] of ops('syn_ghost')) await unchanged(d1, () => run(b, ghost), refused('kind_unsupported'), undefined, why);
  // Not a registry at all: a programming error, thrown before anything is sent.
  for (const [why, run] of ops(K.owned)) {
    d1.control.calls = 0;
    await assert.rejects(run(b, { kinds: [K.owned] }), TypeError, why);
    await assert.rejects(run(b, OWNED), TypeError, why);
    assert.equal(d1.control.calls, 0, why);
  }
  assert.equal(count(d1, 'coord_projects'), 1);
});

test('DM6 neither another registry nor a request can change a kind\'s ownership policy, its menus or the domain chosen', async () => {
  const d1 = await world();
  const owned = (await applied(createProject(d1, DOMAINS, await cred(B), { kind: K.owned, nonce: nonce() }))).project_id;
  // A trusted caller passing another registry that declares syn_owned communal cannot mix policies in the kind: the
  // guard holds, but 0005's one-policy rule aborts the batch before commit, so it reads as unknown and nothing changes.
  const flipped = registry(defineDomain({ kind: K.owned, ownership: 'communal', create: ['any'], offer: ['kind_steward'],
    remove: ['kind_steward'] }));
  await unchanged(d1, async () => createProject(d1, flipped, await cred(C), { kind: K.owned, nonce: nonce() }),
    refused('outcome_unknown'));
  // A request names no domain, owner, policy or menu: such a field makes the whole request bad_request, before any store
  // call (each operation's strict-field test covers every other form).
  for (const extra of [{ domain: 'syn_open' }, { ownership: 'communal' }, { owner: C }, { create: ['any'] }, { offer: ['any'] },
    { guards: [] }, { sql: '1' }]) {
    await unchanged(d1, async () => createProject(d1, DOMAINS, await cred(C), { kind: K.owned, nonce: nonce(), ...extra }),
      refused('bad_request'), 0, JSON.stringify(extra));
  }
  // The scope's kind selects the domain: a syn_owned project named under syn_open's scope is not found, so syn_open's
  // menu (kind stewards offer) never applies to it, and S, a syn_open steward, gains nothing over it.
  await unchanged(d1, async () => offerMembership(d1, DOMAINS, await cred(S), { kind: K.open, project_id: owned, rid: C, rev: 0,
    nonce: nonce() }), refused('project_not_found'));
  await unchanged(d1, async () => offerMembership(d1, DOMAINS, await cred(S), { kind: K.owned, project_id: owned, rid: C, rev: 0,
    nonce: nonce() }), refused('not_permitted'));
  assert.equal(get(d1, 'SELECT owner FROM coord_projects WHERE id = ?1', owned).owner, B);
});

test('DM7 coord-domains.js: its imports, no SQL from outside, no code loading, no logging or network, off every route', () => {
  const dir = new URL('../public/_worker.js/', import.meta.url);
  const source = (f) => readFileSync(new URL(f, dir), 'utf8');
  const text = source('coord-domains.js');
  assert.deepEqual([...text.matchAll(/from\s+['"]\.\/([\w.-]+)['"]/g)].map((m) => m[1]).sort(), ['coord-authority.js', 'coord-fields.js']);
  assert.doesNotMatch(text, /\beval\(|new Function|\bimport\(|require\(|console\.|\bfetch\(|RELAY_KV|Date\.now|research-auth|canon/);
  assert.doesNotMatch(text, /\b(INSERT|UPDATE|DELETE|REPLACE)\b/); // it builds conditions only, never a write
  assert.ok(text.split('\n').length <= 300);
  const reached = new Set();
  for (const todo = ['index.js']; todo.length;) {
    const f = todo.pop();
    if (reached.has(f)) continue;
    reached.add(f);
    for (const m of source(f).matchAll(/\bfrom\s+['"]\.\/([\w.-]+\.js)['"]/g)) todo.push(m[1]);
  }
  assert.ok(reached.has('relay.js') && reached.has('coord.js'));
  for (const f of ['coord-domains.js', 'coord-projects.js', 'coord-membership.js']) assert.ok(!reached.has(f), f);
  // No production domain: the operations import only the lookup and the menu SQL, never the means to define or collect a
  // domain, and nothing else names the registry module.
  for (const f of ['coord-projects.js', 'coord-membership.js']) {
    assert.match(source(f), /^import \{ allowed, domainFor \} from '\.\/coord-domains\.js';$/m, f);
    const code = source(f).split('\n').filter((l) => !l.trimStart().startsWith('//')).join('\n'); // comments aside
    assert.doesNotMatch(code, /defineDomain|registry\(/, f);
  }
  for (const f of ['index.js', 'coord.js', 'coord-op.js', 'coord-store.js']) assert.doesNotMatch(source(f), /coord-domains/, f);
});
