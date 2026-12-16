// The static domain registry (008E.1a skeleton, 008E.2 and 008E.3 scientific choices; coord-domains.js) over the node:sqlite D1
// fake: what a definition may say (DM1, DM2), the registry and its lookup (DM3), the SQL the kernel builds from a menu (DM4), missing and unknown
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
import { createSubject, createVersion } from '../public/_worker.js/coord-subjects.js';
import { reviewVersion, supersedeReview, withdrawReview } from '../public/_worker.js/coord-reviews.js';
import { grantConsent, withdrawConsent } from '../public/_worker.js/coord-consent.js';
import { decideVersion } from '../public/_worker.js/coord-decisions.js';
import { A, B, C, DOMAINS, K, OPEN, OWNED, S, SHARED, applied, count, cred, doc, get, nonce, refused, unchanged, world }
  from './coord-synthetic.js';

const ID = (p) => `${p}_${'0'.repeat(32)}`;
const DIGEST = `sha256:${'0'.repeat(64)}`;
const valid = () => ({ kind: 'syn_x', ownership: 'owner_led', create: ['any'], offer: ['owner'], remove: ['owner'],
  author: ['owner'], attribution: 'participants', artifacts: 'none', reviews: 1, conflicts: [], consent: ['owner'],
  agreements: ['syn_x/1'] });
const menus = (d) => ({ ...d, create: [...d.create], offer: [...d.offer], remove: [...d.remove], author: [...d.author],
  conflicts: [...d.conflicts], consent: [...d.consent], agreements: [...d.agreements] });

test('DM1 a definition: exactly kind, ownership, four menus, two choices and the four 008E.3 choices; the result is frozen, branded and a copy', () => {
  const def = valid();
  const d = defineDomain(def);
  assert.ok([d, d.create, d.offer, d.remove, d.author, d.conflicts, d.consent, d.agreements].every(Object.isFrozen));
  assert.deepEqual(menus(d), def);
  def.create.push('kind_steward'); // the definition's own arrays are not kept
  def.author.push('member');
  def.conflicts.push('members');
  def.agreements.push('syn_x/2');
  assert.deepEqual([[...d.create], [...d.author], [...d.conflicts], [...d.agreements]],
    [['any'], ['owner'], [], ['syn_x/1']]);
  // 008E.3 choices of each synthetic domain as declared.
  assert.deepEqual([OWNED, OPEN, SHARED].map((x) => [x.reviews, [...x.conflicts], [...x.consent], [...x.agreements]]), [
    [1, ['members', 'former_members'], ['owner'], ['syn_publication/2', 'syn_publication/1']],
    [2, [], [], []],
    [1, ['members'], ['owner', 'contributors'], ['syn_shared/1']]]);
  for (const reviews of [1, 2, 3, 4, 5]) {
    for (const conflicts of [[], ['members'], ['former_members'], ['former_members', 'members']]) {
      for (const [consent, agreements] of [[[], []], [['owner'], ['a/1']], [['contributors'], ['a/1', 'b_2/999999']],
        [['contributors', 'owner'], ['a/1', 'a/2', 'a/3', `${'z'.repeat(32)}/1`]]]) {
        defineDomain({ ...valid(), reviews, conflicts, consent, agreements });
      }
    }
  }
  defineDomain({ ...valid(), kind: 'syn_z', ownership: 'communal', offer: ['kind_steward'], remove: ['kind_steward'],
    author: ['member'], consent: ['contributors'] });
  // Each synthetic domain as declared, communal ones without an owner entry.
  assert.deepEqual([OWNED, OPEN, SHARED].map((x) => [x.kind, x.ownership, [...x.create], [...x.offer], [...x.remove],
    [...x.author], x.attribution, x.artifacts]), [
    ['syn_owned', 'owner_led', ['any'], ['owner'], ['owner', 'kind_steward'], ['owner', 'member'], 'participants', 'referenced'],
    ['syn_open', 'communal', ['kind_steward'], ['kind_steward'], ['kind_steward'], ['member'], 'none', 'none'],
    ['syn_shared', 'owner_led', ['kind_steward'], ['owner', 'kind_steward'], ['owner'], ['owner'], 'participants', 'none']]);
  // Every allowed combination defines; the menus and choices are fixed lists.
  for (const create of [['any'], ['kind_steward'], ['any', 'kind_steward']]) {
    for (const offer of [['owner'], ['kind_steward'], ['kind_steward', 'owner']]) {
      defineDomain({ ...valid(), create, offer, remove: ['kind_steward'] });
    }
  }
  for (const author of [['owner'], ['member'], ['member', 'owner']]) {
    for (const attribution of ['participants', 'none']) {
      for (const artifacts of ['referenced', 'none']) defineDomain({ ...valid(), author, attribution, artifacts });
    }
  }
  defineDomain({ kind: 'syn_y', ownership: 'communal', create: ['any'], offer: ['kind_steward'], remove: ['kind_steward'],
    author: ['member'], attribution: 'participants', artifacts: 'referenced', reviews: 2, conflicts: [], consent: [],
    agreements: [] });
});

test('DM2 a definition with SQL, guards, effects, code, another field or a malformed choice is refused at definition', () => {
  const refusedDef = (def, why) => assert.throws(() => defineDomain(def), TypeError, why);
  // Anything that could carry SQL, executable code or a policy the kernel does not own, as an extra field.
  for (const [k, v] of [['guards', { offer: [{ error: 'x', sql: '1' }] }], ['effects', []], ['sql', 'DELETE FROM coord_projects'],
    ['check', () => null], ['owner', A], ['policy', 'open'], ['qualifying', ['1']], ['outbox', []], ['admin', ['any']],
    ['subjectTypes', []], ['review', { minimum: 0 }], ['content', { maxBytes: 1 << 20, check: () => null }],
    ['contributors', 50], ['verified', true], ['digest', 'client'], ['veto', 'negative'], ['decider_may_review', true],
    ['minimum', 0], ['reviewers', ['any']], ['deciders', ['owner']], ['legacy_consent', true], ['conflict', ['members']]]) {
    refusedDef({ ...valid(), [k]: v }, `extra ${k}`);
  }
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
    ['remove', ['self']], ['remove', ['owner', 'owner']], ['remove', { 0: 'owner', length: 1 }],
    // 008E.2: authorship comes from participation, never from a role or from every identity of the kind
    ['author', []], ['author', ['any']], ['author', ['kind_steward']], ['author', ['steward']], ['author', ['reviewer']],
    ['author', ['participant']], ['author', ['member', 'member']], ['author', 'member'],
    ['attribution', 'any'], ['attribution', 'members'], ['attribution', ['participants']], ['attribution', ''],
    ['attribution', null], ['artifacts', 'verified'], ['artifacts', 'all'], ['artifacts', true], ['artifacts', null],
    ['artifacts', ['referenced']],
    // 008E.3: the minimum is 1 to 5 (never 0, so never a single-person acceptance); conflicts and consent from their
    // fixed lists; agreement texts in their one format
    ['reviews', 0], ['reviews', 6], ['reviews', -1], ['reviews', 1.5], ['reviews', '1'], ['reviews', null],
    ['reviews', [1]], ['conflicts', ['owner']], ['conflicts', ['current_members']], ['conflicts', ['members', 'members']],
    ['conflicts', 'members'], ['conflicts', [null]], ['conflicts', null], ['consent', ['any']], ['consent', ['creator']],
    ['consent', ['steward']], ['consent', ['owner', 'owner']], ['consent', 'owner'], ['consent', null],
    ['agreements', []], ['agreements', 'syn_x/1'], ['agreements', ['syn_x/1', 'syn_x/1']], ['agreements', ['Syn/1']],
    ['agreements', ['syn/0']], ['agreements', ['syn/01']], ['agreements', ['syn']], ['agreements', ['syn/1/2']],
    ['agreements', ['syn/1234567']], ['agreements', [`${'a'.repeat(33)}/1`]], ['agreements', ['_s/1']],
    ['agreements', ['syn/1 ']], ['agreements', [7]], ['agreements', ['a/1', 'a/2', 'a/3', 'a/4', 'a/5']],
    ['agreements', Object.assign(['syn_x/1'], { extra: 1 })]]) {
    refusedDef({ ...valid(), [op]: menu }, `${op} ${JSON.stringify(menu)}`);
  }
  // Agreement texts exactly when someone's consent is required; a communal domain has no owner whose consent to need.
  refusedDef({ ...valid(), consent: [], agreements: ['syn_x/1'] }, 'agreements without consent');
  refusedDef({ ...valid(), kind: 'syn_z', ownership: 'communal', offer: ['kind_steward'], remove: ['kind_steward'],
    author: ['member'], consent: ['owner'] }, 'communal owner consent');
  // A communal domain has no owner to name.
  for (const [offer, remove, author] of [[['owner'], ['kind_steward'], ['member']], [['kind_steward'], ['owner'], ['member']],
    [['owner', 'kind_steward'], ['kind_steward'], ['member']], [['kind_steward'], ['kind_steward'], ['owner']],
    [['kind_steward'], ['kind_steward'], ['member', 'owner']]]) {
    refusedDef({ ...valid(), ownership: 'communal', offer, remove, author }, 'communal owner');
  }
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
  for (const fake of [{ ...d }, structuredClone(menus(d)),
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
  // 008E.2: authorship is the project's owner or a live member of the project p, never a role.
  const member = '(EXISTS (SELECT 1 FROM coord_memberships WHERE project_id = p.id AND rid = @actor_rid AND ended_at IS NULL))';
  assert.equal(allowed(OWNED, 'author'), `((p.owner IS @actor_rid) OR ${member})`);
  assert.equal(allowed(OPEN, 'author'), `(${member})`);
  assert.equal(allowed(SHARED, 'author'), '((p.owner IS @actor_rid))');
  for (const op of ['join', 'leave', 'accept', 'cancel', 'review', '', 'toString', '__proto__', 'attribution', 'artifacts',
    'decide', 'consent', 'version', 'reviews', 'conflicts', 'agreements']) {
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
    ['subject', (c, reg) => createSubject(d1, reg, c, { kind, project_id: project, content: doc({ a: 1 }), contributors: [],
      nonce: nonce() })],
    ['version', (c, reg) => createVersion(d1, reg, c, { kind, project_id: project, subject_id: ID('o'), parent: ID('v'),
      content: doc({ a: 1 }), contributors: [], nonce: nonce() })],
    ['review', (c, reg) => reviewVersion(d1, reg, c, { kind, project_id: project, version_id: ID('v'), digest: DIGEST,
      verdict: 'ok', grant_id: ID('g'), nonce: nonce() })],
    ['supersede', (c, reg) => supersedeReview(d1, reg, c, { kind, project_id: project, review_id: ID('w'), digest: DIGEST,
      verdict: 'ok', grant_id: ID('g'), nonce: nonce() })],
    ['withdraw review', (c, reg) => withdrawReview(d1, reg, c, { kind, project_id: project, review_id: ID('w'),
      nonce: nonce() })],
    ['consent', (c, reg) => grantConsent(d1, reg, c, { kind, project_id: project, version_id: ID('v'), digest: DIGEST,
      purpose: 'publication', agreement: 'syn_publication/2', rev: 0, nonce: nonce() })],
    ['withdraw consent', (c, reg) => withdrawConsent(d1, reg, c, { kind, project_id: project, consent_id: ID('n'),
      nonce: nonce() })],
    ['decide', (c, reg) => decideVersion(d1, reg, c, { kind, project_id: project, version_id: ID('v'), outcome: 'reject',
      reason: 'methods', grant_id: ID('g'), rev: 0, reviews: [], consents: [], nonce: nonce() })],
  ];
  const b = await cred(B);
  // syn_bare is registered and initialized but has no domain; syn_none is in neither the registry nor coord_kinds; an
  // empty registry, or one without the kind, knows no domain at all. Each is refused before any store call.
  for (const [kind, reg] of [[K.bare, DOMAINS], ['syn_none', DOMAINS], [K.owned, registry()], [K.owned, registry(OPEN, SHARED)]]) {
    for (const [why, run] of ops(kind)) await unchanged(d1, () => run(b, reg), refused('kind_unsupported'), 0, `${kind} ${why}`);
  }
  // A domain for a kind that coord_kinds does not hold: the runner refuses inside the transaction, changing nothing.
  const ghost = registry(defineDomain({ ...valid(), kind: 'syn_ghost', agreements: ['syn_publication/2'] }));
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
    remove: ['kind_steward'], author: ['member'], attribution: 'none', artifacts: 'none', reviews: 1, conflicts: [],
    consent: [], agreements: [] }));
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
  const SCIENCE = ['coord-reviews.js', 'coord-consent.js', 'coord-decisions.js']; // 008E.3
  for (const f of ['coord-domains.js', 'coord-projects.js', 'coord-membership.js', 'coord-subjects.js', ...SCIENCE,
    'coord-eligibility.js']) {
    assert.ok(!reached.has(f), f);
  }
  // No production domain: the operations import only the lookup and the menu SQL, never the means to define or collect a
  // domain, and nothing else names the registry module. The 008E.3 operations import the lookup alone, and the
  // eligibility conditions read the domain they are given, importing nothing from the registry.
  for (const f of ['coord-projects.js', 'coord-membership.js', 'coord-subjects.js', ...SCIENCE]) {
    const imported = SCIENCE.includes(f) ? /^import \{ domainFor \} from '\.\/coord-domains\.js';$/m
      : /^import \{ allowed, domainFor \} from '\.\/coord-domains\.js';$/m;
    assert.match(source(f), imported, f);
    const code = source(f).split('\n').filter((l) => !l.trimStart().startsWith('//')).join('\n'); // comments aside
    assert.doesNotMatch(code, /defineDomain|registry\(/, f);
  }
  const eligibility = source('coord-eligibility.js').split('\n').filter((l) => !l.trimStart().startsWith('//')).join('\n');
  assert.doesNotMatch(eligibility, /coord-domains|defineDomain|registry\(/);
  for (const f of ['index.js', 'coord.js', 'coord-op.js', 'coord-store.js']) assert.doesNotMatch(source(f), /coord-domains/, f);
});
