// Synthetic domains, a test world and a forced random draw for the 008E tests only (coord-domains, coord-projects,
// coord-membership; 008E.1b: coord-project-roles, coord-project-rules, with the project-role operations below; 008E.2:
// coord-content, coord-subjects, coord-subject-rules, with the subject and version operations below). No production
// kind is registered anywhere: these kinds exist only in the node:sqlite fake (d1.js), inserted into coord_kinds by the
// test schema, as the earlier suites insert kind_a to kind_c. Secrets, ids, handles and scientific content are
// synthetic. Evidence: node:sqlite and Node's WebCrypto, one call at a time; competing requests are interleaved
// sequentially, never concurrent.
//   syn_owned   owner-led: any identity creates; the owner offers; the owner or a kind steward removes
//   syn_open    communal: kind stewards create, offer and remove; no owner
//   syn_shared  owner-led: kind stewards create; the owner or a kind steward offers; only the owner removes
//   syn_new     owner-led, registered but never initialized
//   syn_bare    registered and initialized, with no domain definition
import assert from 'node:assert/strict';
import { createHash, createHmac, randomBytes } from 'node:crypto';
import { fakeD1 } from './d1.js';
import * as states from './coord-states.js';
import { defineDomain, registry } from '../public/_worker.js/coord-domains.js';
import { issueBootstrapCode, issueRoleCode } from '../public/_worker.js/coord-issue.js';
import { redeemBootstrapCode } from '../public/_worker.js/coord-bootstrap.js';
import { redeemRoleCode } from '../public/_worker.js/coord-roles.js';
import { cancelProjectRoleCode, issueProjectRoleCode, redeemProjectRoleCode, renounceProjectRole, revokeProjectRole }
  from '../public/_worker.js/coord-project-roles.js';
import { createProject } from '../public/_worker.js/coord-projects.js';
import { acceptOffer, offerMembership } from '../public/_worker.js/coord-membership.js';
import { createSubject, createVersion } from '../public/_worker.js/coord-subjects.js';
import { dumps } from '../public/_worker.js/canon.js';
import { credential } from '../public/_worker.js/research-auth.js';

export const T0 = 1_700_000_000;
export const sha = (s) => createHash('sha256').update(s).digest('hex');
const RS = sha('synthetic research token secret, kernel tests only');
export const BS = sha('synthetic bootstrap secret, kernel tests only');
export const OS = sha('synthetic operator secret, kernel tests only');
export const ENV = Object.freeze({ RESEARCH_TOKEN_SECRET: RS, COORD_BOOTSTRAP_SECRET: BS, COORD_OPERATOR_SECRET: OS });
export const rid = (s) => `r_${sha(`kernel test rid ${s}`).slice(0, 32)}`;
export const nonce = () => randomBytes(16).toString('hex');
export const refused = (error) => ({ ok: false, error });
export const UNKNOWN = refused('outcome_unknown');

// 008E.2 scientific choices (author, attribution, artifacts): syn_owned lets the owner and members author, attribute
// participants and reference external artifacts; syn_open (communal) lets members author, attributes nobody else and
// allows no artifact reference; syn_shared lets only the owner author, attributing participants, no artifacts.
export const OWNED = defineDomain({ kind: 'syn_owned', ownership: 'owner_led', create: ['any'], offer: ['owner'],
  remove: ['owner', 'kind_steward'], author: ['owner', 'member'], attribution: 'participants', artifacts: 'referenced' });
export const OPEN = defineDomain({ kind: 'syn_open', ownership: 'communal', create: ['kind_steward'],
  offer: ['kind_steward'], remove: ['kind_steward'], author: ['member'], attribution: 'none', artifacts: 'none' });
export const SHARED = defineDomain({ kind: 'syn_shared', ownership: 'owner_led', create: ['kind_steward'],
  offer: ['owner', 'kind_steward'], remove: ['owner'], author: ['owner'], attribution: 'participants', artifacts: 'none' });
const NEW = defineDomain({ kind: 'syn_new', ownership: 'owner_led', create: ['any'], offer: ['owner'], remove: ['owner'],
  author: ['owner', 'member'], attribution: 'participants', artifacts: 'none' });
export const DOMAINS = registry(OWNED, OPEN, SHARED, NEW);
export const K = Object.freeze({ owned: 'syn_owned', open: 'syn_open', shared: 'syn_shared', fresh: 'syn_new',
  bare: 'syn_bare' });

// Identities: A steward of syn_owned, syn_shared and syn_bare; S steward of syn_open; the others start with no role.
export const [A, S, B, C, D, E, F, G] = ['a', 's', 'b', 'c', 'd', 'e', 'f', 'g'].map(rid);
const HANDLES = [[A, 'alice'], [S, 'sam'], [B, 'bob'], [C, 'carol'], [D, 'dave'], [E, 'erin'], [F, 'frank'],
  [G, 'grace']];

const b64 = (s) => Buffer.from(s).toString('base64url');
const mac = (msg) => createHmac('sha256', Buffer.from(RS, 'hex')).update(msg).digest('base64url');
export const token = (r, tv = 1) => `plsr1.${b64(`${r}:${tv}`)}.${mac(`v1r:${r}:${tv}`)}`;
export async function cred(r, tv = 1) {
  const c = await credential(new Request('https://relay.test/coord/x',
    { headers: { authorization: `Bearer ${token(r, tv)}` } }), ENV);
  assert.ok(!(c instanceof Response));
  return c;
}

export const get = (d1, sql, ...v) => { const r = d1.raw.prepare(sql).get(...v); return r && { ...r }; };
export const rows = (d1, sql, ...v) => d1.raw.prepare(sql).all(...v).map((r) => ({ ...r }));
export const count = (d1, table, where = '1') => get(d1, `SELECT count(*) AS n FROM ${table} WHERE ${where}`).n;
export const ident = (d1, r) => get(d1, 'SELECT tv, gen, status FROM coord_identities WHERE rid = ?1', r);

export const applied = async (promise) => {
  const out = await promise;
  assert.equal(out.internal.outcome, 'applied', JSON.stringify(out.external));
  return out.external;
};

async function initialize(d1, kind, r) {
  const b = await issueBootstrapCode(d1, ENV, BS, { kind, rid: r, nonce: nonce() });
  const out = await redeemBootstrapCode(d1, await cred(r), { kind, code: b.external.code, nonce: nonce() });
  assert.equal(out.internal.outcome, 'applied');
  return out.internal.event.grant_id;
}

// Every synthetic kind registered; syn_owned, syn_shared and syn_bare initialized with A as first steward, syn_open
// with S, all through the operations; syn_new left uninitialized.
export async function world() {
  const d1 = fakeD1({ schema: "INSERT INTO coord_kinds (kind) VALUES ('syn_owned'), ('syn_open'), ('syn_shared'), "
    + "('syn_new'), ('syn_bare');" });
  d1.control.now = T0;
  for (const [r, h] of HANDLES) states.addIdentity(d1, r, h);
  d1.grants = { owned: await initialize(d1, K.owned, A), shared: await initialize(d1, K.shared, A),
    bare: await initialize(d1, K.bare, A), open: await initialize(d1, K.open, S) };
  d1.control.calls = 0;
  return d1;
}

// rid appointed to a role in the kind by an effective steward of it, through a role code. Returns the grant id.
export async function appoint(d1, issuer, r, role, kind) {
  const code = await issueRoleCode(d1, await cred(issuer), { kind, rid: r, role, nonce: nonce() });
  assert.equal(code.internal.outcome, 'applied', JSON.stringify(code.external));
  const out = await redeemRoleCode(d1, await cred(r), { kind, code: code.external.code, nonce: nonce() });
  assert.equal(out.internal.outcome, 'applied', JSON.stringify(out.external));
  return out.internal.event.grant_id;
}

// The n-th random draw (crypto.getRandomValues) of run made all 7s, as coord-restrict.test.js does, to force an id
// already taken: an operation's first draw is its record's id, made before the store is called.
export async function withDraw(n, run) {
  const real = crypto.getRandomValues.bind(crypto);
  let i = 0;
  crypto.getRandomValues = (a) => { i += 1; return i === n ? a.fill(7) : real(a); };
  try { return await run(); } finally { delete crypto.getRandomValues; }
}

// Bindings: a response lost after commit, a call that never reached the store, a competitor that commits after the
// operation's checks before the store and before its batch runs, and one that rewrites the SQL the operation sends.
export const losing = (d1) => ({ prepare: (s) => d1.prepare(s),
  batch: async (l) => { await d1.batch(l); throw new Error('lost'); } });
export const unsent = (d1) => ({ prepare: (s) => d1.prepare(s), batch: async () => { throw new Error('unreachable'); } });
export const late = (d1, first) => ({ prepare: (s) => d1.prepare(s),
  batch: async (l) => { await first(); return d1.batch(l); } });
export const rewriting = (d1, change) => ({ prepare: (s) => d1.prepare(change(s)), batch: (l) => d1.batch(l) });

// A refusal: its fixed answer, every table as it was (so no event), and optionally the number of store calls.
export async function unchanged(d1, run, expected, calls, why) {
  const before = d1.dump();
  d1.control.calls = 0;
  const out = await run();
  assert.deepEqual(out.external, expected, why);
  assert.equal(out.internal.ok, false, why);
  assert.equal(d1.dump(), before, why);
  if (calls !== undefined) assert.equal(d1.control.calls, calls, why);
  return out;
}

// bad_request with nothing supplied echoed, inside or out; no store call; every table as it was.
const BAD = Object.freeze({ ok: false, outcome: 'refused', error: 'bad_request' });
export async function refusedWhole(d1, run, why) {
  const out = await unchanged(d1, run, refused('bad_request'), 0, why);
  assert.deepEqual(out.internal, BAD, why);
}

// Every other form of a valid request, each to be refused whole (as coord-restrict.test.js RS15): a field missing; a
// field extra (each of `extras`, an unknown one, one with no value, a symbol key, a hidden one, an own __proto__); the
// last field as an accessor (its reads are counted), hidden or inherited; and inputs that are not plain objects.
export function otherForms(valid, extras) {
  const reads = { n: 0 };
  const names = Object.keys(valid);
  const last = names.at(-1);
  const without = (k) => Object.fromEntries(Object.entries(valid).filter(([n]) => n !== k));
  const marker = { zz_marker_field: 'zz_marker_value' };
  const forms = [
    ...names.map((k) => [`missing ${k}`, without(k)]),
    ...Object.entries({ ...extras, ...marker }).map(([k, v]) => [`extra ${k}`, { ...valid, [k]: v }]),
    ['extra with no value', { ...valid, zz_marker_field: undefined }],
    ['extra symbol', { ...valid, [Symbol('zz_marker_field')]: 'zz_marker_value' }],
    ['extra hidden', Object.defineProperty({ ...valid }, 'zz_marker_field', { value: 'zz_marker_value' })],
    ['extra own __proto__', JSON.parse(`{"__proto__":${JSON.stringify(marker)},${JSON.stringify(valid).slice(1)}`)],
    [`${last} an accessor`, Object.defineProperty(without(last), last,
      { enumerable: true, get: () => { reads.n += 1; return valid[last]; } })],
    [`${last} hidden`, Object.defineProperty(without(last), last, { value: valid[last] })],
    [`${last} inherited`, Object.assign(Object.create({ [last]: valid[last] }), without(last))],
    ['another prototype', Object.assign(Object.create({}), valid)],
    ['a class instance', Object.assign(new (class Shaped {})(), valid)],
    ['an array', Object.assign([], valid)],
    ['a map', new Map(Object.entries(valid))],
    ['a function', Object.assign(() => {}, valid)],
    ['JSON text', JSON.stringify(valid)],
    ...[null, undefined, 7, true, [], new Date(0)].map((x) => [`input ${Array.isArray(x) ? '[]' : String(x)}`, x]),
  ];
  return { forms, reads };
}

// 008E.1b: the project-role revision of (project, rid, role), computed here independently, as an authorized read would
// give it: project role codes issued and closed, project grants made and ended.
export const projectRev = (d1, p, r, role) => get(d1, "SELECT (SELECT count(*) + count(closed_at) FROM coord_codes WHERE type = 'role' "
  + 'AND project_id = ?1 AND rid = ?2 AND role = ?3) + (SELECT count(*) + count(ended_at) FROM coord_project_roles '
  + 'WHERE project_id = ?1 AND rid = ?2 AND role = ?3) AS n', p, r, role).n;

// The project-role operations, each with a fresh nonce unless the options name one, in syn_owned unless they name a kind;
// an issuance expects the current revision unless the options name `rev`.
export async function issueP(d1, by, p, r, role, { kind = K.owned, tv = 1, binding = d1, ...over } = {}) {
  const x = { kind, project_id: p, rid: r, role, nonce: nonce(), ...over };
  if (!('rev' in over)) x.rev = projectRev(d1, p, r, role);
  return issueProjectRoleCode(binding, DOMAINS, await cred(by, tv), x);
}
export const redeemP = async (d1, by, p, role, code, { kind = K.owned, tv = 1, binding = d1, ...over } = {}) => redeemProjectRoleCode(
  binding, DOMAINS, await cred(by, tv), { kind, project_id: p, role, code, nonce: nonce(), ...over });
export const cancelP = async (d1, by, p, codeId, { kind = K.owned, tv = 1, binding = d1, ...over } = {}) => cancelProjectRoleCode(
  binding, DOMAINS, await cred(by, tv), { kind, project_id: p, code_id: codeId, nonce: nonce(), ...over });
export const revokeP = async (d1, by, p, r, role, grantId, { kind = K.owned, tv = 1, binding = d1, ...over } = {}) => revokeProjectRole(
  binding, DOMAINS, await cred(by, tv), { kind, project_id: p, rid: r, role, grant_id: grantId, nonce: nonce(), ...over });
export const renounceP = async (d1, by, p, role, grantId, { kind = K.owned, tv = 1, binding = d1, ...over } = {}) => renounceProjectRole(
  binding, DOMAINS, await cred(by, tv), { kind, project_id: p, role, grant_id: grantId, nonce: nonce(), ...over });

// rid appointed to a role in project p by an effective steward of its kind: a project role code, then its redemption.
// Returns the project grant's id.
export async function appointP(d1, issuer, p, r, role, kind = K.owned) {
  const code = await applied(issueP(d1, issuer, p, r, role, { kind }));
  return (await applied(redeemP(d1, r, p, role, code.code, { kind }))).grant_id;
}

// 008E.2: scientific content as canonical text (the test builds a document with canon.js dumps; the relay reads only
// text), membership through the operations, and the subject and version operations, each with a fresh nonce unless the
// options name one, in syn_owned unless they name a kind, attributing nobody unless a list is given.
export const doc = (value) => dumps(value);
export const memberRev = (d1, p, r) => get(d1, 'SELECT (SELECT count(*) + count(closed_at) FROM coord_member_offers '
  + 'WHERE project_id = ?1 AND rid = ?2) + (SELECT count(*) + count(ended_at) FROM coord_memberships WHERE project_id = ?1 '
  + 'AND rid = ?2) AS n', p, r).n;
// r joins project p on an offer by `by` (the owner, or a kind steward where the domain lets one offer). Its membership id.
export async function member(d1, by, p, r, kind = K.owned) {
  const o = (await applied(offerMembership(d1, DOMAINS, await cred(by), { kind, project_id: p, rid: r,
    rev: memberRev(d1, p, r), nonce: nonce() }))).offer_id;
  return (await applied(acceptOffer(d1, DOMAINS, await cred(r), { kind, project_id: p, offer_id: o,
    nonce: nonce() }))).membership_id;
}
export const project = async (d1, by, kind = K.owned) => (await applied(createProject(d1, DOMAINS, await cred(by),
  { kind, nonce: nonce() }))).project_id;
export async function subjectS(d1, by, p, content, { kind = K.owned, tv = 1, binding = d1, contributors = [],
  ...over } = {}) {
  return createSubject(binding, DOMAINS, await cred(by, tv), { kind, project_id: p, content, contributors,
    nonce: nonce(), ...over });
}
export async function versionS(d1, by, p, o, parent, content, { kind = K.owned, tv = 1, binding = d1,
  contributors = [], ...over } = {}) {
  return createVersion(binding, DOMAINS, await cred(by, tv), { kind, project_id: p, subject_id: o, parent, content,
    contributors, nonce: nonce(), ...over });
}
// The head of subject o, as an authorized read would give it: the version with the highest number.
export const head = (d1, o) => get(d1, 'SELECT id, n FROM coord_versions WHERE subject_id = ?1 ORDER BY n DESC LIMIT 1', o);
