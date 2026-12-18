// Project-scoped scientific authority (008E.1b, coord-project-roles.js) over the node:sqlite D1 fake: issuance and
// redemption (PR1), who may administer (PR2), issuance refusals and limits (PR3), redemption refusals (PR4), the
// separation of kind and project lanes through every operation (PR5), revocation and renunciation (PR6), re-appointment
// and stale requests (PR7), the identity lifecycle and effective authority (PR8), permanent code invalidation (PR9),
// independence from membership and ownership (PR10), replays under current authorization (PR11), atomicity at every
// statement (PR12), effects and post-conditions (PR13), strict request fields (PR14), drawn ids already taken (PR15), the
// source and answers (PR16), a nonce reused with other values (PR17), and one identity holding a project role from both
// sources (PR18). The migration's own rules are in coord-project-rules.test.js. Kinds, domains, secrets,
// ids and handles are synthetic (coord-synthetic.js). Evidence: node:sqlite and Node's WebCrypto, one call at a time;
// competing requests are interleaved sequentially, so nothing here shows deployed D1 behaviour under concurrency.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { codeDigest } from '../public/_worker.js/coord-codes.js';
import { isId, newId } from '../public/_worker.js/coord-ids.js';
import { defineDomain, registry } from '../public/_worker.js/coord-domains.js';
import { createProject } from '../public/_worker.js/coord-projects.js';
import { acceptOffer, leaveProject, offerMembership, removeMember } from '../public/_worker.js/coord-membership.js';
import { cancelStewardCode, issueBootstrapCode, issueRoleCode } from '../public/_worker.js/coord-issue.js';
import { redeemBootstrapCode } from '../public/_worker.js/coord-bootstrap.js';
import { redeemRoleCode, renounceRole, revokeRole } from '../public/_worker.js/coord-roles.js';
import { cancelProjectRoleCode, issueProjectRoleCode, redeemProjectRoleCode, renounceProjectRole, revokeProjectRole }
  from '../public/_worker.js/coord-project-roles.js';
import { liftRestriction, restrictIdentity } from '../public/_worker.js/coord-restrict.js';
import { reinstateIdentity, suspendIdentity } from '../public/_worker.js/coord-suspend.js';
import { revokeIdentity } from '../public/_worker.js/coord-revoke.js';
import { rotateCredential } from '../public/_worker.js/coord-rotate.js';
import * as states from './coord-states.js';
import { A, B, BS, C, D, DOMAINS, E, ENV, F, G, K, OPEN, OS, OWNED, S, SHARED, T0, UNKNOWN, applied, appoint, appointP, cancelP, count,
  cred, get, ident, issueP, losing, nonce, otherForms, projectRev, redeemP, refused, refusedWhole, renounceP, revokeP, rewriting, rid,
  rows, sha, unchanged, unsent, withDraw, world } from './coord-synthetic.js';

const TTL = 72 * 3600;
const INVALID = refused('code_invalid');
const fixed = (n) => ({ nonce: n }); // one request sent more than once
const tables = (d1) => Object.fromEntries(rows(d1, "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
  .map(({ name }) => [name, rows(d1, `SELECT * FROM "${name}" ORDER BY 1`)]));
const changed = (before, after) => Object.keys(after).filter((t) => JSON.stringify(before[t]) !== JSON.stringify(after[t]));
const NO_LIFECYCLE = Object.freeze({ restriction_id: null, suspension_id: null, gen: null, tv: null, voided: null });
// The fields of a membership and (008E.2) of a scientific record, which no project role event carries.
const NO_MEMBERSHIP = Object.freeze({ offer_id: null, membership_id: null, subject_id: null, version_id: null, digest: null,
  review_id: null, consent_id: null, decision_id: null, executor_id: null, effect_id: null, attempt_id: null, source_id: null,
    verification_id: null, publication_id: null });

const project = async (d1, by, kind = K.owned) => (await applied(createProject(d1, DOMAINS, await cred(by), { kind,
  nonce: nonce() }))).project_id;
const grantRow = (d1, g) => get(d1, 'SELECT * FROM coord_project_roles WHERE id = ?1', g);
const codeRow = (d1, c) => get(d1, 'SELECT * FROM coord_codes WHERE id = ?1', c);
const action = (d1, eventId) => get(d1, 'SELECT action FROM coord_events WHERE id = ?1', eventId).action;
const effective = (d1, g) => count(d1, 'coord_effective_project_roles', `grant_id = '${g}'`) === 1;
// Who holds which role in project p, and from which source, as coord_project_authority reports it.
const authority = (d1, p) => rows(d1, 'SELECT rid, role, source FROM coord_project_authority WHERE project_id = ?1', p)
  .map((r) => `${r.source}:${r.rid}:${r.role}`).sort();
const holders = (...list) => list.sort();
const voided = (d1, c) => count(d1, 'coord_code_voids', `code_id = '${c}'`) === 1;
// A binding that counts the statements of each batch it sends.
const counting = (d1, seen) => ({ prepare: (s) => d1.prepare(s), batch: (l) => { seen.push(l.length); return d1.batch(l); } });

// Membership, through its own operations: the membership revision as an authorized read would give it.
const memberRev = (d1, p, r) => get(d1, 'SELECT (SELECT count(*) + count(closed_at) FROM coord_member_offers WHERE project_id = ?1 '
  + 'AND rid = ?2) + (SELECT count(*) + count(ended_at) FROM coord_memberships WHERE project_id = ?1 AND rid = ?2) AS n', p, r).n;
async function join(d1, by, p, r, kind = K.owned) {
  const o = (await applied(offerMembership(d1, DOMAINS, await cred(by), { kind, project_id: p, rid: r, rev: memberRev(d1, p, r),
    nonce: nonce() }))).offer_id;
  return (await applied(acceptOffer(d1, DOMAINS, await cred(r), { kind, project_id: p, offer_id: o, nonce: nonce() }))).membership_id;
}
const leave = async (d1, r, p, m, kind = K.owned) => applied(leaveProject(d1, DOMAINS, await cred(r), { kind, project_id: p,
  membership_id: m, nonce: nonce() }));
const removeM = async (d1, by, p, r, m, kind = K.owned) => applied(removeMember(d1, DOMAINS, await cred(by), { kind, project_id: p,
  rid: r, membership_id: m, nonce: nonce() }));

// The identity lifecycle, through its own operations.
const revision = (d1, r, kind) => get(d1, 'SELECT count(*) + count(lifted_at) AS n FROM coord_kind_restrictions WHERE rid = ?1 '
  + 'AND kind = ?2', r, kind).n;
const restrict = async (d1, by, r, kind = K.owned) => applied(restrictIdentity(d1, await cred(by), { kind, rid: r,
  reason: 'conduct', rev: revision(d1, r, kind), nonce: nonce() }));
const lift = async (d1, by, r, kind = K.owned) => applied(liftRestriction(d1, await cred(by), { kind, rid: r, nonce: nonce(),
  restriction_id: get(d1, 'SELECT id FROM coord_kind_restrictions WHERE rid = ?1 AND kind = ?2 AND lifted_at IS NULL', r, kind).id }));
const suspend = async (d1, r) => applied(suspendIdentity(d1, ENV, OS, { rid: r, reason: 'security', gen: ident(d1, r).gen,
  nonce: nonce() }));
const reinstate = async (d1, r) => applied(reinstateIdentity(d1, ENV, OS, { rid: r, nonce: nonce(),
  suspension_id: get(d1, 'SELECT id FROM coord_suspensions WHERE rid = ?1 AND reinstated_at IS NULL', r).id }));
const revokeSelf = async (d1, r, tv = 1) => applied(revokeIdentity(d1, await cred(r, tv), { tv, gen: ident(d1, r).gen,
  nonce: nonce() }));
const rotateOwn = async (d1, r) => { const { tv, gen } = ident(d1, r); return (await applied(rotateCredential(d1, ENV, await cred(r, tv),
  { tv, gen, commitment: sha(nonce()), nonce: nonce() }))).tv; };
// The kind role operations.
const kindCode = async (d1, by, r, role, kind = K.owned) => issueRoleCode(d1, await cred(by), { kind, rid: r, role, nonce: nonce() });
const kindRedeem = async (d1, r, code, kind = K.owned) => redeemRoleCode(d1, await cred(r), { kind, code, nonce: nonce() });
const kindGrant = (d1, r, role, kind = K.owned) => get(d1, 'SELECT id FROM coord_roles WHERE rid = ?1 AND role = ?2 AND kind = ?3 '
  + 'AND ended_at IS NULL', r, role, kind)?.id ?? null;

// A second outstanding project role code bound to rid, written raw with its own issuing event: the operations allow one
// per (identity, role, project), so this stands in for a state they never make. Returns the code's text.
async function rawProjectCode(d1, { issuer = A, grant = d1.grants.owned, p, r, role = 'reviewer', kind = K.owned }) {
  const text = `plsc1-r-${randomBytes(16).toString('hex')}`;
  const at = get(d1, 'SELECT unixepoch() AS t').t;
  const e = { id: newId('e'), key: randomBytes(32).toString('hex'), fingerprint: randomBytes(32).toString('hex'),
    attempt: randomUUID(), at, actor: issuer, action: 'project_code_issue', subject: r, kind, role, code_id: newId('c'), grant_id: grant,
    project_id: p };
  const ins = (t, row) => d1.raw.prepare(`INSERT INTO ${t} (${Object.keys(row).join(', ')}) VALUES (${Object.keys(row)
    .map((_, i) => `?${i + 1}`).join(', ')})`).run(...Object.values(row));
  ins('coord_events', e);
  ins('coord_codes', { id: e.code_id, digest: await codeDigest(text), type: 'role', kind, role, rid: r, issuer_grant: grant,
    issue_event: e.id, issued_at: at, expires_at: at + TTL, state: 'outstanding', project_id: p });
  return text;
}

test('PR1 a kind steward appoints an external reviewer to one project: a code, then its redemption, one event each; no kind grant, no membership', async () => {
  const d1 = await world();
  const p = await project(d1, B); // owned by B; A is the kind's steward
  let before = tables(d1);
  const n = nonce();
  const seen = [];
  const out = await issueProjectRoleCode(counting(d1, seen), DOMAINS, await cred(A), { kind: K.owned, project_id: p, rid: C,
    role: 'reviewer', rev: 0, nonce: n });
  const { code, code_id: c } = out.external;
  assert.match(code, /^plsc1-r-[0-9a-f]{32}$/);
  assert.ok(isId('c', c));
  assert.deepEqual(out.external, { ok: true, replay: false, kind: K.owned, project_id: p, code, code_id: c, expires_at: T0 + TTL });
  const ev = out.internal.event;
  assert.deepEqual({ ...ev, id: null }, { id: null, at: T0, actor: A, subject: C, kind: K.owned, role: 'reviewer', code_id: c,
    grant_id: d1.grants.owned, ...NO_LIFECYCLE, project_id: p, ...NO_MEMBERSHIP });
  assert.equal(action(d1, ev.id), 'project_code_issue');
  assert.deepEqual(codeRow(d1, c), { id: c, digest: await codeDigest(code), type: 'role', kind: K.owned, role: 'reviewer', rid: C,
    issuer_grant: d1.grants.owned, issue_event: ev.id, issued_at: T0, expires_at: T0 + TTL, state: 'outstanding', closed_at: null,
    close_event: null, project_id: p });
  assert.deepEqual(changed(before, tables(d1)), ['coord_codes', 'coord_events']);
  assert.equal(projectRev(d1, p, C, 'reviewer'), 1);
  // The bound identity redeems it with its own credential, naming the project and the role it accepts.
  before = tables(d1);
  d1.control.now = T0 + 9;
  const got = await redeemProjectRoleCode(counting(d1, seen), DOMAINS, await cred(C), { kind: K.owned, project_id: p, role: 'reviewer',
    code, nonce: nonce() });
  const g = got.external.grant_id;
  assert.ok(isId('g', g));
  assert.deepEqual(got.external, { ok: true, replay: false, kind: K.owned, project_id: p, role: 'reviewer', grant_id: g });
  const ev2 = got.internal.event;
  assert.deepEqual({ ...ev2, id: null }, { id: null, at: T0 + 9, actor: C, subject: C, kind: K.owned, role: 'reviewer', code_id: c,
    grant_id: g, ...NO_LIFECYCLE, project_id: p, ...NO_MEMBERSHIP });
  assert.equal(action(d1, ev2.id), 'project_role_grant');
  assert.deepEqual(grantRow(d1, g), { id: g, rid: C, role: 'reviewer', project_id: p, kind: K.owned, code_id: c, granted_at: T0 + 9,
    grant_event: ev2.id, ended_at: null, end_event: null });
  assert.deepEqual({ ...codeRow(d1, c) }, { ...codeRow(d1, c), state: 'redeemed', closed_at: T0 + 9, close_event: ev2.id });
  assert.deepEqual(changed(before, tables(d1)), ['coord_codes', 'coord_events', 'coord_project_roles']);
  assert.deepEqual(seen, [5, 7]); // statements: issuance 5, redemption 7
  // A project role only: no kind grant, no kind authority, no membership; the kind steward keeps its own authority.
  assert.equal(count(d1, 'coord_roles', `rid = '${C}'`), 0);
  assert.equal(count(d1, 'coord_effective_roles', `rid = '${C}'`), 0);
  assert.equal(count(d1, 'coord_memberships', `rid = '${C}'`), 0);
  assert.ok(effective(d1, g));
  assert.deepEqual(authority(d1, p), holders(`kind:${A}:steward`, `project:${C}:reviewer`));
  assert.equal(projectRev(d1, p, C, 'reviewer'), 3);
  // A steward of the project too, from its own code; neither the code text nor the nonce is stored anywhere.
  const gD = await appointP(d1, A, p, D, 'steward');
  assert.deepEqual(authority(d1, p), holders(`kind:${A}:steward`, `project:${C}:reviewer`, `project:${D}:steward`));
  assert.equal(grantRow(d1, gD).role, 'steward');
  for (const secret of [code, code.slice(8), n]) assert.ok(!d1.dump().includes(secret));
  // Another project of the kind sees the kind steward only.
  const q = await project(d1, B);
  assert.deepEqual(authority(d1, q), holders(`kind:${A}:steward`));
});

test('PR2 only an effective kind steward administers: not the owner, a member, a project steward or reviewer, a kind reviewer or another kind\'s steward', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  await join(d1, B, p, C); // C: a member
  const gD = await appointP(d1, A, p, D, 'reviewer'); // D: a project reviewer
  const gE = await appointP(d1, A, p, E, 'steward'); // E: a project steward
  await appoint(d1, A, F, 'reviewer', K.owned); // F: a kind reviewer
  const pending = await applied(issueP(d1, A, p, G, 'reviewer')); // an outstanding project code, for the cancellations
  const NOT = refused('not_steward');
  for (const [who, r] of [['the owner', B], ['a member', C], ['a project reviewer', D], ['a project steward', E],
    ['a kind reviewer', F], ['another kind\'s steward', S]]) {
    await unchanged(d1, () => issueP(d1, r, p, G, 'steward', { rev: 0 }), NOT, undefined, `${who} issues`);
    await unchanged(d1, () => issueP(d1, r, p, r === B ? C : B, 'reviewer'), NOT, undefined, `${who} issues to another`);
    await unchanged(d1, () => cancelP(d1, r, p, pending.code_id), NOT, undefined, `${who} cancels`);
    await unchanged(d1, () => revokeP(d1, r, p, D, 'reviewer', gD), NOT, undefined, `${who} revokes`);
  }
  // A project steward never raises its own authority, appoints another steward or reaches kind authority.
  await unchanged(d1, () => issueP(d1, E, p, E, 'steward'), NOT, undefined, 'itself again');
  await unchanged(d1, () => kindCode(d1, E, G, 'reviewer'), NOT, undefined, 'a kind code');
  await unchanged(d1, () => kindCode(d1, E, G, 'steward'), NOT, undefined, 'a kind steward code');
  await unchanged(d1, async () => revokeRole(d1, await cred(E), { kind: K.owned, rid: F, role: 'reviewer',
    grant_id: kindGrant(d1, F, 'reviewer'), nonce: nonce() }), NOT, undefined, 'a kind revocation');
  await unchanged(d1, async () => cancelStewardCode(d1, await cred(E), { kind: K.owned, code_id: pending.code_id, nonce: nonce() }),
    NOT, undefined, 'a kind cancellation');
  await unchanged(d1, async () => restrictIdentity(d1, await cred(E), { kind: K.owned, rid: G, reason: 'conduct', rev: 0,
    nonce: nonce() }), NOT, undefined, 'a restriction');
  // The owner who is also a kind steward appoints because it is a steward, not because it owns: A's own project.
  const q = await project(d1, A);
  assert.equal(get(d1, 'SELECT owner FROM coord_projects WHERE id = ?1', q).owner, A);
  await applied(issueP(d1, A, q, C, 'reviewer'));
  // A kind steward of one kind administers no project of another, even its own steward grant's.
  const r = await project(d1, A, K.shared);
  await unchanged(d1, () => issueP(d1, S, r, C, 'reviewer', { kind: K.shared }), NOT, undefined, 'syn_open steward in syn_shared');
  assert.deepEqual([gD, gE].map((g) => effective(d1, g)), [true, true]);
});

test('PR3 issuance refusals in order, the one outstanding code per target, the shared per-grant quota, before-store refusals', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  const p2 = await project(d1, B);
  const other = await project(d1, A, K.shared); // a project of another kind
  const ZERO = `p_${'0'.repeat(32)}`;
  await unchanged(d1, () => issueP(d1, B, ZERO, C, 'reviewer', { rev: 0 }), refused('not_steward'), undefined, 'authority first');
  await unchanged(d1, () => issueP(d1, A, ZERO, C, 'reviewer', { rev: 0 }), refused('project_not_found'));
  await unchanged(d1, () => issueP(d1, A, other, C, 'reviewer', { rev: 0 }), refused('project_not_found'), undefined, 'another kind');
  await unchanged(d1, () => issueP(d1, A, p, A, 'reviewer'), refused('target_self'));
  await unchanged(d1, () => issueP(d1, A, p, `r_${'9'.repeat(32)}`, 'reviewer', { rev: 0 }), refused('target_ineligible'));
  await restrict(d1, A, C);
  await unchanged(d1, () => issueP(d1, A, p, C, 'reviewer'), refused('target_ineligible'), undefined, 'restricted in the kind');
  await lift(d1, A, C);
  await suspend(d1, D);
  await unchanged(d1, () => issueP(d1, A, p, D, 'reviewer'), refused('target_ineligible'), undefined, 'suspended');
  await reinstate(d1, D);
  await revokeSelf(d1, G);
  await unchanged(d1, () => issueP(d1, A, p, G, 'reviewer'), refused('target_ineligible'), undefined, 'revoked');
  await unchanged(d1, () => issueP(d1, A, p, C, 'reviewer', { rev: 1 }), refused('state_changed'));
  // role_held: the role in this project only.
  const gC = await appointP(d1, A, p, C, 'reviewer');
  await unchanged(d1, () => issueP(d1, A, p, C, 'reviewer'), refused('role_held'));
  await applied(issueP(d1, A, p, C, 'steward'));
  await applied(issueP(d1, A, p2, C, 'reviewer'));
  // A kind grant of the role is not a project grant: the project code is still issued (and the other way round).
  await appoint(d1, A, D, 'reviewer', K.owned);
  await applied(issueP(d1, A, p, D, 'reviewer'));
  // One outstanding project code per (identity, role, project), from any issuer, expired or not; a kind code and a code
  // for another role or project are separate.
  await applied(issueP(d1, A, p, E, 'reviewer'));
  await unchanged(d1, () => issueP(d1, A, p, E, 'reviewer'), refused('code_outstanding'));
  d1.control.now = T0 + TTL;
  await unchanged(d1, () => issueP(d1, A, p, E, 'reviewer'), refused('code_outstanding'), undefined, 'expired');
  d1.control.now = T0;
  await applied(kindCode(d1, A, E, 'reviewer'));
  await applied(issueP(d1, A, p2, E, 'reviewer'));
  await applied(issueP(d1, A, p, E, 'steward'));
  // The per-grant quota counts kind and project role codes together (rolePerGrant, 10), expired or not.
  const out = (where) => count(d1, 'coord_codes', `issuer_grant = '${d1.grants.owned}' AND type = 'role' AND state = 'outstanding'${where}`);
  assert.equal(out(''), 7);
  assert.equal(out(' AND project_id IS NULL'), 1);
  await applied(issueP(d1, A, p2, F, 'reviewer'));
  await applied(kindCode(d1, A, F, 'reviewer'));
  await applied(issueP(d1, A, p2, F, 'steward'));
  assert.equal(out(''), 10);
  await unchanged(d1, () => issueP(d1, A, p, F, 'reviewer'), refused('code_quota'), undefined, 'a project code');
  await unchanged(d1, () => kindCode(d1, A, F, 'steward'), refused('code_quota'), undefined, 'a kind code');
  await applied(cancelP(d1, A, p2, get(d1, "SELECT id FROM coord_codes WHERE rid = ?1 AND project_id = ?2 AND state = 'outstanding'",
    F, p2).id));
  await applied(issueP(d1, A, p, F, 'reviewer'));
  // A voided code keeps its place in the quota until it is cancelled (008D L3), in both lanes: E restricted in the kind
  // voids E's four outstanding codes through this grant (three project, one kind), and the grant stays full for both.
  await restrict(d1, A, E);
  const voidedE = rows(d1, 'SELECT c.id, c.project_id FROM coord_codes AS c JOIN coord_code_voids AS v ON v.code_id = c.id '
    + 'WHERE c.rid = ?1', E);
  assert.equal(voidedE.length, 4);
  assert.equal(out(''), 10);
  await unchanged(d1, () => issueP(d1, A, p2, D, 'steward'), refused('code_quota'), undefined, 'voided codes count: a project code');
  await unchanged(d1, () => kindCode(d1, A, D, 'steward'), refused('code_quota'), undefined, 'voided codes count: a kind code');
  await applied(cancelP(d1, A, p2, voidedE.find((c) => c.project_id === p2).id));
  await applied(issueP(d1, A, p2, D, 'steward'));
  // Before the store: the role, then the kind's domain (syn_bare is registered and initialized but has no domain).
  for (const role of ['executor', 'owner', 'Reviewer', 7, null]) {
    await unchanged(d1, () => issueP(d1, A, p, G, role, { rev: 0 }), refused('role_unsupported'), 0, String(role));
  }
  await unchanged(d1, () => issueP(d1, A, p, G, 'reviewer', { rev: 0, kind: K.bare }), refused('kind_unsupported'), 0);
  await unchanged(d1, () => issueP(d1, A, p, G, 'reviewer', { rev: 0, kind: 'kind_z' }), refused('kind_unsupported'), 0);
  assert.ok(effective(d1, gC));
});

test('PR4 a project code redeems only for its bound identity, role, project and kind, live and unexpired; every refusal is code_invalid and leaves it outstanding', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  const p2 = await project(d1, B);
  const cP = await applied(issueP(d1, A, p, C, 'reviewer'));
  const cK = await applied(kindCode(d1, A, C, 'reviewer'));
  for (const [why, run] of [
    ['as a kind grant', () => kindRedeem(d1, C, cP.code)],
    ['a kind code as a project grant', () => redeemP(d1, C, p, 'reviewer', cK.code)],
    ['in another project', () => redeemP(d1, C, p2, 'reviewer', cP.code)],
    ['in another kind', () => redeemP(d1, C, p, 'reviewer', cP.code, { kind: K.shared })],
    ['as another role', () => redeemP(d1, C, p, 'steward', cP.code)],
    ['by another identity', () => redeemP(d1, D, p, 'reviewer', cP.code)],
    ['unknown', () => redeemP(d1, C, p, 'reviewer', `plsc1-r-${'a'.repeat(32)}`)]]) {
    await unchanged(d1, run, INVALID, undefined, why);
  }
  for (const bad of ['plsc1-e-' + 'a'.repeat(32), 'plsc1-r-' + 'A'.repeat(32), '', 7, null]) {
    await unchanged(d1, () => redeemP(d1, C, p, 'reviewer', bad), INVALID, 0, String(bad));
  }
  d1.control.now = T0 + TTL;
  await unchanged(d1, () => redeemP(d1, C, p, 'reviewer', cP.code), INVALID, undefined, 'expired');
  d1.control.now = T0 + TTL - 1;
  assert.equal(codeRow(d1, cP.code_id).state, 'outstanding');
  const g = (await applied(redeemP(d1, C, p, 'reviewer', cP.code))).grant_id; // strictly before its expiry
  d1.control.now = T0;
  await unchanged(d1, () => redeemP(d1, C, p, 'reviewer', cP.code), INVALID, undefined, 'redeemed');
  const cD = await applied(issueP(d1, A, p, D, 'reviewer'));
  await applied(cancelP(d1, A, p, cD.code_id));
  await unchanged(d1, () => redeemP(d1, D, p, 'reviewer', cD.code), INVALID, undefined, 'cancelled');
  // role_held: a second outstanding code for a role already held (a state the operations never make) leaves it outstanding.
  const second = await rawProjectCode(d1, { p, r: C });
  await unchanged(d1, () => redeemP(d1, C, p, 'reviewer', second), refused('role_held'));
  // The kind code still redeems as the kind grant it is; nothing else came of either code.
  await applied(kindRedeem(d1, C, cK.code));
  assert.equal(count(d1, 'coord_roles', `rid = '${C}'`), 1);
  assert.equal(count(d1, 'coord_project_roles', `rid = '${C}'`), 1);
  assert.ok(effective(d1, g));
});

test('PR5 kind and project lanes never cross: codes, cancellations, revocations, renunciations, last-steward protection', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  const gK = await appoint(d1, A, C, 'reviewer', K.owned); // C: a kind reviewer
  const gP = await appointP(d1, A, p, D, 'reviewer'); // D: a project reviewer
  const gS = await appointP(d1, A, p, E, 'steward'); // E: a project steward
  const cK = await applied(kindCode(d1, A, F, 'reviewer'));
  const cP = await applied(issueP(d1, A, p, F, 'reviewer'));
  const enr = (await applied((async () => (await import('../public/_worker.js/coord-issue.js')).issueStewardEnrollmentCode(d1,
    await cred(A), { kind: K.owned, nonce: nonce() }))())).code_id;
  // A grant id of one lane names nothing in the other.
  await unchanged(d1, () => revokeP(d1, A, p, C, 'reviewer', gK), refused('grant_not_found'), undefined, 'a kind grant, project revocation');
  await unchanged(d1, () => renounceP(d1, C, p, 'reviewer', gK), refused('grant_not_found'), undefined, 'a kind grant, project renunciation');
  await unchanged(d1, async () => revokeRole(d1, await cred(A), { kind: K.owned, rid: D, role: 'reviewer', grant_id: gP, nonce: nonce() }),
    refused('grant_not_found'), undefined, 'a project grant, kind revocation');
  await unchanged(d1, async () => renounceRole(d1, await cred(D), { kind: K.owned, role: 'reviewer', grant_id: gP, nonce: nonce() }),
    refused('grant_not_found'), undefined, 'a project grant, kind renunciation');
  // A code of one lane is not found by the other's cancellation; nor an enrollment code, nor a code of another project.
  await unchanged(d1, async () => cancelStewardCode(d1, await cred(A), { kind: K.owned, code_id: cP.code_id, nonce: nonce() }),
    refused('code_not_found'), undefined, 'a project code, kind cancellation');
  await unchanged(d1, () => cancelP(d1, A, p, cK.code_id), refused('code_not_found'), undefined, 'a kind code, project cancellation');
  await unchanged(d1, () => cancelP(d1, A, p, enr), refused('code_not_found'), undefined, 'an enrollment code');
  const q = await project(d1, B);
  await unchanged(d1, () => cancelP(d1, A, q, cP.code_id), refused('code_not_found'), undefined, 'another project');
  await unchanged(d1, () => cancelP(d1, A, p, cP.code_id, { kind: K.shared }), refused('code_not_found'), undefined, 'another kind');
  // Each lane's own operations still work on its own records; a closed project code is code_closed.
  await applied(kindRedeem(d1, F, cK.code));
  await applied(redeemP(d1, F, p, 'reviewer', cP.code));
  await unchanged(d1, () => cancelP(d1, A, p, cP.code_id), refused('code_closed'), undefined, 'redeemed');
  const cG = await applied(issueP(d1, A, p, G, 'reviewer'));
  await applied(cancelP(d1, A, p, cG.code_id));
  await unchanged(d1, () => cancelP(d1, A, p, cG.code_id), refused('code_closed'), undefined, 'cancelled');
  assert.deepEqual([count(d1, 'coord_roles', `rid = '${F}'`), count(d1, 'coord_project_roles', `rid = '${F}'`)], [1, 1]);
  // A project steward is no kind steward: A, the kind's only kind steward, still cannot renounce, be suspended or be
  // restricted away, while E, a project steward, can be suspended (no kind loses its steward).
  await unchanged(d1, async () => renounceRole(d1, await cred(A), { kind: K.owned, role: 'steward', grant_id: d1.grants.owned,
    nonce: nonce() }), refused('last_steward'));
  await unchanged(d1, () => suspendIdentity(d1, ENV, OS, { rid: A, reason: 'security', gen: 0, nonce: nonce() }),
    refused('last_steward'));
  assert.equal(count(d1, 'coord_effective_roles', `kind = '${K.owned}' AND role = 'steward'`), 1);
  await suspend(d1, E);
  await reinstate(d1, E);
  assert.ok(effective(d1, gS));
  assert.equal(count(d1, 'coord_effective_roles', `rid IN ('${D}', '${E}')`), 0);
  assert.ok(effective(d1, gP));
});

test('PR6 revocation and renunciation end exactly the named project grant, which stays recorded; no last-steward guard at project scope', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  const p2 = await project(d1, B);
  const gD = await appointP(d1, A, p, D, 'reviewer');
  const gE = await appointP(d1, A, p, E, 'steward');
  const gE2 = await appointP(d1, A, p2, E, 'steward');
  await appoint(d1, A, C, 'steward', K.owned); // C: a second kind steward, who appoints A to a project role
  const gA = await appointP(d1, C, p, A, 'reviewer');
  const ZERO = `g_${'0'.repeat(32)}`;
  for (const [why, run, error] of [
    ['an unknown grant', () => revokeP(d1, A, p, D, 'reviewer', ZERO), 'grant_not_found'],
    ['another holder named', () => revokeP(d1, A, p, F, 'reviewer', gD), 'grant_not_found'],
    ['another role named', () => revokeP(d1, A, p, D, 'steward', gD), 'grant_not_found'],
    ['another project named', () => revokeP(d1, A, p2, D, 'reviewer', gD), 'grant_not_found'],
    ['another kind named', () => revokeP(d1, A, p, D, 'reviewer', gD, { kind: K.shared }), 'grant_not_found'],
    ['oneself', () => revokeP(d1, A, p, A, 'reviewer', gA), 'target_self'],
    ['renouncing another\'s', () => renounceP(d1, D, p, 'steward', gE), 'grant_not_found'],
    ['renouncing as another role', () => renounceP(d1, E, p, 'reviewer', gE), 'grant_not_found'],
    ['renouncing in another project', () => renounceP(d1, E, p2, 'steward', gE), 'grant_not_found']]) {
    await unchanged(d1, run, refused(error), undefined, why);
  }
  // A revocation by a kind steward: the grant ends at the event, stays recorded, and nothing else changes.
  let before = tables(d1);
  d1.control.now = T0 + 3;
  const out = await revokeP(d1, A, p, D, 'reviewer', gD);
  assert.deepEqual(out.external, { ok: true, replay: false, kind: K.owned, project_id: p, rid: D, role: 'reviewer', grant_id: gD });
  assert.deepEqual({ ...out.internal.event, id: null }, { id: null, at: T0 + 3, actor: A, subject: D, kind: K.owned, role: 'reviewer',
    code_id: null, grant_id: gD, ...NO_LIFECYCLE, project_id: p, ...NO_MEMBERSHIP });
  assert.equal(action(d1, out.internal.event.id), 'project_role_revoke');
  assert.deepEqual([grantRow(d1, gD).ended_at, grantRow(d1, gD).end_event], [T0 + 3, out.internal.event.id]);
  assert.deepEqual(changed(before, tables(d1)), ['coord_events', 'coord_project_roles']);
  await unchanged(d1, () => revokeP(d1, A, p, D, 'reviewer', gD), refused('grant_not_found'), undefined, 'ended');
  await unchanged(d1, () => renounceP(d1, D, p, 'reviewer', gD), refused('grant_not_found'), undefined, 'ended, renounced');
  // A renunciation by the holder; A renounces its own project role (never by revoking itself).
  before = tables(d1);
  const own = await renounceP(d1, A, p, 'reviewer', gA);
  assert.deepEqual(own.external, { ok: true, replay: false, kind: K.owned, project_id: p, role: 'reviewer', grant_id: gA });
  assert.equal(action(d1, own.internal.event.id), 'project_role_renounce');
  assert.deepEqual(changed(before, tables(d1)), ['coord_events', 'coord_project_roles']);
  // The only project steward renounces: no last-steward guard at project scope, and the kind steward keeps authority.
  await applied(renounceP(d1, E, p, 'steward', gE));
  assert.deepEqual(authority(d1, p), holders(`kind:${A}:steward`, `kind:${C}:steward`));
  assert.ok(effective(d1, gE2)); // E's grant in the other project is untouched
  // A restricted holder renounces nothing in the kind; a steward still revokes its grant, as it does a suspended holder's.
  const gF = await appointP(d1, A, p, F, 'reviewer');
  const gG = await appointP(d1, A, p, G, 'reviewer');
  await restrict(d1, A, F);
  await unchanged(d1, () => renounceP(d1, F, p, 'reviewer', gF), refused('identity_restricted'));
  await applied(revokeP(d1, A, p, F, 'reviewer', gF));
  await suspend(d1, G);
  await applied(revokeP(d1, A, p, G, 'reviewer', gG));
  assert.equal(count(d1, 'coord_project_roles'), 6);
  assert.equal(count(d1, 'coord_project_roles', 'ended_at IS NULL'), 1);
});

test('PR7 re-appointment is a new grant: an unresolved request never ends the replacement, a committed one is acknowledged naming its own; stale issuance is state_changed', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  // Unresolved: never reached the store, then the grant ended and the holder was re-appointed.
  const g1 = await appointP(d1, A, p, D, 'reviewer');
  const lostRevoke = fixed(nonce());
  const lostRenounce = fixed(nonce());
  await unchanged(d1, () => revokeP(d1, A, p, D, 'reviewer', g1, { binding: unsent(d1), ...lostRevoke }), UNKNOWN);
  await unchanged(d1, () => renounceP(d1, D, p, 'reviewer', g1, { binding: unsent(d1), ...lostRenounce }), UNKNOWN);
  await applied(revokeP(d1, A, p, D, 'reviewer', g1));
  const g2 = await appointP(d1, A, p, D, 'reviewer');
  assert.notEqual(g2, g1);
  await unchanged(d1, () => revokeP(d1, A, p, D, 'reviewer', g1, lostRevoke), refused('grant_not_found'));
  await unchanged(d1, () => renounceP(d1, D, p, 'reviewer', g1, lostRenounce), refused('grant_not_found'));
  assert.ok(effective(d1, g2));
  // Committed, its answer lost: acknowledged from its event, naming the grant it ended, after the replacement too; the same
  // nonce with the replacement's id is request_reused.
  const done = fixed(nonce());
  assert.equal((await revokeP(d1, A, p, D, 'reviewer', g2, { binding: losing(d1), ...done })).internal.outcome, 'unknown');
  assert.notEqual(grantRow(d1, g2).ended_at, null); // it committed
  const ack = await revokeP(d1, A, p, D, 'reviewer', g2, done);
  assert.deepEqual(ack.external, { ok: true, replay: true, kind: K.owned, project_id: p, rid: D, role: 'reviewer', grant_id: g2 });
  const g3 = await appointP(d1, A, p, D, 'reviewer');
  assert.deepEqual((await revokeP(d1, A, p, D, 'reviewer', g2, done)).external, ack.external);
  await unchanged(d1, () => revokeP(d1, A, p, D, 'reviewer', g3, done), refused('request_reused'));
  const keep = fixed(nonce());
  assert.equal((await renounceP(d1, D, p, 'reviewer', g3, { binding: losing(d1), ...keep })).internal.outcome, 'unknown');
  const g4 = await appointP(d1, A, p, D, 'reviewer');
  assert.deepEqual((await renounceP(d1, D, p, 'reviewer', g3, keep)).external, { ok: true, replay: true, kind: K.owned, project_id: p,
    role: 'reviewer', grant_id: g3 });
  await unchanged(d1, () => renounceP(d1, D, p, 'reviewer', g4, keep), refused('request_reused'));
  assert.ok(effective(d1, g4));
  // A redemption acknowledged after its grant ended and a replacement was made names its own grant.
  const code = await applied(issueP(d1, A, p, E, 'steward'));
  const redeemed = fixed(nonce());
  assert.equal((await redeemP(d1, E, p, 'steward', code.code, { binding: losing(d1), ...redeemed })).internal.outcome, 'unknown');
  const gE = get(d1, 'SELECT id FROM coord_project_roles WHERE rid = ?1 AND ended_at IS NULL', E).id;
  await applied(revokeP(d1, A, p, E, 'steward', gE));
  await appointP(d1, A, p, E, 'steward');
  assert.deepEqual((await redeemP(d1, E, p, 'steward', code.code, redeemed)).external, { ok: true, replay: true, kind: K.owned,
    project_id: p, role: 'steward', grant_id: gE });
  // Stale issuance: built against revision r, unresolved, then an issuance and redemption, a revocation, or an issuance
  // and cancellation moved the revision on: state_changed, never a re-appointment.
  for (const [why, between] of [
    ['issued, redeemed and revoked', async () => { const g = await appointP(d1, A, p, F, 'reviewer');
      await applied(revokeP(d1, A, p, F, 'reviewer', g)); }],
    ['issued and cancelled', async () => applied(cancelP(d1, A, p, (await applied(issueP(d1, A, p, F, 'reviewer'))).code_id))]]) {
    const stale = { ...fixed(nonce()), rev: projectRev(d1, p, F, 'reviewer') };
    await unchanged(d1, () => issueP(d1, A, p, F, 'reviewer', { binding: unsent(d1), ...stale }), UNKNOWN, undefined, why);
    await between();
    await unchanged(d1, () => issueP(d1, A, p, F, 'reviewer', stale), refused('state_changed'), undefined, why);
  }
  // A committed issuance acknowledged later: its own code id, no code text, nothing new, after the code was redeemed.
  const issued = { ...fixed(nonce()), rev: projectRev(d1, p, G, 'reviewer') };
  const first = await issueP(d1, A, p, G, 'reviewer', { binding: losing(d1), ...issued });
  assert.equal(first.internal.outcome, 'unknown');
  const cG = get(d1, "SELECT id FROM coord_codes WHERE rid = ?1 AND project_id = ?2", G, p).id;
  const codes = count(d1, 'coord_codes');
  const again = await issueP(d1, A, p, G, 'reviewer', issued);
  assert.deepEqual(again.external, { ok: true, replay: true, kind: K.owned, project_id: p, code_id: cG });
  assert.equal(count(d1, 'coord_codes'), codes);
});

test('PR8 effective project authority follows the holder\'s standing in the project\'s kind: restriction there, suspension and revocation stop it; another kind and rotation do not', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  const gC = await appointP(d1, A, p, C, 'reviewer');
  await appoint(d1, A, F, 'reviewer', K.owned); // F: kind authority over p
  const row = grantRow(d1, gC);
  assert.deepEqual(authority(d1, p), holders(`kind:${A}:steward`, `kind:${F}:reviewer`, `project:${C}:reviewer`));
  // Restricted in the project's kind: no effective authority, the grant still live and recorded; a lift restores it,
  // as it does a kind grant (COORD §4.4). A restriction in another kind changes nothing.
  await restrict(d1, A, C);
  assert.equal(effective(d1, gC), false);
  assert.deepEqual(grantRow(d1, gC), row);
  assert.deepEqual(authority(d1, p), holders(`kind:${A}:steward`, `kind:${F}:reviewer`));
  await lift(d1, A, C);
  assert.ok(effective(d1, gC));
  await restrict(d1, A, C, K.shared);
  assert.ok(effective(d1, gC));
  // Suspended: none; reinstated: back. A kind reviewer restricted in the kind loses its kind authority over the project.
  await suspend(d1, C);
  assert.equal(effective(d1, gC), false);
  await reinstate(d1, C);
  assert.ok(effective(d1, gC));
  await restrict(d1, A, F);
  assert.deepEqual(authority(d1, p), holders(`kind:${A}:steward`, `project:${C}:reviewer`));
  // A rotation: the old credential is refused, the new one acts, the authority is unchanged.
  const tv = await rotateOwn(d1, C);
  assert.ok(effective(d1, gC));
  await unchanged(d1, () => renounceP(d1, C, p, 'reviewer', gC), refused('credential_outdated'));
  // Permanently revoked: no authority, for good.
  const gD = await appointP(d1, A, p, D, 'steward');
  await revokeSelf(d1, D);
  assert.equal(effective(d1, gD), false);
  await unchanged(d1, () => renounceP(d1, D, p, 'steward', gD), refused('identity_revoked'));
  assert.equal(grantRow(d1, gD).ended_at, null); // still a live record, never effective again
  await applied(renounceP(d1, C, p, 'reviewer', gC, { tv }));
  assert.equal(count(d1, 'coord_effective_project_roles'), 0);
});

test('PR9 project codes take part in permanent invalidation: issuer or bound identity restricted in the kind, suspended or revoked; the issuing grant ended; no revival', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  await appoint(d1, A, C, 'steward', K.owned); // C: a second kind steward, so that issuers can lose authority
  await appoint(d1, A, E, 'steward', K.owned); // E: a third
  const code = async (issuer, r, role = 'reviewer') => applied(issueP(d1, issuer, p, r, role));
  // Issuer restricted in the kind: voided, counted on the restriction's event; a lift revives nothing.
  const c1 = await code(C, D);
  const restriction = await restrict(d1, A, C);
  assert.ok(voided(d1, c1.code_id));
  assert.equal(get(d1, 'SELECT voided FROM coord_events WHERE restriction_id = ?1', restriction.restriction_id).voided, 1);
  await lift(d1, A, C);
  await unchanged(d1, () => redeemP(d1, D, p, 'reviewer', c1.code), INVALID, undefined, 'issuer restricted, lifted');
  // A voided code stays outstanding: it still blocks another code for its target and counts towards its issuer's quota.
  await unchanged(d1, () => issueP(d1, A, p, D, 'reviewer'), refused('code_outstanding'));
  assert.equal(codeRow(d1, c1.code_id).state, 'outstanding');
  await applied(cancelP(d1, A, p, c1.code_id));
  // Issuer suspended, then reinstated; issuer permanently revoked: voided for good.
  const c2 = await code(C, D);
  await suspend(d1, C);
  assert.ok(voided(d1, c2.code_id));
  await reinstate(d1, C);
  await unchanged(d1, () => redeemP(d1, D, p, 'reviewer', c2.code), INVALID, undefined, 'issuer suspended, reinstated');
  const c3 = await code(E, F);
  await revokeSelf(d1, E);
  assert.ok(voided(d1, c3.code_id));
  await unchanged(d1, () => redeemP(d1, F, p, 'reviewer', c3.code), INVALID, undefined, 'issuer revoked');
  // The exact issuing grant ended: dead without a void (L18), and never revived by the issuer's new grant.
  const c4 = await code(C, G);
  await applied(revokeRole(d1, await cred(A), { kind: K.owned, rid: C, role: 'steward', grant_id: kindGrant(d1, C, 'steward'),
    nonce: nonce() }));
  assert.equal(voided(d1, c4.code_id), false);
  await appoint(d1, A, C, 'steward', K.owned);
  await unchanged(d1, () => redeemP(d1, G, p, 'reviewer', c4.code), INVALID, undefined, 'issuing grant ended, issuer re-appointed');
  assert.equal(count(d1, 'coord_voidable', `code_id = '${c4.code_id}'`), 0);
  // Dead, it still holds its target's place until it is cancelled (008D L3).
  await unchanged(d1, () => issueP(d1, A, p, G, 'reviewer'), refused('code_outstanding'), undefined, 'a dead code still blocks its target');
  // The bound identity restricted in the kind, suspended, revoked: voided; a lift or reinstatement revives nothing.
  const c5 = await code(A, D, 'steward');
  await restrict(d1, A, D);
  await lift(d1, A, D);
  assert.ok(voided(d1, c5.code_id));
  await unchanged(d1, () => redeemP(d1, D, p, 'steward', c5.code), INVALID, undefined, 'recipient restricted, lifted');
  const c6 = await code(A, B, 'steward'); // the owner, as a recipient
  await suspend(d1, B);
  await reinstate(d1, B);
  assert.ok(voided(d1, c6.code_id));
  await unchanged(d1, () => redeemP(d1, B, p, 'steward', c6.code), INVALID, undefined, 'recipient suspended, reinstated');
  const H = rid('h');
  states.addIdentity(d1, H, 'henry');
  const c7 = await code(A, H);
  await revokeSelf(d1, H);
  assert.ok(voided(d1, c7.code_id));
  // Not voided: a restriction in another kind, a rotation of either identity, a membership's end.
  const p2 = await project(d1, B);
  const c8 = await applied(issueP(d1, A, p2, F, 'reviewer'));
  await restrict(d1, A, F, K.shared);
  const m = await join(d1, B, p2, F);
  await leave(d1, F, p2, m);
  await rotateOwn(d1, A);
  const tvF = await rotateOwn(d1, F);
  assert.equal(voided(d1, c8.code_id), false);
  await applied(redeemP(d1, F, p2, 'reviewer', c8.code, { tv: tvF }));
  // The voids of these changes are exactly the codes that coord_voidable named, and each event counted its own.
  for (const e of rows(d1, "SELECT id, voided FROM coord_events WHERE action IN ('restrict', 'suspend', 'revoke_self')")) {
    assert.equal(count(d1, 'coord_code_voids', `event_id = '${e.id}'`), e.voided, e.id);
  }
});

test('PR10 membership and ownership confer no project role and a project role needs no membership; leaving ends no grant and kills no code', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  // A member holds nothing scientific, and a project reviewer need not be a member.
  const mC = await join(d1, B, p, C);
  assert.deepEqual(authority(d1, p), holders(`kind:${A}:steward`));
  await unchanged(d1, () => issueP(d1, C, p, D, 'reviewer'), refused('not_steward'));
  const gD = await appointP(d1, A, p, D, 'reviewer');
  assert.equal(count(d1, 'coord_memberships', `rid = '${D}'`), 0);
  // A member appointed to a project role keeps it after leaving and after being removed; the memberships stay recorded.
  const gC = await appointP(d1, A, p, C, 'steward');
  await leave(d1, C, p, mC);
  assert.ok(effective(d1, gC));
  const mE = await join(d1, B, p, E);
  const gE = await appointP(d1, A, p, E, 'reviewer');
  await removeM(d1, B, p, E, mE);
  assert.ok(effective(d1, gE));
  assert.deepEqual(rows(d1, 'SELECT rid, ended_at IS NOT NULL AS ended FROM coord_memberships WHERE project_id = ?1 ORDER BY rid', p)
    .map((r) => [r.rid, r.ended]), [[C, 1], [E, 1]].sort());
  assert.equal(count(d1, 'coord_events', `project_id = '${p}' AND action IN ('member_join', 'member_leave', 'member_remove')`), 4);
  // An outstanding code survives its target's departure; rejoining changes nothing either.
  const mF = await join(d1, B, p, F);
  const cF = await applied(issueP(d1, A, p, F, 'reviewer'));
  await leave(d1, F, p, mF);
  await join(d1, B, p, F);
  await applied(redeemP(d1, F, p, 'reviewer', cF.code));
  // The owner holds no project role by owning, and cannot appoint one.
  assert.equal(count(d1, 'coord_project_authority', `rid = '${B}'`), 0);
  // A communal project's creator gains nothing: syn_commons, communal, created by any identity.
  states.initKind(d1, 'syn_commons', A);
  const COMMONS = defineDomain({ kind: 'syn_commons', ownership: 'communal', create: ['any'], offer: ['kind_steward'],
    remove: ['kind_steward'], author: ['member'], attribution: 'none', artifacts: 'none', reviews: 1, conflicts: [],
    consent: [], agreements: [], after_rejection: 'allow', requires: [], records: [], publication: 'none',
    listing: [] });
  const reg = registry(OWNED, OPEN, SHARED, COMMONS);
  const q = (await applied(createProject(d1, reg, await cred(G), { kind: 'syn_commons', nonce: nonce() }))).project_id;
  assert.deepEqual(get(d1, 'SELECT owner, created_by FROM coord_projects WHERE id = ?1', q), { owner: null, created_by: G });
  assert.equal(count(d1, 'coord_project_authority', `rid = '${G}'`), 0);
  await unchanged(d1, async () => issueProjectRoleCode(d1, reg, await cred(G), { kind: 'syn_commons', project_id: q, rid: C,
    role: 'reviewer', rev: 0, nonce: nonce() }), refused('not_steward'));
  const cG = await applied(issueProjectRoleCode(d1, reg, await cred(A), { kind: 'syn_commons', project_id: q, rid: G, role: 'reviewer',
    rev: 0, nonce: nonce() }));
  await applied(redeemProjectRoleCode(d1, reg, await cred(G), { kind: 'syn_commons', project_id: q, role: 'reviewer', code: cG.code,
    nonce: nonce() }));
  assert.deepEqual(authority(d1, q), holders(`kind:${A}:steward`, `project:${G}:reviewer`));
  assert.deepEqual([gD, gC, gE].map((g) => effective(d1, g)), [true, true, true]);
});

test('PR11 a committed request is acknowledged under current authority only: a steward for issuance, cancellation and revocation, the runner\'s checks for the rest', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  await appoint(d1, A, C, 'steward', K.owned); // C acts; A takes C's stewardship away
  const lostIssue = fixed(nonce());
  const lostCancel = fixed(nonce());
  const lostRevoke = fixed(nonce());
  const gF = await appointP(d1, A, p, F, 'reviewer');
  assert.equal((await issueP(d1, C, p, D, 'reviewer', { rev: 0, binding: losing(d1), ...lostIssue })).internal.outcome, 'unknown');
  const cE = await applied(issueP(d1, A, p, E, 'reviewer'));
  assert.equal((await cancelP(d1, C, p, cE.code_id, { binding: losing(d1), ...lostCancel })).internal.outcome, 'unknown');
  assert.equal((await revokeP(d1, C, p, F, 'reviewer', gF, { binding: losing(d1), ...lostRevoke })).internal.outcome, 'unknown');
  for (const send of [() => issueP(d1, C, p, D, 'reviewer', { rev: 0, ...lostIssue }), () => cancelP(d1, C, p, cE.code_id, lostCancel),
    () => revokeP(d1, C, p, F, 'reviewer', gF, lostRevoke)]) {
    assert.equal((await send()).internal.outcome, 'replayed');
  }
  await restrict(d1, A, C);
  for (const send of [() => issueP(d1, C, p, D, 'reviewer', { rev: 0, ...lostIssue }), () => cancelP(d1, C, p, cE.code_id, lostCancel),
    () => revokeP(d1, C, p, F, 'reviewer', gF, lostRevoke)]) {
    await unchanged(d1, send, refused('identity_restricted'));
  }
  await lift(d1, A, C);
  await applied(revokeRole(d1, await cred(A), { kind: K.owned, rid: C, role: 'steward', grant_id: kindGrant(d1, C, 'steward'),
    nonce: nonce() }));
  for (const send of [() => issueP(d1, C, p, D, 'reviewer', { rev: 0, ...lostIssue }), () => cancelP(d1, C, p, cE.code_id, lostCancel),
    () => revokeP(d1, C, p, F, 'reviewer', gF, lostRevoke)]) {
    await unchanged(d1, send, refused('not_steward'));
  }
  // A redemption and a renunciation consumed their own code and grant: acknowledged under the holder's standing alone,
  // naming their own grant, even after it ended; refused while the holder is suspended, with nothing changed.
  const cG = await applied(issueP(d1, A, p, G, 'steward'));
  const lostRedeem = fixed(nonce());
  assert.equal((await redeemP(d1, G, p, 'steward', cG.code, { binding: losing(d1), ...lostRedeem })).internal.outcome, 'unknown');
  const gG = get(d1, 'SELECT id FROM coord_project_roles WHERE rid = ?1', G).id;
  const lostRenounce = fixed(nonce());
  assert.equal((await renounceP(d1, G, p, 'steward', gG, { binding: losing(d1), ...lostRenounce })).internal.outcome, 'unknown');
  assert.deepEqual((await redeemP(d1, G, p, 'steward', cG.code, lostRedeem)).external, { ok: true, replay: true, kind: K.owned,
    project_id: p, role: 'steward', grant_id: gG });
  assert.deepEqual((await renounceP(d1, G, p, 'steward', gG, lostRenounce)).external, { ok: true, replay: true, kind: K.owned,
    project_id: p, role: 'steward', grant_id: gG });
  await suspend(d1, G);
  await unchanged(d1, () => redeemP(d1, G, p, 'steward', cG.code, lostRedeem), refused('identity_suspended'));
  await unchanged(d1, () => renounceP(d1, G, p, 'steward', gG, lostRenounce), refused('identity_suspended'));
});

// Each statement after the guard fails in turn (the guard is statement 0; a failure before it is a call that never
// reaches the store): every table as it was, outcome unknown. Then the same request applies, with exactly that many
// statements, and the identical request is acknowledged.
async function inject(d1, why, statements, send) {
  await unchanged(d1, () => send({ binding: unsent(d1) }), UNKNOWN, undefined, `${why} unsent`);
  for (let at = 1; at < statements; at += 1) {
    d1.control.between = (j) => { if (j === at) throw new Error('injected'); };
    await unchanged(d1, () => send({}), UNKNOWN, undefined, `${why} at ${at}`);
  }
  let seen = 0;
  d1.control.between = (j) => { seen = Math.max(seen, j + 1); };
  const out = await send({});
  d1.control.between = null;
  assert.equal(out.internal.outcome, 'applied', why);
  assert.equal(seen, statements, `${why} statement count`);
  assert.equal((await send({})).internal.outcome, 'replayed', why);
  return out.external;
}

test('PR12 a failure before the store or at any statement rolls everything back; statement counts 5, 7, 5, 5 and 5; a lost answer is resolved by the same request', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  const n = () => fixed(nonce());
  const ni = n();
  const issued = await inject(d1, 'issue', 5, (o) => issueP(d1, A, p, C, 'reviewer', { rev: 0, ...ni, ...o }));
  const nr = n();
  const redeemed = await inject(d1, 'redeem', 7, (o) => redeemP(d1, C, p, 'reviewer', issued.code, { ...nr, ...o }));
  const cD = await applied(issueP(d1, A, p, D, 'reviewer'));
  const nc = n();
  await inject(d1, 'cancel', 5, (o) => cancelP(d1, A, p, cD.code_id, { ...nc, ...o }));
  const nv = n();
  await inject(d1, 'revoke', 5, (o) => revokeP(d1, A, p, C, 'reviewer', redeemed.grant_id, { ...nv, ...o }));
  const gE = await appointP(d1, A, p, E, 'steward');
  const nn = n();
  await inject(d1, 'renounce', 5, (o) => renounceP(d1, E, p, 'steward', gE, { ...nn, ...o }));
  // A lost answer after commit: unknown, then the identical request is acknowledged with the same records, writing nothing.
  const nl = n();
  const lost = await issueP(d1, A, p, F, 'reviewer', { rev: 0, binding: losing(d1), ...nl });
  assert.deepEqual(lost.external, UNKNOWN);
  const before = d1.dump();
  const again = await issueP(d1, A, p, F, 'reviewer', { rev: 0, ...nl });
  assert.equal(again.external.replay, true);
  assert.equal(again.external.code, undefined);
  assert.equal(d1.dump(), before);
  assert.equal(count(d1, 'coord_events', "action LIKE 'project_%' AND action <> 'project_create'"), 9);
});

test('PR13 a missing, doubled or misdirected record aborts before commit, by 0006\'s rules and, labelled, with them dropped, by the counts and post-conditions', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  const p2 = await project(d1, B);
  const at = (table, change) => (s) => (new RegExp(`^(INSERT INTO|UPDATE) ${table}\\b`).test(s) ? change(s) : s);
  await appoint(d1, A, S, 'steward', K.owned); // another kind steward, whose grant a misdirected issuance names
  const sGrant = kindGrant(d1, S, 'steward');
  const gD = await appointP(d1, A, p, D, 'reviewer');
  await appointP(d1, A, p, F, 'reviewer'); // another live grant, for the misdirected endings
  const cE = await applied(issueP(d1, A, p, E, 'reviewer')); // redeemed by the variants below, never for real
  const cG = await applied(issueP(d1, A, p, G, 'reviewer')); // cancelled by the variants below, never for real
  await applied(issueP(d1, A, p2, G, 'reviewer')); // another outstanding project code, for the misdirected cancellation
  const cases = () => [
    ['issue: none', () => issueP(d1, A, p, C, 'reviewer', { binding: rewriting(d1, at('coord_codes', (s) => `${s} AND 0`)) })],
    ['issue: no project', () => issueP(d1, A, p, C, 'reviewer', { binding: rewriting(d1, at('coord_codes',
      (s) => s.replace("'outstanding', ev.project_id FROM", "'outstanding', NULL FROM"))) })],
    ['issue: another project', () => issueP(d1, A, p, C, 'reviewer', { binding: rewriting(d1, at('coord_codes',
      (s) => s.replace("'outstanding', ev.project_id FROM", `'outstanding', '${p2}' FROM`))) })],
    ['issue: another target', () => issueP(d1, A, p, C, 'reviewer', { binding: rewriting(d1, at('coord_codes',
      (s) => s.replace('ev.kind, ev.role, ev.subject,', `ev.kind, ev.role, '${F}',`))) })],
    ['issue: another kind', () => issueP(d1, A, p, C, 'reviewer', { binding: rewriting(d1, at('coord_codes',
      (s) => s.replace('ev.kind, ev.role, ev.subject,', `'${K.shared}', ev.role, ev.subject,`))) })],
    ['issue: through another steward\'s grant', () => issueP(d1, A, p, C, 'reviewer', { binding: rewriting(d1, at('coord_codes',
      (s) => s.replace('ev.grant_id, ev.id, ev.at', `'${sGrant}', ev.id, ev.at`))) })],
    ['redeem: no grant', () => redeemP(d1, E, p, 'reviewer', cE.code, { binding: rewriting(d1, at('coord_project_roles',
      (s) => `${s} AND 0`)) })],
    ['redeem: the code left open', () => redeemP(d1, E, p, 'reviewer', cE.code, { binding: rewriting(d1, at('coord_codes',
      (s) => `${s} AND 0`)) })],
    ['redeem: a grant in another project', () => redeemP(d1, E, p, 'reviewer', cE.code, { binding: rewriting(d1,
      at('coord_project_roles', (s) => s.replace('ev.project_id, ev.kind, ev.code_id', `'${p2}', ev.kind, ev.code_id`))) })],
    ['redeem: a grant of another role', () => redeemP(d1, E, p, 'reviewer', cE.code, { binding: rewriting(d1,
      at('coord_project_roles', (s) => s.replace('ev.subject, ev.role, ev.project_id', "ev.subject, 'steward', ev.project_id"))) })],
    ['redeem: a kind grant instead', () => redeemP(d1, E, p, 'reviewer', cE.code, { binding: rewriting(d1, at('coord_project_roles',
      (s) => s.replace('INSERT INTO coord_project_roles (id, rid, role, project_id, kind, code_id, granted_at, grant_event) '
        + 'SELECT ev.grant_id, ev.subject, ev.role, ev.project_id, ev.kind,', 'INSERT INTO coord_roles (id, rid, role, kind, code_id, '
        + 'granted_at, grant_event) SELECT ev.grant_id, ev.subject, ev.role, ev.kind,'))) })],
    ['cancel: none', () => cancelP(d1, A, p, cG.code_id, { binding: rewriting(d1, at('coord_codes', (s) => `${s} AND 0`)) })],
    ['cancel: another code', () => cancelP(d1, A, p, cG.code_id, { binding: rewriting(d1, at('coord_codes',
      (s) => s.replace('coord_codes.id = ev.code_id', `coord_codes.id <> ev.code_id AND coord_codes.project_id = '${p2}'`))) })],
    ['revoke: none', () => revokeP(d1, A, p, D, 'reviewer', gD, { binding: rewriting(d1, at('coord_project_roles',
      (s) => `${s} AND 0`)) })],
    ['revoke: another grant', () => revokeP(d1, A, p, D, 'reviewer', gD, { binding: rewriting(d1, at('coord_project_roles',
      (s) => s.replace('coord_project_roles.id = ev.grant_id', `coord_project_roles.id <> ev.grant_id AND coord_project_roles.rid = '${F}'`))) })],
    ['revoke: at another time', () => revokeP(d1, A, p, D, 'reviewer', gD, { binding: rewriting(d1, at('coord_project_roles',
      (s) => s.replace('SET ended_at = ev.at,', 'SET ended_at = ev.at + 1,'))) })],
    ['renounce: another grant', () => renounceP(d1, D, p, 'reviewer', gD, { binding: rewriting(d1, at('coord_project_roles',
      (s) => s.replace('coord_project_roles.id = ev.grant_id', `coord_project_roles.id <> ev.grant_id AND coord_project_roles.rid = '${F}'`))) })],
    ['renounce: at another time', () => renounceP(d1, D, p, 'reviewer', gD, { binding: rewriting(d1, at('coord_project_roles',
      (s) => s.replace('SET ended_at = ev.at,', 'SET ended_at = ev.at + 1,'))) })],
  ];
  for (const [why, run] of cases()) await unchanged(d1, run, UNKNOWN, undefined, why);
  // Labelled: the rules these variants meet first, dropped, so the runner's counts and post-conditions alone refuse them.
  d1.raw.exec('DROP TRIGGER coord_codes_insert_matches; DROP TRIGGER coord_codes_close_matches; DROP TRIGGER coord_events_project_shape; '
    + 'DROP TRIGGER coord_project_roles_insert_matches; DROP TRIGGER coord_project_roles_end_matches; '
    + 'DROP TRIGGER coord_roles_insert_matches; DROP TRIGGER coord_roles_project_code');
  for (const [why, run] of cases()) await unchanged(d1, run, UNKNOWN, undefined, `runner: ${why}`);
  // Labelled: a defective effect that also writes a kind grant from the project code (a stand-in trigger), with every
  // rule against it dropped: the redemption's last post-condition alone refuses it.
  d1.raw.exec('CREATE TEMP TRIGGER defect AFTER INSERT ON coord_project_roles BEGIN INSERT INTO coord_roles (id, rid, role, kind, '
    + `code_id, granted_at, grant_event) VALUES ('${newId('g')}', NEW.rid, NEW.role, NEW.kind, NEW.code_id, NEW.granted_at, NEW.grant_event); END`);
  await unchanged(d1, () => redeemP(d1, E, p, 'reviewer', cE.code), UNKNOWN, undefined, 'runner: a kind grant as well');
  d1.raw.exec('DROP TRIGGER defect');
  await applied(redeemP(d1, E, p, 'reviewer', cE.code)); // the same redemption, undisturbed
  assert.equal(count(d1, 'coord_roles', `rid = '${E}'`), 0);
  // The kind lane: a kind issuance writing a project, and a kind redemption or cancellation whose code join is rewritten to
  // admit a project code. With the rules dropped above (labelled), the kind operations' own post-conditions refuse each.
  const k = await applied(issueP(d1, A, p, C, 'steward'));
  const kindCases = [
    ['kind issue: a project', async () => issueRoleCode(rewriting(d1, at('coord_codes',
      (s) => s.replace("'outstanding', ev.project_id FROM", `'outstanding', '${p}' FROM`))), await cred(A), { kind: K.owned, rid: G,
      role: 'reviewer', nonce: nonce() })],
    ['kind redeem: a project code', async () => redeemRoleCode(rewriting(d1, (s) => s.replace(/(c\.kind = \?\d+) AND c\.project_id IS NULL/,
      '$1')), await cred(C), { kind: K.owned, code: k.code, nonce: nonce() })],
    ['kind cancel: a project code', async () => cancelStewardCode(rewriting(d1, (s) => s.replace('IS NOT NULL AND c.project_id IS NULL',
      'IS NOT NULL')), await cred(A), { kind: K.owned, code_id: k.code_id, nonce: nonce() })],
  ];
  for (const [why, run] of kindCases) await unchanged(d1, run, UNKNOWN, undefined, `runner: ${why}`);
  assert.equal(codeRow(d1, k.code_id).state, 'outstanding');
});

test('PR14 strict request fields: each operation accepts exactly its own, refused whole as bad_request before any store call; then role and domain', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  const gD = await appointP(d1, A, p, D, 'reviewer');
  const cE = await applied(issueP(d1, A, p, E, 'reviewer'));
  const ops = [
    ['issue', issueProjectRoleCode, A, { kind: K.owned, project_id: p, rid: C, role: 'reviewer', rev: 0, nonce: nonce() },
      { rid: ['r_x', F.toUpperCase(), gD], rev: [-1, 1.5, '0', 2 ** 53, null] }],
    ['cancel', cancelProjectRoleCode, A, { kind: K.owned, project_id: p, code_id: cE.code_id, nonce: nonce() },
      { code_id: ['c_x', cE.code_id.toUpperCase(), gD] }],
    ['redeem', redeemProjectRoleCode, E, { kind: K.owned, project_id: p, role: 'reviewer', code: cE.code, nonce: nonce() }, {}],
    ['revoke', revokeProjectRole, A, { kind: K.owned, project_id: p, rid: D, role: 'reviewer', grant_id: gD, nonce: nonce() },
      { rid: ['r_x'], grant_id: ['g_x', cE.code_id] }],
    ['renounce', renounceProjectRole, D, { kind: K.owned, project_id: p, role: 'reviewer', grant_id: gD, nonce: nonce() },
      { grant_id: ['g_x', p] }],
  ];
  for (const [name, op, by, valid, bad] of ops) {
    const c = await cred(by);
    const { forms, reads } = otherForms(valid, { owner: B, issuer_grant: d1.grants.owned, scope: 'project', project: p });
    for (const [why, input] of forms) await refusedWhole(d1, () => op(d1, DOMAINS, c, input), `${name}: ${why}`);
    assert.equal(reads.n, 0, `${name}: an accessor is never invoked`);
    const field = { kind: ['Kind', 'kind-z', '', 7], project_id: ['p_x', p.toUpperCase(), gD, null], nonce: ['', 'x', nonce().toUpperCase()],
      ...bad };
    for (const [k, values] of Object.entries(field)) {
      for (const v of values) await refusedWhole(d1, () => op(d1, DOMAINS, c, { ...valid, [k]: v }), `${name}: ${k} ${String(v)}`);
    }
    if ('role' in valid) {
      for (const role of ['executor', 'owner', 7]) {
        await unchanged(d1, () => op(d1, DOMAINS, c, { ...valid, role }), refused('role_unsupported'), 0, `${name}: ${role}`);
      }
    }
    await unchanged(d1, () => op(d1, DOMAINS, c, { ...valid, kind: K.bare }), refused('kind_unsupported'), 0, `${name}: no domain`);
    await assert.rejects(() => op(d1, { kinds: [K.owned] }, c, valid), TypeError); // a look-alike registry is never a registry
  }
  // Each valid input still applies.
  await applied(issueProjectRoleCode(d1, DOMAINS, await cred(A), ops[0][3]));
  await applied(redeemProjectRoleCode(d1, DOMAINS, await cred(E), ops[2][3]));
  await applied(revokeProjectRole(d1, DOMAINS, await cred(A), ops[3][3]));
});

test('PR15 a drawn code or grant id already taken is refused as id_collision before anything is written, in either grant table, never left to a rule', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  // An issuance draws the code's text, then its id; a redemption draws its grant's id first.
  const c1 = await withDraw(2, () => applied(issueP(d1, A, p, C, 'reviewer')));
  assert.equal(c1.code_id, `c_${'07'.repeat(16)}`);
  await unchanged(d1, () => withDraw(2, () => issueP(d1, A, p, D, 'reviewer')), refused('id_collision'), undefined, 'the code id');
  const c2 = await withDraw(1, () => applied(issueP(d1, A, p, D, 'reviewer')));
  await unchanged(d1, () => withDraw(1, () => issueP(d1, A, p, E, 'reviewer')), refused('id_collision'), undefined, 'the code text');
  const g1 = await withDraw(1, () => applied(redeemP(d1, C, p, 'reviewer', c1.code)));
  assert.equal(g1.grant_id, `g_${'07'.repeat(16)}`);
  await unchanged(d1, () => withDraw(1, () => redeemP(d1, D, p, 'reviewer', c2.code)), refused('id_collision'), undefined,
    'a project grant id');
  // A kind redemption and a bootstrap redemption drawing a project grant's id: id_collision too (0006 makes grant ids
  // unique across both tables).
  const k = await applied(kindCode(d1, A, E, 'reviewer'));
  await unchanged(d1, () => withDraw(1, () => kindRedeem(d1, E, k.code)), refused('id_collision'), undefined, 'kind redemption');
  const boot = await issueBootstrapCode(d1, ENV, BS, { kind: K.fresh, rid: F, nonce: nonce() });
  await unchanged(d1, () => withDraw(1, async () => redeemBootstrapCode(d1, await cred(F), { kind: K.fresh, code: boot.external.code,
    nonce: nonce() })), refused('id_collision'), undefined, 'bootstrap redemption');
  // And the other way: a project redemption drawing a kind grant's id.
  const d2 = await world();
  const q = await project(d2, B);
  const k2 = await applied(kindCode(d2, A, C, 'reviewer'));
  assert.equal((await withDraw(1, () => applied(kindRedeem(d2, C, k2.code)))).grant_id, `g_${'07'.repeat(16)}`);
  const c3 = await applied(issueP(d2, A, q, D, 'reviewer'));
  await unchanged(d2, () => withDraw(1, () => redeemP(d2, D, q, 'reviewer', c3.code)), refused('id_collision'), undefined,
    'a kind grant id');
  await applied(redeemP(d2, D, q, 'reviewer', c3.code));
});

test('PR16 coord-project-roles.js: its imports, credential only, its five actions, no kind grant written; answers carry ids only, the code once', async () => {
  const dir = new URL('../public/_worker.js/', import.meta.url);
  const text = readFileSync(new URL('coord-project-roles.js', dir), 'utf8');
  assert.deepEqual([...text.matchAll(/from\s+['"]\.\/([\w.-]+)['"]/g)].map((x) => x[1]).sort(), ['config.js', 'coord-authority.js',
    'coord-codes.js', 'coord-domains.js', 'coord-fields.js', 'coord-ids.js', 'coord-issue.js', 'coord-op.js', 'coord-voids.js',
    'research-auth.js']);
  assert.doesNotMatch(text, /console\.|\bfetch\(|RELAY_KV|headers\.get|\bbearer\(|Date\.now|RESEARCH_TOKEN_SECRET|plsr1|COORD_\w+_SECRET|canon/);
  assert.doesNotMatch(text, /\bOR\s+(IGNORE|REPLACE)\b|ON\s+CONFLICT|\bREPLACE\s+INTO/i);
  assert.doesNotMatch(text, /unixepoch\(|\b(datetime|julianday|strftime|date|time)\(|CURRENT_(TIME|DATE|TIMESTAMP)/i);
  const code = text.split('\n').filter((l) => !l.trimStart().startsWith('//')).join('\n');
  assert.doesNotMatch(code, /\bBOOTSTRAP\b|\bENROLLMENT\b|\bOPERATOR\b|INSERT INTO coord_roles|UPDATE coord_roles|coord_memberships|p\.owner/);
  assert.deepEqual([...text.matchAll(/action: '(\w+)'/g)].map((x) => x[1]).sort(), ['project_code_cancel', 'project_code_issue',
    'project_role_grant', 'project_role_renounce', 'project_role_revoke']);
  assert.equal([...text.matchAll(/actorCheck\(cred, \{ scope: 'kind', kind \}\)/g)].length, 5);
  assert.ok(text.split('\n').length <= 300);
  // Answers: the code text only in the first answer of its issuance; never a nonce, key, fingerprint, attempt or event id.
  const d1 = await world();
  const p = await project(d1, B);
  const n = nonce();
  const out = await issueProjectRoleCode(d1, DOMAINS, await cred(A), { kind: K.owned, project_id: p, rid: C, role: 'reviewer', rev: 0,
    nonce: n });
  const again = await issueProjectRoleCode(d1, DOMAINS, await cred(A), { kind: K.owned, project_id: p, rid: C, role: 'reviewer', rev: 0,
    nonce: n });
  assert.deepEqual(Object.keys(again.external).sort(), ['code_id', 'kind', 'ok', 'project_id', 'replay']);
  const got = await redeemProjectRoleCode(d1, DOMAINS, await cred(C), { kind: K.owned, project_id: p, role: 'reviewer',
    code: out.external.code, nonce: nonce() });
  const ev = get(d1, 'SELECT * FROM coord_events WHERE code_id = ?1 AND action = ?2', out.external.code_id, 'project_code_issue');
  for (const answer of [out.external, again.external, got.external]) {
    const t = JSON.stringify(answer);
    for (const secret of [n, ev.key, ev.fingerprint, ev.attempt, ev.id, 'issuer', 'gen', 'plsr1', d1.grants.owned]) {
      assert.ok(!t.includes(secret), secret);
    }
  }
  assert.ok(!JSON.stringify(again.external).includes(out.external.code));
  assert.ok(!d1.dump().includes(out.external.code) && !d1.dump().includes(n));
});

test('PR17 a request nonce reused with any other bound value is request_reused, never acknowledged as the committed request', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  const p2 = await project(d1, B);
  const n = { issue: nonce(), redeem: nonce(), cancel: nonce(), revoke: nonce(), renounce: nonce() };
  const reused = refused('request_reused');
  const code = await applied(issueP(d1, A, p, C, 'reviewer', { rev: 0, nonce: n.issue }));
  for (const [why, run] of [['project', () => issueP(d1, A, p2, C, 'reviewer', { rev: 0, nonce: n.issue })],
    ['target', () => issueP(d1, A, p, D, 'reviewer', { rev: 0, nonce: n.issue })],
    ['role', () => issueP(d1, A, p, C, 'steward', { rev: 0, nonce: n.issue })],
    ['revision', () => issueP(d1, A, p, C, 'reviewer', { rev: 1, nonce: n.issue })]]) {
    await unchanged(d1, run, reused, undefined, `issue: ${why}`);
  }
  const other = await applied(issueP(d1, A, p2, C, 'reviewer'));
  const g = (await applied(redeemP(d1, C, p, 'reviewer', code.code, { nonce: n.redeem }))).grant_id;
  for (const [why, run] of [['project', () => redeemP(d1, C, p2, 'reviewer', code.code, { nonce: n.redeem })],
    ['role', () => redeemP(d1, C, p, 'steward', code.code, { nonce: n.redeem })],
    ['code', () => redeemP(d1, C, p2, 'reviewer', other.code, { nonce: n.redeem })]]) {
    await unchanged(d1, run, reused, undefined, `redeem: ${why}`);
  }
  const cD = await applied(issueP(d1, A, p, D, 'reviewer'));
  const cE = await applied(issueP(d1, A, p2, E, 'reviewer'));
  const cG = await applied(issueP(d1, A, p, G, 'reviewer'));
  await applied(cancelP(d1, A, p, cD.code_id, { nonce: n.cancel }));
  for (const [why, run] of [['code', () => cancelP(d1, A, p, cG.code_id, { nonce: n.cancel })],
    ['code and project', () => cancelP(d1, A, p2, cE.code_id, { nonce: n.cancel })],
    ['project', () => cancelP(d1, A, p2, cD.code_id, { nonce: n.cancel })]]) {
    await unchanged(d1, run, reused, undefined, `cancel: ${why}`);
  }
  const gF = await appointP(d1, A, p, F, 'steward');
  await applied(revokeP(d1, A, p, F, 'steward', gF, { nonce: n.revoke }));
  for (const [why, run] of [['project', () => revokeP(d1, A, p2, F, 'steward', gF, { nonce: n.revoke })],
    ['holder', () => revokeP(d1, A, p, G, 'steward', gF, { nonce: n.revoke })],
    ['role', () => revokeP(d1, A, p, F, 'reviewer', gF, { nonce: n.revoke })]]) {
    await unchanged(d1, run, reused, undefined, `revoke: ${why}`);
  }
  await applied(renounceP(d1, C, p, 'reviewer', g, { nonce: n.renounce }));
  for (const [why, run] of [['project', () => renounceP(d1, C, p2, 'reviewer', g, { nonce: n.renounce })],
    ['role', () => renounceP(d1, C, p, 'steward', g, { nonce: n.renounce })]]) {
    await unchanged(d1, run, reused, undefined, `renounce: ${why}`);
  }
});

test('PR18 one identity may hold a project role from both sources: kind-wide and project grants stay two distinguishable records of one research identity; ending either leaves the other in force', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  // C: a kind-wide reviewer of syn_owned and a reviewer of project p; D: a reviewer of p only.
  const kC = await appoint(d1, A, C, 'reviewer', K.owned);
  const pC = await appointP(d1, A, p, C, 'reviewer');
  const pD = await appointP(d1, A, p, D, 'reviewer');
  const sources = (r) => rows(d1, 'SELECT grant_id, rid, role, project_id, kind, source FROM coord_project_authority '
    + 'WHERE project_id = ?1 AND rid = ?2 ORDER BY source', p, r);
  const KIND_ROW = { grant_id: kC, rid: C, role: 'reviewer', project_id: p, kind: K.owned, source: 'kind' };
  const projectRow = (g) => ({ grant_id: g, rid: C, role: 'reviewer', project_id: p, kind: K.owned, source: 'project' });
  // Both sources are visible and distinguishable: by grant id, by source, and by their own record, code and event.
  assert.deepEqual(sources(C), [KIND_ROW, projectRow(pC)]);
  const kindRec = get(d1, 'SELECT code_id, grant_event FROM coord_roles WHERE id = ?1', kC);
  const projRec = grantRow(d1, pC);
  assert.notEqual(kindRec.code_id, projRec.code_id);
  assert.notEqual(kindRec.grant_event, projRec.grant_event);
  assert.deepEqual([action(d1, kindRec.grant_event), action(d1, projRec.grant_event)], ['role_grant', 'project_role_grant']);
  // Authority rows are not researchers: three reviewer rows in p, two research identities. A count of independent
  // reviewers (008E.3) counts distinct rids, never rows.
  assert.deepEqual(get(d1, "SELECT count(*) AS grants, count(DISTINCT rid) AS identities FROM coord_project_authority "
    + "WHERE project_id = ?1 AND role = 'reviewer'", p), { grants: 3, identities: 2 });
  // Ending the project grant leaves the kind grant, which still gives C the role in p; the project record stays.
  await applied(revokeP(d1, A, p, C, 'reviewer', pC));
  assert.notEqual(grantRow(d1, pC).ended_at, null);
  assert.equal(get(d1, 'SELECT ended_at FROM coord_roles WHERE id = ?1', kC).ended_at, null);
  assert.deepEqual(sources(C), [KIND_ROW]);
  assert.equal(count(d1, 'coord_effective_roles', `grant_id = '${kC}'`), 1);
  // Re-appointed in p (a new grant), then C renounces the kind grant: the project grant alone gives C the role in p.
  const pC2 = await appointP(d1, A, p, C, 'reviewer');
  assert.notEqual(pC2, pC);
  assert.deepEqual(sources(C), [KIND_ROW, projectRow(pC2)]);
  await applied(renounceRole(d1, await cred(C), { kind: K.owned, role: 'reviewer', grant_id: kC, nonce: nonce() }));
  assert.notEqual(get(d1, 'SELECT ended_at FROM coord_roles WHERE id = ?1', kC).ended_at, null);
  assert.equal(grantRow(d1, pC2).ended_at, null);
  assert.deepEqual(sources(C), [projectRow(pC2)]);
  assert.ok(effective(d1, pC2));
  assert.deepEqual(authority(d1, p), holders(`kind:${A}:steward`, `project:${C}:reviewer`, `project:${D}:reviewer`));
  assert.ok(effective(d1, pD));
});
