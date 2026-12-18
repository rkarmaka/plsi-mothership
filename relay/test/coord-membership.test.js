// Project membership (008E.1a, coord-membership.js) and migration 0005's offer and membership rules over the node:sqlite
// D1 fake: an offer and its acceptance (MB1), who may offer (MB2), the target (MB3), acceptance by the bound identity
// only (MB4), offers killed for good by the issuer's lifecycle (MB5), cancellation (MB6), leaving and rejoining (MB7),
// removal (MB8), ownership and membership conferring no authority (MB9), the caller's standing (MB10), stale requests
// against replacement records (MB11), committed replays (MB12) under current authority (MB13), atomicity at every
// statement (MB14), effects and post-conditions (MB15), the integrity rules (MB16), strict request fields (MB17), the
// source (MB18), what is answered (MB19), offers killed for good by the recipient's lifecycle (MB20), kept until
// cancelled and never touching a replacement (MB21), also between authentication and the transaction (MB22), committed
// acceptances replayed after the recipient's lifecycle changes (MB23) and a drawn id already taken (MB24). Kinds,
// domains, secrets, ids and handles are synthetic (coord-synthetic.js). Evidence: node:sqlite and Node's WebCrypto, one
// call at a time; competing requests are interleaved sequentially, so nothing here shows deployed D1 behaviour under
// concurrency.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { requestFingerprint } from '../public/_worker.js/coord-codes.js';
import { isId, newId } from '../public/_worker.js/coord-ids.js';
import { BOOTSTRAP, ENROLLMENT, OPERATOR } from '../public/_worker.js/coord-op.js';
import { createProject } from '../public/_worker.js/coord-projects.js';
import { acceptOffer, cancelOffer, leaveProject, offerMembership, removeMember }
  from '../public/_worker.js/coord-membership.js';
import { issueRoleCode } from '../public/_worker.js/coord-issue.js';
import { renounceRole, revokeRole } from '../public/_worker.js/coord-roles.js';
import { liftRestriction, restrictIdentity } from '../public/_worker.js/coord-restrict.js';
import { reinstateIdentity, suspendIdentity } from '../public/_worker.js/coord-suspend.js';
import { revokeIdentity } from '../public/_worker.js/coord-revoke.js';
import { rotateCredential } from '../public/_worker.js/coord-rotate.js';
import { actorCheck } from '../public/_worker.js/research-auth.js';
import * as states from './coord-states.js';
import { A, B, C, D, DOMAINS, E, ENV, F, G, K, OS, S, T0, UNKNOWN, applied, appoint, count, cred, get, ident, late, losing, nonce,
  otherForms, refused, refusedWhole, rewriting, rows, sha, unchanged, unsent, withDraw, world } from './coord-synthetic.js';

const TTL = 72 * 3600;
const ZERO = (p) => `${p}_${'0'.repeat(32)}`;
const INVALID = refused('offer_invalid');
// The membership revision of (project, rid), computed here independently, as an authorized read would give it.
const rev = (d1, p, r) => get(d1, 'SELECT (SELECT count(*) + count(closed_at) FROM coord_member_offers WHERE project_id = ?1 '
  + 'AND rid = ?2) + (SELECT count(*) + count(ended_at) FROM coord_memberships WHERE project_id = ?1 AND rid = ?2) AS n', p, r).n;
const live = (d1, p, r) => get(d1, 'SELECT id FROM coord_memberships WHERE project_id = ?1 AND rid = ?2 AND ended_at IS NULL',
  p, r)?.id ?? null;
const offerRow = (d1, o) => get(d1, 'SELECT * FROM coord_member_offers WHERE id = ?1', o);
const memberRow = (d1, m) => get(d1, 'SELECT * FROM coord_memberships WHERE id = ?1', m);
const tables = (d1) => Object.fromEntries(rows(d1, "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
  .map(({ name }) => [name, rows(d1, `SELECT * FROM "${name}" ORDER BY 1`)]));
const changed = (before, after) => Object.keys(after).filter((t) => JSON.stringify(before[t]) !== JSON.stringify(after[t]));
// The fields no membership event carries: a role, a code, the lifecycle fields and (008E.2) a scientific record's.
const NO_LIFECYCLE = Object.freeze({ role: null, code_id: null, restriction_id: null, suspension_id: null, gen: null, tv: null,
  voided: null, subject_id: null, version_id: null, digest: null,
  review_id: null, consent_id: null, decision_id: null, executor_id: null, effect_id: null, attempt_id: null, source_id: null,
    verification_id: null, publication_id: null });

// The operations, each with a fresh nonce unless the options name one; an offer expects the current revision unless
// the options name `rev`: what a client reads before it sends.
async function offer(d1, by, p, r, { kind = K.owned, tv = 1, binding = d1, ...over } = {}) {
  const x = { kind, project_id: p, rid: r, nonce: nonce(), ...over };
  if (!('rev' in over)) x.rev = rev(d1, p, r);
  return offerMembership(binding, DOMAINS, await cred(by, tv), x);
}
const accept = async (d1, by, p, o, { kind = K.owned, tv = 1, binding = d1, ...over } = {}) => acceptOffer(binding, DOMAINS,
  await cred(by, tv), { kind, project_id: p, offer_id: o, nonce: nonce(), ...over });
const cancel = async (d1, by, p, o, { kind = K.owned, tv = 1, binding = d1, ...over } = {}) => cancelOffer(binding, DOMAINS,
  await cred(by, tv), { kind, project_id: p, offer_id: o, nonce: nonce(), ...over });
const leave = async (d1, by, p, m, { kind = K.owned, tv = 1, binding = d1, ...over } = {}) => leaveProject(binding, DOMAINS,
  await cred(by, tv), { kind, project_id: p, membership_id: m, nonce: nonce(), ...over });
const remove = async (d1, by, p, r, m, { kind = K.owned, tv = 1, binding = d1, ...over } = {}) => removeMember(binding, DOMAINS,
  await cred(by, tv), { kind, project_id: p, rid: r, membership_id: m, nonce: nonce(), ...over });
const project = async (d1, by, kind = K.owned) => (await applied(createProject(d1, DOMAINS, await cred(by), { kind,
  nonce: nonce() }))).project_id;
const offered = async (d1, by, p, r, kind = K.owned) => (await applied(offer(d1, by, p, r, { kind }))).offer_id;
async function join(d1, by, p, r, kind = K.owned) {
  const o = await offered(d1, by, p, r, kind);
  return (await applied(accept(d1, r, p, o, { kind }))).membership_id;
}
const suspend = async (d1, r) => applied(suspendIdentity(d1, ENV, OS, { rid: r, reason: 'security', gen: ident(d1, r).gen,
  nonce: nonce() }));
const reinstate = async (d1, r) => applied(reinstateIdentity(d1, ENV, OS, { rid: r, nonce: nonce(),
  suspension_id: get(d1, 'SELECT id FROM coord_suspensions WHERE rid = ?1 AND reinstated_at IS NULL', r).id }));
const revision = (d1, r, kind) => get(d1, 'SELECT count(*) + count(lifted_at) AS n FROM coord_kind_restrictions WHERE rid = ?1 '
  + 'AND kind = ?2', r, kind).n;
const restrict = async (d1, by, r, kind = K.owned) => applied(restrictIdentity(d1, await cred(by), { kind, rid: r,
  reason: 'conduct', rev: revision(d1, r, kind), nonce: nonce() }));
const lift = async (d1, by, r, kind = K.owned) => applied(liftRestriction(d1, await cred(by), { kind, rid: r, nonce: nonce(),
  restriction_id: get(d1, 'SELECT id FROM coord_kind_restrictions WHERE rid = ?1 AND kind = ?2 AND lifted_at IS NULL', r, kind).id }));
const revokeSelf = async (d1, r, tv = 1) => applied(revokeIdentity(d1, await cred(r, tv), { tv, gen: ident(d1, r).gen,
  nonce: nonce() }));
// r rotates its own credential through the operation (a rotation keeps the generation). Returns the new version.
const rotateOwn = async (d1, r) => { const { tv, gen } = ident(d1, r); return (await applied(rotateCredential(d1, ENV, await cred(r, tv),
  { tv, gen, commitment: sha(nonce()), nonce: nonce() }))).tv; };
const fixed = (n) => ({ nonce: n }); // one request sent more than once

test('MB1 an offer, then the bound identity\'s acceptance: one event each, the records tied to them; nothing else changes', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  let before = tables(d1);
  const n = nonce();
  const out = await offerMembership(d1, DOMAINS, await cred(B), { kind: K.owned, project_id: p, rid: C, rev: 0, nonce: n });
  const o = out.external.offer_id;
  assert.ok(isId('i', o));
  assert.deepEqual(out.external, { ok: true, replay: false, kind: K.owned, project_id: p, rid: C, offer_id: o, expires_at: T0 + TTL });
  const ev = out.internal.event;
  assert.deepEqual({ ...ev, id: null }, { id: null, at: T0, actor: B, subject: C, kind: K.owned, ...NO_LIFECYCLE, grant_id: null,
    project_id: p, offer_id: o, membership_id: null });
  assert.equal(get(d1, 'SELECT fingerprint FROM coord_events WHERE id = ?1', ev.id).fingerprint, await requestFingerprint({
    action: 'member_offer', principal: B, scope: `kind:${K.owned}`, params: { project_id: p, rid: C, rev: 0 } }));
  assert.deepEqual(offerRow(d1, o), { id: o, project_id: p, rid: C, issuer: B, issuer_grant: null, issuer_gen: 0, issuer_rev: 0,
    rid_gen: 0, rid_rev: 0, issued_at: T0, expires_at: T0 + TTL, issue_event: ev.id, state: 'outstanding', closed_at: null,
    close_event: null });
  assert.deepEqual(changed(before, tables(d1)), ['coord_events', 'coord_member_offers']);
  assert.equal(count(d1, 'coord_memberships'), 0); // an offer is never a membership by itself
  d1.control.now = T0 + 60;
  before = tables(d1);
  const joined = await acceptOffer(d1, DOMAINS, await cred(C), { kind: K.owned, project_id: p, offer_id: o, nonce: nonce() });
  const m = joined.external.membership_id;
  assert.ok(isId('m', m));
  assert.deepEqual(joined.external, { ok: true, replay: false, kind: K.owned, project_id: p, offer_id: o, membership_id: m });
  const je = joined.internal.event;
  assert.deepEqual({ ...je, id: null }, { id: null, at: T0 + 60, actor: C, subject: C, kind: K.owned, ...NO_LIFECYCLE,
    grant_id: null, project_id: p, offer_id: o, membership_id: m });
  assert.deepEqual(memberRow(d1, m), { id: m, project_id: p, rid: C, offer_id: o, joined_at: T0 + 60, join_event: je.id,
    ended_at: null, end_event: null });
  assert.deepEqual({ ...offerRow(d1, o) }, { ...before.coord_member_offers[0], state: 'accepted', closed_at: T0 + 60,
    close_event: je.id });
  assert.deepEqual(changed(before, tables(d1)), ['coord_events', 'coord_member_offers', 'coord_memberships']);
  assert.equal(rev(d1, p, C), 3); // offered, closed, joined
  assert.equal(count(d1, 'coord_roles', `rid = '${C}'`), 0); // membership confers no role
});

test('MB2 who offers is the domain\'s choice: the owner, kind stewards or both; never across kinds; the grant an offer goes through', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  const q = await project(d1, S, K.open);
  const s = await project(d1, A, K.shared);
  const gF = await appoint(d1, A, F, 'steward', K.shared);
  // syn_owned: the owner only. A kind steward, a plain identity and a member are refused.
  await join(d1, B, p, C);
  for (const by of [A, D, C]) await unchanged(d1, () => offer(d1, by, p, E), refused('not_permitted'), undefined, by);
  assert.equal(offerRow(d1, await offered(d1, B, p, E)).issuer_grant, null);
  // syn_open: kind stewards, through their grant. A steward of other kinds and a plain identity are refused.
  for (const by of [A, B]) await unchanged(d1, () => offer(d1, by, q, D, { kind: K.open }), refused('not_permitted'), undefined, by);
  assert.equal(offerRow(d1, await offered(d1, S, q, D, K.open)).issuer_grant, d1.grants.open);
  // syn_shared: the owner (also a steward: it offers as the owner, with no grant) or another kind steward (its grant).
  assert.equal(offerRow(d1, await offered(d1, A, s, D, K.shared)).issuer_grant, null);
  assert.equal(offerRow(d1, await offered(d1, F, s, E, K.shared)).issuer_grant, gF);
  await unchanged(d1, () => offer(d1, B, s, G, { kind: K.shared }), refused('not_permitted'));
  // A project named under another kind's scope, or unknown, is not found, whatever the caller holds there.
  await unchanged(d1, () => offer(d1, S, p, G, { kind: K.open }), refused('project_not_found'));
  await unchanged(d1, () => offer(d1, A, q, G, { kind: K.owned }), refused('project_not_found'));
  await unchanged(d1, () => offer(d1, B, ZERO('p'), G), refused('project_not_found'));
});

test('MB3 the target: not the caller, not the owner, existing, active and unrestricted; the expected revision; no duplicates', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  const q = await project(d1, S, K.open);
  const s = await project(d1, A, K.shared);
  await appoint(d1, A, F, 'steward', K.shared);
  await unchanged(d1, () => offer(d1, S, q, S, { kind: K.open }), refused('target_self')); // no self-admission
  await unchanged(d1, () => offer(d1, B, p, B), refused('target_self'));
  await unchanged(d1, () => offer(d1, F, s, A, { kind: K.shared }), refused('target_owner'));
  await unchanged(d1, () => offer(d1, B, p, `r_${'9'.repeat(32)}`), refused('target_ineligible'));
  await suspend(d1, E);
  await restrict(d1, A, D);
  await revokeSelf(d1, G);
  for (const r of [E, D, G]) await unchanged(d1, () => offer(d1, B, p, r), refused('target_ineligible'), undefined, r);
  await restrict(d1, A, F, K.owned); // restricted in syn_owned only: still eligible in syn_open
  await offered(d1, S, q, F, K.open);
  // The expected revision is compared inside the transaction, also against a competitor that commits an offer after this
  // request was built and before its batch runs (interleaved sequentially).
  for (const r of [1, 7]) await unchanged(d1, () => offer(d1, B, p, C, { rev: r }), refused('state_changed'), undefined, `rev ${r}`);
  const built = rev(d1, p, C);
  const raced = await offer(d1, B, p, C, { rev: built, binding: late(d1, () => offered(d1, B, p, C)) });
  assert.deepEqual(raced.external, refused('state_changed'));
  assert.equal(count(d1, 'coord_member_offers', `project_id = '${p}' AND rid = '${C}'`), 1); // the competitor's only
  await applied(cancel(d1, B, p, get(d1, 'SELECT id FROM coord_member_offers WHERE rid = ?1', C).id));
  await join(d1, B, p, C);
  await unchanged(d1, () => offer(d1, B, p, C), refused('already_member'));
  // One outstanding offer per identity and project, expired or not, until it is cancelled.
  await lift(d1, A, D);
  const o = await offered(d1, B, p, D);
  await unchanged(d1, () => offer(d1, B, p, D), refused('offer_outstanding'));
  d1.control.now = T0 + TTL + 1;
  await unchanged(d1, () => offer(d1, B, p, D), refused('offer_outstanding'));
  await applied(cancel(d1, B, p, o));
  const again = await offered(d1, B, p, D);
  assert.notEqual(again, o);
  assert.equal(offerRow(d1, o).state, 'cancelled'); // kept
});

test('MB4 only the bound identity accepts, strictly before expiry; every other case is the same offer_invalid and changes nothing', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  const p2 = await project(d1, B);
  const o = await offered(d1, B, p, C);
  await unchanged(d1, () => accept(d1, D, p, o), INVALID); // another identity
  await unchanged(d1, () => accept(d1, B, p, o), INVALID); // the issuer
  await unchanged(d1, () => accept(d1, C, p2, o), INVALID); // named under another project of the kind
  await unchanged(d1, () => accept(d1, C, p, ZERO('i')), INVALID); // unknown
  await unchanged(d1, () => accept(d1, C, p, o, { kind: K.open }), refused('project_not_found')); // under another kind
  // The service clock decides: one second before expiry it applies; at expiry it does not.
  const late1 = await offered(d1, B, p, D);
  const late2 = await offered(d1, B, p, E);
  d1.control.now = T0 + TTL - 1;
  await applied(accept(d1, D, p, late1));
  d1.control.now = T0 + TTL;
  await unchanged(d1, () => accept(d1, E, p, late2), INVALID);
  // Two acceptances of one offer, the second built before the first committed: one membership, the other offer_invalid.
  d1.control.now = T0 + 5;
  const twice = await offered(d1, B, p2, G);
  const second = await accept(d1, G, p2, twice, { binding: late(d1, () => applied(accept(d1, G, p2, twice))) });
  assert.deepEqual(second.external, INVALID);
  assert.equal(count(d1, 'coord_memberships', `rid = '${G}'`), 1);
  // Closed: cancelled, or already accepted (another nonce).
  d1.control.now = T0 + 10;
  const c1 = await offered(d1, B, p2, C);
  await applied(cancel(d1, B, p2, c1));
  await unchanged(d1, () => accept(d1, C, p2, c1), INVALID);
  await applied(accept(d1, C, p, o));
  await unchanged(d1, () => accept(d1, C, p, o), INVALID);
  assert.equal(count(d1, 'coord_memberships'), 3);
});

test('MB5 an offer dies for good when its issuer is suspended, restricted or revoked, or its steward grant ends, even once undone', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  const q = await project(d1, S, K.open);
  // Suspended and reinstated (generation +2): dead.
  const o1 = await offered(d1, B, p, C);
  await suspend(d1, B);
  await unchanged(d1, () => accept(d1, C, p, o1), INVALID);
  await reinstate(d1, B);
  await unchanged(d1, () => accept(d1, C, p, o1), INVALID);
  await applied(cancel(d1, B, p, o1));
  // Restricted in the kind and lifted (revision +2): dead. A restriction in another kind, or a rotation, does not touch it.
  const o2 = await offered(d1, B, p, C);
  await restrict(d1, A, B);
  await unchanged(d1, () => accept(d1, C, p, o2), INVALID);
  await lift(d1, A, B);
  await unchanged(d1, () => accept(d1, C, p, o2), INVALID);
  await applied(cancel(d1, B, p, o2));
  const o3 = await offered(d1, B, p, C);
  await restrict(d1, A, B, K.shared);
  states.rotate(d1, B); // fixture: a rotation keeps the generation
  await applied(accept(d1, C, p, o3));
  // A steward's offer through a grant that is revoked, or renounced; a re-appointment is a new grant and revives nothing.
  const gG = await appoint(d1, S, G, 'steward', K.open);
  const o4 = await offered(d1, G, q, D, K.open);
  await applied(revokeRole(d1, await cred(S), { kind: K.open, rid: G, role: 'steward', grant_id: gG, nonce: nonce() }));
  await unchanged(d1, () => accept(d1, D, q, o4, { kind: K.open }), INVALID);
  await appoint(d1, S, G, 'steward', K.open);
  await unchanged(d1, () => accept(d1, D, q, o4, { kind: K.open }), INVALID);
  const gF = await appoint(d1, S, F, 'steward', K.open);
  const o5 = await offered(d1, F, q, E, K.open);
  await applied(renounceRole(d1, await cred(F), { kind: K.open, role: 'steward', grant_id: gF, nonce: nonce() }));
  await unchanged(d1, () => accept(d1, E, q, o5, { kind: K.open }), INVALID);
  // Permanently revoked owner: its offers die, and nobody else may offer in its syn_owned project (stranded).
  const p2 = await project(d1, E);
  const o6 = await offered(d1, E, p2, D);
  await revokeSelf(d1, E);
  await unchanged(d1, () => accept(d1, D, p2, o6), INVALID);
  await unchanged(d1, () => offer(d1, A, p2, D), refused('not_permitted'));
  assert.equal(count(d1, 'coord_memberships'), 1);
});

test('MB6 cancellation: by those the domain lets offer, outstanding or expired; never by the target; exact offer, then a new one', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  const p2 = await project(d1, B);
  const q = await project(d1, S, K.open);
  const o = await offered(d1, B, p, C);
  for (const by of [A, C, D]) await unchanged(d1, () => cancel(d1, by, p, o), refused('not_permitted'), undefined, by);
  await unchanged(d1, () => cancel(d1, B, p, ZERO('i')), refused('offer_not_found'));
  await unchanged(d1, () => cancel(d1, B, p2, o), refused('offer_not_found'));
  await unchanged(d1, () => cancel(d1, S, p, o, { kind: K.open }), refused('project_not_found'));
  d1.control.now = T0 + TTL + 5; // expired: still cancellable
  const out = await cancel(d1, B, p, o);
  assert.deepEqual(out.external, { ok: true, replay: false, kind: K.owned, project_id: p, offer_id: o });
  const ev = out.internal.event;
  assert.deepEqual([ev.actor, ev.subject, ev.offer_id, ev.membership_id], [B, C, o, null]);
  assert.deepEqual([offerRow(d1, o).state, offerRow(d1, o).closed_at, offerRow(d1, o).close_event], ['cancelled', T0 + TTL + 5, ev.id]);
  await unchanged(d1, () => cancel(d1, B, p, o), refused('offer_closed'));
  const o2 = await offered(d1, B, p, C);
  await applied(accept(d1, C, p, o2));
  await unchanged(d1, () => cancel(d1, B, p, o2), refused('offer_closed'));
  // syn_open: any effective steward of the kind cancels another steward's offer.
  await appoint(d1, S, G, 'steward', K.open);
  const o3 = await offered(d1, S, q, D, K.open);
  await applied(cancel(d1, G, q, o3, { kind: K.open }));
  assert.equal(count(d1, 'coord_member_offers', "state = 'cancelled'"), 2);
});

test('MB7 a member leaves its own membership; the owner cannot; rejoining is a new offer and a new membership; history stays', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  const p2 = await project(d1, B);
  const m1 = await join(d1, B, p, C);
  const mD = await join(d1, B, p, D);
  const mX = await join(d1, B, p2, C);
  await unchanged(d1, () => leave(d1, D, p, m1), refused('membership_not_found')); // another's
  await unchanged(d1, () => leave(d1, C, p2, m1), refused('membership_not_found')); // under another project
  await unchanged(d1, () => leave(d1, B, p, m1), refused('target_owner'));
  await unchanged(d1, () => leave(d1, B, p, ZERO('m')), refused('target_owner'));
  d1.control.now = T0 + 30;
  const out = await leave(d1, C, p, m1);
  assert.deepEqual(out.external, { ok: true, replay: false, kind: K.owned, project_id: p, membership_id: m1 });
  const ev = out.internal.event;
  assert.deepEqual([ev.actor, ev.subject, ev.membership_id, ev.offer_id], [C, C, m1, null]);
  assert.deepEqual([memberRow(d1, m1).ended_at, memberRow(d1, m1).end_event], [T0 + 30, ev.id]);
  await unchanged(d1, () => leave(d1, C, p, m1), refused('membership_not_found')); // ended
  assert.equal(live(d1, p2, C), mX); // other projects untouched
  const m2 = await join(d1, B, p, C);
  assert.notEqual(m2, m1);
  assert.deepEqual(rows(d1, 'SELECT id, ended_at IS NULL AS live FROM coord_memberships WHERE project_id = ?1 AND rid = ?2 '
    + 'ORDER BY joined_at, ended_at IS NULL', p, C), [{ id: m1, live: 0 }, { id: m2, live: 1 }]);
  assert.equal(count(d1, 'coord_member_offers', `project_id = '${p}' AND rid = '${C}' AND state = 'accepted'`), 2);
  // A restricted or suspended member cannot leave until that ends (D7: every change in the kind).
  await restrict(d1, A, D);
  await unchanged(d1, () => leave(d1, D, p, mD), refused('identity_restricted'));
  await lift(d1, A, D);
  await suspend(d1, D);
  await unchanged(d1, () => leave(d1, D, p, mD), refused('identity_suspended'));
  await reinstate(d1, D);
  await applied(leave(d1, D, p, mD));
});

test('MB8 removal: by the domain\'s removers, of another\'s live membership, whatever the member\'s status; never the owner or oneself', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  const q = await project(d1, S, K.open);
  const s = await project(d1, A, K.shared);
  await appoint(d1, A, F, 'steward', K.shared);
  const mC = await join(d1, B, p, C);
  const mD = await join(d1, B, p, D);
  const mA = await join(d1, B, p, A); // A, a syn_owned steward, is also a member here
  for (const by of [C, E]) await unchanged(d1, () => remove(d1, by, p, D, mD), refused('not_permitted'), undefined, by);
  await unchanged(d1, () => remove(d1, A, p, A, mA), refused('target_self'));
  await unchanged(d1, () => remove(d1, A, p, B, mC), refused('target_owner'));
  await unchanged(d1, () => remove(d1, B, p, D, mC), refused('membership_not_found')); // not D's
  await unchanged(d1, () => remove(d1, B, p, C, ZERO('m')), refused('membership_not_found'));
  await unchanged(d1, () => remove(d1, S, p, C, mC, { kind: K.open }), refused('project_not_found'));
  // A suspended member is removed by the owner; a revoked one by a kind steward (syn_owned's menu has both).
  await suspend(d1, C);
  const out = await remove(d1, B, p, C, mC);
  assert.deepEqual(out.external, { ok: true, replay: false, kind: K.owned, project_id: p, rid: C, membership_id: mC });
  assert.deepEqual([out.internal.event.actor, out.internal.event.subject], [B, C]);
  await unchanged(d1, () => remove(d1, B, p, C, mC), refused('membership_not_found'));
  await revokeSelf(d1, D);
  await applied(remove(d1, A, p, D, mD));
  // syn_shared: only the owner removes; a kind steward is refused. syn_open: a kind steward removes.
  const mE = await join(d1, A, s, E, K.shared);
  await unchanged(d1, () => remove(d1, F, s, E, mE, { kind: K.shared }), refused('not_permitted'));
  await restrict(d1, A, E, K.shared);
  await applied(remove(d1, A, s, E, mE, { kind: K.shared })); // restricted member
  const mG = await join(d1, S, q, G, K.open);
  await applied(remove(d1, S, q, G, mG, { kind: K.open }));
  // Nothing is deleted: every membership and offer stays, ended or accepted.
  assert.equal(count(d1, 'coord_memberships'), 5);
  assert.equal(count(d1, 'coord_memberships', 'ended_at IS NULL'), 1); // A's in p
  assert.equal(count(d1, 'coord_member_offers', "state = 'accepted'"), 5);
});

test('MB9 ownership and membership confer no authority: no role, no code issuance or restriction, no review power; roles keep their own', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  const gR = await appoint(d1, A, E, 'reviewer', K.owned);
  await join(d1, B, p, C);
  await join(d1, B, p, E); // a kind reviewer who joins stays a reviewer, and gains nothing
  const effective = () => rows(d1, "SELECT rid || ':' || role || ':' || kind AS x FROM coord_effective_roles ORDER BY x").map((r) => r.x);
  assert.ok(!effective().some((x) => x.startsWith(`${B}:`) || x.startsWith(`${C}:`)));
  assert.ok(effective().includes(`${E}:reviewer:${K.owned}`));
  assert.equal(get(d1, 'SELECT id FROM coord_roles WHERE rid = ?1 AND ended_at IS NULL', E).id, gR);
  for (const by of [B, C]) { // the owner and a member: no steward or reviewer power in the kind
    const out = await issueRoleCode(d1, await cred(by), { kind: K.owned, rid: D, role: 'reviewer', nonce: nonce() });
    assert.deepEqual(out.external, refused('not_steward'), by);
    const r = await restrictIdentity(d1, await cred(by), { kind: K.owned, rid: D, reason: 'conduct', rev: 0, nonce: nonce() });
    assert.deepEqual(r.external, refused('not_steward'), by);
  }
  await unchanged(d1, () => offer(d1, C, p, D), refused('not_permitted')); // a member offers nothing
  // The owner while suspended, restricted or revoked exercises nothing: the project can be left stranded.
  const o = await offered(d1, B, p, D);
  await restrict(d1, A, B);
  for (const run of [() => offer(d1, B, p, G), () => cancel(d1, B, p, o)]) await unchanged(d1, run, refused('identity_restricted'));
  await lift(d1, A, B);
  await suspend(d1, B);
  await unchanged(d1, () => offer(d1, B, p, G), refused('identity_suspended'));
  await reinstate(d1, B);
  await revokeSelf(d1, B);
  await unchanged(d1, () => offer(d1, B, p, G), refused('identity_revoked'));
  assert.equal(get(d1, 'SELECT owner FROM coord_projects WHERE id = ?1', p).owner, B); // never transferred
});

test('MB10 every operation takes a research credential only and checks its version, status and restriction in the kind, inside its transaction', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  const m = await join(d1, B, p, C);
  const o = await offered(d1, B, p, D);
  const ops = (tv) => [
    ['offer by the owner', B, () => offer(d1, B, p, E, { tv })],
    ['cancel by the owner', B, () => cancel(d1, B, p, o, { tv })],
    ['remove by the owner', B, () => remove(d1, B, p, C, m, { tv })],
    ['accept by the target', D, () => accept(d1, D, p, o, { tv })],
    ['leave by the member', C, () => leave(d1, C, p, m, { tv })],
  ];
  // A research credential only: no secret's principal and no look-alike, each refused before any store call.
  for (const [op, own] of [[offerMembership, { rid: E, rev: 0 }], [cancelOffer, { offer_id: o }],
    [removeMember, { rid: C, membership_id: m }], [acceptOffer, { offer_id: o }], [leaveProject, { membership_id: m }]]) {
    for (const by of [BOOTSTRAP, OPERATOR, ENROLLMENT, { rid: B, tv: 1 }, actorCheck(await cred(B), { scope: 'kind', kind: K.owned })]) {
      d1.control.calls = 0;
      await assert.rejects(op(d1, DOMAINS, by, { kind: K.owned, project_id: p, ...own, nonce: nonce() }), TypeError, op.name);
      assert.equal(d1.control.calls, 0, op.name);
    }
  }
  for (const r of [B, C, D]) states.rotate(d1, r); // fixture: each caller at version 2
  for (const [why, , run] of ops(1)) await unchanged(d1, run, refused('credential_outdated'), undefined, why);
  for (const [why, who, run] of ops(2)) {
    await restrict(d1, A, who);
    await unchanged(d1, run, refused('identity_restricted'), undefined, why);
    await lift(d1, A, who);
    await suspend(d1, who);
    await unchanged(d1, run, refused('identity_suspended'), undefined, why);
    await reinstate(d1, who);
  }
  // Restricted in another kind only: each applies. B's offer o died when B was restricted and suspended above (MB5), so B
  // cancels it and offers again.
  for (const r of [B, C, D]) await restrict(d1, A, r, K.shared);
  await applied(cancel(d1, B, p, o, { tv: 2 }));
  const o2 = (await applied(offer(d1, B, p, D, { tv: 2 }))).offer_id;
  const mD = (await applied(accept(d1, D, p, o2, { tv: 2 }))).membership_id;
  await applied(leave(d1, C, p, m, { tv: 2 }));
  await applied(remove(d1, B, p, D, mD, { tv: 2 }));
});

test('MB11 a request left unresolved never recreates or touches a replacement offer or membership, all in one second', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  // An offer built at revision 0 and never sent; meanwhile an offer, an acceptance and a leave (revision 4).
  const stale = { kind: K.owned, project_id: p, rid: C, rev: 0, nonce: nonce() };
  assert.deepEqual((await offerMembership(unsent(d1), DOMAINS, await cred(B), stale)).external, UNKNOWN);
  const m1 = await join(d1, B, p, C);
  await applied(leave(d1, C, p, m1));
  assert.equal(rev(d1, p, C), 4);
  await unchanged(d1, async () => offerMembership(d1, DOMAINS, await cred(B), { ...stale }), refused('state_changed'));
  // An acceptance of O1, unresolved; O1 cancelled and O2 issued: O2 is untouched.
  const o1 = await offered(d1, B, p, D);
  const a1 = fixed(nonce());
  assert.deepEqual((await accept(d1, D, p, o1, { binding: unsent(d1), ...a1 })).external, UNKNOWN);
  await applied(cancel(d1, B, p, o1));
  const o2 = await offered(d1, B, p, D);
  await unchanged(d1, () => accept(d1, D, p, o1, a1), INVALID);
  assert.equal(offerRow(d1, o2).state, 'outstanding');
  // A cancellation of O2, unresolved; O2 accepted, the member removed, O3 issued: O3 stays outstanding.
  const c2 = fixed(nonce());
  assert.deepEqual((await cancel(d1, B, p, o2, { binding: unsent(d1), ...c2 })).external, UNKNOWN);
  const mD = (await applied(accept(d1, D, p, o2))).membership_id;
  await applied(remove(d1, B, p, D, mD));
  const o3 = await offered(d1, B, p, D);
  await unchanged(d1, () => cancel(d1, B, p, o2, c2), refused('offer_closed'));
  assert.equal(offerRow(d1, o3).state, 'outstanding');
  // A leave of M2, unresolved; M2 removed and C rejoins as M3: M3 stays live.
  const m2 = await join(d1, B, p, C);
  const l2 = fixed(nonce());
  assert.deepEqual((await leave(d1, C, p, m2, { binding: unsent(d1), ...l2 })).external, UNKNOWN);
  await applied(remove(d1, B, p, C, m2));
  const m3 = await join(d1, B, p, C);
  await unchanged(d1, () => leave(d1, C, p, m2, l2), refused('membership_not_found'));
  assert.equal(live(d1, p, C), m3);
  // A removal of M3, unresolved; C leaves and rejoins as M4: M4 stays live.
  const r3 = fixed(nonce());
  assert.deepEqual((await remove(d1, B, p, C, m3, { binding: unsent(d1), ...r3 })).external, UNKNOWN);
  await applied(leave(d1, C, p, m3));
  const m4 = await join(d1, B, p, C);
  await unchanged(d1, () => remove(d1, B, p, C, m3, r3), refused('membership_not_found'));
  assert.equal(live(d1, p, C), m4);
  assert.equal(count(d1, 'coord_events', `at <> ${T0}`), 0); // every change in the same second
});

test('MB12 a committed request is acknowledged with its own records after later changes; it never names or touches a replacement', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  // An offer committed, its answer lost; accepted, left and offered again (O2). Sent again: O1, no new offer, no expiry.
  const first = { kind: K.owned, project_id: p, rid: C, rev: 0, nonce: nonce() };
  assert.deepEqual((await offerMembership(losing(d1), DOMAINS, await cred(B), first)).external, UNKNOWN);
  const o1 = get(d1, 'SELECT id FROM coord_member_offers').id;
  const m1 = (await applied(accept(d1, C, p, o1))).membership_id;
  await applied(leave(d1, C, p, m1));
  const o2 = await offered(d1, B, p, C);
  assert.deepEqual((await offerMembership(d1, DOMAINS, await cred(B), { ...first })).external,
    { ok: true, replay: true, kind: K.owned, project_id: p, rid: C, offer_id: o1 });
  assert.equal(offerRow(d1, o2).state, 'outstanding');
  assert.equal(count(d1, 'coord_member_offers'), 2);
  // The same nonce with any other parameter is another request (each is in the fingerprint).
  const p2 = await project(d1, B);
  for (const other of [{ rev: 4 }, { rid: D }, { project_id: p2 }]) {
    await unchanged(d1, async () => offerMembership(d1, DOMAINS, await cred(B), { ...first, ...other }), refused('request_reused'),
      undefined, JSON.stringify(other));
  }
  // An acceptance committed and lost; the member leaves and rejoins (M3). Sent again: M2, and M3 stays.
  const a = fixed(nonce());
  assert.deepEqual((await accept(d1, C, p, o2, { binding: losing(d1), ...a })).external, UNKNOWN);
  const m2 = live(d1, p, C);
  await applied(leave(d1, C, p, m2));
  const m3 = await join(d1, B, p, C);
  assert.deepEqual((await accept(d1, C, p, o2, a)).external, { ok: true, replay: true, kind: K.owned, project_id: p, offer_id: o2,
    membership_id: m2 });
  assert.equal(live(d1, p, C), m3);
  await unchanged(d1, () => accept(d1, C, p, o1, a), refused('request_reused')); // another offer
  await unchanged(d1, () => accept(d1, C, p2, o2, a), refused('request_reused')); // another project
  // A leave committed and lost; rejoined (M4). Sent again: M3, and M4 stays live.
  const l = fixed(nonce());
  assert.deepEqual((await leave(d1, C, p, m3, { binding: losing(d1), ...l })).external, UNKNOWN);
  const m4 = await join(d1, B, p, C);
  assert.deepEqual((await leave(d1, C, p, m3, l)).external, { ok: true, replay: true, kind: K.owned, project_id: p, membership_id: m3 });
  assert.equal(live(d1, p, C), m4);
  await unchanged(d1, () => leave(d1, C, p, m4, l), refused('request_reused'));
  // A removal committed and lost; rejoined (M5). Sent again: M4, and M5 stays live.
  const r = fixed(nonce());
  assert.deepEqual((await remove(d1, B, p, C, m4, { binding: losing(d1), ...r })).external, UNKNOWN);
  const m5 = await join(d1, B, p, C);
  assert.deepEqual((await remove(d1, B, p, C, m4, r)).external, { ok: true, replay: true, kind: K.owned, project_id: p, rid: C,
    membership_id: m4 });
  assert.equal(live(d1, p, C), m5);
  await unchanged(d1, () => remove(d1, B, p, C, m5, r), refused('request_reused')); // another membership
  await unchanged(d1, () => remove(d1, B, p, D, m4, r), refused('request_reused')); // another identity
  // A cancellation committed and lost; offered again (O-new). Sent again: the cancelled one, and the new one stays.
  const od = await offered(d1, B, p, D);
  const c = fixed(nonce());
  assert.deepEqual((await cancel(d1, B, p, od, { binding: losing(d1), ...c })).external, UNKNOWN);
  const on = await offered(d1, B, p, D);
  assert.deepEqual((await cancel(d1, B, p, od, c)).external, { ok: true, replay: true, kind: K.owned, project_id: p, offer_id: od });
  await unchanged(d1, () => cancel(d1, B, p, on, c), refused('request_reused')); // another offer
  assert.equal(offerRow(d1, on).state, 'outstanding');
  assert.equal(new Set([m1, m2, m3, m4, m5]).size, 5);
});

test('MB13 an acknowledgement needs current authority for an offer, cancellation or removal, and current standing for the rest', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  const q = await project(d1, S, K.open);
  const gG = await appoint(d1, S, G, 'steward', K.open);
  const gF = await appoint(d1, A, F, 'steward', K.owned);
  const o = { kind: K.open, project_id: q, rid: D, rev: 0, nonce: nonce() };
  await applied(offerMembership(d1, DOMAINS, await cred(G), o));
  const mC = await join(d1, B, p, C);
  const rm = fixed(nonce());
  await applied(remove(d1, F, p, C, mC, rm));
  const oE = await offered(d1, S, q, E, K.open);
  const cx = fixed(nonce());
  await applied(cancel(d1, G, q, oE, { kind: K.open, ...cx }));
  await applied(revokeRole(d1, await cred(S), { kind: K.open, rid: G, role: 'steward', grant_id: gG, nonce: nonce() }));
  await applied(revokeRole(d1, await cred(A), { kind: K.owned, rid: F, role: 'steward', grant_id: gF, nonce: nonce() }));
  await unchanged(d1, async () => offerMembership(d1, DOMAINS, await cred(G), { ...o }), refused('not_permitted'));
  await unchanged(d1, () => cancel(d1, G, q, oE, { kind: K.open, ...cx }), refused('not_permitted'));
  await unchanged(d1, () => remove(d1, F, p, C, mC, rm), refused('not_permitted'));
  // An acceptance or a leave is acknowledged while its caller authenticates, active and unrestricted in the kind.
  const oD = await offered(d1, B, p, D);
  const ac = fixed(nonce());
  const mD = (await applied(accept(d1, D, p, oD, ac))).membership_id;
  const lv = fixed(nonce());
  await applied(leave(d1, D, p, mD, lv));
  await suspend(d1, D);
  await unchanged(d1, () => accept(d1, D, p, oD, ac), refused('identity_suspended'));
  await reinstate(d1, D);
  await restrict(d1, A, D);
  await unchanged(d1, () => leave(d1, D, p, mD, lv), refused('identity_restricted'));
  await lift(d1, A, D);
  assert.equal((await accept(d1, D, p, oD, ac)).internal.outcome, 'replayed');
  assert.equal((await leave(d1, D, p, mD, lv)).internal.outcome, 'replayed');
  assert.equal(memberRow(d1, mD).end_event !== null, true); // a refused acknowledgement undid nothing
});

test('MB14 a failure at any statement of any operation rolls everything back; statement counts 5, 5, 7, 5 and 5', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  const ids = {};
  const steps = [
    ['offer', 5, (n) => offer(d1, B, p, C, { rev: 0, ...n }), (out) => { ids.o = out.external.offer_id; }],
    ['accept', 7, (n) => accept(d1, C, p, ids.o, n), (out) => { ids.m = out.external.membership_id; }],
    ['leave', 5, (n) => leave(d1, C, p, ids.m, n), () => {}],
    ['offer again', 5, (n) => offer(d1, B, p, D, { rev: 0, ...n }), (out) => { ids.o2 = out.external.offer_id; }],
    ['cancel', 5, (n) => cancel(d1, B, p, ids.o2, n), () => {}],
    ['rejoin', 7, async (n) => accept(d1, C, p, await offered(d1, B, p, C), n), (out) => { ids.m2 = out.external.membership_id; }],
    ['remove', 5, (n) => remove(d1, B, p, C, ids.m2, n), () => {}],
  ];
  for (const [why, statements, op, keep] of steps) {
    const n = fixed(nonce());
    if (why === 'rejoin') { // its offer is made once, outside the injected sends
      const o = await offered(d1, B, p, C);
      const send = () => accept(d1, C, p, o, n);
      await inject(d1, why, statements, send, keep);
      continue;
    }
    await inject(d1, why, statements, () => op(n), keep);
  }
  assert.equal(count(d1, 'coord_events', "action IN ('member_offer', 'member_join', 'member_leave', 'offer_cancel', "
    + "'member_remove')"), 8);
});
async function inject(d1, why, statements, send, keep) {
  for (let at = 1; at < statements; at += 1) { // the guard is statement 0
    d1.control.between = (j) => { if (j === at) throw new Error('injected'); };
    await unchanged(d1, send, UNKNOWN, undefined, `${why} at ${at}`);
  }
  let seen = 0;
  d1.control.between = (j) => { seen = Math.max(seen, j + 1); };
  const out = await send();
  d1.control.between = null;
  assert.equal(out.internal.outcome, 'applied', why);
  assert.equal(seen, statements, `${why} statement count`);
  keep(out);
  assert.equal((await send()).internal.outcome, 'replayed', why);
}

test('MB15 a missing, doubled or wrong record aborts before commit, with 0005\'s rules and, labelled, with them dropped', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  const at = (table, change) => (s) => (s.includes(table) && /^(INSERT|UPDATE)/.test(s) && !s.startsWith('INSERT INTO coord_events')
    && !s.startsWith('INSERT INTO coord_assert') ? change(s) : s);
  const cur = (s) => s.match(/coord_events AS ev WHERE ev\.key = \?\d+ AND ev\.attempt = \?\d+/)[0];
  await join(d1, B, p, D);
  const mE = await join(d1, B, p, E);
  const oC = await offered(d1, B, p, C); // accepted and cancelled by the variants below, never for real
  await offered(d1, B, p, F); // another outstanding offer, for the misdirected cancellation
  const cases = () => [
    ['offer: none', () => offer(d1, B, p, G, { binding: rewriting(d1, at('coord_member_offers', (s) => `${s} AND 0`)) })],
    ['offer: another target', () => offer(d1, B, p, G, { binding: rewriting(d1, at('coord_member_offers',
      (s) => s.replace('ev.offer_id, ev.project_id, ev.subject,', `ev.offer_id, ev.project_id, '${A}',`))) })],
    ['offer: another generation', () => offer(d1, B, p, G, { binding: rewriting(d1, at('coord_member_offers',
      (s) => s.replace('(SELECT gen FROM coord_identities WHERE rid = ev.actor)', '(SELECT gen + 1 FROM coord_identities WHERE rid = ev.actor)'))) })],
    ['offer: another revision', () => offer(d1, B, p, G, { binding: rewriting(d1, at('coord_member_offers',
      (s) => s.replace('count(*) + count(lifted_at)', 'count(*) + count(lifted_at) + 1'))) })],
    ['offer: another recipient generation', () => offer(d1, B, p, G, { binding: rewriting(d1, at('coord_member_offers',
      (s) => s.replace('(SELECT gen FROM coord_identities WHERE rid = ev.subject)', '(SELECT gen + 1 FROM coord_identities WHERE rid = ev.subject)'))) })],
    ['offer: another recipient revision', () => offer(d1, B, p, G, { binding: rewriting(d1, at('coord_member_offers',
      (s) => s.replace('WHERE rid = ev.subject AND kind = ev.kind)', 'WHERE rid = ev.subject AND kind = ev.kind) + 1'))) })],
    ['offer: a shorter lifetime', () => offer(d1, B, p, G, { binding: rewriting(d1, at('coord_member_offers',
      (s) => s.replace(/ev\.at \+ (\?\d+), ev\.id/, 'ev.at + $1 - 1, ev.id'))) })],
    ['offer: two', () => offer(d1, B, p, G, { binding: rewriting(d1, at('coord_member_offers', (s) => `${s} UNION ALL SELECT `
      + `'${newId('i')}', ev.project_id, '${E}', ev.actor, ev.grant_id, 0, 0, 0, 0, ev.at, ev.at + 60, ev.id, 'outstanding' `
      + `FROM ${cur(s)}`)) })],
    ['accept: no membership', () => accept(d1, C, p, oC, { binding: rewriting(d1, at('coord_memberships',
      (s) => `${s} AND 0`)) })],
    ['accept: the offer left open', () => accept(d1, C, p, oC, { binding: rewriting(d1,
      at('UPDATE coord_member_offers', (s) => `${s} AND 0`)) })],
    ['accept: the offer cancelled, not accepted', () => accept(d1, C, p, oC, { binding: rewriting(d1,
      at('UPDATE coord_member_offers', (s) => s.replace("SET state = 'accepted'", "SET state = 'cancelled'"))) })],
    ['accept: another member', () => accept(d1, C, p, oC, { binding: rewriting(d1, at('coord_memberships',
      (s) => s.replace('ev.membership_id, ev.project_id, ev.subject,', `ev.membership_id, ev.project_id, '${G}',`))) })],
    ['leave: no end', () => leave(d1, D, p, live(d1, p, D), { binding: rewriting(d1, at('UPDATE coord_memberships',
      (s) => `${s} AND 0`)) })],
    ['leave: every live membership', () => leave(d1, D, p, live(d1, p, D), { binding: rewriting(d1, at('UPDATE coord_memberships',
      (s) => s.replace('coord_memberships.id = ev.membership_id AND ', ''))) })],
    ['leave: at another time', () => leave(d1, D, p, live(d1, p, D), { binding: rewriting(d1, at('UPDATE coord_memberships',
      (s) => s.replace('SET ended_at = ev.at,', 'SET ended_at = ev.at + 1,'))) })],
    ['remove: at another time', () => remove(d1, B, p, E, mE, { binding: rewriting(d1, at('UPDATE coord_memberships',
      (s) => s.replace('SET ended_at = ev.at,', 'SET ended_at = ev.at + 1,'))) })],
    ['cancel: another offer', () => cancel(d1, B, p, oC, { binding: rewriting(d1,
      at('UPDATE coord_member_offers', (s) => s.replace('coord_member_offers.id = ev.offer_id', 'coord_member_offers.id <> ev.offer_id'))) })],
  ];
  for (const [why, run] of cases()) await unchanged(d1, run, UNKNOWN, undefined, why);
  d1.raw.exec('DROP TRIGGER coord_member_offers_insert_matches; DROP TRIGGER coord_member_offers_close_matches; '
    + 'DROP TRIGGER coord_memberships_insert_matches; DROP TRIGGER coord_memberships_end_matches');
  for (const [why, run] of cases()) await unchanged(d1, run, UNKNOWN, undefined, `runner: ${why}`);
  assert.equal(count(d1, 'coord_memberships', 'ended_at IS NULL'), 2);
});
// Raw SQL standing in for a defective statement: an event with a fresh id, key and attempt at the service clock.
function event(d1, fields) {
  const e = { id: newId('e'), key: randomBytes(32).toString('hex'), fingerprint: randomBytes(32).toString('hex'), attempt: randomUUID(),
    at: get(d1, 'SELECT unixepoch() AS t').t, ...fields };
  insertRow(d1, 'coord_events', e);
  return e;
}
function insertRow(d1, table, row, verb = 'INSERT') {
  const names = Object.keys(row);
  d1.raw.prepare(`${verb} INTO ${table} (${names.join(', ')}) VALUES (${names.map((_, i) => `?${i + 1}`).join(', ')})`)
    .run(...Object.values(row));
}
// A raw change that must apply, undone at once: the positive control for a rule test built from the same row.
function probe(d1, change) {
  d1.raw.exec('SAVEPOINT probe');
  try { change(); } finally { d1.raw.exec('ROLLBACK TO probe; RELEASE probe'); }
}
const offerFrom = (e, over = {}) => ({ id: e.offer_id, project_id: e.project_id, rid: e.subject, issuer: e.actor, issuer_grant: e.grant_id ?? null,
  issuer_gen: 0, issuer_rev: 0, rid_gen: 0, rid_rev: 0, issued_at: e.at, expires_at: e.at + TTL, issue_event: e.id, state: 'outstanding',
  ...over });

test('MB16 the offer and membership rules refuse what the guards would, in every insertion form; records never change or vanish', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  const o = await offered(d1, B, p, C);
  const m = await join(d1, B, p, D);
  const offerEvent = (over = {}) => event(d1, { actor: B, action: 'member_offer', kind: K.owned, subject: E, project_id: p,
    offer_id: newId('i'), ...over });
  // A new offer must match its event, its target's standing and its issuer's.
  for (const [why, ev, over, re] of [
    ['to the owner', () => offerEvent({ actor: A, subject: B, grant_id: d1.grants.owned }), {}, /issuer/],
    ['the owner as issuer with a grant', () => offerEvent({ grant_id: d1.grants.owned }), {}, /issuer/],
    ['a steward without a grant', () => offerEvent({ actor: A }), {}, /issuer/],
    ['a grant of another kind', () => offerEvent({ actor: A, grant_id: d1.grants.shared }), {}, /issuer/],
    ['another generation', () => offerEvent(), { issuer_gen: 1 }, /issuer/],
    ['another revision', () => offerEvent(), { issuer_rev: 1 }, /issuer/],
    ['the target at another generation', () => offerEvent(), { rid_gen: 1 }, /issuer/],
    ['the target at another revision', () => offerEvent(), { rid_rev: 1 }, /issuer/],
    ['an unknown target', () => offerEvent({ subject: `r_${'9'.repeat(32)}` }), {}, /issuer|FOREIGN KEY/],
    ['to a live member', () => offerEvent({ subject: D }), {}, /issuer/],
    ['longer than 72 hours', () => offerEvent(), { expires_at: T0 + TTL + 1 }, /CHECK/],
    ['to its issuer', () => ({ ...offerEvent(), subject: B }), {}, /CHECK|issuer/],
    ['closed at birth', () => offerEvent(), { state: 'cancelled' }, /CHECK|issuer/]]) {
    assert.throws(() => insertRow(d1, 'coord_member_offers', offerFrom(ev(), over)), re, why);
  }
  // The target restricted in the kind at its current revision, or suspended at its current generation: only its
  // standing refuses the offer.
  await restrict(d1, A, E);
  assert.throws(() => insertRow(d1, 'coord_member_offers', offerFrom(offerEvent(), { rid_rev: 1 })), /issuer/, 'a restricted target');
  await lift(d1, A, E);
  await suspend(d1, E);
  assert.throws(() => insertRow(d1, 'coord_member_offers', offerFrom(offerEvent(), { rid_gen: 1, rid_rev: 2 })), /issuer/,
    'a suspended target');
  await reinstate(d1, E);
  // E at its current numbers from here on. The same row, standing restored, is accepted (then undone): each refusal above
  // was the target's standing alone.
  const eNow = { rid_gen: ident(d1, E).gen, rid_rev: revision(d1, E, K.owned) };
  assert.deepEqual(eNow, { rid_gen: 2, rid_rev: 2 });
  probe(d1, () => insertRow(d1, 'coord_member_offers', offerFrom(offerEvent(), eNow)));
  // The owner itself, suspended at its current generation, or restricted at its current revision: only its standing
  // refuses the offer (the target at its current numbers).
  await restrict(d1, A, B);
  assert.throws(() => insertRow(d1, 'coord_member_offers', offerFrom(offerEvent(), { issuer_rev: 1, ...eNow })), /issuer/,
    'a restricted issuer');
  await lift(d1, A, B);
  await suspend(d1, B);
  assert.throws(() => insertRow(d1, 'coord_member_offers', offerFrom(offerEvent(), { issuer_gen: 1, issuer_rev: 2, ...eNow })),
    /issuer/, 'a suspended issuer');
  await reinstate(d1, B); // generation 2 from here on
  probe(d1, () => insertRow(d1, 'coord_member_offers', offerFrom(offerEvent(), { issuer_gen: 2, issuer_rev: 2, ...eNow })));
  // A second outstanding offer, a taken id or event: refused in every form, OR IGNORE included.
  const dup = offerEvent({ subject: C });
  for (const verb of ['INSERT', 'INSERT OR REPLACE', 'INSERT OR IGNORE', 'REPLACE']) {
    assert.throws(() => insertRow(d1, 'coord_member_offers', offerFrom(dup, { issuer_gen: 2, issuer_rev: 2 }), verb), /already outstanding/,
      verb);
  }
  // Every other column is fixed: a valid cancellation that also changes one is refused (the closing rule, which SQLite fires
  // first, already refuses one that moves the project or the target).
  const oG = await offered(d1, B, p, G);
  const cancelG = event(d1, { actor: B, action: 'offer_cancel', kind: K.owned, subject: G, project_id: p, offer_id: oG });
  for (const [col, value] of [['project_id', newId('p')], ['rid', E], ['issuer', A], ['issuer_grant', d1.grants.owned],
    ['issuer_gen', 1], ['issuer_rev', 1], ['rid_gen', 1], ['rid_rev', 1], ['issued_at', T0 + 1], ['expires_at', T0 + 1],
    ['issue_event', newId('e')]]) {
    assert.throws(() => d1.raw.prepare(`UPDATE coord_member_offers SET state = 'cancelled', closed_at = ?1, close_event = ?2, ${col} = ?3 `
      + 'WHERE id = ?4').run(cancelG.at, cancelG.id, value, oG), /only the state|matches its closing event/, col);
  }
  d1.raw.prepare("UPDATE coord_member_offers SET state = 'cancelled', closed_at = ?1, close_event = ?2 WHERE id = ?3")
    .run(cancelG.at, cancelG.id, oG); // the same cancellation alone applies
  // Closing: only by its own acceptance (with its membership) or cancellation event, once.
  const wrongClose = event(d1, { actor: B, action: 'offer_cancel', kind: K.owned, subject: C, project_id: p, offer_id: o });
  assert.throws(() => d1.raw.prepare("UPDATE coord_member_offers SET state = 'accepted', closed_at = ?1, close_event = ?2 WHERE id = ?3")
    .run(wrongClose.at, wrongClose.id, o), /matches its closing event/);
  const join2 = event(d1, { actor: C, action: 'member_join', kind: K.owned, subject: C, project_id: p, offer_id: o, membership_id: newId('m') });
  assert.throws(() => d1.raw.prepare("UPDATE coord_member_offers SET state = 'accepted', closed_at = ?1, close_event = ?2 WHERE id = ?3")
    .run(join2.at, join2.id, o), /matches its closing event/, 'accepted with no membership');
  assert.throws(() => d1.raw.prepare("UPDATE coord_member_offers SET state = 'cancelled', closed_at = ?1, close_event = ?2 WHERE id = ?3")
    .run(join2.at, join2.id, o), /matches its closing event/, 'cancelled by an acceptance');
  const accepted = get(d1, "SELECT id, rid, close_event FROM coord_member_offers WHERE state = 'accepted'");
  const late = event(d1, { actor: B, action: 'offer_cancel', kind: K.owned, subject: accepted.rid, project_id: p, offer_id: accepted.id });
  assert.throws(() => d1.raw.prepare("UPDATE coord_member_offers SET state = 'cancelled', closed_at = ?1, close_event = ?2 WHERE id = ?3")
    .run(late.at, late.id, accepted.id), /once/);
  assert.throws(() => d1.raw.prepare('DELETE FROM coord_member_offers WHERE id = ?1').run(o), /never deleted/);
  // A membership: from its own outstanding, unexpired offer, by its own member; one live per identity and project.
  // B was restricted and suspended above, so o and D's accepted offer now have an issuer whose numbers moved, which
  // 0006's issuer rule (008E.1b) refuses first. Each row below is built from offers B issued at its current numbers, so
  // that 0005's membership rule alone refuses it: o is cancelled and C gets a fresh offer, and S accepts one.
  await applied(cancel(d1, B, p, o));
  const oC = await offered(d1, B, p, C);
  const acceptedNow = { id: await offered(d1, B, p, S) };
  await applied(accept(d1, S, p, acceptedNow.id));
  const memberFrom = (e, over = {}) => ({ id: e.membership_id, project_id: e.project_id, rid: e.subject, offer_id: e.offer_id,
    joined_at: e.at, join_event: e.id, ...over });
  const joinEvent = (over = {}) => event(d1, { actor: C, action: 'member_join', kind: K.owned, subject: C, project_id: p, offer_id: oC,
    membership_id: newId('m'), ...over });
  const oE = await offered(d1, B, p, E);
  await applied(cancel(d1, B, p, oE));
  for (const [why, ev, over] of [
    ['from another identity\'s offer', () => joinEvent({ actor: G, subject: G }), {}],
    ['from its own cancelled offer', () => joinEvent({ actor: E, subject: E, offer_id: oE }), {}],
    ['another time', () => joinEvent(), { joined_at: T0 + 1 }],
    ['ended at birth', () => joinEvent(), { ended_at: T0, end_event: newId('e') }]]) {
    assert.throws(() => insertRow(d1, 'coord_memberships', memberFrom(ev(), over)), /matches its acceptance|FOREIGN KEY|CHECK/, why);
  }
  // From another identity's accepted offer: S's membership already holds that offer id, so the taken-key rule refuses it as
  // well, and which of the two SQLite fires first is not relied on. With the taken-key rule dropped (labelled), the
  // membership rule alone refuses it.
  const fromAccepted = () => insertRow(d1, 'coord_memberships', memberFrom(joinEvent({ offer_id: acceptedNow.id })));
  assert.throws(fromAccepted, /matches its acceptance|already used/, 'from another\'s accepted offer');
  d1.raw.exec('SAVEPOINT labelled; DROP TRIGGER coord_memberships_insert_fresh');
  assert.throws(fromAccepted, /matches its acceptance/, 'from another\'s accepted offer, the taken-key rule dropped');
  d1.raw.exec('ROLLBACK TO labelled; RELEASE labelled');
  d1.control.now = T0 + TTL;
  assert.throws(() => insertRow(d1, 'coord_memberships', memberFrom(joinEvent())), /matches its acceptance/, 'from an expired offer');
  d1.control.now = T0;
  // From an otherwise valid offer whose recipient has since been suspended and reinstated, or restricted in the kind and
  // lifted: its generation or revision is no longer the offer's.
  const oF = await offered(d1, B, p, F);
  const oG2 = await offered(d1, B, p, G);
  const joins = [['a recipient suspended and reinstated', F, oF], ['a recipient restricted and lifted', G, oG2]];
  const joinRaw = (r, offerId) => insertRow(d1, 'coord_memberships', memberFrom(joinEvent({ actor: r, subject: r, offer_id: offerId })));
  for (const [, r, offerId] of joins) probe(d1, () => joinRaw(r, offerId)); // valid before the change (then undone)
  await suspend(d1, F);
  await reinstate(d1, F);
  await restrict(d1, A, G);
  await lift(d1, A, G);
  for (const [why, r, offerId] of joins) assert.throws(() => joinRaw(r, offerId), /matches its acceptance/, why);
  // A taken offer, or a second live membership: refused in every form, OR IGNORE included. SQLite fires the later-created
  // matching rule first, so each duplicate otherwise matches its event: C's membership from oC, raw, leaves oC outstanding.
  insertRow(d1, 'coord_memberships', memberFrom(joinEvent()));
  for (const verb of ['INSERT', 'INSERT OR REPLACE', 'INSERT OR IGNORE', 'REPLACE']) {
    assert.throws(() => insertRow(d1, 'coord_memberships', memberFrom(joinEvent()), verb), /already a member|already used/, verb);
  }
  // Ending: by a removal by another identity naming this member, or a leave by the member itself, once; every other column
  // stays (checked with an otherwise valid removal, as for offers).
  const removal = event(d1, { actor: B, action: 'member_remove', kind: K.owned, subject: D, project_id: p, membership_id: m });
  for (const [col, value] of [['project_id', newId('p')], ['rid', E], ['offer_id', o], ['joined_at', T0 + 1], ['join_event', newId('e')]]) {
    assert.throws(() => d1.raw.prepare(`UPDATE coord_memberships SET ended_at = ?1, end_event = ?2, ${col} = ?3 WHERE id = ?4`)
      .run(removal.at, removal.id, value, m), /only the ending|matches its ending event/, col);
  }
  for (const [why, ev] of [
    ['another member named', event(d1, { actor: E, action: 'member_remove', kind: K.owned, subject: G, project_id: p, membership_id: m })],
    ['another project named', event(d1, { actor: B, action: 'member_remove', kind: K.owned, subject: D, project_id: newId('p'),
      membership_id: m })],
    ['a leave by another', event(d1, { actor: E, action: 'member_leave', kind: K.owned, subject: E, project_id: p, membership_id: m })]]) {
    assert.throws(() => d1.raw.prepare('UPDATE coord_memberships SET ended_at = ?1, end_event = ?2 WHERE id = ?3').run(ev.at, ev.id, m),
      /matches its ending event/, why);
  }
  d1.raw.prepare('UPDATE coord_memberships SET ended_at = ?1, end_event = ?2 WHERE id = ?3').run(removal.at, removal.id, m);
  const leaveBy = removal;
  assert.throws(() => d1.raw.prepare('UPDATE coord_memberships SET ended_at = ?1, end_event = ?2 WHERE id = ?3')
    .run(leaveBy.at, leaveBy.id, m), /once/);
  assert.throws(() => d1.raw.prepare('DELETE FROM coord_memberships WHERE id = ?1').run(m), /never deleted/);
  // Labelled: 0005's event-shape rule dropped, so an event can name a member other than its actor as leaving, or its own
  // actor as removed; the membership's ending rule alone still refuses both.
  d1.raw.exec('DROP TRIGGER coord_events_project_shape');
  const mE = (await applied(accept(d1, E, p, await offered(d1, B, p, E)))).membership_id;
  for (const [why, ev] of [
    ['a leave by another', event(d1, { actor: G, action: 'member_leave', kind: K.owned, subject: E, project_id: p, membership_id: mE })],
    ['a removal by the member', event(d1, { actor: E, action: 'member_remove', kind: K.owned, subject: E, project_id: p,
      membership_id: mE })]]) {
    assert.throws(() => d1.raw.prepare('UPDATE coord_memberships SET ended_at = ?1, end_event = ?2 WHERE id = ?3').run(ev.at, ev.id, mE),
      /matches its ending event/, why);
  }
});

test('MB17 each operation accepts exactly its fields; a field missing or extra, or another form, is refused whole before any store call', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  const b = await cred(B);
  const extras = { scope: 'identity', actor_rid: C, owner: B, subject: C, gen: 0, tv: 1, role: 'steward', domain: K.open };
  const cases = [
    ['offer', offerMembership, { kind: K.owned, project_id: p, rid: C, rev: 0, nonce: nonce() }, { offer_id: ZERO('i') }],
    ['cancel', cancelOffer, { kind: K.owned, project_id: p, offer_id: ZERO('i'), nonce: nonce() }, { rid: C, rev: 0 }],
    ['accept', acceptOffer, { kind: K.owned, project_id: p, offer_id: ZERO('i'), nonce: nonce() }, { rid: C, membership_id: ZERO('m') }],
    ['leave', leaveProject, { kind: K.owned, project_id: p, membership_id: ZERO('m'), nonce: nonce() }, { rid: B }],
    ['remove', removeMember, { kind: K.owned, project_id: p, rid: C, membership_id: ZERO('m'), nonce: nonce() }, { rev: 0 }],
  ];
  for (const [name, op, valid, own] of cases) {
    const { forms, reads } = otherForms(valid, { ...extras, ...own });
    for (const [why, input] of forms) await refusedWhole(d1, () => op(d1, DOMAINS, b, input), `${name}: ${why}`);
    assert.equal(reads.n, 0, name);
    // Each field malformed in turn.
    for (const [k, bad] of [['kind', 'Syn'], ['project_id', 'p_x'], ['rid', 'r_x'], ['rev', -1], ['rev', 1.5], ['rev', 2 ** 53],
      ['rev', '0'], ['offer_id', ZERO('m')], ['membership_id', ZERO('i')], ['nonce', 'x']]) {
      if (k in valid) await refusedWhole(d1, () => op(d1, DOMAINS, b, { ...valid, [k]: bad }), `${name}: ${k} ${bad}`);
    }
  }
  // The valid offer, as a JSON body parses, applies: no refused request left anything behind.
  assert.equal((await offerMembership(d1, DOMAINS, b, JSON.parse(JSON.stringify(cases[0][2])))).internal.outcome, 'applied');
  assert.equal(count(d1, 'coord_member_offers'), 1);
});

test('MB18 coord-membership.js: its imports, credential only, its five actions, no logging, network, clocks, conflict clauses or email', () => {
  const dir = new URL('../public/_worker.js/', import.meta.url);
  const text = readFileSync(new URL('coord-membership.js', dir), 'utf8');
  assert.deepEqual([...text.matchAll(/from\s+['"]\.\/([\w.-]+)['"]/g)].map((x) => x[1]).sort(), ['config.js', 'coord-authority.js',
    'coord-codes.js', 'coord-domains.js', 'coord-fields.js', 'coord-ids.js', 'coord-op.js', 'research-auth.js']);
  assert.doesNotMatch(text, /console\.|\bfetch\(|RELAY_KV|headers\.get|\bbearer\(|Date\.now|RESEARCH_TOKEN_SECRET|plsr1|COORD_\w+_SECRET|canon/);
  assert.doesNotMatch(text, /\bOR\s+(IGNORE|REPLACE)\b|ON\s+CONFLICT|\bREPLACE\s+INTO/i);
  assert.doesNotMatch(text, /unixepoch\(|\b(datetime|julianday|strftime|date|time)\(|CURRENT_(TIME|DATE|TIMESTAMP)/i);
  const code = text.split('\n').filter((l) => !l.trimStart().startsWith('//')).join('\n'); // comments aside
  assert.doesNotMatch(code, /\bBOOTSTRAP\b|\bENROLLMENT\b|\bOPERATOR\b|mailto|email|drive|googleapis|INSERT INTO coord_roles/i);
  assert.deepEqual([...text.matchAll(/action: '(\w+)'/g)].map((x) => x[1]).sort(), ['member_join', 'member_leave', 'member_offer',
    'member_remove', 'offer_cancel']);
  assert.equal([...text.matchAll(/by: actorCheck\(cred, \{ scope: 'kind', kind \}\)/g)].length, 5);
  assert.ok(text.split('\n').length <= 300);
});

test('MB19 answers carry ids only: no issuer standing, grant, nonce, key or event id; offer_invalid reveals nothing about why', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  const n = nonce();
  const out = await offerMembership(d1, DOMAINS, await cred(B), { kind: K.owned, project_id: p, rid: C, rev: 0, nonce: n });
  const ev = get(d1, 'SELECT * FROM coord_events WHERE offer_id = ?1', out.external.offer_id);
  const text = JSON.stringify(out.external);
  for (const secret of [n, ev.key, ev.fingerprint, ev.attempt, ev.id, 'issuer', 'grant', 'gen', 'plsr1']) {
    assert.ok(!text.includes(secret), secret);
  }
  assert.ok(!d1.dump().includes(n));
  // The same answer, and nothing more, for an offer that is someone else's, expired, cancelled, whose issuer was
  // suspended, or whose recipient was restricted since: the invitee cannot tell the issuer's standing or which change
  // ended the offer from it.
  const answers = [];
  answers.push((await accept(d1, D, p, out.external.offer_id)).external);
  const o2 = await offered(d1, B, p, E);
  await applied(cancel(d1, B, p, o2));
  answers.push((await accept(d1, E, p, o2)).external);
  const o3 = await offered(d1, B, p, G);
  await suspend(d1, B);
  answers.push((await accept(d1, G, p, o3)).external);
  await reinstate(d1, B);
  answers.push((await accept(d1, G, p, o3)).external);
  const o4 = await offered(d1, B, p, F);
  await restrict(d1, A, F);
  await lift(d1, A, F);
  answers.push((await accept(d1, F, p, o4)).external);
  d1.control.now = T0 + TTL;
  answers.push((await accept(d1, C, p, out.external.offer_id)).external);
  for (const a of answers) assert.deepEqual(a, INVALID);
});

test('MB20 an offer dies for good when its recipient is suspended, restricted in the kind or revoked, even once undone, in one second', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  // Suspended, then reinstated (generation +2): refused while suspended, as any change of its is; offer_invalid once
  // active again. Each refusal leaves the whole database as it was (unchanged() compares every table).
  const o1 = await offered(d1, B, p, C);
  await suspend(d1, C);
  await unchanged(d1, () => accept(d1, C, p, o1), refused('identity_suspended'));
  await reinstate(d1, C);
  await unchanged(d1, () => accept(d1, C, p, o1), INVALID);
  // Restricted in the kind, then lifted (restriction revision +2): likewise.
  const o2 = await offered(d1, B, p, D);
  await restrict(d1, A, D);
  await unchanged(d1, () => accept(d1, D, p, o2), refused('identity_restricted'));
  await lift(d1, A, D);
  await unchanged(d1, () => accept(d1, D, p, o2), INVALID);
  // Permanently revoked: it never acts again, and nobody offers to it.
  const o3 = await offered(d1, B, p, E);
  await revokeSelf(d1, E);
  await unchanged(d1, () => accept(d1, E, p, o3), refused('identity_revoked'));
  await unchanged(d1, () => offer(d1, B, p, E), refused('target_ineligible'));
  // Each stays outstanding as issued, with the recipient's generation and revision at issuance.
  for (const [r, o] of [[C, o1], [D, o2], [E, o3]]) {
    const row = offerRow(d1, o);
    assert.deepEqual([row.state, row.rid_gen, row.rid_rev, row.closed_at], ['outstanding', 0, 0, null], r);
  }
  assert.deepEqual([ident(d1, C).gen, revision(d1, D, K.owned), ident(d1, E).gen], [2, 2, 1]);
  // A rotation keeps the generation: the old credential is outdated, the new current one accepts.
  const o4 = await offered(d1, B, p, F);
  const tv = await rotateOwn(d1, F);
  assert.deepEqual(ident(d1, F), { tv: 2, gen: 0, status: 'active' });
  await unchanged(d1, () => accept(d1, F, p, o4), refused('credential_outdated'));
  const mF = (await applied(accept(d1, F, p, o4, { tv }))).membership_id;
  assert.equal(memberRow(d1, mF).offer_id, o4);
  // A restriction in another kind, lifted or live, does not touch it.
  const o5 = await offered(d1, B, p, G);
  await restrict(d1, A, G, K.shared);
  await lift(d1, A, G, K.shared);
  await restrict(d1, S, G, K.open);
  await applied(accept(d1, G, p, o5));
  // All of it in one second: generations and revisions are counts, never times.
  assert.equal(count(d1, 'coord_events', `at <> ${T0}`), 0);
  assert.equal(count(d1, 'coord_memberships'), 2);
});

test('MB21 an invalidated offer is kept and blocks another until cancelled; a fresh offer is accepted, and the old one never touches it', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  const old = await offered(d1, B, p, C);
  const issued = offerRow(d1, old);
  const stale = fixed(nonce()); // an acceptance built while the offer stood, never sent
  assert.deepEqual((await accept(d1, C, p, old, { binding: unsent(d1), ...stale })).external, UNKNOWN);
  await suspend(d1, C);
  await reinstate(d1, C);
  // Invalid, and nothing cancels it silently: it stays as issued and blocks another offer to C until it is cancelled.
  await unchanged(d1, () => accept(d1, C, p, old), INVALID);
  await unchanged(d1, () => offer(d1, B, p, C), refused('offer_outstanding'));
  assert.deepEqual(offerRow(d1, old), issued);
  // Cancelled by an identity the domain lets offer; the recipient has no decline in 008E.1a.
  await unchanged(d1, () => cancel(d1, C, p, old), refused('not_permitted'));
  await applied(cancel(d1, B, p, old));
  // The fresh offer records the recipient's generation now and is accepted, in the same second.
  const fresh = await offered(d1, B, p, C);
  assert.deepEqual([offerRow(d1, fresh).rid_gen, offerRow(d1, old).rid_gen], [2, 0]);
  const m = (await applied(accept(d1, C, p, fresh))).membership_id;
  assert.equal(memberRow(d1, m).offer_id, fresh);
  // The old offer, in a new request or in the stale one sent now: refused, changing nothing; the replacement stays.
  await unchanged(d1, () => accept(d1, C, p, old), INVALID);
  await unchanged(d1, () => accept(d1, C, p, old, stale), INVALID);
  assert.deepEqual([offerRow(d1, old).state, offerRow(d1, fresh).state, live(d1, p, C)], ['cancelled', 'accepted', m]);
  // A later suspension ends no membership: this one came from an offer accepted while it stood.
  await suspend(d1, C);
  await reinstate(d1, C);
  assert.equal(live(d1, p, C), m);
  assert.equal(count(d1, 'coord_events', `at <> ${T0}`), 0);
});

test('MB22 a recipient\'s lifecycle change after authentication and before the acceptance transaction is decided inside it', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  // The competitor commits after the caller was authenticated and the request built; a refusal then leaves the whole
  // database as the competitor left it.
  const between = async (o, change, expected, why, tv = 1) => {
    let after = null;
    const out = await accept(d1, C, p, o, { tv, binding: late(d1, async () => { await change(); after = d1.dump(); }) });
    assert.deepEqual(out.external, expected, why);
    assert.equal(d1.dump(), after, why);
    assert.equal(offerRow(d1, o).state, 'outstanding', why);
  };
  const o1 = await offered(d1, B, p, C);
  await between(o1, async () => { await suspend(d1, C); await reinstate(d1, C); }, INVALID, 'suspended and reinstated');
  await applied(cancel(d1, B, p, o1));
  const o2 = await offered(d1, B, p, C);
  await between(o2, async () => { await restrict(d1, A, C); await lift(d1, A, C); }, INVALID, 'restricted and lifted');
  await applied(cancel(d1, B, p, o2));
  const o3 = await offered(d1, B, p, C);
  await between(o3, () => suspend(d1, C), refused('identity_suspended'), 'suspended');
  await reinstate(d1, C);
  await unchanged(d1, () => accept(d1, C, p, o3), INVALID);
  await applied(cancel(d1, B, p, o3));
  const o4 = await offered(d1, B, p, C);
  await between(o4, () => restrict(d1, A, C), refused('identity_restricted'), 'restricted');
  await lift(d1, A, C);
  await unchanged(d1, () => accept(d1, C, p, o4), INVALID);
  await applied(cancel(d1, B, p, o4));
  // A rotation in between outdates the credential presented, not the offer; a restriction in another kind touches nothing.
  const o5 = await offered(d1, B, p, C);
  await between(o5, () => rotateOwn(d1, C), refused('credential_outdated'), 'rotated');
  const out = await accept(d1, C, p, o5, { tv: 2, binding: late(d1, () => restrict(d1, A, C, K.shared)) });
  assert.equal(out.internal.outcome, 'applied');
  assert.equal(live(d1, p, C), out.external.membership_id);
});

test('MB23 a committed acceptance replayed after the recipient\'s later lifecycle changes: acknowledged under current standing only', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  const o = await offered(d1, B, p, C);
  const a = fixed(nonce());
  assert.deepEqual((await accept(d1, C, p, o, { binding: losing(d1), ...a })).external, UNKNOWN);
  const m = live(d1, p, C);
  const acked = { ok: true, replay: true, kind: K.owned, project_id: p, offer_id: o, membership_id: m };
  // Acknowledged from the original records alone: the whole database stays as it was.
  const ack = async (tv, why) => {
    const before = d1.dump();
    assert.deepEqual((await accept(d1, C, p, o, { tv, ...a })).external, acked, why);
    assert.equal(d1.dump(), before, why);
  };
  await ack(1, 'at once');
  // Suspended: refused exactly as a fresh request is, so the refusal says nothing of the original's outcome. Once
  // reinstated it is acknowledged again although the generation moved: the acceptance consumed the offer, and a
  // generation is not a replay check. The membership stayed live throughout.
  await suspend(d1, C);
  await unchanged(d1, () => accept(d1, C, p, o, a), refused('identity_suspended'));
  await unchanged(d1, () => accept(d1, C, p, o), refused('identity_suspended'));
  await reinstate(d1, C);
  await ack(1, 'reinstated');
  await restrict(d1, A, C);
  await unchanged(d1, () => accept(d1, C, p, o, a), refused('identity_restricted'));
  await lift(d1, A, C);
  await ack(1, 'lifted');
  // Rotated: the old credential is outdated; the current one of the same identity is acknowledged.
  const tv = await rotateOwn(d1, C);
  await unchanged(d1, () => accept(d1, C, p, o, a), refused('credential_outdated'));
  await ack(tv, 'rotated');
  // After leaving: it still names the original membership, now ended, and creates none.
  await applied(leave(d1, C, p, m, { tv }));
  await ack(tv, 'after leaving');
  assert.equal(live(d1, p, C), null);
  // Another identity sending the same request is not acknowledged: the caller is in the fingerprint.
  await unchanged(d1, () => accept(d1, D, p, o, a), refused('request_reused'));
  // Permanently revoked: never acknowledged again.
  await revokeSelf(d1, C, tv);
  await unchanged(d1, () => accept(d1, C, p, o, { tv, ...a }), refused('identity_revoked'));
  assert.equal(count(d1, 'coord_memberships'), 1);
});

test('MB24 a drawn offer or membership id already taken is refused as id_collision before anything is written, never left to a rule', async () => {
  const d1 = await world();
  const p = await project(d1, B);
  const p2 = await project(d1, B);
  // The first draw of an offer is its id; of an acceptance, its membership's id.
  const o = (await withDraw(1, () => applied(offer(d1, B, p, C)))).offer_id;
  assert.equal(o, `i_${'07'.repeat(16)}`);
  await unchanged(d1, () => withDraw(1, () => offer(d1, B, p, D)), refused('id_collision'));
  await unchanged(d1, () => withDraw(1, () => offer(d1, B, p2, C)), refused('id_collision'));
  const m = (await withDraw(1, () => applied(accept(d1, C, p, o)))).membership_id;
  assert.equal(m, `m_${'07'.repeat(16)}`);
  const oD = await offered(d1, B, p, D);
  await unchanged(d1, () => withDraw(1, () => accept(d1, D, p, oD)), refused('id_collision'));
  await applied(leave(d1, C, p, m)); // an ended membership keeps its id
  const oC = await offered(d1, B, p2, C);
  await unchanged(d1, () => withDraw(1, () => accept(d1, C, p2, oC)), refused('id_collision'));
  // With a fresh draw each applies.
  await applied(accept(d1, D, p, oD));
  await applied(accept(d1, C, p2, oC));
  assert.equal(count(d1, 'coord_memberships'), 3);
});
