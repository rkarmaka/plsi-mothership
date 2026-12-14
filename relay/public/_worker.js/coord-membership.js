// Project membership (contracts/COORD.md §4.6, §10.1; 008E.1a; D-E2, D-E4). No route uses it yet. Internal records
// only: nothing here sends an email, grants Drive access or confers a role.
// - An identity the kind's domain allows (coord-domains.js: the project's owner and/or the kind's effective stewards)
//   offers membership to one existing identity (offerMembership). There is no bearer code: only that identity can
//   accept, with its own current credential, naming the offer's id (acceptOffer). One change writes the membership,
//   then closes the offer: the order migration 0005's rules require. An offer never becomes a membership otherwise.
// - An identity the domain allows to offer cancels an outstanding offer, expired or not (cancelOffer). An expired
//   offer stays outstanding and blocks another offer to the same identity until it is cancelled.
// - A member leaves (leaveProject); an identity the domain allows removes another member (removeMember), whatever
//   the member's status. Either ends exactly one membership, which stays recorded with its history; nothing a member
//   did (an event, and later a contribution, authorship or credit) is touched. Rejoining is a new offer and a new
//   membership with a new id.
// - The owner is not a member: it is never offered membership, so it never leaves and is never removed
//   (target_owner). A membership confers no review or steward authority, and a role confers no membership (§4.6).
// Expected state and exact targeting (§10.1). An offer names the membership revision of (project, identity) it was
// built against (`rev`: every offer, offer closing, membership and membership end of that identity in the project; it
// only rises and is not a time). Cancellation and acceptance name the exact offer, leaving and removal the exact
// membership, by immutable id. Each is in the fingerprint and compared inside the transaction, so a request left
// unresolved never recreates an offer after intervening changes and never touches a replacement offer or membership.
// An offer records its issuer's lifecycle generation and restriction revision in the kind and, when issued by a
// steward, the steward grant it went through. It is accepted only while the domain still allows that basis, the grant
// is still effective and neither number has moved: a suspension, revocation or restriction of the issuer, or the end
// of its grant, kills the offer for good, even once undone. It records the same two numbers of its recipient, so a
// suspension, permanent revocation or restriction in the kind of the recipient kills it for good too; a rotation keeps
// the generation, and a restriction in another kind is not counted. A dead offer stays outstanding and recorded until
// it is cancelled, and blocks another offer to the same identity until then: nothing cancels it silently. Every reason
// an offer cannot be accepted is one refusal, offer_invalid, so the invitee learns nothing about the issuer's standing
// or about which change ended the offer.
// Each operation is one protected change (coord-op.js) in the kind's scope: the runner checks the exact schema, the
// registered kind and the caller's current credential, active and unrestricted there (so a restricted or suspended
// member cannot leave until that ends: COORD D7). A project of another kind is project_not_found. Statements: 5 each,
// 7 for an acceptance (two effects).
// Replays (§10.1): the identical request after a commit is answered from its event, naming its own records, while the
// runner's checks hold and, for an offer, a cancellation or a removal, the caller is still allowed by the domain's
// menu. The expected revision and the record's state are consumed by the change itself and are never replay checks;
// nor is an offer's validity, which an acceptance consumes. A replay creates nothing and authorizes nothing new.
import { COORD } from './config.js';
import { CURRENT, answered, protectedChange } from './coord-op.js';
import { parseNonce } from './coord-codes.js';
import { exactly } from './coord-fields.js';
import { isId, newId } from './coord-ids.js';
import { grantEffective, identityGeneration, restrictedIn, restrictionRevision } from './coord-authority.js';
import { allowed, domainFor } from './coord-domains.js';
import { actorCheck } from './research-auth.js';

const KIND = /^[a-z][a-z0-9_]{0,31}$/;
const revision = (n) => Number.isSafeInteger(n) && n >= 0; // §10.1: a safe non-negative integer
const refusal = (error) => answered({ ok: false, outcome: 'refused', error });

// Each request's fields, all required (§10.1).
const FIELDS = Object.freeze({
  offer: Object.freeze(['kind', 'project_id', 'rid', 'rev', 'nonce']),
  cancel: Object.freeze(['kind', 'project_id', 'offer_id', 'nonce']),
  accept: Object.freeze(['kind', 'project_id', 'offer_id', 'nonce']),
  leave: Object.freeze(['kind', 'project_id', 'membership_id', 'nonce']),
  remove: Object.freeze(['kind', 'project_id', 'rid', 'membership_id', 'nonce']),
});

// The request's form, then the kind's domain: [refusal] or [null, domain]. Nothing is sent before this holds.
function begun(domains, input, names, valid) {
  if (!exactly(input, names)) return [refusal('bad_request')];
  if (typeof input.kind !== 'string' || !KIND.test(input.kind) || !isId('p', input.project_id)
    || parseNonce(input.nonce) === null || !valid(input)) return [refusal('bad_request')];
  const domain = domainFor(domains, input.kind);
  return domain ? [null, domain] : [refusal('kind_unsupported')];
}

// The external answer: on success, replay and the fields the operation takes from the event; else the fixed error.
const done = (result, fields) => answered(result,
  result.ok ? { replay: result.outcome === 'replayed', kind: result.event.kind, project_id: result.event.project_id,
    ...fields(result.event) } : {});

// The project, of the scope's kind (ids are unique: at most one row). A project of another kind is not found.
const PROJECT = 'LEFT JOIN coord_projects AS p ON p.id = @project_id AND p.kind = @scope_kind';
const FOUND = { error: 'project_not_found', sql: 'p.id IS NOT NULL' };
const permitted = (domain, op) => ({ error: 'not_permitted', sql: allowed(domain, op), replay: true });

// The membership revision of (project, rid): see the header.
const REVISION = '((SELECT count(*) + count(closed_at) FROM coord_member_offers WHERE project_id = @project_id '
  + 'AND rid = @rid) + (SELECT count(*) + count(ended_at) FROM coord_memberships WHERE project_id = @project_id '
  + 'AND rid = @rid))';

// The steward grant an offer is issued through, as the event's grant_id, or null when the domain lets only the owner
// offer. The owner offers as the owner even if it is also a steward.
const STEWARD_GRANT = '(SELECT grant_id FROM coord_effective_roles WHERE rid = @actor_rid AND role = \'steward\' '
  + 'AND kind = @scope_kind)';
function issuerGrant(domain) {
  if (!domain.offer.includes('kind_steward')) return null;
  return domain.offer.includes('owner') ? `CASE WHEN p.owner IS @actor_rid THEN NULL ELSE ${STEWARD_GRANT} END`
    : STEWARD_GRANT;
}

// The offer o (joined with its project p) may still be accepted under the domain's offer menu: issued as the owner
// (no grant) while the menu names 'owner', or through a steward grant still effective while it names 'kind_steward';
// and the issuer's generation and restriction revision in the kind are those it had at issuance. 0005's insert rule
// required the issuer active and unrestricted then, so unchanged numbers mean it still is.
function stillIssued(domain) {
  const owner = domain.offer.includes('owner') ? 'o.issuer IS p.owner' : '0';
  const steward = domain.offer.includes('kind_steward') ? grantEffective('o.issuer_grant', 'steward') : '0';
  return `(CASE WHEN o.issuer_grant IS NULL THEN ${owner} ELSE ${steward} END) `
    + `AND ${identityGeneration('o.issuer')} IS o.issuer_gen `
    + `AND ${restrictionRevision('o.issuer', '@scope_kind')} = o.issuer_rev`;
}

// The offer o's recipient (the caller, when it is accepted) has the generation and restriction revision in the kind it
// had at issuance. 0005's insert rule required it active and unrestricted then, so unchanged numbers mean it has not
// since been suspended, permanently revoked or restricted in the kind, even if that was undone.
const RECIPIENT_UNCHANGED = `${identityGeneration('o.rid')} IS o.rid_gen `
  + `AND ${restrictionRevision('o.rid', '@scope_kind')} = o.rid_rev`;

// The offer @offer_id of the project (at most one row), and closing it from this attempt's event.
const OFFER = 'LEFT JOIN coord_member_offers AS o ON o.id = @offer_id AND o.project_id = @project_id';
const close = (state) => ({ rows: 1, sql: `UPDATE coord_member_offers SET state = '${state}', closed_at = ev.at, `
  + `close_event = ev.id FROM ${CURRENT} AND coord_member_offers.id = ev.offer_id `
  + "AND coord_member_offers.state = 'outstanding'" });
const closed = (state) => 'EXISTS (SELECT 1 FROM coord_member_offers AS o JOIN coord_events AS ev '
  + 'ON o.close_event = ev.id WHERE ev.key = @key AND ev.attempt = @attempt AND o.id = @offer_id '
  + `AND o.project_id = @project_id AND o.state = '${state}' AND o.closed_at = ev.at)`;

// The live membership @membership_id of the project (at most one row), and ending it from this attempt's event.
const MEMBERSHIP = 'LEFT JOIN coord_memberships AS m ON m.id = @membership_id AND m.project_id = @project_id '
  + 'AND m.ended_at IS NULL';
const END = { rows: 1, sql: `UPDATE coord_memberships SET ended_at = ev.at, end_event = ev.id FROM ${CURRENT} `
  + 'AND coord_memberships.id = ev.membership_id AND coord_memberships.ended_at IS NULL' };
const ended = (holder) => 'EXISTS (SELECT 1 FROM coord_memberships AS m JOIN coord_events AS ev '
  + 'ON m.end_event = ev.id WHERE ev.key = @key AND ev.attempt = @attempt AND m.id = @membership_id '
  + `AND m.project_id = @project_id AND m.rid = ${holder} AND m.ended_at = ev.at)`;

// Offers membership in the project to one identity. input: {kind, project_id, rid, rev, nonce}, exactly; rev is the
// membership revision of (project_id, rid) the request was built against. Before any store call: bad_request (form, a
// malformed field, a negative or unsafe rev), then kind_unsupported (no domain). After the runner's refusals, in
// order: project_not_found (unknown, or of another kind); not_permitted (the offer menu; also on a replay);
// target_self; target_owner; target_ineligible (unknown, not active, or restricted in the kind); state_changed;
// already_member; offer_outstanding (expired or not: cancel it first); id_collision. External on success: {ok,
// replay, kind, project_id, rid, offer_id} and, the first time only, expires_at.
export async function offerMembership(binding, domains, cred, input) {
  const [stop, domain] = begun(domains, input, FIELDS.offer, (i) => isId('r', i.rid) && revision(i.rev));
  if (stop) return stop;
  const { kind, project_id: projectId, rid, rev, nonce } = input;
  const grant = issuerGrant(domain);
  const ttl = COORD.ttl.offer;
  const result = await protectedChange(binding, {
    action: 'member_offer', by: actorCheck(cred, { scope: 'kind', kind }), nonce,
    params: { project_id: projectId, rid, rev },
    values: { project_id: projectId, rid, rev, offer_id: newId('i'), ttl },
    from: [PROJECT, 'LEFT JOIN coord_identities AS target ON target.rid = @rid'],
    event: { subject: 'target.rid', project_id: 'p.id', offer_id: '@offer_id', ...(grant ? { grant_id: grant } : {}) },
    checks: [
      FOUND, permitted(domain, 'offer'),
      { error: 'target_self', sql: '@rid IS NOT @actor_rid' },
      { error: 'target_owner', sql: 'p.owner IS NOT @rid' },
      { error: 'target_ineligible',
        sql: `target.status = 'active' AND NOT ${restrictedIn('target.rid', '@scope_kind')}` },
      { error: 'state_changed', sql: `${REVISION} = @rev` },
      { error: 'already_member', sql: 'NOT EXISTS (SELECT 1 FROM coord_memberships WHERE project_id = @project_id '
        + 'AND rid = @rid AND ended_at IS NULL)' },
      { error: 'offer_outstanding', sql: 'NOT EXISTS (SELECT 1 FROM coord_member_offers '
        + "WHERE project_id = @project_id AND rid = @rid AND state = 'outstanding')" },
      { error: 'id_collision', sql: 'NOT EXISTS (SELECT 1 FROM coord_member_offers WHERE id = @offer_id)' },
    ],
    effects: [{ rows: 1, sql: 'INSERT INTO coord_member_offers (id, project_id, rid, issuer, issuer_grant, issuer_gen, '
      + 'issuer_rev, rid_gen, rid_rev, issued_at, expires_at, issue_event, state) SELECT ev.offer_id, ev.project_id, '
      + `ev.subject, ev.actor, ev.grant_id, ${identityGeneration('ev.actor')}, `
      + `${restrictionRevision('ev.actor', 'ev.kind')}, ${identityGeneration('ev.subject')}, `
      + `${restrictionRevision('ev.subject', 'ev.kind')}, `
      + `ev.at, ev.at + @ttl, ev.id, 'outstanding' FROM ${CURRENT}` }],
    // Before commit: this event's offer is outstanding, bound to rid in the project, issued by the caller, each at its
    // current generation and restriction revision, for exactly the lifetime; the revision moved on by exactly one.
    post: [
      'EXISTS (SELECT 1 FROM coord_member_offers AS o JOIN coord_events AS ev ON o.issue_event = ev.id '
        + 'WHERE ev.key = @key AND ev.attempt = @attempt AND o.id = @offer_id AND o.project_id = @project_id '
        + "AND o.rid = @rid AND o.issuer = @actor_rid AND o.state = 'outstanding' AND o.expires_at = ev.at + @ttl "
        + `AND o.issuer_gen = ${identityGeneration('@actor_rid')} `
        + `AND o.issuer_rev = ${restrictionRevision('@actor_rid', '@scope_kind')} `
        + `AND o.rid_gen = ${identityGeneration('@rid')} `
        + `AND o.rid_rev = ${restrictionRevision('@rid', '@scope_kind')})`,
      `${REVISION} = @rev + 1`,
    ],
  });
  return done(result, (ev) => ({ rid: ev.subject, offer_id: ev.offer_id,
    ...(result.outcome === 'applied' ? { expires_at: ev.at + ttl } : {}) }));
}

// Cancels an outstanding offer of the project, expired or not. input: {kind, project_id, offer_id, nonce}, exactly.
// Refusals after the runner's, in order: project_not_found; not_permitted (the offer menu; also on a replay);
// offer_not_found (unknown, or of another project); offer_closed (accepted or cancelled). External on success: {ok,
// replay, kind, project_id, offer_id}.
export async function cancelOffer(binding, domains, cred, input) {
  const [stop, domain] = begun(domains, input, FIELDS.cancel, (i) => isId('i', i.offer_id));
  if (stop) return stop;
  const { kind, project_id: projectId, offer_id: offerId, nonce } = input;
  const result = await protectedChange(binding, {
    action: 'offer_cancel', by: actorCheck(cred, { scope: 'kind', kind }), nonce,
    params: { project_id: projectId, offer_id: offerId }, values: { project_id: projectId, offer_id: offerId },
    from: [PROJECT, OFFER],
    event: { subject: 'o.rid', project_id: 'p.id', offer_id: 'o.id' },
    checks: [FOUND, permitted(domain, 'offer'), { error: 'offer_not_found', sql: 'o.id IS NOT NULL' },
      { error: 'offer_closed', sql: "o.state = 'outstanding'" }],
    effects: [close('cancelled')], post: [closed('cancelled')],
  });
  return done(result, (ev) => ({ offer_id: ev.offer_id }));
}

// The bound identity accepts its offer and becomes a member. input: {kind, project_id, offer_id, nonce}, exactly.
// Refusals after the runner's, in order: project_not_found; offer_invalid (unknown, of another project or identity,
// closed, expired, its recipient's or its issuer's lifecycle moved since issuance, or its issuance no longer stands:
// see the header); id_collision. External on success: {ok, replay, kind, project_id, offer_id, membership_id}.
export async function acceptOffer(binding, domains, cred, input) {
  const [stop, domain] = begun(domains, input, FIELDS.accept, (i) => isId('i', i.offer_id));
  if (stop) return stop;
  const { kind, project_id: projectId, offer_id: offerId, nonce } = input;
  const result = await protectedChange(binding, {
    action: 'member_join', by: actorCheck(cred, { scope: 'kind', kind }), nonce,
    params: { project_id: projectId, offer_id: offerId },
    values: { project_id: projectId, offer_id: offerId, membership_id: newId('m') },
    from: [PROJECT, OFFER],
    event: { subject: '@actor_rid', project_id: 'p.id', offer_id: 'o.id', membership_id: '@membership_id' },
    checks: [FOUND,
      { error: 'offer_invalid', sql: "o.rid = @actor_rid AND o.state = 'outstanding' AND o.expires_at > clock.now "
        + `AND ${RECIPIENT_UNCHANGED} AND ${stillIssued(domain)}` },
      { error: 'id_collision', sql: 'NOT EXISTS (SELECT 1 FROM coord_memberships WHERE id = @membership_id)' }],
    effects: [
      { rows: 1, sql: 'INSERT INTO coord_memberships (id, project_id, rid, offer_id, joined_at, join_event) '
        + `SELECT ev.membership_id, ev.project_id, ev.subject, ev.offer_id, ev.at, ev.id FROM ${CURRENT}` },
      close('accepted'),
    ],
    // Before commit: this event's membership is the caller's, live, in the project, from the offer it closed as
    // accepted.
    post: ['EXISTS (SELECT 1 FROM coord_memberships AS m JOIN coord_events AS ev ON m.join_event = ev.id '
      + 'JOIN coord_member_offers AS o ON o.id = m.offer_id AND o.close_event = ev.id '
      + 'WHERE ev.key = @key AND ev.attempt = @attempt AND m.id = @membership_id AND m.project_id = @project_id '
      + 'AND m.rid = @actor_rid AND m.ended_at IS NULL AND m.joined_at = ev.at AND o.id = @offer_id '
      + "AND o.rid = @actor_rid AND o.state = 'accepted')"],
  });
  return done(result, (ev) => ({ offer_id: ev.offer_id, membership_id: ev.membership_id }));
}

// The caller leaves the project, ending its own live membership. input: {kind, project_id, membership_id, nonce},
// exactly. Refusals after the runner's, in order: project_not_found; target_owner (the owner holds no membership);
// membership_not_found (unknown, ended, of another project or of another identity). External on success: {ok, replay,
// kind, project_id, membership_id}.
export async function leaveProject(binding, domains, cred, input) {
  const [stop] = begun(domains, input, FIELDS.leave, (i) => isId('m', i.membership_id));
  if (stop) return stop;
  const { kind, project_id: projectId, membership_id: membershipId, nonce } = input;
  const result = await protectedChange(binding, {
    action: 'member_leave', by: actorCheck(cred, { scope: 'kind', kind }), nonce,
    params: { project_id: projectId, membership_id: membershipId },
    values: { project_id: projectId, membership_id: membershipId },
    from: [PROJECT, MEMBERSHIP],
    event: { subject: '@actor_rid', project_id: 'p.id', membership_id: 'm.id' },
    checks: [FOUND, { error: 'target_owner', sql: 'p.owner IS NOT @actor_rid' },
      { error: 'membership_not_found', sql: 'm.rid = @actor_rid' }],
    effects: [END], post: [ended('@actor_rid')],
  });
  return done(result, (ev) => ({ membership_id: ev.membership_id }));
}

// Removes another identity's live membership of the project, whatever that identity's status. input: {kind,
// project_id, rid, membership_id, nonce}, exactly. Refusals after the runner's, in order: project_not_found;
// not_permitted (the removal menu; also on a replay); target_self (a member leaves instead); target_owner;
// membership_not_found (unknown, ended, of another project or not rid's). External on success: {ok, replay, kind,
// project_id, rid, membership_id}.
export async function removeMember(binding, domains, cred, input) {
  const [stop, domain] = begun(domains, input, FIELDS.remove, (i) => isId('r', i.rid) && isId('m', i.membership_id));
  if (stop) return stop;
  const { kind, project_id: projectId, rid, membership_id: membershipId, nonce } = input;
  const result = await protectedChange(binding, {
    action: 'member_remove', by: actorCheck(cred, { scope: 'kind', kind }), nonce,
    params: { project_id: projectId, rid, membership_id: membershipId },
    values: { project_id: projectId, rid, membership_id: membershipId },
    from: [PROJECT, MEMBERSHIP],
    event: { subject: '@rid', project_id: 'p.id', membership_id: 'm.id' },
    checks: [FOUND, permitted(domain, 'remove'),
      { error: 'target_self', sql: '@rid IS NOT @actor_rid' },
      { error: 'target_owner', sql: 'p.owner IS NOT @rid' },
      { error: 'membership_not_found', sql: 'm.rid = @rid' }],
    effects: [END], post: [ended('@rid')],
  });
  return done(result, (ev) => ({ rid: ev.subject, membership_id: ev.membership_id }));
}
