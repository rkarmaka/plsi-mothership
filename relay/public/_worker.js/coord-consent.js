// Exact-version scientific consent (contracts/COORD.md §4.8, §10.1, §14; 008E.3; 008E Phase A D-E11). No route uses it
// yet. This is consent to the acceptance and later publication of one exact scientific version. It is not PLSI setup,
// installation or Mothership consent, and nothing bridges from those or from any legacy note.
// - grantConsent: the caller's own consent to one version, for one purpose ('publication'), under one agreement-text
//   version the kind's domain accepts (coord-domains.js `agreements`). Only an identity whose consent the domain
//   requires may give it (`consent`: the project's owner and/or the version's contributors, decided 2026-12-16), and
//   only to the undecided head version (decided 2026-12-16: never after a decision). Nobody consents for another: the
//   consenter is the authenticated caller. Attribution is not consent; a contributor row grants nothing.
// - withdrawConsent: the caller withdraws its own live consent, named by its exact id, at any time after it was given:
//   also after a decision, which it never changes, and on a superseded version. A later consent is a new record with a
//   new id; a withdrawal is never undone.
// - A consent names one version record: it never applies to another version, equal content digests included. The
//   request echoes the version's digest (Phase A §8.1), compared inside the transaction.
// - Whether a consent counts at a decision is decided there, now (coord-eligibility.js): live, under an agreement text
//   the domain still accepts, by a required participant who is active and unrestricted in the kind. A recorded
//   consent and its current eligibility are different things; both stay visible.
// Restriction and suspension (decided 2026-12-16, COORD D7 kept): the runner refuses every change in a kind to an
// identity restricted there, and every change to a suspended one, withdrawals included; no authentication exception.
// While that lasts the consent counts at no decision. A permanently revoked identity cannot act, and its consents
// never count again.
// Exact state (§10.1). A grant names the consent revision of (version, caller) it was built against (`rev`: that
// identity's consents to the version and their withdrawals; it only rises and is not a time), so an unresolved grant
// never re-consents after a withdrawal; a live consent makes it consent_exists. A withdrawal names the exact consent,
// so it never ends a later one. Each is in the fingerprint and compared inside the transaction.
// Each operation is one protected change (coord-op.js) in the kind's scope: the runner checks the exact schema, the
// registered kind and the caller's current credential, active and unrestricted there; the kind's domain must be
// registered. Statements: 5 each (one effect).
// Replays (§10.1): the identical request after a commit is answered from its event while the runner's checks hold and,
// for a grant, the caller is still one whose consent the domain requires (owners and contributors never change). The
// revision, the version's state and the consent's liveness were consumed by the change. A replay writes nothing.
import { CURRENT, answered, protectedChange } from './coord-op.js';
import { parseNonce } from './coord-codes.js';
import { exactly } from './coord-fields.js';
import { isId, newId } from './coord-ids.js';
import { domainFor } from './coord-domains.js';
import { HEAD, UNDECIDED, consentRevision, required, versionOf } from './coord-eligibility.js';
import { actorCheck } from './research-auth.js';

const KIND = /^[a-z][a-z0-9_]{0,31}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const AGREEMENT = /^[a-z][a-z0-9_]{0,31}\/[1-9][0-9]{0,5}$/;
const PURPOSES = Object.freeze(['publication']);
const revision = (n) => Number.isSafeInteger(n) && n >= 0; // §10.1: a safe non-negative integer
const refusal = (error) => answered({ ok: false, outcome: 'refused', error });

// Each request's fields, all required (§10.1).
const FIELDS = Object.freeze({
  grant: Object.freeze(['kind', 'project_id', 'version_id', 'digest', 'purpose', 'agreement', 'rev', 'nonce']),
  withdraw: Object.freeze(['kind', 'project_id', 'consent_id', 'nonce']),
});

// The request's form, then the kind's domain: [refusal] or [null, domain]. Nothing is sent before this holds.
function begun(domains, input, names, valid) {
  if (!exactly(input, names)) return [refusal('bad_request')];
  if (typeof input.kind !== 'string' || !KIND.test(input.kind) || !isId('p', input.project_id)
    || parseNonce(input.nonce) === null || !valid(input)) return [refusal('bad_request')];
  const domain = domainFor(domains, input.kind);
  return domain ? [null, domain] : [refusal('kind_unsupported')];
}

const PROJECT = 'LEFT JOIN coord_projects AS p ON p.id = @project_id AND p.kind = @scope_kind';
const FOUND = { error: 'project_not_found', sql: 'p.id IS NOT NULL' };
const done = (result) => answered(result, result.ok ? { replay: result.outcome === 'replayed',
  kind: result.event.kind, project_id: result.event.project_id, version_id: result.event.version_id,
  consent_id: result.event.consent_id } : {});

// Gives the caller's consent to a version. input: {kind, project_id, version_id, digest, purpose, agreement, rev,
// nonce}, exactly; rev is the consent revision of (version_id, caller) the request was built against. Before any store
// call: bad_request (form, a malformed field, a negative or unsafe rev), kind_unsupported, purpose_unsupported (not
// 'publication'), consent_unsupported (the domain requires nobody's consent), agreement_unsupported (a text the
// domain does not accept). Then the runner's refusals, then, in order: project_not_found; version_not_found (unknown,
// or not of the project); not_permitted (the caller's consent is not one the domain requires; also on a replay);
// already_decided; version_superseded; digest_mismatch; state_changed; consent_exists (the caller's consent is live);
// id_collision. External on success: {ok, replay, kind, project_id, version_id, consent_id}.
export async function grantConsent(binding, domains, cred, input) {
  const [stop, domain] = begun(domains, input, FIELDS.grant, (i) => isId('v', i.version_id)
    && typeof i.digest === 'string' && DIGEST.test(i.digest) && typeof i.purpose === 'string' && KIND.test(i.purpose)
    && typeof i.agreement === 'string' && AGREEMENT.test(i.agreement) && revision(i.rev));
  if (stop) return stop;
  if (!PURPOSES.includes(input.purpose)) return refusal('purpose_unsupported');
  if (!domain.consent.length) return refusal('consent_unsupported');
  if (!domain.agreements.includes(input.agreement)) return refusal('agreement_unsupported');
  const { kind, project_id: projectId, version_id: versionId, digest, purpose, agreement, rev, nonce } = input;
  const result = await protectedChange(binding, {
    action: 'consent_grant', by: actorCheck(cred, { scope: 'kind', kind }), nonce,
    params: { project_id: projectId, version_id: versionId, digest, purpose, agreement, rev },
    values: { project_id: projectId, version_id: versionId, digest, purpose, agreement, rev, consent_id: newId('n') },
    from: [PROJECT, versionOf('@version_id')],
    event: { project_id: 'p.id', version_id: 'v.id', consent_id: '@consent_id', digest: 'v.digest' },
    checks: [FOUND, { error: 'version_not_found', sql: 'v.id IS NOT NULL' },
      { error: 'not_permitted', sql: required(domain, '@actor_rid'), replay: true },
      { error: 'already_decided', sql: UNDECIDED }, { error: 'version_superseded', sql: HEAD },
      { error: 'digest_mismatch', sql: 'v.digest = @digest' },
      { error: 'state_changed', sql: `${consentRevision('v.id', '@actor_rid')} = @rev` },
      { error: 'consent_exists', sql: 'NOT EXISTS (SELECT 1 FROM coord_consents AS live WHERE live.version_id = v.id '
        + 'AND live.rid = @actor_rid AND live.purpose = @purpose AND live.withdrawn_at IS NULL)' },
      { error: 'id_collision', sql: 'NOT EXISTS (SELECT 1 FROM coord_consents WHERE id = @consent_id)' }],
    effects: [{ rows: 1, sql: 'INSERT INTO coord_consents (id, version_id, rid, purpose, agreement, granted_at, '
      + 'grant_event) SELECT ev.consent_id, ev.version_id, ev.actor, @purpose, @agreement, ev.at, ev.id '
      + `FROM ${CURRENT}` }],
    // Before commit: this event's consent is live, the caller's, to the version, for the purpose under the agreement,
    // at the event's time; the caller's consent revision moved on by exactly one.
    post: ['EXISTS (SELECT 1 FROM coord_consents AS c JOIN coord_events AS ev ON c.grant_event = ev.id '
      + 'WHERE ev.key = @key AND ev.attempt = @attempt AND c.id = @consent_id AND c.version_id = @version_id '
      + 'AND c.rid = @actor_rid AND c.purpose = @purpose AND c.agreement = @agreement AND c.granted_at = ev.at '
      + 'AND c.withdrawn_at IS NULL)',
    `${consentRevision('@version_id', '@actor_rid')} = @rev + 1`],
  });
  return done(result);
}

// Withdraws the caller's own live consent. input: {kind, project_id, consent_id, nonce}, exactly. Before any store
// call: bad_request, kind_unsupported. Then the runner's refusals (a restricted or suspended caller among them), then,
// in order: project_not_found; consent_not_found (unknown, another identity's, of another project, or already
// withdrawn). External on success: {ok, replay, kind, project_id, version_id, consent_id}.
export async function withdrawConsent(binding, domains, cred, input) {
  const [stop] = begun(domains, input, FIELDS.withdraw, (i) => isId('n', i.consent_id));
  if (stop) return stop;
  const { kind, project_id: projectId, consent_id: consentId, nonce } = input;
  const result = await protectedChange(binding, {
    action: 'consent_withdraw', by: actorCheck(cred, { scope: 'kind', kind }), nonce,
    params: { project_id: projectId, consent_id: consentId },
    values: { project_id: projectId, consent_id: consentId },
    from: [PROJECT, 'LEFT JOIN coord_consents AS c ON c.id = @consent_id AND c.rid = @actor_rid '
      + 'AND c.withdrawn_at IS NULL AND c.version_id IN (SELECT cv.id FROM coord_versions AS cv '
      + 'JOIN coord_subjects AS cs ON cs.id = cv.subject_id WHERE cs.project_id = p.id)'],
    event: { project_id: 'p.id', version_id: 'c.version_id', consent_id: 'c.id' },
    checks: [FOUND, { error: 'consent_not_found', sql: 'c.id IS NOT NULL' }],
    effects: [{ rows: 1, sql: `UPDATE coord_consents SET withdrawn_at = ev.at, withdraw_event = ev.id FROM ${CURRENT} `
      + 'AND coord_consents.id = ev.consent_id AND coord_consents.withdrawn_at IS NULL' }],
    // Before commit: the consent is the caller's and withdrawn by this event, at its time.
    post: ['EXISTS (SELECT 1 FROM coord_consents AS w JOIN coord_events AS ev ON w.withdraw_event = ev.id '
      + 'WHERE ev.key = @key AND ev.attempt = @attempt AND w.id = @consent_id AND w.rid = @actor_rid '
      + 'AND w.withdrawn_at = ev.at)'],
  });
  return done(result);
}
