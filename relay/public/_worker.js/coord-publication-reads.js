// Live publications not currently eligible, for the stewards who end them (contracts/COORD.md §4.13; 009B, 009A
// release gate A, decided 2026-12-18). No route uses it yet. A live record is historical authorization: when its
// current eligibility lapses (coord-eligibility.js), serving, the projection and share execution leave it out at once,
// but access already granted to its files stays until a steward's corrective ending (coord-publications.js
// withdrawPublication) removes it. This read finds those publications.
// - One batch of reads (one transaction, so every part sees the same state): the schema and the caller's current
//   authentication, then the rows, filtered in the same statement by the exact steward grant the caller names, so a
//   project steward reads its project and a kind steward its kind: the authorization the corrective ending checks. It
//   writes nothing and decides nothing; the ending checks everything again inside its own transaction. It must read
//   the primary database (COORD §15).
// - Each item: the publication's ids (publication, project, subject, version), its exposure, opening time and
//   generation; reasons, from this fixed list in this order: agreement (a sealed consent's agreement text the domain no
//   longer accepts), consent_requirement (an identity whose consent the domain now requires sealed none), exposure (the
//   domain no longer publishes this way), integrity_uncertain (a sealed verification's latest finding is uncertain),
//   standing (a sealed consenter is suspended, revoked or restricted in the kind: never which one, or how); and
//   end_reason, the reason the corrective ending accepts: 'ineligible' for standing or integrity, which the database
//   can check, else 'withdrawn' (a domain is configuration the database cannot see). Never a research id, handle,
//   consent, review, finding, effect, locator or digest.
// - Keyset pages over the publication id: at most COORD.execution.page items after `after` (null for the first page),
//   ascending, and next, the last id, when more follow. Publications a steward leaves live stay in the set, so a page
//   without a cursor would hide later ones; this traversal reaches every one.
import { COORD } from './config.js';
import { SCHEMA_EXACT } from './coord.js';
import { answered } from './coord-op.js';
import { exactly } from './coord-fields.js';
import { isId } from './coord-ids.js';
import { domainFor } from './coord-domains.js';
import { DOMAIN_PARTS, goodStanding, integrityClear } from './coord-eligibility.js';
import { CommittedViolation, StoreError, stmt, store } from './coord-store.js';
import { actorCheck, actorRefusal } from './research-auth.js';
import { restrictedIn } from './coord-authority.js';

const KIND = /^[a-z][a-z0-9_]{0,31}$/;
const PAGE = COORD.execution.page;
const refusal = (error) => answered({ ok: false, outcome: 'refused', error });
const unavailable = () => answered({ ok: false, outcome: 'unavailable' });
const CLOCK = '(SELECT unixepoch() AS now) AS clock';
// The caller's named grant is an effective steward grant of the kind or of one of its projects.
const STEWARD = '(EXISTS (SELECT 1 FROM coord_effective_roles AS sk WHERE sk.grant_id = @grant_id '
  + "AND sk.rid = @actor_rid AND sk.role = 'steward' AND sk.kind = @actor_kind) OR EXISTS (SELECT 1 "
  + 'FROM coord_effective_project_roles AS sp WHERE sp.grant_id = @grant_id AND sp.rid = @actor_rid '
  + "AND sp.role = 'steward' AND sp.kind = @actor_kind))";
const REASONS = Object.freeze(['agreement', 'consent_requirement', 'exposure', 'integrity_uncertain', 'standing']);
const TERMINABLE = Object.freeze(['integrity_uncertain', 'standing']); // the 'ineligible' ending accepts these

// The reasons' conditions over the publication row `l`, each true when it makes `l` ineligible now.
const lapsed = (domain) => ({
  agreement: `NOT ${DOMAIN_PARTS.agreement(domain, 'l')}`,
  consent_requirement: `NOT ${DOMAIN_PARTS.consent_requirement(domain, 'l')}`,
  exposure: `NOT (${DOMAIN_PARTS.exposure(domain, 'l')})`,
  integrity_uncertain: `NOT ${integrityClear('l')}`,
  standing: `NOT ${goodStanding('l')}`,
});

// A steward's page of the live publications of a kind, in the scope of the grant named, that are not currently
// eligible. domains: a registry (coord-domains.js). cred: from credential(). input: {kind, grant_id, after}, exactly:
// grant_id the caller's steward grant (of the kind, or of a project of it); after null or the last id of the previous
// page. Refusals: bad_request, kind_unsupported (before the store); coord_schema_mismatch; the research credential's
// (unauthorized, credential_outdated, identity_revoked, identity_suspended, identity_restricted); not_steward (the
// grant is not the caller's effective steward grant in the kind). External on success: {ok, kind, publications, next}.
export async function ineligiblePublications(binding, domains, cred, input) {
  if (!exactly(input, ['kind', 'grant_id', 'after']) || typeof input.kind !== 'string' || !KIND.test(input.kind)
    || !isId('g', input.grant_id) || !(input.after === null || isId('l', input.after))) return refusal('bad_request');
  const domain = domainFor(domains, input.kind);
  if (!domain) return refusal('kind_unsupported');
  const check = actorCheck(cred, { scope: 'kind', kind: input.kind });
  const values = check.bind({ grant_id: input.grant_id, after: input.after, limit: PAGE + 1,
    agreements: JSON.stringify(domain.agreements) });
  const pick = (sql) => Object.fromEntries([...new Set([...sql.matchAll(/@(\w+)/g)].map((m) => m[1]))]
    .map((n) => [n, values[n]]));
  const why = lapsed(domain);
  const auth = `SELECT ${SCHEMA_EXACT} AS schema_ok, i.tv, i.status, `
    + `${restrictedIn('@actor_rid', '@actor_kind')} AS restricted, ${STEWARD} AS steward `
    + `FROM ${CLOCK} LEFT JOIN coord_identities AS i ON i.rid = @actor_rid`;
  const rows = 'SELECT l.id, l.project_id, l.subject_id, l.version_id, l.exposure, l.opened_at, l.opened_gen, '
    + REASONS.map((r) => `(${why[r]}) AS r_${r}`).join(', ')
    + ' FROM coord_publications AS l JOIN coord_project_authority AS a ON a.grant_id = @grant_id '
    + "AND a.rid = @actor_rid AND a.role = 'steward' AND a.kind = @actor_kind AND a.project_id = l.project_id "
    + `WHERE ${check.sql} AND l.kind = @actor_kind AND l.ended_at IS NULL AND (@after IS NULL OR l.id > @after) `
    + `AND (${REASONS.map((r) => `(${why[r]})`).join(' OR ')}) ORDER BY l.id LIMIT @limit`;
  let out;
  try {
    out = (await store(binding).batch([auth, rows].map((s) => stmt(s, pick(s))))).map((r) => r.rows);
  } catch (e) {
    if (e instanceof StoreError || e instanceof CommittedViolation) return unavailable();
    throw e;
  }
  const [[me], found] = out;
  if (me?.schema_ok !== 1) return me?.schema_ok === 0 ? refusal('coord_schema_mismatch') : unavailable();
  const stop = actorRefusal(me.tv === null ? undefined : { tv: me.tv, status: me.status }, check.values.actor_tv,
    me.restricted === 1);
  if (stop) return refusal(stop[0]);
  if (me.steward !== 1) return refusal('not_steward');
  const items = found.slice(0, PAGE).map((r) => {
    const reasons = REASONS.filter((x) => r[`r_${x}`] === 1);
    return Object.freeze({ publication_id: r.id, project_id: r.project_id, subject_id: r.subject_id,
      version_id: r.version_id, exposure: r.exposure, opened_at: r.opened_at, opened_generation: r.opened_gen,
      reasons: Object.freeze(reasons),
      end_reason: reasons.some((x) => TERMINABLE.includes(x)) ? 'ineligible' : 'withdrawn' });
  });
  return answered({ ok: true, outcome: 'read' }, { kind: input.kind, publications: Object.freeze(items),
    next: found.length > PAGE ? items[items.length - 1].publication_id : null });
}
