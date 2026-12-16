// Scientific eligibility (contracts/COORD.md §4.8, §10.1; 008E.3; 008E Phase A D-E10 to D-E12): the SQL conditions that
// decide, inside a protected change's own transaction, who may review, consent and decide, and which reviews and
// consents a decision counts. Shared by coord-reviews.js, coord-consent.js and coord-decisions.js; no route uses it.
// Each condition reads the joined project p and version v of the operation (a version of a subject of p) and bound
// names; each yields 0 or 1, never NULL. Nothing read before the batch decides anything.
// Kernel exclusions (every kind, whatever the domain chose; also enforced by migration 0008's rules): the project's
// owner and every contributor, creator or attributed, of any version of the subject (decided 2026-12-16) never review
// or decide it. A domain adds exclusions only, from its `conflicts` list (coord-domains.js): live members and former
// members of the project. Leaving a project is not independence unless the domain says so (A8).
// Authority is an exact grant (decided 2026-12-16): a review counts only while the grant it was made under is still
// effective for its role and covers the project (coord_project_authority: the holder active and unrestricted in the
// kind, the kind initialized, the grant live). Another grant of the same identity never stands in for it. Independence
// and quorum count distinct research identities, never grants or authority rows.
import { restrictedIn } from './coord-authority.js';

const EXPR = /^(@[a-z_][a-z0-9_]*|[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*)$/;
function expr(e) {
  if (typeof e !== 'string' || !EXPR.test(e)) throw new TypeError('a bound name or a column');
  return e;
}

// The version v as a version of a subject of the project p, from the bound name or column given (at most one row).
export const versionOf = (version) => `LEFT JOIN coord_versions AS v ON v.id = ${expr(version)} `
  + 'AND v.subject_id IN (SELECT vs.id FROM coord_subjects AS vs WHERE vs.project_id = p.id)';

// v is the head of its subject, and v has no decision yet.
export const HEAD = 'NOT EXISTS (SELECT 1 FROM coord_versions AS hl WHERE hl.subject_id = v.subject_id AND hl.n > v.n)';
export const UNDECIDED = 'NOT EXISTS (SELECT 1 FROM coord_decisions AS hd WHERE hd.version_id = v.id)';

// The kernel's exclusion of rid: the project's owner, or a contributor of any version of v's subject.
const excluded = (rid) => `(p.owner IS ${rid} OR EXISTS (SELECT 1 FROM coord_version_contributors AS xc `
  + `JOIN coord_versions AS xv ON xv.id = xc.version_id WHERE xv.subject_id = v.subject_id AND xc.rid = ${rid}))`;
// The domain's further exclusions, by entry.
const CONFLICT = Object.freeze({
  members: (rid) => 'EXISTS (SELECT 1 FROM coord_memberships AS xm WHERE xm.project_id = p.id '
    + `AND xm.rid = ${rid} AND xm.ended_at IS NULL)`,
  former_members: (rid) => 'EXISTS (SELECT 1 FROM coord_memberships AS xf WHERE xf.project_id = p.id '
    + `AND xf.rid = ${rid} AND xf.ended_at IS NOT NULL)`,
});

// rid is independent of v's work under the kernel's exclusions and the domain's conflicts, now.
export const independent = (domain, rid) => `NOT (${[excluded(expr(rid)),
  ...domain.conflicts.map((c) => CONFLICT[c](rid))].join(' OR ')})`;

// The reviews a decision by the caller (@actor_rid) counts, now (D-E10): current, 'ok', of v, by another identity than
// the caller, independent now, through the exact grant each was made under, still effective for its role and covering
// p. A SELECT of their ids and reviewers.
export const qualifying = (domain) => 'SELECT q.id AS id, q.reviewer AS reviewer FROM coord_current_reviews AS q '
  + "WHERE q.version_id = v.id AND q.verdict = 'ok' AND q.reviewer IS NOT @actor_rid "
  + 'AND EXISTS (SELECT 1 FROM coord_project_authority AS qa WHERE qa.grant_id = q.grant_id AND qa.rid = q.reviewer '
  + `AND qa.role = q.role AND qa.project_id = p.id) AND ${independent(domain, 'q.reviewer')}`;

// Whose consent to v the domain requires (decided 2026-12-16): rid is the project's owner ('owner') or a contributor of
// v itself ('contributors'). 0 when the domain requires nobody's.
const REQUIRED = Object.freeze({
  owner: (rid) => `p.owner IS ${rid}`,
  contributors: (rid) => 'EXISTS (SELECT 1 FROM coord_version_contributors AS rc WHERE rc.version_id = v.id '
    + `AND rc.rid = ${rid})`,
});
export const required = (domain, rid) => (domain.consent.length
  ? `(${domain.consent.map((c) => REQUIRED[c](expr(rid))).join(' OR ')})` : '0');

// Every identity whose consent the domain requires for v: a SELECT of rid.
export const participants = (domain) => {
  const parts = { owner: 'SELECT p.owner AS rid WHERE p.owner IS NOT NULL',
    contributors: 'SELECT pc.rid AS rid FROM coord_version_contributors AS pc WHERE pc.version_id = v.id' };
  return domain.consent.length ? domain.consent.map((c) => parts[c]).join(' UNION ') : 'SELECT NULL AS rid WHERE 0';
};

// The consents a decision counts, now (D-E11): live, for publication, to v itself, under an agreement text the domain
// still accepts (@agreements, its list as bound JSON), by an identity whose consent the domain requires, active and
// unrestricted in the kind. A SELECT of their ids and consenters.
export const counted = (domain) => 'SELECT n.id AS id, n.rid AS rid FROM coord_consents AS n '
  + 'JOIN coord_identities AS ni ON ni.rid = n.rid '
  + "WHERE n.version_id = v.id AND n.withdrawn_at IS NULL AND n.purpose = 'publication' "
  + "AND n.agreement IN (SELECT value FROM json_each(@agreements)) AND ni.status = 'active' "
  + `AND NOT ${restrictedIn('n.rid', '@scope_kind')} AND ${required(domain, 'n.rid')}`;

// Expected state (§10.1), counts that only rise, never times. The moderation revision of a version: its review
// records (first reviews, supersessions, withdrawals), consents and consent withdrawals. The consent revision of
// (version, rid): that identity's consents to it and their withdrawals.
export const moderationRevision = (version) => '((SELECT count(*) FROM coord_reviews '
  + `WHERE version_id = ${expr(version)}) + (SELECT count(*) + count(withdrawn_at) FROM coord_consents `
  + `WHERE version_id = ${expr(version)}))`;
export const consentRevision = (version, rid) => '(SELECT count(*) + count(withdrawn_at) FROM coord_consents '
  + `WHERE version_id = ${expr(version)} AND rid = ${expr(rid)})`;
