// Scientific eligibility (contracts/COORD.md §4.8, §4.9, §10.1; 008E.3, 008E.4; 008E Phase A D-E10 to D-E13): the SQL
// conditions that decide, inside a protected change's own transaction, who may review, consent and decide, which
// reviews and consents a decision counts, and what a domain further requires of a decision. Shared by coord-reviews.js,
// coord-consent.js and coord-decisions.js, and (008F.4) by the publication modules for a publication's current
// eligibility; no route uses it.
// Each condition reads the joined project p and version v of the operation (a version of a subject of p) and bound
// names, except a requirement's post-condition, which reads the stored decision; each yields 0 or 1, never NULL.
// Nothing read before the batch decides anything.
// Kernel exclusions (every kind, whatever the domain chose; also enforced by migration 0008's rules): the project's
// owner and every contributor, creator or attributed, of any version of the subject (decided 2026-12-16) never review
// or decide it. A domain adds exclusions only, from its `conflicts` list (coord-domains.js): live members and former
// members of the project. Leaving a project is not independence unless the domain says so (A8).
// Authority is an exact grant (decided 2026-12-16): a review counts only while the grant it was made under is still
// effective for its role and covers the project (coord_project_authority: the holder active and unrestricted in the
// kind, the kind initialized, the grant live). Another grant of the same identity never stands in for it. Independence
// and quorum count distinct research identities, never grants or authority rows.
// Artifacts (008F.3, F8, F9; decided 2026-12-17): a version's current verification set is one current (never
// invalidated) verification per declared reference (migration 0010). A review of a version that declares artifacts
// qualifies only while the verifications it bound are exactly that set; once one is invalidated and replaced, the
// review stays as history and qualifies again only through a supersession binding the new set (a reaffirmation),
// whatever digest the replacement snapshot has.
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
// (008F.4) v has an 'accept' decision; no later version of v's subject has one (Phase A P2): v is the subject's latest
// accepted version, the one a replacement consent (F15) or a publication may name. An undecided, revised or rejected
// successor does not change it.
export const ACCEPTED = "EXISTS (SELECT 1 FROM coord_decisions AS ac WHERE ac.version_id = v.id AND ac.outcome = 'accept')";
export const LATEST_ACCEPTED = 'NOT EXISTS (SELECT 1 FROM coord_versions AS lv JOIN coord_decisions AS ld '
  + "ON ld.version_id = lv.id AND ld.outcome = 'accept' WHERE lv.subject_id = v.subject_id AND lv.n > v.n)";

// The named list (bound JSON of ids) equals the set a SELECT of ids gives now: as many, and each named one among them
// (both distinct).
export const sameSet = (list, select) => `((SELECT count(*) FROM json_each(${list})) `
  + `= (SELECT count(*) FROM (${select})) `
  + `AND NOT EXISTS (SELECT 1 FROM json_each(${list}) AS j WHERE j.value NOT IN (SELECT id FROM (${select}))))`;

// (008F.3) The current verifications of a version: a SELECT of their ids and reference names, at most one per name.
export const currentVerifications = (version) => 'SELECT h.id AS id, h.artifact AS artifact '
  + `FROM coord_artifact_verifications AS h WHERE h.version_id = ${expr(version)} AND h.invalidated_at IS NULL`;
// Every reference v declares has its current verification (always so of a version declaring none).
export const VERIFIED = `((SELECT count(*) FROM (${currentVerifications('v.id')})) = v.artifacts)`;
// The verifications the review record (an expression) binds: all of them, and those still current, of v.
const BINDS = (review) => 'FROM coord_reviews AS br JOIN coord_review_artifacts AS ba '
  + `ON ba.review_event = br.create_event WHERE br.id = ${expr(review)}`;
// The review binds exactly v's current verification set: as many as v declares, each still current. A review of an
// artifact-bearing version made before 0010 binds none and never qualifies.
export const boundToCurrent = (review) => `((SELECT count(*) ${BINDS(review)}) = v.artifacts AND (SELECT count(*) `
  + `${BINDS(review)} AND EXISTS (SELECT 1 FROM coord_artifact_verifications AS bh WHERE bh.id = ba.verification_id `
  + 'AND bh.version_id = v.id AND bh.invalidated_at IS NULL)) = v.artifacts)';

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
// p, and bound to v's current verification set (008F.3). A SELECT of their ids and reviewers.
export const qualifying = (domain) => 'SELECT q.id AS id, q.reviewer AS reviewer FROM coord_current_reviews AS q '
  + "WHERE q.version_id = v.id AND q.verdict = 'ok' AND q.reviewer IS NOT @actor_rid "
  + 'AND EXISTS (SELECT 1 FROM coord_project_authority AS qa WHERE qa.grant_id = q.grant_id AND qa.rid = q.reviewer '
  + `AND qa.role = q.role AND qa.project_id = p.id) AND ${independent(domain, 'q.reviewer')} `
  + `AND ${boundToCurrent('q.id')}`;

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

// (008F.4 final review, decided 2026-12-18) A live publication's current eligibility, which its historical
// authorization never establishes by itself: the record stays live until an ending event, while serving, the projection
// and share execution follow these, now. SQL over the publication row alias `l`.
// goodStanding: every consenter it sealed is active (neither suspended nor revoked) and unrestricted in its kind. The
// database restates it (migration 0011: a share's attempt and reopening, the 'ineligible' ending).
export const goodStanding = (l) => 'NOT EXISTS (SELECT 1 FROM coord_publication_evidence AS ge '
  + 'JOIN coord_consents AS gc ON gc.id = ge.consent_id JOIN coord_identities AS gi ON gi.rid = gc.rid '
  + `WHERE ge.request_event = ${expr(`${l}.request_event`)} AND (gi.status <> 'active' `
  + `OR ${restrictedIn('gc.rid', `${l}.kind`)}))`;
// domainEligible: under the kind's domain now (configuration, which the database cannot see), it still publishes this
// way (its `publication` is the publication's exposure), still accepts every agreement text the sealed consents were
// given under (@agreements, its list as bound JSON), and every identity whose consent it requires now sealed one.
// Its three parts, each SQL over `l` (009B: the steward read of ineligible publications reports them apart,
// coord-publication-reads.js): exposure, the domain still publishes this way; agreement, every sealed consent's text is
// one the domain accepts now; consent_requirement, every identity whose consent the domain requires now sealed one.
const sealedConsents = (l) => 'FROM coord_publication_evidence AS de '
  + `JOIN coord_consents AS dc ON dc.id = de.consent_id WHERE de.request_event = ${expr(`${l}.request_event`)}`;
export const DOMAIN_PARTS = Object.freeze({
  exposure: (domain, l) => `${expr(`${l}.exposure`)} = '${domain.publication}'`,
  agreement: (domain, l) => `NOT EXISTS (SELECT 1 ${sealedConsents(l)} AND dc.agreement NOT IN `
    + '(SELECT value FROM json_each(@agreements)))',
  consent_requirement: (domain, l) => {
    if (!domain.consent.length) return '1';
    const need = { owner: `SELECT dp.owner AS rid FROM coord_projects AS dp WHERE dp.id = ${expr(`${l}.project_id`)} `
      + 'AND dp.owner IS NOT NULL',
    contributors: `SELECT dk.rid AS rid FROM coord_version_contributors AS dk WHERE dk.version_id = ${l}.version_id` };
    return `NOT EXISTS (SELECT 1 FROM (${domain.consent.map((c) => need[c]).join(' UNION ')}) `
      + `AS dn WHERE NOT EXISTS (SELECT 1 ${sealedConsents(l)} AND dc.rid = dn.rid))`;
  },
});
export const domainEligible = (domain, l) => `(${DOMAIN_PARTS.exposure(domain, l)} AND `
  + `${DOMAIN_PARTS.agreement(domain, l)}`
  + (domain.consent.length ? ` AND ${DOMAIN_PARTS.consent_requirement(domain, l)}` : '') + ')';

// (009B; decided 2026-12-18, reversing 008F.4 §13.3) Integrity doubt. doubted(h): the latest recheck finding of the
// verification row `h` (an alias) is 'uncertain', 0 or 1. integrityClear(l): no verification the publication `l` sealed
// is doubted now. An unresolved uncertain finding makes a live publication not currently eligible: it is not served, a
// new projection document leaves it out, its shares wait and a done one is not reopened (coord-projection.js,
// coord-effects.js; migration 0012 restates the share rules), and a steward's 'ineligible' ending accepts it. Its
// historical verification, its acceptance and its record are untouched; a later intact finding restores eligibility and
// creates nothing.
export const doubted = (h) => '((SELECT rd.outcome FROM coord_artifact_rechecks AS rd '
  + `WHERE rd.verification_id = ${expr(`${h}.id`)} ORDER BY rd.n DESC LIMIT 1) IS 'uncertain')`;
export const integrityClear = (l) => 'NOT EXISTS (SELECT 1 FROM coord_publication_evidence AS ie '
  + 'JOIN coord_artifact_verifications AS ih ON ih.id = ie.verification_id '
  + `WHERE ie.request_event = ${expr(`${l}.request_event`)} AND ${doubted('ih')})`;

// Expected state (§10.1), counts that only rise, never times. The moderation revision of a version: its review
// records (first reviews, supersessions, withdrawals), consents and consent withdrawals. The consent revision of
// (version, rid): that identity's consents to it and their withdrawals.
export const moderationRevision = (version) => '((SELECT count(*) FROM coord_reviews '
  + `WHERE version_id = ${expr(version)}) + (SELECT count(*) + count(withdrawn_at) FROM coord_consents `
  + `WHERE version_id = ${expr(version)}))`;
export const consentRevision = (version, rid) => '(SELECT count(*) + count(withdrawn_at) FROM coord_consents '
  + `WHERE version_id = ${expr(version)} AND rid = ${expr(rid)})`;

// (008E.4) What a domain may further require of a decision (coord-domains.js `requires`): the kernel's condition and
// refusal for each entry, never the domain's, written twice. `check` joins the decision's guard after every kernel check,
// so a requirement only refuses; it reads the decision's project p, version v and the authority row a of the grant the
// decider names (coord-decisions.js), now. `held` states the same requirement again, independently, of what the decision
// stored: this attempt's decision row d, its version dv and project dp. The decision's post-conditions require it before
// commit, so a guard that omits the check aborts the batch instead of committing.
//   assigned_decider       the decider acts under a steward grant of the project itself, never a kind-wide one. held:
//                          d's grant is a project grant (grant ids are unique across kind and project grants, 0006; 0008
//                          makes it the decider's effective steward grant over the version's project)
//   participating_creator  an acceptance only while the version's creator is the project's owner or a live member
const AT_DECISION = Object.freeze({
  assigned_decider: Object.freeze({
    check: Object.freeze({ error: 'decider_unassigned', sql: "a.source IS 'project'" }),
    held: 'EXISTS (SELECT 1 FROM coord_project_roles AS dg WHERE dg.id = d.grant_id)' }),
  participating_creator: Object.freeze({
    check: Object.freeze({ error: 'creator_departed', sql: "(@outcome <> 'accept' "
      + 'OR p.owner IS v.created_by OR EXISTS (SELECT 1 FROM coord_memberships AS cm WHERE cm.project_id = p.id '
      + 'AND cm.rid = v.created_by AND cm.ended_at IS NULL))' }),
    held: "(d.outcome <> 'accept' OR dp.owner IS dv.created_by OR EXISTS (SELECT 1 FROM coord_memberships AS dm "
      + 'WHERE dm.project_id = dp.id AND dm.rid = dv.created_by AND dm.ended_at IS NULL))' }),
});

// The domain's requirements, in this fixed order, whatever order the domain listed them in. A TypeError for a
// requirement with no condition here, so an unknown one never goes unchecked.
function applicable(domain) {
  if (!domain.requires.every((r) => Object.hasOwn(AT_DECISION, r))) throw new TypeError('an unknown requirement');
  return Object.keys(AT_DECISION).filter((r) => domain.requires.includes(r)).map((r) => AT_DECISION[r]);
}

// The domain's requirements of a decision as guard checks.
export const decisionRequirements = (domain) => applicable(domain).map((r) => r.check);

// This attempt's decision row d, with its version dv, subject ds and project dp, as stored.
const DECIDED = 'SELECT 1 FROM coord_decisions AS d JOIN coord_events AS ev ON ev.id = d.decide_event '
  + 'JOIN coord_versions AS dv ON dv.id = d.version_id JOIN coord_subjects AS ds ON ds.id = dv.subject_id '
  + 'JOIN coord_projects AS dp ON dp.id = ds.project_id WHERE ev.key = @key AND ev.attempt = @attempt';

// The same requirements as post-conditions: each holds of this attempt's decision as stored. The runner evaluates them
// only when the guard applied (coord-op.js), so a refusal or a replay never evaluates them.
export const requirementsHeld = (domain) => applicable(domain).map((r) => `EXISTS (${DECIDED} AND ${r.held})`);
