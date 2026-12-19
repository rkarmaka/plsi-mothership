// Scientific decisions (contracts/COORD.md §4.8, §10.1, §14; 008E.3; 008E Phase A D-E9, D-E10, D-E12). No route uses it
// yet. A decision is the one final scientific adjudication of one exact version: 'accept', 'revise' (a new version is
// needed for any further adjudication) or 'reject'. It is historical and immutable (migration 0008). It is not a
// publication, a permission to publish or distribute, an artifact verification or an external effect, and a later
// withdrawal of consent never changes it; current publication eligibility is 008F's.
// - Who: an identity with effective steward authority over the project through the exact grant it names (grant_id: a
//   steward grant of the project's kind or of the project), independent of the work (coord-eligibility.js: never the
//   project's owner or a contributor of any version of the subject, nor an identity the domain's conflicts exclude).
//   Membership, ownership, authorship and review confer no decision authority; several grants make one identity.
// - Only the undecided head version is decided; one decision per version, in the guard and in the database.
// - accept (the kernel's minimum, every kind; D-E12): at least the domain's `reviews` number (1 to 5) of distinct
//   identities other than the decider with a qualifying review, each current, 'ok', independent now and still
//   authorized through the exact grant it was made under (D-E10, decided 2026-12-16); the live consent, under an
//   agreement text the domain still accepts, of every identity whose consent the domain requires, each active and
//   unrestricted in the kind (D-E11); and, of a version that declares external artifacts (008F.3, F9), the current
//   verification of every reference, each named, with every counted review bound to exactly that set
//   (artifacts_unverified until each is verified). A current 'revise' or 'reject' review vetoes nothing (decided
//   2026-12-16): the decider adjudicates, and the moderation revision proves which reviews it saw. The decider's own
//   review never counts.
// - revise and reject: a reason from COORD.reasons.decision (decided 2026-12-16); no review or consent is counted.
// Exact state (§10.1). The request binds the version's moderation revision (`rev`: its review records, consents and
// consent withdrawals; a count that only rises, never a time) and the exact evidence it decides on: `reviews`, the ids
// of the qualifying reviews, `consents`, the ids of the counted consents, and `artifacts` (008F.3), the ids of the
// version's current verifications, each as strictly ascending ids (empty for revise and reject, and artifacts empty for
// a version declaring none). The guard requires the revision unchanged and each list equal to the qualifying, counted
// or current set now, inside the transaction: a replaced or invalidated verification, a supersession, withdrawal or new
// review, a new, replaced or withdrawn consent, a reviewer's or consenter's lost authority, standing or independence,
// or a competing decision all make an unresolved request state_changed or already_decided, never a decision on evidence
// its decider did not intend. Each value is in the fingerprint.
// Atomicity: one protected change (coord-op.js) in the kind's scope writes the evidence rows (one statement), then the
// decision row, which migration 0008 makes seal them; the post-conditions require exactly the named evidence and the
// decision's fields before commit. Statements: 7 (two effects), and 2 more for each domain record (below) and for
// the artifact evidence of an acceptance naming verifications (008F.3: 9, 11 or 13).
// Domain integration (008E.4, COORD §4.9). After every kernel check the guard checks the domain's requirements
// (coord-eligibility.js decisionRequirements: kernel conditions, so they only refuse), and the post-conditions require
// each again, written independently, of the decision as stored (requirementsHeld), so a guard that omitted one aborts
// the batch before commit instead of committing a decision the domain forbids. After the decision row, each
// record the domain keeps of this outcome (coord-domains.js `records`, at most two) is one row that the kernel's
// INSERT writes into dom_<kind>_<table>, from this attempt's event and decision row only: the event and the decision
// (provenance), the project and the version (scope), and the fields the domain chose. Its count is asserted (1), and
// before commit the post-conditions require exactly one row of this event or decision in that table, holding the
// decision's values; any failure aborts the decision with it. Statements: 7, 9 or 11, and with artifact evidence 9, 11
// or 13, within the 16 (008F Phase A F18; no outbox in a decision). A replay writes no record.
// Replays (§10.1): the identical request after a commit is answered from its event while the runner's checks hold and
// the grant it names still gives the caller steward authority over the project. The revision, the evidence, the
// version's state and the independence it consumed are never replay checks, so a committed decision is acknowledged
// after a consent is withdrawn; a replay writes nothing, never a second decision or other evidence.
import { COORD } from './config.js';
import { CURRENT, answered, protectedChange } from './coord-op.js';
import { parseNonce } from './coord-codes.js';
import { exactly } from './coord-fields.js';
import { idList, isId, newId } from './coord-ids.js';
import { domainFor } from './coord-domains.js';
import { HEAD, UNDECIDED, VERIFIED, counted, currentVerifications, decisionRequirements, independent,
  moderationRevision, participants, qualifying, requirementsHeld, sameSet, versionOf } from './coord-eligibility.js';
import { actorCheck } from './research-auth.js';

const KIND = /^[a-z][a-z0-9_]{0,31}$/;
const REASON = /^[a-z_]{1,32}$/; // migration 0008's format of a reason code
const OUTCOMES = Object.freeze(['accept', 'revise', 'reject']);
// The most ids one evidence list holds: a list travels as one bound value of at most 1 KiB (D11), 37 bytes an id.
export const MAX_EVIDENCE = 25;
const revision = (n) => Number.isSafeInteger(n) && n >= 0; // §10.1: a safe non-negative integer
const refusal = (error) => answered({ ok: false, outcome: 'refused', error });

const FIELDS = Object.freeze(['kind', 'project_id', 'version_id', 'outcome', 'reason', 'grant_id', 'rev', 'reviews',
  'consents', 'artifacts', 'nonce']);

// An evidence list (coord-ids.js idList): strictly ascending ids of a prefix, at most MAX_EVIDENCE.
const evidenceList = (x, prefix) => idList(x, prefix, MAX_EVIDENCE);
const accepting = (sql) => `(@outcome <> 'accept' OR ${sql})`;
const THIS = 'ev.key = @key AND ev.attempt = @attempt';
// This attempt's evidence rows, as x; its artifact evidence rows (008F.3), as y.
const EVIDENCE = `coord_decision_evidence AS x JOIN coord_events AS ev ON x.decide_event = ev.id WHERE ${THIS}`;
const ARTIFACTS = `coord_decision_artifacts AS y JOIN coord_events AS ev ON y.decide_event = ev.id WHERE ${THIS}`;

// (008E.4) The fields a domain record may keep besides its provenance and scope: what the INSERT writes, from the
// decision row d, and what the post-condition expects, from the request.
const KEPT = Object.freeze({
  subject_id: ['(SELECT dv.subject_id FROM coord_versions AS dv WHERE dv.id = d.version_id)',
    '(SELECT subject_id FROM coord_versions WHERE id = @version_id)'],
  digest: ['(SELECT dv.digest FROM coord_versions AS dv WHERE dv.id = d.version_id)',
    '(SELECT digest FROM coord_versions WHERE id = @version_id)'],
  outcome: ['d.outcome', '@outcome'],
});
// The domain's records of this outcome: for each, its effect and its two post-conditions.
function recorded(domain, outcome) {
  const kept = domain.records.filter((r) => r.on.includes(outcome)).map((r) => [`dom_${domain.kind}_${r.table}`,
    r.record]);
  return {
    effects: kept.map(([table, fields]) => ({ rows: 1, sql: `INSERT INTO ${table} (decide_event, decision_id, `
      + `project_id, version_id${fields.map((f) => `, ${f}`).join('')}) SELECT ev.id, d.id, ev.project_id, d.version_id`
      + `${fields.map((f) => `, ${KEPT[f][0]}`).join('')} FROM coord_decisions AS d, ${CURRENT} `
      + 'AND d.decide_event = ev.id' })),
    post: kept.flatMap(([table, fields]) => [`(SELECT count(*) FROM ${table} AS dr WHERE dr.decide_event = @event_id `
      + 'OR dr.decision_id = @decision_id) = 1',
    `EXISTS (SELECT 1 FROM ${table} AS dr WHERE dr.decide_event = @event_id AND dr.decision_id = @decision_id `
      + 'AND dr.project_id = @project_id AND dr.version_id = @version_id'
      + `${fields.map((f) => ` AND dr.${f} = ${KEPT[f][1]}`).join('')})`]),
  };
}

// (009B; 009A finding L2) The domain's acceptance policy, stated again over what this decision stored, so the guard is
// not its only statement (COORD §4.9): the decider is independent under the kernel's exclusions and the domain's
// conflicts; and for an acceptance, its review evidence names at least the domain's number of distinct reviewers, each
// independent likewise, and its consent evidence holds a consent, under an agreement text the domain accepts, of every
// identity whose consent the domain requires. Migrations 0008 and 0010 check the kernel's part of these again.
const AT = 'FROM coord_projects AS p JOIN coord_versions AS v ON v.id = @version_id WHERE p.id = @project_id';
const REVIEWED = 'FROM coord_decision_evidence AS x JOIN coord_events AS ev ON x.decide_event = ev.id '
  + `JOIN coord_reviews AS w ON w.id = x.review_id WHERE ${THIS}`;
const policyHeld = (domain) => [
  `EXISTS (SELECT 1 ${AT} AND ${independent(domain, '@actor_rid')})`,
  `(@outcome <> 'accept' OR (SELECT count(DISTINCT w.reviewer) ${REVIEWED}) >= @minimum)`,
  `NOT EXISTS (SELECT 1 ${REVIEWED} AND EXISTS (SELECT 1 ${AT} AND NOT ${independent(domain, 'w.reviewer')}))`,
  `(@outcome <> 'accept' OR EXISTS (SELECT 1 ${AT} AND NOT EXISTS (SELECT 1 FROM (${participants(domain)}) AS need `
    + 'WHERE NOT EXISTS (SELECT 1 FROM coord_decision_evidence AS ce '
    + 'JOIN coord_events AS ev ON ce.decide_event = ev.id '
    + `JOIN coord_consents AS cn ON cn.id = ce.consent_id WHERE ${THIS} AND cn.rid = need.rid `
    + 'AND cn.agreement IN (SELECT value FROM json_each(@agreements))))))'];

// Decides a version. input: {kind, project_id, version_id, outcome, reason, grant_id, rev, reviews, consents,
// artifacts, nonce}, exactly: reason '' for accept, a reason code otherwise; reviews, consents and artifacts the
// evidence ids, all [] unless accepting. Before any store call: bad_request (form, a malformed field, an outcome other
// than accept, revise, reject, a reason for accept or none otherwise, evidence that is not ascending distinct ids or is
// given for revise or reject), then reason_unsupported (not in COORD.reasons.decision), then kind_unsupported. Then the
// runner's refusals, then, in order: not_steward (the grant is not the caller's effective steward grant over the
// project, also when there is no such project, so a non-steward learns nothing about projects; also on a replay);
// project_not_found; version_not_found (unknown, or not of the project); not_independent; already_decided;
// version_superseded; artifacts_unverified (accepting a version a reference of which has no current verification);
// state_changed (the moderation revision, or an evidence list that is not the qualifying, counted or current set now);
// reviews_insufficient; consent_missing; id_collision; then the domain's requirements, in the kernel's order (008E.4):
// decider_unassigned, creator_departed. A requirement is never checked on a replay. A requirement the guard failed to
// check, but that the decision breaks, aborts it before commit: outcome_unknown, nothing written. External on success:
// {ok, replay, kind, project_id, version_id, decision_id, outcome}.
export async function decideVersion(binding, domains, cred, input) {
  if (!exactly(input, FIELDS)) return refusal('bad_request');
  const { kind, project_id: projectId, version_id: versionId, outcome, reason, grant_id: grantId, rev, nonce } = input;
  const reviews = evidenceList(input.reviews, 'w');
  const consents = evidenceList(input.consents, 'n');
  const artifacts = evidenceList(input.artifacts, 'h');
  const accept = outcome === 'accept';
  if (typeof kind !== 'string' || !KIND.test(kind) || !isId('p', projectId) || !isId('v', versionId)
    || !OUTCOMES.includes(outcome) || typeof reason !== 'string' || (accept ? reason !== '' : !REASON.test(reason))
    || !isId('g', grantId) || !revision(rev) || reviews === null || consents === null || artifacts === null
    || (!accept && (reviews.length || consents.length || artifacts.length)) || parseNonce(nonce) === null) {
    return refusal('bad_request');
  }
  if (!accept && !COORD.reasons.decision.includes(reason)) return refusal('reason_unsupported');
  const domain = domainFor(domains, kind);
  if (!domain) return refusal('kind_unsupported');
  const evidence = { reviews: JSON.stringify(reviews), consents: JSON.stringify(consents) };
  // The artifact list joins the fingerprint only when it names any, so an artifact-free decision's is as before.
  const material = artifacts.length ? { artifacts: JSON.stringify(artifacts) } : {};
  const records = recorded(domain, outcome);
  const result = await protectedChange(binding, {
    action: 'decide', by: actorCheck(cred, { scope: 'kind', kind }), nonce,
    params: { project_id: projectId, version_id: versionId, outcome, reason, grant_id: grantId, rev, ...evidence,
      ...material },
    values: { project_id: projectId, version_id: versionId, outcome, reason, grant_id: grantId, rev, ...evidence,
      artifacts: JSON.stringify(artifacts), artifact_count: artifacts.length,
      review_count: reviews.length, consent_count: consents.length, minimum: domain.reviews,
      agreements: JSON.stringify(domain.agreements), decision_id: newId('k') },
    from: ['LEFT JOIN coord_projects AS p ON p.id = @project_id AND p.kind = @scope_kind',
      'LEFT JOIN coord_project_authority AS a ON a.grant_id = @grant_id AND a.rid = @actor_rid '
        + "AND a.project_id = @project_id AND a.kind = @scope_kind AND a.role = 'steward'",
      versionOf('@version_id')],
    event: { project_id: 'p.id', version_id: 'v.id', decision_id: '@decision_id', grant_id: 'a.grant_id',
      role: 'a.role' },
    checks: [
      { error: 'not_steward', sql: 'a.grant_id IS NOT NULL', replay: true },
      { error: 'project_not_found', sql: 'p.id IS NOT NULL' },
      { error: 'version_not_found', sql: 'v.id IS NOT NULL' },
      { error: 'not_independent', sql: independent(domain, '@actor_rid') },
      { error: 'already_decided', sql: UNDECIDED },
      { error: 'version_superseded', sql: HEAD },
      { error: 'artifacts_unverified', sql: accepting(VERIFIED) },
      { error: 'state_changed', sql: `${moderationRevision('v.id')} = @rev` },
      { error: 'state_changed', sql: accepting(`${sameSet('@reviews', qualifying(domain))} `
        + `AND ${sameSet('@consents', counted(domain))} AND ${sameSet('@artifacts', currentVerifications('v.id'))}`) },
      { error: 'reviews_insufficient', sql: accepting(`(SELECT count(DISTINCT reviewer) FROM (${qualifying(domain)})) `
        + '>= @minimum') },
      { error: 'consent_missing', sql: accepting(`NOT EXISTS (SELECT 1 FROM (${participants(domain)}) AS need `
        + `WHERE NOT EXISTS (SELECT 1 FROM (${counted(domain)}) AS given WHERE given.rid = need.rid))`) },
      { error: 'id_collision', sql: 'NOT EXISTS (SELECT 1 FROM coord_decisions WHERE id = @decision_id)' },
      ...decisionRequirements(domain)],
    effects: [
      { rows: reviews.length + consents.length, sql: 'INSERT INTO coord_decision_evidence (decide_event, review_id, '
        + `consent_id) SELECT ev.id, j.value, NULL FROM json_each(@reviews) AS j, ${CURRENT} `
        + `UNION ALL SELECT ev.id, NULL, k.value FROM json_each(@consents) AS k, ${CURRENT}` },
      // (008F.3) The verifications an acceptance counts, before the decision row, which seals them.
      ...(artifacts.length ? [{ rows: artifacts.length, sql: 'INSERT INTO coord_decision_artifacts (decide_event, '
        + `verification_id) SELECT ev.id, j.value FROM json_each(@artifacts) AS j, ${CURRENT}` }] : []),
      { rows: 1, sql: 'INSERT INTO coord_decisions (id, version_id, decider, grant_id, outcome, reason, rev, reviews, '
        + 'consents, decided_at, decide_event) SELECT ev.decision_id, ev.version_id, ev.actor, ev.grant_id, @outcome, '
        + `nullif(@reason, ''), @rev, @review_count, @consent_count, ev.at, ev.id FROM ${CURRENT}` },
      ...records.effects],
    // Before commit: this event's decision is the caller's, of the version, with the outcome, reason, grant, revision
    // and counts requested, at the event's time; its evidence is exactly the named reviews and consents, and its
    // artifact evidence exactly the named verifications, each a current one of the version, one per declared
    // reference of an acceptance (none otherwise); it meets the domain's requirements and (009B) its acceptance
    // policy; and the domain's records of it are exact.
    post: [
      'EXISTS (SELECT 1 FROM coord_decisions AS d JOIN coord_events AS ev ON d.decide_event = ev.id '
        + `WHERE ${THIS} AND d.id = @decision_id AND d.version_id = @version_id AND d.decider = @actor_rid `
        + "AND d.grant_id = @grant_id AND d.outcome = @outcome AND d.reason IS nullif(@reason, '') AND d.rev = @rev "
        + 'AND d.reviews = @review_count AND d.consents = @consent_count AND d.decided_at = ev.at)',
      `(SELECT count(*) FROM ${EVIDENCE} AND x.review_id IS NOT NULL) = @review_count`,
      `(SELECT count(*) FROM ${EVIDENCE} AND x.consent_id IS NOT NULL) = @consent_count`,
      `NOT EXISTS (SELECT 1 FROM json_each(@reviews) AS j WHERE NOT EXISTS (SELECT 1 FROM ${EVIDENCE} `
        + 'AND x.review_id = j.value))',
      `NOT EXISTS (SELECT 1 FROM json_each(@consents) AS k WHERE NOT EXISTS (SELECT 1 FROM ${EVIDENCE} `
        + 'AND x.consent_id = k.value))',
      `(SELECT count(*) FROM ${ARTIFACTS}) = @artifact_count`,
      `NOT EXISTS (SELECT 1 FROM json_each(@artifacts) AS j WHERE NOT EXISTS (SELECT 1 FROM ${ARTIFACTS} `
        + 'AND y.verification_id = j.value))',
      `(SELECT count(*) FROM ${ARTIFACTS} AND EXISTS (SELECT 1 FROM coord_artifact_verifications AS yh `
        + 'WHERE yh.id = y.verification_id AND yh.version_id = @version_id AND yh.invalidated_at IS NULL)) '
        + "= CASE WHEN @outcome = 'accept' THEN (SELECT artifacts FROM coord_versions WHERE id = @version_id) "
        + 'ELSE 0 END',
      ...requirementsHeld(domain),
      ...policyHeld(domain),
      ...records.post,
    ],
  });
  return answered(result, result.ok ? { replay: result.outcome === 'replayed', kind: result.event.kind,
    project_id: result.event.project_id, version_id: result.event.version_id,
    decision_id: result.event.decision_id, outcome } : {});
}
