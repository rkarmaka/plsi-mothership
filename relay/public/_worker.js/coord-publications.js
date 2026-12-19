// Publication authorization (contracts/COORD.md §4.13; 008F Phase A F11 to F13, F16, P1 to P9; 008F.4, decided
// 2026-12-18). No route uses it yet, and nothing here calls a provider.
// - Historical and current. A decision is a historical scientific adjudication and never a permission to publish. A
//   publication (l_, migration 0011) is a separate, explicit authorization of one exact accepted version, never
//   created by the decision and never restored automatically: by a later consent, a reinstatement, a lifted
//   restriction or an intact recheck. Each ending is final; a replacement is a new request and a new record.
// - Who (decided 2026-12-18): an identity acting under an exact effective steward grant covering the project (a grant
//   of its kind or of the project, named, recorded). Authorship, membership and ownership publish nothing; an executor
//   cannot (its credential runs only execution). The domain must allow publication (coord-domains.js `publication`).
// - Current eligibility, inside the transaction: the named decision is the version's acceptance (P1); no later version
//   of the subject is accepted (P2); the version has no live publication (P6); none of the verifications the
//   acceptance bound has been invalidated (a lost one is never replaced on the old decision: a new version and
//   adjudication); the version's moderation revision, the counted consents (live, for publication, under an agreement
//   text the domain accepts now, by required participants active and unrestricted in the kind: replacement consents
//   included, F15), the acceptance's verifications and the subject's live publication are exactly those the request
//   names (state_changed otherwise, P9); every required participant's consent counted (P4); each verification's latest
//   finding not uncertain (coord-rechecks.js) and observed intact within COORD.publication.fresh (P5, 24 hours): a
//   doubted or stale one fails closed.
// - Atomically, in one batch: the kind's next projection generation; the end of the subject's earlier live publication
//   (superseded, P7; decided 2026-12-18: the newer version's publication ends it, not its creation or acceptance); the
//   evidence rows; the publication; its outbox (coord-effects.js): one snapshot_share per counted verification when
//   the domain exposes files, one snapshot_unshare per verification of the superseded publication when it exposed
//   files, and the generation's projection_sync.
// - withdrawPublication: any identity acting under an effective steward grant covering the project ends the exact
//   publication it names (F13): withdrawn, or restore (the restore runbook, Phase A §8.4), or (decided 2026-12-18)
//   ineligible: the corrective ending of a live publication no longer currently eligible by standing, accepted only
//   while one of its sealed consenters is suspended, revoked or restricted in the kind (coord-eligibility.js
//   goodStanding; migration 0011 checks it again), or (009B, decided 2026-12-18) while a verification it sealed has an
//   unresolved uncertain finding (integrityClear; migration 0012 checks it again). A standing change itself ends
//   nothing and fans out to nothing: the record stays live while serving, the projection and its shares leave it out,
//   and this ending, one publication per call, removes what was already shared. It is the terminal path when a consenter is revoked. Nothing restores it: a
//   lifted restriction or a reinstatement leaves it ended; a new request is a new record. A stale withdrawal of an
//   ended publication is publication_ended and writes nothing; it never ends a replacement, which has another id.
// - ending(): the statements every other ending shares (coord-consent.js, coord-snapshots.js): the generation, the
//   end, the corrective outbox, before the change's own mutation (migration 0011 refuses a consent withdrawal or an
//   invalidation while a live publication still counts it).
// Exact state (§10.1): ids, the moderation revision, the evidence lists and the expected superseded publication are in
// the fingerprint and compared inside the transaction. Replays: answered from the event while the runner's checks hold
// and the named grant still covers the project; nothing consumed is checked again; a replay writes nothing. Statements:
// request 13 (five effects), withdrawal 9 (three).
import { COORD } from './config.js';
import { CURRENT, answered, protectedChange } from './coord-op.js';
import { parseNonce } from './coord-codes.js';
import { exactly } from './coord-fields.js';
import { idList, isId, newId } from './coord-ids.js';
import { domainFor } from './coord-domains.js';
import { publicationOutbox } from './coord-effects.js';
import { LATEST_ACCEPTED, counted, doubted, goodStanding, integrityClear, moderationRevision, participants, sameSet,
  versionOf } from './coord-eligibility.js';
import { observedAt } from './coord-rechecks.js';
import { actorCheck } from './research-auth.js';

const KIND = /^[a-z][a-z0-9_]{0,31}$/;
const MAX_EVIDENCE = 25;
const REASONS = Object.freeze(['withdrawn', 'restore', 'ineligible']);
const refusal = (error) => answered({ ok: false, outcome: 'refused', error });
const revision = (n) => Number.isSafeInteger(n) && n >= 0;
const FIELDS = Object.freeze({
  request: Object.freeze(['kind', 'project_id', 'version_id', 'decision_id', 'grant_id', 'rev', 'consents',
    'artifacts', 'supersedes', 'nonce']),
  withdraw: Object.freeze(['kind', 'publication_id', 'grant_id', 'reason', 'nonce']),
});
const THIS = 'ev.key = @key AND ev.attempt = @attempt';
const GENERATION_OF_EVENT = '(SELECT g.generation FROM coord_projection_generations AS g WHERE g.create_event = ev.id)';

// The live publication that counts a consent or a verification (a column of the joined row), for the event's
// publication_id: the one a consent withdrawal or an invalidation ends, or NULL.
export const liveCounting = (column, value) => {
  if (!['consent_id', 'verification_id'].includes(column) || !/^[a-z][a-z0-9_]*\.[a-z_]+$/.test(value)) {
    throw new TypeError('a counted column and a row column');
  }
  return `(SELECT lc.id FROM coord_publications AS lc JOIN coord_publication_evidence AS lce `
    + `ON lce.request_event = lc.request_event WHERE lce.${column} = ${value} AND lc.ended_at IS NULL)`;
};

// The kind's next generation, written by this attempt's event; when `only` (SQL over ev), only if it holds. Also the
// first statement of a projection refresh (coord-generations.js).
export const generation = (only) => ({ rows: only ? `(SELECT count(*) FROM ${CURRENT} AND ${only})` : 1,
  sql: 'INSERT INTO coord_projection_generations (kind, generation, create_event, created_at) SELECT ev.kind, '
    + '1 + coalesce((SELECT max(g.generation) FROM coord_projection_generations AS g WHERE g.kind = ev.kind), 0), '
    + `ev.id, ev.at FROM ${CURRENT}${only ? ` AND ${only}` : ''}` });
// The end of the live publication `target` (SQL over ev and bound values; NULL ends nothing), for `reason` (SQL).
const end = (target, reason) => ({ rows: `(SELECT count(*) FROM ${CURRENT} AND (${target}) IS NOT NULL)`,
  sql: `UPDATE coord_publications SET ended_at = ev.at, end_event = ev.id, end_reason = ${reason}, `
    + `closed_gen = ${GENERATION_OF_EVENT} FROM ${CURRENT} AND coord_publications.id = (${target}) `
    + 'AND coord_publications.ended_at IS NULL' });
// Before commit: this event wrote exactly `generations` generations (SQL), each the next of its kind.
export const generated = (generations) => [
  `(SELECT count(*) FROM coord_projection_generations AS g, ${CURRENT} AND g.create_event = ev.id) = ${generations}`,
  `NOT EXISTS (SELECT 1 FROM coord_projection_generations AS g, ${CURRENT} AND g.create_event = ev.id `
    + 'AND (g.kind IS NOT ev.kind OR g.created_at IS NOT ev.at OR g.generation <> 1 + coalesce((SELECT '
    + 'max(o.generation) FROM coord_projection_generations AS o WHERE o.kind = g.kind AND o.create_event <> ev.id), 0)))'];
// ... and ended exactly the target, for the reason, at its generation.
const ended = (target, reason, generations) => [...generated(generations),
  `(SELECT count(*) FROM coord_publications AS e, ${CURRENT} AND e.end_event = ev.id) `
    + `= (SELECT count(*) FROM ${CURRENT} AND (${target}) IS NOT NULL)`,
  `NOT EXISTS (SELECT 1 FROM coord_publications AS e, ${CURRENT} AND e.end_event = ev.id AND (e.id IS NOT (${target}) `
    + `OR e.ended_at IS NOT ev.at OR e.end_reason IS NOT ${reason} OR e.closed_gen IS NOT ${GENERATION_OF_EVENT}))`];

// The ending a consent withdrawal or an invalidation carries: the publication its event names (ev.publication_id,
// from liveCounting), for `reason`, with its corrective outbox `box` (publicationOutbox or removalOutbox, coord-
// effects.js). Returns {values, checks, effects, post} for the change to add, its effects before its own mutation.
// Statements: 6 (three effects), writing nothing when the event names no publication.
export function ending(box, reason) {
  const target = 'ev.publication_id';
  return Object.freeze({ values: box.values, checks: box.checks,
    effects: [generation('ev.publication_id IS NOT NULL'), end(target, `'${reason}'`), box.effect],
    post: [...ended(target, `'${reason}'`, `(SELECT count(*) FROM ${CURRENT} AND ev.publication_id IS NOT NULL)`),
      ...box.post] });
}

const list = (x, prefix) => idList(x, prefix, MAX_EVIDENCE);
// The acceptance d's verifications (008F.3), as a SELECT of ids.
const BOUND = 'SELECT da.verification_id AS id FROM coord_decision_artifacts AS da WHERE da.decide_event = d.decide_event';
const LIVE_OF_SUBJECT = '(SELECT sl.id FROM coord_publications AS sl WHERE sl.subject_id = v.subject_id '
  + 'AND sl.ended_at IS NULL)';

// Every consent the domain requires is among the evidence this event's publication sealed, written from the stored
// rows (the guard's consent_missing, stated again, so a guard that omitted it aborts the batch instead of publishing).
const consentsHeld = (domain) => {
  const need = { owner: 'SELECT hj.owner AS rid WHERE hj.owner IS NOT NULL',
    contributors: 'SELECT hk.rid AS rid FROM coord_version_contributors AS hk WHERE hk.version_id = hp.version_id' };
  if (!domain.consent.length) return [];
  return [`NOT EXISTS (SELECT 1 FROM coord_publications AS hp JOIN coord_projects AS hj ON hj.id = hp.project_id, `
    + `${CURRENT} AND hp.request_event = ev.id AND EXISTS (SELECT 1 FROM (${domain.consent.map((c) => need[c])
      .join(' UNION ')}) AS need WHERE NOT EXISTS (SELECT 1 FROM coord_publication_evidence AS he `
    + 'JOIN coord_consents AS hc ON hc.id = he.consent_id WHERE he.request_event = ev.id AND hc.rid = need.rid '
    + 'AND hc.agreement IN (SELECT value FROM json_each(@agreements)))))'];
};

// Requests the publication of an accepted version. domains: a registry (coord-domains.js). cred: from credential().
// input: exactly FIELDS.request: decision_id the version's acceptance; grant_id the caller's steward grant; rev the
// version's moderation revision; consents and artifacts the evidence ids, strictly ascending (artifacts: the
// acceptance's verifications, [] for an artifact-free version); supersedes the subject's live publication the caller
// expects this one to end, or null. Before any store call: bad_request, kind_unsupported, publication_unsupported (the
// domain publishes nothing). Then the runner's refusals, then, in order: not_steward (also on a replay; also when there
// is no such project, so a non-steward learns nothing); project_not_found; version_not_found; not_accepted (no such
// decision, or not the version's acceptance); version_superseded (a later version is accepted); publication_exists (the
// version has a live publication); integrity_lost (a verification the acceptance bound is invalidated: a new version is
// needed); state_changed (revision, consents, verifications or the subject's live publication not as named);
// consent_missing; consent_required (009B: the domain requires nobody's consent of this version, so a publication
// would seal none; defineDomain refuses such a publishing domain, and migration 0012 refuses such a publication);
// integrity_uncertain (a verification whose latest finding is uncertain: recheck it intact first);
// integrity_stale (a verification not observed intact within COORD.publication.fresh: recheck first); id_collision.
// External on success: {ok, replay, kind, publication_id, version_id, superseded}.
export async function requestPublication(binding, domains, cred, input) {
  if (!exactly(input, FIELDS.request)) return refusal('bad_request');
  const consents = list(input.consents, 'n');
  const artifacts = list(input.artifacts, 'h');
  if (typeof input.kind !== 'string' || !KIND.test(input.kind) || !isId('p', input.project_id)
    || !isId('v', input.version_id) || !isId('k', input.decision_id) || !isId('g', input.grant_id)
    || !revision(input.rev) || consents === null || artifacts === null
    || !(input.supersedes === null || isId('l', input.supersedes)) || parseNonce(input.nonce) === null) {
    return refusal('bad_request');
  }
  const domain = domainFor(domains, input.kind);
  if (!domain) return refusal('kind_unsupported');
  if (domain.publication === 'none') return refusal('publication_unsupported');
  const { kind, project_id: projectId, version_id: versionId, decision_id: decisionId, grant_id: grantId, rev,
    supersedes, nonce } = input;
  const box = publicationOutbox({ opens: true });
  const evidence = { consents: JSON.stringify(consents), artifacts: JSON.stringify(artifacts) };
  const result = await protectedChange(binding, {
    action: 'publication_request', by: actorCheck(cred, { scope: 'kind', kind }), nonce,
    params: { project_id: projectId, version_id: versionId, decision_id: decisionId, grant_id: grantId, rev,
      ...evidence, ...(supersedes ? { supersedes } : {}) },
    values: { project_id: projectId, version_id: versionId, decision_id: decisionId, grant_id: grantId, rev,
      ...evidence, consent_count: consents.length, artifact_count: artifacts.length, supersedes,
      exposure: domain.publication, agreements: JSON.stringify(domain.agreements), fresh: COORD.publication.fresh,
      publication_id: newId('l'), ...box.values },
    from: ['LEFT JOIN coord_projects AS p ON p.id = @project_id AND p.kind = @scope_kind',
      'LEFT JOIN coord_project_authority AS a ON a.grant_id = @grant_id AND a.rid = @actor_rid '
        + "AND a.project_id = @project_id AND a.kind = @scope_kind AND a.role = 'steward'",
      versionOf('@version_id'),
      'LEFT JOIN coord_decisions AS d ON d.id = @decision_id AND d.version_id = v.id'],
    event: { publication_id: '@publication_id', grant_id: 'a.grant_id', role: 'a.role' },
    checks: [
      { error: 'not_steward', sql: 'a.grant_id IS NOT NULL', replay: true },
      { error: 'project_not_found', sql: 'p.id IS NOT NULL' },
      { error: 'version_not_found', sql: 'v.id IS NOT NULL' },
      { error: 'not_accepted', sql: "d.id IS NOT NULL AND d.outcome = 'accept'" },
      { error: 'version_superseded', sql: LATEST_ACCEPTED },
      { error: 'publication_exists', sql: 'NOT EXISTS (SELECT 1 FROM coord_publications AS vl '
        + 'WHERE vl.version_id = v.id AND vl.ended_at IS NULL)' },
      { error: 'integrity_lost', sql: `NOT EXISTS (SELECT 1 FROM (${BOUND}) AS b JOIN coord_artifact_verifications `
        + 'AS bh ON bh.id = b.id WHERE bh.invalidated_at IS NOT NULL)' },
      { error: 'state_changed', sql: `${moderationRevision('v.id')} = @rev AND ${sameSet('@consents', counted(domain))} `
        + `AND ${sameSet('@artifacts', BOUND)} AND ${LIVE_OF_SUBJECT} IS @supersedes` },
      { error: 'consent_missing', sql: `NOT EXISTS (SELECT 1 FROM (${participants(domain)}) AS need `
        + `WHERE NOT EXISTS (SELECT 1 FROM (${counted(domain)}) AS given WHERE given.rid = need.rid))` },
      { error: 'consent_required', sql: `EXISTS (SELECT 1 FROM (${participants(domain)}) AS anyone)` },
      { error: 'integrity_uncertain', sql: `NOT EXISTS (SELECT 1 FROM (${BOUND}) AS b `
        + `JOIN coord_artifact_verifications AS uh ON uh.id = b.id WHERE ${doubted('uh')})` },
      { error: 'integrity_stale', sql: `NOT EXISTS (SELECT 1 FROM (${BOUND}) AS b JOIN coord_artifact_verifications `
        + `AS fh ON fh.id = b.id WHERE ${observedAt('fh')} < clock.now - @fresh)` },
      { error: 'id_collision', sql: 'NOT EXISTS (SELECT 1 FROM coord_publications WHERE id = @publication_id)' },
      ...box.checks],
    effects: [
      generation(null),
      end('@supersedes', "'superseded'"),
      { rows: consents.length + artifacts.length, sql: 'INSERT INTO coord_publication_evidence (request_event, '
        + `version_id, consent_id, verification_id) SELECT ev.id, @version_id, j.value, NULL FROM json_each(@consents) `
        + `AS j, ${CURRENT} UNION ALL SELECT ev.id, @version_id, NULL, k.value FROM json_each(@artifacts) AS k, `
        + `${CURRENT}` },
      { rows: 1, sql: 'INSERT INTO coord_publications (id, kind, project_id, subject_id, version_id, decision_id, '
        + 'exposure, requested_by, grant_id, rev, consents, artifacts, opened_gen, opened_at, request_event) '
        + 'SELECT ev.publication_id, ev.kind, @project_id, sv.subject_id, sv.id, @decision_id, @exposure, ev.actor, '
        + `ev.grant_id, @rev, @consent_count, @artifact_count, ${GENERATION_OF_EVENT}, ev.at, ev.id `
        + `FROM coord_versions AS sv, ${CURRENT} AND sv.id = @version_id` },
      box.effect],
    // Before commit: exactly the generation, the superseded end (if named), the evidence named, the publication as
    // requested, live, at this event's generation, its required consents held, and the outbox.
    post: [
      ...ended('@supersedes', "'superseded'", 1),
      'EXISTS (SELECT 1 FROM coord_publications AS l JOIN coord_events AS ev ON l.request_event = ev.id '
        + `JOIN coord_versions AS lv ON lv.id = l.version_id WHERE ${THIS} AND l.id = @publication_id `
        + 'AND l.id = ev.publication_id AND l.kind = ev.kind AND l.project_id = @project_id '
        + 'AND l.version_id = @version_id AND l.subject_id = lv.subject_id AND l.decision_id = @decision_id '
        + 'AND l.exposure = @exposure AND l.requested_by = @actor_rid AND l.grant_id = @grant_id AND l.rev = @rev '
        + 'AND l.consents = @consent_count AND l.consents >= 1 AND l.artifacts = @artifact_count '
        + 'AND l.opened_at = ev.at '
        + `AND l.opened_gen = ${GENERATION_OF_EVENT} AND l.ended_at IS NULL)`,
      `(SELECT count(*) FROM coord_publication_evidence AS x, ${CURRENT} AND x.request_event = ev.id) `
        + '= @consent_count + @artifact_count',
      `NOT EXISTS (SELECT 1 FROM coord_publication_evidence AS x, ${CURRENT} AND x.request_event = ev.id AND (`
        + 'x.version_id IS NOT @version_id OR (x.consent_id IS NOT NULL AND x.consent_id NOT IN (SELECT value '
        + 'FROM json_each(@consents))) OR (x.verification_id IS NOT NULL AND x.verification_id NOT IN (SELECT value '
        + 'FROM json_each(@artifacts)))))',
      ...consentsHeld(domain),
      ...box.post],
  });
  return answered(result, result.ok ? { replay: result.outcome === 'replayed', kind: result.event.kind,
    publication_id: result.event.publication_id, version_id: versionId, superseded: supersedes } : {});
}

// Ends an exact live publication. input: exactly FIELDS.withdraw: grant_id the caller's steward grant covering the
// publication's project; reason 'withdrawn', 'restore' or 'ineligible'. Before any store call: bad_request,
// kind_unsupported. Then the runner's refusals, then, in order: not_steward (also when there is no such publication in
// the kind, and on a replay); publication_ended (already ended: the first ending stands); publication_eligible
// ('ineligible' while every sealed consenter is in good standing and no sealed verification is doubted). External on
// success: {ok, replay, kind, publication_id, reason}.
export async function withdrawPublication(binding, domains, cred, input) {
  if (!exactly(input, FIELDS.withdraw) || typeof input.kind !== 'string' || !KIND.test(input.kind)
    || !isId('l', input.publication_id) || !isId('g', input.grant_id) || !REASONS.includes(input.reason)
    || parseNonce(input.nonce) === null) return refusal('bad_request');
  if (!domainFor(domains, input.kind)) return refusal('kind_unsupported');
  const { kind, publication_id: publicationId, grant_id: grantId, reason, nonce } = input;
  const box = publicationOutbox({ opens: false });
  const result = await protectedChange(binding, {
    action: 'publication_withdraw', by: actorCheck(cred, { scope: 'kind', kind }), nonce,
    params: { publication_id: publicationId, grant_id: grantId, reason },
    values: { publication_id: publicationId, grant_id: grantId, reason, ...box.values },
    from: ['LEFT JOIN coord_publications AS l ON l.id = @publication_id AND l.kind = @scope_kind',
      'LEFT JOIN coord_project_authority AS a ON a.grant_id = @grant_id AND a.rid = @actor_rid '
        + "AND a.project_id = l.project_id AND a.kind = @scope_kind AND a.role = 'steward'"],
    event: { publication_id: 'l.id', grant_id: 'a.grant_id', role: 'a.role' },
    checks: [{ error: 'not_steward', sql: 'a.grant_id IS NOT NULL', replay: true },
      { error: 'publication_ended', sql: 'l.ended_at IS NULL' },
      { error: 'publication_eligible', sql: `(@reason <> 'ineligible' OR NOT ${goodStanding('l')} `
        + `OR NOT ${integrityClear('l')})` }, ...box.checks],
    effects: [generation(null), end('ev.publication_id', '@reason'), box.effect],
    // Before commit: exactly that publication ended by this event, for the reason, at its generation, with its outbox;
    // an 'ineligible' one with a sealed consenter not in good standing or a sealed verification doubted.
    post: [...ended('ev.publication_id', '@reason', 1),
      `EXISTS (SELECT 1 FROM coord_publications AS e, ${CURRENT} AND e.id = @publication_id AND e.end_event = ev.id `
        + `AND (@reason <> 'ineligible' OR NOT ${goodStanding('e')} OR NOT ${integrityClear('e')}))`,
      ...box.post],
  });
  return answered(result, result.ok ? { replay: result.outcome === 'replayed', kind: result.event.kind,
    publication_id: result.event.publication_id, reason } : {});
}
