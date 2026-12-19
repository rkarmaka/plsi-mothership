// The transactional outbox (contracts/COORD.md §4.10; 008F Phase A F4, F5 and F18; 008F.1): the fixed kernel list of
// external effect types, and the one statement that writes a producing change's effects inside that change's own batch.
// No route uses it. Migration 0009 registers no producer; migration 0010 (008F.3) registers subject_create and
// version_create (coord-subjects.js) and artifact_verify (coord-artifacts.js) as the producers of artifact_snapshot,
// and the database refuses every other effect until a later reviewed migration registers its producer. The 008F.1 and
// 008F.2 tests also use it through labelled synthetic producers.
//
// An effect is intent, not execution: a row saying that one exact external operation should take place, written by the
// protected change that authorizes it, atomically with that change. Everything in the row is copied by this statement
// from authoritative rows (the producing event and the version's stored content): no request field, domain choice or
// executor report becomes a parameter, and no effect holds a credential, a secret, an email address, a URL to fetch or
// an instruction. Its id is random (D-E5), drawn here from the platform CSPRNG, and is the effect's stable internal
// idempotency identity across every attempt; whether a provider can also use it as a native idempotency key is a
// question for that provider's adapter (008F.2 and later), never assumed here.
// (008F.4) Publication effects: publicationOutbox() writes, in one statement, a change's shares (the publication its
// event opened, when it exposes files), unshares (the publication its event ended, likewise) and the sync of the
// generation its event wrote, each copied from the publication, its sealed evidence and the generation record. The
// same statement, branded removal-only (removalOutbox), is the one way an executor's change writes effects: an
// integrity invalidation's unshares and sync (coord-snapshots.js; migration 0011). APPLICABLE, FREE and ELIGIBLE are
// each type's conditions at claim (coord-execution.js), stated again by migration 0011.
import { CURRENT, removalOnly } from './coord-op.js';
import { newId } from './coord-ids.js';
import { goodStanding, integrityClear } from './coord-eligibility.js';

export const EFFECT_TYPES = Object.freeze(['artifact_snapshot', 'projection_sync', 'snapshot_share',
  'snapshot_unshare']);
// The snapshot ids of one statement travel as one bound list of at most 1 KiB: 25 ids. A new version declares at most
// 25 references (008F.3: coord-content.js, migration 0010); for an older version declaring more, a statement that
// would write more snapshots than it has ids fails its count assertion, so its change aborts whole.
export const MAX_SNAPSHOTS = 25;

const COLUMNS = 'id, type, kind, project_id, subject_id, version_id, artifact, locator, expected_sha256, '
  + 'expected_bytes, media_type, created_at, create_event, state, attempts, attempt, not_before, result, updated_at, '
  + 'last_event';
// Every new effect: created by this attempt's event, at its time, pending, never attempted, claimable from then on.
const FRESH = "ev.at, ev.id, 'pending', 0, NULL, ev.at, NULL, ev.at, ev.id";
const DECLARED = ['name', 'locator', 'bytes_sha256', 'bytes', 'media_type']
  .map((f) => `json_extract(a.value, '$.${f}')`);
const OF_EVENT = 'coord_versions AS v, coord_subjects AS s, coord_version_content AS c, '
  + "json_each(c.body, '$.artifacts') AS a";
const VERSION = 'v.id = ev.version_id AND s.id = v.subject_id AND c.version_id = v.id';
// (008F.3) A reference needs a snapshot effect while it has neither a current verification nor a live snapshot effect
// of another event (migration 0010 refuses a second): each reference of a new version; later, the ones artifact_verify
// asks for again after a failure, a cancellation or an invalidation.
const NEEDS = '(NOT EXISTS (SELECT 1 FROM coord_artifact_verifications AS nh WHERE nh.version_id = v.id '
  + `AND nh.artifact = ${DECLARED[0]} AND nh.invalidated_at IS NULL) AND NOT EXISTS (SELECT 1 FROM coord_effects `
  + `AS nf WHERE nf.type = 'artifact_snapshot' AND nf.version_id = v.id AND nf.artifact = ${DECLARED[0]} `
  + "AND nf.state IN ('pending', 'claimed', 'unknown', 'blocked') AND nf.create_event <> ev.id))";

// What each type writes. The builder writes the two whose parameters exist in schema 9; snapshot_share and
// snapshot_unshare need the publication and verification scope of a later migration (0009 refuses them).
const BUILT = Object.freeze({
  // One effect per artifact reference the producing event's version declares and that needs one, each paired with the
  // drawn id at its declaration position, copying the reference from the version's stored content.
  artifact_snapshot: Object.freeze({
    values: () => ({ outbox_snapshot_ids: JSON.stringify(Array.from({ length: MAX_SNAPSHOTS }, () => newId('f'))) }),
    select: `SELECT ids.value, 'artifact_snapshot', ev.kind, s.project_id, v.subject_id, v.id, ${DECLARED.join(', ')}, `
      + `${FRESH} FROM ${OF_EVENT}, json_each(@outbox_snapshot_ids) AS ids, ${CURRENT} AND ${VERSION} `
      + `AND ids.key = a.key AND ${NEEDS}`,
    rows: `(SELECT count(*) FROM ${OF_EVENT}, ${CURRENT} AND ${VERSION} AND ${NEEDS})`,
    ids: 'SELECT value FROM json_each(@outbox_snapshot_ids)',
    // The change names a version (a snapshot outbox elsewhere fails closed); each reference needing one has exactly
    // one effect of this event, and any other none: the id drawn at its position, equal to the declaration, in the
    // version's exact scope.
    post: [`EXISTS (SELECT 1 FROM coord_versions AS v, ${CURRENT} AND v.id = ev.version_id)`,
      `NOT EXISTS (SELECT 1 FROM ${OF_EVENT}, ${CURRENT} AND ${VERSION} AND (SELECT count(*) FROM coord_effects `
      + 'AS f WHERE f.id = (SELECT ids.value FROM json_each(@outbox_snapshot_ids) AS ids WHERE ids.key = a.key) '
      + "AND f.create_event = ev.id AND f.type = 'artifact_snapshot' AND f.kind = ev.kind "
      + 'AND f.project_id = s.project_id AND f.subject_id = v.subject_id AND f.version_id = v.id '
      + `AND f.artifact = ${DECLARED[0]} AND f.locator = ${DECLARED[1]} AND f.expected_sha256 = ${DECLARED[2]} `
      + `AND f.expected_bytes = ${DECLARED[3]} AND f.media_type = ${DECLARED[4]}) <> ${NEEDS})`],
  }),
  // One effect for the producing event's kind.
  projection_sync: Object.freeze({
    values: () => ({ outbox_sync_id: newId('f') }),
    select: "SELECT @outbox_sync_id, 'projection_sync', ev.kind, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, "
      + `${FRESH} FROM ${CURRENT}`,
    rows: '1',
    ids: 'SELECT @outbox_sync_id',
    post: [`EXISTS (SELECT 1 FROM coord_effects AS f, ${CURRENT} AND f.id = @outbox_sync_id `
      + "AND f.create_event = ev.id AND f.type = 'projection_sync' AND f.kind = ev.kind)"],
  }),
});

// The outbox of one producing change: its intended types, distinct and in EFFECT_TYPES order, among those the builder
// writes. Returns a frozen {effect, checks, post, values} for the producer to add to its protected change
// (coord-op.js):
// effect, the one INSERT ... SELECT that writes every effect, whatever their number (F18: two statements with its count
// assertion), with rows, the exact count it must write; checks, its guard condition (id_collision); post, the
// conditions that, before commit, the change's effects are exactly this one intended set: their number, their ids from
// this draw, pending and never attempted, and each intended effect present once with its exact id, type, scope and
// parameters; values, the drawn ids. A TypeError for any other request. A producer adds every part, or its change is
// not atomic with its intent. One change has one outbox result: several types share its one statement, and a second
// result's post-conditions would contradict the first's (each says the change's effects are exactly its own).
export function outbox(types) {
  if (!Array.isArray(types) || !types.length || !types.every((t) => Object.hasOwn(BUILT, t))
    || types.some((t, i) => i && EFFECT_TYPES.indexOf(types[i - 1]) >= EFFECT_TYPES.indexOf(t))) {
    throw new TypeError('distinct effect types the outbox writes, in order');
  }
  const parts = types.map((t) => BUILT[t]);
  const rows = parts.map((p) => p.rows).join(' + ');
  const ids = parts.map((p) => p.ids).join(' UNION ALL ');
  return Object.freeze({
    effect: Object.freeze({ rows, sql: `INSERT INTO coord_effects (${COLUMNS}) `
      + `${parts.map((p) => p.select).join(' UNION ALL ')}` }),
    checks: Object.freeze([Object.freeze({ error: 'id_collision',
      sql: `NOT EXISTS (SELECT 1 FROM coord_effects WHERE id IN (${ids}))` })]),
    post: Object.freeze([
      `(SELECT count(*) FROM coord_effects AS f, ${CURRENT} AND f.create_event = ev.id) = ${rows}`,
      `NOT EXISTS (SELECT 1 FROM coord_effects AS f, ${CURRENT} AND f.create_event = ev.id AND (f.id NOT IN (${ids}) `
        + "OR f.state IS NOT 'pending' OR f.attempts IS NOT 0 OR f.created_at IS NOT ev.at))",
      ...parts.flatMap((p) => p.post)]),
    values: Object.freeze(Object.assign({}, ...parts.map((p) => p.values()))),
  });
}

// (008F.4) Each type's applicability at claim (Phase A §4.2, §11.3), of the effect row f, now: a snapshot while its
// version is its subject's undecided head and its reference has no current verification (008F.2, 008F.3); a share while
// its publication is live and its verification current; an unshare once its publication has ended and no live
// publication exposing files counts its verification (so a stale unshare never removes a replacement's access; 009B,
// 009A finding C1: a replacement that exposes no files needs no access, so the removal still runs); a sync of a
// generation
// while that generation is its kind's latest (a sync without one, from a LABELLED test producer, always). An effect not
// applicable is cancelled at its claim ('inapplicable'), starting no attempt. A done share, unshare or sync is reopened
// by an observation only while it applies.
const LIVE = (l) => `EXISTS (SELECT 1 FROM coord_publications AS ${l} WHERE ${l}.id = f.publication_id `
  + `AND ${l}.ended_at IS NULL)`;
// A live publication exposing files counts the verification `h` (a column): access to its snapshot is legitimately
// authorized now.
const exposing = (h) => 'EXISTS (SELECT 1 FROM coord_publication_evidence AS xe JOIN coord_publications AS xl '
  + `ON xl.request_event = xe.request_event WHERE xe.verification_id = ${h} AND xl.ended_at IS NULL `
  + "AND xl.exposure = 'listing_with_files')";
const EXPOSED = exposing('f.verification_id');
const LATEST = '(f.generation IS NULL OR f.generation = (SELECT max(ag.generation) FROM coord_projection_generations '
  + 'AS ag WHERE ag.kind = f.kind))';
export const APPLICABLE = `(CASE f.type WHEN 'projection_sync' THEN ${LATEST} WHEN 'artifact_snapshot' THEN EXISTS (`
  + 'SELECT 1 FROM coord_versions AS av WHERE av.id = f.version_id AND NOT EXISTS (SELECT 1 FROM coord_versions AS al '
  + 'WHERE al.subject_id = av.subject_id AND al.n > av.n) AND NOT EXISTS (SELECT 1 FROM coord_decisions AS ad '
  + 'WHERE ad.version_id = av.id) AND NOT EXISTS (SELECT 1 FROM coord_artifact_verifications AS ah '
  + 'WHERE ah.version_id = av.id AND ah.artifact = f.artifact AND ah.invalidated_at IS NULL)) '
  + `WHEN 'snapshot_share' THEN ${LIVE('sl')} AND EXISTS (SELECT 1 FROM coord_artifact_verifications AS sh `
  + 'WHERE sh.id = f.verification_id AND sh.invalidated_at IS NULL) '
  + `WHEN 'snapshot_unshare' THEN NOT ${LIVE('ul')} AND NOT ${EXPOSED} ELSE 0 END)`;
// The target is free (Phase A §11.4): no other operation on it is in flight. A share waits for any share or unshare of
// its snapshot that is claimed or unknown, and for a blocked unshare of it (the removal direction goes first); an
// unshare waits only for a share in flight; a sync of a generation waits for any other generation's sync in flight. A
// claim of a busy target is refused (target_busy) and writes nothing. Narrowing, not elimination: a claimed attempt
// whose lease ended may still be running, and a provider operation may land after it was observed absent (P8).
const BUSY = (types, blocked) => 'EXISTS (SELECT 1 FROM coord_effects AS bo WHERE bo.locator = f.locator '
  + `AND bo.id <> f.id AND bo.type IN (${types}) AND (bo.state IN ('claimed', 'unknown')`
  + `${blocked ? " OR (bo.type = 'snapshot_unshare' AND bo.state = 'blocked')" : ''}))`;
export const FREE = `(CASE f.type WHEN 'snapshot_share' THEN NOT ${BUSY("'snapshot_share', 'snapshot_unshare'", true)} `
  + `WHEN 'snapshot_unshare' THEN NOT ${BUSY("'snapshot_share'", false)} `
  + "WHEN 'projection_sync' THEN f.generation IS NULL OR NOT EXISTS (SELECT 1 FROM coord_effects AS bs "
  + "WHERE bs.kind = f.kind AND bs.type = 'projection_sync' AND bs.generation IS NOT NULL AND bs.id <> f.id "
  + "AND bs.state IN ('claimed', 'unknown')) ELSE 1 END)";
// A share's publication is currently eligible by standing (coord-eligibility.js goodStanding; decided 2026-12-18:
// wait) and, since 009B (decided 2026-12-18), by integrity (integrityClear: no verification it sealed has an unresolved
// uncertain finding). A share of a live publication whose sealed consenter is restricted, suspended or revoked, or
// whose sealed verification is doubted, is neither claimed (publication_ineligible: nothing written, it waits) nor
// reopened; it runs if eligibility returns while the publication is live (its own authorization; nothing is created),
// and is cancelled once it ends. Claimed before either change, its pre-call read applies this same condition and stops
// it (coord-shares.js; standing since the 009B final authorization, 2026-12-19). Other types: always.
export const ELIGIBLE = "(f.type <> 'snapshot_share' OR EXISTS (SELECT 1 FROM coord_publications AS el "
  + `WHERE el.id = f.publication_id AND ${goodStanding('el')} AND ${integrityClear('el')}))`;
// At claim, an applicable effect waits (refused, nothing written) while its share's publication is ineligible or its
// target busy; a done one reopens only while it applies and, for a share, its publication is eligible.
export const WAITS = Object.freeze([
  Object.freeze({ error: 'publication_ineligible', sql: `(NOT ${APPLICABLE} OR ${ELIGIBLE})` }),
  Object.freeze({ error: 'target_busy', sql: `(NOT ${APPLICABLE} OR ${FREE})` })]);
export const REOPENABLE = `(${APPLICABLE} AND ${ELIGIBLE})`;

// (009B; 009A finding H1, decided 2026-12-18) Mandatory removals. An unshare removes public access, and its obligation
// outlives any one effect. A steward never cancels one (coord-effect-controls.js; migration 0012); the kernel cancels
// one at its claim, as inapplicable, only while a live publication exposing files counts its verification
// (legitimately authorized access; migration 0012 restates it). Over the unshare row `o`:
// - resolved: its external outcome is settled and it will not run again by itself: failed (a terminal failure, or its
//   attempts exhausted), cancelled, or blocked with its attempts exhausted (a blocked one with attempts left is
//   requeued instead);
// - needed: removal is still required: no live publication exposing files counts its verification;
// - carried (009B final review; by structure, never creation times): (1) a removal_reissue names it (its reissue heads
//   the obligation, in any state); (2) a later ending (a greater closed_gen: the kind's unique, per-event generation)
//   wrote an unshare of the verification; or (3) another unshare of it is outstanding (pending, claimed, unknown, or
//   blocked with attempts left), in any order: it runs, or is observed first. A done one counts only as (1) or (2).
// Open: resolved, needed and not carried; at most one per snapshot (the latest ending's chain head), in the stewards'
// report (coord-effect-reads.js), reissued as a new effect (reissueRemoval). @max_attempts: COORD.execution.attempts.
export const REMOVAL = Object.freeze({
  resolved: (o) => `(${o}.state IN ('failed', 'cancelled') OR (${o}.state = 'blocked' `
    + `AND ${o}.attempts >= @max_attempts))`,
  needed: (o) => `NOT ${exposing(`${o}.verification_id`)}`,
  carried: (o) => '(EXISTS (SELECT 1 FROM coord_effects AS rr JOIN coord_events AS re ON re.id = rr.create_event '
    + `WHERE rr.verification_id = ${o}.verification_id AND re.action = 'removal_reissue' AND re.effect_id = ${o}.id) `
    + 'OR EXISTS (SELECT 1 FROM coord_effects AS rb JOIN coord_publications AS lb ON lb.id = rb.publication_id '
    + `JOIN coord_publications AS lo ON lo.id = ${o}.publication_id WHERE rb.type = 'snapshot_unshare' `
    + `AND rb.verification_id = ${o}.verification_id AND lb.closed_gen > lo.closed_gen) `
    + "OR EXISTS (SELECT 1 FROM coord_effects AS rc WHERE rc.type = 'snapshot_unshare' "
    + `AND rc.verification_id = ${o}.verification_id AND rc.id <> ${o}.id AND (rc.state IN ('pending', 'claimed', `
    + "'unknown') OR (rc.state = 'blocked' AND rc.attempts < @max_attempts))))",
});
export const removalOpen = (o) => `(${o}.type = 'snapshot_unshare' AND ${REMOVAL.resolved(o)} `
  + `AND ${REMOVAL.needed(o)} AND NOT ${REMOVAL.carried(o)})`;

// (008F.4) The publication outbox of one change. Each part is the set of rows of one type the change's event calls
// for, as (verification, publication, position) for shares and unshares, from the publication the event opened
// (request_event) or ended (end_event), exposing files, numbered in verification-id order so each takes the drawn id at
// its position; and the generation record the event wrote, for its sync.
const PCOLUMNS = `${COLUMNS}, publication_id, verification_id, generation`;
const EVIDENCE = (link) => 'SELECT pe.verification_id AS vid, pl.id AS lid, row_number() OVER (ORDER BY '
  + 'pe.verification_id) - 1 AS pos FROM coord_publication_evidence AS pe JOIN coord_publications AS pl '
  + `ON pl.request_event = pe.request_event JOIN coord_events AS pv ON pv.id = pl.${link} `
  + "WHERE pv.key = @key AND pv.attempt = @attempt AND pl.exposure = 'listing_with_files' "
  + 'AND pe.verification_id IS NOT NULL';
const exposures = (type, link, ids) => Object.freeze({
  select: `SELECT ids.value, '${type}', ev.kind, l.project_id, l.subject_id, l.version_id, h.artifact, h.snapshot_ref, `
    + `h.expected_sha256, h.expected_bytes, NULL, ${FRESH}, l.id, h.id, NULL FROM (${EVIDENCE(link)}) AS t `
    + 'JOIN coord_artifact_verifications AS h ON h.id = t.vid JOIN coord_publications AS l ON l.id = t.lid '
    + `JOIN json_each(@${ids}) AS ids ON ids.key = t.pos, ${CURRENT}`,
  rows: `(SELECT count(*) FROM (${EVIDENCE(link)}))`,
  ids: `SELECT value FROM json_each(@${ids})`,
  // each intended row has exactly one effect of this event: the id at its position, the type, the publication's
  // scope, the verification's reference, snapshot, digest and size
  post: `NOT EXISTS (SELECT 1 FROM (${EVIDENCE(link)}) AS t JOIN coord_artifact_verifications AS h ON h.id = t.vid `
    + `JOIN coord_publications AS l ON l.id = t.lid, ${CURRENT} AND (SELECT count(*) FROM coord_effects AS f `
    + `WHERE f.id = (SELECT x.value FROM json_each(@${ids}) AS x WHERE x.key = t.pos) AND f.create_event = ev.id `
    + `AND f.type = '${type}' AND f.kind = ev.kind AND f.publication_id = l.id AND f.verification_id = h.id `
    + 'AND f.project_id = l.project_id AND f.subject_id = l.subject_id AND f.version_id = l.version_id '
    + 'AND f.artifact = h.artifact AND f.locator = h.snapshot_ref AND f.expected_sha256 = h.expected_sha256 '
    + 'AND f.expected_bytes = h.expected_bytes AND f.media_type IS NULL AND f.generation IS NULL) <> 1)',
});
const SHARES = exposures('snapshot_share', 'request_event', 'outbox_share_ids');
const UNSHARES = exposures('snapshot_unshare', 'end_event', 'outbox_unshare_ids');
const GENERATION = `FROM coord_projection_generations AS g, ${CURRENT} AND g.create_event = ev.id`;
const SYNC = Object.freeze({
  select: "SELECT @outbox_sync_id, 'projection_sync', ev.kind, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, "
    + `${FRESH}, NULL, NULL, g.generation ${GENERATION}`,
  rows: `(SELECT count(*) ${GENERATION})`,
  ids: 'SELECT @outbox_sync_id',
  post: `(SELECT count(*) FROM coord_effects AS f, ${CURRENT} AND f.id = @outbox_sync_id AND f.create_event = ev.id `
    + "AND f.type = 'projection_sync' AND f.kind = ev.kind AND f.publication_id IS NULL AND f.version_id IS NULL "
    + 'AND f.generation IS (SELECT g.generation FROM coord_projection_generations AS g WHERE g.create_event = ev.id)) '
    + `= (SELECT count(*) ${GENERATION})`,
});
const draw = (n) => JSON.stringify(Array.from({ length: n }, () => newId('f')));

function publicationParts(opens) {
  const parts = opens ? [SHARES, UNSHARES, SYNC] : [UNSHARES, SYNC];
  const rows = parts.map((p) => p.rows).join(' + ');
  const ids = parts.map((p) => p.ids).join(' UNION ALL ');
  return Object.freeze({
    effect: Object.freeze({ rows, sql: `INSERT INTO coord_effects (${PCOLUMNS}) `
      + `${parts.map((p) => p.select).join(' UNION ALL ')}` }),
    checks: Object.freeze([Object.freeze({ error: 'id_collision',
      sql: `NOT EXISTS (SELECT 1 FROM coord_effects WHERE id IN (${ids}))` })]),
    post: Object.freeze([
      `(SELECT count(*) FROM coord_effects AS f, ${CURRENT} AND f.create_event = ev.id) = ${rows}`,
      `NOT EXISTS (SELECT 1 FROM coord_effects AS f, ${CURRENT} AND f.create_event = ev.id AND (f.id NOT IN (${ids}) `
        + "OR f.state IS NOT 'pending' OR f.attempts IS NOT 0 OR f.created_at IS NOT ev.at))",
      ...parts.map((p) => p.post)]),
    values: Object.freeze({ ...(opens ? { outbox_share_ids: draw(MAX_SNAPSHOTS) } : {}),
      outbox_unshare_ids: draw(MAX_SNAPSHOTS), outbox_sync_id: newId('f') }),
  });
}

// The outbox of a change that opens or ends publications or refreshes the projection (coord-publications.js,
// coord-consent.js, coord-projection.js): {effect, checks, post, values} as outbox() returns, writing whatever the
// change's own rows call for, possibly nothing; opens: whether the change may open a publication (its shares).
export const publicationOutbox = ({ opens }) => publicationParts(opens === true);

// The same outbox without shares, its statement branded removal-only (coord-op.js): the corrective intent an
// executor's integrity invalidation writes (coord-snapshots.js). Migration 0011 refuses any other effect from an
// executor's event.
export function removalOutbox() {
  const box = publicationParts(false);
  return Object.freeze({ ...box, effect: removalOnly(box.effect) });
}

// (009B) The one statement of a removal reissue (coord-effect-controls.js reissueRemoval): a new unshare with the drawn
// id @reissue_id, copying from the unshare the event names (ev.effect_id) its kind, scope, publication, verification,
// snapshot, digest and size; pending, never attempted, claimable at once. Its posts: this event wrote exactly that one
// effect, as copied, and changed no other.
export const REISSUE = Object.freeze({
  effect: Object.freeze({ rows: 1, sql: `INSERT INTO coord_effects (${PCOLUMNS}) `
    + "SELECT @reissue_id, 'snapshot_unshare', "
    + 'o.kind, o.project_id, o.subject_id, o.version_id, o.artifact, o.locator, o.expected_sha256, o.expected_bytes, '
    + `NULL, ${FRESH}, o.publication_id, o.verification_id, NULL FROM coord_effects AS o, ${CURRENT} `
    + "AND o.id = ev.effect_id AND o.type = 'snapshot_unshare'" }),
  post: Object.freeze([
    `(SELECT count(*) FROM coord_effects AS r, ${CURRENT} AND r.create_event = ev.id) = 1`,
    `NOT EXISTS (SELECT 1 FROM coord_effects AS m, ${CURRENT} AND m.last_event = ev.id AND m.id <> @reissue_id)`,
    'EXISTS (SELECT 1 FROM coord_effects AS r JOIN coord_events AS ev ON ev.id = r.create_event '
      + 'JOIN coord_effects AS o ON o.id = ev.effect_id WHERE ev.key = @key AND ev.attempt = @attempt '
      + "AND r.id = @reissue_id AND r.type = 'snapshot_unshare' AND o.type = 'snapshot_unshare' AND r.kind = ev.kind "
      + 'AND r.kind = o.kind AND r.project_id = o.project_id AND r.subject_id = o.subject_id '
      + 'AND r.version_id = o.version_id AND r.artifact = o.artifact AND r.locator = o.locator '
      + 'AND r.expected_sha256 = o.expected_sha256 AND r.expected_bytes = o.expected_bytes AND r.media_type IS NULL '
      + 'AND r.publication_id = o.publication_id AND r.verification_id = o.verification_id AND r.generation IS NULL '
      + "AND r.state = 'pending' AND r.attempts = 0 AND r.attempt IS NULL AND r.result IS NULL "
      + 'AND r.created_at = ev.at AND r.not_before = ev.at AND r.updated_at = ev.at AND r.last_event = ev.id)']),
});
