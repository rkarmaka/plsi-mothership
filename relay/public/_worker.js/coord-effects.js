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
import { CURRENT } from './coord-op.js';
import { newId } from './coord-ids.js';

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
