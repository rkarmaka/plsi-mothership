// The public projection of a kind's publications (contracts/COORD.md §4.13; 008F Phase A F16, §13.3; 008F.4). No route
// uses it yet, and no binding is configured: the caller passes a KV-shaped binding (get, put, delete, list), which the
// tests fill with a synthetic one (relay/test/fake-kv.js). KV is a derived projection and caches, never authority: the
// database's publications, their eligibility and the kind's latest generation are.
// - Keys (new prefix; WIRE's pub:* keys and /admin/publish untouched): coord:pub:<kind>:doc:<sha256> an immutable,
//   content-addressed document; coord:pub:<kind>:current the pointer {generation, sha256}.
// - The document, built deterministically from one batch of reads (one transaction): the kind, the generation read, and
//   for each live publication currently eligible (coord-eligibility.js, decided 2026-12-18: every sealed consenter
//   active and unrestricted in the kind, and the domain still publishing this way, accepting every sealed agreement text
//   and requiring no consent it lacks; since 009B, decided 2026-12-18, no sealed verification with an unresolved
//   uncertain finding; a live record alone never suffices), in publication-id order: its ids, the
//   version's relay digest, the acceptance time, the generation it opened at, its contributors' handles (public
//   attribution, §14), the domain's `listing` text fields of the version's content, and for 'listing_with_files' each
//   counted snapshot. No email, research id, review, consent detail or other content. An ineligible one is left out at
//   once and is back once eligible again while still live; a steward's 'ineligible' ending (coord-publications.js)
//   ends it and removes its shares.
// - writeProjection: the relay-side sync of a projection_sync effect of a generation, run in the request of the
//   executor holding its current attempt (an executor never holds a Cloudflare credential): it checks that attempt
//   (current, the caller's, open, lease running), builds the document, puts it, moves the pointer unless the pointer
//   already names a later generation (a narrowing, not a guarantee: KV has no compare-and-swap assumed, so a slower
//   write can still move it back), reads both back, deletes the kind's other documents, and answers the generation and
//   digest the executor then reports (coord-generations.js reportProjection). It decides nothing.
// - servedProjection: the read path's safeguard (authoritative serving, decided 2026-12-18). It follows the pointer,
//   checks the document's digest and form, builds the document the database gives now, and serves only the pointed
//   document's entries exactly equal to their counterpart there: an entry withdrawn, ineligible, altered, of another
//   version or kind, or missing fields is never served. It says whether the document is the latest generation (stale)
//   and whether it holds exactly what may be served now (complete), so a filtered or partial document never passes for a
//   complete current projection. Each served entry also names its subject's latest accepted version now
//   (latest_accepted_version_id): another version while a successor is accepted but not yet published (supersession,
//   decided 2026-12-18). It cannot recall what a reader already fetched, and it does not delete anything; deleting old
//   documents (writeProjection), revoking file access (snapshot_unshare) and copies made outside the platform are
//   separate: direct access to a shared snapshot lasts until its unshare runs.
import { SCHEMA_EXACT } from './coord.js';
import { answered } from './coord-op.js';
import { exactly } from './coord-fields.js';
import { isId } from './coord-ids.js';
import { domainFor } from './coord-domains.js';
import { domainEligible, goodStanding, integrityClear } from './coord-eligibility.js';
import { CommittedViolation, StoreError, stmt, store } from './coord-store.js';
import { executorCheck, executorRefusal, scopedTo } from './executor-auth.js';
import { enc } from './sign.js';

const KIND = /^[a-z][a-z0-9_]{0,31}$/;
const SHA = /^[0-9a-f]{64}$/;
const refusal = (error) => answered({ ok: false, outcome: 'refused', error });
const unavailable = () => answered({ ok: false, outcome: 'unavailable' });
export const pointerKey = (kind) => `coord:pub:${kind}:current`;
export const documentKey = (kind, sha) => `coord:pub:${kind}:doc:${sha}`;
const hex = (buf) => Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('');
export const digestOf = async (text) => hex(await crypto.subtle.digest('SHA-256', enc.encode(text)));

const EVIDENCE = 'JOIN coord_publication_evidence AS pe ON pe.request_event = l.request_event';
// The reads of a kind's projection now (@agreements: the domain's list as bound JSON): its latest generation; its live
// publications, each with whether it is currently eligible, its subject's latest accepted version and the domain's
// listing fields; their contributors' handles; and their counted snapshots.
const reads = (domain) => [
  'SELECT coalesce(max(generation), 0) AS generation FROM coord_projection_generations WHERE kind = @kind',
  'SELECT l.id, l.project_id, l.subject_id, l.version_id, l.opened_gen, l.exposure, v.digest, d.decided_at, '
    + `(${goodStanding('l')} AND ${domainEligible(domain, 'l')} AND ${integrityClear('l')}) AS eligible, `
    + '(SELECT av.id FROM coord_versions AS av '
    + "JOIN coord_decisions AS ad ON ad.version_id = av.id AND ad.outcome = 'accept' WHERE av.subject_id = l.subject_id "
    + 'ORDER BY av.n DESC LIMIT 1) AS latest_accepted'
    + domain.listing.map((f, i) => `, CASE WHEN json_type(c.body, '$.${f}') = 'text' `
      + `THEN json_extract(c.body, '$.${f}') END AS f${i}`).join('')
    + ' FROM coord_publications AS l JOIN coord_versions AS v ON v.id = l.version_id JOIN coord_decisions AS d '
    + 'ON d.id = l.decision_id JOIN coord_version_content AS c ON c.version_id = l.version_id '
    + 'WHERE l.kind = @kind AND l.ended_at IS NULL ORDER BY l.id',
  'SELECT l.id AS pid, i.handle FROM coord_publications AS l JOIN coord_version_contributors AS vc '
    + 'ON vc.version_id = l.version_id JOIN coord_identities AS i ON i.rid = vc.rid '
    + 'WHERE l.kind = @kind AND l.ended_at IS NULL ORDER BY l.id, i.handle',
  `SELECT l.id AS pid, h.artifact, h.snapshot_ref FROM coord_publications AS l ${EVIDENCE} `
    + 'JOIN coord_artifact_verifications AS h ON h.id = pe.verification_id '
    + "WHERE l.kind = @kind AND l.ended_at IS NULL AND l.exposure = 'listing_with_files' ORDER BY l.id, h.artifact"];
const grouped = (rows, value) => rows.reduce((m, r) => m.set(r.pid, [...(m.get(r.pid) ?? []), value(r)]), new Map());

// The document of the rows read: its entries (the currently eligible live publications) and its exact text: keys in a
// fixed order, entries in id order, so equal states give equal bytes and digests.
function documentOf(domain, kind, [[{ generation }], publications, handles, files]) {
  const by = { handles: grouped(handles, (r) => r.handle),
    files: grouped(files, (r) => ({ name: r.artifact, ref: r.snapshot_ref })) };
  const entries = publications.filter((r) => r.eligible === 1).map((r) => ({ publication_id: r.id,
    project_id: r.project_id, subject_id: r.subject_id, version_id: r.version_id, digest: r.digest,
    accepted_at: r.decided_at, opened_generation: r.opened_gen, contributors: by.handles.get(r.id) ?? [],
    listing: Object.fromEntries(domain.listing.map((f, i) => [f, r[`f${i}`] ?? null])),
    ...(r.exposure === 'listing_with_files' ? { files: by.files.get(r.id) ?? [] } : {}) }));
  return { generation, entries, text: JSON.stringify({ kind, generation, publications: entries }) };
}

async function batchRead(binding, statements) {
  try {
    return (await store(binding).batch(statements)).map((r) => r.rows);
  } catch (e) {
    if (e instanceof StoreError || e instanceof CommittedViolation) return null;
    throw e;
  }
}
const named = (sql, values) => stmt(sql, Object.fromEntries([...new Set([...sql.matchAll(/@(\w+)/g)].map((m) => m[1]))]
  .map((n) => [n, values[n]])));

// The pointer of a kind, as stored, or null when absent or malformed (the executor's observation reads it too).
export async function readPointer(kv, kind) {
  const text = await kv.get(pointerKey(kind));
  if (typeof text !== 'string') return null;
  let p;
  try { p = JSON.parse(text); } catch { return null; }
  return p && Number.isSafeInteger(p.generation) && p.generation >= 1 && typeof p.sha256 === 'string'
    && SHA.test(p.sha256) && Object.keys(p).length === 2 ? Object.freeze({ generation: p.generation, sha256: p.sha256 })
    : null;
}

// Builds and writes the projection for the caller's current attempt of a sync of a generation. cred: from
// executorCredential(). kv: the projection binding. input: {kind, effect_id, attempt_id}, exactly. Refusals:
// bad_request, kind_unsupported (before the store); coord_schema_mismatch; the executor credential's; attempt_not_held
// (not a sync of a generation in scope, or not the caller's current open attempt within its lease);
// provider_unavailable (a KV call failed: nothing is confirmed; report it failed); readback_failed (written but not
// read back as written: report it unknown and observe). External on success: {ok, kind, effect_id, attempt_id,
// generation, document, pointer}: pointer 'moved' or 'later' (another generation's already named).
export async function writeProjection(binding, kv, domains, cred, input) {
  if (!exactly(input, ['kind', 'effect_id', 'attempt_id']) || typeof input.kind !== 'string' || !KIND.test(input.kind)
    || !isId('f', input.effect_id) || !isId('a', input.attempt_id)) return refusal('bad_request');
  const domain = domainFor(domains, input.kind);
  if (!domain) return refusal('kind_unsupported');
  const check = executorCheck(cred, { scope: 'kind', kind: input.kind });
  const values = check.bind({ effect_id: input.effect_id, attempt_id: input.attempt_id, kind: input.kind,
    agreements: JSON.stringify(domain.agreements) });
  const clock = '(SELECT unixepoch() AS now) AS clock';
  const auth = `SELECT ${SCHEMA_EXACT} AS schema_ok, x.tv, x.kind, x.revoked_at IS NOT NULL AS revoked, `
    + `x.expires_at <= clock.now AS expired FROM ${clock} LEFT JOIN coord_executors AS x ON x.id = @actor_xid`;
  const held = `SELECT f.generation FROM ${clock} JOIN coord_effects AS f ON f.id = @effect_id `
    + "AND f.kind = @actor_kind AND f.type = 'projection_sync' AND f.generation IS NOT NULL AND f.state = 'claimed' "
    + 'AND f.attempt = @attempt_id JOIN coord_effect_attempts AS a ON a.id = f.attempt AND a.executor = @actor_xid '
    + `AND a.outcome IS NULL AND a.expires_at > clock.now WHERE ${check.sql} AND ${scopedTo('f')}`;
  const out = await batchRead(binding, [auth, held, ...reads(domain)].map((sql) => named(sql, values)));
  if (!out) return unavailable();
  const [[me], found, ...rows] = out;
  if (me?.schema_ok !== 1) return me?.schema_ok === 0 ? refusal('coord_schema_mismatch') : unavailable();
  const why = executorRefusal(me.tv === null ? undefined : { tv: me.tv, kind: me.kind, revoked: me.revoked === 1,
    expired: me.expired === 1 }, check.values.actor_xtv, input.kind);
  if (why) return refusal(why[0]);
  if (found.length !== 1) return refusal('attempt_not_held');
  const { generation, text } = documentOf(domain, input.kind, rows);
  const sha = await digestOf(text);
  let pointer;
  try {
    await kv.put(documentKey(input.kind, sha), text);
    const before = await readPointer(kv, input.kind);
    pointer = before && before.generation > generation ? 'later' : 'moved';
    if (pointer === 'moved') await kv.put(pointerKey(input.kind), JSON.stringify({ generation, sha256: sha }));
  } catch {
    return refusal('provider_unavailable');
  }
  try {
    const [back, now] = [await kv.get(documentKey(input.kind, sha)), await readPointer(kv, input.kind)];
    if (back !== text || !now || now.generation < generation || (now.generation === generation && now.sha256 !== sha)) {
      return refusal('readback_failed');
    }
    const docs = await kv.list({ prefix: `coord:pub:${input.kind}:doc:` });
    for (const { name } of docs.keys) if (name !== documentKey(input.kind, now.sha256)) await kv.delete(name);
  } catch {
    return refusal('readback_failed');
  }
  return answered({ ok: true, outcome: 'written' }, { kind: input.kind, effect_id: input.effect_id,
    attempt_id: input.attempt_id, generation, document: `sha256:${sha}`, pointer });
}

// What may be served of a kind's projection now. kv: the projection binding. Refusals: bad_request, kind_unsupported,
// publication_unsupported (before the store); projection_unavailable (no pointer, no document, a digest that does not
// match, a malformed or foreign document, or a KV failure: fail closed); coord_schema_mismatch; coord_unavailable.
// External on success: {ok, kind, generation (the document's), current (the database's latest), stale (they differ),
// complete (the document's entries are exactly those the database gives now), publications}: only the document's
// entries exactly equal to the database's now, each with latest_accepted_version_id.
export async function servedProjection(binding, kv, domains, kind) {
  if (typeof kind !== 'string' || !KIND.test(kind)) return refusal('bad_request');
  const domain = domainFor(domains, kind);
  if (!domain) return refusal('kind_unsupported');
  if (domain.publication === 'none') return refusal('publication_unsupported');
  let doc;
  let pointer;
  try {
    pointer = await readPointer(kv, kind);
    const text = pointer && await kv.get(documentKey(kind, pointer.sha256));
    if (typeof text !== 'string' || await digestOf(text) !== pointer.sha256) return refusal('projection_unavailable');
    doc = JSON.parse(text);
  } catch {
    return refusal('projection_unavailable');
  }
  if (doc?.kind !== kind || doc.generation !== pointer.generation || !Array.isArray(doc.publications)
    || Object.keys(doc).length !== 3) return refusal('projection_unavailable');
  const out = await batchRead(binding, [`SELECT ${SCHEMA_EXACT} AS schema_ok`, ...reads(domain)]
    .map((sql) => named(sql, { kind, agreements: JSON.stringify(domain.agreements) })));
  if (!out) return unavailable();
  const [[{ schema_ok: ok }], ...rows] = out;
  if (ok !== 1) return refusal('coord_schema_mismatch');
  const now = documentOf(domain, kind, rows);
  const exact = new Map(now.entries.map((e) => [e.publication_id, JSON.stringify(e)]));
  const latest = new Map(rows[1].map((r) => [r.id, r.latest_accepted]));
  const texts = doc.publications.map((e) => JSON.stringify(e));
  const seen = new Set();
  const served = doc.publications.filter((e, i) => exact.get(e?.publication_id) === texts[i] && !seen.has(texts[i])
    && seen.add(texts[i])).map((e) => ({ ...e, latest_accepted_version_id: latest.get(e.publication_id) }));
  const complete = texts.length === now.entries.length && now.entries.every((e, i) => JSON.stringify(e) === texts[i]);
  return answered({ ok: true, outcome: 'read' }, { kind, generation: doc.generation, current: now.generation,
    stale: doc.generation !== now.generation, complete, publications: served });
}
