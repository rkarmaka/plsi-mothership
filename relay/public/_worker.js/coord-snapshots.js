// Snapshot verification (contracts/COORD.md §4.12; 008F Phase A F7, F10; 008F.3, decided 2026-12-17). No route uses it
// yet. An executor (executor-auth.js) of the effect's kind, holding artifact_snapshot, runs an artifact_snapshot effect
// between its claim and its report (coord-execution.js); these are the parts particular to snapshots.
// - snapshotOrder: what the executor needs, for its own current open attempt only, within its lease: the declaration
//   (locator, digest, size, media type) and the project's live authorized source (coord-sources.js), or none. A read:
//   it decides nothing. The executor asks again immediately before its byte read (008F.3 final review): an ended or
//   replaced source, a replaced attempt or a lapsed lease stops it before any byte is read. That narrows the window;
//   it never closes it, since the relay cannot authorize a provider read it does not perform.
// - reportSnapshot: the verified outcome of that attempt, with its evidence: the source it checked the file against,
//   the source revision it read, its own SHA-256 and byte count of exactly the bytes it read, the separate snapshot it
//   wrote from those bytes (a drive:file locator and revision) and the snapshot's digest and size as read back from the
//   provider. One change writes the verification (h_, migration 0010), closes the attempt succeeded and makes the
//   effect done. Failures stay ordinary reports with a fixed code (coord-execution.js reportAttempt:
//   source_unauthorized, source_missing, digest_mismatch, size_mismatch, snapshot_write_failed, snapshot_mismatch,
//   ...); an unknown outcome is observed first, and a snapshot found without its evidence is conflict (partial), never
//   present.
// - invalidateVerification: the loss of a verified snapshot's integrity, as an executor independently found it:
//   snapshot_missing, snapshot_changed (another digest or size), revision_moved, protection_lost (pin or restriction
//   gone), integrity_unverifiable (the executor could not establish those properties: fail closed). A transient read
//   failure records nothing. It never touches a decision, review or other evidence: a verification invalidated stays
//   as history, and the reference may be verified again (coord-artifacts.js) while its version is still the undecided
//   head; an accepted version's lost verification is never replaced on the old decision (a new version and
//   adjudication). A source changing after verification is not a loss: the snapshot is the material. (008F.4, F10) In
//   the same batch, before the verification changes, it ends the live publication that counted it (integrity) and
//   writes that publication's corrective intent: the kind's next generation and its sync, and an unshare per shared
//   snapshot (coord-publications.js ending(), coord-effects.js removalOutbox: the one way an executor's change writes
//   effects; migration 0011 refuses any other, and refuses the invalidation while a live publication counts it). It
//   never shares, publishes, restores or changes a decision.
// What the kernel checks and what it trusts. Inside the transaction: the executor's current credential, kind and type;
// the attempt (current, its own, open); the source still the project's live source; the declared digest and size
// equal to the executor's and the snapshot's; the snapshot a separate file never used by another verification; the
// reference not already verified. It cannot see Drive: that the file's parent is the source folder, that the bytes
// hashed are the bytes uploaded, that the snapshot is protected from ordinary project writers and that a read-back
// came from the provider are the executor's attestation (relay/test/fake-drive.js models the procedure; a real
// adapter must be verified on Drive, P8). A verification is evidence of what one executor attested, not a proof the
// database made. Exact state (§10.1): the exact effect, attempt and verification by immutable id; a stale request never
// applies to a later state. Replays: answered from the event while the runner's checks hold and the effect or
// verification is still in the executor's scope; a replay writes nothing. Statements: report 9, invalidation 11 (the
// generation, the publication's end and the outbox write nothing when no live publication counts the verification).
import { answered, protectedChange, CURRENT } from './coord-op.js';
import { parseNonce } from './coord-codes.js';
import { exactly } from './coord-fields.js';
import { isId, newId } from './coord-ids.js';
import { SCHEMA_EXACT } from './coord.js';
import { CommittedViolation, StoreError, stmt, store } from './coord-store.js';
import { DRIVE_FILE } from './coord-locators.js';
import { removalOutbox } from './coord-effects.js';
import { ending, liveCounting } from './coord-publications.js';
import { executorCheck, executorRefusal, scopedTo } from './executor-auth.js';

const KIND = /^[a-z][a-z0-9_]{0,31}$/;
const SHA = /^[0-9a-f]{64}$/;
const REVISION = /^[A-Za-z0-9._-]{1,128}$/;
export const INVALIDATIONS = Object.freeze(['snapshot_missing', 'snapshot_changed', 'revision_moved',
  'protection_lost', 'integrity_unverifiable']);
const refusal = (error) => answered({ ok: false, outcome: 'refused', error });
const size = (n) => Number.isSafeInteger(n) && n >= 0;
const by = (cred, kind) => executorCheck(cred, { scope: 'kind', kind });
const THIS = 'ev.key = @key AND ev.attempt = @attempt';

const FIELDS = Object.freeze({
  order: Object.freeze(['kind', 'effect_id', 'attempt_id']),
  report: Object.freeze(['kind', 'effect_id', 'attempt_id', 'source_id', 'source_revision', 'observed_sha256',
    'observed_bytes', 'snapshot_ref', 'snapshot_revision', 'snapshot_sha256', 'snapshot_bytes', 'nonce']),
  invalidate: Object.freeze(['kind', 'verification_id', 'reason', 'nonce']),
});
const kindOk = (i) => typeof i.kind === 'string' && KIND.test(i.kind);

// The snapshot effect of the executor's kind and types (another is not found); the attempt named, of that effect.
const EFFECT = 'LEFT JOIN coord_effects AS f ON f.id = @effect_id AND f.kind = @scope_kind '
  + "AND f.type = 'artifact_snapshot'";
const ATTEMPT = 'LEFT JOIN coord_effect_attempts AS a ON a.id = @attempt_id AND a.effect_id = @effect_id';
const FOUND = { error: 'effect_not_found', sql: `f.id IS NOT NULL AND ${scopedTo('f')}`, replay: true };

// The executor's own current open attempt of a snapshot effect in its scope: the declaration and the project's live
// source. cred: from executorCredential(). input: {kind, effect_id, attempt_id}, exactly. Refusals: bad_request (before
// the store), coord_schema_mismatch, the executor credential's (unauthorized, credential_outdated, executor_revoked,
// executor_expired, executor_scope), then attempt_not_held (no such effect in scope, the attempt is not the caller's
// current open one, or its lease has ended by the service clock). External on success: {ok, kind, effect_id, attempt_id, expires_at, version_id, artifact,
// locator, expected_sha256, expected_bytes, media_type, source: {source_id, folder} or null}. One batch of two reads;
// it must read the primary database (COORD §15, P1).
export async function snapshotOrder(binding, cred, input) {
  if (!exactly(input, FIELDS.order) || !kindOk(input) || !isId('f', input.effect_id) || !isId('a', input.attempt_id)) {
    return refusal('bad_request');
  }
  const check = executorCheck(cred, { scope: 'kind', kind: input.kind });
  const values = check.bind({ effect_id: input.effect_id, attempt_id: input.attempt_id });
  const pick = (sql) => Object.fromEntries([...new Set([...sql.matchAll(/@(\w+)/g)].map((m) => m[1]))]
    .map((n) => [n, values[n]]));
  const clock = '(SELECT unixepoch() AS now) AS clock';
  const auth = `SELECT ${SCHEMA_EXACT} AS schema_ok, x.tv, x.kind, x.revoked_at IS NOT NULL AS revoked, `
    + `x.expires_at <= clock.now AS expired FROM ${clock} LEFT JOIN coord_executors AS x ON x.id = @actor_xid`;
  const row = 'SELECT f.version_id, f.artifact, f.locator, f.expected_sha256, f.expected_bytes, f.media_type, '
    + `a.expires_at, s.id AS source_id, s.folder FROM ${clock} JOIN coord_effects AS f ON f.id = @effect_id `
    + "AND f.kind = @actor_kind AND f.type = 'artifact_snapshot' AND f.state = 'claimed' AND f.attempt = @attempt_id "
    + 'JOIN coord_effect_attempts AS a ON a.id = f.attempt AND a.executor = @actor_xid AND a.outcome IS NULL '
    + 'AND a.expires_at > clock.now '
    + 'LEFT JOIN coord_artifact_sources AS s ON s.project_id = f.project_id AND s.kind = f.kind AND s.ended_at IS NULL '
    + `WHERE ${check.sql} AND ${scopedTo('f')}`;
  let out;
  try {
    out = (await store(binding).batch([stmt(auth, pick(auth)), stmt(row, pick(row))])).map((r) => r.rows);
  } catch (e) {
    if (e instanceof StoreError || e instanceof CommittedViolation) {
      return answered({ ok: false, outcome: 'unavailable' });
    }
    throw e;
  }
  const [[me], found] = out;
  if (me?.schema_ok !== 1) {
    return me?.schema_ok === 0 ? refusal('coord_schema_mismatch') : answered({ ok: false, outcome: 'unavailable' });
  }
  const why = executorRefusal(me.tv === null ? undefined : { tv: me.tv, kind: me.kind, revoked: me.revoked === 1,
    expired: me.expired === 1 }, check.values.actor_xtv, input.kind);
  if (why) return refusal(why[0]);
  if (found.length !== 1) return refusal('attempt_not_held');
  const [r] = found;
  return answered({ ok: true, outcome: 'read' }, { kind: input.kind, effect_id: input.effect_id,
    attempt_id: input.attempt_id, expires_at: r.expires_at, version_id: r.version_id, artifact: r.artifact,
    locator: r.locator, expected_sha256: r.expected_sha256, expected_bytes: r.expected_bytes, media_type: r.media_type,
    source: r.source_id === null ? null : Object.freeze({ source_id: r.source_id, folder: r.folder }) });
}

// Reports the verified outcome of the caller's own current attempt of a snapshot effect. input: exactly FIELDS.report:
// source_id the source named by snapshotOrder; source_revision and snapshot_revision provider revision ids (1 to 128 of
// [A-Za-z0-9._-]); observed_sha256 and observed_bytes the executor's own digest and size of the bytes it read;
// snapshot_ref the snapshot file (`drive:file/<id>`); snapshot_sha256 and snapshot_bytes as read back. Before any store
// call: bad_request. Then the runner's refusals, then, in order: effect_not_found (also on a replay); attempt_stale;
// not_attempt_owner; attempt_closed; source_changed (not the project's live source: ended or replaced since, or never
// its own); evidence_mismatch (a digest or size other than the declaration's, or the snapshot is the source file:
// report the failure code instead); snapshot_reused (another verification names the snapshot); state_changed (the
// reference already has a current verification); id_collision. External on success: {ok, replay, kind, effect_id,
// attempt_id, verification_id}.
export async function reportSnapshot(binding, cred, input) {
  const text = (re, ...xs) => xs.every((x) => typeof x === 'string' && re.test(x));
  if (!exactly(input, FIELDS.report) || !kindOk(input) || !isId('f', input.effect_id) || !isId('a', input.attempt_id)
    || !isId('d', input.source_id) || !text(REVISION, input.source_revision, input.snapshot_revision)
    || !text(SHA, input.observed_sha256, input.snapshot_sha256) || !size(input.observed_bytes)
    || !size(input.snapshot_bytes)
    || typeof input.snapshot_ref !== 'string' || !DRIVE_FILE.test(input.snapshot_ref)
    || parseNonce(input.nonce) === null) return refusal('bad_request');
  const { kind, nonce, ...evidence } = input;
  const result = await protectedChange(binding, {
    action: 'effect_report', by: by(cred, kind), nonce, params: { outcome: 'verified', ...evidence },
    values: { ...evidence, verification_id: newId('h') },
    from: [EFFECT, ATTEMPT],
    event: { executor_id: '@actor_xid', effect_id: 'f.id', attempt_id: 'a.id', verification_id: '@verification_id' },
    checks: [FOUND,
      { error: 'attempt_stale', sql: 'f.attempt = @attempt_id AND a.id IS NOT NULL' },
      { error: 'not_attempt_owner', sql: 'a.executor = @actor_xid' },
      { error: 'attempt_closed', sql: "a.outcome IS NULL AND f.state = 'claimed'" },
      { error: 'source_changed', sql: 'EXISTS (SELECT 1 FROM coord_artifact_sources AS s WHERE s.id = @source_id '
        + 'AND s.project_id = f.project_id AND s.kind = f.kind AND s.ended_at IS NULL)' },
      { error: 'evidence_mismatch', sql: '@observed_sha256 = f.expected_sha256 AND @observed_bytes = f.expected_bytes '
        + 'AND @snapshot_sha256 = f.expected_sha256 AND @snapshot_bytes = f.expected_bytes '
        + 'AND @snapshot_ref <> f.locator' },
      { error: 'snapshot_reused', sql: 'NOT EXISTS (SELECT 1 FROM coord_artifact_verifications AS u '
        + 'WHERE u.snapshot_ref = @snapshot_ref)' },
      { error: 'state_changed', sql: 'NOT EXISTS (SELECT 1 FROM coord_artifact_verifications AS c '
        + 'WHERE c.version_id = f.version_id AND c.artifact = f.artifact AND c.invalidated_at IS NULL)' },
      { error: 'id_collision', sql: 'NOT EXISTS (SELECT 1 FROM coord_artifact_verifications '
        + 'WHERE id = @verification_id)' }],
    effects: [
      { rows: 1, sql: 'INSERT INTO coord_artifact_verifications (id, kind, project_id, subject_id, version_id, '
        + 'artifact, expected_sha256, expected_bytes, effect_id, attempt_id, executor, source_id, source_revision, '
        + 'observed_sha256, observed_bytes, snapshot_ref, snapshot_revision, snapshot_sha256, snapshot_bytes, '
        + 'verified_at, verify_event) SELECT ev.verification_id, ev.kind, f.project_id, f.subject_id, f.version_id, '
        + 'f.artifact, f.expected_sha256, f.expected_bytes, ev.effect_id, ev.attempt_id, ev.actor, @source_id, '
        + '@source_revision, @observed_sha256, @observed_bytes, @snapshot_ref, @snapshot_revision, @snapshot_sha256, '
        + '@snapshot_bytes, ev.at, ev.id '
        + `FROM coord_effects AS f, ${CURRENT} AND f.id = ev.effect_id` },
      { rows: 1, sql: "UPDATE coord_effect_attempts SET outcome = 'succeeded', external_ref = @snapshot_ref, "
        + `closed_at = ev.at, close_event = ev.id FROM ${CURRENT} AND coord_effect_attempts.id = ev.attempt_id `
        + 'AND coord_effect_attempts.outcome IS NULL' },
      { rows: 1, sql: "UPDATE coord_effects SET state = 'done', updated_at = ev.at, last_event = ev.id "
        + `FROM ${CURRENT} AND coord_effects.id = ev.effect_id AND coord_effects.state = 'claimed'` }],
    // Before commit: exactly this effect moved, to done; exactly this attempt closed, succeeded, with the snapshot as
    // its reference; exactly one verification by this event, with the request's evidence and the effect's declaration.
    post: [`(SELECT count(*) FROM coord_effects AS m, ${CURRENT} AND m.last_event = ev.id) = 1`,
      `EXISTS (SELECT 1 FROM coord_effects AS f, ${CURRENT} AND f.id = @effect_id AND f.id = ev.effect_id `
        + "AND f.last_event = ev.id AND f.updated_at = ev.at AND f.state = 'done' AND f.result IS NULL "
        + 'AND f.attempt = @attempt_id)',
      `(SELECT count(*) FROM coord_effect_attempts AS c, ${CURRENT} AND c.close_event = ev.id) = 1`,
      `EXISTS (SELECT 1 FROM coord_effect_attempts AS c, ${CURRENT} AND c.id = @attempt_id AND c.close_event = ev.id `
        + "AND c.executor = @actor_xid AND c.outcome = 'succeeded' AND c.failure IS NULL "
        + 'AND c.external_ref = @snapshot_ref AND c.closed_at = ev.at)',
      `(SELECT count(*) FROM coord_artifact_verifications AS h, ${CURRENT} AND h.verify_event = ev.id) = 1`,
      'EXISTS (SELECT 1 FROM coord_artifact_verifications AS h JOIN coord_events AS ev ON h.verify_event = ev.id '
        + `JOIN coord_effects AS f ON f.id = h.effect_id WHERE ${THIS} AND h.id = @verification_id `
        + 'AND h.effect_id = @effect_id AND h.attempt_id = @attempt_id AND h.executor = @actor_xid '
        + 'AND h.kind = f.kind AND h.project_id = f.project_id AND h.subject_id = f.subject_id '
        + 'AND h.version_id = f.version_id AND h.artifact = f.artifact AND h.expected_sha256 = f.expected_sha256 '
        + 'AND h.expected_bytes = f.expected_bytes AND h.source_id = @source_id '
        + 'AND h.source_revision = @source_revision '
        + 'AND h.observed_sha256 = @observed_sha256 AND h.observed_bytes = @observed_bytes '
        + 'AND h.snapshot_ref = @snapshot_ref AND h.snapshot_revision = @snapshot_revision '
        + 'AND h.snapshot_sha256 = @snapshot_sha256 AND h.snapshot_bytes = @snapshot_bytes AND h.verified_at = ev.at '
        + 'AND h.invalidated_at IS NULL)'],
  });
  return answered(result, result.ok ? { replay: result.outcome === 'replayed', kind: result.event.kind,
    effect_id: result.event.effect_id, attempt_id: result.event.attempt_id,
    verification_id: result.event.verification_id } : {});
}

// Records the loss of a current verification's integrity, as the caller found it. input: {kind, verification_id,
// reason, nonce}, exactly; reason one of INVALIDATIONS. An effect_observe event naming the verification's effect and
// no attempt. Before any store call: bad_request. Then the runner's refusals, then, in order: verification_not_found
// (unknown, of another kind, or the caller does not hold artifact_snapshot; also on a replay);
// verification_invalidated (already invalidated: the first finding stands); id_collision. External on success: {ok,
// replay, kind, verification_id, reason, publication_id}: the publication it ended, or null.
export async function invalidateVerification(binding, cred, input) {
  if (!exactly(input, FIELDS.invalidate) || !kindOk(input) || !isId('h', input.verification_id)
    || !INVALIDATIONS.includes(input.reason) || parseNonce(input.nonce) === null) return refusal('bad_request');
  const { kind, verification_id: verificationId, reason, nonce } = input;
  const ends = ending(removalOutbox(), 'integrity');
  const result = await protectedChange(binding, {
    action: 'effect_observe', by: by(cred, kind), nonce,
    params: { verification_id: verificationId, reason },
    values: { verification_id: verificationId, reason, ...ends.values },
    from: ['LEFT JOIN coord_artifact_verifications AS h ON h.id = @verification_id AND h.kind = @scope_kind',
      'LEFT JOIN coord_effects AS f ON f.id = h.effect_id'],
    event: { executor_id: '@actor_xid', effect_id: 'h.effect_id', verification_id: 'h.id',
      publication_id: liveCounting('verification_id', 'h.id') },
    checks: [{ error: 'verification_not_found', sql: `h.id IS NOT NULL AND ${scopedTo('f')}`, replay: true },
      { error: 'verification_invalidated', sql: 'h.invalidated_at IS NULL' }, ...ends.checks],
    effects: [...ends.effects, { rows: 1, sql: 'UPDATE coord_artifact_verifications SET invalidated_at = ev.at, '
      + `invalidate_event = ev.id, invalidation = @reason FROM ${CURRENT} `
      + 'AND coord_artifact_verifications.id = ev.verification_id '
      + 'AND coord_artifact_verifications.invalidated_at IS NULL' }],
    // Before commit: exactly the named verification, invalidated by this event at its time, for the reason given; no
    // live publication counts it; the publication this event names was the one counting it, ended with its intent.
    post: [`(SELECT count(*) FROM coord_artifact_verifications AS h, ${CURRENT} AND h.invalidate_event = ev.id) = 1`,
      `EXISTS (SELECT 1 FROM coord_artifact_verifications AS h, ${CURRENT} AND h.id = @verification_id `
        + 'AND h.invalidate_event = ev.id AND h.invalidated_at = ev.at AND h.invalidation = @reason)',
      'NOT EXISTS (SELECT 1 FROM coord_publication_evidence AS pe JOIN coord_publications AS pl '
        + 'ON pl.request_event = pe.request_event WHERE pe.verification_id = @verification_id AND pl.ended_at IS NULL)',
      `NOT EXISTS (SELECT 1 FROM ${CURRENT} AND ev.publication_id IS NOT NULL AND NOT EXISTS (SELECT 1 `
        + 'FROM coord_publication_evidence AS pe JOIN coord_publications AS pl ON pl.request_event = pe.request_event '
        + 'WHERE pl.id = ev.publication_id AND pe.verification_id = @verification_id))',
      ...ends.post],
  });
  return answered(result, result.ok ? { replay: result.outcome === 'replayed', kind: result.event.kind,
    verification_id: result.event.verification_id, reason, publication_id: result.event.publication_id } : {});
}
