// Read-only integrity findings (contracts/COORD.md §4.13; 008F Phase A §8.4, F12; 008F.4, decided 2026-12-18). No
// route uses it yet. Rechecking existing evidence is not replacing it (008F.3 final review): an executor of the kind
// holding artifact_snapshot reads a current verification's protected snapshot again and records what it found. A
// finding is an observation (an effect_observe event of the verification's snapshot effect, naming no attempt and no
// verification): it creates no verification, changes no evidence, review or decision, and needs no new review. A
// verification's findings are numbered 1, 2, ... in order (migration 0011), and each request names how many it has
// (`rev`), so a finding built before another landed is state_changed: a late intact read never clears a newer doubt.
// What each finding records:
// - intact: the same file at the same revision with the declared digest and size, still protected
//   (recheckVerification);
// - uncertain (decided 2026-12-18): an answer that leaves integrity in doubt without establishing loss, with a reason
//   from COORD.integrity.uncertain and no evidence (doubtVerification). It blocks a new publication until a later
//   intact finding (integrity_uncertain), and ends, hides or invalidates nothing: a live publication stays live and
//   served (decided 2026-12-18);
// - a pure transient provider failure (timeout, outage, rate limit): nothing. It says nothing about the snapshot; a new
//   publication still needs an intact observation within COORD.publication.fresh (24 hours; migration 0011 caps it
//   there), so it fails closed once that is older (integrity_stale). A live publication is not ended or hidden by age;
// - confirmed loss (snapshot missing, changed, revision moved, protection lost) and a definitive inability to verify
//   (integrity_unverifiable): an invalidation (coord-snapshots.js invalidateVerification), which ends the live
//   publication that counted it.
// The kernel cannot see Drive: a finding is the executor's attestation, as a verification is (§4.12), and so is its
// classification as intact, uncertain, transient or definitive. Exact state (§10.1): the verification by immutable id,
// current, and its finding count; an intact finding's evidence must equal the verification's exactly, or the executor
// records an invalidation instead (evidence_mismatch). Replays: answered from the event while the runner's checks hold
// and the verification is still in the executor's scope; a replay writes nothing. Statements: 5 each.
import { COORD } from './config.js';
import { CURRENT, answered, protectedChange } from './coord-op.js';
import { parseNonce } from './coord-codes.js';
import { exactly } from './coord-fields.js';
import { isId } from './coord-ids.js';
import { DRIVE_FILE } from './coord-locators.js';
import { executorCheck, scopedTo } from './executor-auth.js';

const KIND = /^[a-z][a-z0-9_]{0,31}$/;
const SHA = /^[0-9a-f]{64}$/;
const REVISION = /^[A-Za-z0-9._-]{1,128}$/;
const FIELDS = Object.freeze({
  intact: Object.freeze(['kind', 'verification_id', 'rev', 'snapshot_ref', 'snapshot_revision', 'snapshot_sha256',
    'snapshot_bytes', 'nonce']),
  uncertain: Object.freeze(['kind', 'verification_id', 'rev', 'reason', 'nonce']),
});
const refusal = (error) => answered({ ok: false, outcome: 'refused', error });
const count = (n) => Number.isSafeInteger(n) && n >= 0;
const alias = (h) => {
  if (typeof h !== 'string' || !/^[a-z][a-z0-9_]*$/.test(h)) throw new TypeError('a row alias');
  return h;
};

// The latest time the verification row `h` (an alias) was observed intact: its own verification, or its latest intact
// finding.
export const observedAt = (h) => `max(${alias(h)}.verified_at, coalesce((SELECT max(rc.checked_at) `
  + `FROM coord_artifact_rechecks AS rc WHERE rc.verification_id = ${h}.id AND rc.outcome = 'intact'), 0))`;
// The verification row `h`'s latest finding is uncertain (0 or 1).
export const doubted = (h) => '((SELECT rd.outcome FROM coord_artifact_rechecks AS rd '
  + `WHERE rd.verification_id = ${alias(h)}.id ORDER BY rd.n DESC LIMIT 1) IS 'uncertain')`;

// One finding on a current verification, numbered next: the runner's change, shared by both outcomes.
async function record(binding, cred, input, { outcome, row, values, checks = [], post }) {
  const { kind, nonce, verification_id: verificationId, rev } = input;
  const result = await protectedChange(binding, {
    action: 'effect_observe', by: executorCheck(cred, { scope: 'kind', kind }), nonce,
    params: { recheck: outcome, verification_id: verificationId, rev, ...values },
    values: { verification_id: verificationId, rev, ...values },
    from: ['LEFT JOIN coord_artifact_verifications AS h ON h.id = @verification_id AND h.kind = @scope_kind',
      'LEFT JOIN coord_effects AS f ON f.id = h.effect_id'],
    event: { executor_id: '@actor_xid', effect_id: 'h.effect_id' },
    checks: [{ error: 'verification_not_found', sql: `h.id IS NOT NULL AND ${scopedTo('f')}`, replay: true },
      { error: 'verification_invalidated', sql: 'h.invalidated_at IS NULL' },
      { error: 'state_changed',
        sql: '(SELECT count(*) FROM coord_artifact_rechecks AS rn WHERE rn.verification_id = h.id) = @rev' },
      ...checks],
    effects: [{ rows: 1, sql: 'INSERT INTO coord_artifact_rechecks (event, verification_id, n, executor, outcome, '
      + 'reason, snapshot_ref, snapshot_revision, snapshot_sha256, snapshot_bytes, checked_at) SELECT ev.id, '
      + `@verification_id, @rev + 1, ev.actor, '${outcome}', ${row}, ev.at FROM ${CURRENT}` }],
    // Before commit: exactly one finding by this event, of the named verification, still current, next in order, by the
    // caller, with what the outcome records.
    post: [`(SELECT count(*) FROM coord_artifact_rechecks AS r, ${CURRENT} AND r.event = ev.id) = 1`,
      'EXISTS (SELECT 1 FROM coord_artifact_rechecks AS r JOIN coord_events AS ev ON ev.id = r.event '
        + 'JOIN coord_artifact_verifications AS h ON h.id = r.verification_id '
        + 'WHERE ev.key = @key AND ev.attempt = @attempt AND h.id = @verification_id AND h.invalidated_at IS NULL '
        + `AND ev.effect_id = h.effect_id AND r.executor = @actor_xid AND r.n = @rev + 1 AND r.outcome = '${outcome}' `
        + `AND r.checked_at = ev.at AND ${post})`],
  });
  return answered(result, result.ok ? { replay: result.outcome === 'replayed', kind: result.event.kind,
    verification_id: verificationId, outcome } : {});
}

const formed = (input, names) => exactly(input, names) && typeof input.kind === 'string' && KIND.test(input.kind)
  && isId('h', input.verification_id) && count(input.rev) && parseNonce(input.nonce) !== null;

// Records that the caller found a current verification's snapshot intact. cred: from executorCredential(). input:
// exactly FIELDS.intact: rev the verification's finding count the caller read; snapshot_ref and snapshot_revision as
// the provider gave them, snapshot_sha256 and snapshot_bytes the digest and size read back. Before any store call:
// bad_request. Then the runner's refusals, then, in order: verification_not_found (unknown, of another kind, or the
// caller does not hold artifact_snapshot; also on a replay); verification_invalidated; state_changed (another finding
// count); evidence_mismatch (anything other than the verification's snapshot, revision, digest and size: record an
// invalidation instead). External on success: {ok, replay, kind, verification_id, outcome}.
export async function recheckVerification(binding, cred, input) {
  if (!formed(input, FIELDS.intact) || typeof input.snapshot_ref !== 'string' || !DRIVE_FILE.test(input.snapshot_ref)
    || typeof input.snapshot_revision !== 'string' || !REVISION.test(input.snapshot_revision)
    || typeof input.snapshot_sha256 !== 'string' || !SHA.test(input.snapshot_sha256) || !count(input.snapshot_bytes)) {
    return refusal('bad_request');
  }
  const { snapshot_ref: ref, snapshot_revision: revision, snapshot_sha256: sha, snapshot_bytes: bytes } = input;
  return record(binding, cred, input, { outcome: 'intact',
    values: { snapshot_ref: ref, snapshot_revision: revision, snapshot_sha256: sha, snapshot_bytes: bytes },
    row: 'NULL, @snapshot_ref, @snapshot_revision, @snapshot_sha256, @snapshot_bytes',
    checks: [{ error: 'evidence_mismatch', sql: '@snapshot_ref = h.snapshot_ref '
      + 'AND @snapshot_revision = h.snapshot_revision AND @snapshot_sha256 = h.expected_sha256 '
      + 'AND @snapshot_bytes = h.expected_bytes' }],
    post: 'r.reason IS NULL AND r.snapshot_ref = h.snapshot_ref AND r.snapshot_revision = h.snapshot_revision '
      + 'AND r.snapshot_sha256 = h.expected_sha256 AND r.snapshot_bytes = h.expected_bytes' });
}

// Records that the caller's read of a current verification's snapshot left its integrity in doubt without establishing
// its loss. input: exactly FIELDS.uncertain: rev as above; reason one of COORD.integrity.uncertain. Before any store
// call: bad_request. Then the runner's refusals, then, in order: verification_not_found (as above, also on a replay);
// verification_invalidated; state_changed. External on success: {ok, replay, kind, verification_id, outcome}.
export async function doubtVerification(binding, cred, input) {
  if (!formed(input, FIELDS.uncertain) || !COORD.integrity.uncertain.includes(input.reason)) {
    return refusal('bad_request');
  }
  return record(binding, cred, input, { outcome: 'uncertain', values: { reason: input.reason },
    row: '@reason, NULL, NULL, NULL, NULL',
    post: 'r.reason = @reason AND r.snapshot_ref IS NULL AND r.snapshot_revision IS NULL AND r.snapshot_sha256 IS NULL '
      + 'AND r.snapshot_bytes IS NULL' });
}
