// Credential rotation and its commit-reveal recovery (contracts/COORD.md §3.3, §9.1, §9.4, §10.1; 008D L8, L9, L13,
// L16). No route uses it yet.
// - rotateCredential: an active identity replaces its own research credential with the next version. The request
//   names the version it authenticates with (tv, its credential's), the lifecycle generation it was built against
//   (gen), a commitment to a fresh recovery nonce, and its request nonce; tv, gen and the commitment are in the
//   fingerprint. The replacement is minted before anything is sent, and only under the key that authenticated the
//   credential (successorMinter), so a relay that cannot mint refuses before anything commits. One protected change at
//   identity scope (a kind restriction does not apply, L9): the event, then the identity's version + 1 with its
//   generation and status kept, as migration 0004's transition rule requires. From the commit on, every ordinary
//   operation refuses the previous credential (credential_outdated). No code, grant, restriction or generation changes.
//   The replacement leaves only when this attempt's event is the exact rotation intended.
// - recoverRotation: the credential of a committed rotation whose answer was lost, for the holder of the credential it
//   superseded and the recovery nonce its commitment was made from, within 900 seconds of the commit, minted under the
//   key that authenticated that credential. One read; it writes nothing, records no event, rotates nothing and never
//   extends its window.
// Expected state (§10.1): a suspension and a reinstatement keep the version but move the generation on, so a rotation
// left unresolved across them is state_changed, never applied, even in the same second.
// Lost responses: there is no acknowledgement and no authentication exception (L16). The identical rotation after a
// commit presents the superseded credential, which the runner's actor check refuses (credential_outdated); recovery is
// the only way back to the credential. A refused retry and recovery_unavailable each prove nothing about whether the
// original committed (§10.1). The recovery request carries the superseded credential and the recovery nonce: whoever
// intercepts both within the window obtains the replacement, and whoever holds the current credential holds the
// identity. TLS is the protection (§9.4).
import { COORD } from './config.js';
import { SCHEMA_EXACT } from './coord.js';
import { CommittedViolation, StoreError, stmt, store } from './coord-store.js';
import { CURRENT, answered, protectedChange } from './coord-op.js';
import { parseNonce, recoveryCommitment } from './coord-codes.js';
import { exactly } from './coord-fields.js';
import { identityGeneration } from './coord-authority.js';
import { TV_MAX, actorCheck, credentialOf, successorMinter } from './research-auth.js';

const DIGEST = /^[0-9a-f]{64}$/; // recoveryCommitment's form
const GEN_MAX = 999_999_999_999_999; // migration 0004's bound of a generation
// Each request's fields, all required (§10.1).
const FIELDS = Object.freeze({ rotate: Object.freeze(['tv', 'gen', 'commitment', 'nonce']),
  recover: Object.freeze(['recovery']) });
// A version that can still rotate: the next one must be a credential version too (at most TV_MAX).
const rotatable = (n) => Number.isSafeInteger(n) && n >= 1 && n < TV_MAX;
const generation = (n) => Number.isSafeInteger(n) && n >= 0 && n <= GEN_MAX;
const refusal = (error) => answered({ ok: false, outcome: 'refused', error });
const unavailable = () => answered({ ok: false, outcome: 'unavailable' });
const inconsistent = (violation) => answered({ ok: false, outcome: 'inconsistent', violation });

// The version step, copied from this attempt's event: an active identity, in the event's generation, at the version
// before the event's.
const ADVANCE = { rows: 1, sql: 'UPDATE coord_identities SET tv = ev.tv '
  + `FROM ${CURRENT} AND coord_identities.rid = ev.subject AND coord_identities.status = 'active' `
  + 'AND coord_identities.gen = ev.gen AND coord_identities.tv + 1 = ev.tv' };

// Before commit: this attempt's event is a rotation by the caller of itself, to the version after the one it
// authenticated with, in the expected generation, with the request's commitment; and the identity is active at
// exactly that version and generation.
const ROTATED = Object.freeze([
  'EXISTS (SELECT 1 FROM coord_events AS ev JOIN coord_identities AS i ON i.rid = ev.subject '
    + "WHERE ev.key = @key AND ev.attempt = @attempt AND ev.action = 'rotate' AND ev.actor = @actor_rid "
    + 'AND ev.subject = @actor_rid AND ev.tv = @actor_tv + 1 AND ev.gen = @gen AND ev.commitment = @commitment '
    + "AND i.tv = ev.tv AND i.gen = ev.gen AND i.status = 'active')",
]);

// The caller rotates its own credential. env: holds the research secret. cred: from credential(), the current one.
// input: {tv, gen, commitment, nonce}, exactly: tv is the caller's credential version, gen the generation the request
// was built against, commitment recoveryCommitment(recovery nonce), never of the request nonce. Before any store call:
// bad_request (a field missing or extra, an input of another form, a malformed field, a tv other than the
// credential's, a version with no next one, or the commitment of the request nonce), coord_not_configured (no usable
// research secret), unauthorized (the credential does not verify under that secret: it was authenticated with another
// key) and outcome unavailable (minting failed). Then the runner's refusals (coord_schema_mismatch,
// unauthorized, credential_outdated, identity_revoked, identity_suspended, request_reused), then state_changed (the
// generation is not gen) and commitment_reused (already on an enrollment or rotation event). External on success:
// {ok, replay: false, tv, credential}, the new version and its credential.
export async function rotateCredential(binding, env, cred, input) {
  if (!exactly(input, FIELDS.rotate)) return refusal('bad_request');
  const { tv, gen, commitment, nonce } = input;
  if (!rotatable(tv) || !generation(gen) || typeof commitment !== 'string' || !DIGEST.test(commitment)
    || parseNonce(nonce) === null) return refusal('bad_request');
  const by = actorCheck(cred, { scope: 'identity' });
  const rid = by.values.actor_rid;
  if (tv !== by.values.actor_tv) return refusal('bad_request');
  let mint;
  let credential;
  let sameNonce;
  try {
    mint = await successorMinter(env, cred);
    credential = typeof mint === 'function' ? await mint() : null;
    sameNonce = (await recoveryCommitment(nonce)) === commitment;
  } catch {
    return unavailable();
  }
  if (typeof mint !== 'function') return refusal(mint); // coord_not_configured or unauthorized
  // The commitment of the request nonce itself: the nonce sent in the clear would reveal the recovery nonce.
  if (sameNonce) return refusal('bad_request');
  const result = await protectedChange(binding, {
    action: 'rotate', by, nonce, params: { tv, gen, commitment }, values: { gen, commitment },
    event: { subject: '@actor_rid', gen: identityGeneration('@actor_rid'), tv: '@actor_tv + 1',
      commitment: '@commitment' },
    checks: [
      { error: 'state_changed', sql: `${identityGeneration('@actor_rid')} = @gen` },
      // Another event's: the diagnosis reads this check again after the guard wrote this attempt's own event.
      { error: 'commitment_reused', sql: 'NOT EXISTS (SELECT 1 FROM coord_events WHERE commitment = @commitment '
        + 'AND attempt IS NOT @attempt)' },
    ],
    effects: [ADVANCE], post: ROTATED,
  });
  // A rotation is never acknowledged: its replay needs the superseded credential, which the actor check refuses. A
  // replayed outcome here contradicts the stored state, so nothing is released.
  if (result.outcome === 'replayed') return inconsistent('unexpected_replay');
  if (result.outcome !== 'applied') return answered(result);
  // The replacement was minted for the credential's (rid, tv + 1): it leaves only if this attempt's event is that
  // rotation, in the expected generation. The action and the commitment were checked before commit (ROTATED).
  const ev = result.event;
  if (ev.actor !== rid || ev.subject !== rid || ev.tv !== tv + 1 || ev.gen !== gen) return inconsistent('bad_event');
  return answered(result, { replay: false, tv: tv + 1, credential });
}

// The one read of a rotation's recovery, on the service clock: the rotation of the presented credential's identity to
// the version after the presented one, by the identity itself, carrying the commitment of the revealed nonce; that
// version still the identity's, in the rotation's generation and active; at or after the commit and strictly before
// 900 seconds after it (at <= now < at + 900). A later rotation, a suspension (even reinstated inside the window, in
// the same second: the generation tells them apart, never the time) and a revocation each end it for good. A kind
// restriction does not apply (L9). The version is read only when every condition holds; nothing else of the event
// leaves. A clock that reads earlier than the commit is refused; a read stores nothing, so it cannot notice a clock
// that went back to a time inside the window.
const RECOVERY = `SELECT ${SCHEMA_EXACT} AS schema_ok, CASE WHEN ev.id IS NOT NULL AND ev.actor = ev.subject `
  + 'AND ev.commitment = @commitment AND ev.at <= clock.now AND clock.now < ev.at + @window '
  + "AND i.tv = ev.tv AND i.gen = ev.gen AND i.status = 'active' THEN ev.tv END AS tv "
  + 'FROM (SELECT unixepoch() AS now) AS clock '
  + "LEFT JOIN coord_events AS ev ON ev.action = 'rotate' AND ev.subject = @rid AND ev.tv = @next "
  + 'LEFT JOIN coord_identities AS i ON i.rid = ev.subject';

// Recovers the credential of a committed rotation whose answer was lost. env: holds the research secret. cred: from
// credential(), the credential the rotation superseded. input: {recovery}, exactly: the nonce the rotation's commitment
// was made from. Refusals: bad_request (before anything is read), coord_not_configured and unauthorized (as rotation's,
// before the read), coord_schema_mismatch, and recovery_unavailable for every ineligible request, whether or not any
// rotation exists; outcome unavailable when the crypto or the store fails. Writes nothing. External on success:
// {ok, tv, credential}.
export async function recoverRotation(binding, env, cred, input) {
  if (!exactly(input, FIELDS.recover) || parseNonce(input.recovery) === null) return refusal('bad_request');
  const { rid, tv } = credentialOf(cred);
  let mint;
  let commitment;
  try {
    mint = await successorMinter(env, cred);
    commitment = await recoveryCommitment(input.recovery);
  } catch {
    return unavailable();
  }
  if (typeof mint !== 'function') return refusal(mint); // coord_not_configured or unauthorized
  let rows;
  try {
    rows = await store(binding).all(stmt(RECOVERY, { rid, next: tv + 1, commitment, window: COORD.recovery }));
  } catch (e) {
    if (e instanceof StoreError || e instanceof CommittedViolation) return unavailable();
    throw e;
  }
  const row = rows.length === 1 ? rows[0] : null;
  if (row?.schema_ok !== 1 && row?.schema_ok !== 0) return unavailable();
  if (row.schema_ok !== 1) return refusal('coord_schema_mismatch');
  if (row.tv === null) return refusal('recovery_unavailable');
  if (row.tv !== tv + 1) return unavailable();
  let credential;
  try { credential = await mint(); } catch { return unavailable(); }
  return answered({ ok: true, outcome: 'recovered', rid, tv: row.tv }, { tv: row.tv, credential });
}
