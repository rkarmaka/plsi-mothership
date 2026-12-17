// Enrollment and its recovery (contracts/COORD.md §3.1, §8.2, §9.4; D3, D4, D6). No route uses it yet.
// Enrollment presents an enrollment code, a handle and a recovery commitment, with no Authorization header, and
// creates one research identity with no role, at credential version 1. The credential is never stored: the research
// id is drawn and its credential minted before the change is sent, so a relay that cannot mint refuses before
// anything commits, and the credential leaves only with the change that created that identity.
// Lost responses: the identical enrollment request after a commit says only that it committed, with no credential and
// no research id, so knowing the code and the commitment yields nothing. The credential comes back only through
// recovery: the same code and handle, and the recovery nonce the commitment was made from, within 900 seconds of the
// commit. Recovery is one read: it writes nothing, spends nothing, records no event and never extends its window.
// The code is a bearer secret until it is spent, and the recovery request carries the code and the nonce: whoever
// intercepts the code before it is redeemed can enroll in the holder's place, and whoever intercepts a recovery
// request can recover the credential within the window. TLS is the protection against both (§9.4).
import { COORD } from './config.js';
import { SCHEMA_EXACT } from './coord.js';
import { CommittedViolation, StoreError, stmt, store } from './coord-store.js';
import { CURRENT, ENROLLMENT, answered, protectedChange } from './coord-op.js';
import { codeDigest, parseCode, parseNonce, recoveryCommitment } from './coord-codes.js';
import { isId, newId } from './coord-ids.js';
import { grantEffective, kindInitialized } from './coord-authority.js';
import { notVoided } from './coord-voids.js';
import { credentialMinter } from './research-auth.js';

const HANDLE = /^[a-z0-9_-]{3,32}$/; // COORD §3.1; migrations/0002
const DIGEST = /^[0-9a-f]{64}$/;
const VERSION = 1; // an enrolled identity's first credential version (migration 0004 requires it)
const GENERATION = 0; // and its first lifecycle generation: never suspended or revoked (migration 0004)

const refusal = (error) => answered({ ok: false, outcome: 'refused', error });
const unavailable = () => answered({ ok: false, outcome: 'unavailable' });

// An enrollment carries no credential (D6). Only the header's presence is read; its value is never read or described.
function credentialPresent(headers) {
  if (!(headers instanceof Headers)) throw new TypeError('the request headers');
  return headers.has('authorization');
}

// The issuer is still eligible (§8.2, D4): an operator code's kind is not initialized; a steward code's grant is still
// effective. Over the code row c.
const ISSUER_ELIGIBLE = `CASE WHEN c.issuer_grant IS NULL THEN NOT ${kindInitialized('c.kind')} `
  + `ELSE ${grantEffective('c.issuer_grant', 'steward')} END`;

// The code redeems: an outstanding enrollment code before its expiry, never voided (coord-voids.js), from an issuer
// still eligible. Every failure is one refusal, code_invalid, so a caller without a valid code learns nothing about any
// code record or identity.
const CODE_LIVE = "c.id IS NOT NULL AND c.state = 'outstanding' AND c.expires_at > clock.now AND "
  + `${notVoided('c.id')} AND ${ISSUER_ELIGIBLE}`;

// The identity first, then the code's closing, the order migration 0003's rules require. Each copies the event.
const EFFECTS = Object.freeze([
  { rows: 1, sql: 'INSERT INTO coord_identities (rid, handle, tv, status, created_at) '
    + `SELECT ev.subject, @handle, ${VERSION}, 'active', ev.at FROM ${CURRENT}` },
  { rows: 1, sql: "UPDATE coord_codes SET state = 'redeemed', closed_at = ev.at, close_event = ev.id "
    + `FROM ${CURRENT} AND coord_codes.id = ev.code_id AND coord_codes.state = 'outstanding'` },
]);

// Before commit: the identity is exactly the one this attempt's event names (the drawn rid, as actor and subject),
// created by it with the handle at version 1 and active; this event closed the presented code with the commitment;
// and the new identity holds no grant and initialized no kind. The code-closing rule alone only checks that some
// identity with the event's subject exists.
const POST = Object.freeze([
  'EXISTS (SELECT 1 FROM coord_events AS ev JOIN coord_identities AS i ON i.rid = ev.subject '
    + 'JOIN coord_codes AS c ON c.id = ev.code_id AND c.close_event = ev.id '
    + 'WHERE ev.key = @key AND ev.attempt = @attempt AND ev.subject = @new_rid AND ev.actor = @new_rid '
    + `AND ev.commitment = @commitment AND i.handle = @handle AND i.tv = ${VERSION} AND i.status = 'active' `
    + "AND i.created_at = ev.at AND c.state = 'redeemed' AND c.type = 'enrollment' AND c.digest = @digest)",
  'NOT EXISTS (SELECT 1 FROM coord_roles WHERE rid = @new_rid)',
  'NOT EXISTS (SELECT 1 FROM coord_kind_init WHERE rid = @new_rid)',
]);

// Enrolls a new research identity. headers: the request's Headers. input: {code, handle, commitment, nonce}:
// commitment is recoveryCommitment(recovery nonce), 64 lowercase hex digits, and the recovery nonce is never the
// request nonce. Refusals, in order: credential_not_allowed (any Authorization header; nothing else is read),
// bad_request, code_invalid (malformed, of another type, unknown, closed, expired, void, or its issuer no longer
// eligible), coord_not_configured (no usable research secret), handle_taken, commitment_reused (the commitment is
// already on an event: one recovery nonce opens at most one recovery, migration 0004), id_collision (the drawn id is
// a research identity's or an executor's); and the runner's
// coord_schema_mismatch and request_reused. A handle is checked only for a valid code. Returns {internal, external}
// (coord-op.js answered()); external: {ok, replay: false, rid, handle, credential} when this request created the
// identity, {ok, replay: true} when the identical request committed earlier, else {ok: false, error}.
export async function enroll(binding, env, headers, input) {
  if (credentialPresent(headers)) return refusal('credential_not_allowed');
  const { code, handle, commitment, nonce } = input ?? {};
  if (parseNonce(nonce) === null || typeof handle !== 'string' || !HANDLE.test(handle)
    || typeof commitment !== 'string' || !DIGEST.test(commitment)) return refusal('bad_request');
  if (parseCode(code) !== 'enrollment') return refusal('code_invalid');
  const rid = newId('r');
  let mint;
  let credential;
  let digest;
  let sameNonce;
  try {
    mint = await credentialMinter(env);
    credential = mint && await mint(rid, VERSION);
    [digest, sameNonce] = await Promise.all([codeDigest(code),
      recoveryCommitment(nonce).then((c) => c === commitment)]);
  } catch {
    return unavailable();
  }
  if (!mint) return refusal('coord_not_configured');
  // The commitment of the request nonce itself: the nonce sent in the clear would reveal the recovery nonce.
  if (sameNonce) return refusal('bad_request');
  const result = await protectedChange(binding, {
    action: 'enroll', by: ENROLLMENT, scope: { scope: 'identity' }, nonce,
    params: { code_digest: digest, handle, commitment },
    values: { digest, handle, commitment, new_rid: rid },
    from: ["LEFT JOIN coord_codes AS c ON c.digest = @digest AND c.type = 'enrollment'"],
    event: { subject: '@new_rid', kind: 'c.kind', code_id: 'c.id', commitment: '@commitment' },
    checks: [
      { error: 'code_invalid', sql: CODE_LIVE },
      { error: 'handle_taken', sql: 'NOT EXISTS (SELECT 1 FROM coord_identities WHERE handle = @handle)' },
      // Another event's: the diagnosis reads this check again after the guard wrote this attempt's own event.
      { error: 'commitment_reused', sql: 'NOT EXISTS (SELECT 1 FROM coord_events WHERE commitment = @commitment '
        + 'AND attempt IS NOT @attempt)' },
      // The drawn id is new in the one id namespace research identities and executors share (migration 0009).
      { error: 'id_collision', sql: 'NOT EXISTS (SELECT 1 FROM coord_identities WHERE rid = @new_rid) '
        + 'AND NOT EXISTS (SELECT 1 FROM coord_executors WHERE id = @new_rid)' },
    ],
    effects: EFFECTS, post: POST,
  });
  // A committed earlier enrollment is acknowledged, never identified: no research id, no credential (§9.4).
  if (result.outcome === 'replayed') return answered(result, { replay: true });
  if (result.outcome !== 'applied') return answered(result);
  // The credential was minted for the drawn rid: it leaves only if this attempt's event created exactly that identity.
  if (result.event.subject !== rid || result.event.actor !== rid) {
    return answered({ ok: false, outcome: 'inconsistent', violation: 'bad_event' });
  }
  return answered(result, { replay: false, rid, handle, credential });
}

// The one read of recovery, on the service clock: the presented code, redeemed by an enrollment event carrying the
// commitment of the revealed nonce, whose identity has the handle, was created by that event, is still at version 1,
// generation 0 and active, and whose code's issuer is still eligible; at or after the commit and strictly before 900
// seconds after it (at <= now < at + 900). Generation 0 means the identity was never suspended: a suspension ends
// recovery for good, even after a reinstatement inside the window, and the generation tells the two apart without
// comparing times (008D). A clock that reads earlier than the committed event is refused rather than taken as
// inside the window; a read stores nothing, so it cannot notice a clock that went back to a time inside the window.
// The research id is read only when every condition holds. A kind restriction does not apply: enrollment and its
// credential concern the whole identity (D7).
const RECOVERY = `SELECT ${SCHEMA_EXACT} AS schema_ok, CASE WHEN ev.id IS NOT NULL AND ev.actor = ev.subject `
  + 'AND ev.commitment = @commitment AND ev.at <= clock.now AND clock.now < ev.at + @window '
  + `AND i.handle = @handle AND i.tv = ${VERSION} AND i.gen = ${GENERATION} `
  + `AND i.status = 'active' AND i.created_at = ev.at AND ${ISSUER_ELIGIBLE} THEN ev.subject END AS rid `
  + 'FROM (SELECT unixepoch() AS now) AS clock '
  + "LEFT JOIN coord_codes AS c ON c.digest = @digest AND c.type = 'enrollment' AND c.state = 'redeemed' "
  + "LEFT JOIN coord_events AS ev ON ev.id = c.close_event AND ev.action = 'enroll' AND ev.code_id = c.id "
  + 'LEFT JOIN coord_identities AS i ON i.rid = ev.subject';

// Recovers the credential of a committed enrollment whose response was lost. headers: the request's Headers. input:
// {code, handle, recovery}: recovery is the nonce the enrollment's commitment was made from. Every ineligible request
// is the same refusal, recovery_unavailable, whether or not any enrollment, code or identity exists. Writes nothing.
// Returns {internal, external}; external on success: {ok, rid, credential}.
export async function recoverEnrollment(binding, env, headers, input) {
  if (credentialPresent(headers)) return refusal('credential_not_allowed');
  const { code, handle, recovery } = input ?? {};
  if (parseNonce(recovery) === null || typeof handle !== 'string' || !HANDLE.test(handle)) {
    return refusal('bad_request');
  }
  if (parseCode(code) !== 'enrollment') return refusal('recovery_unavailable');
  let mint;
  let digest;
  let commitment;
  try {
    mint = await credentialMinter(env);
    [digest, commitment] = await Promise.all([codeDigest(code), recoveryCommitment(recovery)]);
  } catch {
    return unavailable();
  }
  if (!mint) return refusal('coord_not_configured');
  let rows;
  try {
    rows = await store(binding).all(stmt(RECOVERY, { digest, commitment, handle, window: COORD.recovery }));
  } catch (e) {
    if (e instanceof StoreError || e instanceof CommittedViolation) return unavailable();
    throw e;
  }
  const row = rows.length === 1 ? rows[0] : null;
  if (row?.schema_ok !== 1 && row?.schema_ok !== 0) return unavailable();
  if (row.schema_ok !== 1) return refusal('coord_schema_mismatch');
  if (row.rid === null) return refusal('recovery_unavailable');
  if (!isId('r', row.rid)) return unavailable();
  let credential;
  try { credential = await mint(row.rid, VERSION); } catch { return unavailable(); }
  return answered({ ok: true, outcome: 'recovered', rid: row.rid }, { rid: row.rid, credential });
}
