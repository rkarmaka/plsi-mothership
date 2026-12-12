// Bootstrap (contracts/COORD.md §6; D2): the operator's bootstrap secret, and the mode B redemption that gives a kind
// its first steward. No route uses it yet. The secret authenticates the operator for issuing and cancelling operator
// codes (coord-issue.js) and for nothing else. A bootstrap code is bound at issuance to an existing research identity;
// redeeming it needs that identity's own current credential. Before issuing one, the operator verifies out of band
// that the intended person controls that identity and its credential: the relay makes no identity-verification claim.
// Nothing here logs, stores or echoes a secret, a code or a credential.
import { enc, same, sha256Hex } from './sign.js';
import { coordKey } from './coord-keys.js';
import { CURRENT, answered, protectedChange } from './coord-op.js';
import { codeDigest, parseCode, parseNonce } from './coord-codes.js';
import { newId } from './coord-ids.js';
import { kindInitialized } from './coord-authority.js';
import { actorCheck } from './research-auth.js';

const KIND = /^[a-z][a-z0-9_]{0,31}$/;
const MAX_PRESENTED = 256; // longer than any well-formed secret (128 hex digits); longer text is refused unhashed

// Why the presented secret does not authenticate the operator, or null when it does. 'coord_not_configured':
// COORD_BOOTSTRAP_SECRET is missing, malformed or shares key material with another secret (coord-keys.js), so every
// presented value fails closed. 'coord_unavailable': the crypto implementation failed. 'unauthorized': anything else
// that is not exactly the configured text. The SHA-256 digests of the two texts are compared in constant time, so the
// comparison reveals neither the secret's bytes nor its length. The answer never names the secret or the value.
export async function bootstrapRefusal(env, presented) {
  let key;
  try { key = await coordKey(env, 'COORD_BOOTSTRAP_SECRET'); } catch { return 'coord_unavailable'; }
  if (!key) return 'coord_not_configured';
  if (typeof presented !== 'string' || presented.length > MAX_PRESENTED || !presented.isWellFormed()) {
    return 'unauthorized';
  }
  let digests;
  try {
    digests = await Promise.all([presented, env.COORD_BOOTSTRAP_SECRET].map((t) => sha256Hex(enc.encode(t))));
  } catch {
    return 'coord_unavailable';
  }
  return same(digests[0], digests[1]) ? null : 'unauthorized';
}

const refusal = (error) => answered({ ok: false, outcome: 'refused', error });

// The bound, outstanding, unexpired bootstrap code of this kind, joined by its digest (unique).
const CODE = "LEFT JOIN coord_codes AS c ON c.digest = @digest AND c.type = 'bootstrap' AND c.kind = @scope_kind";

// The effects, in the order migration 0003's rules require: the initialization, the steward grant, the code's closing.
// Each copies this attempt's event and changes exactly one row.
const EFFECTS = Object.freeze([
  { rows: 1, sql: 'INSERT INTO coord_kind_init (kind, rid, code_id, event_id, at) '
    + `SELECT ev.kind, ev.subject, ev.code_id, ev.id, ev.at FROM ${CURRENT}` },
  { rows: 1, sql: 'INSERT INTO coord_roles (id, rid, role, kind, code_id, granted_at, grant_event) '
    + `SELECT ev.grant_id, ev.subject, ev.role, ev.kind, ev.code_id, ev.at, ev.id FROM ${CURRENT}` },
  { rows: 1, sql: "UPDATE coord_codes SET state = 'redeemed', closed_at = ev.at, close_event = ev.id "
    + `FROM ${CURRENT} AND coord_codes.id = ev.code_id AND coord_codes.state = 'outstanding'` },
]);

// Before commit: the kind is initialized by this event for this identity with this code, its one grant is the
// redeemer's live steward grant from this event and counts as effective authority, and the code is closed by it.
const POST = Object.freeze([
  'EXISTS (SELECT 1 FROM coord_events AS ev '
    + 'JOIN coord_kind_init AS k ON k.event_id = ev.id AND k.kind = ev.kind AND k.rid = ev.subject '
    + 'AND k.code_id = ev.code_id '
    + 'JOIN coord_roles AS g ON g.id = ev.grant_id AND g.grant_event = ev.id AND g.code_id = ev.code_id '
    + 'JOIN coord_codes AS c ON c.id = ev.code_id AND c.close_event = ev.id '
    + 'JOIN coord_effective_roles AS r ON r.grant_id = g.id '
    + 'WHERE ev.key = @key AND ev.attempt = @attempt AND ev.kind = @scope_kind AND ev.subject = @actor_rid '
    + "AND g.rid = @actor_rid AND g.role = 'steward' AND g.kind = @scope_kind AND g.ended_at IS NULL "
    + "AND c.state = 'redeemed' AND c.type = 'bootstrap' AND c.digest = @digest "
    + "AND r.rid = @actor_rid AND r.role = 'steward' AND r.kind = @scope_kind)",
  '(SELECT count(*) FROM coord_roles WHERE kind = @scope_kind) = 1',
]);

// Redeems a bootstrap code: the bound identity, acting with its own current credential, becomes the first steward of
// the code's kind, which is then initialized for good. cred: from credential(). input: {kind, code, nonce}. One
// protected change: the audit event, then the effects above, each counted, then POST. A code that is unknown, of
// another kind, bound to another identity, closed or expired is one refusal, code_invalid; then kind_initialized.
// The identical request after a commit (a lost response) is answered from its event while the redeemer's credential
// is current and it is active and unrestricted in the kind; it grants nothing again. Returns {internal, external}
// (coord-op.js answered()); external on success: {ok, replay, kind, role, grant_id}, the steward grant this redemption
// created, taken from its event (a replay names the original grant, never a later one).
export async function redeemBootstrapCode(binding, cred, input) {
  const { kind, code, nonce } = input ?? {};
  if (typeof kind !== 'string' || !KIND.test(kind) || parseNonce(nonce) === null) return refusal('bad_request');
  const by = actorCheck(cred, { scope: 'kind', kind });
  if (parseCode(code) !== 'bootstrap') return refusal('code_invalid');
  let digest;
  try { digest = await codeDigest(code); } catch { return answered({ ok: false, outcome: 'unavailable' }); }
  const result = await protectedChange(binding, {
    action: 'bootstrap_redeem', by, nonce, params: { code_digest: digest },
    values: { digest, grant_id: newId('g') },
    from: [CODE],
    event: { subject: '@actor_rid', role: "'steward'", code_id: 'c.id', grant_id: '@grant_id' },
    checks: [
      { error: 'code_invalid', sql: "c.id IS NOT NULL AND c.rid = @actor_rid AND c.state = 'outstanding' "
        + 'AND c.expires_at > clock.now' },
      { error: 'kind_initialized', sql: `NOT ${kindInitialized('@scope_kind')}` },
      { error: 'id_collision', sql: 'NOT EXISTS (SELECT 1 FROM coord_roles WHERE id = @grant_id)' },
    ],
    effects: EFFECTS, post: POST,
  });
  return answered(result, result.ok
    ? { replay: result.outcome === 'replayed', kind, role: 'steward', grant_id: result.event.grant_id } : {});
}
