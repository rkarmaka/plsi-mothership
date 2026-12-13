// Permanent self-revocation (contracts/COORD.md §3.2, §5, §9.1, §9.3, §10.1; 008D L6, L9, L16, L20). No route uses it
// yet. An identity revokes itself, with its own current credential, for good. Nothing else revokes an identity: no
// steward, no operator and no other identity, so the request names no target.
// One change, at identity scope (a kind restriction does not apply, L9): the event with the number of codes it voids,
// the voids of exactly those codes in every kind (coord-voids.js), then the identity's status `revoked` at the next
// generation, keeping its credential version: the order migration 0004's rules require. It is refused whole if any
// kind where the identity is an effective steward would be left without one (§5). Nothing is deleted or ended: the
// research id and handle stay reserved, and its grants, codes, voids, restrictions, suspensions, events and credit stay
// as they were. Revoked is final (migration 0002), every credential version of the identity is refused from then on,
// and enrollment recovery, which requires generation 0, ends too (§9.4).
// Expected state (§10.1). The request names the credential version it authenticates with (`tv`, which must be its
// credential's before anything is sent; the runner then requires it to be the stored version) and the identity's
// lifecycle generation (`gen`). Both are in the fingerprint, so a request left unresolved across a suspension and a
// reinstatement, which keep the version, never applies.
// Lost responses. There is no acknowledgement of a committed revocation, and no authentication exception to give one
// (L16): the identical request is refused, `identity_revoked`, by the runner's check of the caller's status. That
// refusal, like any refused retry, does not establish that an earlier unresolved request committed (§10.1).
import { CURRENT, answered, protectedChange } from './coord-op.js';
import { parseNonce } from './coord-codes.js';
import { everyKindKeepsSteward, identityGeneration, stewardsKeptAfter } from './coord-authority.js';
import { VOID_CODES, allVoided, voidCount } from './coord-voids.js';
import { actorCheck } from './research-auth.js';

const refusal = (error) => answered({ ok: false, outcome: 'refused', error });
const generation = (n) => Number.isSafeInteger(n) && n >= 0; // §10.1: a safe non-negative integer

// The request's fields, all required (§10.1). It names no target: a request that names one is refused, never read as
// the caller's own.
const FIELDS = Object.freeze(['tv', 'gen', 'nonce']);
// Strict fields (§10.1): a plain object whose own properties are exactly `names`, each an enumerable data property. A
// missing or extra field, a symbol key, an accessor or another form refuses the whole request before a value is read.
const exactly = (input, names) => input !== null && typeof input === 'object'
  && [Object.prototype, null].includes(Object.getPrototypeOf(input)) && Reflect.ownKeys(input).length === names.length
  && names.every((n) => {
    const d = Object.getOwnPropertyDescriptor(input, n);
    return d?.enumerable === true && 'value' in d;
  });

// After the voids: the identity's transition from active to revoked, at this event's generation. The credential
// version is not written, so it is kept.
const REVOKED = { rows: 1, sql: "UPDATE coord_identities SET status = 'revoked', gen = ev.gen "
  + `FROM ${CURRENT} AND coord_identities.rid = ev.subject AND coord_identities.status = 'active' `
  + 'AND coord_identities.gen + 1 = ev.gen' };

// Before commit: the caller is revoked by this event, at exactly the generation after the expected one and at the
// credential version it authenticated with; no code of its set is left unvoided in any kind; and every kind where it
// held an effective steward grant keeps an effective steward.
const POST = Object.freeze([
  'EXISTS (SELECT 1 FROM coord_events AS ev JOIN coord_identities AS i ON i.rid = ev.subject '
    + "WHERE ev.key = @key AND ev.attempt = @attempt AND ev.subject = @actor_rid AND i.status = 'revoked' "
    + 'AND i.gen = ev.gen AND i.gen = @gen + 1 AND ev.tv = @actor_tv AND i.tv = @actor_tv)',
  allVoided('@actor_rid'),
  stewardsKeptAfter('@actor_rid'),
]);

// The caller revokes its own identity for good. cred: from credential(). input: {tv, gen, nonce}, exactly: tv is the
// caller's credential version, gen the generation the request was built against. Before any store call: bad_request (a
// field missing or extra, a rid or other target among them, an input of another form, a malformed tv, gen or nonce, or
// a tv other than the credential's). Then the runner's refusals (coord_schema_mismatch,
// unauthorized, credential_outdated, identity_revoked, identity_suspended, request_reused), then state_changed (the
// generation is not gen), last_steward. External on success: {ok, replay: false}.
export async function revokeIdentity(binding, cred, input) {
  if (!exactly(input, FIELDS)) return refusal('bad_request');
  const { tv, gen, nonce } = input;
  if (!Number.isSafeInteger(tv) || tv < 1 || !generation(gen) || parseNonce(nonce) === null) return refusal('bad_request');
  const by = actorCheck(cred, { scope: 'identity' });
  if (tv !== by.values.actor_tv) return refusal('bad_request');
  const result = await protectedChange(binding, {
    action: 'revoke_self', by, nonce, params: { tv, gen }, values: { gen },
    event: { subject: '@actor_rid', gen: `${identityGeneration('@actor_rid')} + 1`, tv: '@actor_tv',
      voided: voidCount('@actor_rid') },
    checks: [
      { error: 'state_changed', sql: `${identityGeneration('@actor_rid')} = @gen` },
      { error: 'last_steward', sql: everyKindKeepsSteward('@actor_rid') },
    ],
    effects: [VOID_CODES, REVOKED], post: POST,
  });
  return answered(result, result.ok ? { replay: result.outcome === 'replayed' } : {});
}
