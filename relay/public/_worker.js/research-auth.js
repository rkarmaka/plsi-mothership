// Research credentials (contracts/COORD.md §3): the plsr1 bearer check, the read-time identity check, the actor check
// that a protected change puts in its guard, the minter that enrollment and its recovery use (coord-enroll.js), the
// minter of a credential's successor that rotation and its recovery use (coord-rotate.js), and the one accessor of a
// credential's own fields, for rotation recovery alone.
// No route uses it yet. Nothing here creates an identity, writes the store or logs. It shares no secret, token code or
// revocation list with WIRE (tokens.js), and no refusal names a handle, research id, restriction reason, token, secret
// or store message.
import { bearer, fail } from './http.js';
import { b64url, enc, same } from './sign.js';
import { CommittedViolation, StoreError, stmt, store } from './coord-store.js';
import { SCHEMA_VERSION, schemaConsistent } from './coord.js';
import { coordKey } from './coord-keys.js';
import { restrictedIn } from './coord-authority.js';

// COORD §3.1: 'r_' and 32 lowercase hex digits (16 random bytes). The CHECKs in migrations/0002 must agree with these
// two numbers.
export const RID_BYTES = 16;
export const RID_HEX = 2 * RID_BYTES;
export const TV_MAX = 999_999_999_999_999; // the highest credential version: 15 digits, a safe integer
const TV_DIGITS = String(TV_MAX).length;
const SIG_BYTES = 32; // HMAC-SHA256

// plsr1.<b64url("<rid>:<tv>")>.<b64url(HMAC-SHA256(key, "v1r:<rid>:<tv>"))>: unpadded base64url, one spelling only.
// The payload is 2 + RID_HEX + 1 + (1 to TV_DIGITS) bytes; its encoded length bounds follow from that.
const b64len = (bytes) => Math.ceil((bytes * 4) / 3);
const PAYLOAD_BYTES = [2 + RID_HEX + 2, 2 + RID_HEX + 1 + TV_DIGITS];
const TOKEN = new RegExp(`^plsr1\\.([A-Za-z0-9_-]{${b64len(PAYLOAD_BYTES[0])},${b64len(PAYLOAD_BYTES[1])}})`
  + `\\.([A-Za-z0-9_-]{${b64len(SIG_BYTES)}})$`);
const PAYLOAD = new RegExp(`^(r_[0-9a-f]{${RID_HEX}}):([1-9][0-9]{0,${TV_DIGITS - 1}})$`);
// The shortest and the longest token: 'plsr1.' + payload + '.' + signature.
export const TOKEN_LENGTH = Object.freeze(PAYLOAD_BYTES.map((n) => 7 + b64len(n) + b64len(SIG_BYTES)));
// The coord_kinds.kind format. Whether a kind is registered is checked inside the change's transaction
// (coord-op.js), never here.
const KIND = /^[a-z][a-z0-9_]{0,31}$/;

// RESEARCH_TOKEN_SECRET: its format, and that it shares no key material with another COORD secret or a WIRE secret,
// are checked by coord-keys.js.
const binBytes = (bin) => Uint8Array.from(bin, (c) => c.charCodeAt(0));
const unpadded = (s) => s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4);

// The bytes of unpadded base64url text, or null: the bytes must encode back to exactly this text, so no second
// spelling of the same bytes (spare low bits set) passes.
function exactB64url(s) {
  let bytes;
  try { bytes = binBytes(atob(unpadded(s))); } catch { return null; }
  return b64url(bytes) === s ? bytes : null;
}
const ascii = (bytes) => (bytes && bytes.every((b) => b < 0x80) ? String.fromCharCode(...bytes) : null);

async function sign(key, msg) {
  const k = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return b64url(new Uint8Array(await crypto.subtle.sign('HMAC', k, enc.encode(msg))));
}

// mint(rid, tv) with this key: the token credential() accepts for (rid, tv). A TypeError for a rid or tv outside the
// credential's formats; throws when the crypto implementation fails.
const minterWith = (key) => async (rid, tv) => {
  const payload = `${rid}:${tv}`;
  if (typeof rid !== 'string' || !Number.isSafeInteger(tv) || tv > TV_MAX || !PAYLOAD.test(payload)) {
    throw new TypeError('a research id and a credential version');
  }
  return `plsr1.${b64url(enc.encode(payload))}.${await sign(key, `v1r:${payload}`)}`;
};

// The minter of research credentials, or null when RESEARCH_TOKEN_SECRET is missing, malformed or reused: a frozen
// mint(rid, tv) that returns the token credential() accepts for (rid, tv). Nothing is stored: a credential is a
// function of (rid, tv) and the secret, so it can be derived again (COORD §3.3, §9.4). For enrollment and its recovery,
// which mint version 1 and present no credential; a rotation and its recovery mint through successorMinter() alone.
// Throws when the crypto implementation fails, here or in mint(); mint() throws a TypeError for a rid or tv outside
// the credential's formats.
export async function credentialMinter(env) {
  const key = await coordKey(env, 'RESEARCH_TOKEN_SECRET');
  return key ? Object.freeze(minterWith(key)) : null;
}

const CREDENTIALS = new WeakSet(); // only credential() adds to it
// Each credential's own signature, as its token carried it, for successorMinter() alone; only credential() adds to it.
// Held in memory with the credential and gone with it: never exported, stored, logged, answered or put in an event or
// a fingerprint, and credentialOf() does not return it.
const SIGNATURES = new WeakMap();

// The request's research credential as a frozen {rid, tv}, or an error Response. The signature alone: it never reads
// the store, so a forged or malformed token learns nothing about any identity. 503 coord_not_configured (the secret
// is missing, malformed or reused) comes before the header is read; every bad token is the same 401 unauthorized.
export async function credential(request, env) {
  let key;
  try { key = await coordKey(env, 'RESEARCH_TOKEN_SECRET'); } catch { return fail('coord_unavailable', 503); }
  if (!key) return fail('coord_not_configured', 503);
  const parts = TOKEN.exec(bearer(request));
  const payload = parts && PAYLOAD.exec(ascii(exactB64url(parts[1])) ?? '');
  if (!payload) return fail('unauthorized', 401);
  let expected;
  try {
    expected = await sign(key, `v1r:${payload[1]}:${payload[2]}`);
  } catch {
    return fail('coord_unavailable', 503);
  }
  if (!same(parts[2], expected)) return fail('unauthorized', 401);
  const cred = Object.freeze({ rid: payload[1], tv: Number(payload[2]) });
  CREDENTIALS.add(cred);
  SIGNATURES.set(cred, parts[2]);
  return cred;
}

function branded(cred) {
  if (!CREDENTIALS.has(cred)) throw new TypeError('a credential from credential() is required');
  return cred;
}

// The research id and version of a credential from credential(), as a new frozen {rid, tv}; a TypeError for anything
// else, so no object a caller builds passes. For rotation recovery alone (coord-rotate.js; COORD §9.4), which accepts
// the credential its rotation superseded: credential() checked only the signature, and the recovery's one read checks
// that the rotation to the next version committed and is still current. It authorizes nothing: every other operation
// authenticates through actorCheck() or identity(), which require the stored version, and nothing else imports it.
export function credentialOf(cred) {
  const { rid, tv } = branded(cred);
  return Object.freeze({ rid, tv });
}

// The minter of the one credential that may follow a credential from credential(): its research id at the next version,
// for rotation and its recovery alone (coord-rotate.js). It mints with env's RESEARCH_TOKEN_SECRET, and only when the
// credential's own signature verifies under that same key, so a credential authenticated with one secret never yields
// a successor signed with another, whatever env the caller passes (008D.3 final review). Keys are compared as HMAC
// uses them, as coordKey() compares secrets: two secrets HMAC treats as one key are one key. Returns a frozen async
// mint(), taking nothing, or why not: 'coord_not_configured' (the secret is missing, malformed or reused) or
// 'unauthorized' (the credential does not verify under it, as credential() would answer it with this env). Nothing of
// the key or the signature leaves. A TypeError for anything not from credential(); throws when the crypto
// implementation fails, here or in mint(), and mint() throws a TypeError for a credential at TV_MAX (no successor).
export async function successorMinter(env, cred) {
  const { rid, tv } = branded(cred);
  const key = await coordKey(env, 'RESEARCH_TOKEN_SECRET');
  if (!key) return 'coord_not_configured';
  const signature = SIGNATURES.get(cred);
  if (typeof signature !== 'string' || !same(signature, await sign(key, `v1r:${rid}:${tv}`))) return 'unauthorized';
  const mint = minterWith(key);
  return Object.freeze(() => mint(rid, tv + 1));
}

// The operation's scope, explicit: {scope: 'identity'} (the whole identity; kind restrictions do not apply) -> null,
// or {scope: 'kind', kind} -> kind. Each value is read once. Anything else is refused; there is no default.
function scopeKind(s) {
  const plain = s !== null && typeof s === 'object' && [Object.prototype, null].includes(Object.getPrototypeOf(s));
  const keys = plain ? Object.keys(s).sort().join() : '';
  if (keys === 'scope' && s.scope === 'identity') return null;
  if (keys === 'kind,scope') {
    const { scope, kind } = s;
    if (scope === 'kind' && typeof kind === 'string' && KIND.test(kind)) return kind;
  }
  throw new TypeError('an explicit scope is required');
}

const STATUS = { revoked: ['identity_revoked', 401], suspended: ['identity_suspended', 403] };

// Why COORD §3.4 steps 1 and 2 fail, as [error, status], or null when they hold: the stored identity row ({tv, status},
// or undefined), the credential's version and whether a restriction applies. The one precedence for reads (identity)
// and changes (coord-op.js): an unknown identity or a version above the stored one, a version below it, revoked,
// suspended, restricted in the kind.
export function actorRefusal(row, tv, restricted) {
  if (!row || tv > row.tv) return ['unauthorized', 401];
  if (tv < row.tv) return ['credential_outdated', 401];
  if (row.status !== 'active') return STATUS[row.status];
  if (restricted) return ['identity_restricted', 403];
  return null;
}

const wellFormed = (row, rid) => row?.rid === rid && typeof row.handle === 'string' && Number.isSafeInteger(row.tv)
  && row.tv >= 1 && ['active', 'suspended', 'revoked'].includes(row.status);

// The read-time check (COORD §3.4 steps 1 and 2) for a read in scope: one batch reads the schema versions, the
// identity and, in a kind scope, whether it has a live restriction there (restrictedIn: one row, 0 or 1). Returns a
// frozen {rid, handle, tv, status} or an error Response. The result is not a credential and authorizes no change; a
// change repeats the check in its guard (actorCheck). Precedence: store failure, schema mismatch, unknown identity or
// a version above the stored one (unauthorized), a version below it (credential_outdated, saying nothing of the
// current state), revoked, suspended, restricted in the kind.
export async function identity(cred, scope, binding) {
  const { rid, tv } = branded(cred);
  const kind = scopeKind(scope);
  const reads = [
    stmt('SELECT version FROM coord_schema ORDER BY version'),
    stmt('SELECT rid, handle, tv, status FROM coord_identities WHERE rid = @rid', { rid }),
  ];
  if (kind) reads.push(stmt(`SELECT ${restrictedIn('@rid', '@kind')} AS restricted`, { rid, kind }));
  let results;
  try {
    results = await store(binding).batch(reads);
  } catch (e) {
    if (e instanceof StoreError || e instanceof CommittedViolation) return fail('coord_unavailable', 503);
    throw e;
  }
  const [versions, rows, restricted = [{ restricted: 0 }]] = results.map((r) => r.rows);
  if (!schemaConsistent(versions.map((r) => r?.version), SCHEMA_VERSION)) return fail('coord_schema_mismatch', 503);
  if (rows.length > 1 || (rows.length && !wellFormed(rows[0], rid)) || restricted.length !== 1
    || ![0, 1].includes(restricted[0]?.restricted)) {
    return fail('coord_unavailable', 503);
  }
  const row = rows[0];
  const refusal = actorRefusal(row, tv, restricted[0].restricted === 1);
  if (refusal) return fail(...refusal);
  return Object.freeze({ rid, handle: row.handle, tv, status: row.status });
}

const CHECKS = new WeakSet(); // only actorCheck() adds to it
export const isActorCheck = (x) => CHECKS.has(x);

const ACTIVE = 'EXISTS (SELECT 1 FROM coord_identities '
  + "WHERE rid = @actor_rid AND tv = @actor_tv AND status = 'active')";
const UNRESTRICTED = `NOT ${restrictedIn('@actor_rid', '@actor_kind')}`;

// The identity part of a protected change's guard (COORD §3.4 steps 1 and 2), checked inside its transaction: the
// credential's version is the stored one, the identity is active and, in a kind scope, not restricted in that kind.
// It is not authorization: the operation still needs role authority (step 3) and its own guards (step 4), and an
// identity-scope check alone authorizes no operation. Returns a frozen {sql, values, bind}: sql is one parenthesized
// condition; values are named actor_*; bind(own) adds them to the operation's own values, which may not use that
// prefix, so no request value can stand in for the actor. isActorCheck() recognizes the result.
export function actorCheck(cred, scope) {
  const { rid, tv } = branded(cred);
  const kind = scopeKind(scope);
  const values = Object.freeze(kind ? { actor_rid: rid, actor_tv: tv, actor_kind: kind }
    : { actor_rid: rid, actor_tv: tv });
  const sql = kind ? `(${ACTIVE} AND ${UNRESTRICTED})` : `(${ACTIVE})`;
  const bind = (own) => {
    if (own === null || typeof own !== 'object' || Object.keys(own).some((k) => k.startsWith('actor_'))) {
      throw new TypeError('actor_ value names are reserved');
    }
    return { ...own, ...values };
  };
  const check = Object.freeze({ sql, values, bind });
  CHECKS.add(check);
  return check;
}

// (008F.4, F14, decided 2026-12-16 and 2026-12-18) Consent withdrawal stays available during a kind restriction and a
// suspension. withdrawalCheck() is the identity part of a consent withdrawal's guard, and of nothing else: the
// credential's version is the stored one and the identity is 'active' (restricted in the kind or not) or 'suspended';
// a permanently revoked identity is never admitted, and an outdated credential never. The runner (coord-op.js) lets it
// run consent_withdraw alone, so it grants no new consent, no withdrawal for another (the database requires the
// consenter's own event), no review, decision, role or membership change and no other kind-scoped change, and it
// recovers no credential. Accepted risk (Phase A §12.1): whoever holds a current credential can withdraw its owner's
// consent, which only ends publications (the safe direction), is attributed and audited, and is undone by a replacement
// consent and a new publication. Returns a frozen {sql, values, bind} like actorCheck(); isWithdrawalCheck() recognizes
// it, isActorCheck() does not. Always kind-scoped.
const WITHDRAWALS = new WeakSet(); // only withdrawalCheck() adds to it
export const isWithdrawalCheck = (x) => WITHDRAWALS.has(x);
const STANDING = 'EXISTS (SELECT 1 FROM coord_identities '
  + "WHERE rid = @actor_rid AND tv = @actor_tv AND status IN ('active', 'suspended'))";

export function withdrawalCheck(cred, scope) {
  const { rid, tv } = branded(cred);
  const kind = scopeKind(scope);
  if (kind === null) throw new TypeError('a withdrawal acts in a kind');
  const values = Object.freeze({ actor_rid: rid, actor_tv: tv, actor_kind: kind });
  const bind = (own) => {
    if (own === null || typeof own !== 'object' || Object.keys(own).some((k) => k.startsWith('actor_'))) {
      throw new TypeError('actor_ value names are reserved');
    }
    return { ...own, ...values };
  };
  const check = Object.freeze({ sql: `(${STANDING})`, values, bind });
  WITHDRAWALS.add(check);
  return check;
}

// Why the withdrawal check fails, as [error, status], or null when it holds: as actorRefusal(), but a suspended or
// restricted identity passes. The one precedence: an unknown identity or a version above the stored one, a version
// below it, revoked.
export function withdrawalRefusal(row, tv) {
  if (!row || tv > row.tv) return ['unauthorized', 401];
  if (tv < row.tv) return ['credential_outdated', 401];
  if (row.status === 'revoked') return STATUS.revoked;
  return null;
}
