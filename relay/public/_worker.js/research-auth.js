// Research credentials (contracts/COORD.md §3): the plsr1 bearer check, the read-time identity check and the actor
// check that a protected change puts in its guard. No route uses it yet. Nothing here creates an identity, mints a
// credential, writes the store or logs. It shares no secret, token code or revocation list with WIRE (tokens.js), and
// no refusal names a handle, research id, restriction reason, token, secret or store message.
import { bearer, fail } from './http.js';
import { b64url, enc, same } from './sign.js';
import { CommittedViolation, StoreError, stmt, store } from './coord-store.js';
import { SCHEMA_VERSION, schemaConsistent } from './coord.js';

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
const KIND = /^[a-z][a-z0-9_]{0,31}$/; // the coord_restrictions.kind CHECK; which kinds exist is not decided (O1)

// RESEARCH_TOKEN_SECRET: 32 to 64 bytes as lowercase hex, from a CSPRNG (`openssl rand -hex 32`). Only the format is
// checked: the worker cannot tell whether the bytes were drawn at random. It must share no key material with these
// secrets, compared as HMAC uses a key (one over 64 bytes is hashed, a shorter one zero-padded to 64) and in every
// reading of their text: as UTF-8, as hex and as base64. The bootstrap secret joins this list when it exists.
const SECRET = /^(?:[0-9a-f]{2}){32,64}$/;
const OTHERS = ['TOKEN_HMAC_SECRET', 'ADMIN_KEY', 'INTAKE_KEY', 'MOTHERSHIP_SENDER_KEY', 'TURNSTILE_SECRET_KEY'];

const hexBytes = (text) => Uint8Array.from(text.match(/../g), (h) => parseInt(h, 16));
const binBytes = (bin) => Uint8Array.from(bin, (c) => c.charCodeAt(0));
const unpadded = (s) => s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4);

function readings(text) {
  const out = [enc.encode(text)];
  if (/^(?:[0-9a-f]{2})+$/i.test(text)) out.push(hexBytes(text.toLowerCase()));
  if (/^[A-Za-z0-9+/_-]+={0,2}$/.test(text)) {
    try { out.push(binBytes(atob(unpadded(text.replace(/=+$/, ''))))); } catch { /* not base64 */ }
  }
  return out;
}

async function hmacBlock(bytes) {
  const block = new Uint8Array(64);
  block.set(bytes.length > 64 ? new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)) : bytes);
  return b64url(block);
}

// The research HMAC key, or null when the secret is missing, malformed or shares material with another secret.
async function researchKey(env) {
  const text = env.RESEARCH_TOKEN_SECRET;
  if (typeof text !== 'string' || !SECRET.test(text)) return null;
  const key = hexBytes(text);
  const mine = await hmacBlock(key);
  for (const name of OTHERS) {
    const other = env[name];
    if (typeof other !== 'string' || !other) continue;
    for (const bytes of readings(other)) if (same(mine, await hmacBlock(bytes))) return null;
  }
  return key;
}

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

const CREDENTIALS = new WeakSet(); // only credential() adds to it

// The request's research credential as a frozen {rid, tv}, or an error Response. The signature alone: it never reads
// the store, so a forged or malformed token learns nothing about any identity. 503 coord_not_configured (the secret
// is missing, malformed or reused) comes before the header is read; every bad token is the same 401 unauthorized.
export async function credential(request, env) {
  let key;
  try { key = await researchKey(env); } catch { return fail('coord_unavailable', 503); }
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
  return cred;
}

function branded(cred) {
  if (!CREDENTIALS.has(cred)) throw new TypeError('a credential from credential() is required');
  return cred;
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
const wellFormed = (row, rid) => row?.rid === rid && typeof row.handle === 'string' && Number.isSafeInteger(row.tv)
  && row.tv >= 1 && ['active', 'suspended', 'revoked'].includes(row.status);

// The read-time check (COORD §3.4 steps 1 and 2) for a read in scope: one batch reads the schema versions, the
// identity and, in a kind scope, its restriction there. Returns a frozen {rid, handle, tv, status} or an error
// Response. The result is not a credential and authorizes no change; a change repeats the check in its guard
// (actorCheck). Precedence: store failure, schema mismatch, unknown identity or a version above the stored one
// (unauthorized), a version below it (credential_outdated, saying nothing of the current state), revoked,
// suspended, restricted in the kind.
export async function identity(cred, scope, binding) {
  const { rid, tv } = branded(cred);
  const kind = scopeKind(scope);
  const reads = [
    stmt('SELECT version FROM coord_schema ORDER BY version'),
    stmt('SELECT rid, handle, tv, status FROM coord_identities WHERE rid = @rid', { rid }),
  ];
  if (kind) {
    reads.push(stmt('SELECT 1 AS restricted FROM coord_restrictions WHERE rid = @rid AND kind = @kind', { rid, kind }));
  }
  let results;
  try {
    results = await store(binding).batch(reads);
  } catch (e) {
    if (e instanceof StoreError || e instanceof CommittedViolation) return fail('coord_unavailable', 503);
    throw e;
  }
  const [versions, rows, restricted = []] = results.map((r) => r.rows);
  if (!schemaConsistent(versions.map((r) => r?.version), SCHEMA_VERSION)) return fail('coord_schema_mismatch', 503);
  if (rows.length > 1 || (rows.length && !wellFormed(rows[0], rid)) || restricted.length > 1) {
    return fail('coord_unavailable', 503);
  }
  const row = rows[0];
  if (!row || tv > row.tv) return fail('unauthorized', 401);
  if (tv < row.tv) return fail('credential_outdated', 401);
  if (row.status !== 'active') return fail(...STATUS[row.status]);
  if (restricted.length) return fail('identity_restricted', 403);
  return Object.freeze({ rid, handle: row.handle, tv, status: row.status });
}

const ACTIVE = 'EXISTS (SELECT 1 FROM coord_identities '
  + "WHERE rid = @actor_rid AND tv = @actor_tv AND status = 'active')";
const UNRESTRICTED = 'NOT EXISTS (SELECT 1 FROM coord_restrictions WHERE rid = @actor_rid AND kind = @actor_kind)';

// The identity part of a protected change's guard (COORD §3.4 steps 1 and 2), checked inside its transaction: the
// credential's version is the stored one, the identity is active and, in a kind scope, not restricted in that kind.
// It is not authorization: the operation still needs role authority (step 3) and its own guards (step 4), and an
// identity-scope check alone authorizes no operation. Returns a frozen {sql, values, bind}: sql is one parenthesized
// condition; values are named actor_*; bind(own) adds them to the operation's own values, which may not use that
// prefix, so no request value can stand in for the actor.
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
  return Object.freeze({ sql, values, bind });
}
