// Executor credentials (contracts/COORD.md §4.10; 008F Phase A F1 to F3; 008F.1): the plsx1 bearer check, the minter
// that executor creation uses (coord-executors.js), the actor check that a protected change puts in its guard, and the
// refusal precedence the runner explains it with (coord-op.js). No route uses it yet.
// An executor is its own principal, never a research identity. This module and the research credential module import
// nothing from each other, so no research credential path yields an executor and no executor path a research identity.
// The two share no secret (COORD_EXECUTOR_SECRET is kept apart from every other by coordKey()), no token prefix (plsx1
// is this module's alone), no signing domain ('v1x:') and no brand. Nothing here creates an executor, writes the store
// or logs, and no refusal names an executor id, a token, a secret or a store message.
import { bearer, fail } from './http.js';
import { b64url, enc, same } from './sign.js';
import { coordKey } from './coord-keys.js';

// An executor id: 'r_' and 32 lowercase hex digits (the actor format, migration 0009), drawn in the namespace research
// ids also use and never a research identity's.
const XID_HEX = 32;
export const XTV_MAX = 999_999_999_999_999; // the highest credential version: 15 digits, a safe integer
const XTV_DIGITS = String(XTV_MAX).length;
const SIG_BYTES = 32; // HMAC-SHA256

// plsx1.<b64url("<xid>:<tv>")>.<b64url(HMAC-SHA256(COORD_EXECUTOR_SECRET, "v1x:<xid>:<tv>"))>: unpadded base64url, one
// spelling only. The payload is 2 + XID_HEX + 1 + (1 to XTV_DIGITS) bytes; its encoded length bounds follow from that.
const b64len = (bytes) => Math.ceil((bytes * 4) / 3);
const PAYLOAD_BYTES = [2 + XID_HEX + 2, 2 + XID_HEX + 1 + XTV_DIGITS];
const TOKEN = new RegExp(`^plsx1\\.([A-Za-z0-9_-]{${b64len(PAYLOAD_BYTES[0])},${b64len(PAYLOAD_BYTES[1])}})`
  + `\\.([A-Za-z0-9_-]{${b64len(SIG_BYTES)}})$`);
const PAYLOAD = new RegExp(`^(r_[0-9a-f]{${XID_HEX}}):([1-9][0-9]{0,${XTV_DIGITS - 1}})$`);
const KIND = /^[a-z][a-z0-9_]{0,31}$/;
const DOMAIN = 'v1x:'; // the signing domain of executor credentials, and of nothing else

// The same strict reading as the research credential's, kept separate so that neither module imports the other: the
// bytes of unpadded base64url text, or null, and only when the bytes encode back to exactly this text.
const binBytes = (bin) => Uint8Array.from(bin, (c) => c.charCodeAt(0));
const unpadded = (s) => s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4);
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

// The minter of executor credentials, or null when COORD_EXECUTOR_SECRET is missing, malformed or shares key material
// with another secret: a frozen mint(xid, tv) returning the token executorCredential() accepts for (xid, tv). Nothing
// is stored, and the credential is answered once, by the change that created its executor; it is never recovered (F3).
// Throws when the crypto implementation fails; mint() throws a TypeError for an id or version outside the formats.
export async function executorMinter(env) {
  const key = await coordKey(env, 'COORD_EXECUTOR_SECRET');
  if (!key) return null;
  return Object.freeze(async (xid, tv) => {
    const payload = `${xid}:${tv}`;
    if (typeof xid !== 'string' || !Number.isSafeInteger(tv) || tv > XTV_MAX || !PAYLOAD.test(payload)) {
      throw new TypeError('an executor id and a credential version');
    }
    return `plsx1.${b64url(enc.encode(payload))}.${await sign(key, `${DOMAIN}${payload}`)}`;
  });
}

const CREDENTIALS = new WeakSet(); // only executorCredential() adds to it

// The request's executor credential as a frozen {xid, tv}, or an error Response. The signature alone: it never reads
// the store, so a forged or malformed token learns nothing about any executor. 503 coord_not_configured (the secret is
// missing, malformed or reused) comes before the header is read; every bad token, a research credential included, is
// the same 401 unauthorized.
export async function executorCredential(request, env) {
  let key;
  try { key = await coordKey(env, 'COORD_EXECUTOR_SECRET'); } catch { return fail('coord_unavailable', 503); }
  if (!key) return fail('coord_not_configured', 503);
  const parts = TOKEN.exec(bearer(request));
  const payload = parts && PAYLOAD.exec(ascii(exactB64url(parts[1])) ?? '');
  if (!payload) return fail('unauthorized', 401);
  let expected;
  try {
    expected = await sign(key, `${DOMAIN}${payload[1]}:${payload[2]}`);
  } catch {
    return fail('coord_unavailable', 503);
  }
  if (!same(parts[2], expected)) return fail('unauthorized', 401);
  const cred = Object.freeze({ xid: payload[1], tv: Number(payload[2]) });
  CREDENTIALS.add(cred);
  return cred;
}

const CHECKS = new WeakSet(); // only executorCheck() adds to it
export const isExecutorCheck = (x) => CHECKS.has(x);

// The executor part of a protected change's guard, checked inside its transaction: the executor exists, its stored
// credential version is the credential's, it is of the change's kind, it is not revoked and it has not expired by the
// service clock the guard reads (clock.now). It is not authorization for any effect: each executor operation still
// checks the effect's kind and type against the executor's scope (scopedTo()). An executor acts in exactly one kind, so
// its scope is always {scope: 'kind', kind}. Returns a frozen {sql, values, bind}: values are named actor_*, and
// bind(own) adds them to the operation's own values, which may not use that prefix. isExecutorCheck() recognizes it.
export function executorCheck(cred, scope) {
  if (!CREDENTIALS.has(cred)) throw new TypeError('a credential from executorCredential() is required');
  const plain = scope !== null && typeof scope === 'object'
    && [Object.prototype, null].includes(Object.getPrototypeOf(scope));
  const { scope: kindScope, kind } = plain ? scope : {};
  if (!plain || Object.keys(scope).sort().join() !== 'kind,scope' || kindScope !== 'kind' || typeof kind !== 'string'
    || !KIND.test(kind)) {
    throw new TypeError('an executor acts in an explicit kind scope');
  }
  const values = Object.freeze({ actor_xid: cred.xid, actor_xtv: cred.tv, actor_kind: kind });
  const sql = '(EXISTS (SELECT 1 FROM coord_executors WHERE id = @actor_xid AND tv = @actor_xtv '
    + 'AND kind = @actor_kind AND revoked_at IS NULL AND expires_at > clock.now))';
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

// The executor (@actor_xid) is scoped to the effect over the row alias `f`: of its kind, and holding its type. For the
// guards of 008F.2's operations, beside migration 0009's rules, which check the same.
export const scopedTo = (f) => {
  if (typeof f !== 'string' || !/^[a-z_][a-z0-9_]*$/.test(f)) throw new TypeError('a row alias');
  return 'EXISTS (SELECT 1 FROM coord_executors AS sx JOIN coord_executor_types AS st ON st.executor = sx.id '
    + `WHERE sx.id = @actor_xid AND sx.kind = ${f}.kind AND st.type = ${f}.type)`;
};

const REFUSAL = Object.freeze({ revoked: ['executor_revoked', 401], expired: ['executor_expired', 401],
  scope: ['executor_scope', 403] });

// Why the executor check fails, as [error, status], or null when it holds: the stored executor ({tv, kind, revoked,
// expired}, or undefined), the credential's version and the change's kind. The one precedence: an unknown executor or a
// version above the stored one, a version below it, revoked, expired, of another kind.
export function executorRefusal(row, tv, kind) {
  if (!row || tv > row.tv) return ['unauthorized', 401];
  if (tv < row.tv) return ['credential_outdated', 401];
  if (row.revoked) return REFUSAL.revoked;
  if (row.expired) return REFUSAL.expired;
  if (row.kind !== kind) return REFUSAL.scope;
  return null;
}
