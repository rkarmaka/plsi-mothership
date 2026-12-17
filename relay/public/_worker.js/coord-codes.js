// What a COORD client holds and the store never does (contracts/COORD.md §8.1, §9.4, §10.1): codes, request nonces
// and recovery nonces, and the SHA-256 digests kept in their place. Also the request fingerprint, the digest of what a
// request asked for. Each digest is taken over a domain-separated, length-prefixed framing of fixed fields: the
// domain's ASCII, a zero byte, then each field as a 4-byte big-endian length and its UTF-8 bytes. This frames a few
// fixed atoms for hashing. It serializes no document, so it is not the COORD document form (COORD §13: codes, nonces
// and requests are not such documents). Parsing is strict: one spelling only; anything else is refused, never
// repaired.
import { enc, sha256Hex } from './sign.js';

const DOMAIN = Object.freeze({
  code: 'coord/v1/code',
  request: 'coord/v1/request-key',
  fingerprint: 'coord/v1/request-fingerprint',
  recovery: 'coord/v1/recovery-commitment',
});
const SECRET_BYTES = 16; // codes and nonces: 128 bits from the platform CSPRNG
const NONCE = /^[0-9a-f]{32}$/;
const CODE = /^plsc1-([erb])-[0-9a-f]{32}$/;
const TYPES = Object.freeze({ e: 'enrollment', r: 'role', b: 'bootstrap' });
const LETTER = Object.freeze({ enrollment: 'e', role: 'r', bootstrap: 'b' });
const ACTION = /^[a-z][a-z_]{0,31}$/;
const NAME = /^[a-z][a-z0-9_]{0,31}$/;
const KIND = /^[a-z][a-z0-9_]{0,31}$/;
const RID = /^r_[0-9a-f]{32}$/;
const MAX_VALUE_BYTES = 1024; // the store's limit on a bound string (coord-store.js)

const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');

function framed(domain, fields) {
  const parts = [enc.encode(domain), new Uint8Array([0])];
  for (const field of fields) {
    const bytes = enc.encode(field);
    const length = new Uint8Array(4);
    new DataView(length.buffer).setUint32(0, bytes.length);
    parts.push(length, bytes);
  }
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}
const digest = (domain, fields) => sha256Hex(framed(domain, fields));

// A request nonce (D8) or a recovery nonce (D3): exactly 32 lowercase hex digits, 128 bits the client draws from a
// CSPRNG for one request or one enrollment. The text itself, or null.
export const parseNonce = (text) => (typeof text === 'string' && NONCE.test(text) ? text : null);

function nonce(text) {
  if (parseNonce(text) === null) throw new TypeError('a nonce from parseNonce() is required');
  return text;
}

// The request key (D8): the event's unique key, so a nonce is used by one committed change only.
export const requestKey = (text) => digest(DOMAIN.request, [nonce(text)]);

// The recovery commitment (D3): an enrollment request carries it; only the recovery request reveals the nonce.
export const recoveryCommitment = (text) => digest(DOMAIN.recovery, [nonce(text)]);

// Code text: 'plsc1-', the type letter (e enrollment, r role, b bootstrap), '-', and 32 lowercase hex digits. Its
// type, or null for anything else.
export function parseCode(text) {
  const m = typeof text === 'string' ? CODE.exec(text) : null;
  return m ? TYPES[m[1]] : null;
}

// The verification digest stored for a code (D9): over the whole text, so the type is bound. Null when malformed.
export const codeDigest = async (text) => (parseCode(text) === null ? null : digest(DOMAIN.code, [text]));

// A fresh code of a type: {text, digest}. The text goes to the issuer once and is never stored.
export async function newCode(type) {
  if (!Object.hasOwn(LETTER, type)) throw new TypeError('unknown code type');
  const text = `plsc1-${LETTER[type]}-${hex(crypto.getRandomValues(new Uint8Array(SECRET_BYTES)))}`;
  return { text, digest: await codeDigest(text) };
}

function fieldValue(v) {
  if (Number.isSafeInteger(v)) return `i${v}`;
  if (typeof v !== 'string' || !v.isWellFormed() || enc.encode(v).length > MAX_VALUE_BYTES) {
    throw new TypeError('a parameter is a short string or a safe integer');
  }
  // A code is a secret: pass its digest. (A bare nonce cannot be told from other hex text, such as a handle; callers
  // pass request and recovery nonces only to requestKey and recoveryCommitment.)
  if (parseCode(v) !== null) throw new TypeError('a code is never a parameter');
  return `s${v}`;
}

// The request fingerprint (D8), versioned by its domain: the action, the authenticated principal (a research id,
// 'executor:' and an executor id (008F.1), 'bootstrap', 'enrollment' or 'operator'), the scope ('identity' or
// 'kind:<kind>') and the request's parameters, a plain object of names to strings or safe integers in which secrets
// appear only as their digests. The parameters include any record a request targets and any prior state it expects
// (COORD §10.1). A change to any of them gives another fingerprint, so a reused request nonce with other parameters is
// told apart from a replay.
export function requestFingerprint({ action, principal, scope, params }) {
  if (typeof action !== 'string' || !ACTION.test(action)) throw new TypeError('bad action');
  const isRid = typeof principal === 'string' && (RID.test(principal)
    || (principal.startsWith('executor:') && RID.test(principal.slice(9))));
  if (!(['bootstrap', 'enrollment', 'operator'].includes(principal) || isRid)) throw new TypeError('bad principal');
  const isKind = typeof scope === 'string' && scope.startsWith('kind:') && KIND.test(scope.slice(5));
  if (!(scope === 'identity' || isKind)) throw new TypeError('bad scope');
  const plain = params !== null && typeof params === 'object'
    && [Object.prototype, null].includes(Object.getPrototypeOf(params));
  if (!plain || Object.getOwnPropertySymbols(params).length) throw new TypeError('params is a plain object');
  const names = Object.keys(params).sort();
  if (!names.every((n) => NAME.test(n))) throw new TypeError('bad parameter name');
  return digest(DOMAIN.fingerprint, [action, principal, scope, ...names.flatMap((n) => [n, fieldValue(params[n])])]);
}
