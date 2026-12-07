// canon-v1, the canonical JSON of COORD documents (contracts/canon-v1/README.md): RFC 8785 (JCS) with the canon-v1
// profile. Not imported by any route yet, and never used for WIRE bodies: a canon-v1 hash is not a WIRE or PLSI hash.
// It serializes JSON values only, never runs toJSON, getters or other user code, refuses what it cannot carry rather
// than dropping it, and refuses nesting deeper than MAX_DEPTH. No error message echoes the input.

import { enc, sha256Hex } from './sign.js';

const MAX_SAFE = Number.MAX_SAFE_INTEGER; // 2**53 - 1: a larger number is refused, so no parser can round it
const MAX_DEPTH = 32; // a root object or array is depth 1, each nested one adds 1; scalars add none
const UTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }); // invalid UTF-8 throws; a BOM is kept

export class CanonError extends Error {}

function number(x) {
  if (!Number.isFinite(x)) throw new CanonError('NaN or Infinity');
  if (Math.abs(x) > MAX_SAFE) throw new CanonError('number outside the safe range');
  return String(x); // ECMAScript Number::toString is the RFC 8785 number form; String(-0) === '0'
}

function string(s) {
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const d = s.charCodeAt(i + 1);
      if (!(d >= 0xdc00 && d <= 0xdfff)) throw new CanonError('lone surrogate');
      i += 1;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      throw new CanonError('lone surrogate');
    }
  }
  return JSON.stringify(s); // a primitive string: escapes ", \ and the C0 controls exactly as RFC 8785 does
}

// The value of an own property, which must be plain enumerable data: a getter is never called, a hidden property
// never dropped.
function field(v, key) {
  const d = Object.getOwnPropertyDescriptor(v, key);
  if (!d || !('value' in d) || !d.enumerable) throw new CanonError('not a plain data property');
  return d.value;
}

function array(v, depth, path) {
  // own names: the indices, then `length`, then anything extra; a hole or an extra key cannot be written as JSON
  if (Object.getOwnPropertySymbols(v).length || Object.getOwnPropertyNames(v).length !== v.length + 1) {
    throw new CanonError('sparse or extended array');
  }
  const out = [];
  for (let i = 0; i < v.length; i += 1) out.push(value(field(v, String(i)), depth, path));
  return `[${out.join(',')}]`;
}

function object(v, depth, path) {
  if (Object.getOwnPropertySymbols(v).length) throw new CanonError('symbol-keyed property');
  const keys = Object.getOwnPropertyNames(v).sort(); // default sort compares UTF-16 code units, as RFC 8785 requires
  return `{${keys.map((k) => `${string(k)}:${value(field(v, k), depth, path)}`).join(',')}}`;
}

// `depth` is the depth of the container holding `v`; `path` holds the containers being written (cycle check).
function value(v, depth, path) {
  if (v === null) return 'null';
  if (v === true) return 'true';
  if (v === false) return 'false';
  if (typeof v === 'number') return number(v);
  if (typeof v === 'string') return string(v);
  if (typeof v !== 'object') throw new CanonError('not a JSON value'); // undefined, function, symbol, bigint
  const isArray = Array.isArray(v); // an array stays an array whatever its prototype, and must then be a plain one
  const proto = Object.getPrototypeOf(v);
  if (isArray ? proto !== Array.prototype : proto !== Object.prototype && proto !== null) {
    throw new CanonError('not a plain object or array');
  }
  if (path.has(v)) throw new CanonError('circular reference');
  if (depth >= MAX_DEPTH) throw new CanonError(`nesting deeper than ${MAX_DEPTH}`);
  path.add(v);
  const out = isArray ? array(v, depth + 1, path) : object(v, depth + 1, path);
  path.delete(v);
  return out;
}

export function dumps(v) {
  return value(v, 0, new Set());
}

// Whether JSON text nests containers deeper than MAX_DEPTH, counting brackets outside strings: deep input is refused
// before JSON.parse builds it. Exact for valid JSON; anything else JSON.parse refuses next.
function tooDeep(text) {
  let depth = 0;
  let inString = false;
  for (let i = 0; i < text.length; i += 1) {
    const c = text.charCodeAt(i);
    if (inString) {
      if (c === 0x5c) i += 1; // the escaped character, whatever it is
      else if (c === 0x22) inString = false;
    } else if (c === 0x22) {
      inString = true;
    } else if (c === 0x5b || c === 0x7b) {
      depth += 1;
      if (depth > MAX_DEPTH) return true;
    } else if (c === 0x5d || c === 0x7d) {
      depth -= 1;
    }
  }
  return false;
}

function sameBytes(a, b) {
  if (a.byteLength !== b.byteLength) return false;
  for (let i = 0; i < a.byteLength; i += 1) if (a[i] !== b[i]) return false;
  return true;
}

// The value of input that already is canonical: text, or its UTF-8 bytes (a Uint8Array or ArrayBuffer), which must be
// strict UTF-8 without a BOM and equal the canonical bytes. Anything else is refused, never repaired.
export function strictLoads(input) {
  const bytes = input instanceof Uint8Array ? input : input instanceof ArrayBuffer ? new Uint8Array(input) : null;
  if (bytes === null && typeof input !== 'string') throw new CanonError('not text or bytes');
  let text = input;
  if (bytes !== null) {
    if (bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) throw new CanonError('byte order mark');
    try {
      text = UTF8.decode(bytes);
    } catch {
      throw new CanonError('invalid UTF-8');
    }
  }
  if (tooDeep(text)) throw new CanonError(`nesting deeper than ${MAX_DEPTH}`);
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new CanonError('not JSON');
  }
  const canonical = dumps(parsed);
  if (bytes === null ? canonical !== text : !sameBytes(enc.encode(canonical), bytes)) {
    throw new CanonError('not canonical');
  }
  return parsed;
}

// `sha256:` and the lowercase hex SHA-256 of the canonical UTF-8 bytes of `v`.
export async function sha256(v) {
  return `sha256:${await sha256Hex(enc.encode(dumps(v)))}`;
}
