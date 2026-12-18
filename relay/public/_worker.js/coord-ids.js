// COORD identifiers (contracts/COORD.md §3.1, §10): a one-letter prefix, '_' and 16 bytes from the platform CSPRNG as
// 32 lowercase hex digits. r_ research id, e_ audit event, g_ role grant, c_ code, x_ kind restriction, s_ suspension,
// p_ project, i_ membership offer, m_ membership, o_ scientific subject, v_ scientific version, w_ review record, n_
// consent, k_ scientific decision, f_ external effect, a_ execution attempt, d_ artifact source scope, h_ artifact
// verification, l_ publication. An executor's id has the r_ format (migration 0009), drawn with newId('r') in the one namespace
// research ids also use. An id carries no meaning and is never derived from anything, content included: a version's
// content identity is its separate digest (008E Phase A, D-E5). migrations/0002 to 0011 check the same format.

export const ID_BYTES = 16;
const PREFIXES = new Set(['r', 'e', 'g', 'c', 'x', 's', 'p', 'i', 'm', 'o', 'v', 'w', 'n', 'k', 'f', 'a', 'd', 'h', 'l']);
const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');

export function newId(prefix) {
  if (!PREFIXES.has(prefix)) throw new TypeError('unknown id prefix');
  return `${prefix}_${hex(crypto.getRandomValues(new Uint8Array(ID_BYTES)))}`;
}

export const isId = (prefix, text) => PREFIXES.has(prefix) && typeof text === 'string'
  && new RegExp(`^${prefix}_[0-9a-f]{${2 * ID_BYTES}}$`).test(text);

// An id list (008E.3, shared from 008F.3): a plain array of `prefix` ids, strictly ascending (so distinct: one spelling
// of each set), each an own enumerable data element, at most `max`. A frozen copy, or null for anything else (a hole,
// an accessor, an extra property, another prototype).
export function idList(x, prefix, max) {
  if (!Array.isArray(x) || Object.getPrototypeOf(x) !== Array.prototype || Object.getOwnPropertySymbols(x).length
    || Object.getOwnPropertyNames(x).length !== x.length + 1 || x.length > max) return null;
  const out = [];
  for (let i = 0; i < x.length; i += 1) {
    const d = Object.getOwnPropertyDescriptor(x, String(i));
    if (!d?.enumerable || !('value' in d) || !isId(prefix, d.value) || (i > 0 && !(out[i - 1] < d.value))) return null;
    out.push(d.value);
  }
  return Object.freeze(out);
}
