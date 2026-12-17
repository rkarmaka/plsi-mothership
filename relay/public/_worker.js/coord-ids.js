// COORD identifiers (contracts/COORD.md §3.1, §10): a one-letter prefix, '_' and 16 bytes from the platform CSPRNG
// as 32 lowercase hex digits. r_ research id, e_ audit event, g_ role grant, c_ code, x_ kind restriction, s_
// suspension, p_ project, i_ membership offer, m_ membership, o_ scientific subject, v_ scientific version, w_ review
// record, n_ consent, k_ scientific decision, f_ external effect, a_ execution attempt. An executor's id has the r_
// format (migration 0009), drawn with newId('r') in the one namespace research ids also use. An id carries no meaning
// and is never derived from anything, content included: a version's content identity is its separate digest (008E
// Phase A, D-E5). migrations/0002 to 0009 check the same format.

export const ID_BYTES = 16;
const PREFIXES = new Set(['r', 'e', 'g', 'c', 'x', 's', 'p', 'i', 'm', 'o', 'v', 'w', 'n', 'k', 'f', 'a']);
const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');

export function newId(prefix) {
  if (!PREFIXES.has(prefix)) throw new TypeError('unknown id prefix');
  return `${prefix}_${hex(crypto.getRandomValues(new Uint8Array(ID_BYTES)))}`;
}

export const isId = (prefix, text) => PREFIXES.has(prefix) && typeof text === 'string'
  && new RegExp(`^${prefix}_[0-9a-f]{${2 * ID_BYTES}}$`).test(text);
