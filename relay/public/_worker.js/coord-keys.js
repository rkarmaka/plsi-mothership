// The COORD secrets (contracts/COORD.md §3.3, §4.10, §6, §7, §9.1): RESEARCH_TOKEN_SECRET signs research credentials,
// COORD_BOOTSTRAP_SECRET is the operator's bootstrap secret, COORD_OPERATOR_SECRET authenticates the operator's
// suspension and reinstatement (008D, O10), and nothing else, and COORD_EXECUTOR_SECRET signs executor credentials
// (008F.1, executor-auth.js) and nothing else. Each is 32 to 64 bytes as lowercase hex, from a CSPRNG
// (`openssl rand -hex 32`). Only the format is checked: the worker cannot tell whether the bytes were drawn at random.
// None may share key material with another or with a WIRE secret, compared as HMAC uses a key (one over 64 bytes is
// hashed, a shorter one zero-padded to 64) and in every reading of the other's text: as UTF-8, as hex and as base64.
// Nothing here logs, stores or echoes a secret.
import { b64url, enc, same, sha256Hex } from './sign.js';

const SECRET = /^(?:[0-9a-f]{2}){32,64}$/;
const WIRE = ['TOKEN_HMAC_SECRET', 'ADMIN_KEY', 'INTAKE_KEY', 'MOTHERSHIP_SENDER_KEY', 'TURNSTILE_SECRET_KEY'];
export const COORD_SECRETS = Object.freeze(['RESEARCH_TOKEN_SECRET', 'COORD_BOOTSTRAP_SECRET',
  'COORD_OPERATOR_SECRET', 'COORD_EXECUTOR_SECRET']);
// The secrets a caller presents as itself, each authenticating one principal of coord-op.js: the bootstrap secret and
// the operator's. A research or executor credential is never presented this way: it is a token signed with
// RESEARCH_TOKEN_SECRET or COORD_EXECUTOR_SECRET.
const PRESENTED = Object.freeze(['COORD_BOOTSTRAP_SECRET', 'COORD_OPERATOR_SECRET']);
const MAX_PRESENTED = 256; // longer than any well-formed secret (128 hex digits); longer text is refused unhashed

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

// The key bytes of the COORD secret `name`, or null when it is missing, malformed or shares material with another
// secret. Throws when the crypto implementation fails, and for a name that is not a COORD secret.
export async function coordKey(env, name) {
  if (!COORD_SECRETS.includes(name)) throw new TypeError('not a COORD secret');
  const text = env[name];
  if (typeof text !== 'string' || !SECRET.test(text)) return null;
  const key = hexBytes(text);
  const mine = await hmacBlock(key);
  for (const other of [...WIRE, ...COORD_SECRETS]) {
    const value = env[other];
    if (other === name || typeof value !== 'string' || !value) continue;
    for (const bytes of readings(value)) if (same(mine, await hmacBlock(bytes))) return null;
  }
  return key;
}

// Why the presented text does not authenticate as the COORD secret `name`, or null when it does: the one check of a
// presented secret, for the bootstrap secret (coord-bootstrap.js) and the operator's secret alike.
// 'coord_not_configured': the secret is missing, malformed or shares key material with another (coordKey), so every
// presented value fails closed. 'coord_unavailable': the crypto implementation failed. 'unauthorized': anything else
// that is not exactly the configured text. The SHA-256 digests of the two texts are compared in constant time, so the
// comparison reveals neither the secret's bytes nor its length. The answer never names the secret or the value.
// Throws for any other name.
export async function presentedRefusal(env, name, presented) {
  if (!PRESENTED.includes(name)) throw new TypeError('not a presented COORD secret');
  let key;
  try { key = await coordKey(env, name); } catch { return 'coord_unavailable'; }
  if (!key) return 'coord_not_configured';
  if (typeof presented !== 'string' || presented.length > MAX_PRESENTED || !presented.isWellFormed()) {
    return 'unauthorized';
  }
  let digests;
  try {
    digests = await Promise.all([presented, env[name]].map((t) => sha256Hex(enc.encode(t))));
  } catch {
    return 'coord_unavailable';
  }
  return same(digests[0], digests[1]) ? null : 'unauthorized';
}
