// The COORD secrets (contracts/COORD.md §3.3, §6): RESEARCH_TOKEN_SECRET signs research credentials and
// COORD_BOOTSTRAP_SECRET is the operator's bootstrap secret. Each is 32 to 64 bytes as lowercase hex, from a CSPRNG
// (`openssl rand -hex 32`). Only the format is checked: the worker cannot tell whether the bytes were drawn at random.
// Neither may share key material with the other or with a WIRE secret, compared as HMAC uses a key (one over 64 bytes
// is hashed, a shorter one zero-padded to 64) and in every reading of the other's text: as UTF-8, as hex and as
// base64. Nothing here logs, stores or echoes a secret.
import { b64url, enc, same } from './sign.js';

const SECRET = /^(?:[0-9a-f]{2}){32,64}$/;
const WIRE = ['TOKEN_HMAC_SECRET', 'ADMIN_KEY', 'INTAKE_KEY', 'MOTHERSHIP_SENDER_KEY', 'TURNSTILE_SECRET_KEY'];
export const COORD_SECRETS = Object.freeze(['RESEARCH_TOKEN_SECRET', 'COORD_BOOTSTRAP_SECRET']);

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
