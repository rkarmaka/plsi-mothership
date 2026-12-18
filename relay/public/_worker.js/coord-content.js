// Scientific content (contracts/COORD.md §4.7, §13; 008E Phase A D-E6, D-E7, D-E9; 008E.2). No route uses it yet.
// The one module besides canon.js that names canon-v1, and the only one that imports it (canon test G6): request
// fingerprints, codes, credentials and WIRE bodies never use it.
//
// A scientific version's content is one canon-v1 document, sent as its canonical text and read strictly: the text must
// already be canonical (A1: well formed, no byte order mark, byte for byte the canonical form), carry JSON values only
// (A2: safe numbers, no lone surrogate, no duplicate key) and nest at most 32 deep (A3). Nothing is repaired, and no
// second normalization exists: the same document always has the same text, so the same digest. The top level is an
// object. Its size is counted in UTF-8 bytes, at most 16,384, before it is parsed (the store's one exemption, D-E6).
//
// The digest is the relay's: `sha256:` and the lowercase hex SHA-256 of exactly the text stored with the version
// (canon.js sha256 of the parsed value, whose canonical text that is). A client never supplies one: no client computes
// an authoritative digest before a conforming Python canon-v1 passes the vectors (D-E7). It identifies content, never a
// record: two versions with equal content keep their own random ids (D-E5).
//
// External artifacts (D-E9). The document may carry, at its top level, `artifacts`: a non-empty list of references to
// files kept elsewhere, each exactly {name, locator, bytes_sha256, bytes, media_type}:
//   name          1 to 64 of [a-z0-9._-], starting with a letter or digit, unique within the list
//   locator       1 to 512 printable ASCII characters, no space: where the file is said to be. Of a new version, it
//                 must be exactly `drive:file/<id>` (008F.3; coord-locators.js DRIVE_FILE), the one locator class
//   bytes_sha256  the expected SHA-256 of the raw file's bytes, as 64 lowercase hex digits, never `sha256:`-prefixed,
//                 so it is never mistaken for, or compared with, a canon-v1 content digest
//   bytes         the expected size in bytes, a safe non-negative integer
//   media_type    a lowercase type/subtype, no parameters
// A reference is a declaration made by the version's creator and covered by its digest, nothing more. No field can
// say that a file was verified, frozen, copied or is available, and the relay never fetches or reads a locator. A new
// version declares at most COORD.limits.artifacts (25) references (008F.3). Verification is an executor's (008F.3,
// coord-snapshots.js): a declaration is never rewritten after the external bytes are seen, and a version that declares
// artifacts is reviewed and accepted only on the current verification of each one.
import { CanonError, sha256, strictLoads } from './canon.js';
import { COORD } from './config.js';
import { DRIVE_FILE } from './coord-locators.js';
import { MAX_CONTENT_BYTES, contentValue } from './coord-store.js';
import { exactly } from './coord-fields.js';
import { enc } from './sign.js';

const ARTIFACT_FIELDS = Object.freeze(['name', 'locator', 'bytes_sha256', 'bytes', 'media_type']);
const NAME = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const LOCATOR = /^[\x21-\x7e]{1,512}$/;
const BYTES_SHA256 = /^[0-9a-f]{64}$/;
const TOKEN = '[a-z0-9][a-z0-9!#$&^_.+-]{0,62}';
const MEDIA_TYPE = new RegExp(`^${TOKEN}/${TOKEN}$`);

const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const PIECE_BYTES = 1024; // the store's limit on an ordinary bound string (coord-store.js)

// The text in pieces of at most PIECE_BYTES UTF-8 bytes each, split between code points, which concatenate to exactly
// the text: ordinary bound strings with which the version's post-condition compares the stored body
// (coord-subjects.js), so the comparison needs no second large value and no exemption. At most 17 for 16,384 bytes.
function piecesOf(text) {
  const out = [];
  let piece = '';
  let size = 0;
  for (const ch of text) { // code points: a surrogate pair stays whole
    const cp = ch.codePointAt(0);
    const n = cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 4;
    if (size + n > PIECE_BYTES) {
      out.push(piece);
      piece = '';
      size = 0;
    }
    piece += ch;
    size += n;
  }
  out.push(piece);
  return Object.freeze(out);
}

// A declared artifact reference, as parsed: exactly its five fields, each in its form.
const reference = (a) => exactly(a, ARTIFACT_FIELDS) && typeof a.name === 'string' && NAME.test(a.name)
  && typeof a.locator === 'string' && LOCATOR.test(a.locator) && typeof a.bytes_sha256 === 'string'
  && BYTES_SHA256.test(a.bytes_sha256) && Number.isSafeInteger(a.bytes) && a.bytes >= 0
  && typeof a.media_type === 'string' && MEDIA_TYPE.test(a.media_type);

// The number of artifact references the document declares, or null when its `artifacts` is malformed.
function artifactCount(doc) {
  if (!Object.hasOwn(doc, 'artifacts')) return 0;
  const list = doc.artifacts;
  if (!Array.isArray(list) || !list.length || !list.every(reference)) return null;
  return new Set(list.map((a) => a.name)).size === list.length ? list.length : null;
}

// A version's content from its text. referenced: whether the kind's domain lets a version declare external artifacts.
// Returns {ok: false, error} with error, in order: content_too_large (over 16,384 UTF-8 bytes); content_invalid (not
// well-formed text, or not canonical canon-v1 per A1 to A3, or not an object at the top level); artifact_invalid (a
// malformed `artifacts`); artifacts_unsupported (artifacts the domain does not allow); artifact_limit (more than
// COORD.limits.artifacts); locator_unsupported (a locator other than DRIVE_FILE). Otherwise a frozen {ok: true,
// value, pieces, digest, bytes, artifacts}: value is the store's content value for the text (coord-store.js), pieces
// the same text as ordinary bound strings (above), digest its sha256: digest, bytes its size in UTF-8 bytes and
// artifacts the number of references it declares. Each comes from the one validated text, a string, which cannot
// change between the checks, the digest and the stored value. Nothing echoes the text; a caller passes no other value.
export async function validatedContent(text, referenced) {
  if (typeof text !== 'string' || typeof referenced !== 'boolean') throw new TypeError('content text and a choice');
  // a UTF-16 code unit is at least one UTF-8 byte, so longer text is too large before it is encoded
  if (text.length > MAX_CONTENT_BYTES) return { ok: false, error: 'content_too_large' };
  if (!text.isWellFormed()) return { ok: false, error: 'content_invalid' };
  const bytes = enc.encode(text).length;
  if (bytes > MAX_CONTENT_BYTES) return { ok: false, error: 'content_too_large' };
  let doc;
  try {
    doc = strictLoads(text);
  } catch (e) {
    if (e instanceof CanonError) return { ok: false, error: 'content_invalid' };
    throw e;
  }
  if (!isObject(doc)) return { ok: false, error: 'content_invalid' };
  const artifacts = artifactCount(doc);
  if (artifacts === null) return { ok: false, error: 'artifact_invalid' };
  if (artifacts && !referenced) return { ok: false, error: 'artifacts_unsupported' };
  if (artifacts > COORD.limits.artifacts) return { ok: false, error: 'artifact_limit' };
  if (artifacts && !doc.artifacts.every((a) => DRIVE_FILE.test(a.locator))) {
    return { ok: false, error: 'locator_unsupported' };
  }
  return Object.freeze({ ok: true, value: contentValue(text), pieces: piecesOf(text), digest: await sha256(doc), bytes,
    artifacts });
}
