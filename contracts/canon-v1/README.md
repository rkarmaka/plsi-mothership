# canon-v1: canonical JSON for COORD documents

The canonical form and content hash of COORD documents (task specs, contribution envelopes, publication manifests,
approved records, validation reports). COORD is the proposed coordination contract, versioned apart from WIRE v4. Only
the relay module `relay/public/_worker.js/canon.js` implements canon-v1 here, and no route uses it yet.

## Profile

From the Consolidation 06 technical design (§4), unchanged:

- RFC 8785 (JCS): object members sorted by UTF-16 code units; arrays keep their order; `null`, `true`, `false`.
- Strings escaped exactly as RFC 8785 and ECMAScript `JSON.stringify` escape them: `"`, `\` and the C0 controls
  (`\b \t \n \f \r`, the others as lowercase `\u00xx`). Everything else is written as itself, DEL, U+2028, U+2029,
  U+FEFF and all non-ASCII text included. No Unicode normalization: two spellings of one character are two strings.
- Numbers: finite IEEE-754 doubles written with ECMAScript `Number::toString` (`10.0` → `10`, `1e-7` → `1e-7`,
  `-0` → `0`). A number whose magnitude exceeds 2^53 − 1 is refused, so every parser keeps every value exactly and no
  `e+` spelling occurs.
- Refused: duplicate keys, NaN, Infinity, lone surrogates.
- Hash: `sha256:` and the 64 lowercase hex digits of SHA-256 over the canonical UTF-8 bytes.
- A hashed document travels as its canonical text. The strict parser accepts only text that already is canonical:
  whitespace, duplicate keys, `10.0`, `-0` and escaped spellings are refused, never repaired.

## Refinements approved for the relay module (2026-12-06)

These postdate the historical vectors below, which hold none of them. They are tested in `relay/test/canon.test.js`.

- **A1, bytes.** The strict parser also takes UTF-8 bytes (a `Uint8Array` or `ArrayBuffer`). UTF-8 is decoded
  strictly (invalid bytes are refused, never replaced), a byte order mark is refused, and the bytes must equal the
  canonical bytes. Text input behaves as before.
- **A2, JSON values only.** Serialized: `null`, booleans, numbers, strings, plain arrays (`Array.prototype`, dense,
  no other keys) and plain objects (`Object.prototype` or a null prototype) whose own properties are all enumerable,
  string-keyed data properties. Refused: `undefined`, functions, symbols, BigInt, `Date`, `Map`, `Set`, class
  instances, boxed primitives, typed arrays, sparse or extended arrays, getters and setters, non-enumerable or
  symbol-keyed properties, and circular references. `toJSON` and getters are never called and nothing is silently
  dropped. A value reached twice without a cycle is written twice. Proxies and objects from other realms are not
  supported.
- **A3, depth.** A root object or array is at depth 1, each nested object or array adds 1, and scalars add none (a
  top-level scalar is depth 0). A container at depth 33 is refused. Strict text deeper than 32 is refused before it is
  parsed.

The Python prototype that generated the vectors predates A1–A3. Parity on these rules is not claimed until a
conforming Python implementation adopts them.

## Relay module

| Export | Contract |
|---|---|
| `dumps(value)` | the canonical text of a JSON value, or `CanonError` |
| `strictLoads(input)` | the value of input that already is canonical, as text or UTF-8 bytes, or `CanonError` |
| `sha256(value)` | a promise of `sha256:<64 hex>` over the canonical UTF-8 bytes |
| `CanonError` | every refusal; its message is a fixed reason and never contains the input |

There is no lenient parser. JavaScript's `JSON.parse` keeps the last of duplicate keys, while the Python twin refuses
them, so only the strict parser is offered.

## Not WIRE or PLSI hashing

canon-v1 is for COORD documents only. Its hashes are never computed by, or compared with:

- PLSI's `files.canonical_json` and `hash_json` (WIRE package hashes, map, state and draft ids);
- the Mother's stored-message form (WIRE §6: Python `json.dumps` with `sort_keys=True`);
- a WIRE `relay_ref` hash (bare hex over the raw body bytes).

The two Python forms order keys by code point and print floats in Python's spelling. On the historical vectors they
differ from canon-v1 on `keys_utf16_vs_codepoint`, `floats`, `negative_zero_float` and `scientific_record`. A record
hashed one of those ways is hashed again with canon-v1, never carried over.

## `vectors.json`

Historical evidence, copied byte for byte and never regenerated or edited. A change to it is a contract change; new
cases go in `relay/test/canon.test.js`.

| Item | Value |
|---|---|
| Source | `plsi-investigations/consolidation-06/prototype/canonical/vectors.json` (Consolidation 06, 2026-12-06) |
| SHA-256 | `4c97f66b2dee20bc082fe81863a93e6b7097df6c4f4c42619b9c56531430ff65` |
| Size | 12,623 bytes; LF line ends; no byte order mark |
| Contents | 30 vectors: 23 accepting (`raw`, `canonical`, `sha256`, `raw_is_canonical`) and 7 refusing (`raw`, `refuse`) |
| Generator | `make_vectors.py` with `canon.py` (SHA-256 `491bc571135bbbdcd6f803ab657b744ff1b9f32ec7a0a365a682b324d1c469b9`) |
| Oracle | the expected outputs come from `canon.py`; 8 cases (`pinned`) were also checked against hand-written strings |

## Evidence and open points

- Node.js 22 (V8) only. The Workers runtime is not exercised, and there is no D1 here.
- Agreement on the vectors between the Python generator and this module is not independent proof: the 8 pinned cases
  are the only oracle outside both implementations.
- Open before the first COORD endpoint that derives identifiers: the exact identifier derivation and its vectors, and
  which COORD fields carry `sha256:`-prefixed hashes and which carry bare hex.

Run: `cd relay && npm test`.
