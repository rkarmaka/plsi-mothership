// canon-v1 (contracts/canon-v1/README.md). G1-G4: the historical golden vectors, kept byte for byte, and the
// hand-written oracle of their generator. G5: the safety and boundary rules approved for the relay module on
// 2026-12-06 (A1 strict bytes, A2 JSON values only, A3 depth 32), which the vectors predate. G6: the module is on no
// request path, only the scientific content module (coord-content.js, 008E.2) imports it, and its hashes are not WIRE
// hashes. Node/V8 evidence only: no Workers runtime, no D1.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { CanonError, dumps, sha256, strictLoads } from '../public/_worker.js/canon.js';

const FILE = readFileSync(new URL('../../contracts/canon-v1/vectors.json', import.meta.url));
const FILE_SHA256 = '4c97f66b2dee20bc082fe81863a93e6b7097df6c4f4c42619b9c56531430ff65';
const { vectors, pinned } = JSON.parse(FILE.toString('utf8'));
const accepting = vectors.filter((v) => !v.refuse);
const refusing = vectors.filter((v) => v.refuse);
const vector = (name) => vectors.find((v) => v.name === name);
const hex = (data) => createHash('sha256').update(data).digest('hex'); // node's own SHA-256: an independent check
const refused = (f, message) => assert.throws(f, message === undefined ? CanonError : (e) => (
  e instanceof CanonError && e.message === message));

// Hand-written in the vectors' generator (make_vectors.py PINNED): an oracle independent of either implementation.
const PINNED = {
  keys_ascii: '{"":5,"A":3,"a":2,"aa":4,"b":1}',
  keys_utf16_vs_codepoint: '{"e":4,"é":3,"€":5,"\u{1F600}":2,"Ａ":1}',
  integers: '[0,0,1,-1,10,9007199254740991,-9007199254740991]',
  floats: '[10,1.5,-1.5,0.1,0.30000000000000004,0.000001,1e-7,1e-7,123456789.125,5e-324,2500000000000000,'
    + '0.000123,100,100]',
  negative_zero_float: '[0]',
  escapes: '["\\u0000\\u0007\\b\\t\\n\\u000b\\f\\r\\u001f\\"\\\\/\u007f \u{1F600}"]',
  escaped_non_ascii_input: '["é中"]',
  missing_null: '{"n":null}',
};

// G1-G4: the historical profile vectors

test('G1 the vector file is the approved historical one, byte for byte', () => {
  assert.equal(hex(FILE), FILE_SHA256);
  assert.equal(FILE.length, 12623);
  assert.equal(vectors.length, 30);
  assert.equal(accepting.length, 23);
  assert.deepEqual(refusing.map((v) => v.name), ['nan', 'infinity', 'integer_beyond_safe', 'integer_text_1e20',
    'float_1e300', 'lone_surrogate', 'duplicate_keys']);
});

test('G2 each accepting vector: canonical text, recorded UTF-8 hash, strict parse and round trip', async () => {
  for (const v of accepting) {
    const parsed = JSON.parse(v.raw); // the test's lenient parse of ordinary JSON text, not the module's
    assert.equal(dumps(parsed), v.canonical, v.name);
    assert.equal(await sha256(parsed), v.sha256, v.name);
    assert.equal(`sha256:${hex(Buffer.from(v.canonical, 'utf8'))}`, v.sha256, v.name);
    assert.equal(dumps(strictLoads(v.canonical)), v.canonical, v.name);
    if (v.raw_is_canonical) assert.equal(v.raw, v.canonical, v.name);
    else refused(() => strictLoads(v.raw));
  }
});

test('G3 each refusing vector is refused by the strict parser; its value-level rule holds in dumps too', () => {
  for (const v of refusing) refused(() => strictLoads(v.raw));
  for (const name of ['integer_beyond_safe', 'integer_text_1e20', 'float_1e300']) {
    refused(() => dumps(JSON.parse(vector(name).raw)), 'number outside the safe range');
  }
  refused(() => dumps(JSON.parse(vector('lone_surrogate').raw)), 'lone surrogate');
  // JSON.parse keeps the last duplicate, so the re-serialized text differs from the input
  refused(() => strictLoads(vector('duplicate_keys').raw), 'not canonical');
  for (const x of [NaN, Infinity, -Infinity]) refused(() => dumps([x]), 'NaN or Infinity');
});

test('G4 the hand-written oracle and the generator invariants', async () => {
  assert.deepEqual([...pinned].sort(), Object.keys(PINNED).sort());
  for (const [name, text] of Object.entries(PINNED)) {
    assert.equal(vector(name).canonical, text, name);
    assert.equal(dumps(JSON.parse(vector(name).raw)), text, name);
  }
  const missing = ['missing_explicit', 'missing_null', 'missing_omitted', 'missing_empty_string'];
  assert.equal(new Set(missing.map((n) => vector(n).sha256)).size, 4); // absent, null, omitted, "" all differ
  assert.notEqual(vector('string_nfc').sha256, vector('string_nfd').sha256); // no Unicode normalization
  assert.notEqual(await sha256('café'), await sha256('café'));
});

// G5: safety and boundary rules approved for the relay module (not part of the historical vectors)

test('G5 strict text: whitespace, line ends, a BOM, escapes and number spellings are refused, never repaired', () => {
  for (const text of [' {}', '{} ', '{ }', '{}\n', '\n{}', '{}\r\n', '[1, 2]', '{"a" :1}', '﻿{}', '["\\u00e9"]',
    '["\\/"]', '[1.0]', '[-0]', '[1E2]', '[1e2]', '[0.1e1]', '[1e-400]', '{"b":1,"a":2}', '{"a":{"b":1,"b":2}}']) {
    refused(() => strictLoads(text));
  }
  for (const text of ['', 'nul', '[01]', '[1,]', '{"a":1,}', "{'a':1}", '[NaN]']) {
    refused(() => strictLoads(text), 'not JSON');
  }
  for (const text of ['"x"', '""', '0', '-1', '1.5', '1e-7', '0.000001', 'true', 'false', 'null', '[]', '{}']) {
    assert.equal(dumps(strictLoads(text)), text); // a scalar or empty container at the top level is canonical text
  }
});

test('G5 numbers: the safe-integer bound and the ECMAScript spelling', () => {
  for (const [x, text] of [[9007199254740991, '9007199254740991'], [-9007199254740991, '-9007199254740991'],
    [4503599627370495.5, '4503599627370495.5'], [-0, '0'], [1e-6, '0.000001'], [1e-7, '1e-7'], [1.23e-18, '1.23e-18'],
    [5e-324, '5e-324'], [0.1 + 0.2, '0.30000000000000004'], [2.5e15, '2500000000000000'], [100, '100']]) {
    assert.equal(dumps(x), text);
  }
  // every number above 2**53 - 1 is refused, so an exponent of 21 or more (the only "e+" spelling) never appears
  for (const x of [2 ** 53, -(2 ** 53), 1e21, -1e21, 1e300, Number.MAX_VALUE]) {
    refused(() => dumps(x), 'number outside the safe range');
  }
  refused(() => strictLoads('9007199254740992'), 'number outside the safe range');
  refused(() => strictLoads('[1e400]'), 'NaN or Infinity'); // JSON.parse overflows it to Infinity
});

test('G5 strings: C0 controls escaped, DEL, U+2028 and U+FEFF literal, lone surrogates refused', () => {
  const short = { 8: '\\b', 9: '\\t', 10: '\\n', 12: '\\f', 13: '\\r' };
  for (let c = 0; c < 0x20; c += 1) {
    assert.equal(dumps(String.fromCharCode(c)), `"${short[c] ?? `\\u${c.toString(16).padStart(4, '0')}`}"`);
  }
  assert.equal(dumps('"\\/'), '"\\"\\\\/"');
  assert.equal(dumps('\u007f  ﻿é\u{1F600}'), '"\u007f  ﻿é\u{1F600}"');
  for (const s of ['\ud800', '\udfff', 'a\ud800b', '\udc00\ud800', '\ud83d']) {
    refused(() => dumps(s), 'lone surrogate');
    refused(() => dumps({ [s]: 1 }), 'lone surrogate');
  }
});

test('G5 ordering: object keys by UTF-16 code units at every level, arrays as given', () => {
  assert.equal(dumps({ b: 1, a: 2, B: 3, '': 4, aa: 5, 10: 6, 9: 7 }), '{"":4,"10":6,"9":7,"B":3,"a":2,"aa":5,"b":1}');
  assert.equal(dumps({ 'Ａ': 1, '\u{1F600}': 2 }), '{"\u{1F600}":2,"Ａ":1}'); // code points would put U+FF21 first
  assert.equal(dumps([3, 1, 2, [2, 1], { b: 1, a: [9, 8] }]), '[3,1,2,[2,1],{"a":[9,8],"b":1}]');
});

test('G5 keys named after prototype members are data: they round-trip and change no prototype', () => {
  const text = '{"__proto__":{"polluted":1},"constructor":2,"toJSON":3,"toString":4}';
  const parsed = strictLoads(text);
  assert.equal(dumps(parsed), text);
  assert.equal(Object.getPrototypeOf(parsed), Object.prototype);
  assert.equal(Object.getOwnPropertyDescriptor(parsed, '__proto__').value.polluted, 1);
  assert.equal({}.polluted, undefined);
});

test('G5 values JSON cannot carry are refused, and no user code runs', () => {
  class Point { constructor() { this.x = 1; } }
  class List extends Array {}
  for (const v of [undefined, () => 1, Symbol('s'), 10n, new Date(0), new Map([[1, 2]]), new Set([1]), new Point(), /x/,
    new String('x'), new Number(1), new Boolean(true), new Uint8Array(2), new ArrayBuffer(2),
    Object.create(Array.prototype), List.from([1]), new Error('e'), Promise.resolve(1)]) {
    refused(() => dumps(v));
    refused(() => dumps([v]));
    refused(() => dumps({ k: v }));
  }
  let ran = 0;
  refused(() => dumps({ a: 1, toJSON() { ran += 1; return 'x'; } }), 'not a JSON value'); // a function value
  refused(() => dumps(new (class { toJSON() { ran += 1; return {}; } })()), 'not a plain object or array');
  refused(() => dumps({ get a() { ran += 1; return 1; } }), 'not a plain data property');
  const getterArray = [1];
  Object.defineProperty(getterArray, 0, { get() { ran += 1; return 1; }, enumerable: true });
  refused(() => dumps(getterArray), 'not a plain data property');
  assert.equal(ran, 0); // no toJSON and no getter was called
  const hidden = Object.defineProperty({ a: 1 }, 'b', { value: 2, enumerable: false });
  refused(() => dumps(hidden), 'not a plain data property');
  refused(() => dumps({ a: 1, [Symbol('s')]: 2 }), 'symbol-keyed property');
  refused(() => dumps(Object.assign([1], { [Symbol('s')]: 2 })), 'sparse or extended array');
});

test('G5 an array is classified as an array whatever its prototype, and only a plain one is serialized', () => {
  class List extends Array {}
  for (const v of [Object.setPrototypeOf([1], Object.prototype), Object.setPrototypeOf([], Object.prototype),
    Object.setPrototypeOf([1, 2], null), Object.setPrototypeOf([], null), List.from([1])]) {
    refused(() => dumps(v), 'not a plain object or array'); // never written as an object
    refused(() => dumps({ k: [v] }), 'not a plain object or array');
  }
  refused(() => dumps(Object.create(Array.prototype)), 'not a plain object or array'); // not an array at all
  assert.equal(dumps([[1], { a: [] }]), '[[1],{"a":[]}]');
});

test('G5 arrays must be dense and plain; null-prototype objects are plain; repeats are not cycles', () => {
  refused(() => dumps([1, , 2]), 'sparse or extended array'); // eslint-disable-line no-sparse-arrays
  refused(() => dumps(new Array(3)), 'sparse or extended array');
  refused(() => dumps(Object.assign([1, 2], { extra: 3 })), 'sparse or extended array');
  const holeAndExtra = [1, , 3]; // eslint-disable-line no-sparse-arrays
  holeAndExtra.extra = 4; // the counts balance, the missing index does not
  refused(() => dumps(holeAndExtra), 'not a plain data property');
  const bare = Object.create(null);
  bare.b = 1;
  bare.a = [true];
  assert.equal(dumps(bare), '{"a":[true],"b":1}');
  const shared = { x: 1 };
  assert.equal(dumps({ a: shared, b: [shared] }), '{"a":{"x":1},"b":[{"x":1}]}');
});

test('G5 circular references are refused', () => {
  const loop = { a: 1 };
  loop.self = loop;
  refused(() => dumps(loop), 'circular reference');
  const ring = [1];
  ring.push([ring]);
  refused(() => dumps(ring), 'circular reference');
  const deepLoop = { a: { b: { c: {} } } };
  deepLoop.a.b.c.back = deepLoop.a;
  refused(() => dumps(deepLoop), 'circular reference');
});

test('G5 bytes: strict UTF-8, no BOM, canonical byte for byte; the string API is unchanged', () => {
  for (const v of accepting) { // every historical vector also as UTF-8 bytes
    assert.equal(dumps(strictLoads(Buffer.from(v.canonical, 'utf8'))), v.canonical, v.name);
    if (!v.raw_is_canonical) refused(() => strictLoads(Buffer.from(v.raw, 'utf8')), 'not canonical');
  }
  for (const v of refusing) refused(() => strictLoads(Buffer.from(v.raw, 'utf8')));
  const bytes = (...b) => new Uint8Array(b);
  const quoted = (...b) => bytes(0x5b, 0x22, ...b, 0x22, 0x5d); // ["…"]
  for (const b of [bytes(0xff), quoted(0xe9), quoted(0xc0, 0xaf), quoted(0xed, 0xa0, 0x80), quoted(0xe2, 0x82),
    quoted(0xf4, 0x90, 0x80, 0x80), quoted(0x80)]) {
    // a stray byte, Latin-1, overlong, a surrogate, truncated, above U+10FFFF, a lone continuation byte
    refused(() => strictLoads(b), 'invalid UTF-8');
  }
  refused(() => strictLoads(bytes(0xef, 0xbb, 0xbf, 0x7b, 0x7d)), 'byte order mark');
  for (const text of ['[1.0]', '{}\n', '["\\u00e9"]', '{"b":1,"a":2}']) {
    refused(() => strictLoads(Buffer.from(text, 'utf8')), 'not canonical');
  }
  const text = '{"a":["é","\u{1F600}"]}';
  const utf8 = new TextEncoder().encode(text);
  assert.deepEqual(strictLoads(utf8), { a: ['é', '\u{1F600}'] });
  assert.deepEqual(strictLoads(utf8.buffer), { a: ['é', '\u{1F600}'] }); // an ArrayBuffer
  assert.deepEqual(strictLoads(Buffer.from(`xx${text}yy`).subarray(2, 2 + utf8.length)), { a: ['é', '\u{1F600}'] });
  assert.deepEqual(strictLoads(text), { a: ['é', '\u{1F600}'] });
  for (const input of [42, null, undefined, {}, [], new Uint16Array(2), new DataView(new ArrayBuffer(2))]) {
    refused(() => strictLoads(input), 'not text or bytes');
  }
});

const nested = (n) => '['.repeat(n) + ']'.repeat(n);
const nestedValue = (n) => {
  let v = [];
  for (let i = 1; i < n; i += 1) v = [v];
  return v;
};
const mixedText = (n) => {
  let t = '1';
  for (let i = 0; i < n; i += 1) t = i % 2 ? `[${t}]` : `{"a":${t}}`;
  return t;
};
const mixedValue = (n) => {
  let v = 1;
  for (let i = 0; i < n; i += 1) v = i % 2 ? [v] : { a: v };
  return v;
};
const TOO_DEEP = 'nesting deeper than 32';

test('G5 depth: a root container is depth 1, scalars add none, 32 is accepted and 33 refused', () => {
  assert.equal(dumps(1), '1'); // depth 0
  assert.equal(strictLoads('"x"'), 'x');
  assert.equal(dumps([]), '[]'); // depth 1
  assert.equal(dumps({ a: 1 }), '{"a":1}');
  for (const n of [1, 31, 32]) {
    assert.equal(dumps(nestedValue(n)), nested(n));
    assert.equal(dumps(strictLoads(nested(n))), nested(n));
    assert.equal(dumps(mixedValue(n)), mixedText(n));
    assert.equal(dumps(strictLoads(Buffer.from(mixedText(n)))), mixedText(n));
  }
  for (const n of [33, 34, 5000]) {
    refused(() => dumps(nestedValue(n)), TOO_DEEP);
    refused(() => strictLoads(nested(n)), TOO_DEEP);
    refused(() => strictLoads(Buffer.from(nested(n))), TOO_DEEP);
    refused(() => dumps(mixedValue(n)), TOO_DEEP);
    refused(() => strictLoads(mixedText(n)), TOO_DEEP);
  }
  const parse = JSON.parse;
  let parsed = 0;
  JSON.parse = (...args) => { parsed += 1; return parse(...args); };
  try { // deep text is refused before JSON.parse builds it, whatever the engine's parser does with depth
    refused(() => strictLoads(nested(1_000_000)), TOO_DEEP);
    refused(() => strictLoads(Buffer.from(mixedText(33))), TOO_DEEP);
    assert.equal(parsed, 0);
  } finally {
    JSON.parse = parse;
  }
  refused(() => dumps(nestedValue(100_000)), TOO_DEEP); // refused at 33, without deep recursion
  const inString = `["${'['.repeat(40)}","\\"${'{'.repeat(40)}"]`; // brackets inside strings are not containers
  assert.equal(dumps(strictLoads(inString)), inString);
});

// G6: separation from the request path and from WIRE hashing

test('G6 no module on the route graph reaches canon.js; only the scientific content module uses it; not WIRE hashes', async () => {
  const dir = new URL('../public/_worker.js/', import.meta.url);
  const source = (file) => readFileSync(new URL(file, dir), 'utf8');
  const reached = new Set();
  const todo = ['index.js'];
  while (todo.length) {
    const file = todo.pop();
    if (reached.has(file)) continue;
    reached.add(file);
    for (const m of source(file).matchAll(/\bfrom\s+['"]\.\/([\w.-]+\.js)['"]/g)) todo.push(m[1]);
  }
  assert.ok(reached.has('relay.js') && reached.has('sign.js')); // the walk follows the real graph
  for (const file of ['canon.js', 'coord-content.js', 'coord-subjects.js']) assert.ok(!reached.has(file), file);
  // The one exception (008E Phase A D-E6, approved 2026-12-13; 008E.2), narrowed to the approved module alone:
  // coord-content.js validates and hashes a scientific version's content. Every other worker module, WIRE, the research
  // credential, request fingerprints, codes, the store, the runner and every operation included, neither imports canon.js
  // nor contains the text.
  const named = ['canon.js', 'coord-content.js'];
  for (const file of readdirSync(dir).filter((f) => !named.includes(f))) assert.doesNotMatch(source(file), /canon/, file);
  const importers = (target) => readdirSync(dir).filter((f) => source(f).includes(`from './${target}'`)).sort();
  assert.deepEqual(importers('canon.js'), ['coord-content.js']);
  assert.deepEqual(importers('coord-content.js'), ['coord-subjects.js']);
  for (const file of readdirSync(dir)) assert.doesNotMatch(source(file), /\bimport\(|require\(/, file); // no other way in
  assert.deepEqual([...source('coord-content.js').matchAll(/from\s+['"]\.\/([\w.-]+)['"]/g)].map((m) => m[1]).sort(),
    ['canon.js', 'config.js', 'coord-fields.js', 'coord-locators.js', 'coord-store.js', 'sign.js']); // 008F.3: the cap, the class
  // A WIRE relay_ref hashes the raw body bytes as bare hex; canon-v1 hashes the canonical bytes, prefixed.
  const body = '{"b":1, "a":2}';
  assert.equal(await sha256(JSON.parse(body)), `sha256:${hex('{"a":2,"b":1}')}`);
  assert.notEqual((await sha256(JSON.parse(body))).slice(7), hex(body));
  assert.match(await sha256({}), /^sha256:[0-9a-f]{64}$/);
});
