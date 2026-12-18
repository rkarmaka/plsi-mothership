// Scientific content (008E.2, coord-content.js) and the store's one exemption (coord-store.js): the historical canon-v1
// vectors as version content, unchanged (CT1); content identity (CT2); strict reading, never repaired (CT3); the exact
// UTF-8 size boundary (CT4); external artifact references as declarations only (CT5); the exemption, narrow to its one
// statement and value (CT6); the module's sources (CT7); the validated text as ordinary bound pieces for the exact-body
// post-condition (CT8). Documents and locators are synthetic. Evidence: Node's
// WebCrypto and node:sqlite only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { dumps } from '../public/_worker.js/canon.js';
import { validatedContent } from '../public/_worker.js/coord-content.js';
import { MAX_CONTENT_BYTES, contentValue, stmt } from '../public/_worker.js/coord-store.js';

const FILE = readFileSync(new URL('../../contracts/canon-v1/vectors.json', import.meta.url));
const { vectors } = JSON.parse(FILE.toString('utf8'));
const hex = (text) => createHash('sha256').update(Buffer.from(text, 'utf8')).digest('hex'); // Node's own, independent
const bytes = (text) => Buffer.byteLength(text, 'utf8');
const read = (text, referenced = true) => validatedContent(text, referenced);
const refusedAs = async (error, text, referenced = true, why = text.slice(0, 80)) => {
  assert.deepEqual(await read(text, referenced), { ok: false, error }, why);
};
const accepted = async (text, referenced = true) => {
  const out = await read(text, referenced);
  assert.equal(out.ok, true, text.slice(0, 80));
  assert.ok(Object.isFrozen(out));
  assert.equal(out.digest, `sha256:${hex(text)}`); // exactly the text it was given, as UTF-8
  assert.equal(out.bytes, bytes(text));
  return out;
};
const ARTIFACT = Object.freeze({ name: 'raw-data.csv', locator: 'drive:file/1AbC-dEf_ghI-JkLmNoPqRsT', bytes_sha256: 'ab'.repeat(32),
  bytes: 1048576, media_type: 'text/csv' });
// A document of exactly n UTF-8 bytes: {"a":"<filler>"}, the filler ASCII, then the given tail characters.
const sized = (n, tail = '') => doc({ a: `${'x'.repeat(n - 8 - bytes(tail))}${tail}` });
const doc = (v) => dumps(v);

test('CT1 the canon-v1 vectors are unchanged, and each accepting object vector is version content with its recorded digest', async () => {
  assert.equal(createHash('sha256').update(FILE).digest('hex'), '4c97f66b2dee20bc082fe81863a93e6b7097df6c4f4c42619b9c56531430ff65');
  let objects = 0;
  for (const v of vectors) {
    if (v.refuse) { await refusedAs('content_invalid', v.raw, true, v.name); continue; }
    if (!v.raw_is_canonical) await refusedAs('content_invalid', v.raw, true, v.name); // never repaired into canonical text
    const value = JSON.parse(v.canonical);
    if (value === null || typeof value !== 'object' || Array.isArray(value)) {
      await refusedAs('content_invalid', v.canonical, true, v.name); // a version's content is an object
      continue;
    }
    objects += 1;
    const out = await accepted(v.canonical);
    assert.equal(out.digest, v.sha256, v.name); // the vector's own recorded digest
    assert.equal(out.artifacts, 0);
  }
  assert.ok(objects >= 5, `${objects} object vectors`);
});

test('CT2 content identity: the same document always has one text and one digest; different content differs', async () => {
  // The relay reads text, and a document has one canonical text whatever order or spelling a client built it in.
  const a = await accepted(doc({ b: [1, 2, { y: 'é', x: null }], a: 'text' }));
  const b = await accepted(doc({ a: 'text', b: [1, 2, { x: null, y: 'é' }] }));
  assert.equal(a.digest, b.digest);
  // Differences that canon-v1 keeps: array order, a number for a string, an absent key for null, NFC for NFD, depth.
  const variants = [{ a: 'text', b: [2, 1, { x: null, y: 'é' }] }, { a: 'text', b: ['1', 2, { x: null, y: 'é' }] },
    { a: 'text', b: [1, 2, { y: 'é' }] }, { a: 'text', b: [1, 2, { x: null, y: 'e\u0301' }] },
    { a: 'text', b: [[1], 2, { x: null, y: 'é' }] }, { a: 'Text', b: [1, 2, { x: null, y: 'é' }] }];
  const digests = new Set([a.digest]);
  for (const v of variants) digests.add((await accepted(doc(v))).digest);
  assert.equal(digests.size, variants.length + 1);
  // A content digest is sha256:-prefixed hex of the canonical bytes: never the bare hex a raw-file reference carries.
  assert.match(a.digest, /^sha256:[0-9a-f]{64}$/);
  // A client cannot name a digest: whatever the document says about itself, the digest is the relay's over the text.
  const claim = doc({ digest: `sha256:${'0'.repeat(64)}`, sha256: 'f'.repeat(64), title: 'claims' });
  assert.equal((await accepted(claim)).digest, `sha256:${hex(claim)}`);
  // The value bound for storage is opaque: no text, digest or content can be read back from it.
  assert.deepEqual([Object.getPrototypeOf(a.value), Reflect.ownKeys(a.value), Object.isFrozen(a.value)], [null, [], true]);
});

test('CT3 content is read strictly and never repaired: A1 to A3, the top level an object, well-formed text only', async () => {
  for (const text of [' {}', '{} ', '{ }', '{}\n', '{"a" :1}', '﻿{}', '{"a":"\\u00e9"}', '{"a":1.0}', '{"a":-0}',
    '{"a":1E2}', '{"b":1,"a":2}', '{"a":1,"a":2}', '{"a":9007199254740992}', '{"a":1e400}', '{"a":"\\ud800"}', '',
    'null', 'nul', '{"a":}', "{'a':1}", '[]', '[{"a":1}]', '"text"', '1', 'true', 'null']) {
    await refusedAs('content_invalid', text, true, JSON.stringify(text));
  }
  // Depth: 32 containers accepted, 33 refused (A3), counting the top-level object.
  const nest = (n) => `${'{"a":'.repeat(n - 1)}{}${'}'.repeat(n - 1)}`;
  await accepted(nest(32));
  await refusedAs('content_invalid', nest(33));
  // Text that is not well formed (a lone surrogate) is refused before it is encoded; so is a lone surrogate escaped.
  await refusedAs('content_invalid', '{"a":"\ud800"}');
  await refusedAs('content_invalid', '{"\udc00":1}');
  // Prototype-named keys are data: accepted, digest over the text, nothing polluted.
  await accepted('{"__proto__":{"artifacts":[1]},"constructor":2}');
  assert.equal({}.artifacts, undefined);
  // Only text reaches it, with an explicit artifacts choice: any other call is a programming error.
  for (const [text, choice] of [[{ a: 1 }, true], [Buffer.from('{}'), true], [null, true], ['{}', 'yes'], ['{}', undefined]]) {
    await assert.rejects(validatedContent(text, choice), TypeError);
  }
});

test('CT4 the 16 KiB limit counts UTF-8 bytes exactly: 16,384 accepted, 16,385 refused, whatever the characters', async () => {
  assert.equal(MAX_CONTENT_BYTES, 16384);
  for (const tail of ['', 'é', '中', '\u{1F600}', 'é\u{1F600}中']) {
    const at = sized(16384, tail);
    assert.equal(bytes(at), 16384, `${tail} at`);
    await accepted(at);
    const over = sized(16385, tail);
    assert.equal(bytes(over), 16385, `${tail} over`);
    await refusedAs('content_too_large', over, true, `${tail} over`);
  }
  // Characters, not bytes, would let these through: under 16,384 UTF-16 code units, over 16,384 UTF-8 bytes.
  const wide = doc({ a: '\u{1F600}'.repeat(4096) }); // 8,192 code units, 16,392 bytes
  assert.ok(wide.length < 16384 && bytes(wide) > 16384);
  await refusedAs('content_too_large', wide);
  const cjk = doc({ a: '中'.repeat(5460) }); // 5,468 code units, 16,388 bytes
  assert.ok(cjk.length < 16384 && bytes(cjk) > 16384);
  await refusedAs('content_too_large', cjk);
  // Size comes first: an oversized text that is not canonical either is too large, not invalid.
  await refusedAs('content_too_large', ` ${sized(16384)}`);
  await refusedAs('content_too_large', 'x'.repeat(1 << 20));
  // Two bytes, {}, is the smallest content.
  assert.equal((await accepted('{}')).bytes, 2);
});

test('CT5 artifact references: exactly five declared fields, bare raw-file digests, no verification status, counted', async () => {
  const withArtifacts = (list, extra = {}) => doc({ title: 't', ...extra, artifacts: list });
  const one = await accepted(withArtifacts([ARTIFACT]));
  assert.equal(one.artifacts, 1);
  const two = { ...ARTIFACT, name: 'figure.1.png', media_type: 'image/png', bytes: 0, locator: `drive:file/${'Z'.repeat(80)}` };
  assert.equal((await accepted(withArtifacts([ARTIFACT, two]))).artifacts, 2);
  // Not at the top level: domain data like any other, never counted as a reference.
  assert.equal((await accepted(doc({ data: { artifacts: [ARTIFACT] } }))).artifacts, 0);
  // A domain that allows no reference refuses a document that declares one, and only such a document.
  await refusedAs('artifacts_unsupported', withArtifacts([ARTIFACT]), false);
  assert.equal((await accepted(doc({ title: 't' }), false)).artifacts, 0);
  // Malformed references: each refused, never repaired or partly kept.
  const { name, ...noName } = ARTIFACT;
  const malformed = [
    'not a list', {}, [], [null], ['raw-data.csv'], [[ARTIFACT]], [noName],
    // a verification, snapshot or availability claim cannot be made: no field beyond the five
    [{ ...ARTIFACT, verified: true }], [{ ...ARTIFACT, status: 'verified' }], [{ ...ARTIFACT, snapshot: 'frozen' }],
    [{ ...ARTIFACT, verified_sha256: ARTIFACT.bytes_sha256 }], [{ ...ARTIFACT, available: true }], [{ ...ARTIFACT, sha256: 'x' }],
    // the raw-file digest: 64 lowercase hex, never sha256:-prefixed
    [{ ...ARTIFACT, bytes_sha256: `sha256:${'ab'.repeat(32)}` }], [{ ...ARTIFACT, bytes_sha256: 'AB'.repeat(32) }],
    [{ ...ARTIFACT, bytes_sha256: 'ab'.repeat(31) }], [{ ...ARTIFACT, bytes_sha256: `${'ab'.repeat(32)}0` }],
    [{ ...ARTIFACT, bytes_sha256: 'gg'.repeat(32) }], [{ ...ARTIFACT, bytes_sha256: null }],
    [{ ...ARTIFACT, bytes: -1 }], [{ ...ARTIFACT, bytes: 1.5 }], [{ ...ARTIFACT, bytes: '10' }], [{ ...ARTIFACT, bytes: null }],
    [{ ...ARTIFACT, name: '' }], [{ ...ARTIFACT, name: 'Raw.csv' }], [{ ...ARTIFACT, name: '.hidden' }],
    [{ ...ARTIFACT, name: 'a/b' }], [{ ...ARTIFACT, name: 'a'.repeat(65) }], [ARTIFACT, ARTIFACT],
    [{ ...ARTIFACT, locator: '' }], [{ ...ARTIFACT, locator: 'a b' }], [{ ...ARTIFACT, locator: 'é' }],
    [{ ...ARTIFACT, locator: 'a'.repeat(513) }], [{ ...ARTIFACT, locator: 'a\nb' }], [{ ...ARTIFACT, locator: 7 }],
    [{ ...ARTIFACT, media_type: 'Text/CSV' }], [{ ...ARTIFACT, media_type: 'text/csv; charset=utf-8' }],
    [{ ...ARTIFACT, media_type: 'text' }], [{ ...ARTIFACT, media_type: 'text/' }], [{ ...ARTIFACT, media_type: '/csv' }],
  ];
  for (const list of malformed) {
    await refusedAs('artifact_invalid', withArtifacts(list), true, JSON.stringify(list).slice(0, 100));
    // A malformed list is refused as malformed in a domain that allows no reference too: the shape comes first.
    await refusedAs('artifact_invalid', withArtifacts(list), false, JSON.stringify(list).slice(0, 100));
  }
  assert.equal((await accepted(withArtifacts([{ ...ARTIFACT, name: 'a'.repeat(64), locator: `drive:file/${'-'.repeat(20)}` }]))).artifacts, 1);
  // 008F.3: one locator class, drive:file/<20 to 80 of [A-Za-z0-9_-]>, matched exactly. Opaque locators this test once
  // accepted (a URL with a query and fragment; 512 printable characters) are well formed but unsupported now.
  for (const locator of ['https://example.org/a?b=c#d', '~'.repeat(512), 'drive:file/1AbC-dEf_ghI', `drive:file/${'a'.repeat(19)}`,
    `drive:file/${'a'.repeat(81)}`, `drive:file/${'a'.repeat(20)}?x=1`, `drive:file/${'a'.repeat(20)}/`,
    `drive:file/../${'a'.repeat(20)}`, `drive:file/${'a'.repeat(10)}%2F${'a'.repeat(10)}`, `Drive:file/${'a'.repeat(20)}`,
    `drive:File/${'a'.repeat(20)}`, `drive:folder/${'a'.repeat(20)}`, `drive:${'a'.repeat(20)}`, `gdrive:file/${'a'.repeat(20)}`,
    `s3://bucket/${'a'.repeat(20)}`, `file:///${'a'.repeat(20)}`, `drive:file/${'a'.repeat(20)};rm`, `drive:file/${'a'.repeat(20)}#x`,
    `javascript:${'a'.repeat(20)}`, 'x:y']) {
    await refusedAs('locator_unsupported', withArtifacts([{ ...ARTIFACT, locator }]), true, locator.slice(0, 60));
    await refusedAs('artifacts_unsupported', withArtifacts([{ ...ARTIFACT, locator }]), false, locator.slice(0, 60));
  }
  // 008F.3: at most 25 references (COORD.limits.artifacts); the 26th is refused before the locators are read.
  const many = (n, over = {}) => Array.from({ length: n }, (_, i) => ({ ...ARTIFACT, name: `a${i}.csv`, ...over }));
  assert.equal((await accepted(withArtifacts(many(25)))).artifacts, 25);
  await refusedAs('artifact_limit', withArtifacts(many(26)));
  await refusedAs('artifact_limit', withArtifacts(many(26, { locator: 'x:y' })));
  // Nothing is fetched: a global fetch that throws is never called while references are read.
  const real = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = () => { calls += 1; throw new Error('no fetch'); };
  try { await accepted(withArtifacts([ARTIFACT, two])); } finally { globalThis.fetch = real; }
  assert.equal(calls, 0);
});

test('CT6 the store exemption: one opaque value, 1 to 16,384 bytes, bound only as @content of the content insert', () => {
  const INSERT = 'INSERT INTO coord_version_content (version_id, body, create_event) SELECT @v, @content, @e';
  const at = sized(16384);
  const value = contentValue(at);
  const s = stmt(INSERT, { v: 'v', content: value, e: 'e' });
  assert.deepEqual([...s.params], ['v', at, 'e']); // its text is what is bound
  assert.ok(stmt('  INSERT  INTO coord_version_content(version_id) SELECT @content', { content: value }));
  // contentValue checks the size, in UTF-8 bytes, and well-formedness only.
  assert.ok(contentValue('{'));
  assert.ok(contentValue(sized(16384, '\u{1F600}')));
  for (const bad of ['', sized(16385), sized(16385, 'é'), 'a\ud800', null, 7, { text: '{}' }, ['{}']]) {
    assert.throws(() => contentValue(bad), TypeError, String(bad).slice(0, 20));
  }
  const refused = (sql, values, why) => assert.throws(() => stmt(sql, values), (e) => e.code === 'bad_statement', why);
  // A plain string keeps the 1 KiB limit under every name, @content included: no field carries a long value by accident.
  assert.ok(stmt(INSERT, { v: 'v', content: 'x'.repeat(1024), e: 'e' }));
  refused(INSERT, { v: 'v', content: 'x'.repeat(1025), e: 'e' }, 'a plain long string as @content');
  refused(INSERT, { v: 'x'.repeat(1025), content: value, e: 'e' }, 'a plain long string as another field');
  // The value under any other name, in any other statement or table, in a WITH, an UPDATE or a SELECT: refused.
  refused(INSERT.replace('@content', '@body'), { v: 'v', body: value, e: 'e' }, 'another name');
  refused(INSERT, { v: value, content: value, e: 'e' }, 'also as another field');
  refused('INSERT INTO coord_versions (id) SELECT @content', { content: value }, 'another table');
  refused('INSERT INTO coord_version_contents (version_id) SELECT @content', { content: value }, 'a look-alike table');
  refused('INSERT INTO coord_events (id) SELECT @content', { content: value }, 'the events');
  refused('UPDATE coord_version_content SET body = @content', { content: value }, 'an update');
  refused('SELECT @content AS c', { content: value }, 'a select');
  refused('WITH x AS (SELECT 1) INSERT INTO coord_version_content (body) SELECT @content', { content: value }, 'a WITH');
  refused('INSERT OR REPLACE INTO coord_version_content (body) SELECT @content', { content: value }, 'a conflict clause');
  refused('SELECT 1 FROM t WHERE x = @content AND y = (INSERT INTO coord_version_content (body) SELECT 1)',
    { content: value }, 'the target named elsewhere');
  refused('insert into coord_version_content (body) SELECT @content', { content: value }, 'only the exact statement form');
  // The value cannot be altered after validation: it is frozen, has no prototype and no property, and binds the text
  // it was made from, whatever is tried on it.
  for (const alter of [() => { value.text = 'x'; }, () => Object.defineProperty(value, 'text', { value: 'x' }),
    () => Object.setPrototypeOf(value, { text: 'x' }), () => { value.__proto__ = { text: 'x' }; }]) {
    assert.throws(alter, TypeError);
  }
  assert.deepEqual([Object.isFrozen(value), Object.getPrototypeOf(value), Reflect.ownKeys(value)], [true, null, []]);
  assert.equal(stmt(INSERT, { v: 'v', content: value, e: 'e' }).params[1], at);
  // Only the value itself is exempt: a copy, a clone or a look-alike is not.
  for (const fake of [{ ...value }, Object.create(value), Object.freeze(Object.create(null)), structuredClone(value)]) {
    refused(INSERT, { v: 'v', content: fake, e: 'e' }, 'a look-alike value');
  }
});

test('CT7 sources: one module reads content and mints the value; one operation module stores it; nothing fetches', () => {
  // 008F.1: the outbox (coord-effects.js) also names the stored content, to copy a version's declared references into
  // its effects; 008F.3's verification request (coord-artifacts.js) reads it to check the locators of an older version.
  // Neither writes it, and nothing but coord-subjects.js does. 008F.4: the projection (coord-projection.js) reads the
  // domain's listing fields of a published version's content.
  const dir = new URL('../public/_worker.js/', import.meta.url);
  const source = (f) => readFileSync(new URL(f, dir), 'utf8');
  const code = (f) => source(f).split('\n').filter((l) => !l.trimStart().startsWith('//')).join('\n'); // comments aside
  for (const f of readdirSync(dir)) {
    assert.equal(/\bcontentValue\b/.test(code(f)), ['coord-store.js', 'coord-content.js'].includes(f), f);
    assert.equal(/coord_version_content\b/.test(code(f)), ['coord-store.js', 'coord-subjects.js', 'coord-effects.js',
      'coord-artifacts.js', 'coord-projection.js'].includes(f), f);
    assert.equal(/(INSERT\s+INTO|UPDATE|DELETE\s+FROM|REPLACE\s+INTO)\s+coord_version_content\b/i.test(code(f)),
      f === 'coord-subjects.js', f);
    assert.equal(/MAX_CONTENT_BYTES/.test(code(f)), ['coord-store.js', 'coord-content.js'].includes(f), f);
  }
  for (const f of ['coord-content.js', 'coord-subjects.js']) {
    assert.doesNotMatch(source(f), /\bfetch\(|new URL\(|console\.|Date\.now|RELAY_KV|googleapis|\bdrive\.|XMLHttpRequest|caches\./, f);
    assert.ok(source(f).split('\n').length <= 300, f);
  }
  // coord-content.js reads and hashes; it writes nothing and builds no SQL.
  assert.doesNotMatch(code('coord-content.js'), /\b(INSERT|UPDATE|DELETE|SELECT)\b|stmt\(|store\(/);
  // The store's limits other than the exemption are those of D11 and D1.
  const store = source('coord-store.js');
  for (const line of ['const MAX_NAMES = 100;', 'const MAX_SQL_BYTES = 100_000;', 'const MAX_VALUE_BYTES = 1024;',
    'const MAX_STATEMENTS = 16;', 'export const MAX_CONTENT_BYTES = 16 * 1024;']) assert.ok(store.includes(line), line);
});

test('CT8 the validated text as ordinary bound pieces: at most 1 KiB each, whole code points, exactly the text joined', async () => {
  for (const tail of ['', 'é', '中', '\u{1F600}', 'é\u{1F600}中']) {
    for (const n of [2, 1023, 1024, 1025, 2048, 8191, 16384]) {
      const text = n === 2 ? '{}' : sized(Math.max(n, 9 + bytes(tail)), tail);
      const out = await accepted(text);
      assert.ok(Object.isFrozen(out.pieces));
      assert.equal(out.pieces.join(''), text, `${tail} ${n}`); // exactly the text, in order
      for (const piece of out.pieces) {
        assert.ok(piece.length > 0 && piece.isWellFormed() && bytes(piece) <= 1024, `${tail} ${n}`);
        assert.ok(stmt('SELECT @p AS p', { p: piece })); // an ordinary bound string, no exemption
      }
      assert.ok(out.pieces.length <= 17 && out.pieces.length >= Math.ceil(bytes(text) / 1024));
      // greedy: every piece but the last is full but for less than one character (four bytes at most)
      assert.ok(out.pieces.slice(0, -1).every((piece) => bytes(piece) > 1020), `${tail} ${n}`);
    }
  }
  // A four-byte character ending exactly at byte 1,024 stays in the first piece; one that would cross it moves whole to
  // the next ('{"a":"' is 6 bytes).
  const fits = doc({ a: `${'x'.repeat(1014)}\u{1F600}y` });
  const crosses = doc({ a: `${'x'.repeat(1015)}\u{1F600}y` });
  const [p1, p2] = [(await accepted(fits)).pieces, (await accepted(crosses)).pieces];
  assert.deepEqual([bytes(p1[0]), p1[0].endsWith('\u{1F600}')], [1024, true]);
  assert.deepEqual([bytes(p2[0]), p2[1].startsWith('\u{1F600}')], [1021, true]);
});
