// The coordination store over the COORD_DB (D1) binding, contracts/COORD.md §11: statements with bound values, one D1
// batch per change, and the guarded change. No routes, no credentials, no logging.
//
// Every SQL text is application code. stmt() is not a SQL parser, an authorization check or a sandbox: it refuses the
// shapes that would bind a wrong value without an error (a missing name read as NULL, an object as NULL, an unbound
// :name or $name), run a second statement or control a transaction. Its checks are textual: it cannot tell whether a
// statement is correct, and a statement that binds the guard's key and attempt is not thereby conditioned on them.
import { enc } from './sign.js';

const MESSAGES = {
  bad_statement: 'statement refused before reaching the store',
  store_failed: 'the store call failed; the outcome is unknown',
  bad_result: 'the store reported success with an unreadable result',
  guard_rows: 'the guard added more than one row; the batch committed',
  unguarded_effect: 'an effect changed rows although the guard refused; the batch committed',
  bad_diagnosis: 'the batch committed, but its diagnosis is unreadable or disagrees with the guard',
};

// No success was reported. bad_statement: refused, nothing was sent. store_failed: the outcome is unknown. D1 documents
// that a failed batch is rolled back, but a lost response also arrives as store_failed, after a batch that may have
// committed. It is no permission to retry blindly: a repeated batch() may apply twice, and a repeated guarded() with
// the same key answers applied: false whether or not the lost attempt applied.
export class StoreError extends Error {
  constructor(code) {
    super(MESSAGES[code]);
    this.name = 'StoreError';
    this.code = code;
  }
}

// The store reported success, so a batch committed, but the result breaks an adapter invariant: bad_result,
// guard_rows, unguarded_effect, or bad_diagnosis (from the protected-change runner, coord-op.js). A coding or platform
// error found after the fact; it undoes nothing and is never retried.
export class CommittedViolation extends Error {
  constructor(code) {
    super(MESSAGES[code]);
    this.name = 'CommittedViolation';
    this.code = code;
  }
}

const refused = () => new StoreError('bad_statement');
const MAX_NAMES = 100; // D1: bound parameters per statement
const MAX_SQL_BYTES = 100_000; // D1: statement length
const MAX_VALUE_BYTES = 1024; // COORD policy (D11): a bound string, measured in UTF-8 bytes
// The one exemption from MAX_VALUE_BYTES (008E Phase A D-E6, approved 2026-12-13; 008E.2): a scientific version's
// validated content document, at most 16 KiB of UTF-8, stored with its version. Only a value from contentValue() may
// be longer than 1,024 bytes, and stmt() binds one only as @content of an INSERT into coord_version_content. A plain
// string stays at 1,024 bytes under every name, @content included, so no other field carries a long value by accident.
export const MAX_CONTENT_BYTES = 16 * 1024;
const CONTENT_TARGET = /^\s*INSERT\s+INTO\s+coord_version_content\s*\(/;
const CONTENT = new WeakMap(); // value -> its text; only contentValue() adds to it
const MAX_STATEMENTS = 16; // COORD policy (D11): statements in one batch
const KINDS = new Set(['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'WITH']);
const NAME = /[A-Za-z_][A-Za-z0-9_]*/y;
const BUILT = new WeakMap(); // statement -> {kind, named: Map(name -> value)}; only stmt() adds to it

// '@name' -> '?N' outside quoted text, one N per distinct name. Outside quoted text it refuses ':' and '$' (SQLite's
// other named parameters), '`' and '[' (other quoting) and comments; it also refuses an unclosed quote.
function translate(sql) {
  let text = '';
  const names = [];
  for (let i = 0; i < sql.length;) {
    const c = sql[i];
    if (c === "'" || c === '"') { // a doubled quote inside is an escaped quote
      let j = i + 1;
      for (;;) {
        j = sql.indexOf(c, j);
        if (j < 0) throw refused();
        if (sql[j + 1] !== c) break;
        j += 2;
      }
      text += sql.slice(i, j + 1);
      i = j + 1;
    } else if (c === '@') {
      NAME.lastIndex = i + 1;
      const name = NAME.exec(sql)?.[0];
      if (!name) throw refused();
      const n = names.includes(name) ? names.indexOf(name) : names.push(name) - 1;
      text += `?${n + 1}`;
      i += name.length + 1;
    } else if (':$`['.includes(c) || sql.startsWith('--', i) || sql.startsWith('/*', i)) {
      throw refused();
    } else {
      text += c;
      i += 1;
    }
  }
  return { text, names };
}

const bindable = (v) => v === null
  || (typeof v === 'string' && v.isWellFormed() && enc.encode(v).length <= MAX_VALUE_BYTES)
  || (typeof v === 'number' && Number.isFinite(v) && (!Number.isInteger(v) || Number.isSafeInteger(v)));
const plain = (o) => o !== null && typeof o === 'object' && [Object.prototype, null].includes(Object.getPrototypeOf(o));

// A scientific version's content document as a value stmt() binds under the exemption above: a frozen, opaque value
// holding text of 1 to MAX_CONTENT_BYTES UTF-8 bytes, well formed. A TypeError for anything else. It checks the size
// alone: coord-content.js, its one caller, validates the document first (contracts/COORD.md §13, 008E.2), and a test
// pins that no other module calls it.
export function contentValue(text) {
  if (typeof text !== 'string' || !text.isWellFormed()) throw new TypeError('content is well-formed text');
  const bytes = enc.encode(text).length;
  if (bytes < 1 || bytes > MAX_CONTENT_BYTES) throw new TypeError('content of 1 to 16 KiB');
  const value = Object.freeze(Object.create(null));
  CONTENT.set(value, text);
  return value;
}

// A frozen {sql, params}: '@name' placeholders become '?N'. One statement of kind SELECT, INSERT, UPDATE, DELETE or
// WITH; no ';' or '?' anywhere. Values are null, well-formed strings of at most 1,024 UTF-8 bytes or finite numbers
// (whole numbers only when safe); every name needs a value and every value a name. The one exception: a value from
// contentValue(), bound as @content of an INSERT INTO coord_version_content (...), which binds its text. At most 100
// names and 100,000 bytes of SQL (D1's limits).
export function stmt(sql, values = {}) {
  if (typeof sql !== 'string' || !sql.isWellFormed() || /[;?]/.test(sql) || !plain(values)) throw refused();
  const kind = /^\s*([A-Za-z]+)/.exec(sql)?.[1].toUpperCase();
  if (!KINDS.has(kind)) throw refused();
  const { text, names } = translate(sql);
  const keys = Object.keys(values);
  if (names.length > MAX_NAMES || enc.encode(text).length > MAX_SQL_BYTES) throw refused();
  if (keys.length !== names.length || !names.every((n) => Object.hasOwn(values, n))) throw refused();
  const given = names.map((n) => values[n]);
  const content = (n, v) => n === 'content' && CONTENT.has(v) && kind === 'INSERT' && CONTENT_TARGET.test(sql);
  if (!names.every((n, i) => bindable(given[i]) || content(n, given[i]))) throw refused();
  const params = given.map((v) => (CONTENT.has(v) ? CONTENT.get(v) : v));
  const statement = Object.freeze({ sql: text, params: Object.freeze(params) });
  BUILT.set(statement, { kind, named: new Map(names.map((n, i) => [n, params[i]])) });
  return statement;
}

const resultOf = (r) => {
  const changes = r?.meta?.changes;
  if (!Array.isArray(r?.results) || !Number.isSafeInteger(changes) || changes < 0) {
    throw new CommittedViolation('bad_result');
  }
  return { rows: r.results, changes };
};

export function store(binding) {
  const checked = (statements) => {
    if (!Array.isArray(statements) || !statements.length || statements.length > MAX_STATEMENTS
      || !statements.every((s) => BUILT.has(s))) throw refused();
    return statements;
  };
  const bound = (s) => binding.prepare(s.sql).bind(...s.params);

  // A read, never a decision about a change (COORD §11).
  async function all(statement) {
    checked([statement]);
    let r;
    try { r = await bound(statement).all(); } catch { throw new StoreError('store_failed'); }
    return resultOf(r).rows;
  }

  // One D1 batch of at most 16 statements: one transaction, all or nothing. [{rows, changes}] in statement order.
  async function batch(statements) {
    checked(statements);
    let out;
    try { out = await binding.batch(statements.map(bound)); } catch { throw new StoreError('store_failed'); }
    if (!Array.isArray(out) || out.length !== statements.length) throw new CommittedViolation('bad_result');
    return out.map(resultOf);
  }

  // A protected change. key: the change's stable logical key. build(attempt) returns [guard, ...effects], where
  // attempt is a fresh random id for this call alone. The guard is an INSERT that records (key, attempt) only when
  // every check holds, and adds nothing on a replayed key (ON CONFLICT DO NOTHING). Each effect acts only where the
  // row of this attempt exists, as in EXISTS (SELECT 1 FROM <guard table> WHERE key = @key AND attempt = @attempt):
  // the key alone would also match the row of an earlier call. Every statement must bind @key and @attempt to these
  // values. Returns {applied, results}; applied is true when the guard added its row.
  async function guarded(key, build) {
    if (typeof key !== 'string' || !key || typeof build !== 'function') throw refused();
    const attempt = crypto.randomUUID();
    const statements = checked(build(attempt));
    statements.forEach((s, i) => {
      const { kind, named } = BUILT.get(s);
      if (named.get('key') !== key || named.get('attempt') !== attempt || (i === 0 && kind !== 'INSERT')) {
        throw refused();
      }
    });
    const [guard, ...effects] = await batch(statements);
    if (guard.changes > 1) throw new CommittedViolation('guard_rows');
    const applied = guard.changes === 1;
    // A diagnostic after commit, not a safeguard. A SELECT is skipped: what D1 reports as its `changes` is unverified.
    if (!applied && effects.some((r, i) => r.changes > 0 && BUILT.get(statements[i + 1]).kind !== 'SELECT')) {
      throw new CommittedViolation('unguarded_effect');
    }
    return { applied, results: [guard, ...effects] };
  }

  return Object.freeze({ all, batch, guarded });
}
