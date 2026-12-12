// A D1-shaped COORD_DB over node:sqlite, for the relay tests only (the worker never imports node:). It copies D1's
// response shape ({results, success, meta.changes}) and its documented batch semantics (one transaction, all or
// nothing), and is stricter than node:sqlite, which would otherwise run only the first of two statements, bind a
// missing value as NULL and report a stale `changes` for a SELECT. Evidence from it is node:sqlite evidence, not D1's.
import { readdirSync, readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';

export const MIGRATIONS = new URL('../migrations/', import.meta.url);
export const migrations = () => readdirSync(MIGRATIONS).filter((f) => f.endsWith('.sql')).sort();

const CONTROL = /^\s*(BEGIN|COMMIT|END|ROLLBACK|SAVEPOINT|RELEASE)\b/i;
const refuse = (why) => { throw new Error(`D1_ERROR: ${why}`); };

// migrate: apply relay/migrations/ in order (an operator's job in production, never a request's). schema: extra
// test-only tables. down: every call fails, as when D1 is unavailable. calls counts prepare(), batch() and all().
// now: the service clock in seconds, read by unixepoch() with no argument (statements, views and triggers alike);
// null reads the real clock. unixepoch() with arguments is SQLite's own. between: called between the statements of a
// batch, so a test can move the clock from one statement to the next.
export function fakeD1({ migrate = true, schema = '' } = {}) {
  const db = new DatabaseSync(':memory:');
  const control = { down: false, calls: 0, now: null, between: null };
  db.function('unixepoch', () => control.now ?? Math.floor(Date.now() / 1000));
  if (migrate) for (const f of migrations()) db.exec(readFileSync(new URL(f, MIGRATIONS), 'utf8'));
  if (schema) db.exec(schema);
  const total = () => db.prepare('SELECT total_changes() AS n').get().n;

  function run({ sql, values }) {
    const wanted = Math.max(0, ...[...sql.matchAll(/\?(\d+)/g)].map((m) => Number(m[1])));
    if (sql.includes(';')) refuse('one statement per prepare');
    if (CONTROL.test(sql)) refuse('no transaction control');
    if (values.length !== wanted) refuse('wrong number of bound values');
    const before = total();
    const results = db.prepare(sql).all(...values).map((row) => ({ ...row })); // D1 rows are plain objects
    return { success: true, results, meta: { changes: total() - before } };
  }
  const prepared = (sql, values = []) => ({
    sql,
    values,
    bind: (...bound) => prepared(sql, bound),
    async all() {
      control.calls += 1;
      if (control.down) refuse('unavailable');
      return run({ sql, values });
    },
  });

  return {
    prepare(sql) {
      control.calls += 1;
      return prepared(sql);
    },
    async batch(statements) {
      control.calls += 1;
      if (control.down) refuse('unavailable');
      db.exec('BEGIN IMMEDIATE');
      try {
        const out = statements.map((s, i) => {
          if (i && control.between) control.between(i);
          return run(s);
        });
        db.exec('COMMIT');
        return out;
      } catch (e) {
        db.exec('ROLLBACK');
        throw e;
      }
    },
    control,
    raw: db,
    // Every table's rows in a fixed order, to compare whole database states.
    dump() {
      const tables = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name").all();
      return JSON.stringify(tables.map(({ name }) => [name, db.prepare(`SELECT * FROM "${name}" ORDER BY 1`).all()]));
    },
  };
}
