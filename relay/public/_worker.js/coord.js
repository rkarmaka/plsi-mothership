// /coord/* (contracts/COORD.md §2): GET /coord/info, and a JSON 404 for any other coordination path. No credential is
// read, so an Authorization header grants nothing here; nothing is logged; a request never changes the schema.
import { fail, json } from './http.js';
import { CommittedViolation, StoreError, stmt, store } from './coord-store.js';

export const COORD_VERSION = 1;
export const SCHEMA_VERSION = 11; // the number of the last file in relay/migrations/

// The applied versions must be exactly 1..expected: none missing, none newer, none twice.
export const schemaConsistent = (versions, expected = SCHEMA_VERSION) => versions.length === expected
  && versions.every((v, i) => v === i + 1);

// The same rule as one SQL condition, for the guard of a protected change (coord-op.js), so the check holds inside
// the change's own transaction. Versions are distinct positive integers (the coord_schema key and CHECK), so N of
// them with N the highest are exactly 1..N.
export const SCHEMA_EXACT = `(SELECT count(*) = ${SCHEMA_VERSION} AND max(version) = ${SCHEMA_VERSION} FROM coord_schema)`;

export async function coordInfo(request, env) {
  let rows;
  try {
    rows = await store(env.COORD_DB).all(stmt('SELECT version FROM coord_schema ORDER BY version'));
  } catch (e) {
    if (e instanceof StoreError || e instanceof CommittedViolation) return fail('coord_unavailable', 503);
    throw e;
  }
  if (!schemaConsistent(rows.map((r) => r?.version))) return fail('coord_schema_mismatch', 503);
  return json({ ok: true, coord_version: COORD_VERSION, schema_version: SCHEMA_VERSION });
}

export const coordUnknown = () => fail('not_found', 404);
