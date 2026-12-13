// Code voids (contracts/COORD.md §4.5, §8.1; 008D L1, L2, L3, L18): the codes that a restriction, a suspension or a
// permanent self-revocation makes permanently invalid. No route uses it yet. Migration 0004's coord_voidable view is
// the one definition of that set. Everything here selects from it by (rid, kind), with kind NULL for a change to a
// whole identity, and the database's rules read the same view by the event's subject and kind. So the guard's count,
// the effect, the integrity rules and the completeness post-condition all read one set, and none restates it.
//
// A change that voids records the count on its event (`voided`), from the guard's own snapshot. Its effect inserts
// one void per code of the set and must change exactly that many rows. The rules refuse a void outside the set or
// beyond the count, and refuse the change's restriction, suspension or revocation until the set is empty. A void is
// permanent: a lift or a reinstatement never revives the code. The code's own row is not changed. It stays
// outstanding, still counts towards its quotas until it is cancelled (L3), may be cancelled, and never redeems.
import { CURRENT } from './coord-op.js';

const EXPR = /^(@[a-z_][a-z0-9_]*|[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*)$/;

function expr(e) {
  if (typeof e !== 'string' || !EXPR.test(e)) throw new TypeError('a bound name or a column');
  return e;
}
const scope = (kind) => (kind === null ? 'kind IS NULL' : `kind = ${expr(kind)}`);
const inSet = (rid, kind) => `FROM coord_voidable WHERE rid = ${expr(rid)} AND ${scope(kind)}`;

// The number of codes a change to rid voids: in the kind for a restriction, or for the whole identity (kind null).
// The guard records it on the change's event.
export const voidCount = (rid, kind = null) => `(SELECT count(*) ${inSet(rid, kind)})`;

// The effect: every code in the set of this attempt's event, voided by that event at its time. Its row count must be
// the count the event recorded.
export const VOID_CODES = Object.freeze({
  rows: 'SELECT voided FROM coord_events WHERE key = @key AND attempt = @attempt',
  sql: 'INSERT INTO coord_code_voids (code_id, event_id, at) SELECT v.code_id, ev.id, ev.at '
    + `FROM coord_voidable AS v, ${CURRENT} AND v.rid = ev.subject AND v.kind IS ev.kind`,
});

// The post-condition: no code of the set is left.
export const allVoided = (rid, kind = null) => `NOT EXISTS (SELECT 1 ${inSet(rid, kind)})`;

// The code was never voided: part of every redemption's code check (coord-bootstrap.js, coord-roles.js,
// coord-enroll.js), which refuses a void code as code_invalid.
export const notVoided = (code) => `NOT EXISTS (SELECT 1 FROM coord_code_voids WHERE code_id = ${expr(code)})`;
