// SQL conditions over coord_effective_roles (contracts/COORD.md §4.4, §5), for the guards of protected changes. Each
// takes SQL expressions, never request text: a bound name (@actor_rid) or a column of a joined row (c.issuer_grant).
// Every authority and last-steward check reads the view, so a stored role row alone never counts.

const EXPR = /^(@[a-z_][a-z0-9_]*|[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*)$/;
const ROLES = new Set(['steward', 'reviewer']);

function expr(e) {
  if (typeof e !== 'string' || !EXPR.test(e)) throw new TypeError('a bound name or a column');
  return e;
}
function role(r) {
  if (!ROLES.has(r)) throw new TypeError('a role with authority');
  return r;
}

export const kindRegistered = (kind) => `EXISTS (SELECT 1 FROM coord_kinds WHERE kind = ${expr(kind)})`;
export const kindInitialized = (kind) => `EXISTS (SELECT 1 FROM coord_kind_init WHERE kind = ${expr(kind)})`;

// rid holds effective authority for the role in the kind.
export const holdsRole = (rid, r, kind) => `EXISTS (SELECT 1 FROM coord_effective_roles WHERE rid = ${expr(rid)} `
  + `AND role = '${role(r)}' AND kind = ${expr(kind)})`;

// The grant is still effective for its role (D4): live, its holder active and unrestricted in its kind. A grant that
// ended never becomes effective again, so codes issued through it stay dead after a re-appointment.
export const grantEffective = (grant, r) => 'EXISTS (SELECT 1 FROM coord_effective_roles '
  + `WHERE grant_id = ${expr(grant)} AND role = '${role(r)}')`;

// Another identity than rid is an effective steward of the kind (last-steward protection for one kind, §5).
export const stewardRemains = (kind, rid) => `EXISTS (SELECT 1 FROM coord_effective_roles WHERE kind = ${expr(kind)} `
  + `AND role = 'steward' AND rid IS NOT ${expr(rid)})`;

// In every kind where rid is an effective steward, another identity is one too (last-steward protection for an
// operation on a whole identity, §5: suspension, permanent revocation).
export const everyKindKeepsSteward = (rid) => 'NOT EXISTS (SELECT 1 FROM coord_effective_roles AS mine '
  + `WHERE mine.rid = ${expr(rid)} AND mine.role = 'steward' `
  + 'AND NOT EXISTS (SELECT 1 FROM coord_effective_roles AS other '
  + `WHERE other.kind = mine.kind AND other.role = 'steward' AND other.rid IS NOT ${expr(rid)}))`;
