// SQL conditions for the guards and post-conditions of protected changes (COORD §3.2, §4.4, §5, §10.1): authority
// over coord_effective_roles, restrictions, and the expected prior state of a lifecycle change. Each takes
// SQL expressions, never request text: a bound name (@actor_rid) or a column of a joined row (c.issuer_grant). Every
// authority and last-steward check reads the view, so a stored role row alone never counts.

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

// rid has a live restriction in the kind (migration 0004's coord_kind_restrictions). The one definition that the actor
// check and the read-time identity check, the runner's diagnosis (coord-op.js) and a target's eligibility
// (coord-issue.js) read; coord_effective_roles states the same in SQL.
export const restrictedIn = (rid, kind) => 'EXISTS (SELECT 1 FROM coord_kind_restrictions '
  + `WHERE rid = ${expr(rid)} AND kind = ${expr(kind)} AND lifted_at IS NULL)`;

// After a change to rid's whole identity (suspension, permanent revocation), every kind where rid was an effective
// steward still has one: the post-condition of everyKindKeepsSteward. rid is effective nowhere after the change, so
// those kinds are rebuilt from facts the change does not alter: a live steward grant of rid's (grants exist only in
// initialized kinds) with no live restriction of rid's in its kind. rid's status is not read. A kind where rid was not
// effective (restricted there, its grant ended) is not checked, so a kind that already had no effective steward blocks
// nothing (L10). One condition covers every kind, so the change keeps all of them or applies nowhere.
export const stewardsKeptAfter = (rid) => 'NOT EXISTS (SELECT 1 FROM coord_roles AS mine '
  + `WHERE mine.rid = ${expr(rid)} AND mine.role = 'steward' AND mine.ended_at IS NULL `
  + `AND NOT ${restrictedIn('mine.rid', 'mine.kind')} `
  + 'AND NOT EXISTS (SELECT 1 FROM coord_effective_roles AS other '
  + `WHERE other.kind = mine.kind AND other.role = 'steward' AND other.rid IS NOT ${expr(rid)}))`;

// Expected prior state (COORD §10.1; 008D). A request that creates a lifecycle record names the state it was built
// against, as a fingerprint parameter, and its guard compares it with these inside the transaction, so a request
// left unresolved never applies after an intervening cycle. Both are counts that only rise, never times.
// rid's restriction revision in the kind: its restrictions and lifts there, 0 before the first. Records are never
// deleted and a lift is never undone, so every restriction and every lift moves it on by one.
export const restrictionRevision = (rid, kind) => '(SELECT count(*) + count(lifted_at) FROM coord_kind_restrictions '
  + `WHERE rid = ${expr(rid)} AND kind = ${expr(kind)})`;
// rid's lifecycle generation (migration 0004): 0 at creation, one more at each suspension, reinstatement and permanent
// revocation; NULL for an unknown identity. A rotation leaves it, so rotating never makes a pending suspension stale.
export const identityGeneration = (rid) => `(SELECT gen FROM coord_identities WHERE rid = ${expr(rid)})`;
