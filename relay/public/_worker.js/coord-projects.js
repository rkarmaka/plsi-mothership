// Project creation (contracts/COORD.md §4.1; 008E.1a; D-E1, D-E4). No route uses it yet.
// A project is subject-independent: a kind, an owner or none, its creator and its creating event. Its id is random,
// minted here; its kind is the request's scope and never changes. The kind's static domain (coord-domains.js), passed
// in by the trusted caller and never chosen by the request, decides two things:
//   - who may create a project in the kind ('any' identity the runner admits there, or effective kind stewards);
//   - the ownership policy: owner-led, where the creator owns the project, or communal, where nobody does. A request
//     carries no owner field, so a client cannot choose or override either.
// Ownership in v1 (D-E4): the owner is fixed at creation and never transferred, is not a member (coord-membership.js),
// and holds no review or steward authority by owning (COORD §4.2, §4.3). Its standing is checked wherever it acts, so
// while it is suspended, restricted in the kind or permanently revoked it exercises nothing. A project whose owner can
// no longer act stays as it is, possibly stranded: there is no succession, recovery or transfer (COORD §9.2, §14).
// The creator of a communal project gains nothing by creating it; created_by only counts towards its quota.
// One protected change (coord-op.js) in the kind's scope: the runner checks the exact schema, the registered kind and
// the caller's current credential, active and unrestricted there. Then, in order: the kind is initialized (COORD O17:
// no project in a kind not yet initialized), the domain's creation menu, the creator's quota inside the transaction
// (COORD.quota.projectsPerCreator, counting every project the caller created in the kind: nothing closes a project in
// 008E.1a), and a fresh id. Five statements: the guard, the diagnosis, the project and its count, the post-conditions.
// Replays (COORD §10.1): the identical request after a commit is answered from its event, naming its own project,
// while the runner's checks hold and the caller is still allowed by the creation menu; the quota is consumed by the
// change itself and is not a replay check. A replay creates nothing.
import { COORD } from './config.js';
import { CURRENT, answered, protectedChange } from './coord-op.js';
import { parseNonce } from './coord-codes.js';
import { exactly } from './coord-fields.js';
import { newId } from './coord-ids.js';
import { kindInitialized } from './coord-authority.js';
import { allowed, domainFor } from './coord-domains.js';
import { actorCheck } from './research-auth.js';

const KIND = /^[a-z][a-z0-9_]{0,31}$/;
const refusal = (error) => answered({ ok: false, outcome: 'refused', error });

// The request's fields, all required (COORD §10.1). There is no owner, creator, policy or id field.
const FIELDS = Object.freeze(['kind', 'nonce']);

// The projects the caller has created in the kind.
const CREATED = '(SELECT count(*) FROM coord_projects WHERE kind = @scope_kind AND created_by = @actor_rid)';

// The project, copied from this attempt's event: its owner is the event's subject (none for a communal project).
const CREATE = { rows: 1, sql: 'INSERT INTO coord_projects (id, kind, owner, created_by, created_at, create_event) '
  + `SELECT ev.project_id, ev.kind, ev.subject, ev.actor, ev.at, ev.id FROM ${CURRENT}` };

// Creates a project in the kind. domains: a registry from registry() (coord-domains.js). cred: from credential().
// input: {kind, nonce}, exactly. Before any store call: bad_request (a field missing or extra, an input of another
// form, a malformed kind or nonce), then kind_unsupported (no domain registered for the kind). Then the runner's
// refusals (coord_schema_mismatch, kind_unsupported for a kind not in coord_kinds, unauthorized, credential_outdated,
// identity_revoked, identity_suspended, identity_restricted, request_reused), then, in order: kind_uninitialized;
// not_permitted (the creation menu; also on a replay); project_quota; id_collision. External on success: {ok, replay,
// kind, project_id}.
export async function createProject(binding, domains, cred, input) {
  if (!exactly(input, FIELDS)) return refusal('bad_request');
  const { kind, nonce } = input;
  if (typeof kind !== 'string' || !KIND.test(kind) || parseNonce(nonce) === null) return refusal('bad_request');
  const domain = domainFor(domains, kind);
  if (!domain) return refusal('kind_unsupported');
  const owner = domain.ownership === 'owner_led' ? '@actor_rid' : 'NULL';
  const result = await protectedChange(binding, {
    action: 'project_create', by: actorCheck(cred, { scope: 'kind', kind }), nonce,
    values: { project_id: newId('p'), quota: COORD.quota.projectsPerCreator },
    event: { project_id: '@project_id', ...(owner === 'NULL' ? {} : { subject: owner }) },
    checks: [
      { error: 'kind_uninitialized', sql: kindInitialized('@scope_kind') },
      { error: 'not_permitted', sql: allowed(domain, 'create'), replay: true },
      { error: 'project_quota', sql: `${CREATED} < @quota` },
      { error: 'id_collision', sql: 'NOT EXISTS (SELECT 1 FROM coord_projects WHERE id = @project_id)' },
    ],
    effects: [CREATE],
    // Before commit: this event's project is of the kind, created by the caller at the event's time, owned as the
    // domain chose; and the caller is within its quota.
    post: [
      'EXISTS (SELECT 1 FROM coord_projects AS p JOIN coord_events AS ev ON p.create_event = ev.id '
        + 'WHERE ev.key = @key AND ev.attempt = @attempt AND p.id = @project_id AND p.kind = @scope_kind '
        + `AND p.created_by = @actor_rid AND p.owner IS ${owner} AND p.created_at = ev.at)`,
      `${CREATED} <= @quota`,
    ],
  });
  return answered(result, result.ok ? { replay: result.outcome === 'replayed', kind: result.event.kind,
    project_id: result.event.project_id } : {});
}
