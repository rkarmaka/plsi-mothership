// Project artifact source scopes (contracts/COORD.md §4.12; 008F Phase A F7; 008F.3, decided 2026-12-17). No route uses
// it yet. A valid locator is not authorization to read its target: a declared file may be read only when it lies in its
// project's authorized source, one Drive folder (`drive:folder/<id>`), recorded here.
// - Who: an identity acting under an effective steward grant covering the project, named exactly (grant_id: a steward
//   grant of the project's kind or of the project; coord_project_authority). An owner, member, author, reviewer or
//   executor assigns and ends nothing, so nobody without that authority can point the executor at a folder.
// - One live source per project, and a folder live for one project at a time (migration 0010), so a declaration in one
//   project never reaches another project's files, whatever kind. A change is an end, then a new assignment.
// - What it authorizes: an executor reads a declared file only when the file's single parent is exactly the folder of
//   the source live for the effect's project, checked before any byte is read (relay/test/fake-drive.js models it). The
//   kernel cannot see Drive: that check is the executor's attestation, and its report names the source it used, which
//   must still be the project's live source when the verification is recorded (coord-snapshots.js), so a scope ended or
//   replaced after the executor read it never establishes a verification. The service account's ability to read a
//   file establishes nothing.
// Each operation is one protected change (coord-op.js) in the kind's scope by a research credential: the runner checks
// the exact schema, the registered kind and the caller's current credential, active and unrestricted there. Statements:
// 5 each (one effect). Exact state (§10.1): an assignment requires the project to have no live source and the folder to
// be live for no project; an end names the exact source by its immutable id, so a stale end never ends a replacement.
// Replays: answered from the event while the runner's checks hold and the named grant still gives the caller steward
// authority over the project. A replay writes nothing.
import { CURRENT, answered, protectedChange } from './coord-op.js';
import { parseNonce } from './coord-codes.js';
import { exactly } from './coord-fields.js';
import { isId, newId } from './coord-ids.js';
import { DRIVE_FOLDER } from './coord-locators.js';
import { actorCheck } from './research-auth.js';

const KIND = /^[a-z][a-z0-9_]{0,31}$/;
const refusal = (error) => answered({ ok: false, outcome: 'refused', error });

// A live source is required (008F.3 final review, 2026-12-17) before a version declaring artifacts is created and
// before a verification is requested (coord-subjects.js, coord-artifacts.js): the guard's check of the project the
// change binds (@project_id, of the scope's kind), and a post-condition, written independently, of the project its
// event records. Inside the change's own transaction, never a replay check: a committed creation is acknowledged from
// its event even after its source ended. Migration 0010 refuses a snapshot effect of a project without one. Nothing
// else needs a source: a project, an artifact-free version, a review or decision of verified material, a verification
// already recorded. A live source authorizes no file: the executor still checks each file before reading it.
export const SOURCE_LIVE = Object.freeze({ error: 'source_unassigned', sql: 'EXISTS (SELECT 1 '
  + 'FROM coord_artifact_sources AS ls WHERE ls.project_id = @project_id AND ls.kind = @scope_kind '
  + 'AND ls.ended_at IS NULL)' });
export const SOURCE_HELD = 'EXISTS (SELECT 1 FROM coord_artifact_sources AS hs JOIN coord_events AS ev '
  + 'ON hs.project_id = ev.project_id AND hs.kind = ev.kind WHERE ev.key = @key AND ev.attempt = @attempt '
  + 'AND hs.ended_at IS NULL)';

const FIELDS = Object.freeze({
  assign: Object.freeze(['kind', 'project_id', 'folder', 'grant_id', 'nonce']),
  end: Object.freeze(['kind', 'project_id', 'source_id', 'grant_id', 'nonce']),
});
const formed = (input, names, valid) => exactly(input, names) && typeof input.kind === 'string'
  && KIND.test(input.kind) && isId('p', input.project_id) && isId('g', input.grant_id)
  && parseNonce(input.nonce) !== null && valid(input);

// The project, of the scope's kind; the grant the caller names, as its steward authority over the named project of the
// scope's kind (one row at most). The authority is checked first, so a caller without it learns nothing about projects.
const PROJECT = 'LEFT JOIN coord_projects AS p ON p.id = @project_id AND p.kind = @scope_kind';
const AUTHORITY = 'LEFT JOIN coord_project_authority AS a ON a.grant_id = @grant_id AND a.rid = @actor_rid '
  + "AND a.project_id = @project_id AND a.kind = @scope_kind AND a.role = 'steward'";
const STEWARD = { error: 'not_steward', sql: 'a.grant_id IS NOT NULL', replay: true };
const FOUND = { error: 'project_not_found', sql: 'p.id IS NOT NULL' };
const THIS = 'ev.key = @key AND ev.attempt = @attempt';
const done = (result, extra) => answered(result, result.ok ? { replay: result.outcome === 'replayed',
  kind: result.event.kind, project_id: result.event.project_id, source_id: result.event.source_id, ...extra } : {});

// Assigns the project's authorized artifact source. input: {kind, project_id, folder, grant_id, nonce}, exactly; folder
// `drive:folder/<id>`. Before any store call: bad_request. Then the runner's refusals, then, in order: not_steward
// (also when there is no such project; also on a replay); project_not_found; source_assigned (the project has a live
// source: end it first); folder_taken (the folder is another project's live source); id_collision. External on success:
// {ok, replay, kind, project_id, source_id, folder}.
export async function assignSource(binding, cred, input) {
  if (!formed(input, FIELDS.assign, (i) => typeof i.folder === 'string' && DRIVE_FOLDER.test(i.folder))) {
    return refusal('bad_request');
  }
  const { kind, project_id: projectId, folder, grant_id: grantId, nonce } = input;
  const result = await protectedChange(binding, {
    action: 'artifact_source_assign', by: actorCheck(cred, { scope: 'kind', kind }), nonce,
    params: { project_id: projectId, folder, grant_id: grantId },
    values: { project_id: projectId, folder, grant_id: grantId, source_id: newId('d') },
    from: [PROJECT, AUTHORITY],
    event: { project_id: 'p.id', source_id: '@source_id', grant_id: 'a.grant_id', role: 'a.role' },
    checks: [STEWARD, FOUND,
      { error: 'source_assigned', sql: 'NOT EXISTS (SELECT 1 FROM coord_artifact_sources AS l '
        + 'WHERE l.project_id = p.id AND l.ended_at IS NULL)' },
      { error: 'folder_taken', sql: 'NOT EXISTS (SELECT 1 FROM coord_artifact_sources AS t WHERE t.folder = @folder '
        + 'AND t.ended_at IS NULL)' },
      { error: 'id_collision', sql: 'NOT EXISTS (SELECT 1 FROM coord_artifact_sources WHERE id = @source_id)' }],
    effects: [{ rows: 1, sql: 'INSERT INTO coord_artifact_sources (id, kind, project_id, folder, assigned_by, '
      + 'grant_id, assigned_at, assign_event) SELECT ev.source_id, ev.kind, ev.project_id, @folder, ev.actor, '
      + `ev.grant_id, ev.at, ev.id FROM ${CURRENT}` }],
    // Before commit: this event's source is the caller's, of the project and kind, with the folder and grant, live,
    // and the project's only live source.
    post: ['EXISTS (SELECT 1 FROM coord_artifact_sources AS s JOIN coord_events AS ev ON s.assign_event = ev.id '
      + `WHERE ${THIS} AND s.id = @source_id AND s.project_id = @project_id AND s.kind = @scope_kind `
      + 'AND s.folder = @folder AND s.assigned_by = @actor_rid AND s.grant_id = @grant_id AND s.assigned_at = ev.at '
      + 'AND s.ended_at IS NULL)',
    '(SELECT count(*) FROM coord_artifact_sources WHERE project_id = @project_id AND ended_at IS NULL) = 1'],
  });
  return done(result, result.ok ? { folder } : {});
}

// Ends the project's live source, named exactly. input: {kind, project_id, source_id, grant_id, nonce}, exactly.
// Before any store call: bad_request. Then the runner's refusals, then, in order: not_steward (also on a replay);
// project_not_found; source_not_found (unknown, or another project's); source_ended (already ended). External on
// success: {ok, replay, kind, project_id, source_id}.
export async function endSource(binding, cred, input) {
  if (!formed(input, FIELDS.end, (i) => isId('d', i.source_id))) return refusal('bad_request');
  const { kind, project_id: projectId, source_id: sourceId, grant_id: grantId, nonce } = input;
  const result = await protectedChange(binding, {
    action: 'artifact_source_end', by: actorCheck(cred, { scope: 'kind', kind }), nonce,
    params: { project_id: projectId, source_id: sourceId, grant_id: grantId },
    values: { project_id: projectId, source_id: sourceId, grant_id: grantId },
    from: [PROJECT, AUTHORITY,
      'LEFT JOIN coord_artifact_sources AS src ON src.id = @source_id AND src.project_id = @project_id'],
    event: { project_id: 'p.id', source_id: 'src.id', grant_id: 'a.grant_id', role: 'a.role' },
    checks: [STEWARD, FOUND, { error: 'source_not_found', sql: 'src.id IS NOT NULL' },
      { error: 'source_ended', sql: 'src.ended_at IS NULL' }],
    effects: [{ rows: 1, sql: 'UPDATE coord_artifact_sources SET ended_at = ev.at, end_event = ev.id '
      + `FROM ${CURRENT} AND coord_artifact_sources.id = ev.source_id AND coord_artifact_sources.ended_at IS NULL` }],
    // Before commit: exactly the named source, of the project, ended by this event at its time.
    post: ['EXISTS (SELECT 1 FROM coord_artifact_sources AS s JOIN coord_events AS ev ON s.end_event = ev.id '
      + `WHERE ${THIS} AND s.id = @source_id AND s.project_id = @project_id AND s.ended_at = ev.at)`,
    `(SELECT count(*) FROM coord_artifact_sources AS s, ${CURRENT} AND s.end_event = ev.id) = 1`],
  });
  return done(result, {});
}
