// Scientific subjects and immutable versions (contracts/COORD.md §4.7, §10.1; 008E.2; 008E Phase A D-E5 to D-E9). No
// route uses it yet. Internal records only: nothing here reviews, consents, decides, publishes, fetches an artifact or
// writes to Drive.
// - Artifact intent (008F.3, decided 2026-12-17): a version whose content declares external artifacts writes, in its
//   own batch, one artifact_snapshot effect per reference (coord-effects.js; migration 0010 registers both operations
//   as producers), so the version and the intent to verify its declarations commit together or not at all. The effect
//   copies the declaration; nothing here reads a locator or decides whether a file may be read. Such a version needs
//   the project's live authorized source, checked in the transaction (source_unassigned; 008F.3 final review,
//   coord-sources.js); an artifact-free version needs none. The source is a consumed condition, never a replay check.
// - createSubject: a new subject in a project, with its version 1. createVersion: the next version of a subject, naming
//   the exact version it follows (`parent`), which must still be the subject's head. A correction is a new version:
//   nothing is ever updated, deleted or merged, and history is linear (migration 0007).
// - Who may create either is the kind's domain choice (coord-domains.js `author`: the project's owner, its live
//   members, or both; decided 2026-12-15). A role confers no authorship: a reviewer or steward, of the kind or of the
//   project, who is neither the owner nor a member authors nothing, and the owner and members gain no review or
//   decision authority.
// - Content (coord-content.js, the only module that reads and hashes it): the document's text, read strictly, at most
//   16 KiB; its digest is computed by the relay from exactly that text, and the post-condition requires the stored
//   body to be that text byte for byte before commit. A request carries no digest. A domain that does not allow
//   external artifact references refuses content that declares one; a declared reference is never verified (D-E9).
// - Contributors (D-E8): the creator is always recorded as one ('creator'); the request lists the others it attributes
//   ('attributed'), at most COORD.limits.contributors, as distinct research ids in ascending order (one spelling of
//   each set), never the creator. Under the domain's `attribution` each must be, now, the project's owner or a live
//   member, active and unrestricted in the kind ('participants'), or the list must be empty ('none'). Naming one is
//   the creator's claim: it is not the named identity's authentication, approval or consent, and nobody is endorsed.
//   The set is fixed at creation; leaving the project, suspension, restriction or revocation later changes nothing.
// Exact state (§10.1). A version names its exact parent by immutable id; the guard compares it with the subject's head
// inside the transaction (state_changed when another version came first), so a request built on version A never
// becomes a successor of version B. The fingerprint holds the project, subject, parent, the relay's digest and the
// contributor list, so a reused nonce with other content or contributors is request_reused. Numbers, not times, order
// versions. A successor identical to its parent (same digest, creator and attributed contributors) is no_change
// (decided 2026-12-15); a version that only corrects its contributors is allowed.
// After a rejection (008E.4): the kind's domain chooses explicitly (coord-domains.js `after_rejection`). 'allow': an
// author may create the successor of a rejected head, as of any other head. 'deny': a parent with a 'reject' decision
// takes no successor (rejection_final), checked inside the transaction after the head check, and required again before
// commit, written independently, of the stored version's own parent, so a guard that omitted the check aborts the batch
// instead of committing the successor. Either way the rejected version and its decision stay as they are, a successor
// never erases the rejection, a parent accepted or sent back for revision takes its successor as before, and neither is
// a replay check: a committed successor is acknowledged from its event, not judged again as a new request. The policy
// governs a subject's lineage only: another subject may hold the same content.
// Each operation is one protected change (coord-op.js) in the kind's scope: the runner checks the exact schema, the
// registered kind and the caller's current credential, active and unrestricted there. The project must be of that kind
// (project_not_found otherwise). Statements: 11 for a subject (subject, version, content and contributors: four
// effects), 9 for a version (three effects); 2 more with the outbox when the content declares artifacts (13, 11).
// Replays (§10.1): the identical request after a commit is answered from its event, naming its own subject and
// version, while the runner's checks hold and the caller may still author in the project. The parent, the head and the
// contributors' eligibility were consumed by the change and are never replay checks. A replay creates nothing and moves
// no head. A refused acknowledgement does not tell whether the original request committed.
import { COORD } from './config.js';
import { CURRENT, answered, protectedChange } from './coord-op.js';
import { parseNonce } from './coord-codes.js';
import { exactly } from './coord-fields.js';
import { isId, newId } from './coord-ids.js';
import { restrictedIn } from './coord-authority.js';
import { allowed, domainFor } from './coord-domains.js';
import { validatedContent } from './coord-content.js';
import { outbox } from './coord-effects.js';
import { SOURCE_HELD, SOURCE_LIVE } from './coord-sources.js';
import { actorCheck } from './research-auth.js';

const KIND = /^[a-z][a-z0-9_]{0,31}$/;
const refusal = (error) => answered({ ok: false, outcome: 'refused', error });

// Each request's fields, all required (§10.1). There is no digest, creator, number, domain or policy field.
const FIELDS = Object.freeze({
  subject: Object.freeze(['kind', 'project_id', 'content', 'contributors', 'nonce']),
  version: Object.freeze(['kind', 'project_id', 'subject_id', 'parent', 'content', 'contributors', 'nonce']),
});

// A contributor list: a plain array of research ids, strictly ascending (so distinct), each an own enumerable data
// element. A frozen copy, or null for anything else (a hole, an accessor, an extra property, another prototype).
function ridList(x) {
  if (!Array.isArray(x) || Object.getPrototypeOf(x) !== Array.prototype || Object.getOwnPropertySymbols(x).length
    || Object.getOwnPropertyNames(x).length !== x.length + 1) return null;
  const out = [];
  for (let i = 0; i < x.length; i += 1) {
    const d = Object.getOwnPropertyDescriptor(x, String(i));
    if (!d?.enumerable || !('value' in d) || !isId('r', d.value) || (i > 0 && !(out[i - 1] < d.value))) return null;
    out.push(d.value);
  }
  return Object.freeze(out);
}

// The request's form, the kind's domain, its content and its contributors: [refusal] or [null, domain, content, list].
// Nothing is sent before this holds.
async function begun(domains, input, names, valid) {
  if (!exactly(input, names)) return [refusal('bad_request')];
  const list = ridList(input.contributors);
  if (typeof input.kind !== 'string' || !KIND.test(input.kind) || !isId('p', input.project_id)
    || typeof input.content !== 'string' || list === null || parseNonce(input.nonce) === null || !valid(input)) {
    return [refusal('bad_request')];
  }
  const domain = domainFor(domains, input.kind);
  if (!domain) return [refusal('kind_unsupported')];
  if (list.length > COORD.limits.contributors) return [refusal('contributor_limit')];
  const content = await validatedContent(input.content, domain.artifacts === 'referenced');
  if (!content.ok) return [refusal(content.error)];
  if (list.length && domain.attribution === 'none') return [refusal('contributor_ineligible')];
  return [null, domain, content, list];
}

// The project, of the scope's kind (ids are unique: at most one row). A project of another kind is not found.
const PROJECT = 'LEFT JOIN coord_projects AS p ON p.id = @project_id AND p.kind = @scope_kind';
const FOUND = { error: 'project_not_found', sql: 'p.id IS NOT NULL' };
const author = (domain) => ({ error: 'not_permitted', sql: allowed(domain, 'author'), replay: true });
// (008E.4) Unless the domain allows a successor after a rejection, the parent q has no 'reject' decision (the guard),
// and, before commit, the new version's stored parent has none (the post-condition).
const FINAL = { error: 'rejection_final',
  sql: "NOT EXISTS (SELECT 1 FROM coord_decisions AS rd WHERE rd.version_id = q.id AND rd.outcome = 'reject')" };
const FINAL_HELD = 'EXISTS (SELECT 1 FROM coord_versions AS nv WHERE nv.id = @version_id AND NOT EXISTS (SELECT 1 '
  + "FROM coord_decisions AS nd WHERE nd.version_id = nv.parent AND nd.outcome = 'reject'))";

// Each listed contributor is, now, the project's owner or a live member, active and unrestricted in the kind, and not
// the caller (who is recorded as the creator).
const ELIGIBLE = { error: 'contributor_ineligible', sql: 'NOT EXISTS (SELECT 1 FROM json_each(@contributors) AS j '
  + 'WHERE j.value IS @actor_rid '
  + "OR NOT EXISTS (SELECT 1 FROM coord_identities AS i WHERE i.rid = j.value AND i.status = 'active') "
  + `OR ${restrictedIn('j.value', '@scope_kind')} `
  + 'OR NOT (p.owner IS j.value OR EXISTS (SELECT 1 FROM coord_memberships AS m WHERE m.project_id = @project_id '
  + 'AND m.rid = j.value AND m.ended_at IS NULL)))' };

// The version's content and contributors, from this attempt's event: the content text bound under the store's one
// exemption, the creator's row, then a row for each listed identity, in one statement.
const CONTENT = { rows: 1, sql: 'INSERT INTO coord_version_content (version_id, body, create_event) '
  + `SELECT ev.version_id, @content, ev.id FROM ${CURRENT}` };
const contributors = (list) => ({ rows: list.length + 1,
  sql: 'INSERT INTO coord_version_contributors (version_id, rid, source, create_event) '
    + `SELECT ev.version_id, ev.actor, 'creator', ev.id FROM ${CURRENT} `
    + `UNION ALL SELECT ev.version_id, j.value, 'attributed', ev.id FROM json_each(@contributors) AS j, ${CURRENT}` });
// The version row, from this attempt's event; n and parent as each operation gives them.
const version = (n, parent) => ({ rows: 1, sql: 'INSERT INTO coord_versions (id, subject_id, n, parent, digest, '
  + 'contributors, artifacts, created_by, created_at, create_event) SELECT ev.version_id, ev.subject_id, '
  + `${n}, ${parent}, ev.digest, @count, @artifacts, ev.actor, ev.at, ev.id FROM ${CURRENT}` });

// Before commit, for either operation: this event's version is the caller's, of the subject, with the digest, counts
// and time of the event; its stored content is, byte for byte, the validated text whose digest the version records
// (compared with the text's pieces, ordinary bound strings: coord-content.js), written by this event; its contributors
// are exactly the caller as creator and each listed identity as attributed, nobody else; and it is the subject's head.
// SQL computes no SHA-256: that the digest is the text's is the relay's own computation (coord-content.js).
const THIS = 'ev.key = @key AND ev.attempt = @attempt';
const pieceNames = (n) => Array.from({ length: n }, (_, i) => `@piece${i}`);
const written = (n) => [
  'EXISTS (SELECT 1 FROM coord_versions AS v JOIN coord_events AS ev ON v.create_event = ev.id '
    + `WHERE ${THIS} AND v.id = @version_id AND v.subject_id = @subject_id AND v.digest = @digest `
    + 'AND v.contributors = @count AND v.artifacts = @artifacts AND v.created_by = @actor_rid '
    + 'AND v.created_at = ev.at)',
  'EXISTS (SELECT 1 FROM coord_version_content AS b JOIN coord_events AS ev ON b.create_event = ev.id '
    + `WHERE ${THIS} AND b.version_id = @version_id AND b.body = (${pieceNames(n).join(' || ')}))`,
  '(SELECT count(*) FROM coord_version_contributors WHERE version_id = @version_id) = @count',
  'EXISTS (SELECT 1 FROM coord_version_contributors WHERE version_id = @version_id AND rid = @actor_rid '
    + "AND source = 'creator')",
  'NOT EXISTS (SELECT 1 FROM json_each(@contributors) AS j WHERE NOT EXISTS (SELECT 1 FROM coord_version_contributors '
    + "AS c WHERE c.version_id = @version_id AND c.rid = j.value AND c.source = 'attributed'))",
  'NOT EXISTS (SELECT 1 FROM coord_versions WHERE subject_id = @subject_id AND n > '
    + '(SELECT n FROM coord_versions WHERE id = @version_id))',
];

// The values both operations bind for the version, and the external answer from the event.
const shared = (content, list) => ({ digest: content.digest, artifacts: content.artifacts, content: content.value,
  ...Object.fromEntries(content.pieces.map((piece, i) => [`piece${i}`, piece])),
  contributors: JSON.stringify(list), count: list.length + 1 });
// (008F.3) The outbox of a version declaring artifacts: the project's live source (source_unassigned, before the id
// checks; coord-sources.js), its snapshot effects, the guard's id check and the post-conditions that the source is
// still live and the effects are exactly those; nothing for a version declaring none, which needs no source.
const intent = (content) => {
  const box = content.artifacts ? outbox(['artifact_snapshot']) : null;
  return { values: box ? box.values : {}, source: box ? [SOURCE_LIVE] : [], checks: box ? box.checks : [],
    effects: box ? [box.effect] : [], post: box ? [SOURCE_HELD, ...box.post] : [] };
};
const done = (result) => answered(result, result.ok ? { replay: result.outcome === 'replayed',
  kind: result.event.kind, project_id: result.event.project_id, subject_id: result.event.subject_id,
  version_id: result.event.version_id, digest: result.event.digest } : {});

// Creates a subject in the project, with its version 1. domains: a registry from registry() (coord-domains.js). cred:
// from credential(). input: {kind, project_id, content, contributors, nonce}, exactly. Before any store call:
// bad_request (form; content not a string; contributors not ascending distinct research ids), kind_unsupported (no
// domain), contributor_limit, then content_too_large, content_invalid, artifact_invalid, artifacts_unsupported
// (coord-content.js), then contributor_ineligible (a domain that attributes nobody). Then the runner's refusals, then,
// in order: project_not_found; not_permitted (the author menu; also on a replay); contributor_ineligible;
// source_unassigned (the content declares artifacts and the project has no live source); id_collision. External on
// success: {ok, replay, kind, project_id, subject_id, version_id, digest}.
export async function createSubject(binding, domains, cred, input) {
  const [stop, domain, content, list] = await begun(domains, input, FIELDS.subject, () => true);
  if (stop) return stop;
  const { kind, project_id: projectId, nonce } = input;
  const box = intent(content);
  const values = { project_id: projectId, subject_id: newId('o'), version_id: newId('v'), ...shared(content, list),
    ...box.values };
  const result = await protectedChange(binding, {
    action: 'subject_create', by: actorCheck(cred, { scope: 'kind', kind }), nonce,
    params: { project_id: projectId, digest: values.digest, contributors: values.contributors },
    values, from: [PROJECT],
    event: { project_id: 'p.id', subject_id: '@subject_id', version_id: '@version_id', digest: '@digest' },
    checks: [FOUND, author(domain), ELIGIBLE, ...box.source,
      { error: 'id_collision', sql: 'NOT EXISTS (SELECT 1 FROM coord_subjects WHERE id = @subject_id) '
        + 'AND NOT EXISTS (SELECT 1 FROM coord_versions WHERE id = @version_id)' }, ...box.checks],
    effects: [
      { rows: 1, sql: 'INSERT INTO coord_subjects (id, project_id, created_by, created_at, create_event) '
        + `SELECT ev.subject_id, ev.project_id, ev.actor, ev.at, ev.id FROM ${CURRENT}` },
      version('1', 'NULL'), CONTENT, contributors(list), ...box.effects],
    // Before commit: this event's subject is the caller's, in the project, and its version is number 1 (also below).
    post: ['EXISTS (SELECT 1 FROM coord_subjects AS s JOIN coord_events AS ev ON s.create_event = ev.id '
      + `JOIN coord_versions AS v ON v.subject_id = s.id AND v.create_event = ev.id WHERE ${THIS} `
      + 'AND s.id = @subject_id AND s.project_id = @project_id AND s.created_by = @actor_rid AND s.created_at = ev.at '
      + 'AND v.id = @version_id AND v.n = 1 AND v.parent IS NULL)', ...written(content.pieces.length), ...box.post],
  });
  return done(result);
}

// Creates the next version of a subject of the project. input: {kind, project_id, subject_id, parent, content,
// contributors, nonce}, exactly; parent is the version the request builds on. Refusals before any store call as for
// createSubject. Then the runner's refusals, then, in order: project_not_found; not_permitted (the author menu; also on
// a replay); subject_not_found (unknown, or of another project); version_not_found (parent unknown, or of another
// subject); state_changed (parent is no longer the head); rejection_final (the domain denies a successor of a rejected
// version, and parent was rejected); contributor_ineligible; no_change (same digest, creator and attributed
// contributors as the parent); source_unassigned (as for createSubject); id_collision. A successor the guard failed to
// refuse under 'deny', or one declaring artifacts without a live source, aborts before commit:
// outcome_unknown, nothing written. External on success: {ok, replay, kind, project_id, subject_id, version_id, digest}.
export async function createVersion(binding, domains, cred, input) {
  const [stop, domain, content, list] = await begun(domains, input, FIELDS.version,
    (i) => isId('o', i.subject_id) && isId('v', i.parent));
  if (stop) return stop;
  const { kind, project_id: projectId, subject_id: subjectId, parent, nonce } = input;
  const box = intent(content);
  const values = { project_id: projectId, subject_id: subjectId, parent, version_id: newId('v'),
    ...shared(content, list), ...box.values };
  const result = await protectedChange(binding, {
    action: 'version_create', by: actorCheck(cred, { scope: 'kind', kind }), nonce,
    params: { project_id: projectId, subject_id: subjectId, parent, digest: values.digest,
      contributors: values.contributors },
    values,
    from: [PROJECT, 'LEFT JOIN coord_subjects AS s ON s.id = @subject_id AND s.project_id = @project_id',
      'LEFT JOIN coord_versions AS q ON q.id = @parent AND q.subject_id = @subject_id'],
    event: { project_id: 'p.id', subject_id: 's.id', version_id: '@version_id', digest: '@digest' },
    checks: [FOUND, author(domain),
      { error: 'subject_not_found', sql: 's.id IS NOT NULL' },
      { error: 'version_not_found', sql: 'q.id IS NOT NULL' },
      { error: 'state_changed', sql: 'NOT EXISTS (SELECT 1 FROM coord_versions WHERE subject_id = @subject_id '
        + 'AND n > q.n)' },
      ...(domain.after_rejection === 'allow' ? [] : [FINAL]), ELIGIBLE,
      { error: 'no_change', sql: 'NOT (q.digest = @digest AND q.created_by = @actor_rid AND q.contributors = @count '
        + 'AND NOT EXISTS (SELECT 1 FROM json_each(@contributors) AS j WHERE NOT EXISTS (SELECT 1 '
        + 'FROM coord_version_contributors AS c WHERE c.version_id = q.id AND c.rid = j.value '
        + "AND c.source = 'attributed')))" }, ...box.source,
      { error: 'id_collision', sql: 'NOT EXISTS (SELECT 1 FROM coord_versions WHERE id = @version_id)' },
      ...box.checks],
    effects: [version('(SELECT n + 1 FROM coord_versions WHERE id = @parent)', '@parent'), CONTENT, contributors(list),
      ...box.effects],
    // Before commit: this event's version follows the parent directly (also as above), and under 'deny' its parent was
    // not rejected.
    post: ['EXISTS (SELECT 1 FROM coord_versions AS v JOIN coord_versions AS q ON q.id = v.parent '
      + 'WHERE v.id = @version_id AND v.parent = @parent AND q.subject_id = @subject_id AND v.n = q.n + 1)',
    ...written(content.pieces.length), ...(domain.after_rejection === 'allow' ? [] : [FINAL_HELD]), ...box.post],
  });
  return done(result);
}
