-- 0010: artifact verification, protected snapshots and scientific evidence binding (contracts/COORD.md §4.12; 008F
-- Phase A F7 to F9; 008F.3 and its decisions of 2026-12-17). 0001 to 0009 are unchanged. It registers no kind, and
-- nothing here is reachable from a route.
--
-- Source scopes (d_, coord_artifact_sources). A valid locator is not authorization to read its target. Each project
-- has at most one live authorized artifact source: one Drive folder (`drive:folder/<id>`), assigned and ended only by
-- an identity acting under an effective steward grant covering the project (decided 2026-12-17). A folder is live for
-- at most one project at a time. An executor reads a source file only when its single parent is exactly that folder,
-- and a verification records the source it was checked against, which must still be the project's live source when the
-- verification is recorded. The database cannot see Drive: the parent check is the executor's attestation.
--
-- Producers. subject_create and version_create write one artifact_snapshot effect per declared reference, in the same
-- batch (decided 2026-12-17); artifact_verify writes one for each reference that has neither a current verification nor
-- a live snapshot effect, the one path to retry or replace a verification without changing the declaration. A reference
-- has at most one live (pending, claimed, unknown or blocked) snapshot effect, and none while it has a current
-- verification. A snapshot effect is written only while its project has a live source (final review, 2026-12-17). New
-- versions declare at most 25 references, each with a `drive:file/<id>` locator.
--
-- Verifications (h_, coord_artifact_verifications). One row says that an executor of the kind, in its current open
-- attempt of the exact snapshot effect, read the declared file from the authorized source at a recorded revision,
-- hashed exactly the declared digest and size, wrote those bytes as a separate snapshot and read the snapshot back with
-- the same digest and size. It is written by the report that closes the attempt as succeeded, in the same batch, and a
-- snapshot effect becomes done only with it. Only a verified outcome makes a row: failures stay attempt failure codes.
-- Its evidence never changes. It stays current until an executor's observation records the snapshot's loss of
-- integrity (invalidated_at, invalidate_event, invalidation: set once, never cleared); a new verification of the same
-- reference is a new row, after a new effect. At most one current verification per reference. A source changing after a
-- verification does not touch it: from then on the snapshot is the material.
--
-- Evidence. A review record with a verdict of a version that declares artifacts binds, in rows its own event writes
-- before the record (coord_review_artifacts), exactly the current verification of each declared reference; so does an
-- acceptance (coord_decision_artifacts), and every review it counts must be bound to that same set. A record binding a
-- verification later invalidated stays as it was: it is history, and it no longer qualifies.
--
-- Integrity rules for application SQL, not an authorization boundary: whoever can write the database can drop them. As
-- in 0002 to 0009, each insert rule refuses a taken key before conflict resolution runs, because the REPLACE resolution
-- deletes a row without firing its DELETE trigger (recursive_triggers off). They cannot require that an event has all
-- its effects; the runner's post-conditions do that for the changes it runs. Three earlier rules are replaced (DROP
-- TRIGGER, then CREATE TRIGGER with the same name): 0008's coord_events_science_shape and coord_events_project_shape,
-- each keeping every condition it had for the actions it already covered, and 0008's coord_decisions_artifacts, whose
-- blanket refusal of artifact-bearing acceptance becomes the exact verified-evidence requirement (F9).

-- a. Precondition, before anything changes: the store is exactly at version 9.
INSERT INTO coord_assert (ok) SELECT count(*) = 9 AND max(version) = 9 FROM coord_schema;

-- b. The actions of 008F.3 (COORD §10).
INSERT INTO coord_actions (action) VALUES ('artifact_source_assign'), ('artifact_source_end'), ('artifact_verify');

-- c. Event fields: the source scope an event assigns or ends; the verification an event records or invalidates.
ALTER TABLE coord_events ADD COLUMN source_id TEXT CHECK (source_id IS NULL OR (length(source_id) = 34
  AND substr(source_id, 1, 2) = 'd_' AND substr(source_id, 3) NOT GLOB '*[^0-9a-f]*'));
ALTER TABLE coord_events ADD COLUMN verification_id TEXT CHECK (verification_id IS NULL
  OR (length(verification_id) = 34 AND substr(verification_id, 1, 2) = 'h_'
    AND substr(verification_id, 3) NOT GLOB '*[^0-9a-f]*'));

-- One event assigns and one ends each source; one report records and one observation invalidates each verification.
CREATE UNIQUE INDEX coord_events_source ON coord_events (source_id) WHERE action = 'artifact_source_assign';
CREATE UNIQUE INDEX coord_events_source_end ON coord_events (source_id) WHERE action = 'artifact_source_end';
CREATE UNIQUE INDEX coord_events_verification ON coord_events (verification_id) WHERE action = 'effect_report';
CREATE UNIQUE INDEX coord_events_verification_end ON coord_events (verification_id) WHERE action = 'effect_observe';

CREATE TRIGGER coord_events_artifact_fresh BEFORE INSERT ON coord_events
WHEN EXISTS (SELECT 1 FROM coord_events
  WHERE (action = 'artifact_source_assign' AND NEW.action = 'artifact_source_assign' AND source_id = NEW.source_id)
    OR (action = 'artifact_source_end' AND NEW.action = 'artifact_source_end' AND source_id = NEW.source_id)
    OR (action = 'effect_report' AND NEW.action = 'effect_report' AND verification_id = NEW.verification_id)
    OR (action = 'effect_observe' AND NEW.action = 'effect_observe' AND verification_id = NEW.verification_id))
BEGIN
  SELECT RAISE(ABORT, 'coord_events: a source or verification event already recorded');
END;

-- source_id belongs to the two source actions, which always name one; verification_id to an executor's report (a
-- verified snapshot) and to its observation of an invalidation, which names no attempt.
CREATE TRIGGER coord_events_artifact_shape BEFORE INSERT ON coord_events
WHEN NOT ((NEW.source_id IS NOT NULL) = (NEW.action IN ('artifact_source_assign', 'artifact_source_end'))
  AND (NEW.verification_id IS NULL OR NEW.action = 'effect_report'
    OR (NEW.action = 'effect_observe' AND NEW.attempt_id IS NULL)))
BEGIN
  SELECT RAISE(ABORT, 'coord_events: a source or verification field outside its action''s shape');
END;

-- The shape of each scientific event, replacing 0008's rule; for every action it covered every condition is as before.
-- artifact_verify names the version (no digest, record or identity subject), by a research identity in a kind; it acts
-- either as an author (no grant, no role) or under a steward grant it records.
DROP TRIGGER coord_events_science_shape;

CREATE TRIGGER coord_events_science_shape BEFORE INSERT ON coord_events
WHEN NOT ((NEW.subject_id IS NOT NULL) = (NEW.action IN ('subject_create', 'version_create'))
  AND (NEW.version_id IS NOT NULL) = (NEW.action IN ('subject_create', 'version_create', 'review', 'review_supersede',
    'review_withdraw', 'consent_grant', 'consent_withdraw', 'decide', 'artifact_verify'))
  AND (NEW.digest IS NOT NULL) = (NEW.action IN ('subject_create', 'version_create', 'review', 'review_supersede',
    'consent_grant'))
  AND (NEW.review_id IS NOT NULL) = (NEW.action IN ('review', 'review_supersede', 'review_withdraw'))
  AND (NEW.consent_id IS NOT NULL) = (NEW.action IN ('consent_grant', 'consent_withdraw'))
  AND (NEW.decision_id IS NOT NULL) = (NEW.action = 'decide')
  AND CASE WHEN NEW.action IN ('subject_create', 'version_create')
    THEN NEW.actor GLOB 'r_*' AND NEW.kind IS NOT NULL AND NEW.subject IS NULL AND NEW.role IS NULL
      AND NEW.code_id IS NULL AND NEW.grant_id IS NULL AND NEW.commitment IS NULL
    WHEN NEW.action IN ('review', 'review_supersede', 'review_withdraw', 'consent_grant', 'consent_withdraw', 'decide')
    THEN NEW.actor GLOB 'r_*' AND NEW.kind IS NOT NULL AND NEW.subject IS NULL AND NEW.code_id IS NULL
      AND NEW.commitment IS NULL
      AND (NEW.grant_id IS NOT NULL) = (NEW.action IN ('review', 'review_supersede', 'decide'))
      AND CASE WHEN NEW.action = 'decide' THEN NEW.role IS 'steward'
        WHEN NEW.action IN ('review', 'review_supersede')
          THEN NEW.role IS NOT NULL AND NEW.role IN ('reviewer', 'steward')
        ELSE NEW.role IS NULL END
    WHEN NEW.action = 'artifact_verify'
    THEN NEW.actor GLOB 'r_*' AND NEW.kind IS NOT NULL AND NEW.subject IS NULL AND NEW.code_id IS NULL
      AND NEW.commitment IS NULL AND (NEW.grant_id IS NULL) = (NEW.role IS NULL)
      AND (NEW.role IS NULL OR NEW.role IS 'steward')
    ELSE 1 END)
BEGIN
  SELECT RAISE(ABORT, 'coord_events: a scientific field or actor outside its action''s shape');
END;

-- The project shape, replacing 0008's rule. project_id belongs to the project actions, now including the three 008F.3
-- actions: artifact_verify's other fields the rule above decides; a source action is by a research identity in a
-- kind, under a steward grant, with no identity subject, code or commitment. For every earlier action every condition
-- is as before.
DROP TRIGGER coord_events_project_shape;

CREATE TRIGGER coord_events_project_shape BEFORE INSERT ON coord_events
WHEN NOT ((NEW.project_id IS NOT NULL) = (NEW.action IN ('project_create', 'member_offer', 'offer_cancel',
    'member_join', 'member_leave', 'member_remove', 'project_code_issue', 'project_code_cancel', 'project_role_grant',
    'project_role_revoke', 'project_role_renounce', 'subject_create', 'version_create', 'review', 'review_supersede',
    'review_withdraw', 'consent_grant', 'consent_withdraw', 'decide', 'artifact_verify', 'artifact_source_assign',
    'artifact_source_end'))
  AND (NEW.offer_id IS NOT NULL) = (NEW.action IN ('member_offer', 'offer_cancel', 'member_join'))
  AND (NEW.membership_id IS NOT NULL) = (NEW.action IN ('member_join', 'member_leave', 'member_remove'))
  AND CASE WHEN NEW.project_id IS NULL THEN 1
    WHEN NEW.action IN ('project_create', 'member_offer', 'offer_cancel', 'member_join', 'member_leave',
      'member_remove')
    THEN NEW.actor GLOB 'r_*' AND NEW.kind IS NOT NULL AND NEW.role IS NULL AND NEW.code_id IS NULL
      AND NEW.commitment IS NULL AND (NEW.grant_id IS NULL OR NEW.action = 'member_offer')
      AND CASE NEW.action
        WHEN 'project_create' THEN NEW.subject IS NULL OR NEW.subject IS NEW.actor
        WHEN 'member_offer' THEN NEW.subject IS NOT NULL AND NEW.subject IS NOT NEW.actor
        WHEN 'offer_cancel' THEN NEW.subject IS NOT NULL
        WHEN 'member_remove' THEN NEW.subject IS NOT NULL AND NEW.subject IS NOT NEW.actor
        ELSE NEW.subject IS NEW.actor END
    WHEN NEW.action IN ('subject_create', 'version_create', 'review', 'review_supersede', 'review_withdraw',
      'consent_grant', 'consent_withdraw', 'decide', 'artifact_verify') THEN 1
    WHEN NEW.action IN ('artifact_source_assign', 'artifact_source_end')
    THEN NEW.actor GLOB 'r_*' AND NEW.kind IS NOT NULL AND NEW.subject IS NULL AND NEW.code_id IS NULL
      AND NEW.commitment IS NULL AND NEW.grant_id IS NOT NULL AND NEW.role IS 'steward'
    ELSE NEW.actor GLOB 'r_*' AND NEW.kind IS NOT NULL AND NEW.commitment IS NULL
      AND CASE NEW.action
        WHEN 'project_code_issue' THEN NEW.subject IS NOT NULL AND NEW.subject IS NOT NEW.actor
          AND NEW.role IS NOT NULL AND NEW.code_id IS NOT NULL AND NEW.grant_id IS NOT NULL
        WHEN 'project_code_cancel' THEN NEW.subject IS NULL AND NEW.role IS NULL AND NEW.code_id IS NOT NULL
          AND NEW.grant_id IS NULL
        WHEN 'project_role_grant' THEN NEW.subject IS NEW.actor AND NEW.role IS NOT NULL AND NEW.code_id IS NOT NULL
          AND NEW.grant_id IS NOT NULL
        WHEN 'project_role_revoke' THEN NEW.subject IS NOT NULL AND NEW.subject IS NOT NEW.actor
          AND NEW.role IS NOT NULL AND NEW.code_id IS NULL AND NEW.grant_id IS NOT NULL
        ELSE NEW.subject IS NEW.actor AND NEW.role IS NOT NULL AND NEW.code_id IS NULL AND NEW.grant_id IS NOT NULL END
    END)
BEGIN
  SELECT RAISE(ABORT, 'coord_events: a project field or actor outside its action''s shape');
END;

-- d. Declarations of new versions (the relay refuses both first: artifact_limit, locator_unsupported). Existing
-- versions keep their content; one with another locator class or more references gets no snapshot effect (0009's
-- locator rule, the outbox's 25 ids), so no verification, review verdict or acceptance.
CREATE TRIGGER coord_versions_artifact_cap BEFORE INSERT ON coord_versions
WHEN NEW.artifacts > 25
BEGIN
  SELECT RAISE(ABORT, 'coord_versions: at most 25 artifact references');
END;

CREATE TRIGGER coord_version_content_locators BEFORE INSERT ON coord_version_content
WHEN EXISTS (SELECT 1 FROM json_each(NEW.body, '$.artifacts') AS a
  WHERE json_type(a.value, '$.locator') IS NOT 'text'
    OR NOT (substr(json_extract(a.value, '$.locator'), 1, 11) = 'drive:file/'
    AND length(json_extract(a.value, '$.locator')) BETWEEN 31 AND 91
    AND substr(json_extract(a.value, '$.locator'), 12) NOT GLOB '*[^-A-Za-z0-9_]*'))
BEGIN
  SELECT RAISE(ABORT, 'coord_version_content: an artifact locator is drive:file/<id>');
END;

-- e. Source scopes. folder: drive:folder/ and a Drive folder id of 20 to 80 of [A-Za-z0-9_-]. grant_id: the exact
-- steward grant the assigning identity acted under.
CREATE TABLE coord_artifact_sources (
  id TEXT NOT NULL PRIMARY KEY
    CHECK (length(id) = 34 AND substr(id, 1, 2) = 'd_' AND substr(id, 3) NOT GLOB '*[^0-9a-f]*'),
  kind TEXT NOT NULL REFERENCES coord_kind_init (kind),
  project_id TEXT NOT NULL REFERENCES coord_projects (id),
  folder TEXT NOT NULL CHECK (substr(folder, 1, 13) = 'drive:folder/' AND length(folder) BETWEEN 33 AND 93
    AND substr(folder, 14) NOT GLOB '*[^-A-Za-z0-9_]*'),
  assigned_by TEXT NOT NULL REFERENCES coord_identities (rid),
  grant_id TEXT NOT NULL
    CHECK (length(grant_id) = 34 AND substr(grant_id, 1, 2) = 'g_' AND substr(grant_id, 3) NOT GLOB '*[^0-9a-f]*'),
  assigned_at INTEGER NOT NULL CHECK (assigned_at >= 0),
  assign_event TEXT NOT NULL UNIQUE REFERENCES coord_events (id),
  ended_at INTEGER,
  end_event TEXT UNIQUE REFERENCES coord_events (id),
  CHECK ((ended_at IS NULL) = (end_event IS NULL)),
  CHECK (ended_at IS NULL OR ended_at >= assigned_at)
) STRICT;

CREATE UNIQUE INDEX coord_artifact_sources_live ON coord_artifact_sources (project_id) WHERE ended_at IS NULL;
CREATE UNIQUE INDEX coord_artifact_sources_folder ON coord_artifact_sources (folder) WHERE ended_at IS NULL;

CREATE TRIGGER coord_artifact_sources_insert_fresh BEFORE INSERT ON coord_artifact_sources
WHEN EXISTS (SELECT 1 FROM coord_artifact_sources WHERE id = NEW.id OR assign_event = NEW.assign_event
  OR (ended_at IS NULL AND (project_id = NEW.project_id OR folder = NEW.folder)))
BEGIN
  SELECT RAISE(ABORT, 'coord_artifact_sources: id or event taken, or the project or folder has a live source');
END;

-- A new source is live and matches its event: the event names it, its project, the project's kind, the assigning
-- identity as actor, the steward grant and the time; and that grant is the actor's, effective now, covering the
-- project.
CREATE TRIGGER coord_artifact_sources_insert_matches BEFORE INSERT ON coord_artifact_sources
WHEN NEW.ended_at IS NOT NULL OR NEW.end_event IS NOT NULL OR NOT EXISTS (SELECT 1 FROM coord_events AS e
  JOIN coord_projects AS p ON p.id = NEW.project_id
  JOIN coord_project_authority AS a ON a.grant_id = NEW.grant_id AND a.rid = NEW.assigned_by
    AND a.project_id = NEW.project_id AND a.role = 'steward'
  WHERE e.id = NEW.assign_event AND e.action = 'artifact_source_assign' AND e.source_id IS NEW.id
    AND e.project_id IS NEW.project_id AND e.kind IS NEW.kind AND p.kind = NEW.kind AND e.actor IS NEW.assigned_by
    AND e.grant_id IS NEW.grant_id AND e.role IS 'steward' AND e.at IS NEW.assigned_at)
BEGIN
  SELECT RAISE(ABORT, 'coord_artifact_sources: a new source is live and assigned by a steward of its project');
END;

CREATE TRIGGER coord_artifact_sources_fixed BEFORE UPDATE ON coord_artifact_sources
WHEN NEW.id IS NOT OLD.id OR NEW.kind IS NOT OLD.kind OR NEW.project_id IS NOT OLD.project_id
  OR NEW.folder IS NOT OLD.folder OR NEW.assigned_by IS NOT OLD.assigned_by OR NEW.grant_id IS NOT OLD.grant_id
  OR NEW.assigned_at IS NOT OLD.assigned_at OR NEW.assign_event IS NOT OLD.assign_event
BEGIN
  SELECT RAISE(ABORT, 'coord_artifact_sources: only the end fields change');
END;

CREATE TRIGGER coord_artifact_sources_end_once BEFORE UPDATE ON coord_artifact_sources
WHEN OLD.ended_at IS NOT NULL OR NEW.ended_at IS NULL
BEGIN
  SELECT RAISE(ABORT, 'coord_artifact_sources: an update ends a live source, once');
END;

-- Ended by an event naming this exact source, its project and kind, at the event's time, by an identity acting under
-- an effective steward grant covering the project (not necessarily the one that assigned it).
CREATE TRIGGER coord_artifact_sources_end_matches BEFORE UPDATE ON coord_artifact_sources
WHEN NOT EXISTS (SELECT 1 FROM coord_events AS e
  JOIN coord_project_authority AS a ON a.grant_id = e.grant_id AND a.rid = e.actor AND a.project_id = OLD.project_id
    AND a.role = 'steward'
  WHERE e.id = NEW.end_event AND e.action = 'artifact_source_end' AND e.source_id IS OLD.id
    AND e.project_id IS OLD.project_id AND e.kind IS OLD.kind AND e.role IS 'steward' AND e.at IS NEW.ended_at)
BEGIN
  SELECT RAISE(ABORT, 'coord_artifact_sources: an end matches its event and a steward of the project');
END;

CREATE TRIGGER coord_artifact_sources_no_delete BEFORE DELETE ON coord_artifact_sources
BEGIN
  SELECT RAISE(ABORT, 'coord_artifact_sources: never deleted');
END;

-- f. Verifications. Every evidence field is fixed at insertion; the snapshot is a separate Drive file; observed (the
-- executor's hash and count of the bytes it read) and snapshot (the provider's digest and size of the stored copy)
-- equal the declaration. Revisions: 1 to 128 of [A-Za-z0-9._-]. invalidation: what an executor found about the
-- snapshot.
CREATE TABLE coord_artifact_verifications (
  id TEXT NOT NULL PRIMARY KEY
    CHECK (length(id) = 34 AND substr(id, 1, 2) = 'h_' AND substr(id, 3) NOT GLOB '*[^0-9a-f]*'),
  kind TEXT NOT NULL REFERENCES coord_kind_init (kind),
  project_id TEXT NOT NULL REFERENCES coord_projects (id),
  subject_id TEXT NOT NULL REFERENCES coord_subjects (id),
  version_id TEXT NOT NULL REFERENCES coord_versions (id),
  artifact TEXT NOT NULL CHECK (length(artifact) BETWEEN 1 AND 64 AND artifact GLOB '[a-z0-9]*'
    AND artifact NOT GLOB '*[^-a-z0-9._]*'),
  expected_sha256 TEXT NOT NULL CHECK (length(expected_sha256) = 64 AND expected_sha256 NOT GLOB '*[^0-9a-f]*'),
  expected_bytes INTEGER NOT NULL CHECK (expected_bytes >= 0),
  effect_id TEXT NOT NULL REFERENCES coord_effects (id),
  attempt_id TEXT NOT NULL UNIQUE REFERENCES coord_effect_attempts (id),
  executor TEXT NOT NULL REFERENCES coord_executors (id),
  source_id TEXT NOT NULL REFERENCES coord_artifact_sources (id),
  source_revision TEXT NOT NULL CHECK (length(source_revision) BETWEEN 1 AND 128
    AND source_revision NOT GLOB '*[^-A-Za-z0-9._]*'),
  observed_sha256 TEXT NOT NULL,
  observed_bytes INTEGER NOT NULL,
  snapshot_ref TEXT NOT NULL UNIQUE CHECK (substr(snapshot_ref, 1, 11) = 'drive:file/'
    AND length(snapshot_ref) BETWEEN 31 AND 91 AND substr(snapshot_ref, 12) NOT GLOB '*[^-A-Za-z0-9_]*'),
  snapshot_revision TEXT NOT NULL CHECK (length(snapshot_revision) BETWEEN 1 AND 128
    AND snapshot_revision NOT GLOB '*[^-A-Za-z0-9._]*'),
  snapshot_sha256 TEXT NOT NULL,
  snapshot_bytes INTEGER NOT NULL,
  verified_at INTEGER NOT NULL CHECK (verified_at >= 0),
  verify_event TEXT NOT NULL UNIQUE REFERENCES coord_events (id),
  invalidated_at INTEGER,
  invalidate_event TEXT UNIQUE REFERENCES coord_events (id),
  invalidation TEXT CHECK (invalidation IS NULL OR invalidation IN ('snapshot_missing', 'snapshot_changed',
    'revision_moved', 'protection_lost', 'integrity_unverifiable')),
  CHECK (observed_sha256 = expected_sha256 AND observed_bytes = expected_bytes AND snapshot_sha256 = expected_sha256
    AND snapshot_bytes = expected_bytes),
  CHECK ((invalidated_at IS NULL) = (invalidate_event IS NULL) AND (invalidate_event IS NULL) = (invalidation IS NULL)),
  CHECK (invalidated_at IS NULL OR invalidated_at >= verified_at)
) STRICT;

CREATE UNIQUE INDEX coord_artifact_verifications_current ON coord_artifact_verifications (version_id, artifact)
  WHERE invalidated_at IS NULL;
CREATE INDEX coord_artifact_verifications_effect ON coord_artifact_verifications (effect_id);

CREATE TRIGGER coord_artifact_verifications_insert_fresh BEFORE INSERT ON coord_artifact_verifications
WHEN EXISTS (SELECT 1 FROM coord_artifact_verifications WHERE id = NEW.id OR attempt_id = NEW.attempt_id
  OR verify_event = NEW.verify_event OR snapshot_ref = NEW.snapshot_ref
  OR (version_id = NEW.version_id AND artifact = NEW.artifact AND invalidated_at IS NULL))
BEGIN
  SELECT RAISE(ABORT, 'coord_artifact_verifications: id, attempt, event or snapshot taken, or already verified');
END;

-- A new verification is current and matches its report: the event is the report of this exact attempt, by the
-- attempt's executor, naming this verification, at its time, in its kind; the attempt is the snapshot effect's current
-- open attempt; the effect is claimed and names exactly this reference of this version, its project, subject and
-- expected digest and size; the snapshot is not the source file.
CREATE TRIGGER coord_artifact_verifications_insert_matches BEFORE INSERT ON coord_artifact_verifications
WHEN NEW.invalidated_at IS NOT NULL OR NEW.invalidate_event IS NOT NULL OR NEW.invalidation IS NOT NULL
  OR NOT EXISTS (SELECT 1 FROM coord_events AS e
    JOIN coord_effects AS f ON f.id = NEW.effect_id
    JOIN coord_effect_attempts AS a ON a.id = NEW.attempt_id
    WHERE e.id = NEW.verify_event AND e.action = 'effect_report' AND e.verification_id IS NEW.id
      AND e.effect_id IS NEW.effect_id AND e.attempt_id IS NEW.attempt_id AND e.actor IS NEW.executor
      AND e.kind IS NEW.kind AND e.at IS NEW.verified_at
      AND f.type = 'artifact_snapshot' AND f.state = 'claimed' AND f.attempt IS NEW.attempt_id AND f.kind = NEW.kind
      AND f.project_id IS NEW.project_id AND f.subject_id IS NEW.subject_id AND f.version_id IS NEW.version_id
      AND f.artifact IS NEW.artifact AND f.expected_sha256 IS NEW.expected_sha256
      AND f.expected_bytes IS NEW.expected_bytes AND f.locator IS NOT NEW.snapshot_ref
      AND a.effect_id = NEW.effect_id AND a.executor = NEW.executor AND a.outcome IS NULL)
BEGIN
  SELECT RAISE(ABORT, 'coord_artifact_verifications: a verification matches the report of its open snapshot attempt');
END;

-- It names the project's live source, of its kind.
CREATE TRIGGER coord_artifact_verifications_source BEFORE INSERT ON coord_artifact_verifications
WHEN NOT EXISTS (SELECT 1 FROM coord_artifact_sources AS s WHERE s.id = NEW.source_id
  AND s.project_id = NEW.project_id AND s.kind = NEW.kind AND s.ended_at IS NULL)
BEGIN
  SELECT RAISE(ABORT, 'coord_artifact_verifications: read from the project''s live source');
END;

CREATE TRIGGER coord_artifact_verifications_fixed BEFORE UPDATE ON coord_artifact_verifications
WHEN NEW.id IS NOT OLD.id OR NEW.kind IS NOT OLD.kind OR NEW.project_id IS NOT OLD.project_id
  OR NEW.subject_id IS NOT OLD.subject_id OR NEW.version_id IS NOT OLD.version_id OR NEW.artifact IS NOT OLD.artifact
  OR NEW.expected_sha256 IS NOT OLD.expected_sha256 OR NEW.expected_bytes IS NOT OLD.expected_bytes
  OR NEW.effect_id IS NOT OLD.effect_id OR NEW.attempt_id IS NOT OLD.attempt_id OR NEW.executor IS NOT OLD.executor
  OR NEW.source_id IS NOT OLD.source_id OR NEW.source_revision IS NOT OLD.source_revision
  OR NEW.observed_sha256 IS NOT OLD.observed_sha256 OR NEW.observed_bytes IS NOT OLD.observed_bytes
  OR NEW.snapshot_ref IS NOT OLD.snapshot_ref OR NEW.snapshot_revision IS NOT OLD.snapshot_revision
  OR NEW.snapshot_sha256 IS NOT OLD.snapshot_sha256 OR NEW.snapshot_bytes IS NOT OLD.snapshot_bytes
  OR NEW.verified_at IS NOT OLD.verified_at OR NEW.verify_event IS NOT OLD.verify_event
BEGIN
  SELECT RAISE(ABORT, 'coord_artifact_verifications: only the invalidation fields change');
END;

CREATE TRIGGER coord_artifact_verifications_invalidate_once BEFORE UPDATE ON coord_artifact_verifications
WHEN OLD.invalidated_at IS NOT NULL OR NEW.invalidated_at IS NULL
BEGIN
  SELECT RAISE(ABORT, 'coord_artifact_verifications: an update invalidates a current verification, once');
END;

-- Invalidated by an observation naming this exact verification and its effect (no attempt), at its time, by a live
-- executor of the kind scoped to artifact_snapshot (0009's event shape: live, unexpired, of the event's kind).
CREATE TRIGGER coord_artifact_verifications_invalidate_matches BEFORE UPDATE ON coord_artifact_verifications
WHEN NOT EXISTS (SELECT 1 FROM coord_events AS e
  JOIN coord_executor_types AS t ON t.executor = e.actor AND t.type = 'artifact_snapshot'
  WHERE e.id = NEW.invalidate_event AND e.action = 'effect_observe' AND e.verification_id IS OLD.id
    AND e.effect_id IS OLD.effect_id AND e.attempt_id IS NULL AND e.kind IS OLD.kind AND e.at IS NEW.invalidated_at)
BEGIN
  SELECT RAISE(ABORT, 'coord_artifact_verifications: an invalidation matches an executor''s observation of it');
END;

CREATE TRIGGER coord_artifact_verifications_no_delete BEFORE DELETE ON coord_artifact_verifications
BEGIN
  SELECT RAISE(ABORT, 'coord_artifact_verifications: never deleted');
END;

-- g. Snapshot effects (0009's coord_effects; per-type uniqueness of 0009 §4.3, refinement 1). The producers, and at
-- most one live snapshot effect per reference, none while the reference has a current verification.
INSERT INTO coord_effect_producers (type, action) VALUES ('artifact_snapshot', 'subject_create'),
  ('artifact_snapshot', 'version_create'), ('artifact_snapshot', 'artifact_verify');

CREATE UNIQUE INDEX coord_effects_snapshot_live ON coord_effects (version_id, artifact)
  WHERE type = 'artifact_snapshot' AND state IN ('pending', 'claimed', 'unknown', 'blocked');

CREATE TRIGGER coord_effects_snapshot_fresh BEFORE INSERT ON coord_effects
WHEN NEW.type = 'artifact_snapshot' AND (EXISTS (SELECT 1 FROM coord_effects WHERE type = 'artifact_snapshot'
    AND version_id = NEW.version_id AND artifact = NEW.artifact
    AND state IN ('pending', 'claimed', 'unknown', 'blocked'))
  OR EXISTS (SELECT 1 FROM coord_artifact_verifications WHERE version_id = NEW.version_id AND artifact = NEW.artifact
    AND invalidated_at IS NULL))
BEGIN
  SELECT RAISE(ABORT, 'coord_effects: one live snapshot per reference, and none while it is verified');
END;

-- A snapshot effect is written only while its project has a live authorized source of its kind (008F.3 final review,
-- 2026-12-17): an artifact-bearing version and a verification request need one (the relay refuses first). Ending a
-- source changes no effect, verification, review or decision; a project or an artifact-free version needs none.
CREATE TRIGGER coord_effects_snapshot_source BEFORE INSERT ON coord_effects
WHEN NEW.type = 'artifact_snapshot' AND NOT EXISTS (SELECT 1 FROM coord_artifact_sources
  WHERE project_id = NEW.project_id AND kind = NEW.kind AND ended_at IS NULL)
BEGIN
  SELECT RAISE(ABORT, 'coord_effects: a snapshot only while its project has a live source');
END;

-- A snapshot effect is done only through its verification, recorded by the same event; its attempt closes succeeded
-- only with that verification, of that attempt.
CREATE TRIGGER coord_effects_snapshot_done BEFORE UPDATE ON coord_effects
WHEN OLD.type = 'artifact_snapshot' AND NEW.state = 'done' AND OLD.state IS NOT 'done'
  AND NOT EXISTS (SELECT 1 FROM coord_artifact_verifications WHERE effect_id = OLD.id AND verify_event = NEW.last_event)
BEGIN
  SELECT RAISE(ABORT, 'coord_effects: a snapshot is done only with its verification');
END;

CREATE TRIGGER coord_effect_attempts_snapshot_evidence BEFORE UPDATE ON coord_effect_attempts
WHEN NEW.outcome IS 'succeeded'
  AND EXISTS (SELECT 1 FROM coord_effects WHERE id = OLD.effect_id AND type = 'artifact_snapshot')
  AND NOT EXISTS (SELECT 1 FROM coord_artifact_verifications WHERE attempt_id = OLD.id
    AND verify_event = NEW.close_event)
BEGIN
  SELECT RAISE(ABORT, 'coord_effect_attempts: a snapshot attempt succeeds only with its verification');
END;

-- h. Review evidence: the verifications a review record with a verdict binds, written by its own review or
-- supersession event before the record, which seals them; each current and of the event's version.
CREATE TABLE coord_review_artifacts (
  review_event TEXT NOT NULL REFERENCES coord_events (id),
  verification_id TEXT NOT NULL REFERENCES coord_artifact_verifications (id),
  PRIMARY KEY (review_event, verification_id)
) STRICT;

CREATE TRIGGER coord_review_artifacts_insert_fresh BEFORE INSERT ON coord_review_artifacts
WHEN EXISTS (SELECT 1 FROM coord_review_artifacts WHERE review_event = NEW.review_event
  AND verification_id = NEW.verification_id)
BEGIN
  SELECT RAISE(ABORT, 'coord_review_artifacts: already bound by the review');
END;

CREATE TRIGGER coord_review_artifacts_sealed BEFORE INSERT ON coord_review_artifacts
WHEN NOT EXISTS (SELECT 1 FROM coord_events WHERE id = NEW.review_event AND action IN ('review', 'review_supersede'))
  OR EXISTS (SELECT 1 FROM coord_reviews WHERE create_event = NEW.review_event)
BEGIN
  SELECT RAISE(ABORT, 'coord_review_artifacts: written by a review event before its record');
END;

CREATE TRIGGER coord_review_artifacts_current BEFORE INSERT ON coord_review_artifacts
WHEN NOT EXISTS (SELECT 1 FROM coord_events AS e JOIN coord_artifact_verifications AS h ON h.id = NEW.verification_id
  WHERE e.id = NEW.review_event AND h.version_id = e.version_id AND h.invalidated_at IS NULL)
BEGIN
  SELECT RAISE(ABORT, 'coord_review_artifacts: a current verification of the reviewed version');
END;

CREATE TRIGGER coord_review_artifacts_fixed BEFORE UPDATE ON coord_review_artifacts
BEGIN
  SELECT RAISE(ABORT, 'coord_review_artifacts: never changed');
END;

CREATE TRIGGER coord_review_artifacts_no_delete BEFORE DELETE ON coord_review_artifacts
BEGIN
  SELECT RAISE(ABORT, 'coord_review_artifacts: never deleted');
END;

-- A new review record binds exactly what its version needs (F8, a new rule; no 0008 rule is replaced): a review or
-- supersession, one current verification of each declared reference, nothing else; a withdrawal, nothing.
CREATE TRIGGER coord_reviews_artifacts BEFORE INSERT ON coord_reviews
WHEN (SELECT count(*) FROM coord_review_artifacts WHERE review_event = NEW.create_event)
    IS NOT (CASE WHEN NEW.verdict IS NULL THEN 0
      ELSE (SELECT artifacts FROM coord_versions WHERE id = NEW.version_id) END)
  OR (SELECT count(DISTINCT h.artifact) FROM coord_review_artifacts AS ra
      JOIN coord_artifact_verifications AS h ON h.id = ra.verification_id
      WHERE ra.review_event = NEW.create_event AND h.version_id = NEW.version_id AND h.invalidated_at IS NULL)
    IS NOT (SELECT count(*) FROM coord_review_artifacts WHERE review_event = NEW.create_event)
BEGIN
  SELECT RAISE(ABORT, 'coord_reviews: a review binds the current verification of every declared artifact');
END;

-- i. Decision evidence: the verifications an acceptance counts, written by its decision event before the decision
-- row, which seals them; each current and of the event's version.
CREATE TABLE coord_decision_artifacts (
  decide_event TEXT NOT NULL REFERENCES coord_events (id),
  verification_id TEXT NOT NULL REFERENCES coord_artifact_verifications (id),
  PRIMARY KEY (decide_event, verification_id)
) STRICT;

CREATE TRIGGER coord_decision_artifacts_insert_fresh BEFORE INSERT ON coord_decision_artifacts
WHEN EXISTS (SELECT 1 FROM coord_decision_artifacts WHERE decide_event = NEW.decide_event
  AND verification_id = NEW.verification_id)
BEGIN
  SELECT RAISE(ABORT, 'coord_decision_artifacts: already counted by the decision');
END;

CREATE TRIGGER coord_decision_artifacts_sealed BEFORE INSERT ON coord_decision_artifacts
WHEN NOT EXISTS (SELECT 1 FROM coord_events WHERE id = NEW.decide_event AND action = 'decide')
  OR EXISTS (SELECT 1 FROM coord_decisions WHERE decide_event = NEW.decide_event)
BEGIN
  SELECT RAISE(ABORT, 'coord_decision_artifacts: written by a decision event before its decision');
END;

CREATE TRIGGER coord_decision_artifacts_current BEFORE INSERT ON coord_decision_artifacts
WHEN NOT EXISTS (SELECT 1 FROM coord_events AS e JOIN coord_artifact_verifications AS h ON h.id = NEW.verification_id
  WHERE e.id = NEW.decide_event AND h.version_id = e.version_id AND h.invalidated_at IS NULL)
BEGIN
  SELECT RAISE(ABORT, 'coord_decision_artifacts: a current verification of the decided version');
END;

CREATE TRIGGER coord_decision_artifacts_fixed BEFORE UPDATE ON coord_decision_artifacts
BEGIN
  SELECT RAISE(ABORT, 'coord_decision_artifacts: never changed');
END;

CREATE TRIGGER coord_decision_artifacts_no_delete BEFORE DELETE ON coord_decision_artifacts
BEGIN
  SELECT RAISE(ABORT, 'coord_decision_artifacts: never deleted');
END;

-- The artifact rule of a decision, replacing 0008's refusal of every artifact-bearing acceptance (F9): an acceptance
-- counts exactly the current verification of each reference its version declares (none for a version without), and
-- each review it counts binds exactly that set; revise and reject count none.
DROP TRIGGER coord_decisions_artifacts;

CREATE TRIGGER coord_decisions_artifacts BEFORE INSERT ON coord_decisions
WHEN (SELECT count(*) FROM coord_decision_artifacts WHERE decide_event = NEW.decide_event)
    IS NOT (CASE WHEN NEW.outcome = 'accept' THEN (SELECT artifacts FROM coord_versions WHERE id = NEW.version_id)
      ELSE 0 END)
  OR (SELECT count(DISTINCT h.artifact) FROM coord_decision_artifacts AS da
      JOIN coord_artifact_verifications AS h ON h.id = da.verification_id
      WHERE da.decide_event = NEW.decide_event AND h.version_id = NEW.version_id AND h.invalidated_at IS NULL)
    IS NOT (SELECT count(*) FROM coord_decision_artifacts WHERE decide_event = NEW.decide_event)
  OR EXISTS (SELECT 1 FROM coord_decision_evidence AS de JOIN coord_reviews AS r ON r.id = de.review_id
    WHERE de.decide_event = NEW.decide_event
      AND ((SELECT count(*) FROM coord_review_artifacts WHERE review_event = r.create_event)
          IS NOT (SELECT count(*) FROM coord_decision_artifacts WHERE decide_event = NEW.decide_event)
        OR EXISTS (SELECT 1 FROM coord_review_artifacts AS ra WHERE ra.review_event = r.create_event
          AND ra.verification_id NOT IN (SELECT verification_id FROM coord_decision_artifacts
            WHERE decide_event = NEW.decide_event))))
BEGIN
  SELECT RAISE(ABORT, 'coord_decisions: an acceptance and its reviews bind the current verification of each artifact');
END;

INSERT INTO coord_schema (version) VALUES (10);
