-- 0007: scientific subjects, immutable versions, contributors and provenance (contracts/COORD.md §4.7, §10, §13;
-- 008E.2; 008E Phase A D-E5 to D-E9). 0001 to 0006 are unchanged. It registers no kind, and nothing here is reachable
-- from a route.
--
-- A subject (o_) is the stable thing that has versions, in one project of an initialized kind; it is never a task or a
-- ticket, and the kernel gives it no domain meaning (no manuscript, compound, experiment or claim). A version (v_) is
-- immutable: its subject, number, parent, content digest, content, contributors and creator are fixed by the one event
-- that created it, and nothing is ever updated or deleted. A correction is a new version. History is linear: version n
-- has as parent the exact version n - 1 of the same subject, at most one version names a given parent, and the head
-- (the current version) is the highest number. It is derived, never stored, so no row changes when a version is
-- superseded. A version 1 is written by its subject's own creating event (subject_create); every later one by
-- version_create.
--
-- Identity (D-E5). Record ids are random and minted by the relay; content identity is the digest, the relay's sha256:
-- hash of the version's content document, which is canon-v1 text stored with it (at most 16 KiB of UTF-8, the narrow
-- storage exemption of D-E6). Two versions may have the same digest: equal content never makes two records one. The
-- database cannot recompute a SHA-256, so the binding of a digest to its stored body is the relay's (coord-content.js).
--
-- Attribution (D-E8). Each version records its contributors in its own creating event: its creator ('creator', the
-- authenticated identity that created it) and the identities it attributes ('attributed'), at most 20 more. An
-- attributed contributor is named by the creator: that is not proof that it authenticated, approved the work or agreed
-- to be named (consent is 008E.3), and it is never a stand-in for an unidentified person. Only current participants of
-- the project (its owner or live members) who are active and unrestricted in the kind may be named, so a creator cannot
-- attach arbitrary identities, reviewers included, to its work. A version's contributor set is complete when it is
-- created and never changes; departure, suspension, restriction or revocation of a contributor later changes nothing.
--
-- External artifacts (D-E9). A version's content may declare references to external files (name, locator, size and the
-- bare hex SHA-256 of the raw bytes: a declaration only). The version records how many it declares, from its body.
-- Nothing here fetches, freezes or verifies an artifact, and no column records a verification: that is 008F.
--
-- Integrity rules for application SQL, not an authorization boundary: whoever can write the database can drop them.
-- As in 0002 to 0006, each insert rule refuses a taken key before conflict resolution runs, because the REPLACE
-- resolution deletes a row without firing its DELETE trigger (recursive_triggers off). They cannot require that an
-- event has all its effects; the runner's post-conditions do that for the changes it runs. One earlier rule is replaced
-- (DROP TRIGGER, then CREATE TRIGGER with the same name): 0006's coord_events_project_shape, keeping every condition it
-- had for the actions it covered and adding the two new actions to those that name a project.

-- a. Precondition, before anything changes: the store is exactly at version 6.
INSERT INTO coord_assert (ok) SELECT count(*) = 6 AND max(version) = 6 FROM coord_schema;

-- b. The actions of 008E.2 (COORD §10).
INSERT INTO coord_actions (action) VALUES ('subject_create'), ('version_create');

-- c. Event fields: the subject and the version an event creates, and the version's content digest.
ALTER TABLE coord_events ADD COLUMN subject_id TEXT CHECK (subject_id IS NULL OR (length(subject_id) = 34
  AND substr(subject_id, 1, 2) = 'o_' AND substr(subject_id, 3) NOT GLOB '*[^0-9a-f]*'));
ALTER TABLE coord_events ADD COLUMN version_id TEXT CHECK (version_id IS NULL OR (length(version_id) = 34
  AND substr(version_id, 1, 2) = 'v_' AND substr(version_id, 3) NOT GLOB '*[^0-9a-f]*'));
ALTER TABLE coord_events ADD COLUMN digest TEXT CHECK (digest IS NULL OR (length(digest) = 71
  AND substr(digest, 1, 7) = 'sha256:' AND substr(digest, 8) NOT GLOB '*[^0-9a-f]*'));

-- One event creates each subject and each version, so each record names the one event that made it.
CREATE UNIQUE INDEX coord_events_subject ON coord_events (subject_id) WHERE action = 'subject_create';
CREATE UNIQUE INDEX coord_events_version ON coord_events (version_id)
  WHERE action IN ('subject_create', 'version_create');

CREATE TRIGGER coord_events_science_fresh BEFORE INSERT ON coord_events
WHEN EXISTS (SELECT 1 FROM coord_events
  WHERE (action = 'subject_create' AND NEW.action = 'subject_create' AND subject_id = NEW.subject_id)
    OR (action IN ('subject_create', 'version_create') AND NEW.action IN ('subject_create', 'version_create')
      AND version_id = NEW.version_id))
BEGIN
  SELECT RAISE(ABORT, 'coord_events: a subject or version already created');
END;

-- The shape of each event. The new fields belong to the two new actions only, and each of those names all three. A
-- subject or version is created in a kind scope by a research identity (never the bootstrap secret; 0004 already
-- refuses the operator), and its event carries no identity subject, role, code, grant or commitment: the creator is
-- the actor.
-- Its project is required by the project shape rule below.
CREATE TRIGGER coord_events_science_shape BEFORE INSERT ON coord_events
WHEN NOT ((NEW.subject_id IS NOT NULL) = (NEW.action IN ('subject_create', 'version_create'))
  AND (NEW.version_id IS NOT NULL) = (NEW.action IN ('subject_create', 'version_create'))
  AND (NEW.digest IS NOT NULL) = (NEW.action IN ('subject_create', 'version_create'))
  AND CASE WHEN NEW.action IN ('subject_create', 'version_create')
    THEN NEW.actor GLOB 'r_*' AND NEW.kind IS NOT NULL AND NEW.subject IS NULL AND NEW.role IS NULL
      AND NEW.code_id IS NULL AND NEW.grant_id IS NULL AND NEW.commitment IS NULL
    ELSE 1 END)
BEGIN
  SELECT RAISE(ABORT, 'coord_events: a scientific field or actor outside its action''s shape');
END;

-- The project shape, replacing 0006's rule. project_id belongs to the project actions, now including subject_create and
-- version_create, whose other fields the rule above decides; for every earlier action every condition is as before.
DROP TRIGGER coord_events_project_shape;

CREATE TRIGGER coord_events_project_shape BEFORE INSERT ON coord_events
WHEN NOT ((NEW.project_id IS NOT NULL) = (NEW.action IN ('project_create', 'member_offer', 'offer_cancel',
    'member_join', 'member_leave', 'member_remove', 'project_code_issue', 'project_code_cancel', 'project_role_grant',
    'project_role_revoke', 'project_role_renounce', 'subject_create', 'version_create'))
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
    WHEN NEW.action IN ('subject_create', 'version_create') THEN 1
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

-- d. Subjects: of one project, created by one event, never changed or deleted. created_by is the authenticated identity
-- that created it; the project's kind is the subject's for ever.
CREATE TABLE coord_subjects (
  id TEXT NOT NULL PRIMARY KEY
    CHECK (length(id) = 34 AND substr(id, 1, 2) = 'o_' AND substr(id, 3) NOT GLOB '*[^0-9a-f]*'),
  project_id TEXT NOT NULL REFERENCES coord_projects (id),
  created_by TEXT NOT NULL REFERENCES coord_identities (rid),
  created_at INTEGER NOT NULL CHECK (created_at >= 0),
  create_event TEXT NOT NULL UNIQUE REFERENCES coord_events (id)
) STRICT;

CREATE INDEX coord_subjects_project ON coord_subjects (project_id);

CREATE TRIGGER coord_subjects_insert_fresh BEFORE INSERT ON coord_subjects
WHEN EXISTS (SELECT 1 FROM coord_subjects WHERE id = NEW.id OR create_event = NEW.create_event)
BEGIN
  SELECT RAISE(ABORT, 'coord_subjects: id or event already used');
END;

CREATE TRIGGER coord_subjects_insert_matches BEFORE INSERT ON coord_subjects
WHEN NOT EXISTS (SELECT 1 FROM coord_events AS e JOIN coord_projects AS p ON p.id = NEW.project_id
  WHERE e.id = NEW.create_event AND e.action = 'subject_create' AND e.subject_id IS NEW.id
    AND e.project_id IS NEW.project_id AND e.kind IS p.kind AND e.actor IS NEW.created_by AND e.at IS NEW.created_at)
BEGIN
  SELECT RAISE(ABORT, 'coord_subjects: a new subject matches its creating event and project');
END;

CREATE TRIGGER coord_subjects_fixed BEFORE UPDATE ON coord_subjects
BEGIN
  SELECT RAISE(ABORT, 'coord_subjects: never changed');
END;

CREATE TRIGGER coord_subjects_no_delete BEFORE DELETE ON coord_subjects
BEGIN
  SELECT RAISE(ABORT, 'coord_subjects: never deleted');
END;

-- e. Versions: immutable, numbered from 1 within their subject, version n > 1 naming as parent the exact version n - 1.
-- digest is the relay's sha256: hash of the content stored with it; contributors the number of contributor rows its
-- event writes (the creator and up to 20 attributed); artifacts the number of external artifact references its content
-- declares. created_by is the authenticated creating identity, a current participant of the project (its owner or a
-- live member) when it created the version: authorship comes from participation, never from a role (decided
-- 2026-12-15).
CREATE TABLE coord_versions (
  id TEXT NOT NULL PRIMARY KEY
    CHECK (length(id) = 34 AND substr(id, 1, 2) = 'v_' AND substr(id, 3) NOT GLOB '*[^0-9a-f]*'),
  subject_id TEXT NOT NULL REFERENCES coord_subjects (id),
  n INTEGER NOT NULL CHECK (n BETWEEN 1 AND 999999999999999),
  parent TEXT UNIQUE REFERENCES coord_versions (id),
  digest TEXT NOT NULL CHECK (length(digest) = 71 AND substr(digest, 1, 7) = 'sha256:'
    AND substr(digest, 8) NOT GLOB '*[^0-9a-f]*'),
  contributors INTEGER NOT NULL CHECK (contributors BETWEEN 1 AND 21),
  artifacts INTEGER NOT NULL CHECK (artifacts >= 0),
  created_by TEXT NOT NULL REFERENCES coord_identities (rid),
  created_at INTEGER NOT NULL CHECK (created_at >= 0),
  create_event TEXT NOT NULL UNIQUE REFERENCES coord_events (id),
  UNIQUE (subject_id, n),
  CHECK ((n = 1) = (parent IS NULL))
) STRICT;

CREATE TRIGGER coord_versions_insert_fresh BEFORE INSERT ON coord_versions
WHEN EXISTS (SELECT 1 FROM coord_versions WHERE id = NEW.id OR create_event = NEW.create_event
  OR (subject_id = NEW.subject_id AND n = NEW.n) OR parent = NEW.parent)
BEGIN
  SELECT RAISE(ABORT, 'coord_versions: id, event, number or parent already used');
END;

-- A new version matches its creating event: the event names it, its subject, the subject's project and kind, its
-- digest, its creator and time. A version 1 comes from the subject's own creating event, a later one from
-- version_create.
CREATE TRIGGER coord_versions_insert_matches BEFORE INSERT ON coord_versions
WHEN NOT EXISTS (SELECT 1 FROM coord_events AS e
  JOIN coord_subjects AS s ON s.id = NEW.subject_id
  JOIN coord_projects AS p ON p.id = s.project_id
  WHERE e.id = NEW.create_event AND e.version_id IS NEW.id AND e.subject_id IS NEW.subject_id
    AND e.project_id IS s.project_id AND e.kind IS p.kind AND e.digest IS NEW.digest AND e.actor IS NEW.created_by
    AND e.at IS NEW.created_at
    AND CASE WHEN NEW.n = 1 THEN e.action = 'subject_create' AND s.create_event = NEW.create_event
      ELSE e.action = 'version_create' END)
BEGIN
  SELECT RAISE(ABORT, 'coord_versions: a new version matches its creating event, subject and project');
END;

-- Lineage: a version after the first names as parent the exact previous version of its own subject.
CREATE TRIGGER coord_versions_lineage BEFORE INSERT ON coord_versions
WHEN NEW.n > 1 AND NOT EXISTS (SELECT 1 FROM coord_versions AS q
  WHERE q.id = NEW.parent AND q.subject_id = NEW.subject_id AND q.n = NEW.n - 1)
BEGIN
  SELECT RAISE(ABORT, 'coord_versions: a version follows the previous version of its own subject');
END;

-- Authorship: the creator is the project's owner or a live member of it.
CREATE TRIGGER coord_versions_author BEFORE INSERT ON coord_versions
WHEN NOT EXISTS (SELECT 1 FROM coord_subjects AS s JOIN coord_projects AS p ON p.id = s.project_id
  WHERE s.id = NEW.subject_id AND (p.owner IS NEW.created_by OR EXISTS (SELECT 1 FROM coord_memberships AS m
    WHERE m.project_id = p.id AND m.rid = NEW.created_by AND m.ended_at IS NULL)))
BEGIN
  SELECT RAISE(ABORT, 'coord_versions: the creator is a participant of the project');
END;

CREATE TRIGGER coord_versions_fixed BEFORE UPDATE ON coord_versions
BEGIN
  SELECT RAISE(ABORT, 'coord_versions: never changed');
END;

CREATE TRIGGER coord_versions_no_delete BEFORE DELETE ON coord_versions
BEGIN
  SELECT RAISE(ABORT, 'coord_versions: never deleted');
END;

-- f. Version content: the version's content document, as the canon-v1 text whose digest the version records: a JSON
-- object of at most 16 KiB of UTF-8 (the D-E6 exemption; the relay checks the canonical form, which SQL cannot),
-- written by the version's own creating event, once.
CREATE TABLE coord_version_content (
  version_id TEXT NOT NULL PRIMARY KEY REFERENCES coord_versions (id),
  body TEXT NOT NULL CHECK (length(CAST(body AS BLOB)) BETWEEN 2 AND 16384 AND json_valid(body)
    AND json_type(body) = 'object'),
  create_event TEXT NOT NULL UNIQUE REFERENCES coord_events (id)
) STRICT;

CREATE TRIGGER coord_version_content_insert_fresh BEFORE INSERT ON coord_version_content
WHEN EXISTS (SELECT 1 FROM coord_version_content WHERE version_id = NEW.version_id OR create_event = NEW.create_event)
BEGIN
  SELECT RAISE(ABORT, 'coord_version_content: the version already has its content');
END;

CREATE TRIGGER coord_version_content_insert_matches BEFORE INSERT ON coord_version_content
WHEN NOT EXISTS (SELECT 1 FROM coord_versions AS v WHERE v.id = NEW.version_id AND v.create_event = NEW.create_event)
BEGIN
  SELECT RAISE(ABORT, 'coord_version_content: written by its version''s creating event');
END;

-- The number of external artifact references the version records is the number its body declares.
CREATE TRIGGER coord_version_content_artifacts BEFORE INSERT ON coord_version_content
WHEN NOT EXISTS (SELECT 1 FROM coord_versions AS v WHERE v.id = NEW.version_id
  AND v.artifacts = coalesce(json_array_length(NEW.body, '$.artifacts'), 0))
BEGIN
  SELECT RAISE(ABORT, 'coord_version_content: the version records the artifact references its body declares');
END;

CREATE TRIGGER coord_version_content_fixed BEFORE UPDATE ON coord_version_content
BEGIN
  SELECT RAISE(ABORT, 'coord_version_content: never changed');
END;

CREATE TRIGGER coord_version_content_no_delete BEFORE DELETE ON coord_version_content
BEGIN
  SELECT RAISE(ABORT, 'coord_version_content: never deleted');
END;

-- g. Contributors: the version's contributor set, written by its own creating event: exactly one 'creator' row, its
-- creator's, and 'attributed' rows for the identities it names. Never more rows than the version declares, so once
-- complete the set can never grow; never changed or deleted.
CREATE TABLE coord_version_contributors (
  version_id TEXT NOT NULL REFERENCES coord_versions (id),
  rid TEXT NOT NULL REFERENCES coord_identities (rid),
  source TEXT NOT NULL CHECK (source IN ('creator', 'attributed')),
  create_event TEXT NOT NULL REFERENCES coord_events (id),
  PRIMARY KEY (version_id, rid)
) STRICT;

CREATE INDEX coord_version_contributors_rid ON coord_version_contributors (rid);

CREATE TRIGGER coord_version_contributors_insert_fresh BEFORE INSERT ON coord_version_contributors
WHEN EXISTS (SELECT 1 FROM coord_version_contributors WHERE version_id = NEW.version_id AND rid = NEW.rid)
BEGIN
  SELECT RAISE(ABORT, 'coord_version_contributors: already a contributor of the version');
END;

CREATE TRIGGER coord_version_contributors_insert_matches BEFORE INSERT ON coord_version_contributors
WHEN NOT EXISTS (SELECT 1 FROM coord_versions AS v WHERE v.id = NEW.version_id AND v.create_event = NEW.create_event
  AND (NEW.source = 'creator') = (NEW.rid = v.created_by))
BEGIN
  SELECT RAISE(ABORT, 'coord_version_contributors: written by its version''s creating event; the creator as creator');
END;

CREATE TRIGGER coord_version_contributors_complete BEFORE INSERT ON coord_version_contributors
WHEN (SELECT count(*) FROM coord_version_contributors WHERE version_id = NEW.version_id)
  >= (SELECT contributors FROM coord_versions WHERE id = NEW.version_id)
BEGIN
  SELECT RAISE(ABORT, 'coord_version_contributors: no more contributors than the version declares');
END;

-- An attributed contributor is, when the version is created, the project's owner or a live member, active and not
-- restricted in the project's kind.
CREATE TRIGGER coord_version_contributors_eligible BEFORE INSERT ON coord_version_contributors
WHEN NEW.source = 'attributed' AND NOT EXISTS (SELECT 1 FROM coord_versions AS v
  JOIN coord_subjects AS s ON s.id = v.subject_id
  JOIN coord_projects AS p ON p.id = s.project_id
  JOIN coord_identities AS i ON i.rid = NEW.rid
  WHERE v.id = NEW.version_id AND i.status = 'active'
    AND NOT EXISTS (SELECT 1 FROM coord_kind_restrictions AS r WHERE r.rid = NEW.rid AND r.kind = p.kind
      AND r.lifted_at IS NULL)
    AND (p.owner IS NEW.rid OR EXISTS (SELECT 1 FROM coord_memberships AS m WHERE m.project_id = p.id
      AND m.rid = NEW.rid AND m.ended_at IS NULL)))
BEGIN
  SELECT RAISE(ABORT, 'coord_version_contributors: an attributed contributor is an eligible participant');
END;

CREATE TRIGGER coord_version_contributors_fixed BEFORE UPDATE ON coord_version_contributors
BEGIN
  SELECT RAISE(ABORT, 'coord_version_contributors: never changed');
END;

CREATE TRIGGER coord_version_contributors_no_delete BEFORE DELETE ON coord_version_contributors
BEGIN
  SELECT RAISE(ABORT, 'coord_version_contributors: never deleted');
END;

INSERT INTO coord_schema (version) VALUES (7);
