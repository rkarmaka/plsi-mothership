-- 0011: publication authorization, consent exceptions, snapshot sharing and projection generations (contracts/COORD.md
-- §4.13; 008F Phase A F10 to F17; 008F.4 and its decisions of 2026-12-18). 0001 to 0010 are unchanged. It registers no
-- kind, and nothing here is reachable from a route.
--
-- Publications (l_, coord_publications). A scientific acceptance is historical and is not permission to publish. A
-- publication is a separate authorization of one exact accepted version, opened by a publication_request of an
-- identity acting under an effective steward grant covering the project (decided 2026-12-18: authorship, membership and
-- ownership give no publication authority). It seals what it counted when it opened (coord_publication_evidence): the
-- live consents the domain required, and for an artifact-bearing version exactly the verifications its acceptance
-- bound, each still current and observed intact within 24 hours (decided 2026-12-18). It is live until one ending
-- event ends it, once, for good: an explicit withdrawal by a steward of the project (withdrawn, or restore under the
-- restore runbook, or ineligible while one of its sealed consenters is suspended, revoked or restricted in the kind),
-- the withdrawal of one of its consents (consent_withdrawn), the publication of a later accepted
-- version of its subject (superseded; decided 2026-12-18), or an executor's invalidation of one of its verifications
-- (integrity). An ended publication is never reopened: a new one is a new record. Nothing here changes a decision.
-- A live record is historical authorization, never current eligibility by itself (decided 2026-12-18): while a sealed
-- consenter is suspended, revoked or restricted, the publication stays live but its shares wait (rule l), and serving
-- and the projection leave it out (application code); a standing change ends nothing and fans out to nothing.
--
-- Generations (coord_projection_generations). Each kind's public projection has a desired generation, a count that
-- rises by one with each event that opens or ends a publication of the kind, or that refreshes the projection
-- (projection_refresh, decided 2026-12-18). Each generation names its event. The projection_sync effect of that event
-- carries the generation, so every generation has its own effect and its own attempt budget; an older generation's
-- sync is not executed once a newer one exists. KV is a derived projection, never authority.
--
-- Corrective intent. Every ending writes, in its own batch, the next generation and its sync, and for a publication
-- that exposed files one snapshot_unshare per evidence verification. An executor's event creates effects in exactly
-- one case: its invalidation of a verification ends the live publication that counted it, and the same event writes
-- that publication's unshares and its generation's sync (removal only; never a share).
--
-- Integrity rules for application SQL, not an authorization boundary: whoever can write the database can drop them. As
-- in 0002 to 0010, each insert rule refuses a taken key before conflict resolution runs, because the REPLACE resolution
-- deletes a row without firing its DELETE trigger (recursive_triggers off). They cannot require that an event has all
-- its effects; the runner's post-conditions do that for the changes it runs. Four earlier rules are replaced (DROP
-- TRIGGER, then CREATE TRIGGER with the same name, every unrelated condition kept): 0008's coord_consents_open (F15),
-- 0009's coord_effects_insert_matches (a share or unshare is scoped through its publication) and
-- coord_effects_not_by_executor (the removal-only exception); 0009's coord_effects_staged is dropped, its refusal
-- replaced by the share and unshare rules below.

-- a. Precondition, before anything changes: the store is exactly at version 10.
INSERT INTO coord_assert (ok) SELECT count(*) = 10 AND max(version) = 10 FROM coord_schema;

-- b. The actions of 008F.4 (COORD §10).
INSERT INTO coord_actions (action) VALUES ('publication_request'), ('publication_withdraw'), ('projection_refresh');

-- c. Event field: the publication an event opens (publication_request), ends (publication_withdraw, consent_withdraw,
-- effect_observe) or none.
ALTER TABLE coord_events ADD COLUMN publication_id TEXT CHECK (publication_id IS NULL OR (length(publication_id) = 34
  AND substr(publication_id, 1, 2) = 'l_' AND substr(publication_id, 3) NOT GLOB '*[^0-9a-f]*'));

-- One event opens and one event ends each publication.
CREATE UNIQUE INDEX coord_events_publication ON coord_events (publication_id) WHERE action = 'publication_request';
CREATE UNIQUE INDEX coord_events_publication_end ON coord_events (publication_id)
  WHERE action IN ('publication_withdraw', 'consent_withdraw', 'effect_observe');

CREATE TRIGGER coord_events_publication_fresh BEFORE INSERT ON coord_events
WHEN NEW.publication_id IS NOT NULL AND EXISTS (SELECT 1 FROM coord_events WHERE publication_id = NEW.publication_id
  AND ((action = 'publication_request' AND NEW.action = 'publication_request')
    OR (action IN ('publication_withdraw', 'consent_withdraw', 'effect_observe')
      AND NEW.action IN ('publication_withdraw', 'consent_withdraw', 'effect_observe'))))
BEGIN
  SELECT RAISE(ABORT, 'coord_events: a publication event already recorded');
END;

-- publication_id belongs to the two publication actions, which always name one, and may name the publication a consent
-- withdrawal or an invalidation ends. The three new actions are by a research identity in a kind, under a steward
-- grant they record, with no identity subject, code or commitment (the earlier shape rules keep every project,
-- scientific, lifecycle, execution and artifact field of these actions empty).
CREATE TRIGGER coord_events_publication_shape BEFORE INSERT ON coord_events
WHEN NOT (CASE
  WHEN NEW.action IN ('publication_request', 'publication_withdraw', 'projection_refresh')
  THEN (NEW.publication_id IS NOT NULL) = (NEW.action <> 'projection_refresh') AND NEW.actor GLOB 'r_*'
    AND NEW.kind IS NOT NULL AND NEW.subject IS NULL AND NEW.code_id IS NULL AND NEW.commitment IS NULL
    AND NEW.grant_id IS NOT NULL AND NEW.role IS 'steward'
  WHEN NEW.action = 'consent_withdraw' THEN 1
  WHEN NEW.action = 'effect_observe' THEN NEW.publication_id IS NULL OR NEW.verification_id IS NOT NULL
  ELSE NEW.publication_id IS NULL END)
BEGIN
  SELECT RAISE(ABORT, 'coord_events: a publication field or actor outside its action''s shape');
END;

-- d. Projection generations: one per kind and number, numbered 1, 2, ... in the order of their events, each written by
-- one event of a publication-changing action, in that event's kind, at its time.
CREATE TABLE coord_projection_generations (
  kind TEXT NOT NULL REFERENCES coord_kind_init (kind),
  generation INTEGER NOT NULL CHECK (generation >= 1),
  create_event TEXT NOT NULL UNIQUE REFERENCES coord_events (id),
  created_at INTEGER NOT NULL CHECK (created_at >= 0),
  PRIMARY KEY (kind, generation)
) STRICT;

CREATE TRIGGER coord_projection_generations_insert_fresh BEFORE INSERT ON coord_projection_generations
WHEN EXISTS (SELECT 1 FROM coord_projection_generations WHERE (kind = NEW.kind AND generation = NEW.generation)
  OR create_event = NEW.create_event)
BEGIN
  SELECT RAISE(ABORT, 'coord_projection_generations: generation or event already taken');
END;

-- The next generation of its kind, from an event that opens or ends a publication (an invalidation, not another
-- observation) or refreshes the projection.
CREATE TRIGGER coord_projection_generations_insert_matches BEFORE INSERT ON coord_projection_generations
WHEN NEW.generation IS NOT 1 + coalesce((SELECT max(generation) FROM coord_projection_generations
    WHERE kind = NEW.kind), 0)
  OR NOT EXISTS (SELECT 1 FROM coord_events AS e WHERE e.id = NEW.create_event AND e.kind IS NEW.kind
    AND e.at IS NEW.created_at AND (e.action IN ('publication_request', 'publication_withdraw', 'consent_withdraw',
      'projection_refresh') OR (e.action = 'effect_observe' AND e.verification_id IS NOT NULL)))
BEGIN
  SELECT RAISE(ABORT, 'coord_projection_generations: the next generation, from a publication-changing event');
END;

CREATE TRIGGER coord_projection_generations_fixed BEFORE UPDATE ON coord_projection_generations
BEGIN
  SELECT RAISE(ABORT, 'coord_projection_generations: never changed');
END;

CREATE TRIGGER coord_projection_generations_no_delete BEFORE DELETE ON coord_projection_generations
BEGIN
  SELECT RAISE(ABORT, 'coord_projection_generations: never deleted');
END;

-- e. Publications. exposure: the domain's choice when it opened ('listing', or 'listing_with_files', whose evidence
-- snapshots are shared). grant_id: the exact steward grant of the requester. rev: the version's moderation revision
-- when it opened; consents and artifacts: the evidence it counted. opened_gen and closed_gen: the generations of its
-- opening and ending events.
CREATE TABLE coord_publications (
  id TEXT NOT NULL PRIMARY KEY
    CHECK (length(id) = 34 AND substr(id, 1, 2) = 'l_' AND substr(id, 3) NOT GLOB '*[^0-9a-f]*'),
  kind TEXT NOT NULL REFERENCES coord_kind_init (kind),
  project_id TEXT NOT NULL REFERENCES coord_projects (id),
  subject_id TEXT NOT NULL REFERENCES coord_subjects (id),
  version_id TEXT NOT NULL REFERENCES coord_versions (id),
  decision_id TEXT NOT NULL REFERENCES coord_decisions (id),
  exposure TEXT NOT NULL CHECK (exposure IN ('listing', 'listing_with_files')),
  requested_by TEXT NOT NULL REFERENCES coord_identities (rid),
  grant_id TEXT NOT NULL
    CHECK (length(grant_id) = 34 AND substr(grant_id, 1, 2) = 'g_' AND substr(grant_id, 3) NOT GLOB '*[^0-9a-f]*'),
  rev INTEGER NOT NULL CHECK (rev >= 0),
  consents INTEGER NOT NULL CHECK (consents >= 0),
  artifacts INTEGER NOT NULL CHECK (artifacts BETWEEN 0 AND 25),
  opened_gen INTEGER NOT NULL CHECK (opened_gen >= 1),
  opened_at INTEGER NOT NULL CHECK (opened_at >= 0),
  request_event TEXT NOT NULL UNIQUE REFERENCES coord_events (id),
  ended_at INTEGER,
  end_event TEXT UNIQUE REFERENCES coord_events (id),
  end_reason TEXT CHECK (end_reason IS NULL OR end_reason IN ('withdrawn', 'restore', 'ineligible',
    'consent_withdrawn', 'superseded', 'integrity')),
  closed_gen INTEGER,
  CHECK ((ended_at IS NULL) = (end_event IS NULL) AND (end_event IS NULL) = (end_reason IS NULL)
    AND (end_reason IS NULL) = (closed_gen IS NULL)),
  CHECK (ended_at IS NULL OR ended_at >= opened_at),
  CHECK (closed_gen IS NULL OR closed_gen > opened_gen)
) STRICT;

-- One live publication per version and per subject; one opening and one ending per generation.
CREATE UNIQUE INDEX coord_publications_live_version ON coord_publications (version_id) WHERE ended_at IS NULL;
CREATE UNIQUE INDEX coord_publications_live_subject ON coord_publications (subject_id) WHERE ended_at IS NULL;
CREATE UNIQUE INDEX coord_publications_opened ON coord_publications (kind, opened_gen);
CREATE UNIQUE INDEX coord_publications_closed ON coord_publications (kind, closed_gen) WHERE closed_gen IS NOT NULL;
CREATE INDEX coord_publications_kind ON coord_publications (kind, ended_at);

-- f. Publication evidence: each row one consent or one verification a publication counted, written by its own request
-- event before the publication row, which seals them. version_id: the version the request names.
CREATE TABLE coord_publication_evidence (
  request_event TEXT NOT NULL REFERENCES coord_events (id),
  version_id TEXT NOT NULL REFERENCES coord_versions (id),
  consent_id TEXT REFERENCES coord_consents (id),
  verification_id TEXT REFERENCES coord_artifact_verifications (id),
  CHECK ((consent_id IS NULL) <> (verification_id IS NULL))
) STRICT;

CREATE UNIQUE INDEX coord_publication_evidence_consent ON coord_publication_evidence (request_event, consent_id)
  WHERE consent_id IS NOT NULL;
CREATE UNIQUE INDEX coord_publication_evidence_verification ON coord_publication_evidence
  (request_event, verification_id) WHERE verification_id IS NOT NULL;
CREATE INDEX coord_publication_evidence_counted ON coord_publication_evidence (consent_id, verification_id);

CREATE TRIGGER coord_publication_evidence_insert_fresh BEFORE INSERT ON coord_publication_evidence
WHEN EXISTS (SELECT 1 FROM coord_publication_evidence WHERE request_event = NEW.request_event
  AND (consent_id = NEW.consent_id OR verification_id = NEW.verification_id))
BEGIN
  SELECT RAISE(ABORT, 'coord_publication_evidence: already counted by the request');
END;

CREATE TRIGGER coord_publication_evidence_sealed BEFORE INSERT ON coord_publication_evidence
WHEN NOT EXISTS (SELECT 1 FROM coord_events AS e JOIN coord_versions AS v ON v.id = NEW.version_id
    JOIN coord_subjects AS s ON s.id = v.subject_id JOIN coord_projects AS p ON p.id = s.project_id
    WHERE e.id = NEW.request_event AND e.action = 'publication_request' AND e.kind IS p.kind)
  OR EXISTS (SELECT 1 FROM coord_publications WHERE request_event = NEW.request_event)
BEGIN
  SELECT RAISE(ABORT, 'coord_publication_evidence: written by a request event of the kind before its publication');
END;

-- A counted consent, now: live, for publication, to the version, by its owner or a contributor of the version who is
-- active and unrestricted in the kind.
CREATE TRIGGER coord_publication_evidence_consent BEFORE INSERT ON coord_publication_evidence
WHEN NEW.consent_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM coord_consents AS c
  JOIN coord_versions AS v ON v.id = c.version_id
  JOIN coord_subjects AS s ON s.id = v.subject_id
  JOIN coord_projects AS p ON p.id = s.project_id
  JOIN coord_identities AS i ON i.rid = c.rid
  WHERE c.id = NEW.consent_id AND c.version_id = NEW.version_id AND c.withdrawn_at IS NULL
    AND c.purpose = 'publication' AND i.status = 'active'
    AND NOT EXISTS (SELECT 1 FROM coord_kind_restrictions AS x WHERE x.rid = c.rid AND x.kind = p.kind
      AND x.lifted_at IS NULL)
    AND (p.owner IS c.rid OR EXISTS (SELECT 1 FROM coord_version_contributors AS k WHERE k.version_id = v.id
      AND k.rid = c.rid)))
BEGIN
  SELECT RAISE(ABORT, 'coord_publication_evidence: a counted consent is live, by a participant in good standing');
END;

-- A counted verification, now: current, of the version, one its acceptance bound.
CREATE TRIGGER coord_publication_evidence_verification BEFORE INSERT ON coord_publication_evidence
WHEN NEW.verification_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM coord_artifact_verifications AS h
  JOIN coord_decisions AS d ON d.version_id = h.version_id AND d.outcome = 'accept'
  JOIN coord_decision_artifacts AS da ON da.decide_event = d.decide_event AND da.verification_id = h.id
  WHERE h.id = NEW.verification_id AND h.version_id = NEW.version_id AND h.invalidated_at IS NULL)
BEGIN
  SELECT RAISE(ABORT, 'coord_publication_evidence: a counted verification is current and bound by the acceptance');
END;

CREATE TRIGGER coord_publication_evidence_fixed BEFORE UPDATE ON coord_publication_evidence
BEGIN
  SELECT RAISE(ABORT, 'coord_publication_evidence: never changed');
END;

CREATE TRIGGER coord_publication_evidence_no_delete BEFORE DELETE ON coord_publication_evidence
BEGIN
  SELECT RAISE(ABORT, 'coord_publication_evidence: never deleted');
END;

-- g. Publication rules.
CREATE TRIGGER coord_publications_insert_fresh BEFORE INSERT ON coord_publications
WHEN EXISTS (SELECT 1 FROM coord_publications WHERE id = NEW.id OR request_event = NEW.request_event
  OR (kind = NEW.kind AND opened_gen = NEW.opened_gen)
  OR (ended_at IS NULL AND (version_id = NEW.version_id OR subject_id = NEW.subject_id)))
BEGIN
  SELECT RAISE(ABORT, 'coord_publications: id, event or generation taken, or the version or subject is published');
END;

-- A new publication is live and matches its request event: the event names it, its kind, the requester as actor, the
-- steward grant and the time; its version is of its subject, of its project, of its kind; it opens at the generation
-- this event wrote.
CREATE TRIGGER coord_publications_insert_matches BEFORE INSERT ON coord_publications
WHEN NEW.ended_at IS NOT NULL OR NEW.end_event IS NOT NULL OR NEW.end_reason IS NOT NULL OR NEW.closed_gen IS NOT NULL
  OR NOT EXISTS (SELECT 1 FROM coord_events AS e
    JOIN coord_versions AS v ON v.id = NEW.version_id
    JOIN coord_subjects AS s ON s.id = v.subject_id
    JOIN coord_projects AS p ON p.id = s.project_id
    JOIN coord_projection_generations AS g ON g.create_event = e.id
    WHERE e.id = NEW.request_event AND e.action = 'publication_request' AND e.publication_id IS NEW.id
      AND e.kind IS NEW.kind AND e.actor IS NEW.requested_by AND e.grant_id IS NEW.grant_id AND e.role IS 'steward'
      AND e.at IS NEW.opened_at AND v.subject_id = NEW.subject_id AND s.project_id = NEW.project_id
      AND p.kind = NEW.kind AND g.kind = NEW.kind AND g.generation = NEW.opened_gen)
BEGIN
  SELECT RAISE(ABORT, 'coord_publications: a new publication is live and matches its event, version and generation');
END;

-- The requester acts under the exact steward grant it records, effective now and covering the project.
CREATE TRIGGER coord_publications_authority BEFORE INSERT ON coord_publications
WHEN NOT EXISTS (SELECT 1 FROM coord_project_authority AS a WHERE a.grant_id = NEW.grant_id
  AND a.rid = NEW.requested_by AND a.project_id = NEW.project_id AND a.role = 'steward')
BEGIN
  SELECT RAISE(ABORT, 'coord_publications: the requester acts under an effective steward grant covering the project');
END;

-- The decision is the version's acceptance, and no later version of the subject has been accepted (P2).
CREATE TRIGGER coord_publications_accepted BEFORE INSERT ON coord_publications
WHEN NOT EXISTS (SELECT 1 FROM coord_decisions WHERE id = NEW.decision_id AND version_id = NEW.version_id
    AND outcome = 'accept')
  OR EXISTS (SELECT 1 FROM coord_versions AS v JOIN coord_versions AS later ON later.subject_id = v.subject_id
    AND later.n > v.n JOIN coord_decisions AS ld ON ld.version_id = later.id AND ld.outcome = 'accept'
    WHERE v.id = NEW.version_id)
BEGIN
  SELECT RAISE(ABORT, 'coord_publications: only the latest accepted version of a subject is published');
END;

-- The publication counted exactly the evidence its own event wrote, all of this version: that many consents; one
-- verification per declared reference, each a distinct reference; and the version's moderation revision now.
CREATE TRIGGER coord_publications_evidence BEFORE INSERT ON coord_publications
WHEN EXISTS (SELECT 1 FROM coord_publication_evidence WHERE request_event = NEW.request_event
    AND version_id IS NOT NEW.version_id)
  OR NEW.consents IS NOT (SELECT count(*) FROM coord_publication_evidence WHERE request_event = NEW.request_event
    AND consent_id IS NOT NULL)
  OR NEW.artifacts IS NOT (SELECT artifacts FROM coord_versions WHERE id = NEW.version_id)
  OR NEW.artifacts IS NOT (SELECT count(DISTINCT h.artifact) FROM coord_publication_evidence AS pe
    JOIN coord_artifact_verifications AS h ON h.id = pe.verification_id WHERE pe.request_event = NEW.request_event)
  OR NEW.artifacts IS NOT (SELECT count(*) FROM coord_publication_evidence WHERE request_event = NEW.request_event
    AND verification_id IS NOT NULL)
  OR NEW.rev IS NOT ((SELECT count(*) FROM coord_reviews WHERE version_id = NEW.version_id)
    + (SELECT count(*) + count(withdrawn_at) FROM coord_consents WHERE version_id = NEW.version_id))
BEGIN
  SELECT RAISE(ABORT, 'coord_publications: a publication records exactly its evidence and moderation revision');
END;

-- Current integrity (decided 2026-12-18): each verification it counts was observed intact, by its verification or a
-- later intact recheck, at most 24 hours (86,400 seconds) before it opened, and its latest finding is not uncertain (a
-- later intact recheck resolves one). config.js holds the age used; a longer one needs a migration.
CREATE TRIGGER coord_publications_integrity_fresh BEFORE INSERT ON coord_publications
WHEN EXISTS (SELECT 1 FROM coord_publication_evidence AS pe
  JOIN coord_artifact_verifications AS h ON h.id = pe.verification_id
  WHERE pe.request_event = NEW.request_event AND (max(h.verified_at, coalesce((SELECT max(r.checked_at)
    FROM coord_artifact_rechecks AS r WHERE r.verification_id = h.id AND r.outcome = 'intact'), 0))
      < NEW.opened_at - 86400
    OR (SELECT u.outcome FROM coord_artifact_rechecks AS u WHERE u.verification_id = h.id ORDER BY u.n DESC LIMIT 1)
      IS 'uncertain'))
BEGIN
  SELECT RAISE(ABORT, 'coord_publications: each counted verification was observed intact within 24 hours');
END;

-- A publication its event opens as a successor ends the subject's earlier publication in that same event (P7): what
-- that event ended is of the same subject and of an earlier version.
CREATE TRIGGER coord_publications_supersedes BEFORE INSERT ON coord_publications
WHEN EXISTS (SELECT 1 FROM coord_publications AS o JOIN coord_versions AS ov ON ov.id = o.version_id
  JOIN coord_versions AS nv ON nv.id = NEW.version_id
  WHERE o.end_event = NEW.request_event AND (o.subject_id IS NOT NEW.subject_id OR ov.n >= nv.n))
BEGIN
  SELECT RAISE(ABORT, 'coord_publications: a request supersedes only an earlier version of its subject');
END;

CREATE TRIGGER coord_publications_fixed BEFORE UPDATE ON coord_publications
WHEN NEW.id IS NOT OLD.id OR NEW.kind IS NOT OLD.kind OR NEW.project_id IS NOT OLD.project_id
  OR NEW.subject_id IS NOT OLD.subject_id OR NEW.version_id IS NOT OLD.version_id
  OR NEW.decision_id IS NOT OLD.decision_id OR NEW.exposure IS NOT OLD.exposure
  OR NEW.requested_by IS NOT OLD.requested_by OR NEW.grant_id IS NOT OLD.grant_id OR NEW.rev IS NOT OLD.rev
  OR NEW.consents IS NOT OLD.consents OR NEW.artifacts IS NOT OLD.artifacts OR NEW.opened_gen IS NOT OLD.opened_gen
  OR NEW.opened_at IS NOT OLD.opened_at OR NEW.request_event IS NOT OLD.request_event
BEGIN
  SELECT RAISE(ABORT, 'coord_publications: only the end fields change');
END;

CREATE TRIGGER coord_publications_end_once BEFORE UPDATE ON coord_publications
WHEN OLD.ended_at IS NOT NULL OR NEW.ended_at IS NULL
BEGIN
  SELECT RAISE(ABORT, 'coord_publications: an update ends a live publication, once');
END;

-- Ended by one allowed event, at its time, in its kind, closing at the generation that event wrote:
--   publication_withdraw  naming it, by an identity under an effective steward grant covering the project:
--                         withdrawn or restore; or ineligible (decided 2026-12-18), only while one of its sealed
--                         consenters is suspended, revoked or restricted in the kind (the corrective ending)
--   consent_withdraw      naming it, of one of its own evidence consents: consent_withdrawn
--   publication_request   of a later accepted version of its subject: superseded (the new publication's rule checks
--                         the version)
--   effect_observe        naming it, an invalidation of one of its own evidence verifications, by an executor of the
--                         kind holding artifact_snapshot: integrity
CREATE TRIGGER coord_publications_end_matches BEFORE UPDATE ON coord_publications
WHEN NOT EXISTS (SELECT 1 FROM coord_events AS e
  JOIN coord_projection_generations AS g ON g.create_event = e.id
  WHERE e.id = NEW.end_event AND e.kind IS OLD.kind AND e.at IS NEW.ended_at AND g.kind = OLD.kind
    AND g.generation = NEW.closed_gen
    AND CASE e.action
      WHEN 'publication_withdraw' THEN e.publication_id IS OLD.id
        AND EXISTS (SELECT 1 FROM coord_project_authority AS a WHERE a.grant_id = e.grant_id AND a.rid = e.actor
          AND a.project_id = OLD.project_id AND a.role = 'steward')
        AND (NEW.end_reason IN ('withdrawn', 'restore') OR (NEW.end_reason = 'ineligible'
          AND EXISTS (SELECT 1 FROM coord_publication_evidence AS pe JOIN coord_consents AS c ON c.id = pe.consent_id
            JOIN coord_identities AS i ON i.rid = c.rid WHERE pe.request_event = OLD.request_event
            AND (i.status <> 'active' OR EXISTS (SELECT 1 FROM coord_kind_restrictions AS x WHERE x.rid = c.rid
              AND x.kind = OLD.kind AND x.lifted_at IS NULL)))))
      WHEN 'consent_withdraw' THEN e.publication_id IS OLD.id AND NEW.end_reason = 'consent_withdrawn'
        AND EXISTS (SELECT 1 FROM coord_publication_evidence AS pe WHERE pe.request_event = OLD.request_event
          AND pe.consent_id = e.consent_id)
      WHEN 'publication_request' THEN NEW.end_reason = 'superseded' AND e.publication_id IS NOT OLD.id
        AND EXISTS (SELECT 1 FROM coord_versions AS v JOIN coord_versions AS later ON later.subject_id = v.subject_id
          AND later.n > v.n JOIN coord_decisions AS ld ON ld.version_id = later.id AND ld.outcome = 'accept'
          WHERE v.id = OLD.version_id)
      WHEN 'effect_observe' THEN e.publication_id IS OLD.id AND NEW.end_reason = 'integrity'
        AND e.verification_id IS NOT NULL AND e.attempt_id IS NULL
        AND EXISTS (SELECT 1 FROM coord_publication_evidence AS pe WHERE pe.request_event = OLD.request_event
          AND pe.verification_id = e.verification_id)
        AND EXISTS (SELECT 1 FROM coord_executor_types AS t WHERE t.executor = e.actor AND t.type = 'artifact_snapshot')
      ELSE 0 END)
BEGIN
  SELECT RAISE(ABORT, 'coord_publications: an end matches an allowed event and the generation it wrote');
END;

CREATE TRIGGER coord_publications_no_delete BEFORE DELETE ON coord_publications
BEGIN
  SELECT RAISE(ABORT, 'coord_publications: never deleted');
END;

-- h. Termination before the cause: a consent is never withdrawn, and a verification never invalidated, while a live
-- publication counts it. The change that withdraws or invalidates ends that publication first, in its own batch, so
-- no committed state has a live publication on withdrawn consent or lost integrity.
CREATE TRIGGER coord_consents_withdraw_unpublished BEFORE UPDATE ON coord_consents
WHEN NEW.withdrawn_at IS NOT NULL AND EXISTS (SELECT 1 FROM coord_publication_evidence AS pe
  JOIN coord_publications AS l ON l.request_event = pe.request_event
  WHERE pe.consent_id = OLD.id AND l.ended_at IS NULL)
BEGIN
  SELECT RAISE(ABORT, 'coord_consents: a live publication counting the consent ends first');
END;

CREATE TRIGGER coord_artifact_verifications_unpublished BEFORE UPDATE ON coord_artifact_verifications
WHEN NEW.invalidated_at IS NOT NULL AND EXISTS (SELECT 1 FROM coord_publication_evidence AS pe
  JOIN coord_publications AS l ON l.request_event = pe.request_event
  WHERE pe.verification_id = OLD.id AND l.ended_at IS NULL)
BEGIN
  SELECT RAISE(ABORT, 'coord_artifact_verifications: a live publication counting the verification ends first');
END;

-- i. Consent (F14, F15). Withdrawal during a restriction or suspension needs no schema change: the withdrawal rule
-- already requires the consenter's own event, and the runner admits a restricted or suspended consenter for that one
-- action. A permanently revoked identity withdraws nothing (new rule).
CREATE TRIGGER coord_consents_withdraw_standing BEFORE UPDATE ON coord_consents
WHEN NEW.withdrawn_at IS NOT NULL AND EXISTS (SELECT 1 FROM coord_identities WHERE rid = OLD.rid
  AND status = 'revoked')
BEGIN
  SELECT RAISE(ABORT, 'coord_consents: a revoked identity withdraws nothing');
END;

-- Replacing 0008's rule (F15, decided 2026-12-16 and 2026-12-18): a consent is given to the undecided head version, as
-- before, or, for publication only, to a version with an 'accept' decision when no later version of its subject has
-- been accepted. Never to a version decided 'revise' or 'reject', nor to a superseded version never accepted.
DROP TRIGGER coord_consents_open;

CREATE TRIGGER coord_consents_open BEFORE INSERT ON coord_consents
WHEN NOT ((NOT EXISTS (SELECT 1 FROM coord_versions AS v JOIN coord_versions AS later
      ON later.subject_id = v.subject_id AND later.n > v.n WHERE v.id = NEW.version_id)
    AND NOT EXISTS (SELECT 1 FROM coord_decisions WHERE version_id = NEW.version_id))
  OR (NEW.purpose = 'publication'
    AND EXISTS (SELECT 1 FROM coord_decisions WHERE version_id = NEW.version_id AND outcome = 'accept')
    AND NOT EXISTS (SELECT 1 FROM coord_versions AS v JOIN coord_versions AS later ON later.subject_id = v.subject_id
      AND later.n > v.n JOIN coord_decisions AS ld ON ld.version_id = later.id AND ld.outcome = 'accept'
      WHERE v.id = NEW.version_id)))
BEGIN
  SELECT RAISE(ABORT, 'coord_consents: consent is given to the undecided head, or to the latest accepted version');
END;

-- j. Read-only integrity findings (rechecks): an executor of the kind holding artifact_snapshot read a current
-- verification's snapshot again. n numbers a verification's findings 1, 2, ... in order. 'intact': the same file, at the
-- same revision, with the declared digest and size, still protected (the evidence fields equal the verification's).
-- 'uncertain' (decided 2026-12-18): an answer that left integrity in doubt without establishing loss, with its reason
-- code (config.js COORD.integrity.uncertain) and no evidence; it blocks a new publication until a later intact finding,
-- and ends nothing. Written by one effect_observe event of the verification's snapshot effect that names no attempt and
-- no verification (so it never consumes the one invalidation the verification may have). A finding creates no
-- verification and changes no evidence, review or decision. A pure transient failure (timeout, outage, rate limit)
-- records nothing; a definitive one is an invalidation (0010).
CREATE TABLE coord_artifact_rechecks (
  event TEXT NOT NULL PRIMARY KEY REFERENCES coord_events (id),
  verification_id TEXT NOT NULL REFERENCES coord_artifact_verifications (id),
  n INTEGER NOT NULL CHECK (n >= 1),
  executor TEXT NOT NULL REFERENCES coord_executors (id),
  outcome TEXT NOT NULL CHECK (outcome IN ('intact', 'uncertain')),
  reason TEXT CHECK (reason IS NULL OR (length(reason) BETWEEN 1 AND 32 AND reason NOT GLOB '*[^a-z_]*')),
  snapshot_ref TEXT,
  snapshot_revision TEXT,
  snapshot_sha256 TEXT,
  snapshot_bytes INTEGER,
  checked_at INTEGER NOT NULL CHECK (checked_at >= 0),
  CHECK ((outcome = 'intact') = (reason IS NULL)),
  CHECK (CASE outcome WHEN 'intact' THEN snapshot_ref IS NOT NULL AND snapshot_revision IS NOT NULL
      AND snapshot_sha256 IS NOT NULL AND snapshot_bytes IS NOT NULL
    ELSE snapshot_ref IS NULL AND snapshot_revision IS NULL AND snapshot_sha256 IS NULL AND snapshot_bytes IS NULL END)
) STRICT;

CREATE UNIQUE INDEX coord_artifact_rechecks_verification ON coord_artifact_rechecks (verification_id, n);

CREATE TRIGGER coord_artifact_rechecks_insert_fresh BEFORE INSERT ON coord_artifact_rechecks
WHEN EXISTS (SELECT 1 FROM coord_artifact_rechecks WHERE event = NEW.event
  OR (verification_id = NEW.verification_id AND n = NEW.n))
BEGIN
  SELECT RAISE(ABORT, 'coord_artifact_rechecks: the event or the finding number already recorded');
END;

CREATE TRIGGER coord_artifact_rechecks_insert_matches BEFORE INSERT ON coord_artifact_rechecks
WHEN NOT EXISTS (SELECT 1 FROM coord_events AS e
  JOIN coord_artifact_verifications AS h ON h.id = NEW.verification_id
  JOIN coord_executor_types AS t ON t.executor = e.actor AND t.type = 'artifact_snapshot'
  WHERE e.id = NEW.event AND e.action = 'effect_observe' AND e.effect_id IS h.effect_id AND e.attempt_id IS NULL
    AND e.verification_id IS NULL AND e.publication_id IS NULL AND e.actor IS NEW.executor AND e.kind IS h.kind
    AND e.at IS NEW.checked_at AND h.invalidated_at IS NULL
    AND NEW.n IS 1 + (SELECT count(*) FROM coord_artifact_rechecks WHERE verification_id = NEW.verification_id)
    AND (NEW.outcome IS 'uncertain' OR (NEW.snapshot_ref IS h.snapshot_ref
      AND NEW.snapshot_revision IS h.snapshot_revision AND NEW.snapshot_sha256 IS h.expected_sha256
      AND NEW.snapshot_bytes IS h.expected_bytes)))
BEGIN
  SELECT RAISE(ABORT, 'coord_artifact_rechecks: a finding on a current verification, next in order, by its observation');
END;

CREATE TRIGGER coord_artifact_rechecks_fixed BEFORE UPDATE ON coord_artifact_rechecks
BEGIN
  SELECT RAISE(ABORT, 'coord_artifact_rechecks: never changed');
END;

CREATE TRIGGER coord_artifact_rechecks_no_delete BEFORE DELETE ON coord_artifact_rechecks
BEGIN
  SELECT RAISE(ABORT, 'coord_artifact_rechecks: never deleted');
END;

-- k. Effects (0009 §4.3, refinements 1 to 3 and 6): the publication and verification of a share or unshare, and the
-- generation of a projection_sync. Fixed with the rest of the effect.
ALTER TABLE coord_effects ADD COLUMN publication_id TEXT REFERENCES coord_publications (id);
ALTER TABLE coord_effects ADD COLUMN verification_id TEXT REFERENCES coord_artifact_verifications (id);
ALTER TABLE coord_effects ADD COLUMN generation INTEGER CHECK (generation IS NULL OR generation >= 1);

CREATE UNIQUE INDEX coord_effects_generation ON coord_effects (kind, generation) WHERE generation IS NOT NULL;
CREATE INDEX coord_effects_target ON coord_effects (locator) WHERE locator IS NOT NULL;

INSERT INTO coord_effect_producers (type, action) VALUES ('projection_sync', 'publication_request'),
  ('projection_sync', 'publication_withdraw'), ('projection_sync', 'consent_withdraw'),
  ('projection_sync', 'effect_observe'), ('projection_sync', 'projection_refresh'),
  ('snapshot_share', 'publication_request'), ('snapshot_unshare', 'publication_request'),
  ('snapshot_unshare', 'publication_withdraw'), ('snapshot_unshare', 'consent_withdraw'),
  ('snapshot_unshare', 'effect_observe');

CREATE TRIGGER coord_effects_scope_fixed BEFORE UPDATE ON coord_effects
WHEN NEW.publication_id IS NOT OLD.publication_id OR NEW.verification_id IS NOT OLD.verification_id
  OR NEW.generation IS NOT OLD.generation
BEGIN
  SELECT RAISE(ABORT, 'coord_effects: only the lifecycle fields change');
END;

CREATE TRIGGER coord_effects_generation_fresh BEFORE INSERT ON coord_effects
WHEN NEW.generation IS NOT NULL AND EXISTS (SELECT 1 FROM coord_effects WHERE kind = NEW.kind
  AND generation = NEW.generation)
BEGIN
  SELECT RAISE(ABORT, 'coord_effects: the generation already has its sync');
END;

-- The shape of each type's new fields. A share or unshare names its publication, the verification whose snapshot it
-- concerns, and that snapshot as its locator with its digest and size (no media type); a sync names a generation
-- exactly when its producing action changes publications or refreshes the projection (a sync of another registered
-- producer, a LABELLED test action only, has none), and that generation is the one its own event wrote.
CREATE TRIGGER coord_effects_publication_shape BEFORE INSERT ON coord_effects
WHEN NOT (CASE NEW.type
  WHEN 'artifact_snapshot' THEN NEW.publication_id IS NULL AND NEW.verification_id IS NULL AND NEW.generation IS NULL
  WHEN 'projection_sync' THEN NEW.publication_id IS NULL AND NEW.verification_id IS NULL
    AND EXISTS (SELECT 1 FROM coord_events AS e WHERE e.id = NEW.create_event
      AND (NEW.generation IS NOT NULL) = (e.action IN ('publication_request', 'publication_withdraw',
        'consent_withdraw', 'effect_observe', 'projection_refresh')))
    AND (NEW.generation IS NULL OR EXISTS (SELECT 1 FROM coord_projection_generations AS g
      WHERE g.kind = NEW.kind AND g.generation = NEW.generation AND g.create_event = NEW.create_event))
  ELSE NEW.publication_id IS NOT NULL AND NEW.verification_id IS NOT NULL AND NEW.generation IS NULL
    AND NEW.project_id IS NOT NULL AND NEW.subject_id IS NOT NULL AND NEW.version_id IS NOT NULL
    AND NEW.artifact IS NOT NULL AND NEW.locator IS NOT NULL AND NEW.expected_sha256 IS NOT NULL
    AND NEW.expected_bytes IS NOT NULL AND NEW.media_type IS NULL END)
BEGIN
  SELECT RAISE(ABORT, 'coord_effects: a publication or generation field outside its type''s shape');
END;

-- A share or unshare is scoped through its publication: the publication's kind, project, subject and version; one of
-- its evidence verifications, with that verification's reference, snapshot, digest and size; files exposed. A share
-- only from the event that opened the publication, while it is live; an unshare only from the event that ended it.
CREATE TRIGGER coord_effects_publication_scope BEFORE INSERT ON coord_effects
WHEN NEW.type IN ('snapshot_share', 'snapshot_unshare') AND NOT EXISTS (SELECT 1 FROM coord_publications AS l
  JOIN coord_publication_evidence AS pe ON pe.request_event = l.request_event AND pe.verification_id = NEW.verification_id
  JOIN coord_artifact_verifications AS h ON h.id = pe.verification_id
  WHERE l.id = NEW.publication_id AND l.kind = NEW.kind AND l.exposure = 'listing_with_files'
    AND l.project_id = NEW.project_id AND l.subject_id = NEW.subject_id AND l.version_id = NEW.version_id
    AND h.version_id = l.version_id AND h.artifact = NEW.artifact AND h.snapshot_ref = NEW.locator
    AND h.expected_sha256 = NEW.expected_sha256 AND h.expected_bytes = NEW.expected_bytes
    AND CASE NEW.type WHEN 'snapshot_share' THEN l.request_event = NEW.create_event AND l.ended_at IS NULL
      ELSE l.end_event = NEW.create_event END)
BEGIN
  SELECT RAISE(ABORT, 'coord_effects: a share or unshare matches its publication, evidence and event');
END;

-- Replacing 0009's rule: a new effect matches its creating event (an action registered as a producer of its type, in
-- its kind, at its time), and an effect that names a version names that version's subject and project, of its kind,
-- and so does the event; except a share or unshare, scoped through its publication by the rule above (its event may
-- open one version's publication and end another's, or be an observation). Every other condition as in 0009.
DROP TRIGGER coord_effects_insert_matches;

CREATE TRIGGER coord_effects_insert_matches BEFORE INSERT ON coord_effects
WHEN NOT EXISTS (SELECT 1 FROM coord_events AS e
  JOIN coord_effect_producers AS r ON r.type = NEW.type AND r.action = e.action
  WHERE e.id = NEW.create_event AND e.kind IS NEW.kind AND e.at IS NEW.created_at
    AND (NEW.version_id IS NULL OR NEW.type IN ('snapshot_share', 'snapshot_unshare')
      OR (e.version_id IS NEW.version_id AND e.project_id IS NEW.project_id
      AND EXISTS (SELECT 1 FROM coord_versions AS v JOIN coord_subjects AS s ON s.id = v.subject_id
        JOIN coord_projects AS p ON p.id = s.project_id
        WHERE v.id = NEW.version_id AND v.subject_id IS NEW.subject_id AND s.project_id IS NEW.project_id
          AND p.kind = NEW.kind))))
BEGIN
  SELECT RAISE(ABORT, 'coord_effects: a new effect matches a producing event and its scope');
END;

-- Replacing 0009's rule (F10, the removal-only exception): an executor's event creates no effect, except that its
-- invalidation of a verification (an observation naming the verification and no attempt) that ended the live
-- publication counting it, for integrity, writes that publication's unshares and its generation's sync. Never a
-- share, a snapshot or another publication's effect.
DROP TRIGGER coord_effects_not_by_executor;

CREATE TRIGGER coord_effects_not_by_executor BEFORE INSERT ON coord_effects
WHEN EXISTS (SELECT 1 FROM coord_events AS e JOIN coord_executors AS x ON x.id = e.actor WHERE e.id = NEW.create_event)
  AND NOT (NEW.type IN ('snapshot_unshare', 'projection_sync') AND EXISTS (SELECT 1 FROM coord_events AS e
    JOIN coord_publications AS l ON l.end_event = e.id AND l.id = e.publication_id AND l.end_reason = 'integrity'
    WHERE e.id = NEW.create_event AND e.action = 'effect_observe' AND e.verification_id IS NOT NULL
      AND e.attempt_id IS NULL AND (NEW.type = 'projection_sync' OR NEW.publication_id IS l.id)))
BEGIN
  SELECT RAISE(ABORT, 'coord_effects: an executor creates no effect but its integrity ending''s removals');
END;

-- 0009's staged refusal of shares and unshares is replaced by the two rules above.
DROP TRIGGER coord_effects_staged;

-- l. Execution of publication effects (008F Phase A §11.3, §11.4). An attempt starts only while its effect applies,
-- and never beside an operation in flight on the same target:
--   snapshot_share    its publication live and currently eligible by standing (every sealed consenter active and
--                     unrestricted in the kind; decided 2026-12-18: a share waits meanwhile) and its verification
--                     current; no other share or unshare of the snapshot claimed or unknown, and no unshare of it
--                     blocked (the removal direction goes first)
--   snapshot_unshare  its publication ended and no live publication counting the verification; no share of the
--                     snapshot claimed or unknown
--   projection_sync   with a generation: the kind's latest, and no other sync of a generation claimed or unknown
CREATE TRIGGER coord_effect_attempts_publication BEFORE INSERT ON coord_effect_attempts
WHEN EXISTS (SELECT 1 FROM coord_effects AS f WHERE f.id = NEW.effect_id AND NOT CASE f.type
  WHEN 'snapshot_share' THEN EXISTS (SELECT 1 FROM coord_publications AS l WHERE l.id = f.publication_id
      AND l.ended_at IS NULL)
    AND NOT EXISTS (SELECT 1 FROM coord_publications AS sl JOIN coord_publication_evidence AS pe
      ON pe.request_event = sl.request_event JOIN coord_consents AS c ON c.id = pe.consent_id
      JOIN coord_identities AS i ON i.rid = c.rid WHERE sl.id = f.publication_id
      AND (i.status <> 'active' OR EXISTS (SELECT 1 FROM coord_kind_restrictions AS x WHERE x.rid = c.rid
        AND x.kind = sl.kind AND x.lifted_at IS NULL)))
    AND EXISTS (SELECT 1 FROM coord_artifact_verifications AS h WHERE h.id = f.verification_id
      AND h.invalidated_at IS NULL)
    AND NOT EXISTS (SELECT 1 FROM coord_effects AS o WHERE o.locator = f.locator AND o.id <> f.id
      AND o.type IN ('snapshot_share', 'snapshot_unshare')
      AND (o.state IN ('claimed', 'unknown') OR (o.type = 'snapshot_unshare' AND o.state = 'blocked')))
  WHEN 'snapshot_unshare' THEN EXISTS (SELECT 1 FROM coord_publications AS l WHERE l.id = f.publication_id
      AND l.ended_at IS NOT NULL)
    AND NOT EXISTS (SELECT 1 FROM coord_publication_evidence AS pe JOIN coord_publications AS l
      ON l.request_event = pe.request_event WHERE pe.verification_id = f.verification_id AND l.ended_at IS NULL)
    AND NOT EXISTS (SELECT 1 FROM coord_effects AS o WHERE o.locator = f.locator AND o.id <> f.id
      AND o.type = 'snapshot_share' AND o.state IN ('claimed', 'unknown'))
  WHEN 'projection_sync' THEN f.generation IS NULL OR (f.generation = (SELECT max(generation)
      FROM coord_projection_generations WHERE kind = f.kind)
    AND NOT EXISTS (SELECT 1 FROM coord_effects AS o WHERE o.kind = f.kind AND o.type = 'projection_sync'
      AND o.generation IS NOT NULL AND o.id <> f.id AND o.state IN ('claimed', 'unknown')))
  ELSE 1 END)
BEGIN
  SELECT RAISE(ABORT, 'coord_effect_attempts: a publication effect is applicable and its target is free');
END;

-- A done share, unshare or sync is reopened by an observation (0009) only while it still applies: a share while its
-- publication is live and currently eligible by standing and its verification current; an unshare while its publication has ended and no live
-- publication counts its verification; a sync of a generation while that generation is the kind's latest.
CREATE TRIGGER coord_effects_reopen_applicable BEFORE UPDATE ON coord_effects
WHEN OLD.state = 'done' AND NEW.state = 'pending' AND NOT CASE OLD.type
  WHEN 'snapshot_share' THEN EXISTS (SELECT 1 FROM coord_publications AS l WHERE l.id = OLD.publication_id
      AND l.ended_at IS NULL)
    AND NOT EXISTS (SELECT 1 FROM coord_publications AS sl JOIN coord_publication_evidence AS pe
      ON pe.request_event = sl.request_event JOIN coord_consents AS c ON c.id = pe.consent_id
      JOIN coord_identities AS i ON i.rid = c.rid WHERE sl.id = OLD.publication_id
      AND (i.status <> 'active' OR EXISTS (SELECT 1 FROM coord_kind_restrictions AS x WHERE x.rid = c.rid
        AND x.kind = sl.kind AND x.lifted_at IS NULL)))
    AND EXISTS (SELECT 1 FROM coord_artifact_verifications AS h WHERE h.id = OLD.verification_id
      AND h.invalidated_at IS NULL)
  WHEN 'snapshot_unshare' THEN EXISTS (SELECT 1 FROM coord_publications AS l WHERE l.id = OLD.publication_id
      AND l.ended_at IS NOT NULL)
    AND NOT EXISTS (SELECT 1 FROM coord_publication_evidence AS pe JOIN coord_publications AS l
      ON l.request_event = pe.request_event WHERE pe.verification_id = OLD.verification_id AND l.ended_at IS NULL)
  WHEN 'projection_sync' THEN OLD.generation IS NULL OR OLD.generation = (SELECT max(generation)
    FROM coord_projection_generations WHERE kind = OLD.kind)
  ELSE 1 END
BEGIN
  SELECT RAISE(ABORT, 'coord_effects: a done effect reopens only while it applies');
END;

-- m. The generation a sync observed: what the relay built and wrote (a succeeded attempt) or found (an observation).
ALTER TABLE coord_effect_attempts ADD COLUMN observed_generation INTEGER
  CHECK (observed_generation IS NULL OR observed_generation >= 1);
ALTER TABLE coord_effect_observations ADD COLUMN observed_generation INTEGER
  CHECK (observed_generation IS NULL OR observed_generation >= 1);

-- A sync of a generation succeeds only with the generation it wrote: at least its own, at most the kind's latest, and
-- the content-addressed document as its reference. No other attempt names a generation.
CREATE TRIGGER coord_effect_attempts_generation BEFORE UPDATE ON coord_effect_attempts
WHEN NOT (CASE WHEN EXISTS (SELECT 1 FROM coord_effects WHERE id = OLD.effect_id AND type = 'projection_sync'
    AND generation IS NOT NULL)
  THEN CASE WHEN NEW.outcome = 'succeeded' THEN NEW.observed_generation IS NOT NULL
      AND NEW.observed_generation >= (SELECT generation FROM coord_effects WHERE id = OLD.effect_id)
      AND NEW.observed_generation <= (SELECT max(g.generation) FROM coord_projection_generations AS g
        JOIN coord_effects AS f ON f.kind = g.kind WHERE f.id = OLD.effect_id)
      AND substr(NEW.external_ref, 1, 7) IS 'sha256:' AND length(NEW.external_ref) = 71
      AND substr(NEW.external_ref, 8) NOT GLOB '*[^0-9a-f]*'
    ELSE NEW.observed_generation IS NULL END
  ELSE NEW.observed_generation IS NULL END)
BEGIN
  SELECT RAISE(ABORT, 'coord_effect_attempts: a generation''s sync succeeds with the generation it wrote');
END;

-- An observation of a sync of a generation finds it present only at that generation or later (at most the kind's
-- latest); another finding may name what it found. No other observation names a generation.
CREATE TRIGGER coord_effect_observations_generation BEFORE INSERT ON coord_effect_observations
WHEN NOT (CASE WHEN EXISTS (SELECT 1 FROM coord_effects WHERE id = NEW.effect_id AND type = 'projection_sync'
    AND generation IS NOT NULL)
  THEN CASE NEW.result
    WHEN 'present' THEN NEW.observed_generation IS NOT NULL
      AND NEW.observed_generation >= (SELECT generation FROM coord_effects WHERE id = NEW.effect_id)
      AND NEW.observed_generation <= (SELECT max(g.generation) FROM coord_projection_generations AS g
        JOIN coord_effects AS f ON f.kind = g.kind WHERE f.id = NEW.effect_id)
    WHEN 'absent' THEN NEW.observed_generation IS NULL
    ELSE 1 END
  ELSE NEW.observed_generation IS NULL END)
BEGIN
  SELECT RAISE(ABORT, 'coord_effect_observations: a sync is present only at its generation or later');
END;

INSERT INTO coord_schema (version) VALUES (11);
