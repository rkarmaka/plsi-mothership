-- 0012: corrections from the 009A foundation audit (contracts/COORD.md §4.11, §4.13; 009B, decided 2026-12-18). 0001 to
-- 0011 are unchanged. It registers no kind, and nothing here is reachable from a route.
--
-- C1. An unshare removes public access from an ended publication's snapshot unless access is legitimately authorized
-- now: a live publication exposing files ('listing_with_files') counts its verification. 0011 kept it inapplicable
-- while any live publication counted the verification, so a replacement published as a listing (no files) left the
-- snapshot public for good.
-- H1. An unshare is a mandatory removal. A steward never cancels one; the kernel cancels one at its claim, as
-- inapplicable, only while such a publication counts its verification. A removal that failed, was cancelled, or is
-- blocked with its attempts spent stays an obligation while removal is still required and no other unshare of the
-- snapshot carries it: a steward of the kind reissues it (removal_reissue) as a new unshare with its own attempts; the
-- old one is kept, with its attempts and observations, as history.
-- H2 (reversing 008F.4 §13.3). While a verification a live publication sealed has an unresolved 'uncertain' finding
-- (its latest), the publication is not currently eligible: a share attempt does not start, a done share is not
-- reopened, and a steward may end it as 'ineligible'. Serving and the projection leave it out (application code). The
-- verification, the acceptance and the publication record are untouched.
-- M2. A supersession ending is tied to the request that writes it: an ending by a publication_request whose event has
-- already opened a publication or ended another is refused, so an UPDATE OR REPLACE can neither misattribute a
-- supersession nor, through the REPLACE resolution (which deletes a row without firing its DELETE trigger), remove the
-- publication that event really superseded. (0011's comment on that branch, "the new publication's rule checks the
-- version", holds only for an ending written before that insert.)
-- Consent. A publication seals at least one consent: every publishing domain requires someone's (coord-domains.js).
--
-- Integrity rules for application SQL, not an authorization boundary: whoever can write the database can drop them. As
-- in 0002 to 0011, each insert rule refuses a taken key before conflict resolution runs. They cannot require that an
-- event has all its effects; the runner's post-conditions do that. Five earlier rules are replaced (DROP TRIGGER, then
-- CREATE TRIGGER with the same name, every unrelated condition kept): 0009's coord_events_execution_shape, and 0011's
-- coord_effects_publication_scope, coord_effect_attempts_publication, coord_effects_reopen_applicable and
-- coord_publications_end_matches. Three rules are new.

-- a. Precondition, before anything changes: the store is exactly at version 11.
INSERT INTO coord_assert (ok) SELECT count(*) = 11 AND max(version) = 11 FROM coord_schema;

-- b. The action of 009B (COORD §10), and the producer of its one effect type.
INSERT INTO coord_actions (action) VALUES ('removal_reissue');
INSERT INTO coord_effect_producers (type, action) VALUES ('snapshot_unshare', 'removal_reissue');

-- c. Replacing 0009's rule: removal_reissue names the unshare it reissues (effect_id) and is a steward action, by a
-- research identity in a kind under a steward grant it records. Every other condition as in 0009.
DROP TRIGGER coord_events_execution_shape;

CREATE TRIGGER coord_events_execution_shape BEFORE INSERT ON coord_events
WHEN NOT ((EXISTS (SELECT 1 FROM coord_executors WHERE id = NEW.actor))
    = (NEW.action IN ('effect_claim', 'effect_report', 'effect_observe'))
  AND (NEW.executor_id IS NOT NULL) = (NEW.action IN ('executor_create', 'executor_revoke', 'effect_claim',
    'effect_report', 'effect_observe'))
  AND (NEW.effect_id IS NOT NULL) = (NEW.action IN ('effect_claim', 'effect_report', 'effect_observe', 'effect_cancel',
    'effect_requeue', 'removal_reissue'))
  AND (NEW.attempt_id IS NULL OR NEW.action IN ('effect_claim', 'effect_report', 'effect_observe'))
  AND CASE WHEN NEW.action IN ('effect_claim', 'effect_report', 'effect_observe')
    THEN NEW.executor_id IS NEW.actor AND NEW.subject IS NULL AND NEW.role IS NULL AND NEW.code_id IS NULL
      AND NEW.grant_id IS NULL AND NEW.commitment IS NULL
      AND (NEW.attempt_id IS NOT NULL OR NEW.action IS NOT 'effect_report')
      AND EXISTS (SELECT 1 FROM coord_executors AS x WHERE x.id = NEW.actor AND x.kind IS NEW.kind
        AND x.revoked_at IS NULL AND NEW.at < x.expires_at)
    WHEN NEW.action IN ('executor_create', 'executor_revoke', 'effect_cancel', 'effect_requeue', 'removal_reissue')
    THEN NEW.actor GLOB 'r_*' AND NEW.kind IS NOT NULL AND NEW.subject IS NULL AND NEW.role IS 'steward'
      AND NEW.grant_id IS NOT NULL AND NEW.code_id IS NULL AND NEW.commitment IS NULL
      AND NEW.executor_id IS NOT NEW.actor
    ELSE 1 END)
BEGIN
  SELECT RAISE(ABORT, 'coord_events: an execution field or actor outside its action''s shape');
END;

-- d. Replacing 0011's rule: an unshare also comes from a removal_reissue naming an unshare of the same ended
-- publication and verification (the rule below checks the rest). Every other condition as in 0011.
DROP TRIGGER coord_effects_publication_scope;

CREATE TRIGGER coord_effects_publication_scope BEFORE INSERT ON coord_effects
WHEN NEW.type IN ('snapshot_share', 'snapshot_unshare') AND NOT EXISTS (SELECT 1 FROM coord_publications AS l
  JOIN coord_publication_evidence AS pe ON pe.request_event = l.request_event AND pe.verification_id = NEW.verification_id
  JOIN coord_artifact_verifications AS h ON h.id = pe.verification_id
  WHERE l.id = NEW.publication_id AND l.kind = NEW.kind AND l.exposure = 'listing_with_files'
    AND l.project_id = NEW.project_id AND l.subject_id = NEW.subject_id AND l.version_id = NEW.version_id
    AND h.version_id = l.version_id AND h.artifact = NEW.artifact AND h.snapshot_ref = NEW.locator
    AND h.expected_sha256 = NEW.expected_sha256 AND h.expected_bytes = NEW.expected_bytes
    AND CASE NEW.type WHEN 'snapshot_share' THEN l.request_event = NEW.create_event AND l.ended_at IS NULL
      ELSE l.end_event = NEW.create_event OR (l.ended_at IS NOT NULL AND EXISTS (SELECT 1 FROM coord_events AS e
        JOIN coord_effects AS o ON o.id = e.effect_id WHERE e.id = NEW.create_event AND e.action = 'removal_reissue'
        AND o.type = 'snapshot_unshare' AND o.publication_id = l.id AND o.verification_id = NEW.verification_id)) END)
BEGIN
  SELECT RAISE(ABORT, 'coord_effects: a share or unshare matches its publication, evidence and event');
END;

-- e. A reissued removal (new): its event, by an effective steward of the kind under the grant it records, names an
-- unshare of the same kind, publication and verification whose outcome is settled (failed, cancelled or blocked; the
-- application also requires a blocked one to have spent its attempts), whose removal is still required (no live
-- publication exposing files counts the verification), and that no other unshare carries, decided by structure and
-- never by creation times: it was not reissued before, no later ending (a publication with a greater closed_gen, the
-- kind's generation sequence) wrote an unshare of the verification, and no other unshare of it is pending, claimed or
-- unknown, in any order (the application also counts a blocked one with attempts left).
CREATE TRIGGER coord_effects_reissue_matches BEFORE INSERT ON coord_effects
WHEN EXISTS (SELECT 1 FROM coord_events AS e WHERE e.id = NEW.create_event AND e.action = 'removal_reissue')
  AND NOT EXISTS (SELECT 1 FROM coord_events AS e JOIN coord_effects AS o ON o.id = e.effect_id
    WHERE e.id = NEW.create_event AND NEW.type = 'snapshot_unshare' AND o.type = 'snapshot_unshare'
      AND o.kind = NEW.kind AND e.kind IS NEW.kind AND o.publication_id = NEW.publication_id
      AND o.verification_id = NEW.verification_id AND o.locator = NEW.locator
      AND o.state IN ('failed', 'cancelled', 'blocked')
      AND EXISTS (SELECT 1 FROM coord_effective_roles AS g WHERE g.grant_id = e.grant_id AND g.rid = e.actor
        AND g.role = 'steward' AND g.kind = NEW.kind)
      AND NOT EXISTS (SELECT 1 FROM coord_publication_evidence AS pe JOIN coord_publications AS l
        ON l.request_event = pe.request_event WHERE pe.verification_id = NEW.verification_id AND l.ended_at IS NULL
        AND l.exposure = 'listing_with_files')
      AND NOT EXISTS (SELECT 1 FROM coord_effects AS r JOIN coord_events AS re ON re.id = r.create_event
        WHERE r.verification_id = o.verification_id AND re.action = 'removal_reissue' AND re.effect_id = o.id)
      AND NOT EXISTS (SELECT 1 FROM coord_effects AS r JOIN coord_publications AS lr ON lr.id = r.publication_id
        JOIN coord_publications AS lo ON lo.id = o.publication_id WHERE r.type = 'snapshot_unshare'
        AND r.verification_id = o.verification_id AND lr.closed_gen > lo.closed_gen)
      AND NOT EXISTS (SELECT 1 FROM coord_effects AS r WHERE r.type = 'snapshot_unshare'
        AND r.verification_id = o.verification_id AND r.id <> o.id AND r.state IN ('pending', 'claimed', 'unknown')))
BEGIN
  SELECT RAISE(ABORT, 'coord_effects: a reissued removal names an open removal of its scope');
END;

-- f. A mandatory removal is never cancelled by a steward (new): an unshare becomes cancelled only at its claim, as
-- inapplicable, while a live publication exposing files counts its verification.
CREATE TRIGGER coord_effects_removal_kept BEFORE UPDATE ON coord_effects
WHEN OLD.type = 'snapshot_unshare' AND NEW.state = 'cancelled' AND OLD.state <> 'cancelled'
  AND NOT (NEW.result IS 'inapplicable' AND EXISTS (SELECT 1 FROM coord_publication_evidence AS pe
    JOIN coord_publications AS l ON l.request_event = pe.request_event WHERE pe.verification_id = OLD.verification_id
    AND l.ended_at IS NULL AND l.exposure = 'listing_with_files'))
BEGIN
  SELECT RAISE(ABORT, 'coord_effects: a mandatory removal is cancelled only while access to its snapshot is authorized');
END;

-- g. Replacing 0011's rule: a share attempt also needs every verification its publication sealed free of an unresolved
-- uncertain finding (H2); an unshare attempt is refused only while a live publication exposing files counts the
-- verification (C1). Every other condition as in 0011.
--   snapshot_share    its publication live, currently eligible by standing (every sealed consenter active and
--                     unrestricted in the kind) and by integrity (no sealed verification whose latest finding is
--                     uncertain), and its verification current; no other share or unshare of the snapshot claimed or
--                     unknown, and no unshare of it blocked
--   snapshot_unshare  its publication ended and no live publication exposing files counting the verification; no share
--                     of the snapshot claimed or unknown
--   projection_sync   with a generation: the kind's latest, and no other sync of a generation claimed or unknown
DROP TRIGGER coord_effect_attempts_publication;

CREATE TRIGGER coord_effect_attempts_publication BEFORE INSERT ON coord_effect_attempts
WHEN EXISTS (SELECT 1 FROM coord_effects AS f WHERE f.id = NEW.effect_id AND NOT CASE f.type
  WHEN 'snapshot_share' THEN EXISTS (SELECT 1 FROM coord_publications AS l WHERE l.id = f.publication_id
      AND l.ended_at IS NULL)
    AND NOT EXISTS (SELECT 1 FROM coord_publications AS sl JOIN coord_publication_evidence AS pe
      ON pe.request_event = sl.request_event JOIN coord_consents AS c ON c.id = pe.consent_id
      JOIN coord_identities AS i ON i.rid = c.rid WHERE sl.id = f.publication_id
      AND (i.status <> 'active' OR EXISTS (SELECT 1 FROM coord_kind_restrictions AS x WHERE x.rid = c.rid
        AND x.kind = sl.kind AND x.lifted_at IS NULL)))
    AND NOT EXISTS (SELECT 1 FROM coord_publications AS ul JOIN coord_publication_evidence AS ue
      ON ue.request_event = ul.request_event WHERE ul.id = f.publication_id AND ue.verification_id IS NOT NULL
      AND (SELECT rd.outcome FROM coord_artifact_rechecks AS rd WHERE rd.verification_id = ue.verification_id
        ORDER BY rd.n DESC LIMIT 1) IS 'uncertain')
    AND EXISTS (SELECT 1 FROM coord_artifact_verifications AS h WHERE h.id = f.verification_id
      AND h.invalidated_at IS NULL)
    AND NOT EXISTS (SELECT 1 FROM coord_effects AS o WHERE o.locator = f.locator AND o.id <> f.id
      AND o.type IN ('snapshot_share', 'snapshot_unshare')
      AND (o.state IN ('claimed', 'unknown') OR (o.type = 'snapshot_unshare' AND o.state = 'blocked')))
  WHEN 'snapshot_unshare' THEN EXISTS (SELECT 1 FROM coord_publications AS l WHERE l.id = f.publication_id
      AND l.ended_at IS NOT NULL)
    AND NOT EXISTS (SELECT 1 FROM coord_publication_evidence AS pe JOIN coord_publications AS l
      ON l.request_event = pe.request_event WHERE pe.verification_id = f.verification_id AND l.ended_at IS NULL
      AND l.exposure = 'listing_with_files')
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

-- h. Replacing 0011's rule: a done share reopens only while its publication is also eligible by integrity (H2); a done
-- unshare while no live publication exposing files counts its verification (C1). Every other condition as in 0011.
DROP TRIGGER coord_effects_reopen_applicable;

CREATE TRIGGER coord_effects_reopen_applicable BEFORE UPDATE ON coord_effects
WHEN OLD.state = 'done' AND NEW.state = 'pending' AND NOT CASE OLD.type
  WHEN 'snapshot_share' THEN EXISTS (SELECT 1 FROM coord_publications AS l WHERE l.id = OLD.publication_id
      AND l.ended_at IS NULL)
    AND NOT EXISTS (SELECT 1 FROM coord_publications AS sl JOIN coord_publication_evidence AS pe
      ON pe.request_event = sl.request_event JOIN coord_consents AS c ON c.id = pe.consent_id
      JOIN coord_identities AS i ON i.rid = c.rid WHERE sl.id = OLD.publication_id
      AND (i.status <> 'active' OR EXISTS (SELECT 1 FROM coord_kind_restrictions AS x WHERE x.rid = c.rid
        AND x.kind = sl.kind AND x.lifted_at IS NULL)))
    AND NOT EXISTS (SELECT 1 FROM coord_publications AS ul JOIN coord_publication_evidence AS ue
      ON ue.request_event = ul.request_event WHERE ul.id = OLD.publication_id AND ue.verification_id IS NOT NULL
      AND (SELECT rd.outcome FROM coord_artifact_rechecks AS rd WHERE rd.verification_id = ue.verification_id
        ORDER BY rd.n DESC LIMIT 1) IS 'uncertain')
    AND EXISTS (SELECT 1 FROM coord_artifact_verifications AS h WHERE h.id = OLD.verification_id
      AND h.invalidated_at IS NULL)
  WHEN 'snapshot_unshare' THEN EXISTS (SELECT 1 FROM coord_publications AS l WHERE l.id = OLD.publication_id
      AND l.ended_at IS NOT NULL)
    AND NOT EXISTS (SELECT 1 FROM coord_publication_evidence AS pe JOIN coord_publications AS l
      ON l.request_event = pe.request_event WHERE pe.verification_id = OLD.verification_id AND l.ended_at IS NULL
      AND l.exposure = 'listing_with_files')
  WHEN 'projection_sync' THEN OLD.generation IS NULL OR OLD.generation = (SELECT max(generation)
    FROM coord_projection_generations WHERE kind = OLD.kind)
  ELSE 1 END
BEGIN
  SELECT RAISE(ABORT, 'coord_effects: a done effect reopens only while it applies');
END;

-- i. Replacing 0011's rule: a supersession ending's event has not opened a publication or ended another yet (M2); the
-- 'ineligible' ending is accepted also while a verification the publication sealed has an unresolved uncertain finding
-- (H2). Every other condition as in 0011.
DROP TRIGGER coord_publications_end_matches;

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
          AND (EXISTS (SELECT 1 FROM coord_publication_evidence AS pe JOIN coord_consents AS c ON c.id = pe.consent_id
            JOIN coord_identities AS i ON i.rid = c.rid WHERE pe.request_event = OLD.request_event
            AND (i.status <> 'active' OR EXISTS (SELECT 1 FROM coord_kind_restrictions AS x WHERE x.rid = c.rid
              AND x.kind = OLD.kind AND x.lifted_at IS NULL)))
          OR EXISTS (SELECT 1 FROM coord_publication_evidence AS ue WHERE ue.request_event = OLD.request_event
            AND ue.verification_id IS NOT NULL AND (SELECT rd.outcome FROM coord_artifact_rechecks AS rd
              WHERE rd.verification_id = ue.verification_id ORDER BY rd.n DESC LIMIT 1) IS 'uncertain'))))
      WHEN 'consent_withdraw' THEN e.publication_id IS OLD.id AND NEW.end_reason = 'consent_withdrawn'
        AND EXISTS (SELECT 1 FROM coord_publication_evidence AS pe WHERE pe.request_event = OLD.request_event
          AND pe.consent_id = e.consent_id)
      WHEN 'publication_request' THEN NEW.end_reason = 'superseded' AND e.publication_id IS NOT OLD.id
        AND EXISTS (SELECT 1 FROM coord_versions AS v JOIN coord_versions AS later ON later.subject_id = v.subject_id
          AND later.n > v.n JOIN coord_decisions AS ld ON ld.version_id = later.id AND ld.outcome = 'accept'
          WHERE v.id = OLD.version_id)
        AND NOT EXISTS (SELECT 1 FROM coord_publications AS q WHERE q.id IS NOT OLD.id
          AND (q.request_event = e.id OR q.end_event = e.id))
      WHEN 'effect_observe' THEN e.publication_id IS OLD.id AND NEW.end_reason = 'integrity'
        AND e.verification_id IS NOT NULL AND e.attempt_id IS NULL
        AND EXISTS (SELECT 1 FROM coord_publication_evidence AS pe WHERE pe.request_event = OLD.request_event
          AND pe.verification_id = e.verification_id)
        AND EXISTS (SELECT 1 FROM coord_executor_types AS t WHERE t.executor = e.actor AND t.type = 'artifact_snapshot')
      ELSE 0 END)
BEGIN
  SELECT RAISE(ABORT, 'coord_publications: an end matches an allowed event and the generation it wrote');
END;

-- j. A publication seals at least one consent (new): every publishing domain requires someone's.
CREATE TRIGGER coord_publications_consented BEFORE INSERT ON coord_publications
WHEN NEW.consents < 1
BEGIN
  SELECT RAISE(ABORT, 'coord_publications: a publication seals at least one consent');
END;

INSERT INTO coord_schema (version) VALUES (12);
