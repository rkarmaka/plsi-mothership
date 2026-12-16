-- 0008: independent scientific reviews, exact-version consent and scientific decisions (contracts/COORD.md §4.8, §10,
-- §10.1; 008E.3; 008E Phase A D-E9 to D-E12). 0001 to 0007 are unchanged. It registers no kind, and nothing here is
-- reachable from a route.
--
-- Every record here names one exact, immutable scientific version (0007) and is permanent historical evidence: nothing
-- is updated, except that a consent is withdrawn once, and nothing is deleted.
--
-- Reviews (w_). A reviewer's assessments of one version form one linear chain, written only while the version is the
-- undecided head of its subject: a first review (no predecessor), then any number of supersessions, each naming the
-- exact record it replaces, and possibly a final withdrawal, a record with no verdict. The current review of a reviewer
-- is the last record of its chain when that is not a withdrawal (coord_current_reviews). One chain per version and
-- reviewer, so one identity has at most one current review of a version however many grants it holds. A review records
-- the exact grant (kind or project, reviewer or steward) it was made under, which must be effective then and covering
-- the project; its reviewer is never the project's owner or a contributor (creator or attributed) of any version of the
-- subject (decided 2026-12-16). A recommendation is 'ok', 'revise' or 'reject'. A version has at most 25 current reviews
-- (decided 2026-12-16; config.js COORD.limits.reviews): a first review beyond them is refused, while a supersession or
-- withdrawal never adds one, so every qualifying review set fits a decision's evidence list.
--
-- Consents (n_). An identity's own consent, for one purpose ('publication'), to one version, under one
-- agreement-text version ('<name>/<n>'), given only while the version is the undecided head, by the project's owner or
-- a contributor of that exact version who is active and unrestricted in the kind. It is withdrawn once, by its own
-- consenter, by its exact id, at any later time (also after a decision or a supersession); a later consent is a new
-- record. Attribution is not consent: a contributor row grants nothing here. Consent never moves from one version to
-- another, equal digests included.
--
-- Decisions (k_). One final adjudication per version: 'accept', 'revise' or 'reject', by an identity with an effective
-- steward grant covering the project that is neither the owner nor a contributor of any version of the subject, on the
-- head version. Its event first writes the evidence it relies on (coord_decision_evidence: the current reviews and the
-- live consents it counts), then the decision row, which seals the evidence: no evidence row is written by a decision's
-- event once its decision exists. The decision records the moderation revision it was decided at (the version's review
-- records, consents and consent withdrawals, a count that only rises) and how many reviews and consents it counted. An
-- acceptance needs at least one counted review, each current, 'ok', by a distinct identity other than the decider,
-- independent and still authorized through the grant it was made under; and a version that declares no external
-- artifact (D-E9: no acceptance until 008F verifies artifacts). A decision is historical: it is never changed by a
-- later withdrawal of consent, and it is not a permission to publish.
--
-- Domain policy (the minimum number of reviews, member conflicts, which participants must consent, the accepted
-- agreement texts) is enforced by the operations (coord-domains.js); these rules enforce the kernel's minimum.
--
-- Integrity rules for application SQL, not an authorization boundary: whoever can write the database can drop them. As
-- in 0002 to 0007, each insert rule refuses a taken key before conflict resolution runs, because the REPLACE resolution
-- deletes a row without firing its DELETE trigger (recursive_triggers off). They cannot require that an event has all
-- its effects; the runner's post-conditions do that for the changes it runs. Two earlier rules are replaced (DROP
-- TRIGGER, then CREATE TRIGGER with the same name): 0007's coord_events_science_shape and coord_events_project_shape,
-- each keeping every condition it had for the actions it already covered.

-- a. Precondition, before anything changes: the store is exactly at version 7.
INSERT INTO coord_assert (ok) SELECT count(*) = 7 AND max(version) = 7 FROM coord_schema;

-- b. The actions of 008E.3 (COORD §10).
INSERT INTO coord_actions (action) VALUES ('review'), ('review_supersede'), ('review_withdraw'), ('consent_grant'),
  ('consent_withdraw'), ('decide');

-- c. Event fields: the review record, consent and decision an event creates or ends.
ALTER TABLE coord_events ADD COLUMN review_id TEXT CHECK (review_id IS NULL OR (length(review_id) = 34
  AND substr(review_id, 1, 2) = 'w_' AND substr(review_id, 3) NOT GLOB '*[^0-9a-f]*'));
ALTER TABLE coord_events ADD COLUMN consent_id TEXT CHECK (consent_id IS NULL OR (length(consent_id) = 34
  AND substr(consent_id, 1, 2) = 'n_' AND substr(consent_id, 3) NOT GLOB '*[^0-9a-f]*'));
ALTER TABLE coord_events ADD COLUMN decision_id TEXT CHECK (decision_id IS NULL OR (length(decision_id) = 34
  AND substr(decision_id, 1, 2) = 'k_' AND substr(decision_id, 3) NOT GLOB '*[^0-9a-f]*'));

-- One event creates each review record, grants each consent, withdraws it, and makes each decision; and one decision
-- event per version.
CREATE UNIQUE INDEX coord_events_review ON coord_events (review_id)
  WHERE action IN ('review', 'review_supersede', 'review_withdraw');
CREATE UNIQUE INDEX coord_events_consent ON coord_events (consent_id) WHERE action = 'consent_grant';
CREATE UNIQUE INDEX coord_events_consent_end ON coord_events (consent_id) WHERE action = 'consent_withdraw';
CREATE UNIQUE INDEX coord_events_decision ON coord_events (decision_id) WHERE action = 'decide';
CREATE UNIQUE INDEX coord_events_decided ON coord_events (version_id) WHERE action = 'decide';

CREATE TRIGGER coord_events_adjudication_fresh BEFORE INSERT ON coord_events
WHEN EXISTS (SELECT 1 FROM coord_events
  WHERE (action IN ('review', 'review_supersede', 'review_withdraw')
      AND NEW.action IN ('review', 'review_supersede', 'review_withdraw') AND review_id = NEW.review_id)
    OR (action = 'consent_grant' AND NEW.action = 'consent_grant' AND consent_id = NEW.consent_id)
    OR (action = 'consent_withdraw' AND NEW.action = 'consent_withdraw' AND consent_id = NEW.consent_id)
    OR (action = 'decide' AND NEW.action = 'decide' AND (decision_id = NEW.decision_id OR version_id = NEW.version_id)))
BEGIN
  SELECT RAISE(ABORT, 'coord_events: a review, consent or decision already recorded');
END;

-- The shape of each scientific event, replacing 0007's rule; for subject_create and version_create every condition is
-- as before. Each 008E.3 event is by a research identity, in a kind scope, names the version and no identity subject,
-- code or commitment: a review record names itself (review_id), a consent itself (consent_id), a decision itself
-- (decision_id). A review or supersession and a consent grant carry the version's digest; a review or supersession and
-- a decision carry the grant they act under and its role (a decision: steward); a withdrawal carries neither.
DROP TRIGGER coord_events_science_shape;

CREATE TRIGGER coord_events_science_shape BEFORE INSERT ON coord_events
WHEN NOT ((NEW.subject_id IS NOT NULL) = (NEW.action IN ('subject_create', 'version_create'))
  AND (NEW.version_id IS NOT NULL) = (NEW.action IN ('subject_create', 'version_create', 'review', 'review_supersede',
    'review_withdraw', 'consent_grant', 'consent_withdraw', 'decide'))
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
    ELSE 1 END)
BEGIN
  SELECT RAISE(ABORT, 'coord_events: a scientific field or actor outside its action''s shape');
END;

-- The project shape, replacing 0007's rule. project_id belongs to the project actions, now including the six 008E.3
-- actions, whose other fields the rule above decides; for every earlier action every condition is as before.
DROP TRIGGER coord_events_project_shape;

CREATE TRIGGER coord_events_project_shape BEFORE INSERT ON coord_events
WHEN NOT ((NEW.project_id IS NOT NULL) = (NEW.action IN ('project_create', 'member_offer', 'offer_cancel',
    'member_join', 'member_leave', 'member_remove', 'project_code_issue', 'project_code_cancel', 'project_role_grant',
    'project_role_revoke', 'project_role_renounce', 'subject_create', 'version_create', 'review', 'review_supersede',
    'review_withdraw', 'consent_grant', 'consent_withdraw', 'decide'))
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
      'consent_grant', 'consent_withdraw', 'decide') THEN 1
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

-- d. Tables. Review records: a review or supersession has a verdict, the exact grant it was made under and that
-- grant's role; a withdrawal has none of the three and always follows a review. supersedes names the exact record a
-- record follows; no record is followed twice, and each reviewer has one first record per version.
CREATE TABLE coord_reviews (
  id TEXT NOT NULL PRIMARY KEY
    CHECK (length(id) = 34 AND substr(id, 1, 2) = 'w_' AND substr(id, 3) NOT GLOB '*[^0-9a-f]*'),
  version_id TEXT NOT NULL REFERENCES coord_versions (id),
  reviewer TEXT NOT NULL REFERENCES coord_identities (rid),
  verdict TEXT CHECK (verdict IS NULL OR verdict IN ('ok', 'revise', 'reject')),
  grant_id TEXT CHECK (grant_id IS NULL
    OR (length(grant_id) = 34 AND substr(grant_id, 1, 2) = 'g_' AND substr(grant_id, 3) NOT GLOB '*[^0-9a-f]*')),
  role TEXT CHECK (role IS NULL OR role IN ('reviewer', 'steward')),
  supersedes TEXT UNIQUE REFERENCES coord_reviews (id),
  created_at INTEGER NOT NULL CHECK (created_at >= 0),
  create_event TEXT NOT NULL UNIQUE REFERENCES coord_events (id),
  CHECK ((verdict IS NULL) = (grant_id IS NULL) AND (grant_id IS NULL) = (role IS NULL)),
  CHECK (verdict IS NOT NULL OR supersedes IS NOT NULL)
) STRICT;

CREATE UNIQUE INDEX coord_reviews_first ON coord_reviews (version_id, reviewer) WHERE supersedes IS NULL;
CREATE INDEX coord_reviews_version ON coord_reviews (version_id);

-- Consents: one purpose, 'publication' (consent to accept and, later, publish this exact version; not PLSI setup or
-- installation consent); the agreement-text version '<name>/<n>' (name 1 to 32 of [a-z0-9_] starting with a letter, n
-- 1 to 6 digits without a leading zero). At most one live consent per version, identity and purpose.
CREATE TABLE coord_consents (
  id TEXT NOT NULL PRIMARY KEY
    CHECK (length(id) = 34 AND substr(id, 1, 2) = 'n_' AND substr(id, 3) NOT GLOB '*[^0-9a-f]*'),
  version_id TEXT NOT NULL REFERENCES coord_versions (id),
  rid TEXT NOT NULL REFERENCES coord_identities (rid),
  purpose TEXT NOT NULL CHECK (purpose IN ('publication')),
  agreement TEXT NOT NULL CHECK (agreement GLOB '[a-z]*/[1-9]*'
    AND length(substr(agreement, 1, instr(agreement, '/') - 1)) BETWEEN 1 AND 32
    AND substr(agreement, 1, instr(agreement, '/') - 1) NOT GLOB '*[^a-z0-9_]*'
    AND length(substr(agreement, instr(agreement, '/') + 1)) BETWEEN 1 AND 6
    AND substr(agreement, instr(agreement, '/') + 1) NOT GLOB '*[^0-9]*'),
  granted_at INTEGER NOT NULL CHECK (granted_at >= 0),
  grant_event TEXT NOT NULL UNIQUE REFERENCES coord_events (id),
  withdrawn_at INTEGER,
  withdraw_event TEXT UNIQUE REFERENCES coord_events (id),
  CHECK ((withdrawn_at IS NULL) = (withdraw_event IS NULL)),
  CHECK (withdrawn_at IS NULL OR withdrawn_at >= granted_at)
) STRICT;

CREATE UNIQUE INDEX coord_consents_live ON coord_consents (version_id, rid, purpose) WHERE withdrawn_at IS NULL;
CREATE INDEX coord_consents_version ON coord_consents (version_id);

-- Decisions: one per version. reason: a code from the configured list for 'revise' and 'reject' (format checked here,
-- the list in config.js), none for 'accept'. rev: the version's moderation revision when it was decided. reviews and
-- consents: the evidence it counted; only an acceptance counts any, and it counts at least one review.
CREATE TABLE coord_decisions (
  id TEXT NOT NULL PRIMARY KEY
    CHECK (length(id) = 34 AND substr(id, 1, 2) = 'k_' AND substr(id, 3) NOT GLOB '*[^0-9a-f]*'),
  version_id TEXT NOT NULL UNIQUE REFERENCES coord_versions (id),
  decider TEXT NOT NULL REFERENCES coord_identities (rid),
  grant_id TEXT NOT NULL
    CHECK (length(grant_id) = 34 AND substr(grant_id, 1, 2) = 'g_' AND substr(grant_id, 3) NOT GLOB '*[^0-9a-f]*'),
  outcome TEXT NOT NULL CHECK (outcome IN ('accept', 'revise', 'reject')),
  reason TEXT CHECK (reason IS NULL OR (length(reason) BETWEEN 1 AND 32 AND reason NOT GLOB '*[^a-z_]*')),
  rev INTEGER NOT NULL CHECK (rev >= 0),
  reviews INTEGER NOT NULL CHECK (reviews >= 0),
  consents INTEGER NOT NULL CHECK (consents >= 0),
  decided_at INTEGER NOT NULL CHECK (decided_at >= 0),
  decide_event TEXT NOT NULL UNIQUE REFERENCES coord_events (id),
  CHECK ((outcome = 'accept') = (reason IS NULL)),
  CHECK (outcome = 'accept' OR (reviews = 0 AND consents = 0)),
  CHECK (outcome <> 'accept' OR reviews >= 1)
) STRICT;

-- Decision evidence: each row one review or one consent a decision counted, written by the decision's own event.
CREATE TABLE coord_decision_evidence (
  decide_event TEXT NOT NULL REFERENCES coord_events (id),
  review_id TEXT REFERENCES coord_reviews (id),
  consent_id TEXT REFERENCES coord_consents (id),
  CHECK ((review_id IS NULL) <> (consent_id IS NULL))
) STRICT;

CREATE UNIQUE INDEX coord_decision_evidence_review ON coord_decision_evidence (decide_event, review_id)
  WHERE review_id IS NOT NULL;
CREATE UNIQUE INDEX coord_decision_evidence_consent ON coord_decision_evidence (decide_event, consent_id)
  WHERE consent_id IS NOT NULL;

-- e. The current review of each reviewer of a version: the last record of its chain, when that is not a withdrawal.
CREATE VIEW coord_current_reviews AS
SELECT r.id AS id, r.version_id AS version_id, r.reviewer AS reviewer, r.verdict AS verdict, r.grant_id AS grant_id,
  r.role AS role, r.created_at AS created_at
FROM coord_reviews AS r
WHERE r.verdict IS NOT NULL AND NOT EXISTS (SELECT 1 FROM coord_reviews AS s WHERE s.supersedes = r.id);

-- f. Review rules.
CREATE TRIGGER coord_reviews_insert_fresh BEFORE INSERT ON coord_reviews
WHEN EXISTS (SELECT 1 FROM coord_reviews WHERE id = NEW.id OR create_event = NEW.create_event
  OR supersedes = NEW.supersedes
  OR (NEW.supersedes IS NULL AND supersedes IS NULL AND version_id = NEW.version_id AND reviewer = NEW.reviewer))
BEGIN
  SELECT RAISE(ABORT, 'coord_reviews: id, event, predecessor or first review already used');
END;

-- A new record matches its creating event: the event names it, its version, the version's project and kind, its
-- reviewer, time, grant and role; a first review comes from 'review', a supersession from 'review_supersede', a
-- withdrawal from 'review_withdraw'; a review or supersession carries the version's digest, a withdrawal none.
CREATE TRIGGER coord_reviews_insert_matches BEFORE INSERT ON coord_reviews
WHEN NOT EXISTS (SELECT 1 FROM coord_events AS e
  JOIN coord_versions AS v ON v.id = NEW.version_id
  JOIN coord_subjects AS s ON s.id = v.subject_id
  JOIN coord_projects AS p ON p.id = s.project_id
  WHERE e.id = NEW.create_event AND e.review_id IS NEW.id AND e.version_id IS NEW.version_id
    AND e.project_id IS p.id AND e.kind IS p.kind AND e.actor IS NEW.reviewer AND e.at IS NEW.created_at
    AND e.grant_id IS NEW.grant_id AND e.role IS NEW.role
    AND e.action IS CASE WHEN NEW.supersedes IS NULL THEN 'review' WHEN NEW.verdict IS NULL THEN 'review_withdraw'
      ELSE 'review_supersede' END
    AND e.digest IS CASE WHEN NEW.verdict IS NULL THEN NULL ELSE v.digest END)
BEGIN
  SELECT RAISE(ABORT, 'coord_reviews: a new record matches its creating event, version and project');
END;

-- A supersession or withdrawal follows a review (never a withdrawal: withdrawing ends the chain for good, decided
-- 2026-12-16) of the same version by the same reviewer; with the uniqueness of supersedes, its current review.
CREATE TRIGGER coord_reviews_chain BEFORE INSERT ON coord_reviews
WHEN NEW.supersedes IS NOT NULL AND NOT EXISTS (SELECT 1 FROM coord_reviews AS q WHERE q.id = NEW.supersedes
  AND q.version_id = NEW.version_id AND q.reviewer = NEW.reviewer AND q.verdict IS NOT NULL)
BEGIN
  SELECT RAISE(ABORT, 'coord_reviews: a record follows its reviewer''s review of the same version');
END;

-- Only the undecided head version of its subject is reviewed: no review record after a later version or a decision.
CREATE TRIGGER coord_reviews_open BEFORE INSERT ON coord_reviews
WHEN EXISTS (SELECT 1 FROM coord_versions AS v JOIN coord_versions AS later ON later.subject_id = v.subject_id
    AND later.n > v.n WHERE v.id = NEW.version_id)
  OR EXISTS (SELECT 1 FROM coord_decisions WHERE version_id = NEW.version_id)
BEGIN
  SELECT RAISE(ABORT, 'coord_reviews: only the undecided head version is reviewed');
END;

-- At most 25 current reviews per version (decided 2026-12-16): a first review is refused while the version has 25. A
-- supersession replaces a current review and a withdrawal ends one, so neither is limited; a withdrawal frees a place.
CREATE TRIGGER coord_reviews_capacity BEFORE INSERT ON coord_reviews
WHEN NEW.supersedes IS NULL
  AND (SELECT count(*) FROM coord_current_reviews WHERE version_id = NEW.version_id) >= 25
BEGIN
  SELECT RAISE(ABORT, 'coord_reviews: at most 25 current reviews of a version');
END;

-- A review or supersession is made under the exact grant it records, effective now for its role and covering the
-- version's project (coord_project_authority: an effective kind grant of the project's kind or an effective project
-- grant of the project; its holder active and unrestricted in the kind).
CREATE TRIGGER coord_reviews_authority BEFORE INSERT ON coord_reviews
WHEN NEW.verdict IS NOT NULL AND NOT EXISTS (SELECT 1 FROM coord_versions AS v
  JOIN coord_subjects AS s ON s.id = v.subject_id
  JOIN coord_project_authority AS a ON a.project_id = s.project_id
  WHERE v.id = NEW.version_id AND a.grant_id = NEW.grant_id AND a.rid = NEW.reviewer AND a.role = NEW.role)
BEGIN
  SELECT RAISE(ABORT, 'coord_reviews: a review is made under an effective grant covering the project');
END;

-- The reviewer of a review or supersession is independent of the work: not the project's owner, and no contributor
-- (creator or attributed) of any version of the subject, the reviewed version included.
CREATE TRIGGER coord_reviews_independent BEFORE INSERT ON coord_reviews
WHEN NEW.verdict IS NOT NULL AND EXISTS (SELECT 1 FROM coord_versions AS v
  JOIN coord_subjects AS s ON s.id = v.subject_id
  JOIN coord_projects AS p ON p.id = s.project_id
  WHERE v.id = NEW.version_id AND (p.owner IS NEW.reviewer OR EXISTS (SELECT 1 FROM coord_version_contributors AS c
    JOIN coord_versions AS x ON x.id = c.version_id WHERE x.subject_id = v.subject_id AND c.rid = NEW.reviewer)))
BEGIN
  SELECT RAISE(ABORT, 'coord_reviews: the reviewer is neither the owner nor a contributor of the subject');
END;

CREATE TRIGGER coord_reviews_fixed BEFORE UPDATE ON coord_reviews
BEGIN
  SELECT RAISE(ABORT, 'coord_reviews: never changed');
END;

CREATE TRIGGER coord_reviews_no_delete BEFORE DELETE ON coord_reviews
BEGIN
  SELECT RAISE(ABORT, 'coord_reviews: never deleted');
END;

-- g. Consent rules.
CREATE TRIGGER coord_consents_insert_fresh BEFORE INSERT ON coord_consents
WHEN EXISTS (SELECT 1 FROM coord_consents WHERE id = NEW.id OR grant_event = NEW.grant_event
  OR (version_id = NEW.version_id AND rid = NEW.rid AND purpose = NEW.purpose AND withdrawn_at IS NULL))
BEGIN
  SELECT RAISE(ABORT, 'coord_consents: id or event already used, or a live consent already given');
END;

-- A new consent is live and matches its grant event: the event names it, its version, the version's project, kind and
-- digest, its consenter (the event's actor: nobody consents for another) and time.
CREATE TRIGGER coord_consents_insert_matches BEFORE INSERT ON coord_consents
WHEN NEW.withdrawn_at IS NOT NULL OR NEW.withdraw_event IS NOT NULL OR NOT EXISTS (SELECT 1 FROM coord_events AS e
  JOIN coord_versions AS v ON v.id = NEW.version_id
  JOIN coord_subjects AS s ON s.id = v.subject_id
  JOIN coord_projects AS p ON p.id = s.project_id
  WHERE e.id = NEW.grant_event AND e.action = 'consent_grant' AND e.consent_id IS NEW.id
    AND e.version_id IS NEW.version_id AND e.project_id IS p.id AND e.kind IS p.kind AND e.actor IS NEW.rid
    AND e.at IS NEW.granted_at AND e.digest IS v.digest)
BEGIN
  SELECT RAISE(ABORT, 'coord_consents: a new consent is live and matches its event, version and project');
END;

-- Consent is given only to the undecided head version (decided 2026-12-16: never after a decision).
CREATE TRIGGER coord_consents_open BEFORE INSERT ON coord_consents
WHEN EXISTS (SELECT 1 FROM coord_versions AS v JOIN coord_versions AS later ON later.subject_id = v.subject_id
    AND later.n > v.n WHERE v.id = NEW.version_id)
  OR EXISTS (SELECT 1 FROM coord_decisions WHERE version_id = NEW.version_id)
BEGIN
  SELECT RAISE(ABORT, 'coord_consents: consent is given only to the undecided head version');
END;

-- The consenter is one whose consent a domain can require: the project's owner or a contributor of the exact version;
-- active and unrestricted in the kind.
CREATE TRIGGER coord_consents_participant BEFORE INSERT ON coord_consents
WHEN NOT EXISTS (SELECT 1 FROM coord_versions AS v
  JOIN coord_subjects AS s ON s.id = v.subject_id
  JOIN coord_projects AS p ON p.id = s.project_id
  JOIN coord_identities AS i ON i.rid = NEW.rid
  WHERE v.id = NEW.version_id AND i.status = 'active'
    AND NOT EXISTS (SELECT 1 FROM coord_kind_restrictions AS r WHERE r.rid = NEW.rid AND r.kind = p.kind
      AND r.lifted_at IS NULL)
    AND (p.owner IS NEW.rid OR EXISTS (SELECT 1 FROM coord_version_contributors AS c WHERE c.version_id = v.id
      AND c.rid = NEW.rid)))
BEGIN
  SELECT RAISE(ABORT, 'coord_consents: the consenter is the owner or a contributor of the version, in good standing');
END;

CREATE TRIGGER coord_consents_fixed BEFORE UPDATE ON coord_consents
WHEN NEW.id IS NOT OLD.id OR NEW.version_id IS NOT OLD.version_id OR NEW.rid IS NOT OLD.rid
  OR NEW.purpose IS NOT OLD.purpose OR NEW.agreement IS NOT OLD.agreement OR NEW.granted_at IS NOT OLD.granted_at
  OR NEW.grant_event IS NOT OLD.grant_event
BEGIN
  SELECT RAISE(ABORT, 'coord_consents: only the withdrawal fields change');
END;

CREATE TRIGGER coord_consents_withdraw_once BEFORE UPDATE ON coord_consents
WHEN OLD.withdrawn_at IS NOT NULL OR NEW.withdrawn_at IS NULL
BEGIN
  SELECT RAISE(ABORT, 'coord_consents: an update withdraws a live consent, once');
END;

-- Withdrawn by the consenter's own withdrawal event naming this exact consent, at any time after it was given.
CREATE TRIGGER coord_consents_withdraw_matches BEFORE UPDATE ON coord_consents
WHEN NOT EXISTS (SELECT 1 FROM coord_events AS e
  JOIN coord_versions AS v ON v.id = NEW.version_id
  JOIN coord_subjects AS s ON s.id = v.subject_id
  JOIN coord_projects AS p ON p.id = s.project_id
  WHERE e.id = NEW.withdraw_event AND e.action = 'consent_withdraw' AND e.consent_id IS NEW.id
    AND e.version_id IS NEW.version_id AND e.project_id IS p.id AND e.kind IS p.kind AND e.actor IS NEW.rid
    AND e.at IS NEW.withdrawn_at)
BEGIN
  SELECT RAISE(ABORT, 'coord_consents: a withdrawal matches the consenter''s own withdrawal event');
END;

CREATE TRIGGER coord_consents_no_delete BEFORE DELETE ON coord_consents
BEGIN
  SELECT RAISE(ABORT, 'coord_consents: never deleted');
END;

-- h. Decision evidence rules. Written only by a decision event before its decision row exists: the decision seals it.
CREATE TRIGGER coord_decision_evidence_insert_fresh BEFORE INSERT ON coord_decision_evidence
WHEN EXISTS (SELECT 1 FROM coord_decision_evidence WHERE decide_event = NEW.decide_event
  AND (review_id = NEW.review_id OR consent_id = NEW.consent_id))
BEGIN
  SELECT RAISE(ABORT, 'coord_decision_evidence: already counted by the decision');
END;

CREATE TRIGGER coord_decision_evidence_sealed BEFORE INSERT ON coord_decision_evidence
WHEN NOT EXISTS (SELECT 1 FROM coord_events WHERE id = NEW.decide_event AND action = 'decide')
  OR EXISTS (SELECT 1 FROM coord_decisions WHERE decide_event = NEW.decide_event)
BEGIN
  SELECT RAISE(ABORT, 'coord_decision_evidence: written by a decision event before its decision');
END;

-- A counted review, now: current, 'ok', of the decision's version, by another identity than the decider, independent
-- (neither the owner nor a contributor of the subject), and its exact grant still effective for its role and covering
-- the project. A review that qualified once and no longer does is never counted (D-E10).
CREATE TRIGGER coord_decision_evidence_review BEFORE INSERT ON coord_decision_evidence
WHEN NEW.review_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM coord_events AS e
  JOIN coord_current_reviews AS r ON r.id = NEW.review_id
  JOIN coord_versions AS v ON v.id = r.version_id
  JOIN coord_subjects AS s ON s.id = v.subject_id
  JOIN coord_projects AS p ON p.id = s.project_id
  JOIN coord_project_authority AS a ON a.grant_id = r.grant_id AND a.rid = r.reviewer AND a.role = r.role
    AND a.project_id = p.id
  WHERE e.id = NEW.decide_event AND r.version_id = e.version_id AND r.verdict = 'ok' AND r.reviewer IS NOT e.actor
    AND r.reviewer IS NOT p.owner
    AND NOT EXISTS (SELECT 1 FROM coord_version_contributors AS c JOIN coord_versions AS x ON x.id = c.version_id
      WHERE x.subject_id = v.subject_id AND c.rid = r.reviewer))
BEGIN
  SELECT RAISE(ABORT, 'coord_decision_evidence: a counted review is current, ok, independent and still authorized');
END;

-- A counted consent, now: live, for the decision's version, by the owner or a contributor of that version who is
-- active and unrestricted in the kind.
CREATE TRIGGER coord_decision_evidence_consent BEFORE INSERT ON coord_decision_evidence
WHEN NEW.consent_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM coord_events AS e
  JOIN coord_consents AS c ON c.id = NEW.consent_id
  JOIN coord_versions AS v ON v.id = c.version_id
  JOIN coord_subjects AS s ON s.id = v.subject_id
  JOIN coord_projects AS p ON p.id = s.project_id
  JOIN coord_identities AS i ON i.rid = c.rid
  WHERE e.id = NEW.decide_event AND c.version_id = e.version_id AND c.withdrawn_at IS NULL AND i.status = 'active'
    AND NOT EXISTS (SELECT 1 FROM coord_kind_restrictions AS x WHERE x.rid = c.rid AND x.kind = p.kind
      AND x.lifted_at IS NULL)
    AND (p.owner IS c.rid OR EXISTS (SELECT 1 FROM coord_version_contributors AS k WHERE k.version_id = v.id
      AND k.rid = c.rid)))
BEGIN
  SELECT RAISE(ABORT, 'coord_decision_evidence: a counted consent is live, by a participant in good standing');
END;

CREATE TRIGGER coord_decision_evidence_fixed BEFORE UPDATE ON coord_decision_evidence
BEGIN
  SELECT RAISE(ABORT, 'coord_decision_evidence: never changed');
END;

CREATE TRIGGER coord_decision_evidence_no_delete BEFORE DELETE ON coord_decision_evidence
BEGIN
  SELECT RAISE(ABORT, 'coord_decision_evidence: never deleted');
END;

-- i. Decision rules.
CREATE TRIGGER coord_decisions_insert_fresh BEFORE INSERT ON coord_decisions
WHEN EXISTS (SELECT 1 FROM coord_decisions WHERE id = NEW.id OR version_id = NEW.version_id
  OR decide_event = NEW.decide_event)
BEGIN
  SELECT RAISE(ABORT, 'coord_decisions: id or event already used, or the version already decided');
END;

-- A new decision matches its event: the event names it, its version, the version's project and kind, the decider, the
-- steward grant it acts under and the time.
CREATE TRIGGER coord_decisions_insert_matches BEFORE INSERT ON coord_decisions
WHEN NOT EXISTS (SELECT 1 FROM coord_events AS e
  JOIN coord_versions AS v ON v.id = NEW.version_id
  JOIN coord_subjects AS s ON s.id = v.subject_id
  JOIN coord_projects AS p ON p.id = s.project_id
  WHERE e.id = NEW.decide_event AND e.action = 'decide' AND e.decision_id IS NEW.id AND e.version_id IS NEW.version_id
    AND e.project_id IS p.id AND e.kind IS p.kind AND e.actor IS NEW.decider AND e.grant_id IS NEW.grant_id
    AND e.role IS 'steward' AND e.at IS NEW.decided_at)
BEGIN
  SELECT RAISE(ABORT, 'coord_decisions: a new decision matches its event, version and project');
END;

-- Only the head version of its subject is decided.
CREATE TRIGGER coord_decisions_head BEFORE INSERT ON coord_decisions
WHEN EXISTS (SELECT 1 FROM coord_versions AS v JOIN coord_versions AS later ON later.subject_id = v.subject_id
  AND later.n > v.n WHERE v.id = NEW.version_id)
BEGIN
  SELECT RAISE(ABORT, 'coord_decisions: only the head version is decided');
END;

-- The decider acts under the exact steward grant it records, effective now and covering the version's project.
CREATE TRIGGER coord_decisions_authority BEFORE INSERT ON coord_decisions
WHEN NOT EXISTS (SELECT 1 FROM coord_versions AS v
  JOIN coord_subjects AS s ON s.id = v.subject_id
  JOIN coord_project_authority AS a ON a.project_id = s.project_id
  WHERE v.id = NEW.version_id AND a.grant_id = NEW.grant_id AND a.rid = NEW.decider AND a.role = 'steward')
BEGIN
  SELECT RAISE(ABORT, 'coord_decisions: the decider acts under an effective steward grant covering the project');
END;

-- The decider is independent of the work: not the project's owner and no contributor of any version of the subject.
CREATE TRIGGER coord_decisions_independent BEFORE INSERT ON coord_decisions
WHEN EXISTS (SELECT 1 FROM coord_versions AS v
  JOIN coord_subjects AS s ON s.id = v.subject_id
  JOIN coord_projects AS p ON p.id = s.project_id
  WHERE v.id = NEW.version_id AND (p.owner IS NEW.decider OR EXISTS (SELECT 1 FROM coord_version_contributors AS c
    JOIN coord_versions AS x ON x.id = c.version_id WHERE x.subject_id = v.subject_id AND c.rid = NEW.decider)))
BEGIN
  SELECT RAISE(ABORT, 'coord_decisions: the decider is neither the owner nor a contributor of the subject');
END;

-- The decision is complete and exact: its recorded moderation revision is the version's now, and it counted exactly
-- the evidence its own event wrote: that many reviews, by that many distinct reviewers, and that many consents.
CREATE TRIGGER coord_decisions_evidence BEFORE INSERT ON coord_decisions
WHEN NEW.rev IS NOT ((SELECT count(*) FROM coord_reviews WHERE version_id = NEW.version_id)
    + (SELECT count(*) + count(withdrawn_at) FROM coord_consents WHERE version_id = NEW.version_id))
  OR NEW.reviews IS NOT (SELECT count(*) FROM coord_decision_evidence WHERE decide_event = NEW.decide_event
    AND review_id IS NOT NULL)
  OR NEW.reviews IS NOT (SELECT count(DISTINCT r.reviewer) FROM coord_decision_evidence AS d
    JOIN coord_reviews AS r ON r.id = d.review_id WHERE d.decide_event = NEW.decide_event)
  OR NEW.consents IS NOT (SELECT count(*) FROM coord_decision_evidence WHERE decide_event = NEW.decide_event
    AND consent_id IS NOT NULL)
BEGIN
  SELECT RAISE(ABORT, 'coord_decisions: a decision records its moderation revision and exactly its evidence');
END;

-- D-E9: a version that declares external artifact references is not accepted until 008F verifies them.
CREATE TRIGGER coord_decisions_artifacts BEFORE INSERT ON coord_decisions
WHEN NEW.outcome = 'accept' AND EXISTS (SELECT 1 FROM coord_versions WHERE id = NEW.version_id AND artifacts <> 0)
BEGIN
  SELECT RAISE(ABORT, 'coord_decisions: a version with external artifacts is not accepted');
END;

CREATE TRIGGER coord_decisions_fixed BEFORE UPDATE ON coord_decisions
BEGIN
  SELECT RAISE(ABORT, 'coord_decisions: never changed');
END;

CREATE TRIGGER coord_decisions_no_delete BEFORE DELETE ON coord_decisions
BEGIN
  SELECT RAISE(ABORT, 'coord_decisions: never deleted');
END;

INSERT INTO coord_schema (version) VALUES (8);
