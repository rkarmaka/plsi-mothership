-- 0006: project-scoped scientific authority (contracts/COORD.md §4.3 to §4.5, §8, §10.1; 008E.1b; D-E3). Reviewer and
-- steward roles for one project, in their own grant records, and the role codes that grant them. 0001 to 0005 are
-- unchanged. It registers no kind, and nothing here is reachable from a route.
--
-- Separation (COORD §4.2 to §4.6). A project grant is not a kind grant: it lives in coord_project_roles, never in
-- coord_roles, so coord_effective_roles, the last-steward guards and every kind-authority read are unchanged in
-- meaning, and a project role never counts as kind authority. Only an effective steward of the project's kind issues,
-- cancels and revokes project role codes and grants (coord-project-roles.js): not a project steward, a reviewer, the
-- owner or a member. A project grant needs no membership and a membership confers no grant; ending a membership touches
-- neither a grant nor a code. Project ids are coord_projects ids; no project is a placeholder kind.
--
-- A project role code is a role code of the project's kind (coord_codes, type 'role') whose project_id names the
-- project; a kind role code has none. Issuance, cancellation and redemption of the two are separate actions, and the
-- rules below keep each in its own lane in every insertion form: a project code never yields a kind grant, a kind code
-- never yields a project grant, a code for one project never yields a grant in another or in another kind, and a code
-- of one lane is never closed by an event of the other. Project role codes are role codes bound to an identity and
-- issued through a kind steward grant, so 0004's coord_voidable already covers them, unchanged: a restriction in the
-- kind, a suspension or a permanent revocation of their issuer or of their bound identity voids them for good, and a
-- code issued through a grant that has since ended stays dead (L18).
--
-- Three earlier rules are replaced (DROP TRIGGER, then CREATE TRIGGER with the same name): 0003's
-- coord_codes_insert_matches and coord_codes_close_matches, and 0005's coord_events_project_shape. Each keeps every
-- condition it had for the actions it already covered, and adds only the project-scope branch and the project binding.
--
-- Integrity rules for application SQL, not an authorization boundary: whoever can write the database can drop them.
-- As in 0002 to 0005, each insert rule refuses a taken key before conflict resolution runs, because the REPLACE
-- resolution deletes a row without firing its DELETE trigger (recursive_triggers off). They cannot require that an
-- event has all its effects; the runner's post-conditions do that for the changes it runs.

-- a. Precondition, before anything changes: the store is exactly at version 5.
INSERT INTO coord_assert (ok) SELECT count(*) = 5 AND max(version) = 5 FROM coord_schema;

-- b. The actions of 008E.1b (COORD §10).
INSERT INTO coord_actions (action) VALUES ('project_code_issue'), ('project_code_cancel'), ('project_role_grant'),
  ('project_role_revoke'), ('project_role_renounce');

-- c. The shape of each event, replacing 0005's rule. project_id belongs to the project actions only, so a kind code's
-- issuance, cancellation or redemption, and a kind grant's revocation or renunciation, never name a project. For the
-- 0005 actions every condition is as before. A project role event is by a research identity, in a kind scope, with no
-- offer, membership or commitment, and names a role and a grant as its action needs: an issuance the target (never the
-- issuer), the code and the issuer's kind steward grant; a cancellation the code alone; a redemption the redeemer (the
-- actor), the code and the new grant; a revocation the holder (never the actor) and the grant; a renunciation the
-- holder (the actor) and the grant.
DROP TRIGGER coord_events_project_shape;

CREATE TRIGGER coord_events_project_shape BEFORE INSERT ON coord_events
WHEN NOT ((NEW.project_id IS NOT NULL) = (NEW.action IN ('project_create', 'member_offer', 'offer_cancel',
    'member_join', 'member_leave', 'member_remove', 'project_code_issue', 'project_code_cancel', 'project_role_grant',
    'project_role_revoke', 'project_role_renounce'))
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

-- d. A project role code: its project, of the code's kind, on a role code only. Fixed once the code exists.
ALTER TABLE coord_codes ADD COLUMN project_id TEXT REFERENCES coord_projects (id)
  CHECK (project_id IS NULL OR (type = 'role' AND length(project_id) = 34 AND substr(project_id, 1, 2) = 'p_'
    AND substr(project_id, 3) NOT GLOB '*[^0-9a-f]*'));

CREATE INDEX coord_codes_project ON coord_codes (project_id) WHERE project_id IS NOT NULL;

CREATE TRIGGER coord_codes_project_fixed BEFORE UPDATE ON coord_codes
WHEN NEW.project_id IS NOT OLD.project_id
BEGIN
  SELECT RAISE(ABORT, 'coord_codes: only the state and closing fields change');
END;

-- e. A new code is outstanding and matches its issuing event, replacing 0003's rule. As before: the event names the
-- code, its kind, role, bound identity, issuing grant and time; an operator code comes from the bootstrap secret's
-- issuance; a steward's code from a steward issuance by the holder of the live steward grant it names, in the code's
-- kind. New: the event names the code's project, or none for a kind code; a kind code comes only from code_issue and a
-- project code only from project_code_issue, through that kind steward grant, for a project of the code's kind.
DROP TRIGGER coord_codes_insert_matches;

CREATE TRIGGER coord_codes_insert_matches BEFORE INSERT ON coord_codes
WHEN NEW.state IS NOT 'outstanding' OR NOT EXISTS (
  SELECT 1 FROM coord_events AS e
  WHERE e.id = NEW.issue_event AND e.code_id IS NEW.id AND e.kind IS NEW.kind AND e.role IS NEW.role
    AND e.subject IS NEW.rid AND e.grant_id IS NEW.issuer_grant AND e.at IS NEW.issued_at
    AND e.project_id IS NEW.project_id
    AND CASE WHEN NEW.issuer_grant IS NULL THEN e.action = 'bootstrap_issue' AND e.actor = 'bootstrap'
      ELSE e.action = CASE WHEN NEW.project_id IS NULL THEN 'code_issue' ELSE 'project_code_issue' END
        AND EXISTS (SELECT 1 FROM coord_roles AS g WHERE g.id = NEW.issuer_grant
        AND g.rid = e.actor AND g.role = 'steward' AND g.kind = NEW.kind AND g.ended_at IS NULL) END
    AND (NEW.project_id IS NULL OR (NEW.type = 'role' AND EXISTS (SELECT 1 FROM coord_projects AS p
      WHERE p.id = NEW.project_id AND p.kind = NEW.kind))))
BEGIN
  SELECT RAISE(ABORT, 'coord_codes: a new code is outstanding and matches its issuing event and grant');
END;

-- f. Project grants (COORD §4.2, §4.4): one role in one project of an initialized kind, live while ended_at is NULL, at
-- most one live per identity, role and project. A grant comes from one project role code of that project;
-- re-appointment is a new grant, so a request meant for an ended grant never ends its replacement. No executor grant. A
-- grant id is a g_ id used by no kind grant, so each grant id names one grant in one table.
CREATE TABLE coord_project_roles (
  id TEXT NOT NULL PRIMARY KEY
    CHECK (length(id) = 34 AND substr(id, 1, 2) = 'g_' AND substr(id, 3) NOT GLOB '*[^0-9a-f]*'),
  rid TEXT NOT NULL REFERENCES coord_identities (rid),
  role TEXT NOT NULL CHECK (role IN ('steward', 'reviewer')),
  project_id TEXT NOT NULL REFERENCES coord_projects (id),
  kind TEXT NOT NULL REFERENCES coord_kind_init (kind),
  code_id TEXT NOT NULL UNIQUE REFERENCES coord_codes (id),
  granted_at INTEGER NOT NULL CHECK (granted_at >= 0),
  grant_event TEXT NOT NULL UNIQUE REFERENCES coord_events (id),
  ended_at INTEGER,
  end_event TEXT UNIQUE REFERENCES coord_events (id),
  CHECK ((ended_at IS NULL) = (end_event IS NULL)),
  CHECK (ended_at IS NULL OR ended_at >= granted_at)
) STRICT;

CREATE UNIQUE INDEX coord_project_roles_live ON coord_project_roles (rid, role, project_id) WHERE ended_at IS NULL;

CREATE TRIGGER coord_project_roles_insert_fresh BEFORE INSERT ON coord_project_roles
WHEN EXISTS (SELECT 1 FROM coord_project_roles
  WHERE id = NEW.id OR code_id = NEW.code_id OR grant_event = NEW.grant_event
    OR (rid = NEW.rid AND role = NEW.role AND project_id = NEW.project_id AND ended_at IS NULL))
  OR EXISTS (SELECT 1 FROM coord_roles WHERE id = NEW.id)
BEGIN
  SELECT RAISE(ABORT, 'coord_project_roles: id, code or event already used, or the role is already held');
END;

-- A new grant is live and matches its redemption event, by its own holder, from that holder's outstanding project role
-- code of the same project, kind and role, before the code's expiry; its holder is active and unrestricted in the kind.
-- The code's issuer still has effective steward authority in the kind through the exact grant the code names, read from
-- coord_effective_roles (0004): that grant live, its holder active and unrestricted in the kind, the kind initialized.
-- An unended grant alone is not enough, and a later grant of the same issuer never stands in for it. 0004's voids refuse
-- the same codes separately (below), for good: this rule reads the issuer's standing now, the voids record that it moved.
CREATE TRIGGER coord_project_roles_insert_matches BEFORE INSERT ON coord_project_roles
WHEN NEW.ended_at IS NOT NULL OR NOT EXISTS (
  SELECT 1 FROM coord_events AS e
  JOIN coord_codes AS c ON c.id = NEW.code_id
  JOIN coord_projects AS p ON p.id = NEW.project_id
  JOIN coord_effective_roles AS issuer ON issuer.grant_id = c.issuer_grant
  JOIN coord_identities AS i ON i.rid = NEW.rid
  WHERE e.id = NEW.grant_event AND e.action = 'project_role_grant' AND e.grant_id IS NEW.id AND e.subject IS NEW.rid
    AND e.actor IS NEW.rid AND e.kind IS NEW.kind AND e.role IS NEW.role AND e.code_id IS NEW.code_id
    AND e.project_id IS NEW.project_id AND e.at IS NEW.granted_at
    AND c.type = 'role' AND c.state = 'outstanding' AND c.kind = NEW.kind AND c.rid IS NEW.rid AND c.role IS NEW.role
    AND c.project_id IS NEW.project_id AND c.expires_at > NEW.granted_at
    AND p.kind = NEW.kind
    AND issuer.role = 'steward' AND issuer.kind = NEW.kind
    AND i.status = 'active'
    AND NOT EXISTS (SELECT 1 FROM coord_kind_restrictions AS r WHERE r.rid = NEW.rid AND r.kind = NEW.kind
      AND r.lifted_at IS NULL))
BEGIN
  SELECT RAISE(ABORT, 'coord_project_roles: a new grant is live and matches its event, code and scope');
END;

-- A voided code grants nothing, even from SQL that never closes the code (as 0004 refuses for kind grants).
CREATE TRIGGER coord_project_roles_void_code BEFORE INSERT ON coord_project_roles
WHEN EXISTS (SELECT 1 FROM coord_code_voids WHERE code_id = NEW.code_id)
BEGIN
  SELECT RAISE(ABORT, 'coord_project_roles: a voided code grants nothing');
END;

CREATE TRIGGER coord_project_roles_fixed BEFORE UPDATE ON coord_project_roles
WHEN NEW.id IS NOT OLD.id OR NEW.rid IS NOT OLD.rid OR NEW.role IS NOT OLD.role
  OR NEW.project_id IS NOT OLD.project_id OR NEW.kind IS NOT OLD.kind OR NEW.code_id IS NOT OLD.code_id
  OR NEW.granted_at IS NOT OLD.granted_at OR NEW.grant_event IS NOT OLD.grant_event
BEGIN
  SELECT RAISE(ABORT, 'coord_project_roles: only the ending fields change');
END;

CREATE TRIGGER coord_project_roles_end_once BEFORE UPDATE ON coord_project_roles
WHEN OLD.ended_at IS NOT NULL OR NEW.ended_at IS NULL
BEGIN
  SELECT RAISE(ABORT, 'coord_project_roles: an update ends a live grant, once');
END;

-- Ended once, by the revocation or renunciation event of this exact grant, in its project, kind and role: a
-- renunciation by its holder, a revocation by another identity.
CREATE TRIGGER coord_project_roles_end_matches BEFORE UPDATE ON coord_project_roles
WHEN NOT EXISTS (
  SELECT 1 FROM coord_events AS e
  WHERE e.id = NEW.end_event AND e.grant_id IS NEW.id AND e.subject IS NEW.rid AND e.kind IS NEW.kind
    AND e.role IS NEW.role AND e.project_id IS NEW.project_id AND e.at IS NEW.ended_at
    AND CASE e.action WHEN 'project_role_renounce' THEN e.actor IS NEW.rid
      WHEN 'project_role_revoke' THEN e.actor IS NOT NEW.rid ELSE 0 END)
BEGIN
  SELECT RAISE(ABORT, 'coord_project_roles: an ended grant matches its ending event');
END;

CREATE TRIGGER coord_project_roles_no_delete BEFORE DELETE ON coord_project_roles
BEGIN
  SELECT RAISE(ABORT, 'coord_project_roles: never deleted');
END;

-- g. Kind grants stay kind grants: no kind grant from a project role code, whatever the event, and no kind grant id
-- that is already a project grant's. Like every insert rule here they run before conflict resolution.
CREATE TRIGGER coord_roles_project_code BEFORE INSERT ON coord_roles
WHEN EXISTS (SELECT 1 FROM coord_codes WHERE id = NEW.code_id AND project_id IS NOT NULL)
BEGIN
  SELECT RAISE(ABORT, 'coord_roles: a project role code grants no kind role');
END;

CREATE TRIGGER coord_roles_project_id BEFORE INSERT ON coord_roles
WHEN EXISTS (SELECT 1 FROM coord_project_roles WHERE id = NEW.id)
BEGIN
  SELECT RAISE(ABORT, 'coord_roles: id already used by a project grant');
END;

-- h. A closed code matches its closing event, replacing 0003's rule. As before: the event names the code, its kind and
-- the closing time; an enrollment redeems by an enrollment that created its identity; a bootstrap code by its bound
-- identity's redemption, which wrote its kind grant; a cancellation by the cancelling action of the code's issuer
-- class. New: the event names the code's project, or none; a kind role code redeems only by role_grant into coord_roles
-- and is cancelled only by code_cancel; a project role code redeems only by project_role_grant into
-- coord_project_roles, in its own project, and is cancelled only by project_code_cancel.
DROP TRIGGER coord_codes_close_matches;

CREATE TRIGGER coord_codes_close_matches BEFORE UPDATE ON coord_codes
WHEN NOT EXISTS (
  SELECT 1 FROM coord_events AS e
  WHERE e.id = NEW.close_event AND e.code_id IS NEW.id AND e.kind IS NEW.kind AND e.at IS NEW.closed_at
    AND e.project_id IS NEW.project_id
    AND CASE NEW.state
      WHEN 'redeemed' THEN CASE NEW.type
        WHEN 'enrollment' THEN e.action = 'enroll'
          AND EXISTS (SELECT 1 FROM coord_identities WHERE rid = e.subject)
        WHEN 'role' THEN e.subject IS NEW.rid AND CASE WHEN NEW.project_id IS NULL
          THEN e.action = 'role_grant'
            AND EXISTS (SELECT 1 FROM coord_roles WHERE code_id = NEW.id AND grant_event = NEW.close_event)
          ELSE e.action = 'project_role_grant'
            AND EXISTS (SELECT 1 FROM coord_project_roles WHERE code_id = NEW.id AND grant_event = NEW.close_event
              AND project_id = NEW.project_id) END
        ELSE e.action = 'bootstrap_redeem' AND e.subject IS NEW.rid
          AND EXISTS (SELECT 1 FROM coord_roles WHERE code_id = NEW.id AND grant_event = NEW.close_event) END
      WHEN 'cancelled' THEN e.action IS CASE WHEN NEW.issuer_grant IS NULL THEN 'bootstrap_cancel'
        WHEN NEW.project_id IS NULL THEN 'code_cancel' ELSE 'project_code_cancel' END
      ELSE 0 END)
BEGIN
  SELECT RAISE(ABORT, 'coord_codes: a closed code matches its closing event');
END;

-- i. Effective project authority (COORD §4.4). coord_effective_project_roles: a live project grant of an active
-- identity, not restricted in the grant's kind, in an initialized kind, for a project of that kind. It is not kind
-- authority, and no kind check reads it. coord_project_authority: who holds a role in a project, from either source:
-- an effective kind grant over every project of its kind ('kind'), or an effective project grant ('project'). Neither
-- reads memberships or ownership, so neither confers or removes authority. A stored row alone never counts.
CREATE VIEW coord_effective_project_roles AS
SELECT g.id AS grant_id, g.rid AS rid, g.role AS role, g.project_id AS project_id, g.kind AS kind
FROM coord_project_roles AS g
JOIN coord_projects AS p ON p.id = g.project_id AND p.kind = g.kind
JOIN coord_identities AS i ON i.rid = g.rid AND i.status = 'active'
JOIN coord_kind_init AS k ON k.kind = g.kind
WHERE g.ended_at IS NULL
  AND NOT EXISTS (SELECT 1 FROM coord_kind_restrictions AS r
    WHERE r.rid = g.rid AND r.kind = g.kind AND r.lifted_at IS NULL);

CREATE VIEW coord_project_authority AS
SELECT e.grant_id AS grant_id, e.rid AS rid, e.role AS role, p.id AS project_id, p.kind AS kind, 'kind' AS source
FROM coord_effective_roles AS e JOIN coord_projects AS p ON p.kind = e.kind
UNION ALL
SELECT grant_id, rid, role, project_id, kind, 'project' FROM coord_effective_project_roles;

-- j. Membership, issuer side (008E.1a review finding; COORD §4.6). 0005 refuses a membership whose member moved since
-- the offer; this refuses one whose issuer did: its lifecycle generation or its restriction revision in the project's
-- kind differs from the offer's, or, for a steward's offer, the steward grant it was issued through has ended. 0005's
-- offer rule required the issuer active and unrestricted at issuance, so unchanged numbers mean it still is. It reads
-- only the offer's recorded numbers and the existing records, and adds no state.
CREATE TRIGGER coord_memberships_issuer_standing BEFORE INSERT ON coord_memberships
WHEN NOT EXISTS (
  SELECT 1 FROM coord_member_offers AS o
  JOIN coord_projects AS p ON p.id = o.project_id
  WHERE o.id = NEW.offer_id
    AND (SELECT gen FROM coord_identities WHERE rid = o.issuer) IS o.issuer_gen
    AND (SELECT count(*) + count(lifted_at) FROM coord_kind_restrictions WHERE rid = o.issuer AND kind = p.kind)
      = o.issuer_rev
    AND (o.issuer_grant IS NULL OR EXISTS (SELECT 1 FROM coord_roles AS g WHERE g.id = o.issuer_grant
      AND g.ended_at IS NULL)))
BEGIN
  SELECT RAISE(ABORT, 'coord_memberships: the offer''s issuer has kept its standing since issuance');
END;

INSERT INTO coord_schema (version) VALUES (6);
