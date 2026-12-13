-- 0004: the identity lifecycle (contracts/COORD.md §3.2, §4.5, §5, §8, §9; 008D). One migration for restriction,
-- suspension, permanent self-revocation and rotation: their records, the rules that tie every status and credential
-- version change to its own event, and the permanent voiding of codes. 0001 to 0003 are unchanged. It registers no
-- kind, and nothing here is reachable from a route.
--
-- Ids: x_ restriction, s_ suspension (relay/public/_worker.js/coord-ids.js). gen: an identity's lifecycle generation,
-- the number of status transitions (suspension, reinstatement, permanent revocation) it has made. A request that
-- creates a lifecycle record names the state it expects, and its guard compares that inside the transaction: an
-- identity's generation for a suspension or a permanent revocation; for a restriction, the identity's restriction
-- revision in the kind, the number of its restrictions and lifts there (coord-authority.js). Both only rise and
-- neither is a time, so two transitions in the same second stay distinct. A rotation keeps the generation, so a
-- credential holder cannot make another party's pending request stale by rotating.
--
-- Integrity rules for application SQL, not an authorization boundary: whoever can write the database can drop them.
-- As in 0002 and 0003, each insert rule refuses a taken key before conflict resolution runs, because the REPLACE
-- resolution deletes a row without firing its DELETE trigger (recursive_triggers off). The new unique indexes on
-- coord_events have such a rule too. They cannot require that an event has all its effects; the runner's
-- post-conditions do that for the changes it runs.

-- a. Preconditions, before anything changes. 0003's code never writes a restriction, a status other than active, a
-- credential version other than 1 or one recovery commitment twice. Any such row came from outside the application:
-- the migration refuses to run over it rather than delete or convert it.
INSERT INTO coord_assert (ok) SELECT NOT EXISTS (SELECT 1 FROM coord_restrictions)
  AND NOT EXISTS (SELECT 1 FROM coord_identities WHERE status IS NOT 'active' OR tv IS NOT 1)
  AND NOT EXISTS (SELECT 1 FROM coord_events WHERE commitment IS NOT NULL GROUP BY commitment HAVING count(*) > 1);

-- b. The actions of 008D (COORD §10).
INSERT INTO coord_actions (action) VALUES ('restrict'), ('unrestrict'), ('suspend'), ('reinstate'), ('revoke_self'),
  ('rotate');

-- c. An identity's lifecycle generation: 0 when it is created, one more at each status transition.
ALTER TABLE coord_identities ADD COLUMN gen INTEGER NOT NULL DEFAULT 0 CHECK (gen BETWEEN 0 AND 999999999999999);

-- d. Event fields: the restriction or suspension an event creates or ends; the identity's generation and credential
-- version after a suspension, reinstatement, permanent revocation or rotation; the number of codes a restriction,
-- suspension or permanent revocation voids.
ALTER TABLE coord_events ADD COLUMN restriction_id TEXT CHECK (restriction_id IS NULL OR (length(restriction_id) = 34
  AND substr(restriction_id, 1, 2) = 'x_' AND substr(restriction_id, 3) NOT GLOB '*[^0-9a-f]*'));
ALTER TABLE coord_events ADD COLUMN suspension_id TEXT CHECK (suspension_id IS NULL OR (length(suspension_id) = 34
  AND substr(suspension_id, 1, 2) = 's_' AND substr(suspension_id, 3) NOT GLOB '*[^0-9a-f]*'));
ALTER TABLE coord_events ADD COLUMN gen INTEGER CHECK (gen IS NULL OR gen BETWEEN 0 AND 999999999999999);
ALTER TABLE coord_events ADD COLUMN tv INTEGER CHECK (tv IS NULL OR tv BETWEEN 1 AND 999999999999999);
ALTER TABLE coord_events ADD COLUMN voided INTEGER CHECK (voided IS NULL OR voided >= 0);

-- One rotation reaches each credential version and one status transition each generation, so an identity's state
-- names the one event that produced it. A recovery commitment belongs to one event, enrollment or rotation, so one
-- recovery nonce never opens two recoveries.
CREATE UNIQUE INDEX coord_events_rotation ON coord_events (subject, tv) WHERE action = 'rotate';
CREATE UNIQUE INDEX coord_events_generation ON coord_events (subject, gen)
  WHERE action IN ('suspend', 'reinstate', 'revoke_self');
CREATE UNIQUE INDEX coord_events_commitment ON coord_events (commitment) WHERE commitment IS NOT NULL;

CREATE TRIGGER coord_events_lifecycle_fresh BEFORE INSERT ON coord_events
WHEN EXISTS (SELECT 1 FROM coord_events WHERE commitment = NEW.commitment
  OR (action = 'rotate' AND NEW.action = 'rotate' AND subject = NEW.subject AND tv = NEW.tv)
  OR (action IN ('suspend', 'reinstate', 'revoke_self') AND NEW.action IN ('suspend', 'reinstate', 'revoke_self')
    AND subject = NEW.subject AND gen = NEW.gen))
BEGIN
  SELECT RAISE(ABORT, 'coord_events: a commitment, credential version or generation already taken');
END;

-- The shape of each event. The new fields belong to their own actions only. The operator acts exactly on suspension
-- and reinstatement, so the operator's secret writes nothing else, and nothing else suspends or reinstates. A steward
-- restricts and lifts another identity, never itself; an identity revokes and rotates only itself.
CREATE TRIGGER coord_events_lifecycle_shape BEFORE INSERT ON coord_events
WHEN NOT ((NEW.actor IS 'operator') = (NEW.action IN ('suspend', 'reinstate'))
  AND (NEW.restriction_id IS NOT NULL) = (NEW.action IN ('restrict', 'unrestrict'))
  AND (NEW.suspension_id IS NOT NULL) = (NEW.action IN ('suspend', 'reinstate'))
  AND (NEW.gen IS NOT NULL) = (NEW.action IN ('suspend', 'reinstate', 'revoke_self', 'rotate'))
  AND (NEW.tv IS NOT NULL) = (NEW.action IN ('suspend', 'reinstate', 'revoke_self', 'rotate'))
  AND (NEW.voided IS NOT NULL) = (NEW.action IN ('restrict', 'suspend', 'revoke_self'))
  AND CASE WHEN NEW.action IN ('restrict', 'unrestrict', 'suspend', 'reinstate', 'revoke_self', 'rotate')
    THEN NEW.subject IS NOT NULL AND NEW.role IS NULL AND NEW.code_id IS NULL AND NEW.grant_id IS NULL
      AND (NEW.commitment IS NOT NULL) = (NEW.action = 'rotate')
      AND (NEW.kind IS NOT NULL) = (NEW.action IN ('restrict', 'unrestrict'))
      AND CASE WHEN NEW.action IN ('restrict', 'unrestrict') THEN NEW.actor GLOB 'r_*' AND NEW.actor IS NOT NEW.subject
        WHEN NEW.action IN ('revoke_self', 'rotate') THEN NEW.actor IS NEW.subject ELSE 1 END
    ELSE 1 END)
BEGIN
  SELECT RAISE(ABORT, 'coord_events: a lifecycle field or actor outside its action''s shape');
END;

-- e. Voids: a code made permanently invalid by a restriction, suspension or permanent revocation (COORD §4.5; L1).
-- One row per code, naming the event and its time. The code's own row is not changed: it stays outstanding, counts
-- towards its quotas until cancelled (L3), may still be cancelled, and never redeems.
CREATE TABLE coord_code_voids (
  code_id TEXT NOT NULL PRIMARY KEY REFERENCES coord_codes (id),
  event_id TEXT NOT NULL REFERENCES coord_events (id),
  at INTEGER NOT NULL CHECK (at >= 0)
) STRICT;

CREATE INDEX coord_code_voids_event ON coord_code_voids (event_id);

-- The codes a lifecycle change voids: the one definition, read by the operations' guards, effects and post-conditions
-- (coord-voids.js) and by the rules below. A row (rid, kind, code_id) means: a restriction of rid in kind voids the
-- code; a row with kind NULL, a suspension or permanent revocation of rid. Each is an outstanding code not yet voided,
-- expired or not (L18), of one of these:
--   - issued through rid's live steward grant (enrollment and role codes): by a restriction in its kind and by a
--     change to the whole identity;
--   - a role code bound to rid, issued through a live grant: the same (L2);
--   - a bootstrap code bound to rid: by a change to the whole identity only (L2).
-- A code issued through an ended grant is already permanently dead and is never voided (L18). An operator enrollment
-- code is bound to nobody and issued through no grant, so nothing here voids it. The set reads only codes, grants and
-- voids, never an identity's status or restrictions, so a change that alters those cannot alter its own set.
CREATE VIEW coord_voidable (rid, kind, code_id) AS
WITH live_codes AS (
  SELECT c.id, c.kind, c.type, c.rid, g.rid AS holder FROM coord_codes AS c
  LEFT JOIN coord_roles AS g ON g.id = c.issuer_grant
  WHERE c.state = 'outstanding' AND NOT EXISTS (SELECT 1 FROM coord_code_voids AS v WHERE v.code_id = c.id)
    AND (c.issuer_grant IS NULL OR g.ended_at IS NULL)),
bound AS (
  SELECT holder AS rid, kind, id AS code_id FROM live_codes WHERE holder IS NOT NULL
  UNION SELECT rid, kind, id FROM live_codes WHERE type = 'role')
SELECT rid, kind, code_id FROM bound
UNION SELECT rid, NULL, code_id FROM bound
UNION SELECT rid, NULL, id FROM live_codes WHERE type = 'bootstrap';

CREATE TRIGGER coord_code_voids_insert_fresh BEFORE INSERT ON coord_code_voids
WHEN EXISTS (SELECT 1 FROM coord_code_voids WHERE code_id = NEW.code_id)
BEGIN
  SELECT RAISE(ABORT, 'coord_code_voids: the code is already void');
END;

-- A void names a restriction, suspension or permanent revocation at that event's time, for a code in that event's set,
-- and no event voids more codes than it recorded.
CREATE TRIGGER coord_code_voids_insert_matches BEFORE INSERT ON coord_code_voids
WHEN NOT EXISTS (SELECT 1 FROM coord_events AS e
  WHERE e.id = NEW.event_id AND e.at IS NEW.at AND e.action IN ('restrict', 'suspend', 'revoke_self')
    AND (SELECT count(*) FROM coord_code_voids WHERE event_id = e.id) < e.voided
    AND EXISTS (SELECT 1 FROM coord_voidable AS v WHERE v.code_id = NEW.code_id AND v.rid = e.subject AND v.kind IS e.kind))
BEGIN
  SELECT RAISE(ABORT, 'coord_code_voids: a void matches its event and that event''s set');
END;

CREATE TRIGGER coord_code_voids_fixed BEFORE UPDATE ON coord_code_voids
BEGIN
  SELECT RAISE(ABORT, 'coord_code_voids: permanent');
END;

CREATE TRIGGER coord_code_voids_no_delete BEFORE DELETE ON coord_code_voids
BEGIN
  SELECT RAISE(ABORT, 'coord_code_voids: permanent');
END;

-- A voided code may be cancelled, never redeemed.
CREATE TRIGGER coord_codes_void_final BEFORE UPDATE ON coord_codes
WHEN NEW.state IS 'redeemed' AND EXISTS (SELECT 1 FROM coord_code_voids WHERE code_id = OLD.id)
BEGIN
  SELECT RAISE(ABORT, 'coord_codes: a voided code never redeems');
END;

-- Nor does a voided code grant a role or initialize a kind. A redemption writes its grant (and a bootstrap redemption
-- its initialization) before it closes the code, so these refuse SQL that writes either from a voided code and leaves
-- the code outstanding. Like every insert rule here they run before conflict resolution.
CREATE TRIGGER coord_roles_void_code BEFORE INSERT ON coord_roles
WHEN EXISTS (SELECT 1 FROM coord_code_voids WHERE code_id = NEW.code_id)
BEGIN
  SELECT RAISE(ABORT, 'coord_roles: a voided code grants nothing');
END;

CREATE TRIGGER coord_kind_init_void_code BEFORE INSERT ON coord_kind_init
WHEN EXISTS (SELECT 1 FROM coord_code_voids WHERE code_id = NEW.code_id)
BEGIN
  SELECT RAISE(ABORT, 'coord_kind_init: a voided code initializes nothing');
END;

-- f. Restrictions (COORD §3.2), replacing 0002's coord_restrictions, which had no id and no event: a permanent record,
-- live until lifted, at most one live per identity and kind, and only in an initialized kind. A restriction is
-- recorded only once every code it voids is void.
CREATE TABLE coord_kind_restrictions (
  id TEXT NOT NULL PRIMARY KEY
    CHECK (length(id) = 34 AND substr(id, 1, 2) = 'x_' AND substr(id, 3) NOT GLOB '*[^0-9a-f]*'),
  rid TEXT NOT NULL REFERENCES coord_identities (rid),
  kind TEXT NOT NULL REFERENCES coord_kind_init (kind),
  reason TEXT NOT NULL CHECK (length(reason) BETWEEN 1 AND 32 AND reason NOT GLOB '*[^a-z_]*'),
  restricted_at INTEGER NOT NULL CHECK (restricted_at >= 0),
  restrict_event TEXT NOT NULL UNIQUE REFERENCES coord_events (id),
  lifted_at INTEGER,
  lift_event TEXT UNIQUE REFERENCES coord_events (id),
  CHECK ((lifted_at IS NULL) = (lift_event IS NULL)),
  CHECK (lifted_at IS NULL OR lifted_at >= restricted_at)
) STRICT;

CREATE UNIQUE INDEX coord_kind_restrictions_live ON coord_kind_restrictions (rid, kind) WHERE lifted_at IS NULL;

CREATE TRIGGER coord_kind_restrictions_insert_fresh BEFORE INSERT ON coord_kind_restrictions
WHEN EXISTS (SELECT 1 FROM coord_kind_restrictions WHERE id = NEW.id OR restrict_event = NEW.restrict_event
  OR (rid = NEW.rid AND kind = NEW.kind AND lifted_at IS NULL))
BEGIN
  SELECT RAISE(ABORT, 'coord_kind_restrictions: id or event already used, or the identity is already restricted');
END;

CREATE TRIGGER coord_kind_restrictions_insert_matches BEFORE INSERT ON coord_kind_restrictions
WHEN NEW.lifted_at IS NOT NULL OR NOT EXISTS (SELECT 1 FROM coord_events AS e
  WHERE e.id = NEW.restrict_event AND e.action = 'restrict' AND e.restriction_id IS NEW.id AND e.subject IS NEW.rid
    AND e.kind IS NEW.kind AND e.at IS NEW.restricted_at
    AND (SELECT count(*) FROM coord_code_voids WHERE event_id = e.id) = e.voided
    AND NOT EXISTS (SELECT 1 FROM coord_voidable WHERE rid = NEW.rid AND kind IS NEW.kind))
BEGIN
  SELECT RAISE(ABORT, 'coord_kind_restrictions: a new restriction is live, matches its event and has voided its codes');
END;

CREATE TRIGGER coord_kind_restrictions_fixed BEFORE UPDATE ON coord_kind_restrictions
WHEN NEW.id IS NOT OLD.id OR NEW.rid IS NOT OLD.rid OR NEW.kind IS NOT OLD.kind OR NEW.reason IS NOT OLD.reason
  OR NEW.restricted_at IS NOT OLD.restricted_at OR NEW.restrict_event IS NOT OLD.restrict_event
BEGIN
  SELECT RAISE(ABORT, 'coord_kind_restrictions: only the lifting fields change');
END;

CREATE TRIGGER coord_kind_restrictions_lift_once BEFORE UPDATE ON coord_kind_restrictions
WHEN OLD.lifted_at IS NOT NULL OR NEW.lifted_at IS NULL
BEGIN
  SELECT RAISE(ABORT, 'coord_kind_restrictions: an update lifts a live restriction, once');
END;

CREATE TRIGGER coord_kind_restrictions_lift_matches BEFORE UPDATE ON coord_kind_restrictions
WHEN NOT EXISTS (SELECT 1 FROM coord_events AS e
  WHERE e.id = NEW.lift_event AND e.action = 'unrestrict' AND e.restriction_id IS NEW.id AND e.subject IS NEW.rid
    AND e.kind IS NEW.kind AND e.at IS NEW.lifted_at)
BEGIN
  SELECT RAISE(ABORT, 'coord_kind_restrictions: a lifted restriction matches its lifting event');
END;

CREATE TRIGGER coord_kind_restrictions_no_delete BEFORE DELETE ON coord_kind_restrictions
BEGIN
  SELECT RAISE(ABORT, 'coord_kind_restrictions: never deleted');
END;

-- g. Suspensions (COORD §3.2, §9.1): a permanent record, live until the identity is reinstated, at most one live per
-- identity. A suspension is recorded only for an active identity, by the suspension event of its next generation, once
-- every code it voids is void. It ends only by the reinstatement event of the generation after the one it began.
CREATE TABLE coord_suspensions (
  id TEXT NOT NULL PRIMARY KEY
    CHECK (length(id) = 34 AND substr(id, 1, 2) = 's_' AND substr(id, 3) NOT GLOB '*[^0-9a-f]*'),
  rid TEXT NOT NULL REFERENCES coord_identities (rid),
  reason TEXT NOT NULL CHECK (length(reason) BETWEEN 1 AND 32 AND reason NOT GLOB '*[^a-z_]*'),
  suspended_at INTEGER NOT NULL CHECK (suspended_at >= 0),
  suspend_event TEXT NOT NULL UNIQUE REFERENCES coord_events (id),
  reinstated_at INTEGER,
  reinstate_event TEXT UNIQUE REFERENCES coord_events (id),
  CHECK ((reinstated_at IS NULL) = (reinstate_event IS NULL)),
  CHECK (reinstated_at IS NULL OR reinstated_at >= suspended_at)
) STRICT;

CREATE UNIQUE INDEX coord_suspensions_live ON coord_suspensions (rid) WHERE reinstated_at IS NULL;

CREATE TRIGGER coord_suspensions_insert_fresh BEFORE INSERT ON coord_suspensions
WHEN EXISTS (SELECT 1 FROM coord_suspensions WHERE id = NEW.id OR suspend_event = NEW.suspend_event
  OR (rid = NEW.rid AND reinstated_at IS NULL))
BEGIN
  SELECT RAISE(ABORT, 'coord_suspensions: id or event already used, or the identity is already suspended');
END;

CREATE TRIGGER coord_suspensions_insert_matches BEFORE INSERT ON coord_suspensions
WHEN NEW.reinstated_at IS NOT NULL OR NOT EXISTS (SELECT 1 FROM coord_events AS e
  JOIN coord_identities AS i ON i.rid = e.subject
  WHERE e.id = NEW.suspend_event AND e.action = 'suspend' AND e.suspension_id IS NEW.id AND e.subject IS NEW.rid
    AND e.at IS NEW.suspended_at AND i.status = 'active' AND e.gen = i.gen + 1 AND e.tv = i.tv
    AND (SELECT count(*) FROM coord_code_voids WHERE event_id = e.id) = e.voided
    AND NOT EXISTS (SELECT 1 FROM coord_voidable WHERE rid = NEW.rid AND kind IS NULL))
BEGIN
  SELECT RAISE(ABORT, 'coord_suspensions: a new suspension is live, matches its event and has voided its codes');
END;

CREATE TRIGGER coord_suspensions_fixed BEFORE UPDATE ON coord_suspensions
WHEN NEW.id IS NOT OLD.id OR NEW.rid IS NOT OLD.rid OR NEW.reason IS NOT OLD.reason
  OR NEW.suspended_at IS NOT OLD.suspended_at OR NEW.suspend_event IS NOT OLD.suspend_event
BEGIN
  SELECT RAISE(ABORT, 'coord_suspensions: only the reinstatement fields change');
END;

CREATE TRIGGER coord_suspensions_end_once BEFORE UPDATE ON coord_suspensions
WHEN OLD.reinstated_at IS NOT NULL OR NEW.reinstated_at IS NULL
BEGIN
  SELECT RAISE(ABORT, 'coord_suspensions: an update ends a live suspension, once');
END;

CREATE TRIGGER coord_suspensions_end_matches BEFORE UPDATE ON coord_suspensions
WHEN NOT EXISTS (SELECT 1 FROM coord_events AS e
  JOIN coord_identities AS i ON i.rid = e.subject
  JOIN coord_events AS began ON began.id = NEW.suspend_event
  WHERE e.id = NEW.reinstate_event AND e.action = 'reinstate' AND e.suspension_id IS NEW.id AND e.subject IS NEW.rid
    AND e.at IS NEW.reinstated_at AND i.status = 'suspended' AND e.gen = i.gen + 1 AND e.tv = i.tv
    AND began.gen = i.gen)
BEGIN
  SELECT RAISE(ABORT, 'coord_suspensions: an ended suspension matches its reinstatement event');
END;

CREATE TRIGGER coord_suspensions_no_delete BEFORE DELETE ON coord_suspensions
BEGIN
  SELECT RAISE(ABORT, 'coord_suspensions: never deleted');
END;

-- h. Effective authority (COORD §4.4), recreated over the new restrictions with the same four columns. Then 0002's
-- table goes; a reader still naming it fails ("no such table") rather than reading nothing.
DROP VIEW coord_effective_roles;
DROP TABLE coord_restrictions;

CREATE VIEW coord_effective_roles AS
SELECT g.id AS grant_id, g.rid AS rid, g.role AS role, g.kind AS kind
FROM coord_roles AS g
JOIN coord_identities AS i ON i.rid = g.rid AND i.status = 'active'
JOIN coord_kind_init AS k ON k.kind = g.kind
WHERE g.ended_at IS NULL
  AND NOT EXISTS (SELECT 1 FROM coord_kind_restrictions AS r
    WHERE r.rid = g.rid AND r.kind = g.kind AND r.lifted_at IS NULL);

-- i. Identities (COORD §3.2, §3.3, §9.1). A new identity starts active, at credential version 1 and generation 0. A
-- change of status, version or generation is one of four transitions, each matched to the one event that produced the
-- identity's new (generation, version) and, where it has one, to that event's record:
--   rotate       active, same generation, version + 1: the rotation to that version (unique), made in this
--                generation;
--   suspend      active to suspended, generation + 1: that generation's suspension event, whose suspension is live;
--   reinstate    suspended to active, generation + 1: that generation's reinstatement event, which ended a suspension;
--   revoke_self  active to revoked, generation + 1: that generation's permanent revocation, once every code it voids
--                is void.
-- Since a generation or version is reached by one event and only rises, an earlier event never authorizes a later
-- change. 0002's rules stay: revoked is final, and the version rises by one.
CREATE TRIGGER coord_identities_insert_initial BEFORE INSERT ON coord_identities
WHEN NEW.status IS NOT 'active' OR NEW.tv IS NOT 1 OR NEW.gen IS NOT 0
BEGIN
  SELECT RAISE(ABORT, 'coord_identities: a new identity starts active, at version 1 and generation 0');
END;

CREATE TRIGGER coord_identities_transition BEFORE UPDATE ON coord_identities
WHEN (NEW.status IS NOT OLD.status OR NEW.tv IS NOT OLD.tv OR NEW.gen IS NOT OLD.gen) AND NOT EXISTS (
  SELECT 1 FROM coord_events AS e
  WHERE e.subject = OLD.rid AND e.gen IS NEW.gen AND e.tv IS NEW.tv
    AND CASE e.action
      WHEN 'rotate' THEN OLD.status = 'active' AND NEW.status = 'active' AND NEW.gen = OLD.gen AND NEW.tv = OLD.tv + 1
      WHEN 'suspend' THEN OLD.status = 'active' AND NEW.status = 'suspended' AND NEW.gen = OLD.gen + 1
        AND NEW.tv = OLD.tv AND EXISTS (SELECT 1 FROM coord_suspensions WHERE suspend_event = e.id)
      WHEN 'reinstate' THEN OLD.status = 'suspended' AND NEW.status = 'active' AND NEW.gen = OLD.gen + 1
        AND NEW.tv = OLD.tv AND EXISTS (SELECT 1 FROM coord_suspensions WHERE reinstate_event = e.id)
      WHEN 'revoke_self' THEN OLD.status = 'active' AND NEW.status = 'revoked' AND NEW.gen = OLD.gen + 1
        AND NEW.tv = OLD.tv AND (SELECT count(*) FROM coord_code_voids WHERE event_id = e.id) = e.voided
        AND NOT EXISTS (SELECT 1 FROM coord_voidable WHERE rid = OLD.rid AND kind IS NULL)
      ELSE 0 END)
BEGIN
  SELECT RAISE(ABORT, 'coord_identities: a status or version change matches its own lifecycle event');
END;

INSERT INTO coord_schema (version) VALUES (4);
