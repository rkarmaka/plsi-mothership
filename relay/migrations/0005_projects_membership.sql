-- 0005: projects and membership (contracts/COORD.md §4.1, §4.6, §10; 008E.1a). The first slice of the shared
-- scientific kernel: subject-independent projects of an initialized kind, and the membership offers and memberships
-- of a project. 0001 to 0004 are unchanged. It registers no kind, adds no role, code or grant, and nothing here is
-- reachable from a route. Which identities may create a project, offer membership or remove a member is chosen by the
-- kind's static domain definition (relay/public/_worker.js/coord-domains.js) and checked in each change's guard;
-- these rules hold whatever a domain chooses.
--
-- Ids: p_ project, i_ membership offer, m_ membership (relay/public/_worker.js/coord-ids.js). A project's kind,
-- owner and creator never change. An owner-led project's owner is its creator; a communal project has no owner (NULL),
-- never a stand-in. The owner is not a member: it is never offered membership and never holds one, so no membership
-- operation can make it leave or remove it, and nothing transfers ownership. An offer is bound to one existing identity
-- and becomes a membership only through that identity's own acceptance event, while neither that identity nor its
-- issuer has been suspended, revoked or restricted in the kind since the offer was issued. A membership ends once, by
-- its member leaving or by another identity removing it; rejoining is a new offer and a new membership. Nothing is
-- deleted.
--
-- Integrity rules for application SQL, not an authorization boundary: whoever can write the database can drop them.
-- As in 0002 to 0004, each insert rule refuses a taken key before conflict resolution runs, because the REPLACE
-- resolution deletes a row without firing its DELETE trigger (recursive_triggers off). The new unique indexes on
-- coord_events have such a rule too. They cannot require that an event has all its effects; the runner's
-- post-conditions do that for the changes it runs.

-- a. Precondition, before anything changes: the store is exactly at version 4.
INSERT INTO coord_assert (ok) SELECT count(*) = 4 AND max(version) = 4 FROM coord_schema;

-- b. The actions of 008E.1a (COORD §10).
INSERT INTO coord_actions (action) VALUES ('project_create'), ('member_offer'), ('offer_cancel'), ('member_join'),
  ('member_leave'), ('member_remove');

-- c. Event fields: the project, offer and membership an event creates or ends.
ALTER TABLE coord_events ADD COLUMN project_id TEXT CHECK (project_id IS NULL OR (length(project_id) = 34
  AND substr(project_id, 1, 2) = 'p_' AND substr(project_id, 3) NOT GLOB '*[^0-9a-f]*'));
ALTER TABLE coord_events ADD COLUMN offer_id TEXT CHECK (offer_id IS NULL OR (length(offer_id) = 34
  AND substr(offer_id, 1, 2) = 'i_' AND substr(offer_id, 3) NOT GLOB '*[^0-9a-f]*'));
ALTER TABLE coord_events ADD COLUMN membership_id TEXT CHECK (membership_id IS NULL OR (length(membership_id) = 34
  AND substr(membership_id, 1, 2) = 'm_' AND substr(membership_id, 3) NOT GLOB '*[^0-9a-f]*'));

-- One event creates each project, offer and membership, so each record names the one event that made it.
CREATE UNIQUE INDEX coord_events_project ON coord_events (project_id) WHERE action = 'project_create';
CREATE UNIQUE INDEX coord_events_offer ON coord_events (offer_id) WHERE action = 'member_offer';
CREATE UNIQUE INDEX coord_events_membership ON coord_events (membership_id) WHERE action = 'member_join';

CREATE TRIGGER coord_events_project_fresh BEFORE INSERT ON coord_events
WHEN EXISTS (SELECT 1 FROM coord_events
  WHERE (action = 'project_create' AND NEW.action = 'project_create' AND project_id = NEW.project_id)
    OR (action = 'member_offer' AND NEW.action = 'member_offer' AND offer_id = NEW.offer_id)
    OR (action = 'member_join' AND NEW.action = 'member_join' AND membership_id = NEW.membership_id))
BEGIN
  SELECT RAISE(ABORT, 'coord_events: a project, offer or membership already created');
END;

-- The shape of each event. The new fields belong to their own actions only. A project change is kind-scoped, by a
-- research identity (never the bootstrap secret; 0004 already refuses the operator), and carries no role, code or
-- commitment; only an offer names a grant, the steward grant it was issued through. Its subject: a project's owner
-- (none for a communal project), an offer's target (never its issuer), a joining or leaving member (the actor), a
-- removed member (never the actor).
CREATE TRIGGER coord_events_project_shape BEFORE INSERT ON coord_events
WHEN NOT ((NEW.project_id IS NOT NULL) = (NEW.action IN ('project_create', 'member_offer', 'offer_cancel',
    'member_join', 'member_leave', 'member_remove'))
  AND (NEW.offer_id IS NOT NULL) = (NEW.action IN ('member_offer', 'offer_cancel', 'member_join'))
  AND (NEW.membership_id IS NOT NULL) = (NEW.action IN ('member_join', 'member_leave', 'member_remove'))
  AND CASE WHEN NEW.project_id IS NOT NULL
    THEN NEW.actor GLOB 'r_*' AND NEW.kind IS NOT NULL AND NEW.role IS NULL AND NEW.code_id IS NULL
      AND NEW.commitment IS NULL AND (NEW.grant_id IS NULL OR NEW.action = 'member_offer')
      AND CASE NEW.action
        WHEN 'project_create' THEN NEW.subject IS NULL OR NEW.subject IS NEW.actor
        WHEN 'member_offer' THEN NEW.subject IS NOT NULL AND NEW.subject IS NOT NEW.actor
        WHEN 'offer_cancel' THEN NEW.subject IS NOT NULL
        WHEN 'member_remove' THEN NEW.subject IS NOT NULL AND NEW.subject IS NOT NEW.actor
        ELSE NEW.subject IS NEW.actor END
    ELSE 1 END)
BEGIN
  SELECT RAISE(ABORT, 'coord_events: a project field or actor outside its action''s shape');
END;

-- d. Projects (COORD §4.1): of one initialized kind, fixed for ever, created by one event. created_by is the creating
-- identity, for its quota; it confers nothing. owner is the creator (owner-led) or NULL (communal).
CREATE TABLE coord_projects (
  id TEXT NOT NULL PRIMARY KEY
    CHECK (length(id) = 34 AND substr(id, 1, 2) = 'p_' AND substr(id, 3) NOT GLOB '*[^0-9a-f]*'),
  kind TEXT NOT NULL REFERENCES coord_kind_init (kind),
  owner TEXT REFERENCES coord_identities (rid),
  created_by TEXT NOT NULL REFERENCES coord_identities (rid),
  created_at INTEGER NOT NULL CHECK (created_at >= 0),
  create_event TEXT NOT NULL UNIQUE REFERENCES coord_events (id),
  CHECK (owner IS NULL OR owner = created_by)
) STRICT;

CREATE INDEX coord_projects_creator ON coord_projects (kind, created_by);

CREATE TRIGGER coord_projects_insert_fresh BEFORE INSERT ON coord_projects
WHEN EXISTS (SELECT 1 FROM coord_projects WHERE id = NEW.id OR create_event = NEW.create_event)
BEGIN
  SELECT RAISE(ABORT, 'coord_projects: id or event already used');
END;

CREATE TRIGGER coord_projects_insert_matches BEFORE INSERT ON coord_projects
WHEN NOT EXISTS (SELECT 1 FROM coord_events AS e
  WHERE e.id = NEW.create_event AND e.action = 'project_create' AND e.project_id IS NEW.id AND e.kind IS NEW.kind
    AND e.actor IS NEW.created_by AND e.subject IS NEW.owner AND e.at IS NEW.created_at)
BEGIN
  SELECT RAISE(ABORT, 'coord_projects: a new project matches its creating event');
END;

-- One ownership policy per kind: its projects are all owner-led or all communal, as its domain definition chose.
CREATE TRIGGER coord_projects_one_policy BEFORE INSERT ON coord_projects
WHEN EXISTS (SELECT 1 FROM coord_projects WHERE kind = NEW.kind AND (owner IS NULL) IS NOT (NEW.owner IS NULL))
BEGIN
  SELECT RAISE(ABORT, 'coord_projects: a kind''s projects are all owner-led or all communal');
END;

CREATE TRIGGER coord_projects_fixed BEFORE UPDATE ON coord_projects
BEGIN
  SELECT RAISE(ABORT, 'coord_projects: never changed');
END;

CREATE TRIGGER coord_projects_no_delete BEFORE DELETE ON coord_projects
BEGIN
  SELECT RAISE(ABORT, 'coord_projects: never deleted');
END;

-- e. Membership offers: bound to one identity (rid), issued by another (issuer) as the project's owner (issuer_grant
-- NULL) or through a live steward grant of the project's kind. issuer_gen and issuer_rev: the issuer's lifecycle
-- generation and restriction revision in the kind at issuance (0004), so the guard of an acceptance can tell that the
-- issuer has since been suspended, revoked or restricted, even if that was undone. rid_gen and rid_rev: the same two
-- numbers of the bound identity, active and unrestricted in the kind at issuance; a membership is written from the
-- offer only while both are unchanged, so the offer dies for good once its recipient is suspended, permanently revoked
-- or restricted in the kind, even if that is undone. A rotation keeps the generation, and a restriction in another
-- kind is not counted. "Expired" is not a state: an outstanding offer whose expires_at has passed. An expired or dead
-- offer stays outstanding and recorded: it blocks another offer to the same identity until it is cancelled.
CREATE TABLE coord_member_offers (
  id TEXT NOT NULL PRIMARY KEY
    CHECK (length(id) = 34 AND substr(id, 1, 2) = 'i_' AND substr(id, 3) NOT GLOB '*[^0-9a-f]*'),
  project_id TEXT NOT NULL REFERENCES coord_projects (id),
  rid TEXT NOT NULL REFERENCES coord_identities (rid),
  issuer TEXT NOT NULL REFERENCES coord_identities (rid),
  issuer_grant TEXT REFERENCES coord_roles (id),
  issuer_gen INTEGER NOT NULL CHECK (issuer_gen BETWEEN 0 AND 999999999999999),
  issuer_rev INTEGER NOT NULL CHECK (issuer_rev >= 0),
  rid_gen INTEGER NOT NULL CHECK (rid_gen BETWEEN 0 AND 999999999999999),
  rid_rev INTEGER NOT NULL CHECK (rid_rev >= 0),
  issued_at INTEGER NOT NULL CHECK (issued_at >= 0),
  expires_at INTEGER NOT NULL,
  issue_event TEXT NOT NULL UNIQUE REFERENCES coord_events (id),
  state TEXT NOT NULL CHECK (state IN ('outstanding', 'accepted', 'cancelled')),
  closed_at INTEGER,
  close_event TEXT UNIQUE REFERENCES coord_events (id),
  CHECK (rid IS NOT issuer),
  -- at most 72 hours (config.js COORD.ttl.offer holds the lifetime used)
  CHECK (expires_at > issued_at AND expires_at - issued_at <= 259200),
  -- closing fields are set exactly when the offer is closed, never before its issue, and an acceptance is before expiry
  CHECK ((state IS 'outstanding') = (closed_at IS NULL) AND (closed_at IS NULL) = (close_event IS NULL)),
  CHECK (closed_at IS NULL OR closed_at >= issued_at),
  CHECK (state IS NOT 'accepted' OR closed_at < expires_at)
) STRICT;

CREATE UNIQUE INDEX coord_member_offers_outstanding ON coord_member_offers (project_id, rid)
  WHERE state = 'outstanding';

CREATE TRIGGER coord_member_offers_insert_fresh BEFORE INSERT ON coord_member_offers
WHEN EXISTS (SELECT 1 FROM coord_member_offers WHERE id = NEW.id OR issue_event = NEW.issue_event
  OR (project_id = NEW.project_id AND rid = NEW.rid AND state = 'outstanding'))
BEGIN
  SELECT RAISE(ABORT, 'coord_member_offers: id or event already used, or an offer is already outstanding');
END;

-- A new offer is outstanding and matches its event; its target is not the owner, holds no live membership, and is
-- active and unrestricted in the kind at the recorded generation and revision; its issuer was active and unrestricted
-- in the kind, at the recorded generation and revision, and is the owner (no grant) or holds the live steward grant it
-- names, in the project's kind.
CREATE TRIGGER coord_member_offers_insert_matches BEFORE INSERT ON coord_member_offers
WHEN NEW.state IS NOT 'outstanding' OR NOT EXISTS (
  SELECT 1 FROM coord_events AS e
  JOIN coord_projects AS p ON p.id = NEW.project_id
  JOIN coord_identities AS i ON i.rid = NEW.issuer
  JOIN coord_identities AS t ON t.rid = NEW.rid
  WHERE e.id = NEW.issue_event AND e.action = 'member_offer' AND e.offer_id IS NEW.id AND e.project_id IS NEW.project_id
    AND e.kind IS p.kind AND e.subject IS NEW.rid AND e.actor IS NEW.issuer AND e.grant_id IS NEW.issuer_grant
    AND e.at IS NEW.issued_at AND NEW.rid IS NOT p.owner
    AND NOT EXISTS (SELECT 1 FROM coord_memberships AS m WHERE m.project_id = NEW.project_id AND m.rid = NEW.rid
      AND m.ended_at IS NULL)
    AND t.status = 'active' AND t.gen = NEW.rid_gen
    AND NOT EXISTS (SELECT 1 FROM coord_kind_restrictions AS r WHERE r.rid = NEW.rid AND r.kind = p.kind
      AND r.lifted_at IS NULL)
    AND NEW.rid_rev = (SELECT count(*) + count(lifted_at) FROM coord_kind_restrictions AS r
      WHERE r.rid = NEW.rid AND r.kind = p.kind)
    AND i.status = 'active' AND i.gen = NEW.issuer_gen
    AND NOT EXISTS (SELECT 1 FROM coord_kind_restrictions AS r WHERE r.rid = NEW.issuer AND r.kind = p.kind
      AND r.lifted_at IS NULL)
    AND NEW.issuer_rev = (SELECT count(*) + count(lifted_at) FROM coord_kind_restrictions AS r
      WHERE r.rid = NEW.issuer AND r.kind = p.kind)
    AND CASE WHEN NEW.issuer_grant IS NULL THEN NEW.issuer IS p.owner
      ELSE EXISTS (SELECT 1 FROM coord_roles AS g WHERE g.id = NEW.issuer_grant AND g.rid = NEW.issuer
        AND g.role = 'steward' AND g.kind = p.kind AND g.ended_at IS NULL) END)
BEGIN
  SELECT RAISE(ABORT, 'coord_member_offers: a new offer is outstanding and matches its event, target and issuer');
END;

CREATE TRIGGER coord_member_offers_fixed BEFORE UPDATE ON coord_member_offers
WHEN NEW.id IS NOT OLD.id OR NEW.project_id IS NOT OLD.project_id OR NEW.rid IS NOT OLD.rid
  OR NEW.issuer IS NOT OLD.issuer OR NEW.issuer_grant IS NOT OLD.issuer_grant OR NEW.issuer_gen IS NOT OLD.issuer_gen
  OR NEW.issuer_rev IS NOT OLD.issuer_rev OR NEW.rid_gen IS NOT OLD.rid_gen OR NEW.rid_rev IS NOT OLD.rid_rev
  OR NEW.issued_at IS NOT OLD.issued_at OR NEW.expires_at IS NOT OLD.expires_at
  OR NEW.issue_event IS NOT OLD.issue_event
BEGIN
  SELECT RAISE(ABORT, 'coord_member_offers: only the state and closing fields change');
END;

CREATE TRIGGER coord_member_offers_close_once BEFORE UPDATE ON coord_member_offers
WHEN OLD.state IS NOT 'outstanding' OR NEW.state IS 'outstanding'
BEGIN
  SELECT RAISE(ABORT, 'coord_member_offers: an update closes an outstanding offer, once');
END;

-- Closed by the target's acceptance, which has already written its membership from this offer, or by a cancellation.
CREATE TRIGGER coord_member_offers_close_matches BEFORE UPDATE ON coord_member_offers
WHEN NOT EXISTS (SELECT 1 FROM coord_events AS e
  WHERE e.id = NEW.close_event AND e.offer_id IS NEW.id AND e.project_id IS NEW.project_id AND e.subject IS NEW.rid
    AND e.at IS NEW.closed_at
    AND CASE NEW.state
      WHEN 'accepted' THEN e.action = 'member_join' AND e.actor IS NEW.rid
        AND EXISTS (SELECT 1 FROM coord_memberships WHERE offer_id = NEW.id AND join_event = NEW.close_event)
      WHEN 'cancelled' THEN e.action = 'offer_cancel'
      ELSE 0 END)
BEGIN
  SELECT RAISE(ABORT, 'coord_member_offers: a closed offer matches its closing event');
END;

CREATE TRIGGER coord_member_offers_no_delete BEFORE DELETE ON coord_member_offers
BEGIN
  SELECT RAISE(ABORT, 'coord_member_offers: never deleted');
END;

-- f. Memberships (COORD §4.6): live while ended_at is NULL, at most one live per project and identity. A membership
-- comes from one accepted offer; rejoining is a new offer and a new membership, so an ended one never revives.
CREATE TABLE coord_memberships (
  id TEXT NOT NULL PRIMARY KEY
    CHECK (length(id) = 34 AND substr(id, 1, 2) = 'm_' AND substr(id, 3) NOT GLOB '*[^0-9a-f]*'),
  project_id TEXT NOT NULL REFERENCES coord_projects (id),
  rid TEXT NOT NULL REFERENCES coord_identities (rid),
  offer_id TEXT NOT NULL UNIQUE REFERENCES coord_member_offers (id),
  joined_at INTEGER NOT NULL CHECK (joined_at >= 0),
  join_event TEXT NOT NULL UNIQUE REFERENCES coord_events (id),
  ended_at INTEGER,
  end_event TEXT UNIQUE REFERENCES coord_events (id),
  CHECK ((ended_at IS NULL) = (end_event IS NULL)),
  CHECK (ended_at IS NULL OR ended_at >= joined_at)
) STRICT;

CREATE UNIQUE INDEX coord_memberships_live ON coord_memberships (project_id, rid) WHERE ended_at IS NULL;

CREATE TRIGGER coord_memberships_insert_fresh BEFORE INSERT ON coord_memberships
WHEN EXISTS (SELECT 1 FROM coord_memberships WHERE id = NEW.id OR offer_id = NEW.offer_id OR join_event = NEW.join_event
  OR (project_id = NEW.project_id AND rid = NEW.rid AND ended_at IS NULL))
BEGIN
  SELECT RAISE(ABORT, 'coord_memberships: id, offer or event already used, or the identity is already a member');
END;

-- A new membership is live and matches its acceptance event, by its own member, from an outstanding offer of the
-- same project bound to that member, not expired at the event's time, whose member has the generation and restriction
-- revision in the kind recorded on the offer; the owner is never a member.
CREATE TRIGGER coord_memberships_insert_matches BEFORE INSERT ON coord_memberships
WHEN NEW.ended_at IS NOT NULL OR NOT EXISTS (
  SELECT 1 FROM coord_events AS e
  JOIN coord_member_offers AS o ON o.id = NEW.offer_id
  JOIN coord_projects AS p ON p.id = NEW.project_id
  WHERE e.id = NEW.join_event AND e.action = 'member_join' AND e.membership_id IS NEW.id AND e.offer_id IS NEW.offer_id
    AND e.project_id IS NEW.project_id AND e.kind IS p.kind AND e.subject IS NEW.rid AND e.actor IS NEW.rid
    AND e.at IS NEW.joined_at AND o.state = 'outstanding' AND o.project_id = NEW.project_id AND o.rid = NEW.rid
    AND o.expires_at > e.at AND NEW.rid IS NOT p.owner
    AND (SELECT gen FROM coord_identities WHERE rid = NEW.rid) IS o.rid_gen
    AND (SELECT count(*) + count(lifted_at) FROM coord_kind_restrictions WHERE rid = NEW.rid AND kind = p.kind)
      = o.rid_rev)
BEGIN
  SELECT RAISE(ABORT, 'coord_memberships: a new membership is live and matches its acceptance event and offer');
END;

CREATE TRIGGER coord_memberships_fixed BEFORE UPDATE ON coord_memberships
WHEN NEW.id IS NOT OLD.id OR NEW.project_id IS NOT OLD.project_id OR NEW.rid IS NOT OLD.rid
  OR NEW.offer_id IS NOT OLD.offer_id OR NEW.joined_at IS NOT OLD.joined_at OR NEW.join_event IS NOT OLD.join_event
BEGIN
  SELECT RAISE(ABORT, 'coord_memberships: only the ending fields change');
END;

CREATE TRIGGER coord_memberships_end_once BEFORE UPDATE ON coord_memberships
WHEN OLD.ended_at IS NOT NULL OR NEW.ended_at IS NULL
BEGIN
  SELECT RAISE(ABORT, 'coord_memberships: an update ends a live membership, once');
END;

CREATE TRIGGER coord_memberships_end_matches BEFORE UPDATE ON coord_memberships
WHEN NOT EXISTS (SELECT 1 FROM coord_events AS e
  WHERE e.id = NEW.end_event AND e.membership_id IS NEW.id AND e.project_id IS NEW.project_id AND e.subject IS NEW.rid
    AND e.at IS NEW.ended_at
    AND CASE e.action WHEN 'member_leave' THEN e.actor IS NEW.rid WHEN 'member_remove' THEN e.actor IS NOT NEW.rid
      ELSE 0 END)
BEGIN
  SELECT RAISE(ABORT, 'coord_memberships: an ended membership matches its ending event');
END;

CREATE TRIGGER coord_memberships_no_delete BEFORE DELETE ON coord_memberships
BEGIN
  SELECT RAISE(ABORT, 'coord_memberships: never deleted');
END;

INSERT INTO coord_schema (version) VALUES (5);
