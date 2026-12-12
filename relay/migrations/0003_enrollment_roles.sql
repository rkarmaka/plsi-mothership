-- 0003: supported kinds, kind initialization, codes, role grants and the audit events that guard every protected
-- change (contracts/COORD.md §4 to §10; 008C.1). It only adds tables, views and triggers; 0001 and 0002 are
-- unchanged.
-- It registers no kind: each kind arrives in its own reviewed migration (D1). Nothing here is reachable from a route.
--
-- Ids are a one-letter prefix, '_' and 32 lowercase hex digits (16 random bytes; relay/public/_worker.js/coord-ids.js):
-- r_ research id, e_ event, c_ code, g_ grant. Digests and request keys are 64 lowercase hex digits (SHA-256,
-- coord-codes.js). Times are service-clock seconds read with unixepoch() inside the change's own transaction. No
-- column holds a code, a nonce, a credential, a secret, a handle in an event, an email or an IP address.
--
-- Every protected change is one batch (coord-op.js): its first statement inserts the audit event only when every check
-- holds, and each later effect reads that event (this key and this attempt) and copies its values. So the database
-- refuses an effect row that does not name a matching event: the triggers below tie each code, grant and
-- initialization to the event that created or closed it. They cannot require that an event has all its effects; the
-- runner's pre-commit assertions (coord_assert) do that for changes it runs.
--
-- Integrity rules for application SQL, not an authorization boundary: whoever can write the database can drop them.
-- With recursive_triggers off (SQLite's default), REPLACE conflict resolution deletes a row without firing its DELETE
-- trigger, so each table's insert rule refuses a taken key before conflict resolution runs: a duplicate is an error
-- even with INSERT OR REPLACE, INSERT OR IGNORE, ON CONFLICT DO NOTHING or ON CONFLICT DO UPDATE.

-- Registries, filled only by migrations: no request creates a kind or an action.
CREATE TABLE coord_kinds (
  kind TEXT NOT NULL PRIMARY KEY
    CHECK (length(kind) BETWEEN 1 AND 32 AND kind GLOB '[a-z]*' AND kind NOT GLOB '*[^a-z0-9_]*')
) STRICT;

CREATE TABLE coord_actions (
  action TEXT NOT NULL PRIMARY KEY
    CHECK (length(action) BETWEEN 1 AND 32 AND action GLOB '[a-z]*' AND action NOT GLOB '*[^a-z_]*')
) STRICT;

-- The audit event of one committed protected change, and the guard row of its batch. key: the request key (SHA-256
-- of the request nonce, D8). fingerprint: what the request asked for (D8). attempt: the store's id for the one call
-- that wrote it. actor: the acting research id, or 'bootstrap' (the operator's secret) or 'operator' (reserved, §7).
-- commitment: an enrollment's recovery commitment (D3), a hash; never the nonce itself.
CREATE TABLE coord_events (
  id TEXT NOT NULL PRIMARY KEY
    CHECK (length(id) = 34 AND substr(id, 1, 2) = 'e_' AND substr(id, 3) NOT GLOB '*[^0-9a-f]*'),
  key TEXT NOT NULL UNIQUE CHECK (length(key) = 64 AND key NOT GLOB '*[^0-9a-f]*'),
  fingerprint TEXT NOT NULL CHECK (length(fingerprint) = 64 AND fingerprint NOT GLOB '*[^0-9a-f]*'),
  attempt TEXT NOT NULL UNIQUE
    CHECK (attempt GLOB '????????-????-????-????-????????????' AND attempt NOT GLOB '*[^-0-9a-f]*'),
  at INTEGER NOT NULL CHECK (at >= 0),
  actor TEXT NOT NULL CHECK (actor IN ('bootstrap', 'operator')
    OR (length(actor) = 34 AND substr(actor, 1, 2) = 'r_' AND substr(actor, 3) NOT GLOB '*[^0-9a-f]*')),
  action TEXT NOT NULL REFERENCES coord_actions (action),
  subject TEXT CHECK (subject IS NULL
    OR (length(subject) = 34 AND substr(subject, 1, 2) = 'r_' AND substr(subject, 3) NOT GLOB '*[^0-9a-f]*')),
  kind TEXT REFERENCES coord_kinds (kind),
  role TEXT CHECK (role IS NULL OR role IN ('steward', 'reviewer', 'executor')),
  code_id TEXT CHECK (code_id IS NULL
    OR (length(code_id) = 34 AND substr(code_id, 1, 2) = 'c_' AND substr(code_id, 3) NOT GLOB '*[^0-9a-f]*')),
  grant_id TEXT CHECK (grant_id IS NULL
    OR (length(grant_id) = 34 AND substr(grant_id, 1, 2) = 'g_' AND substr(grant_id, 3) NOT GLOB '*[^0-9a-f]*')),
  commitment TEXT CHECK (commitment IS NULL OR (length(commitment) = 64 AND commitment NOT GLOB '*[^0-9a-f]*'))
) STRICT;

-- A kind's permanent initialization (COORD §6): its first steward, the bootstrap code and the redeeming event.
CREATE TABLE coord_kind_init (
  kind TEXT NOT NULL PRIMARY KEY REFERENCES coord_kinds (kind),
  rid TEXT NOT NULL REFERENCES coord_identities (rid),
  code_id TEXT NOT NULL UNIQUE REFERENCES coord_codes (id),
  event_id TEXT NOT NULL UNIQUE REFERENCES coord_events (id),
  at INTEGER NOT NULL CHECK (at >= 0)
) STRICT;

-- A code (COORD §8): its random id and the SHA-256 digest of its text, never the text. issuer_grant: the steward grant
-- it was issued through, or NULL for an operator code (bootstrap secret). rid: the bound identity of a role or
-- bootstrap code. "Expired" is not a state: an outstanding code whose expires_at has passed.
CREATE TABLE coord_codes (
  id TEXT NOT NULL PRIMARY KEY
    CHECK (length(id) = 34 AND substr(id, 1, 2) = 'c_' AND substr(id, 3) NOT GLOB '*[^0-9a-f]*'),
  digest TEXT NOT NULL UNIQUE CHECK (length(digest) = 64 AND digest NOT GLOB '*[^0-9a-f]*'),
  type TEXT NOT NULL CHECK (type IN ('enrollment', 'role', 'bootstrap')),
  kind TEXT NOT NULL REFERENCES coord_kinds (kind),
  role TEXT CHECK (role IS NULL OR role IN ('steward', 'reviewer')),
  rid TEXT REFERENCES coord_identities (rid),
  issuer_grant TEXT REFERENCES coord_roles (id),
  issue_event TEXT NOT NULL UNIQUE REFERENCES coord_events (id),
  issued_at INTEGER NOT NULL CHECK (issued_at >= 0),
  expires_at INTEGER NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('outstanding', 'redeemed', 'cancelled')),
  closed_at INTEGER,
  close_event TEXT UNIQUE REFERENCES coord_events (id),
  -- the shape of each type; an operator issues only enrollment and bootstrap codes
  CHECK (CASE type
    WHEN 'enrollment' THEN role IS NULL AND rid IS NULL
    WHEN 'role' THEN role IS NOT NULL AND rid IS NOT NULL AND issuer_grant IS NOT NULL
    ELSE role IS 'steward' AND rid IS NOT NULL AND issuer_grant IS NULL END),
  -- at most the §8.2 lifetime of the type (config.js holds the lifetimes used)
  CHECK (expires_at > issued_at AND expires_at - issued_at <= CASE type
    WHEN 'enrollment' THEN 604800 WHEN 'role' THEN 259200 ELSE 86400 END),
  -- closing fields are set exactly when the code is closed, never before its issue, and a redemption is before expiry
  CHECK ((state IS 'outstanding') = (closed_at IS NULL) AND (closed_at IS NULL) = (close_event IS NULL)),
  CHECK (closed_at IS NULL OR closed_at >= issued_at),
  CHECK (state IS NOT 'redeemed' OR closed_at < expires_at)
) STRICT;

-- A role grant (COORD §4): live while ended_at is NULL. Only an initialized kind holds grants. A grant comes from one
-- code; re-appointment is a new grant, so codes issued through an ended grant stay dead (D4).
CREATE TABLE coord_roles (
  id TEXT NOT NULL PRIMARY KEY
    CHECK (length(id) = 34 AND substr(id, 1, 2) = 'g_' AND substr(id, 3) NOT GLOB '*[^0-9a-f]*'),
  rid TEXT NOT NULL REFERENCES coord_identities (rid),
  role TEXT NOT NULL CHECK (role IN ('steward', 'reviewer', 'executor')),
  kind TEXT NOT NULL REFERENCES coord_kind_init (kind),
  code_id TEXT NOT NULL UNIQUE REFERENCES coord_codes (id),
  granted_at INTEGER NOT NULL CHECK (granted_at >= 0),
  grant_event TEXT NOT NULL UNIQUE REFERENCES coord_events (id),
  ended_at INTEGER,
  end_event TEXT UNIQUE REFERENCES coord_events (id),
  CHECK ((ended_at IS NULL) = (end_event IS NULL)),
  CHECK (ended_at IS NULL OR ended_at >= granted_at)
) STRICT;

CREATE UNIQUE INDEX coord_roles_live ON coord_roles (rid, role, kind) WHERE ended_at IS NULL;

-- Effective authority (COORD §4.4), the one definition every authority and last-steward check reads: a live grant of
-- an active identity, not restricted in the grant's kind, in an initialized kind.
CREATE VIEW coord_effective_roles AS
SELECT g.id AS grant_id, g.rid AS rid, g.role AS role, g.kind AS kind
FROM coord_roles AS g
JOIN coord_identities AS i ON i.rid = g.rid AND i.status = 'active'
JOIN coord_kind_init AS k ON k.kind = g.kind
WHERE g.ended_at IS NULL
  AND NOT EXISTS (SELECT 1 FROM coord_restrictions AS r WHERE r.rid = g.rid AND r.kind = g.kind);

-- Pre-commit assertions: INSERT INTO coord_assert (ok) SELECT <condition> stores nothing and aborts the whole batch
-- unless the condition is exactly 1.
CREATE VIEW coord_assert AS SELECT NULL AS ok;

CREATE TRIGGER coord_assert_check INSTEAD OF INSERT ON coord_assert
WHEN NEW.ok IS NOT 1
BEGIN
  SELECT RAISE(ABORT, 'coord_assert: a pre-commit invariant failed');
END;

-- Registries: a row is added once and never changed or removed.
CREATE TRIGGER coord_kinds_insert_fresh BEFORE INSERT ON coord_kinds
WHEN EXISTS (SELECT 1 FROM coord_kinds WHERE kind = NEW.kind)
BEGIN
  SELECT RAISE(ABORT, 'coord_kinds: already registered');
END;

CREATE TRIGGER coord_kinds_fixed BEFORE UPDATE ON coord_kinds
BEGIN
  SELECT RAISE(ABORT, 'coord_kinds: never changed');
END;

CREATE TRIGGER coord_kinds_no_delete BEFORE DELETE ON coord_kinds
BEGIN
  SELECT RAISE(ABORT, 'coord_kinds: never deleted');
END;

CREATE TRIGGER coord_actions_insert_fresh BEFORE INSERT ON coord_actions
WHEN EXISTS (SELECT 1 FROM coord_actions WHERE action = NEW.action)
BEGIN
  SELECT RAISE(ABORT, 'coord_actions: already registered');
END;

CREATE TRIGGER coord_actions_fixed BEFORE UPDATE ON coord_actions
BEGIN
  SELECT RAISE(ABORT, 'coord_actions: never changed');
END;

CREATE TRIGGER coord_actions_no_delete BEFORE DELETE ON coord_actions
BEGIN
  SELECT RAISE(ABORT, 'coord_actions: never deleted');
END;

-- Events: append-only.
CREATE TRIGGER coord_events_insert_fresh BEFORE INSERT ON coord_events
WHEN EXISTS (SELECT 1 FROM coord_events WHERE id = NEW.id OR key = NEW.key OR attempt = NEW.attempt)
BEGIN
  SELECT RAISE(ABORT, 'coord_events: id, key or attempt already taken');
END;

CREATE TRIGGER coord_events_fixed BEFORE UPDATE ON coord_events
BEGIN
  SELECT RAISE(ABORT, 'coord_events: append-only');
END;

CREATE TRIGGER coord_events_no_delete BEFORE DELETE ON coord_events
BEGIN
  SELECT RAISE(ABORT, 'coord_events: append-only');
END;

-- Initialization: once per kind, permanent, and only through its bootstrap redemption event. The redemption writes
-- the initialization, then the steward grant, then closes the code.
CREATE TRIGGER coord_kind_init_insert_fresh BEFORE INSERT ON coord_kind_init
WHEN EXISTS (SELECT 1 FROM coord_kind_init WHERE kind = NEW.kind OR code_id = NEW.code_id OR event_id = NEW.event_id)
BEGIN
  SELECT RAISE(ABORT, 'coord_kind_init: the kind is already initialized');
END;

CREATE TRIGGER coord_kind_init_matches BEFORE INSERT ON coord_kind_init
WHEN NOT EXISTS (
  SELECT 1 FROM coord_events AS e JOIN coord_codes AS c ON c.id = NEW.code_id
  WHERE e.id = NEW.event_id AND e.action = 'bootstrap_redeem' AND e.kind IS NEW.kind AND e.subject IS NEW.rid
    AND e.actor IS NEW.rid AND e.code_id IS NEW.code_id AND e.at IS NEW.at
    AND c.type = 'bootstrap' AND c.kind = NEW.kind AND c.rid IS NEW.rid AND c.state = 'outstanding')
BEGIN
  SELECT RAISE(ABORT, 'coord_kind_init: must match its bootstrap redemption event and code');
END;

CREATE TRIGGER coord_kind_init_fixed BEFORE UPDATE ON coord_kind_init
BEGIN
  SELECT RAISE(ABORT, 'coord_kind_init: permanent');
END;

CREATE TRIGGER coord_kind_init_no_delete BEFORE DELETE ON coord_kind_init
BEGIN
  SELECT RAISE(ABORT, 'coord_kind_init: permanent');
END;

-- Codes: created outstanding by their issuing event; closed once, by a redemption or cancellation event of the same
-- code; otherwise never changed; never deleted. A role or bootstrap redemption writes its grant before closing the
-- code.
CREATE TRIGGER coord_codes_insert_fresh BEFORE INSERT ON coord_codes
WHEN EXISTS (SELECT 1 FROM coord_codes WHERE id = NEW.id OR digest = NEW.digest OR issue_event = NEW.issue_event)
BEGIN
  SELECT RAISE(ABORT, 'coord_codes: id, digest or issuing event already taken');
END;

CREATE TRIGGER coord_codes_insert_matches BEFORE INSERT ON coord_codes
WHEN NEW.state IS NOT 'outstanding' OR NOT EXISTS (
  SELECT 1 FROM coord_events AS e
  WHERE e.id = NEW.issue_event AND e.code_id IS NEW.id AND e.kind IS NEW.kind AND e.role IS NEW.role
    AND e.subject IS NEW.rid AND e.grant_id IS NEW.issuer_grant AND e.at IS NEW.issued_at
    AND CASE WHEN NEW.issuer_grant IS NULL THEN e.action = 'bootstrap_issue' AND e.actor = 'bootstrap'
      ELSE e.action = 'code_issue' AND EXISTS (SELECT 1 FROM coord_roles AS g WHERE g.id = NEW.issuer_grant
        AND g.rid = e.actor AND g.role = 'steward' AND g.kind = NEW.kind AND g.ended_at IS NULL) END)
BEGIN
  SELECT RAISE(ABORT, 'coord_codes: a new code is outstanding and matches its issuing event and grant');
END;

CREATE TRIGGER coord_codes_fixed BEFORE UPDATE ON coord_codes
WHEN NEW.id IS NOT OLD.id OR NEW.digest IS NOT OLD.digest OR NEW.type IS NOT OLD.type OR NEW.kind IS NOT OLD.kind
  OR NEW.role IS NOT OLD.role OR NEW.rid IS NOT OLD.rid OR NEW.issuer_grant IS NOT OLD.issuer_grant
  OR NEW.issue_event IS NOT OLD.issue_event OR NEW.issued_at IS NOT OLD.issued_at
  OR NEW.expires_at IS NOT OLD.expires_at
BEGIN
  SELECT RAISE(ABORT, 'coord_codes: only the state and closing fields change');
END;

CREATE TRIGGER coord_codes_close_once BEFORE UPDATE ON coord_codes
WHEN OLD.state IS NOT 'outstanding' OR NEW.state IS 'outstanding'
BEGIN
  SELECT RAISE(ABORT, 'coord_codes: an update closes an outstanding code, once');
END;

CREATE TRIGGER coord_codes_close_matches BEFORE UPDATE ON coord_codes
WHEN NOT EXISTS (
  SELECT 1 FROM coord_events AS e
  WHERE e.id = NEW.close_event AND e.code_id IS NEW.id AND e.kind IS NEW.kind AND e.at IS NEW.closed_at
    AND CASE NEW.state
      WHEN 'redeemed' THEN CASE NEW.type
        WHEN 'enrollment' THEN e.action = 'enroll'
          AND EXISTS (SELECT 1 FROM coord_identities WHERE rid = e.subject)
        WHEN 'role' THEN e.action = 'role_grant' AND e.subject IS NEW.rid
          AND EXISTS (SELECT 1 FROM coord_roles WHERE code_id = NEW.id AND grant_event = NEW.close_event)
        ELSE e.action = 'bootstrap_redeem' AND e.subject IS NEW.rid
          AND EXISTS (SELECT 1 FROM coord_roles WHERE code_id = NEW.id AND grant_event = NEW.close_event) END
      WHEN 'cancelled' THEN e.action
        IS CASE WHEN NEW.issuer_grant IS NULL THEN 'bootstrap_cancel' ELSE 'code_cancel' END
      ELSE 0 END)
BEGIN
  SELECT RAISE(ABORT, 'coord_codes: a closed code matches its closing event');
END;

CREATE TRIGGER coord_codes_no_delete BEFORE DELETE ON coord_codes
BEGIN
  SELECT RAISE(ABORT, 'coord_codes: never deleted');
END;

-- Grants: created live by the redemption of their own code, in that code's kind, role and identity; ended once, by a
-- revocation or renunciation event of the same grant; otherwise never changed; never deleted. No executor grant
-- until the executor endpoints are specified (O8); a later migration drops that rule.
CREATE TRIGGER coord_roles_insert_fresh BEFORE INSERT ON coord_roles
WHEN EXISTS (SELECT 1 FROM coord_roles
  WHERE id = NEW.id OR code_id = NEW.code_id OR grant_event = NEW.grant_event
    OR (rid = NEW.rid AND role = NEW.role AND kind = NEW.kind AND ended_at IS NULL))
BEGIN
  SELECT RAISE(ABORT, 'coord_roles: id, code or event already used, or the role is already held');
END;

CREATE TRIGGER coord_roles_no_executor BEFORE INSERT ON coord_roles
WHEN NEW.role = 'executor'
BEGIN
  SELECT RAISE(ABORT, 'coord_roles: no executor grant yet');
END;

CREATE TRIGGER coord_roles_insert_matches BEFORE INSERT ON coord_roles
WHEN NEW.ended_at IS NOT NULL OR NOT EXISTS (
  SELECT 1 FROM coord_events AS e JOIN coord_codes AS c ON c.id = NEW.code_id
  WHERE e.id = NEW.grant_event AND e.grant_id IS NEW.id AND e.subject IS NEW.rid AND e.actor IS NEW.rid
    AND e.kind IS NEW.kind AND e.role IS NEW.role AND e.code_id IS NEW.code_id AND e.at IS NEW.granted_at
    AND c.state = 'outstanding' AND c.kind = NEW.kind AND c.rid IS NEW.rid AND c.role IS NEW.role
    AND CASE e.action
      WHEN 'role_grant' THEN c.type = 'role'
      WHEN 'bootstrap_redeem' THEN c.type = 'bootstrap' AND EXISTS (SELECT 1 FROM coord_kind_init AS k
        WHERE k.kind = NEW.kind AND k.rid = NEW.rid AND k.code_id = NEW.code_id AND k.event_id = NEW.grant_event)
      ELSE 0 END)
BEGIN
  SELECT RAISE(ABORT, 'coord_roles: a new grant is live and matches its event, code and scope');
END;

CREATE TRIGGER coord_roles_fixed BEFORE UPDATE ON coord_roles
WHEN NEW.id IS NOT OLD.id OR NEW.rid IS NOT OLD.rid OR NEW.role IS NOT OLD.role OR NEW.kind IS NOT OLD.kind
  OR NEW.code_id IS NOT OLD.code_id OR NEW.granted_at IS NOT OLD.granted_at
  OR NEW.grant_event IS NOT OLD.grant_event
BEGIN
  SELECT RAISE(ABORT, 'coord_roles: only the ending fields change');
END;

CREATE TRIGGER coord_roles_end_once BEFORE UPDATE ON coord_roles
WHEN OLD.ended_at IS NOT NULL OR NEW.ended_at IS NULL
BEGIN
  SELECT RAISE(ABORT, 'coord_roles: an update ends a live grant, once');
END;

CREATE TRIGGER coord_roles_end_matches BEFORE UPDATE ON coord_roles
WHEN NOT EXISTS (
  SELECT 1 FROM coord_events AS e
  WHERE e.id = NEW.end_event AND e.grant_id IS NEW.id AND e.subject IS NEW.rid AND e.kind IS NEW.kind
    AND e.role IS NEW.role AND e.at IS NEW.ended_at
    AND CASE e.action WHEN 'role_renounce' THEN e.actor IS NEW.rid WHEN 'role_revoke' THEN e.actor IS NOT NEW.rid
      ELSE 0 END)
BEGIN
  SELECT RAISE(ABORT, 'coord_roles: an ended grant matches its ending event');
END;

CREATE TRIGGER coord_roles_no_delete BEFORE DELETE ON coord_roles
BEGIN
  SELECT RAISE(ABORT, 'coord_roles: never deleted');
END;

-- The actions of 008C (COORD §10). No kind is registered here.
INSERT INTO coord_actions (action) VALUES ('bootstrap_issue'), ('bootstrap_cancel'), ('bootstrap_redeem'),
  ('code_issue'), ('code_cancel'), ('enroll'), ('role_grant'), ('role_revoke'), ('role_renounce');

INSERT INTO coord_schema (version) VALUES (3);
