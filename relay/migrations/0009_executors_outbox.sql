-- 0009: the independent executor principal, the transactional outbox and the execution records of 008F.1 and 008F.2
-- (contracts/COORD.md §4.10; 008F Phase A F1 to F6, F18 and F19, and the 008F.1 decisions of 2026-12-16). 0001 to
-- 0008 are unchanged and no earlier rule is replaced. It registers no kind and no effect producer, and nothing here is
-- reachable from a route.
--
-- Executors (coord_executors). An executor is its own principal, never a research identity and never a role holder: a
-- row created by an effective steward of one initialized kind, for that kind and an explicit set of effect types, and
-- authenticated by its own plsx1 credential (relay/public/_worker.js/executor-auth.js). Its id has the actor format
-- (r_ and 32 hex digits), because coord_events.actor admits nothing else without a rebuild; the id namespace is shared
-- with research identities and kept disjoint in both directions, so an id belongs to exactly one of the two tables. No
-- scientific or administrative table references coord_executors, so the earlier foreign keys to coord_identities keep
-- an executor out of every membership, authorship, consent, review, decision and grant. An executor expires at most 90
-- days after its creation (decided 2026-12-16; config.js COORD.ttl.executor) and is revoked once, by any effective
-- steward of its kind; its credential version stays 1, since rotation is by replacement (F3).
--
-- Events. executor_id names the target executor of executor_create and executor_revoke, and equals the actor of
-- effect_claim, effect_report and effect_observe, so every event row says by itself whether its actor is an executor.
-- The actor is a live, unexpired executor of the event's kind exactly for those three actions, present and future.
--
-- Effects (f_, coord_effects): the outbox. One row is the durable, authorized intent that one exact external operation
-- take place: a type from a fixed kernel list, its exact scope and immutable parameters copied from authoritative rows,
-- and the event of the protected change that created it. Which actions may create which types comes from
-- coord_effect_producers, a registry filled only by migrations, as coord_kinds and coord_actions are; this migration
-- registers none, so no production change creates an effect yet. An executor's event never creates one.
-- snapshot_share and snapshot_unshare are refused until a later migration gives them their publication scope.
--
-- Lifecycle: pending, claimed, unknown, blocked, done, failed, cancelled. Each update is one allowed transition, made
-- by the event that names the effect (last_event), and the effect's id is its stable internal idempotency identity. A
-- claim (effect_claim, by an executor in scope) starts one attempt (a_, coord_effect_attempts), numbered per effect,
-- with a lease of at most 3,600 seconds; an effect has at most 20 attempts and at most one open. Only the effect's
-- current attempt is closed: by its own executor's report (succeeded, failed, unknown), or after its lease expired by
-- an observation (lapsed). An expired lease is never a claimable state: it must be resolved by an observation first.
-- Observations (coord_effect_observations) record what an executor found by the effect's identity: present, absent,
-- conflict, duplicate or drift. A blocked effect is resolved only by a steward of its kind (effect_cancel,
-- effect_requeue). Nothing is ever deleted.
--
-- The operations that claim, report, observe, cancel and requeue are 008F.2's; these rules bind them in advance.
-- Per-type uniqueness (one live snapshot per reference, the coalescing projection per kind, share and unshare pairs)
-- and type-specific columns arrive with each type's producer, as forward indexes and columns.
--
-- Integrity rules for application SQL, not an authorization boundary: whoever can write the database can drop them, and
-- the database cannot tell a migration's registration from application SQL. As in 0002 to 0008, each insert rule
-- refuses a taken key before conflict resolution runs, because the REPLACE resolution deletes a row without firing its
-- DELETE trigger (recursive_triggers off). They cannot require that an event has all its effects; the runner's
-- post-conditions do that for the changes it runs.

-- a. Precondition, before anything changes: the store is exactly at version 8.
INSERT INTO coord_assert (ok) SELECT count(*) = 8 AND max(version) = 8 FROM coord_schema;

-- b. The actions of 008F.1 and 008F.2 (COORD §10).
INSERT INTO coord_actions (action) VALUES ('executor_create'), ('executor_revoke'), ('effect_claim'), ('effect_report'),
  ('effect_observe'), ('effect_cancel'), ('effect_requeue');

-- c. Event fields: the executor an event creates, revokes or is made by; the effect and the attempt it acts on.
ALTER TABLE coord_events ADD COLUMN executor_id TEXT CHECK (executor_id IS NULL OR (length(executor_id) = 34
  AND substr(executor_id, 1, 2) = 'r_' AND substr(executor_id, 3) NOT GLOB '*[^0-9a-f]*'));
ALTER TABLE coord_events ADD COLUMN effect_id TEXT CHECK (effect_id IS NULL OR (length(effect_id) = 34
  AND substr(effect_id, 1, 2) = 'f_' AND substr(effect_id, 3) NOT GLOB '*[^0-9a-f]*'));
ALTER TABLE coord_events ADD COLUMN attempt_id TEXT CHECK (attempt_id IS NULL OR (length(attempt_id) = 34
  AND substr(attempt_id, 1, 2) = 'a_' AND substr(attempt_id, 3) NOT GLOB '*[^0-9a-f]*'));

-- One event creates and one revokes each executor; one claim starts and one report closes each attempt.
CREATE UNIQUE INDEX coord_events_executor ON coord_events (executor_id) WHERE action = 'executor_create';
CREATE UNIQUE INDEX coord_events_executor_end ON coord_events (executor_id) WHERE action = 'executor_revoke';
CREATE UNIQUE INDEX coord_events_claim ON coord_events (attempt_id) WHERE action = 'effect_claim';
CREATE UNIQUE INDEX coord_events_report ON coord_events (attempt_id) WHERE action = 'effect_report';

CREATE TRIGGER coord_events_execution_fresh BEFORE INSERT ON coord_events
WHEN EXISTS (SELECT 1 FROM coord_events
  WHERE (action = 'executor_create' AND NEW.action = 'executor_create' AND executor_id = NEW.executor_id)
    OR (action = 'executor_revoke' AND NEW.action = 'executor_revoke' AND executor_id = NEW.executor_id)
    OR (action = 'effect_claim' AND NEW.action = 'effect_claim' AND attempt_id = NEW.attempt_id)
    OR (action = 'effect_report' AND NEW.action = 'effect_report' AND attempt_id = NEW.attempt_id))
BEGIN
  SELECT RAISE(ABORT, 'coord_events: an executor or attempt event already recorded');
END;

-- The principal partition and the shape of each execution event. For every action, present and future: the actor is an
-- executor exactly when the action is an executor's (effect_claim, effect_report, effect_observe), and then it is live,
-- unexpired, of the event's kind, and named by executor_id. So no executor is the actor of any other change, and no
-- research identity, bootstrap or operator claims, reports or observes. executor_id belongs to the executor actions
-- and to executor_create and executor_revoke, which name their target; effect_id to the five effect actions; attempt_id
-- to the executor actions only (a report always names its attempt). Steward actions (executor_create,
-- executor_revoke, effect_cancel, effect_requeue) are by a research identity, in a kind, under a steward grant. None
-- of the seven names an identity subject, a code or a commitment; the earlier shape rules keep every project,
-- scientific and lifecycle field of these actions empty.
CREATE TRIGGER coord_events_execution_shape BEFORE INSERT ON coord_events
WHEN NOT ((EXISTS (SELECT 1 FROM coord_executors WHERE id = NEW.actor))
    = (NEW.action IN ('effect_claim', 'effect_report', 'effect_observe'))
  AND (NEW.executor_id IS NOT NULL) = (NEW.action IN ('executor_create', 'executor_revoke', 'effect_claim',
    'effect_report', 'effect_observe'))
  AND (NEW.effect_id IS NOT NULL) = (NEW.action IN ('effect_claim', 'effect_report', 'effect_observe', 'effect_cancel',
    'effect_requeue'))
  AND (NEW.attempt_id IS NULL OR NEW.action IN ('effect_claim', 'effect_report', 'effect_observe'))
  AND CASE WHEN NEW.action IN ('effect_claim', 'effect_report', 'effect_observe')
    THEN NEW.executor_id IS NEW.actor AND NEW.subject IS NULL AND NEW.role IS NULL AND NEW.code_id IS NULL
      AND NEW.grant_id IS NULL AND NEW.commitment IS NULL
      AND (NEW.attempt_id IS NOT NULL OR NEW.action IS NOT 'effect_report')
      AND EXISTS (SELECT 1 FROM coord_executors AS x WHERE x.id = NEW.actor AND x.kind IS NEW.kind
        AND x.revoked_at IS NULL AND NEW.at < x.expires_at)
    WHEN NEW.action IN ('executor_create', 'executor_revoke', 'effect_cancel', 'effect_requeue')
    THEN NEW.actor GLOB 'r_*' AND NEW.kind IS NOT NULL AND NEW.subject IS NULL AND NEW.role IS 'steward'
      AND NEW.grant_id IS NOT NULL AND NEW.code_id IS NULL AND NEW.commitment IS NULL
      AND NEW.executor_id IS NOT NEW.actor
    ELSE 1 END)
BEGIN
  SELECT RAISE(ABORT, 'coord_events: an execution field or actor outside its action''s shape');
END;

-- d. Executors. name: a label for people, [a-z0-9_-]{3,32}, unique in its kind for good; never a credential. types: the
-- number of effect types it is scoped to, all written by its creating event (coord_executor_types).
CREATE TABLE coord_executors (
  id TEXT NOT NULL PRIMARY KEY
    CHECK (length(id) = 34 AND substr(id, 1, 2) = 'r_' AND substr(id, 3) NOT GLOB '*[^0-9a-f]*'),
  kind TEXT NOT NULL REFERENCES coord_kind_init (kind),
  name TEXT NOT NULL CHECK (length(name) BETWEEN 3 AND 32 AND name NOT GLOB '*[^-a-z0-9_]*'),
  tv INTEGER NOT NULL CHECK (tv BETWEEN 1 AND 999999999999999),
  types INTEGER NOT NULL CHECK (types BETWEEN 1 AND 4),
  created_by TEXT NOT NULL REFERENCES coord_identities (rid),
  issuer_grant TEXT NOT NULL REFERENCES coord_roles (id),
  created_at INTEGER NOT NULL CHECK (created_at >= 0),
  expires_at INTEGER NOT NULL,
  create_event TEXT NOT NULL UNIQUE REFERENCES coord_events (id),
  revoked_at INTEGER,
  revoke_event TEXT UNIQUE REFERENCES coord_events (id),
  UNIQUE (kind, name),
  -- at most 90 days (7,776,000 seconds) from its creation; config.js holds the lifetime used
  CHECK (expires_at > created_at AND expires_at - created_at <= 7776000),
  CHECK ((revoked_at IS NULL) = (revoke_event IS NULL)),
  CHECK (revoked_at IS NULL OR revoked_at >= created_at)
) STRICT;

CREATE TRIGGER coord_executors_insert_fresh BEFORE INSERT ON coord_executors
WHEN EXISTS (SELECT 1 FROM coord_executors WHERE id = NEW.id OR create_event = NEW.create_event
  OR (kind = NEW.kind AND name = NEW.name))
BEGIN
  SELECT RAISE(ABORT, 'coord_executors: id, event or name already taken');
END;

-- The id namespace, both directions: an executor never takes a research identity's id, and (below) no research
-- identity an executor's.
CREATE TRIGGER coord_executors_namespace BEFORE INSERT ON coord_executors
WHEN EXISTS (SELECT 1 FROM coord_identities WHERE rid = NEW.id)
BEGIN
  SELECT RAISE(ABORT, 'coord_executors: the id is a research identity''s');
END;

CREATE TRIGGER coord_identities_namespace BEFORE INSERT ON coord_identities
WHEN EXISTS (SELECT 1 FROM coord_executors WHERE id = NEW.rid)
BEGIN
  SELECT RAISE(ABORT, 'coord_identities: the id is an executor''s');
END;

-- A new executor is live, at credential version 1, and matches its creating event: the event names it, its kind, its
-- creator as actor, the steward grant the creator acts under, and the time.
CREATE TRIGGER coord_executors_insert_matches BEFORE INSERT ON coord_executors
WHEN NEW.revoked_at IS NOT NULL OR NEW.tv IS NOT 1 OR NOT EXISTS (SELECT 1 FROM coord_events AS e
  WHERE e.id = NEW.create_event AND e.action = 'executor_create' AND e.executor_id IS NEW.id AND e.kind IS NEW.kind
    AND e.actor IS NEW.created_by AND e.grant_id IS NEW.issuer_grant AND e.role IS 'steward'
    AND e.at IS NEW.created_at)
BEGIN
  SELECT RAISE(ABORT, 'coord_executors: a new executor is live, at version 1, and matches its creating event');
END;

-- Its creator acts under the exact steward grant it records, effective now in the executor's kind.
CREATE TRIGGER coord_executors_authority BEFORE INSERT ON coord_executors
WHEN NOT EXISTS (SELECT 1 FROM coord_effective_roles AS g WHERE g.grant_id = NEW.issuer_grant
  AND g.rid = NEW.created_by AND g.role = 'steward' AND g.kind = NEW.kind)
BEGIN
  SELECT RAISE(ABORT, 'coord_executors: created under an effective steward grant of its kind');
END;

CREATE TRIGGER coord_executors_fixed BEFORE UPDATE ON coord_executors
WHEN NEW.id IS NOT OLD.id OR NEW.kind IS NOT OLD.kind OR NEW.name IS NOT OLD.name OR NEW.tv IS NOT OLD.tv
  OR NEW.types IS NOT OLD.types OR NEW.created_by IS NOT OLD.created_by OR NEW.issuer_grant IS NOT OLD.issuer_grant
  OR NEW.created_at IS NOT OLD.created_at OR NEW.expires_at IS NOT OLD.expires_at
  OR NEW.create_event IS NOT OLD.create_event
BEGIN
  SELECT RAISE(ABORT, 'coord_executors: only the revocation fields change');
END;

CREATE TRIGGER coord_executors_revoke_once BEFORE UPDATE ON coord_executors
WHEN OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL
BEGIN
  SELECT RAISE(ABORT, 'coord_executors: an update revokes a live executor, once');
END;

-- A revocation names the exact executor, in its kind, at the event's time, by any identity acting under an effective
-- steward grant of that kind (its creator's grant need not still be effective).
CREATE TRIGGER coord_executors_revoke_matches BEFORE UPDATE ON coord_executors
WHEN NOT EXISTS (SELECT 1 FROM coord_events AS e
  JOIN coord_effective_roles AS g ON g.grant_id = e.grant_id AND g.rid = e.actor AND g.role = 'steward'
    AND g.kind = OLD.kind
  WHERE e.id = NEW.revoke_event AND e.action = 'executor_revoke' AND e.executor_id IS OLD.id AND e.kind IS OLD.kind
    AND e.role IS 'steward' AND e.at IS NEW.revoked_at)
BEGIN
  SELECT RAISE(ABORT, 'coord_executors: a revocation matches its event and a steward of the kind');
END;

CREATE TRIGGER coord_executors_no_delete BEFORE DELETE ON coord_executors
BEGIN
  SELECT RAISE(ABORT, 'coord_executors: never deleted');
END;

-- e. The effect types an executor may execute: written by its own creating event, no more than it declares, so once
-- complete the set never grows; never changed or deleted.
CREATE TABLE coord_executor_types (
  executor TEXT NOT NULL REFERENCES coord_executors (id),
  type TEXT NOT NULL CHECK (type IN ('artifact_snapshot', 'projection_sync', 'snapshot_share', 'snapshot_unshare')),
  create_event TEXT NOT NULL REFERENCES coord_events (id),
  PRIMARY KEY (executor, type)
) STRICT;

CREATE TRIGGER coord_executor_types_insert_fresh BEFORE INSERT ON coord_executor_types
WHEN EXISTS (SELECT 1 FROM coord_executor_types WHERE executor = NEW.executor AND type = NEW.type)
BEGIN
  SELECT RAISE(ABORT, 'coord_executor_types: the executor already has the type');
END;

CREATE TRIGGER coord_executor_types_insert_matches BEFORE INSERT ON coord_executor_types
WHEN NOT EXISTS (SELECT 1 FROM coord_executors WHERE id = NEW.executor AND create_event = NEW.create_event)
BEGIN
  SELECT RAISE(ABORT, 'coord_executor_types: written by its executor''s creating event');
END;

CREATE TRIGGER coord_executor_types_complete BEFORE INSERT ON coord_executor_types
WHEN (SELECT count(*) FROM coord_executor_types WHERE executor = NEW.executor)
  >= (SELECT types FROM coord_executors WHERE id = NEW.executor)
BEGIN
  SELECT RAISE(ABORT, 'coord_executor_types: no more types than the executor declares');
END;

CREATE TRIGGER coord_executor_types_fixed BEFORE UPDATE ON coord_executor_types
BEGIN
  SELECT RAISE(ABORT, 'coord_executor_types: never changed');
END;

CREATE TRIGGER coord_executor_types_no_delete BEFORE DELETE ON coord_executor_types
BEGIN
  SELECT RAISE(ABORT, 'coord_executor_types: never deleted');
END;

-- f. Effect producers: the actions whose protected change may create an effect of a type. A registry, filled only by
-- reviewed migrations (no request creates a producer); this migration registers none.
CREATE TABLE coord_effect_producers (
  type TEXT NOT NULL CHECK (type IN ('artifact_snapshot', 'projection_sync', 'snapshot_share', 'snapshot_unshare')),
  action TEXT NOT NULL REFERENCES coord_actions (action),
  PRIMARY KEY (type, action)
) STRICT;

CREATE TRIGGER coord_effect_producers_insert_fresh BEFORE INSERT ON coord_effect_producers
WHEN EXISTS (SELECT 1 FROM coord_effect_producers WHERE type = NEW.type AND action = NEW.action)
BEGIN
  SELECT RAISE(ABORT, 'coord_effect_producers: already registered');
END;

CREATE TRIGGER coord_effect_producers_fixed BEFORE UPDATE ON coord_effect_producers
BEGIN
  SELECT RAISE(ABORT, 'coord_effect_producers: never changed');
END;

CREATE TRIGGER coord_effect_producers_no_delete BEFORE DELETE ON coord_effect_producers
BEGIN
  SELECT RAISE(ABORT, 'coord_effect_producers: never deleted');
END;

-- g. Effects. An artifact_snapshot names one declared reference of one version (artifact: its name) and copies the
-- declaration's locator, digest, size and media type; a projection_sync names its kind only. snapshot_share and
-- snapshot_unshare get their shape with their publication scope, in a later migration. attempt: the effect's latest
-- attempt (the one numbered `attempts`), NULL before the first claim. result: why an effect is blocked, failed or
-- cancelled, a code. last_event and updated_at: the event of the latest transition (the creating event at first).
CREATE TABLE coord_effects (
  id TEXT NOT NULL PRIMARY KEY
    CHECK (length(id) = 34 AND substr(id, 1, 2) = 'f_' AND substr(id, 3) NOT GLOB '*[^0-9a-f]*'),
  type TEXT NOT NULL CHECK (type IN ('artifact_snapshot', 'projection_sync', 'snapshot_share', 'snapshot_unshare')),
  kind TEXT NOT NULL REFERENCES coord_kind_init (kind),
  project_id TEXT REFERENCES coord_projects (id),
  subject_id TEXT REFERENCES coord_subjects (id),
  version_id TEXT REFERENCES coord_versions (id),
  artifact TEXT CHECK (artifact IS NULL OR (length(artifact) BETWEEN 1 AND 64 AND artifact GLOB '[a-z0-9]*'
    AND artifact NOT GLOB '*[^-a-z0-9._]*')),
  locator TEXT CHECK (locator IS NULL OR (length(locator) BETWEEN 1 AND 512 AND locator NOT GLOB '*[^!-~]*')),
  expected_sha256 TEXT CHECK (expected_sha256 IS NULL
    OR (length(expected_sha256) = 64 AND expected_sha256 NOT GLOB '*[^0-9a-f]*')),
  expected_bytes INTEGER CHECK (expected_bytes IS NULL OR expected_bytes >= 0),
  media_type TEXT CHECK (media_type IS NULL OR length(media_type) BETWEEN 3 AND 127),
  created_at INTEGER NOT NULL CHECK (created_at >= 0),
  create_event TEXT NOT NULL REFERENCES coord_events (id),
  state TEXT NOT NULL CHECK (state IN ('pending', 'claimed', 'unknown', 'blocked', 'done', 'failed', 'cancelled')),
  attempts INTEGER NOT NULL CHECK (attempts BETWEEN 0 AND 20),
  attempt TEXT REFERENCES coord_effect_attempts (id),
  not_before INTEGER NOT NULL CHECK (not_before >= 0),
  result TEXT CHECK (result IS NULL OR (length(result) BETWEEN 1 AND 32 AND result NOT GLOB '*[^a-z_]*')),
  updated_at INTEGER NOT NULL,
  last_event TEXT NOT NULL REFERENCES coord_events (id),
  CHECK ((attempt IS NULL) = (attempts = 0)),
  CHECK ((result IS NOT NULL) = (state IN ('blocked', 'failed', 'cancelled'))),
  CHECK (updated_at >= created_at),
  CHECK (CASE type
    WHEN 'artifact_snapshot' THEN project_id IS NOT NULL AND subject_id IS NOT NULL AND version_id IS NOT NULL
      AND artifact IS NOT NULL AND locator IS NOT NULL AND expected_sha256 IS NOT NULL AND expected_bytes IS NOT NULL
      AND media_type IS NOT NULL
    WHEN 'projection_sync' THEN project_id IS NULL AND subject_id IS NULL AND version_id IS NULL AND artifact IS NULL
      AND locator IS NULL AND expected_sha256 IS NULL AND expected_bytes IS NULL AND media_type IS NULL
    ELSE 1 END)
) STRICT;

-- One effect per type and target per creating event. The claimable listing of 008F.2 reads the second.
CREATE UNIQUE INDEX coord_effects_per_event ON coord_effects (create_event, type, ifnull(version_id, ''),
  ifnull(artifact, ''));
CREATE INDEX coord_effects_claimable ON coord_effects (kind, type, state, not_before);
CREATE INDEX coord_effects_version ON coord_effects (version_id) WHERE version_id IS NOT NULL;

CREATE TRIGGER coord_effects_insert_fresh BEFORE INSERT ON coord_effects
WHEN EXISTS (SELECT 1 FROM coord_effects WHERE id = NEW.id OR (create_event = NEW.create_event AND type = NEW.type
  AND version_id IS NEW.version_id AND artifact IS NEW.artifact))
BEGIN
  SELECT RAISE(ABORT, 'coord_effects: id taken, or the event already created this effect');
END;

-- A new effect is pending, never attempted, claimable from its creation, and its latest event is its creating event.
CREATE TRIGGER coord_effects_insert_initial BEFORE INSERT ON coord_effects
WHEN NEW.state IS NOT 'pending' OR NEW.attempts IS NOT 0 OR NEW.attempt IS NOT NULL OR NEW.result IS NOT NULL
  OR NEW.not_before IS NOT NEW.created_at OR NEW.updated_at IS NOT NEW.created_at
  OR NEW.last_event IS NOT NEW.create_event
BEGIN
  SELECT RAISE(ABORT, 'coord_effects: a new effect is pending, never attempted, from its creating event');
END;

-- A new effect matches its creating event: an action registered as a producer of its type, in its kind, at its time;
-- an effect that names a version names that version's subject and project, of its kind, and so does the event.
CREATE TRIGGER coord_effects_insert_matches BEFORE INSERT ON coord_effects
WHEN NOT EXISTS (SELECT 1 FROM coord_events AS e
  JOIN coord_effect_producers AS r ON r.type = NEW.type AND r.action = e.action
  WHERE e.id = NEW.create_event AND e.kind IS NEW.kind AND e.at IS NEW.created_at
    AND (NEW.version_id IS NULL OR (e.version_id IS NEW.version_id AND e.project_id IS NEW.project_id
      AND EXISTS (SELECT 1 FROM coord_versions AS v JOIN coord_subjects AS s ON s.id = v.subject_id
        JOIN coord_projects AS p ON p.id = s.project_id
        WHERE v.id = NEW.version_id AND v.subject_id IS NEW.subject_id AND s.project_id IS NEW.project_id
          AND p.kind = NEW.kind))))
BEGIN
  SELECT RAISE(ABORT, 'coord_effects: a new effect matches a producing event and its scope');
END;

-- An executor never creates intent: no effect comes from an event whose actor is an executor.
CREATE TRIGGER coord_effects_not_by_executor BEFORE INSERT ON coord_effects
WHEN EXISTS (SELECT 1 FROM coord_events AS e JOIN coord_executors AS x ON x.id = e.actor WHERE e.id = NEW.create_event)
BEGIN
  SELECT RAISE(ABORT, 'coord_effects: an executor creates no effect');
END;

-- Not before their publication and verification scope exists (a later migration replaces this rule).
CREATE TRIGGER coord_effects_staged BEFORE INSERT ON coord_effects
WHEN NEW.type IN ('snapshot_share', 'snapshot_unshare')
BEGIN
  SELECT RAISE(ABORT, 'coord_effects: snapshot_share and snapshot_unshare are not available yet');
END;

-- A snapshot's parameters are exactly one reference the version's stored content declares: its name, locator, digest,
-- size and media type. No request, domain or executor supplies them.
CREATE TRIGGER coord_effects_declared BEFORE INSERT ON coord_effects
WHEN NEW.type = 'artifact_snapshot' AND NOT EXISTS (SELECT 1 FROM coord_version_content AS c,
  json_each(c.body, '$.artifacts') AS a
  WHERE c.version_id = NEW.version_id AND json_extract(a.value, '$.name') IS NEW.artifact
    AND json_extract(a.value, '$.locator') IS NEW.locator
    AND json_extract(a.value, '$.bytes_sha256') IS NEW.expected_sha256
    AND json_extract(a.value, '$.bytes') IS NEW.expected_bytes
    AND json_extract(a.value, '$.media_type') IS NEW.media_type)
BEGIN
  SELECT RAISE(ABORT, 'coord_effects: a snapshot copies one reference its version declares');
END;

-- The one trusted locator class (F7): drive:file/ and a Drive file id of 20 to 80 of [A-Za-z0-9_-]. No URL, folder,
-- path or other class is ever an effect's parameter. A later migration may replace this rule to add a class.
CREATE TRIGGER coord_effects_locator BEFORE INSERT ON coord_effects
WHEN NEW.locator IS NOT NULL AND NOT (substr(NEW.locator, 1, 11) = 'drive:file/'
  AND length(NEW.locator) BETWEEN 31 AND 91 AND substr(NEW.locator, 12) NOT GLOB '*[^-A-Za-z0-9_]*')
BEGIN
  SELECT RAISE(ABORT, 'coord_effects: a locator is drive:file/<id>');
END;

CREATE TRIGGER coord_effects_fixed BEFORE UPDATE ON coord_effects
WHEN NEW.id IS NOT OLD.id OR NEW.type IS NOT OLD.type OR NEW.kind IS NOT OLD.kind
  OR NEW.project_id IS NOT OLD.project_id OR NEW.subject_id IS NOT OLD.subject_id
  OR NEW.version_id IS NOT OLD.version_id OR NEW.artifact IS NOT OLD.artifact OR NEW.locator IS NOT OLD.locator
  OR NEW.expected_sha256 IS NOT OLD.expected_sha256 OR NEW.expected_bytes IS NOT OLD.expected_bytes
  OR NEW.media_type IS NOT OLD.media_type OR NEW.created_at IS NOT OLD.created_at
  OR NEW.create_event IS NOT OLD.create_event
BEGIN
  SELECT RAISE(ABORT, 'coord_effects: only the lifecycle fields change');
END;

-- Every change is one allowed transition, made by a new event that names the effect, at that event's time (§4.10):
--   effect_claim    pending -> claimed: by an executor in scope, after not_before; attempts + 1; attempt: the attempt
--                   this claim started (numbered attempts, open). pending -> cancelled ('inapplicable'): the claim of
--                   an effect no longer applicable, starting no attempt
--   effect_report   claimed -> done (succeeded), unknown (unknown), failed (failed; result: its failure code) or
--                   pending (failed, to retry; not_before within 6 hours): only once the current attempt is closed by
--                   this event
--   effect_observe  by an executor in scope; its observation of this event: claimed (the current attempt lapsed by
--                   this event) or unknown (the current attempt closed unknown) -> done (present), pending (absent;
--                   backoff) or failed ('attempts_exhausted', absent), blocked (conflict, duplicate, drift; result:
--                   the finding); done -> pending (absent or drift) for projection_sync, snapshot_share and
--                   snapshot_unshare only
--   effect_cancel   pending or blocked -> cancelled ('cancelled'), by an effective steward of the effect's kind
--   effect_requeue  blocked -> pending, now, by an effective steward of the effect's kind
-- attempts and attempt change only with a claim; nothing leaves done, failed or cancelled but the drift reopening.
CREATE TRIGGER coord_effects_transition BEFORE UPDATE ON coord_effects
WHEN NEW.last_event IS OLD.last_event OR NOT EXISTS (SELECT 1 FROM coord_events AS e
  WHERE e.id = NEW.last_event AND e.effect_id IS OLD.id AND e.at IS NEW.updated_at
    AND CASE WHEN e.action IN ('effect_claim', 'effect_report', 'effect_observe') THEN EXISTS (SELECT 1
      FROM coord_executors AS x JOIN coord_executor_types AS t ON t.executor = x.id
      WHERE x.id = e.actor AND x.kind = OLD.kind AND t.type = OLD.type)
    ELSE e.kind IS OLD.kind AND EXISTS (SELECT 1 FROM coord_effective_roles AS g WHERE g.grant_id = e.grant_id
      AND g.rid = e.actor AND g.role = 'steward' AND g.kind = OLD.kind) END
    AND CASE e.action
      WHEN 'effect_claim' THEN OLD.state = 'pending' AND OLD.not_before <= e.at
        AND NEW.not_before IS OLD.not_before AND CASE NEW.state
          WHEN 'claimed' THEN NEW.attempts = OLD.attempts + 1 AND NEW.attempt IS e.attempt_id AND NEW.result IS NULL
            AND EXISTS (SELECT 1 FROM coord_effect_attempts AS a WHERE a.id = e.attempt_id AND a.effect_id = OLD.id
              AND a.n = NEW.attempts AND a.claim_event = e.id AND a.outcome IS NULL)
          WHEN 'cancelled' THEN e.attempt_id IS NULL AND NEW.attempts = OLD.attempts AND NEW.attempt IS OLD.attempt
            AND NEW.result IS 'inapplicable'
          ELSE 0 END
      WHEN 'effect_report' THEN OLD.state = 'claimed' AND e.attempt_id IS OLD.attempt
        AND NEW.attempts = OLD.attempts AND NEW.attempt IS OLD.attempt
        AND EXISTS (SELECT 1 FROM coord_effect_attempts AS a WHERE a.id = OLD.attempt AND a.close_event = e.id
          AND CASE a.outcome
            WHEN 'succeeded' THEN NEW.state = 'done' AND NEW.result IS NULL AND NEW.not_before IS OLD.not_before
            WHEN 'unknown' THEN NEW.state = 'unknown' AND NEW.result IS NULL AND NEW.not_before IS OLD.not_before
            WHEN 'failed' THEN (NEW.state = 'failed' AND NEW.result IS a.failure AND NEW.not_before IS OLD.not_before)
              OR (NEW.state = 'pending' AND NEW.result IS NULL AND NEW.not_before BETWEEN e.at AND e.at + 21600)
            ELSE 0 END)
      WHEN 'effect_observe' THEN NEW.attempts = OLD.attempts AND NEW.attempt IS OLD.attempt
        AND EXISTS (SELECT 1 FROM coord_effect_observations AS o WHERE o.event = e.id AND o.effect_id = OLD.id
          AND CASE WHEN OLD.state IN ('claimed', 'unknown') THEN o.attempt_id IS OLD.attempt
            AND EXISTS (SELECT 1 FROM coord_effect_attempts AS a WHERE a.id = OLD.attempt
              AND CASE OLD.state WHEN 'claimed' THEN a.outcome IS 'lapsed' AND a.close_event IS e.id
                ELSE a.outcome IS 'unknown' END)
            AND CASE o.result
              WHEN 'present' THEN NEW.state = 'done' AND NEW.result IS NULL AND NEW.not_before IS OLD.not_before
              WHEN 'absent' THEN (NEW.state = 'pending' AND NEW.result IS NULL
                  AND NEW.not_before BETWEEN e.at AND e.at + 21600)
                OR (NEW.state = 'failed' AND NEW.result IS 'attempts_exhausted' AND NEW.not_before IS OLD.not_before)
              ELSE NEW.state = 'blocked' AND NEW.result IS o.result AND NEW.not_before IS OLD.not_before END
          WHEN OLD.state = 'done' THEN OLD.type IN ('projection_sync', 'snapshot_share', 'snapshot_unshare')
            AND o.result IN ('absent', 'drift') AND NEW.state = 'pending' AND NEW.result IS NULL
            AND NEW.not_before BETWEEN e.at AND e.at + 21600
          ELSE 0 END)
      WHEN 'effect_cancel' THEN OLD.state IN ('pending', 'blocked') AND NEW.state = 'cancelled'
        AND NEW.result IS 'cancelled' AND NEW.attempts = OLD.attempts AND NEW.attempt IS OLD.attempt
        AND NEW.not_before IS OLD.not_before
      WHEN 'effect_requeue' THEN OLD.state = 'blocked' AND NEW.state = 'pending' AND NEW.result IS NULL
        AND NEW.attempts = OLD.attempts AND NEW.attempt IS OLD.attempt AND NEW.not_before IS e.at
      ELSE 0 END)
BEGIN
  SELECT RAISE(ABORT, 'coord_effects: a change is one allowed transition, by its own event');
END;

CREATE TRIGGER coord_effects_no_delete BEFORE DELETE ON coord_effects
BEGIN
  SELECT RAISE(ABORT, 'coord_effects: never deleted');
END;

-- h. Attempts: one per claim. The claim fields (claim_event, claimed_at, expires_at, executor) are fixed; the result
-- fields (outcome, failure, external_ref, closed_at, close_event) are set once, when the attempt closes. failure: a
-- code, exactly for a failed attempt. external_ref: the provider object's reference as the executor reported it, for a
-- succeeded attempt only. An attempt is open while outcome is NULL, and an effect has at most one open.
CREATE TABLE coord_effect_attempts (
  id TEXT NOT NULL PRIMARY KEY
    CHECK (length(id) = 34 AND substr(id, 1, 2) = 'a_' AND substr(id, 3) NOT GLOB '*[^0-9a-f]*'),
  effect_id TEXT NOT NULL REFERENCES coord_effects (id),
  n INTEGER NOT NULL CHECK (n BETWEEN 1 AND 20),
  executor TEXT NOT NULL REFERENCES coord_executors (id),
  claimed_at INTEGER NOT NULL CHECK (claimed_at >= 0),
  expires_at INTEGER NOT NULL,
  claim_event TEXT NOT NULL UNIQUE REFERENCES coord_events (id),
  outcome TEXT CHECK (outcome IS NULL OR outcome IN ('succeeded', 'failed', 'unknown', 'lapsed')),
  failure TEXT CHECK (failure IS NULL OR (length(failure) BETWEEN 1 AND 32 AND failure NOT GLOB '*[^a-z_]*')),
  external_ref TEXT CHECK (external_ref IS NULL
    OR (length(external_ref) BETWEEN 1 AND 256 AND external_ref NOT GLOB '*[^!-~]*')),
  closed_at INTEGER,
  close_event TEXT UNIQUE REFERENCES coord_events (id),
  UNIQUE (effect_id, n),
  -- a lease of at most 3,600 seconds (config.js holds the lease used)
  CHECK (expires_at > claimed_at AND expires_at - claimed_at <= 3600),
  CHECK ((outcome IS NULL) = (closed_at IS NULL) AND (closed_at IS NULL) = (close_event IS NULL)),
  CHECK (closed_at IS NULL OR closed_at >= claimed_at),
  CHECK ((failure IS NOT NULL) = (outcome IS 'failed')),
  CHECK (external_ref IS NULL OR outcome IS 'succeeded')
) STRICT;

CREATE UNIQUE INDEX coord_effect_attempts_open ON coord_effect_attempts (effect_id) WHERE outcome IS NULL;

CREATE TRIGGER coord_effect_attempts_insert_fresh BEFORE INSERT ON coord_effect_attempts
WHEN EXISTS (SELECT 1 FROM coord_effect_attempts WHERE id = NEW.id OR claim_event = NEW.claim_event
  OR (effect_id = NEW.effect_id AND (n = NEW.n OR outcome IS NULL)))
BEGIN
  SELECT RAISE(ABORT, 'coord_effect_attempts: id, claim or number taken, or an attempt is open');
END;

-- A new attempt is open and matches its claim event (the attempt, the effect, the executor as actor, the time); its
-- effect is pending and claimable, and it is the effect's next attempt.
CREATE TRIGGER coord_effect_attempts_insert_matches BEFORE INSERT ON coord_effect_attempts
WHEN NEW.outcome IS NOT NULL OR NOT EXISTS (SELECT 1 FROM coord_events AS e
  JOIN coord_effects AS f ON f.id = NEW.effect_id
  WHERE e.id = NEW.claim_event AND e.action = 'effect_claim' AND e.attempt_id IS NEW.id
    AND e.effect_id IS NEW.effect_id AND e.actor IS NEW.executor AND e.at IS NEW.claimed_at
    AND f.state = 'pending' AND f.attempts + 1 = NEW.n AND f.not_before <= NEW.claimed_at)
BEGIN
  SELECT RAISE(ABORT, 'coord_effect_attempts: a new attempt is open, matches its claim and is the effect''s next');
END;

-- Its executor is live, unexpired, of the effect's kind and scoped to the effect's type.
CREATE TRIGGER coord_effect_attempts_scope BEFORE INSERT ON coord_effect_attempts
WHEN NOT EXISTS (SELECT 1 FROM coord_effects AS f
  JOIN coord_executors AS x ON x.id = NEW.executor AND x.kind = f.kind
  JOIN coord_executor_types AS t ON t.executor = x.id AND t.type = f.type
  WHERE f.id = NEW.effect_id AND x.revoked_at IS NULL AND NEW.claimed_at < x.expires_at)
BEGIN
  SELECT RAISE(ABORT, 'coord_effect_attempts: by a live executor scoped to the effect''s kind and type');
END;

CREATE TRIGGER coord_effect_attempts_fixed BEFORE UPDATE ON coord_effect_attempts
WHEN NEW.id IS NOT OLD.id OR NEW.effect_id IS NOT OLD.effect_id OR NEW.n IS NOT OLD.n
  OR NEW.executor IS NOT OLD.executor OR NEW.claimed_at IS NOT OLD.claimed_at OR NEW.expires_at IS NOT OLD.expires_at
  OR NEW.claim_event IS NOT OLD.claim_event
BEGIN
  SELECT RAISE(ABORT, 'coord_effect_attempts: only the result fields change');
END;

CREATE TRIGGER coord_effect_attempts_close_once BEFORE UPDATE ON coord_effect_attempts
WHEN OLD.outcome IS NOT NULL OR NEW.outcome IS NULL
BEGIN
  SELECT RAISE(ABORT, 'coord_effect_attempts: an update closes an open attempt, once');
END;

-- Only the effect's current attempt closes, while the effect is claimed (a stale attempt never acknowledges or changes
-- its replacement): by its own executor's report naming it (succeeded, failed or unknown), or at or after its lease's
-- expiry by an observation of this event that names it (lapsed).
CREATE TRIGGER coord_effect_attempts_close_matches BEFORE UPDATE ON coord_effect_attempts
WHEN NOT EXISTS (SELECT 1 FROM coord_events AS e
  JOIN coord_effects AS f ON f.id = OLD.effect_id
  WHERE e.id = NEW.close_event AND e.effect_id IS OLD.effect_id AND e.attempt_id IS OLD.id AND e.at IS NEW.closed_at
    AND f.state = 'claimed' AND f.attempt IS OLD.id
    AND CASE e.action
      WHEN 'effect_report' THEN NEW.outcome IN ('succeeded', 'failed', 'unknown') AND e.actor IS OLD.executor
      WHEN 'effect_observe' THEN NEW.outcome IS 'lapsed' AND e.at >= OLD.expires_at
        AND EXISTS (SELECT 1 FROM coord_effect_observations AS o WHERE o.event = e.id AND o.attempt_id IS OLD.id)
      ELSE 0 END)
BEGIN
  SELECT RAISE(ABORT, 'coord_effect_attempts: a closed attempt is the current one and matches its closing event');
END;

CREATE TRIGGER coord_effect_attempts_no_delete BEFORE DELETE ON coord_effect_attempts
BEGIN
  SELECT RAISE(ABORT, 'coord_effect_attempts: never deleted');
END;

-- i. Observations: what an executor found about an effect's external state, by the effect's identity and its recorded
-- references; append-only, one per effect_observe event. attempt_id: the effect's current attempt it resolves or
-- concerns, or none. external_ref: what was found; detail: a code.
CREATE TABLE coord_effect_observations (
  event TEXT NOT NULL PRIMARY KEY REFERENCES coord_events (id),
  effect_id TEXT NOT NULL REFERENCES coord_effects (id),
  attempt_id TEXT REFERENCES coord_effect_attempts (id),
  executor TEXT NOT NULL REFERENCES coord_executors (id),
  result TEXT NOT NULL CHECK (result IN ('present', 'absent', 'conflict', 'duplicate', 'drift')),
  external_ref TEXT CHECK (external_ref IS NULL
    OR (length(external_ref) BETWEEN 1 AND 256 AND external_ref NOT GLOB '*[^!-~]*')),
  detail TEXT CHECK (detail IS NULL OR (length(detail) BETWEEN 1 AND 32 AND detail NOT GLOB '*[^a-z_]*')),
  observed_at INTEGER NOT NULL CHECK (observed_at >= 0)
) STRICT;

CREATE INDEX coord_effect_observations_effect ON coord_effect_observations (effect_id);

CREATE TRIGGER coord_effect_observations_insert_fresh BEFORE INSERT ON coord_effect_observations
WHEN EXISTS (SELECT 1 FROM coord_effect_observations WHERE event = NEW.event)
BEGIN
  SELECT RAISE(ABORT, 'coord_effect_observations: the event already recorded its observation');
END;

-- An observation matches its event (the effect, the attempt, the executor as actor, the time), and names no attempt or
-- the effect's current one.
CREATE TRIGGER coord_effect_observations_insert_matches BEFORE INSERT ON coord_effect_observations
WHEN NOT EXISTS (SELECT 1 FROM coord_events AS e
  JOIN coord_effects AS f ON f.id = NEW.effect_id
  WHERE e.id = NEW.event AND e.action = 'effect_observe' AND e.effect_id IS NEW.effect_id
    AND e.attempt_id IS NEW.attempt_id AND e.actor IS NEW.executor AND e.at IS NEW.observed_at
    AND (NEW.attempt_id IS NULL OR NEW.attempt_id IS f.attempt))
BEGIN
  SELECT RAISE(ABORT, 'coord_effect_observations: an observation matches its event and the effect''s current attempt');
END;

CREATE TRIGGER coord_effect_observations_scope BEFORE INSERT ON coord_effect_observations
WHEN NOT EXISTS (SELECT 1 FROM coord_effects AS f
  JOIN coord_executors AS x ON x.id = NEW.executor AND x.kind = f.kind
  JOIN coord_executor_types AS t ON t.executor = x.id AND t.type = f.type
  WHERE f.id = NEW.effect_id AND x.revoked_at IS NULL AND NEW.observed_at < x.expires_at)
BEGIN
  SELECT RAISE(ABORT, 'coord_effect_observations: by a live executor scoped to the effect''s kind and type');
END;

CREATE TRIGGER coord_effect_observations_fixed BEFORE UPDATE ON coord_effect_observations
BEGIN
  SELECT RAISE(ABORT, 'coord_effect_observations: append-only');
END;

CREATE TRIGGER coord_effect_observations_no_delete BEFORE DELETE ON coord_effect_observations
BEGIN
  SELECT RAISE(ABORT, 'coord_effect_observations: append-only');
END;

INSERT INTO coord_schema (version) VALUES (9);
