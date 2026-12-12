-- 0002: research identities and kind restrictions (contracts/COORD.md §3; 008B.2). No credential is stored: a research
-- credential is recomputed from (rid, tv) and RESEARCH_TOKEN_SECRET (relay/public/_worker.js/research-auth.js). No
-- column holds or links to an install id, a contributor pseudonym, a professional pid or an email address
-- (COORD §3.1). Times are service-clock seconds. Nothing here creates an identity.
--
-- rid: 'r_' and 32 lowercase hex digits (COORD §3.1; RID_HEX in research-auth.js). handle: [a-z0-9_-]{3,32}, so
-- uniqueness ignores case and an email address cannot fit. tv: the current credential version, 1 to 15 digits
-- (TV_MAX in research-auth.js). A restriction is in force while its row exists; reason is a short code, never text.
CREATE TABLE coord_identities (
  rid TEXT NOT NULL PRIMARY KEY
    CHECK (length(rid) = 34 AND substr(rid, 1, 2) = 'r_' AND substr(rid, 3) NOT GLOB '*[^0-9a-f]*'),
  handle TEXT NOT NULL UNIQUE CHECK (length(handle) BETWEEN 3 AND 32 AND handle NOT GLOB '*[^-a-z0-9_]*'),
  tv INTEGER NOT NULL CHECK (tv BETWEEN 1 AND 999999999999999),
  status TEXT NOT NULL CHECK (status IN ('active', 'suspended', 'revoked')),
  created_at INTEGER NOT NULL CHECK (created_at >= 0)
) STRICT;

CREATE TABLE coord_restrictions (
  rid TEXT NOT NULL REFERENCES coord_identities (rid),
  kind TEXT NOT NULL CHECK (length(kind) BETWEEN 1 AND 32 AND kind GLOB '[a-z]*' AND kind NOT GLOB '*[^a-z0-9_]*'),
  reason TEXT NOT NULL CHECK (length(reason) BETWEEN 1 AND 32 AND reason NOT GLOB '*[^a-z_]*'),
  since INTEGER NOT NULL CHECK (since >= 0),
  PRIMARY KEY (rid, kind)
) STRICT;

-- Integrity rules for application SQL, not an authorization boundary: whoever can write the database can drop them.
-- An identity is never deleted; its rid and handle never change; 'revoked' is final; tv changes only to tv + 1.
-- With recursive_triggers off (SQLite's default) the REPLACE conflict resolution deletes a row without firing its
-- DELETE trigger, so INSERT OR REPLACE and REPLACE would bypass the rules below. The insert rule refuses any row whose
-- rid or handle is already taken, before conflict resolution runs: a duplicate is an error, even with OR IGNORE or
-- ON CONFLICT DO NOTHING.
CREATE TRIGGER coord_identities_insert_fresh BEFORE INSERT ON coord_identities
WHEN EXISTS (SELECT 1 FROM coord_identities WHERE rid = NEW.rid OR handle = NEW.handle)
BEGIN
  SELECT RAISE(ABORT, 'coord_identities: rid or handle already taken');
END;

CREATE TRIGGER coord_identities_no_delete BEFORE DELETE ON coord_identities
BEGIN
  SELECT RAISE(ABORT, 'coord_identities: never deleted');
END;

CREATE TRIGGER coord_identities_fixed BEFORE UPDATE ON coord_identities
WHEN NEW.rid IS NOT OLD.rid OR NEW.handle IS NOT OLD.handle
BEGIN
  SELECT RAISE(ABORT, 'coord_identities: rid and handle never change');
END;

CREATE TRIGGER coord_identities_revoked_final BEFORE UPDATE ON coord_identities
WHEN OLD.status = 'revoked' AND NEW.status IS NOT 'revoked'
BEGIN
  SELECT RAISE(ABORT, 'coord_identities: revoked is final');
END;

CREATE TRIGGER coord_identities_tv_step BEFORE UPDATE ON coord_identities
WHEN NEW.tv IS NOT OLD.tv AND NEW.tv IS NOT OLD.tv + 1
BEGIN
  SELECT RAISE(ABORT, 'coord_identities: tv only rises by one');
END;

INSERT INTO coord_schema (version) VALUES (2);
