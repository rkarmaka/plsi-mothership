-- 0001: the coordination schema version (contracts/COORD.md; storage adapter 008B.1). Migrations only move forward;
-- a committed file is never edited. Each one ends by recording its own number, and GET /coord/info requires the
-- recorded versions to be exactly 1..SCHEMA_VERSION (relay/public/_worker.js/coord.js).
CREATE TABLE coord_schema (
  version INTEGER PRIMARY KEY CHECK (version > 0)
) STRICT;

INSERT INTO coord_schema (version) VALUES (1);
