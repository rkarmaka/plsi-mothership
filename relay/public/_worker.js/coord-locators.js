// Locator classes (contracts/COORD.md §4.12; 008F Phase A F7; 008F.3). No route uses it. The one class of an artifact
// locator, and of a snapshot's, is `drive:file/` and a Drive file id of 20 to 80 of [A-Za-z0-9_-]; the one class of a
// project's authorized source is `drive:folder/` and a folder id of the same form. Each is matched exactly, case for
// case: no URL, query, fragment, path, traversal, encoding, whitespace or other provider. A locator is mapped by the
// executor to a provider call by id; it is never fetched as a URL. Migrations 0009 (an effect's locator) and 0010 (a
// new version's locators, a verification's snapshot, a source's folder) hold the same forms. A valid locator authorizes
// nothing: the file must also lie in its project's authorized source (coord-sources.js), which only an executor can
// check. A new class needs an amendment, its own adapter contract and a migration replacing those rules.
export const DRIVE_FILE = /^drive:file\/[A-Za-z0-9_-]{20,80}$/;
export const DRIVE_FOLDER = /^drive:folder\/[A-Za-z0-9_-]{20,80}$/;

// DRIVE_FILE as a SQL condition on a JSON text value (the locator of an artifact reference `a`, from json_each), as the
// migrations write it.
export const driveFileSql = (ref) => `(json_type(${ref}, '$.locator') = 'text' `
  + `AND substr(json_extract(${ref}, '$.locator'), 1, 11) = 'drive:file/' `
  + `AND length(json_extract(${ref}, '$.locator')) BETWEEN 31 AND 91 `
  + `AND substr(json_extract(${ref}, '$.locator'), 12) NOT GLOB '*[^-A-Za-z0-9_]*')`;
