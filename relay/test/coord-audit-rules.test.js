// Migration 0012, the 009A audit corrections (009B, decided 2026-12-18): it applies after 0011 only, leaves 0001 to 0011
// byte-identical, adds exactly its action, producer and three rules, and replaces five rules each by its predecessor with
// only the stated edits (AC1, AC2); the changed operations keep within 16 statements and roll back whole at every
// statement position (AC3). Evidence: node:sqlite.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { MIGRATIONS, fakeD1, migrations } from './d1.js';
import { SCHEMA_VERSION } from '../public/_worker.js/coord.js';
import { A, K, applied, cred, nonce } from './coord-synthetic.js';
import { XENV, claimX, effectOf, reportX } from './coord-execution-synthetic.js';
import { doubtX, pubWorld, sharedScene, withdrawP } from './coord-publication-synthetic.js';
import { reissueRemoval } from '../public/_worker.js/coord-effect-controls.js';

const migrated = (n) => {
  const d1 = fakeD1({ migrate: false });
  for (const f of migrations().slice(0, n)) d1.raw.exec(readFileSync(new URL(f, MIGRATIONS), 'utf8'));
  return d1;
};
const objects = (d1, type) => d1.raw.prepare("SELECT name, sql FROM sqlite_master WHERE type = ?1 AND name LIKE 'coord_%' "
  + 'ORDER BY name').all(type).map((r) => ({ ...r }));
const flat = (s) => s.replace(/\s+/g, ' ').trim();

test('AC1 0012 applies after 0011 only and records version 12; 0001 to 0011 are unedited; it adds exactly its action, producer and three rules, and replaces five', () => {
  const pinned = [['0011_publications.sql', '202720d3ce5192b4674a7bb2f799b7c59a67bed10a2b0ab72dd1c6fce34fdfb6'],
    ['0010_artifact_verification.sql', '03d1183136b2754a362b803596ef8d9a91c7125cc61392e52430f7ac188ec981'],
    ['0001_coord_schema.sql', 'd355d8b1e976386956b893f872a0444f524c7d5aa1769d34bff26ca3e31f102a']];
  for (const [f, digest] of pinned) {
    assert.equal(createHash('sha256').update(readFileSync(new URL(f, MIGRATIONS))).digest('hex'), digest, f);
  }
  assert.deepEqual(migrations(), ['0001_coord_schema.sql', '0002_research_identity.sql', '0003_enrollment_roles.sql',
    '0004_identity_lifecycle.sql', '0005_projects_membership.sql', '0006_project_roles.sql', '0007_subjects_versions.sql',
    '0008_reviews_consent_decisions.sql', '0009_executors_outbox.sql', '0010_artifact_verification.sql',
    '0011_publications.sql', '0012_audit_corrections.sql']);
  assert.equal(SCHEMA_VERSION, 12);
  const [v11, v12] = [migrated(11), migrated(12)];
  assert.deepEqual(v12.raw.prepare('SELECT version FROM coord_schema ORDER BY version').all().map((r) => r.version),
    [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
  for (const type of ['table', 'index', 'view']) assert.deepEqual(objects(v12, type), objects(v11, type), type);
  const before = new Map(objects(v11, 'trigger').map((t) => [t.name, t.sql]));
  const after = new Map(objects(v12, 'trigger').map((t) => [t.name, t.sql]));
  assert.deepEqual([...after.keys()].filter((n) => !before.has(n)),
    ['coord_effects_reissue_matches', 'coord_effects_removal_kept', 'coord_publications_consented']);
  assert.deepEqual([...before.keys()].filter((n) => !after.has(n)), []);
  assert.deepEqual([...before.keys()].filter((n) => before.get(n) !== after.get(n)), ['coord_effect_attempts_publication',
    'coord_effects_publication_scope', 'coord_effects_reopen_applicable', 'coord_events_execution_shape',
    'coord_publications_end_matches']);
  const rowsOf = (d1, sql) => d1.raw.prepare(sql).all().map((r) => ({ ...r }));
  const added = (sql) => rowsOf(v12, sql).filter((r) => !rowsOf(v11, sql).some((o) => JSON.stringify(o) === JSON.stringify(r)));
  assert.deepEqual(added('SELECT action FROM coord_actions ORDER BY action'), [{ action: 'removal_reissue' }]);
  assert.deepEqual(added('SELECT type, action FROM coord_effect_producers ORDER BY type, action'),
    [{ type: 'snapshot_unshare', action: 'removal_reissue' }]);
  // Only after exactly 0011: on 0010 or twice it refuses before anything changes.
  const v10 = migrated(10);
  const dump10 = v10.dump();
  assert.throws(() => v10.raw.exec(readFileSync(new URL('0012_audit_corrections.sql', MIGRATIONS), 'utf8')));
  assert.equal(v10.dump(), dump10);
  const dump12 = v12.dump();
  assert.throws(() => v12.raw.exec(readFileSync(new URL('0012_audit_corrections.sql', MIGRATIONS), 'utf8')));
  assert.equal(v12.dump(), dump12);
});

test('AC2 each replaced rule is its predecessor with only the stated edits', () => {
  const [v11, v12] = [migrated(11), migrated(12)];
  const sqlOf = (d1, n) => flat(d1.raw.prepare("SELECT sql FROM sqlite_master WHERE name = ?1").get(n).sql);
  const unshareLive = (row) => `WHERE pe.verification_id = ${row}.verification_id AND l.ended_at IS NULL)`;
  const integrity = (row) => 'AND NOT EXISTS (SELECT 1 FROM coord_publications AS ul JOIN coord_publication_evidence AS ue '
    + `ON ue.request_event = ul.request_event WHERE ul.id = ${row}.publication_id AND ue.verification_id IS NOT NULL `
    + 'AND (SELECT rd.outcome FROM coord_artifact_rechecks AS rd WHERE rd.verification_id = ue.verification_id '
    + "ORDER BY rd.n DESC LIMIT 1) IS 'uncertain') ";
  const current = (row) => `AND EXISTS (SELECT 1 FROM coord_artifact_verifications AS h WHERE h.id = ${row}.verification_id`;
  const edits = {
    coord_events_execution_shape: [["'effect_cancel', 'effect_requeue'))", "'effect_cancel', 'effect_requeue', 'removal_reissue'))"],
      ["'effect_cancel', 'effect_requeue') THEN", "'effect_cancel', 'effect_requeue', 'removal_reissue') THEN"]],
    coord_effects_publication_scope: [['ELSE l.end_event = NEW.create_event END)', 'ELSE l.end_event = NEW.create_event OR '
      + '(l.ended_at IS NOT NULL AND EXISTS (SELECT 1 FROM coord_events AS e JOIN coord_effects AS o ON o.id = e.effect_id '
      + "WHERE e.id = NEW.create_event AND e.action = 'removal_reissue' AND o.type = 'snapshot_unshare' "
      + 'AND o.publication_id = l.id AND o.verification_id = NEW.verification_id)) END)']],
    coord_effect_attempts_publication: [[current('f'), `${integrity('f')}${current('f')}`],
      [unshareLive('f'), unshareLive('f').replace(')', " AND l.exposure = 'listing_with_files')")]],
    coord_effects_reopen_applicable: [[current('OLD'), `${integrity('OLD')}${current('OLD')}`],
      [unshareLive('OLD'), unshareLive('OLD').replace(')', " AND l.exposure = 'listing_with_files')")]],
    coord_publications_end_matches: [["(NEW.end_reason = 'ineligible' AND EXISTS (", "(NEW.end_reason = 'ineligible' AND (EXISTS ("],
      ['x.kind = OLD.kind AND x.lifted_at IS NULL))))) WHEN', 'x.kind = OLD.kind AND x.lifted_at IS NULL))) OR EXISTS (SELECT 1 '
        + 'FROM coord_publication_evidence AS ue WHERE ue.request_event = OLD.request_event AND ue.verification_id IS NOT NULL '
        + 'AND (SELECT rd.outcome FROM coord_artifact_rechecks AS rd WHERE rd.verification_id = ue.verification_id '
        + "ORDER BY rd.n DESC LIMIT 1) IS 'uncertain')))) WHEN"],
      ['WHERE v.id = OLD.version_id) WHEN', 'WHERE v.id = OLD.version_id) AND NOT EXISTS (SELECT 1 FROM coord_publications AS q '
        + 'WHERE q.id IS NOT OLD.id AND (q.request_event = e.id OR q.end_event = e.id)) WHEN']],
  };
  for (const [name, list] of Object.entries(edits)) {
    let expected = sqlOf(v11, name);
    for (const [from, to] of list) {
      assert.equal(expected.split(from).length, 2, `${name}: one occurrence of ${from}`);
      expected = expected.replace(from, to);
    }
    assert.equal(sqlOf(v12, name), expected, name);
  }
});

test('AC3 the changed operations stay within 16 statements and roll back whole at every statement position', async () => {
  const d1 = await pubWorld();
  const { s, l, fx } = await sharedScene(d1, { n: 1 });
  await applied(doubtX(d1, d1.x.V, s.verifications[0]));
  const sweep = async (label, run) => {
    const ref = d1.dump();
    const sizes = [];
    const counting = { prepare: (q) => d1.prepare(q), batch: (list) => { sizes.push(list.length); return d1.batch(list); } };
    for (let p = 1; ; p += 1) {
      d1.control.between = (i) => { if (i === p) throw new Error('injected'); };
      const out = await run(counting);
      d1.control.between = null;
      if (p >= sizes[0]) { assert.equal(out.internal.outcome, 'applied', label); break; }
      assert.equal(out.internal.outcome, 'unknown', `${label} at ${p}`);
      assert.equal(d1.dump(), ref, `${label} at ${p}`);
    }
    assert.ok(sizes[0] <= 16, label);
    return sizes[0];
  };
  // the 'ineligible' ending while doubted: 9 statements
  assert.equal(await sweep('ineligible', (b) => withdrawP(d1, l, { reason: 'ineligible', binding: b })), 9);
  // the removal, exhausted, then reissued: 5 statements
  const u = d1.raw.prepare("SELECT id FROM coord_effects WHERE type = 'snapshot_unshare' AND publication_id = ?1").get(l).id;
  for (let i = 0; i < 5; i += 1) {
    const e = effectOf(d1, u);
    d1.control.now = Math.max(d1.control.now, e.not_before);
    const c = await applied(claimX(d1, d1.x.W, u, e.attempts, { kind: K.pub }));
    await applied(reportX(d1, d1.x.W, u, c.attempt.attempt_id, 'failed', { kind: K.pub, failure: 'provider_unavailable' }));
  }
  const n = nonce();
  assert.equal(await sweep('reissue', async (b) => reissueRemoval(b, XENV, await cred(A), { kind: K.pub, effect_id: u, nonce: n })), 5);
  assert.ok(fx);
});
