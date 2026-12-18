// Migration 0008 (008E.3) over the node:sqlite D1 fake: its place, objects and text (DX1), its precondition (DX2), the
// two replaced shape rules keeping their earlier behaviour, compared on version 7 and version 8 stores (DX3), the shape
// and uniqueness of the new events (DX4), and the rules of reviews (DX5), consents (DX6), decision evidence (DX7),
// decisions (DX8) and review capacity (DX9), in every insertion form, against updates and deletes. Raw SQL stands in for a defective statement
// or a bypassed guard. Each refused row breaks one rule only and is checked against that rule's own message, beside a
// positive control (the valid row accepted, then rolled back), so no result depends on the order the database fires its
// rules in; where a row necessarily breaks two, either message is accepted and a labelled step shows the intended rule
// refusing alone. Kinds, ids and handles are synthetic. Evidence: node:sqlite only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fakeD1, migrations, MIGRATIONS } from './d1.js';
import * as states from './coord-states.js';
import { newId } from '../public/_worker.js/coord-ids.js';
import { SCHEMA_VERSION } from '../public/_worker.js/coord.js';
import { leaveProject } from '../public/_worker.js/coord-membership.js';
import { snapshotter, sourced, verifyAll, withRefs } from './coord-artifact-synthetic.js';
import { A, B, C, D, DOMAINS, E, F, G, K, S, applied, appoint, appointP, consentC, cred, decideD, digestOf, doc, get, member,
  nonce, project, reviewers, reviewR, revokeP, rows, subjectS, supersedeR, versionS, world } from './coord-synthetic.js';

const MIGRATION = readFileSync(new URL('0008_reviews_consent_decisions.sql', MIGRATIONS), 'utf8');
const AGREEMENT = 'syn_publication/2';
function migrated(n) {
  const db = fakeD1({ migrate: false });
  for (const f of migrations().slice(0, n)) db.raw.exec(readFileSync(new URL(f, MIGRATIONS), 'utf8'));
  return db;
}
const named = (db, type) => rows(db, "SELECT name, sql FROM sqlite_master WHERE type = ?1 AND name LIKE 'coord_%' ORDER BY name", type);
function insertRow(db, table, row, verb = 'INSERT', tail = '') {
  const names = Object.keys(row);
  db.raw.prepare(`${verb} INTO ${table} (${names.join(', ')}) VALUES (${names.map((_, i) => `?${i + 1}`).join(', ')})${tail}`)
    .run(...Object.values(row));
}
function event(db, fields) {
  const e = { id: newId('e'), key: randomBytes(32).toString('hex'), fingerprint: randomBytes(32).toString('hex'), attempt: randomUUID(),
    at: get(db, 'SELECT unixepoch() AS t').t, ...fields };
  insertRow(db, 'coord_events', e);
  return e;
}
// Whether a change applies (then undone) or is refused, and the refusing rule's message.
function outcome(db, change) {
  db.raw.exec('SAVEPOINT outcome');
  try { change(); return 'ok'; } catch (e) { return e.message; } finally { db.raw.exec('ROLLBACK TO outcome; RELEASE outcome'); }
}
const accepts = (db, change, why) => assert.equal(outcome(db, change), 'ok', why);
const refusedBy = (db, message, change, why) => {
  const got = outcome(db, change);
  assert.ok((Array.isArray(message) ? message : [message]).some((m) => got.includes(m)), `${why}: ${got}`);
};
// The same change with one rule dropped, in a savepoint rolled back afterwards: what that rule alone decided.
function without(db, trigger, change) {
  const sql = get(db, "SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = ?1", trigger).sql;
  db.raw.exec('SAVEPOINT without');
  try { db.raw.exec(`DROP TRIGGER ${trigger}`); return outcome(db, change); } finally { db.raw.exec('ROLLBACK TO without; RELEASE without'); assert.ok(sql); }
}
// nOpen: 0011's replacement of the consent rule (F15); 0008's text said 'only to the undecided head'.
const MSG = {
  shape: 'coord_events: a scientific field or actor outside its action', project: 'coord_events: a project field or actor',
  fresh: 'coord_events: a review, consent or decision already recorded',
  wFresh: 'coord_reviews: id, event, predecessor or first review', wMatch: 'coord_reviews: a new record matches',
  wChain: 'coord_reviews: a record follows', wOpen: 'coord_reviews: only the undecided head version',
  wAuth: 'coord_reviews: a review is made under an effective grant', wIndep: 'coord_reviews: the reviewer is neither',
  wFixed: 'coord_reviews: never changed', wDelete: 'coord_reviews: never deleted',
  wCap: 'coord_reviews: at most 25 current reviews',
  nFresh: 'coord_consents: id or event already used', nMatch: 'coord_consents: a new consent is live and matches',
  nOpen: 'coord_consents: consent is given to the undecided head', nPart: 'coord_consents: the consenter is the owner',
  nFixed: 'coord_consents: only the withdrawal fields change', nOnce: 'coord_consents: an update withdraws a live consent',
  nWMatch: 'coord_consents: a withdrawal matches', nDelete: 'coord_consents: never deleted',
  xFresh: 'coord_decision_evidence: already counted', xSeal: 'coord_decision_evidence: written by a decision event before',
  xReview: 'coord_decision_evidence: a counted review', xConsent: 'coord_decision_evidence: a counted consent',
  xFixed: 'coord_decision_evidence: never changed', xDelete: 'coord_decision_evidence: never deleted',
  kFresh: 'coord_decisions: id or event already used', kMatch: 'coord_decisions: a new decision matches',
  kHead: 'coord_decisions: only the head version', kAuth: 'coord_decisions: the decider acts under',
  kIndep: 'coord_decisions: the decider is neither', kEvidence: 'coord_decisions: a decision records its moderation revision',
  kArt: 'coord_decisions: an acceptance and its reviews bind the current verification', kFixed: 'coord_decisions: never changed',
  kDelete: 'coord_decisions: never deleted', check: 'CHECK constraint failed', fk: 'FOREIGN KEY constraint failed',
  unique: 'UNIQUE constraint failed',
};

// A world: syn_owned project P owned by B with C a member, a subject by B attributing C (version v1); project Q owned by
// G with its own version qv; D a reviewer of the kind (gD, and gDp over P), E a reviewer of P (gE), F a steward of P
// (gF); A, the kind's first steward (gA).
async function scene() {
  const d1 = await world();
  const p = await project(d1, B);
  const mC = await member(d1, B, p, C);
  const s = await applied(subjectS(d1, B, p, doc({ title: 'raw' }), { contributors: [C] }));
  const q = await project(d1, G);
  const qv = (await applied(subjectS(d1, G, q, doc({ title: 'other' })))).version_id;
  const gD = await appoint(d1, A, D, 'reviewer', K.owned);
  const gDp = await appointP(d1, A, p, D, 'reviewer');
  const gE = await appointP(d1, A, p, E, 'reviewer');
  const gF = await appointP(d1, A, p, F, 'steward');
  return { d1, p, mC, o: s.subject_id, v1: s.version_id, q, qv, gA: d1.grants.owned, gD, gDp, gE, gF };
}
// The raw rows an operation writes. rEvent: a review event by r on v of project p under grant g with its role.
const rEvent = (d1, p, v, r, g, role, over = {}) => event(d1, { actor: r, action: 'review', kind: K.owned, project_id: p,
  version_id: v, review_id: newId('w'), digest: digestOf(d1, v), grant_id: g, role, ...over });
const reviewFrom = (e, over = {}) => ({ id: e.review_id, version_id: e.version_id, reviewer: e.actor, verdict: 'ok',
  grant_id: e.grant_id, role: e.role, supersedes: null, created_at: e.at, create_event: e.id, ...over });
const cEvent = (d1, p, v, r, over = {}) => event(d1, { actor: r, action: 'consent_grant', kind: K.owned, project_id: p,
  version_id: v, consent_id: newId('n'), digest: digestOf(d1, v), ...over });
const consentFrom = (e, over = {}) => ({ id: e.consent_id, version_id: e.version_id, rid: e.actor, purpose: 'publication',
  agreement: AGREEMENT, granted_at: e.at, grant_event: e.id, ...over });
const kEvent = (d1, p, v, r, g, over = {}) => event(d1, { actor: r, action: 'decide', kind: K.owned, project_id: p,
  version_id: v, decision_id: newId('k'), grant_id: g, role: 'steward', ...over });
const decisionFrom = (e, over = {}) => ({ id: e.decision_id, version_id: e.version_id, decider: e.actor, grant_id: e.grant_id,
  outcome: 'reject', reason: 'methods', rev: get(e.db, 'SELECT (SELECT count(*) FROM coord_reviews WHERE version_id = ?1) '
    + '+ (SELECT count(*) + count(withdrawn_at) FROM coord_consents WHERE version_id = ?1) AS n', e.version_id).n,
  reviews: 0, consents: 0, decided_at: e.at, decide_event: e.id, ...over });
const decisionEvent = (d1, ...args) => Object.assign(kEvent(d1, ...args), { db: d1 });
const T0p = (d1) => get(d1, 'SELECT unixepoch() AS t').t;
const rawReview = (d1, p, v, r, g, role, over = {}) => {
  const e = rEvent(d1, p, v, r, g, role);
  insertRow(d1, 'coord_reviews', reviewFrom(e, over));
  return e.review_id;
};

test('DX1 0008 applies after 0007 and records version 8; 0001 to 0007 are unedited; its objects exactly; two rules replaced', () => {
  for (const [f, digest] of [['0001_coord_schema.sql', 'd355d8b1e976386956b893f872a0444f524c7d5aa1769d34bff26ca3e31f102a'],
    ['0002_research_identity.sql', '5b65396c9525b305bb5b0f0c7cdff13c7e8103ca00f2b32afce111c35e168621'],
    ['0003_enrollment_roles.sql', '3592498b165b3b8740a324402b083ea8a7da83d6bd5779a1668b03e7bffc5c58'],
    ['0004_identity_lifecycle.sql', '7c395dbac931f2590849d65400bbca4a7d9c762889b007e5f058781dfced6967'],
    ['0005_projects_membership.sql', 'ac650ab9396414b404bbee7c66081fb3d88f648a3407906c455ff8bd938045de'],
    ['0006_project_roles.sql', '42dbded9bdfc5babb066a962307c7753d6c3e3cc7100607a1151c83c4f1ba6c2'],
    ['0007_subjects_versions.sql', '17368475bf2ca9d204733376cee6f7e4805ebffee6b0b282c31e7543600ac8fd']]) {
    assert.equal(createHash('sha256').update(readFileSync(new URL(f, MIGRATIONS))).digest('hex'), digest, f);
  }
  // 0008 is the eighth migration. The whole list and SCHEMA_VERSION exactly are pinned by the latest migration's own test
  // (008F.1: XR1).
  assert.deepEqual(migrations().slice(0, 8), ['0001_coord_schema.sql', '0002_research_identity.sql',
    '0003_enrollment_roles.sql', '0004_identity_lifecycle.sql', '0005_projects_membership.sql', '0006_project_roles.sql',
    '0007_subjects_versions.sql', '0008_reviews_consent_decisions.sql']);
  assert.ok(SCHEMA_VERSION >= 8);
  const [v7, v8] = [migrated(7), migrated(8)];
  const versions = (db) => rows(db, 'SELECT version FROM coord_schema ORDER BY version').map((r) => r.version);
  assert.deepEqual(versions(v8), [1, 2, 3, 4, 5, 6, 7, 8]);
  const added = (type) => named(v8, type).map((r) => r.name).filter((n) => !named(v7, type).some((r) => r.name === n));
  assert.deepEqual(added('table'), ['coord_consents', 'coord_decision_evidence', 'coord_decisions', 'coord_reviews']);
  assert.deepEqual(added('view'), ['coord_current_reviews']);
  assert.deepEqual(added('index'), ['coord_consents_live', 'coord_consents_version', 'coord_decision_evidence_consent',
    'coord_decision_evidence_review', 'coord_events_consent', 'coord_events_consent_end', 'coord_events_decided',
    'coord_events_decision', 'coord_events_review', 'coord_reviews_first', 'coord_reviews_version']);
  assert.deepEqual(added('trigger'), ['coord_consents_fixed', 'coord_consents_insert_fresh', 'coord_consents_insert_matches',
    'coord_consents_no_delete', 'coord_consents_open', 'coord_consents_participant', 'coord_consents_withdraw_matches',
    'coord_consents_withdraw_once', 'coord_decision_evidence_consent', 'coord_decision_evidence_fixed',
    'coord_decision_evidence_insert_fresh', 'coord_decision_evidence_no_delete', 'coord_decision_evidence_review',
    'coord_decision_evidence_sealed', 'coord_decisions_artifacts', 'coord_decisions_authority', 'coord_decisions_evidence',
    'coord_decisions_fixed', 'coord_decisions_head', 'coord_decisions_independent', 'coord_decisions_insert_fresh',
    'coord_decisions_insert_matches', 'coord_decisions_no_delete', 'coord_events_adjudication_fresh', 'coord_reviews_authority',
    'coord_reviews_capacity', 'coord_reviews_chain', 'coord_reviews_fixed', 'coord_reviews_independent', 'coord_reviews_insert_fresh',
    'coord_reviews_insert_matches', 'coord_reviews_no_delete', 'coord_reviews_open']);
  for (const t of added('table')) assert.equal(get(v8, 'SELECT strict FROM pragma_table_list WHERE name = ?1', t).strict, 1, t);
  // Every earlier object keeps its exact definition but the two replaced rules; coord_events gains three columns.
  const replaced = [];
  for (const type of ['table', 'view', 'index', 'trigger']) {
    const after = new Map(named(v8, type).map((r) => [r.name, r.sql]));
    for (const { name, sql } of named(v7, type)) {
      assert.ok(after.has(name), name);
      if (name !== 'coord_events' && after.get(name) !== sql) replaced.push(name);
    }
  }
  assert.deepEqual(replaced, ['coord_events_project_shape', 'coord_events_science_shape']);
  const cols = (db, t) => rows(db, `SELECT name FROM pragma_table_info('${t}')`).map((c) => c.name);
  assert.deepEqual(cols(v8, 'coord_events'), [...cols(v7, 'coord_events'), 'review_id', 'consent_id', 'decision_id']);
  // The project rule differs from 0007's by the six new actions alone.
  const ruleOf = (db, n) => named(db, 'trigger').find((r) => r.name === n).sql;
  const NEW = "'review', 'review_supersede',\n    'review_withdraw', 'consent_grant', 'consent_withdraw', 'decide'";
  assert.equal(ruleOf(v8, 'coord_events_project_shape').replace(`'subject_create', 'version_create', ${NEW}))`,
    "'subject_create', 'version_create'))").replace("WHEN NEW.action IN ('subject_create', 'version_create', 'review', "
    + "'review_supersede', 'review_withdraw',\n      'consent_grant', 'consent_withdraw', 'decide') THEN 1",
  "WHEN NEW.action IN ('subject_create', 'version_create') THEN 1"), ruleOf(v7, 'coord_events_project_shape'));
  // The text: the precondition first; no kind, no time function; nothing written to an earlier table but the actions,
  // the assertion and the schema version; the only drops the replaced rules; no publication, outbox or task table.
  assert.ok(MIGRATION.indexOf('INSERT INTO coord_assert') < MIGRATION.indexOf('INSERT INTO coord_actions'));
  assert.doesNotMatch(MIGRATION, /INSERT INTO coord_kinds|unixepoch|\b(datetime|julianday|strftime|date|time)\(|CURRENT_(TIME|DATE|TIMESTAMP)/i);
  assert.deepEqual([...new Set([...MIGRATION.matchAll(/(?:INSERT INTO|(?<!BEFORE )UPDATE|DELETE FROM) (\w+)/g)].map((m) => m[1]))].sort(),
    ['coord_actions', 'coord_assert', 'coord_schema']);
  assert.deepEqual([...MIGRATION.matchAll(/\bDROP\s+(\w+)\s+(\w+)/g)].map((m) => `${m[1]} ${m[2]}`),
    ['TRIGGER coord_events_science_shape', 'TRIGGER coord_events_project_shape']);
  assert.doesNotMatch(MIGRATION, /CREATE (TABLE|VIEW) \w*(publi|outbox|task|ticket|lease|claim|artifact|verif|withdrawal_effect)/i);
});

test('DX2 0008 runs only over exactly version 7: on another version it aborts first and changes nothing', () => {
  for (const n of [6, 8]) {
    const db = migrated(n);
    const before = db.dump();
    assert.throws(() => db.raw.exec(MIGRATION), /coord_assert/);
    assert.equal(db.dump(), before, `over version ${n}`);
  }
});

test('DX3 the replaced shape rules: version 7 and version 8 agree on every earlier project and scientific action', () => {
  const [v7, v8] = [migrated(7), migrated(8)];
  for (const db of [v7, v8]) db.raw.exec("INSERT INTO coord_kinds (kind) VALUES ('kind_a')");
  const r = (s) => `r_${createHash('sha256').update(s).digest('hex').slice(0, 32)}`;
  const [a, b] = [r('a'), r('b')];
  const ids = { project_id: `p_${'1'.repeat(32)}`, offer_id: `i_${'2'.repeat(32)}`, membership_id: `m_${'3'.repeat(32)}`,
    code_id: `c_${'4'.repeat(32)}`, grant_id: `g_${'5'.repeat(32)}`, subject_id: `o_${'6'.repeat(32)}`,
    version_id: `v_${'7'.repeat(32)}`, digest: `sha256:${'8'.repeat(64)}` };
  const science = { subject_id: ids.subject_id, version_id: ids.version_id, digest: ids.digest };
  const valid = {
    project_create: { subject: a }, member_offer: { subject: b, offer_id: ids.offer_id },
    offer_cancel: { subject: b, offer_id: ids.offer_id }, member_join: { subject: a, offer_id: ids.offer_id, membership_id: ids.membership_id },
    member_leave: { subject: a, membership_id: ids.membership_id }, member_remove: { subject: b, membership_id: ids.membership_id },
    project_code_issue: { subject: b, role: 'reviewer', code_id: ids.code_id, grant_id: ids.grant_id },
    project_code_cancel: { code_id: ids.code_id }, project_role_grant: { subject: a, role: 'reviewer', code_id: ids.code_id, grant_id: ids.grant_id },
    project_role_revoke: { subject: b, role: 'reviewer', grant_id: ids.grant_id }, project_role_renounce: { subject: a, role: 'reviewer', grant_id: ids.grant_id },
    subject_create: science, version_create: { ...science, subject_id: `o_${'9'.repeat(32)}`, version_id: `v_${'a'.repeat(32)}` },
  };
  const variants = [{}, { project_id: null }, { kind: null }, { actor: 'bootstrap' }, { subject: null }, { subject: a }, { subject: b },
    { role: 'steward' }, { role: null }, { code_id: ids.code_id }, { code_id: null }, { grant_id: ids.grant_id }, { grant_id: null },
    { commitment: 'c'.repeat(64) }, { offer_id: ids.offer_id }, { offer_id: null }, { membership_id: ids.membership_id },
    { membership_id: null }, { subject_id: ids.subject_id }, { subject_id: null }, { version_id: ids.version_id },
    { version_id: null }, { digest: ids.digest }, { digest: null }];
  let compared = 0;
  for (const [action, fields] of Object.entries(valid)) {
    for (const v of variants) {
      const ev = { actor: a, action, kind: 'kind_a', project_id: ids.project_id, ...fields, ...v };
      const [x, y] = [v7, v8].map((db) => outcome(db, () => event(db, ev)));
      assert.equal(x === 'ok', y === 'ok', `${action} ${JSON.stringify(v)}: v7 ${x} / v8 ${y}`);
      compared += 1;
    }
    assert.equal(outcome(v8, () => event(v8, { actor: a, action, kind: 'kind_a', project_id: ids.project_id, ...fields })), 'ok', action);
  }
  // On version 8, no earlier action carries a 0008 field.
  for (const [action, fields] of Object.entries(valid)) {
    for (const f of [{ review_id: newId('w') }, { consent_id: newId('n') }, { decision_id: newId('k') }]) {
      assert.notEqual(outcome(v8, () => event(v8, { actor: a, action, kind: 'kind_a', project_id: ids.project_id, ...fields, ...f })),
        'ok', `${action} ${Object.keys(f)}`);
    }
  }
  assert.ok(compared >= 300);
});

test('DX4 the new events: their fields on their own actions, by a research identity in a kind, unique per record', async () => {
  const x = await scene();
  const { d1, p, v1, gD } = x;
  const digest = digestOf(d1, v1);
  const base = { actor: D, kind: K.owned, project_id: p, version_id: v1 };
  const valid = {
    review: { review_id: newId('w'), digest, grant_id: gD, role: 'reviewer' },
    review_supersede: { review_id: newId('w'), digest, grant_id: gD, role: 'steward' },
    review_withdraw: { review_id: newId('w') },
    consent_grant: { consent_id: newId('n'), digest },
    consent_withdraw: { consent_id: newId('n') },
    decide: { decision_id: newId('k'), grant_id: gD, role: 'steward' },
  };
  for (const [action, fields] of Object.entries(valid)) {
    accepts(d1, () => event(d1, { ...base, action, ...fields }), action);
    const cases = [[MSG.shape, { version_id: null }], [MSG.shape, { actor: 'bootstrap' }], [MSG.shape, { kind: null }],
      [MSG.shape, { subject: D }], [MSG.shape, { code_id: newId('c') }], [MSG.shape, { commitment: 'c'.repeat(64) }],
      [MSG.shape, { subject_id: newId('o') }], [MSG.project, { project_id: null }], [MSG.project, { offer_id: newId('i') }],
      [MSG.project, { membership_id: newId('m') }],
      [MSG.shape, { digest: fields.digest ? null : digest }],
      [MSG.shape, { grant_id: fields.grant_id ? null : gD }], [MSG.shape, { role: fields.role ? null : 'reviewer' }],
      [MSG.shape, { review_id: fields.review_id ? null : newId('w') }],
      [MSG.shape, { consent_id: fields.consent_id ? null : newId('n') }],
      [MSG.shape, { decision_id: fields.decision_id ? null : newId('k') }]];
    // The action's own record id in another id's format: the column's CHECK.
    const own = Object.keys(fields).find((f) => f.endsWith('_id') && f !== 'grant_id');
    cases.push([MSG.check, { [own]: newId(own === 'review_id' ? 'n' : own === 'consent_id' ? 'w' : 'v') }]);
    if (action === 'decide') cases.push([MSG.shape, { role: 'reviewer' }]);
    if (fields.role) cases.push([[MSG.check, MSG.shape], { role: 'owner' }]); // the shape rule fires before the CHECK
    for (const [message, over] of cases) {
      refusedBy(d1, message, () => event(d1, { ...base, action, ...fields, ...over }), `${action} ${JSON.stringify(over)}`);
    }
    refusedBy(d1, [MSG.shape, 'coord_events: a lifecycle field or actor'], () => event(d1, { ...base, action, ...fields,
      actor: 'operator' }), `${action} by the operator`);
  }
  // The new fields belong to these actions alone.
  for (const [action, extra] of [['subject_create', { subject_id: newId('o'), digest }], ['member_leave', { actor: B, subject: B,
    membership_id: newId('m'), version_id: null }]]) {
    for (const f of [{ review_id: newId('w') }, { consent_id: newId('n') }, { decision_id: newId('k') }]) {
      refusedBy(d1, MSG.shape, () => event(d1, { ...base, action, ...extra, ...f, version_id: extra.version_id === null ? null
        : newId('v') }), `${action} ${Object.keys(f)}`);
    }
  }
  // One event per review record, per consent grant, per withdrawal, per decision, and per decided version.
  const once = Object.fromEntries(Object.entries(valid).map(([action, fields]) => [action, event(d1, { ...base, action,
    ...fields })]));
  for (const [action, over] of [['review', {}], ['review_supersede', {}], ['review_withdraw', {}], ['consent_grant', {}],
    ['consent_withdraw', {}], ['decide', {}], ['decide', { decision_id: newId('k') }]]) {
    refusedBy(d1, MSG.fresh, () => event(d1, { ...base, action, ...valid[action], ...over }), `${action} twice`);
  }
  refusedBy(d1, MSG.fresh, () => event(d1, { ...base, action: 'review', ...valid.review_withdraw, digest, grant_id: gD,
    role: 'reviewer' }), 'a review id across actions');
  accepts(d1, () => event(d1, { ...base, action: 'consent_withdraw', consent_id: valid.consent_grant.consent_id }),
    'a grant and its withdrawal name the same consent');
  accepts(d1, () => event(d1, { ...base, action: 'decide', version_id: x.qv, project_id: x.q, decision_id: newId('k'),
    grant_id: gD, role: 'steward' }), 'another version');
  const replace = (over) => insertRow(d1, 'coord_events', { id: newId('e'), key: randomBytes(32).toString('hex'),
    fingerprint: randomBytes(32).toString('hex'), attempt: randomUUID(), at: once.decide.at, ...base, ...over }, 'INSERT OR REPLACE');
  refusedBy(d1, MSG.fresh, () => replace({ action: 'decide', ...valid.decide }), 'REPLACE a decision event');
  refusedBy(d1, MSG.fresh, () => replace({ action: 'decide', ...valid.decide, decision_id: newId('k') }),
    'REPLACE a second decision event of the version');
  refusedBy(d1, MSG.fresh, () => replace({ action: 'review', ...valid.review }), 'REPLACE a review event');
  refusedBy(d1, MSG.fresh, () => replace({ action: 'consent_grant', ...valid.consent_grant }), 'REPLACE a consent event');
  refusedBy(d1, MSG.fresh, () => replace({ action: 'consent_withdraw', ...valid.consent_withdraw }), 'REPLACE a withdrawal event');
  assert.equal(get(d1, 'SELECT id FROM coord_events WHERE id = ?1', once.decide.id).id, once.decide.id);
});

test('DX5 reviews: their event, version, grant and independence, an exact chain, open versions only; immutable', async () => {
  const x = await scene();
  const { d1, p, mC, o, v1, q, gD, gDp, gE } = x;
  const e = rEvent(d1, p, v1, D, gD, 'reviewer');
  accepts(d1, () => insertRow(d1, 'coord_reviews', reviewFrom(e)), 'the valid row');
  for (const verdict of ['revise', 'reject']) accepts(d1, () => insertRow(d1, 'coord_reviews', reviewFrom(e, { verdict })), verdict);
  // The event binding: each field as its event says, each alone.
  for (const [message, over] of [[MSG.wMatch, { created_at: e.at + 1 }], [MSG.wMatch, { grant_id: gDp }],
    [MSG.wMatch, { id: newId('w') }], [MSG.wMatch, { create_event: rEvent(d1, p, v1, D, gD, 'reviewer').id }],
    [MSG.check, { verdict: 'accept' }],
    // these also differ from the event or the grant, whose rules fire before the CHECK: refused either way
    [[MSG.check, MSG.wAuth, MSG.wMatch], { role: 'owner' }], [[MSG.check, MSG.wAuth, MSG.wMatch], { grant_id: null }],
    [[MSG.check, MSG.wMatch], { verdict: null }]]) {
    refusedBy(d1, message, () => insertRow(d1, 'coord_reviews', reviewFrom(e, over)), JSON.stringify(over));
  }
  for (const [why, ev] of [
    ['a supersession event for a first review', rEvent(d1, p, v1, D, gD, 'reviewer', { action: 'review_supersede' })],
    ['another digest', rEvent(d1, p, v1, D, gD, 'reviewer', { digest: `sha256:${'1'.repeat(64)}` })],
    ['another project', rEvent(d1, q, v1, D, gD, 'reviewer')],
    ['another kind', rEvent(d1, p, v1, D, gD, 'reviewer', { kind: K.shared })]]) {
    refusedBy(d1, MSG.wMatch, () => insertRow(d1, 'coord_reviews', reviewFrom(ev)), why);
  }
  // Authority: the exact grant, effective, its holder's, its role, covering the version's project.
  const p2 = await project(d1, G);
  const gD2 = await appointP(d1, A, p2, D, 'reviewer');
  for (const [why, g, role] of [["another project's grant", gD2, 'reviewer'], ['the role misnamed', gD, 'steward'],
    ["another identity's grant", gE, 'reviewer'], ['an unknown grant', newId('g'), 'reviewer']]) {
    const ev = rEvent(d1, p, v1, D, g, role);
    refusedBy(d1, MSG.wAuth, () => insertRow(d1, 'coord_reviews', reviewFrom(ev)), why);
  }
  await applied(revokeP(d1, A, p, D, 'reviewer', gDp));
  refusedBy(d1, MSG.wAuth, () => insertRow(d1, 'coord_reviews', reviewFrom(rEvent(d1, p, v1, D, gDp, 'reviewer'))), 'an ended grant');
  states.restrict(d1, D, K.owned);
  refusedBy(d1, MSG.wAuth, () => insertRow(d1, 'coord_reviews', reviewFrom(e)), 'a restricted reviewer');
  states.lift(d1, D, K.owned);
  accepts(d1, () => insertRow(d1, 'coord_reviews', reviewFrom(e)), 'lifted');
  // Independence: the owner, a contributor of the version, a contributor of an earlier version only.
  const gB = await appoint(d1, A, B, 'reviewer', K.owned);
  const gC = await appointP(d1, A, p, C, 'reviewer');
  refusedBy(d1, MSG.wIndep, () => insertRow(d1, 'coord_reviews', reviewFrom(rEvent(d1, p, v1, B, gB, 'reviewer'))), 'the owner');
  const byC = (await applied(subjectS(d1, C, p, doc({ title: 'by C' })))).version_id;
  refusedBy(d1, MSG.wIndep, () => insertRow(d1, 'coord_reviews', reviewFrom(rEvent(d1, p, byC, B, gB, 'reviewer'))),
    'the owner, no contributor');
  refusedBy(d1, MSG.wIndep, () => insertRow(d1, 'coord_reviews', reviewFrom(rEvent(d1, p, v1, C, gC, 'reviewer'))), 'attributed');
  await applied(leaveProject(d1, DOMAINS, await cred(C), { kind: K.owned, project_id: p, membership_id: mC, nonce: nonce() }));
  const v2 = (await applied(versionS(d1, B, p, o, v1, doc({ title: 'v2' })))).version_id;
  refusedBy(d1, MSG.wIndep, () => insertRow(d1, 'coord_reviews', reviewFrom(rEvent(d1, p, v2, C, gC, 'reviewer'))),
    'a contributor of an earlier version only');
  accepts(d1, () => insertRow(d1, 'coord_reviews', reviewFrom(rEvent(d1, p, v2, E, gE, 'reviewer'))), 'an independent reviewer');
  // Open versions only: v1 is no longer the head.
  refusedBy(d1, MSG.wOpen, () => insertRow(d1, 'coord_reviews', reviewFrom(rEvent(d1, p, v1, D, gD, 'reviewer'))), 'superseded');
  // The chain: a first review per reviewer and version, in every insertion form; then exactly one successor of each
  // record, of the same reviewer and version.
  const w1 = rawReview(d1, p, v2, D, gD, 'reviewer');
  for (const verb of ['INSERT', 'INSERT OR REPLACE', 'REPLACE', 'INSERT OR IGNORE']) {
    refusedBy(d1, MSG.wFresh, () => insertRow(d1, 'coord_reviews', reviewFrom(rEvent(d1, p, v2, D, gD, 'reviewer')), verb),
      `${verb} a second first review`);
  }
  refusedBy(d1, MSG.wFresh, () => insertRow(d1, 'coord_reviews', reviewFrom(rEvent(d1, p, v2, D, gD, 'reviewer')), 'INSERT',
    ' ON CONFLICT DO UPDATE SET verdict = excluded.verdict'), 'upsert');
  const sEv = (r, g, over = {}) => rEvent(d1, p, v2, r, g, 'reviewer', { action: 'review_supersede', ...over });
  const s1 = sEv(D, gD);
  accepts(d1, () => insertRow(d1, 'coord_reviews', reviewFrom(s1, { supersedes: w1 })), 'a supersession');
  const wE = rawReview(d1, p, v2, E, gE, 'reviewer');
  refusedBy(d1, MSG.wChain, () => insertRow(d1, 'coord_reviews', reviewFrom(s1, { supersedes: wE })), "following another's review");
  refusedBy(d1, [MSG.wChain, MSG.fk], () => insertRow(d1, 'coord_reviews', reviewFrom(s1, { supersedes: newId('w') })), 'an unknown one');
  const wq = rawReview(d1, q, x.qv, D, gD, 'reviewer'); // D's review of another project's version
  refusedBy(d1, MSG.wChain, () => insertRow(d1, 'coord_reviews', reviewFrom(s1, { supersedes: wq })), "following its review of another version");
  insertRow(d1, 'coord_reviews', reviewFrom(s1, { supersedes: w1 }));
  for (const verb of ['INSERT', 'INSERT OR REPLACE', 'REPLACE']) {
    refusedBy(d1, MSG.wFresh, () => insertRow(d1, 'coord_reviews', reviewFrom(sEv(D, gD), { supersedes: w1 }), verb), `${verb} a second successor`);
  }
  // A withdrawal: no verdict, grant or role; it ends the chain for good.
  const wd = rEvent(d1, p, v2, D, null, null, { action: 'review_withdraw', digest: null });
  const withdrawal = reviewFrom(wd, { verdict: null, supersedes: s1.review_id });
  accepts(d1, () => insertRow(d1, 'coord_reviews', withdrawal), 'a withdrawal');
  // Each also differs from its event, whose rule fires first; with that rule dropped, the CHECK refuses the first alone.
  refusedBy(d1, [MSG.check, MSG.wMatch], () => insertRow(d1, 'coord_reviews', { ...withdrawal, grant_id: gD }), 'a withdrawal with a grant');
  assert.ok(without(d1, 'coord_reviews_insert_matches', () => insertRow(d1, 'coord_reviews', { ...withdrawal, grant_id: gD }))
    .includes(MSG.check));
  refusedBy(d1, [MSG.check, MSG.wMatch, MSG.wFresh], () => insertRow(d1, 'coord_reviews', { ...withdrawal, supersedes: null }),
    'a first withdrawal');
  refusedBy(d1, MSG.wMatch, () => insertRow(d1, 'coord_reviews', reviewFrom(wd, { supersedes: s1.review_id, grant_id: gD,
    role: 'reviewer' })), 'a withdrawal event writing a review');
  insertRow(d1, 'coord_reviews', withdrawal);
  refusedBy(d1, MSG.wChain, () => insertRow(d1, 'coord_reviews', reviewFrom(sEv(D, gD), { supersedes: wd.review_id })),
    'a record after a withdrawal');
  // A decision closes the version.
  await applied(decideD(d1, F, p, v2, x.gF, { outcome: 'reject' }));
  refusedBy(d1, MSG.wOpen, () => insertRow(d1, 'coord_reviews', reviewFrom(sEv(E, gE), { supersedes: wE })), 'decided');
  // Never changed or deleted.
  for (const set of ["verdict = 'reject'", 'supersedes = NULL', `grant_id = '${gE}'`, 'id = id']) {
    refusedBy(d1, MSG.wFixed, () => d1.raw.exec(`UPDATE coord_reviews SET ${set}`), set);
  }
  refusedBy(d1, MSG.wDelete, () => d1.raw.exec('DELETE FROM coord_reviews'), 'delete');
  assert.deepEqual(rows(d1, 'SELECT id FROM coord_current_reviews WHERE version_id = ?1', v2).map((r) => r.id), [wE]);
});

test('DX6 consents: the consenter\'s own, live when given, by a participant, to the open head; withdrawn once by its own event', async () => {
  const x = await scene();
  const { d1, p, o, v1, q, qv } = x;
  const e = cEvent(d1, p, v1, B);
  accepts(d1, () => insertRow(d1, 'coord_consents', consentFrom(e)), 'the owner');
  accepts(d1, () => insertRow(d1, 'coord_consents', consentFrom(cEvent(d1, p, v1, C))), 'a contributor of the version');
  const byC = (await applied(subjectS(d1, C, p, doc({ title: 'by C' })))).version_id;
  accepts(d1, () => insertRow(d1, 'coord_consents', consentFrom(cEvent(d1, p, byC, B))), 'the owner, no contributor');
  for (const [message, over] of [[MSG.nMatch, { rid: C }], [MSG.nMatch, { granted_at: e.at + 1 }], [MSG.nMatch, { id: newId('n') }],
    [MSG.nMatch, { withdrawn_at: e.at, withdraw_event: e.id }], [MSG.check, { purpose: 'marketing' }],
    [MSG.check, { agreement: 'syn_publication/0' }], [MSG.check, { agreement: 'Syn/1' }], [MSG.check, { agreement: 'syn' }],
    [MSG.check, { agreement: 'syn/1/2' }], [MSG.check, { agreement: 'syn/1234567' }], [MSG.check, { agreement: `${'a'.repeat(33)}/1` }]]) {
    refusedBy(d1, message, () => insertRow(d1, 'coord_consents', consentFrom(e, over)), JSON.stringify(over));
  }
  accepts(d1, () => insertRow(d1, 'coord_consents', consentFrom(e, { agreement: `${'a'.repeat(32)}/999999` })), 'the longest text');
  for (const [why, ev] of [['another digest', cEvent(d1, p, v1, B, { digest: `sha256:${'1'.repeat(64)}` })],
    ['another project', cEvent(d1, q, v1, B)], ['another action', cEvent(d1, p, v1, B, { action: 'consent_withdraw', digest: null })]]) {
    refusedBy(d1, MSG.nMatch, () => insertRow(d1, 'coord_consents', consentFrom(ev)), why);
  }
  // A participant whose consent a domain can require, in good standing.
  await member(d1, B, p, G);
  for (const [why, r] of [['a member who contributed nothing', G], ['a reviewer', D], ['a steward', A]]) {
    refusedBy(d1, MSG.nPart, () => insertRow(d1, 'coord_consents', consentFrom(cEvent(d1, p, v1, r))), why);
  }
  refusedBy(d1, MSG.nPart, () => insertRow(d1, 'coord_consents', consentFrom(cEvent(d1, q, qv, B))), "another project's version");
  states.restrict(d1, B, K.owned);
  refusedBy(d1, MSG.nPart, () => insertRow(d1, 'coord_consents', consentFrom(e)), 'restricted');
  states.lift(d1, B, K.owned);
  states.suspend(d1, B);
  refusedBy(d1, MSG.nPart, () => insertRow(d1, 'coord_consents', consentFrom(e)), 'suspended');
  states.reinstate(d1, B);
  // One live consent per version, identity and purpose, in every insertion form.
  insertRow(d1, 'coord_consents', consentFrom(e));
  for (const verb of ['INSERT', 'INSERT OR REPLACE', 'REPLACE', 'INSERT OR IGNORE']) {
    refusedBy(d1, MSG.nFresh, () => insertRow(d1, 'coord_consents', consentFrom(cEvent(d1, p, v1, B)), verb), verb);
  }
  refusedBy(d1, MSG.nFresh, () => insertRow(d1, 'coord_consents', consentFrom(e), 'INSERT',
    ' ON CONFLICT (id) DO UPDATE SET withdrawn_at = NULL'), 'upsert');
  // Withdrawal: once, by the consenter's own consent_withdraw naming this consent, at its event's time.
  const wEv = (over = {}) => event(d1, { actor: B, action: 'consent_withdraw', kind: K.owned, project_id: p, version_id: v1,
    consent_id: e.consent_id, ...over });
  const w = (ev, at = ev.at, extra = '') => () => d1.raw.prepare(`UPDATE coord_consents SET withdrawn_at = ?1, withdraw_event = ?2${extra} WHERE id = ?3`)
    .run(at, ev.id, e.consent_id);
  for (const [why, over] of [['by another identity', { actor: C }], ['naming another consent', { consent_id: newId('n') }],
    ['in another project', { project_id: q }]]) {
    refusedBy(d1, MSG.nWMatch, () => w(wEv(over))(), why);
  }
  refusedBy(d1, MSG.nWMatch, w(e, e.at), 'the grant event as the withdrawal');
  refusedBy(d1, MSG.nWMatch, () => { const good = wEv(); w(good, good.at + 1)(); }, 'another time');
  for (const set of ["agreement = 'syn_publication/1'", 'granted_at = 0']) {
    refusedBy(d1, MSG.nFixed, () => { const good = wEv(); w(good, good.at, `, ${set}`)(); }, set);
  }
  for (const set of [`rid = '${C}'`, `version_id = '${qv}'`]) { // also no longer what the withdrawal event names
    refusedBy(d1, [MSG.nFixed, MSG.nWMatch], () => { const good = wEv(); w(good, good.at, `, ${set}`)(); }, set);
    assert.ok(without(d1, 'coord_consents_withdraw_matches', () => { const good = wEv(); w(good, good.at, `, ${set}`)(); })
      .includes(MSG.nFixed), set);
  }
  refusedBy(d1, [MSG.nOnce, MSG.nWMatch], () => d1.raw.exec('UPDATE coord_consents SET grant_event = grant_event'), 'no withdrawal');
  assert.ok(without(d1, 'coord_consents_withdraw_matches', () => d1.raw.exec('UPDATE coord_consents SET grant_event = grant_event'))
    .includes(MSG.nOnce));
  const good = wEv();
  accepts(d1, w(good), 'the withdrawal');
  w(good)();
  refusedBy(d1, MSG.nOnce, w(good), 'withdrawn twice');
  refusedBy(d1, MSG.fresh, () => wEv(), 'a second withdrawal event');
  refusedBy(d1, [MSG.nOnce, MSG.nWMatch], () => d1.raw.exec('UPDATE coord_consents SET withdrawn_at = NULL, withdraw_event = NULL'), 'revived');
  refusedBy(d1, MSG.nDelete, () => d1.raw.exec('DELETE FROM coord_consents'), 'delete');
  // A later consent is a new record; only the undecided head takes one (and, since 0011, the latest accepted version, for
  // publication: coord-consent-publication.test.js CP8, CP9).
  accepts(d1, () => insertRow(d1, 'coord_consents', consentFrom(cEvent(d1, p, v1, B))), 'a new consent after the withdrawal');
  const v2 = (await applied(versionS(d1, B, p, o, v1, doc({ title: 'v2' })))).version_id;
  refusedBy(d1, MSG.nOpen, () => insertRow(d1, 'coord_consents', consentFrom(cEvent(d1, p, v1, B))), 'superseded');
  await applied(decideD(d1, F, p, v2, x.gF, { outcome: 'reject' }));
  refusedBy(d1, MSG.nOpen, () => insertRow(d1, 'coord_consents', consentFrom(cEvent(d1, p, v2, B))), 'decided');
});

test('DX7 decision evidence: written by its decision\'s event before the decision, each review and consent qualifying now; sealed', async () => {
  const x = await scene();
  const { d1, p, v1, q, qv, gD, gE, gF } = x;
  const wD = (await applied(reviewR(d1, D, p, v1, gD))).review_id;
  const wE = (await applied(reviewR(d1, E, p, v1, gE))).review_id;
  const wF = (await applied(reviewR(d1, F, p, v1, gF))).review_id;
  const cB = (await applied(consentC(d1, B, p, v1))).consent_id;
  const k = decisionEvent(d1, p, v1, F, gF);
  const review = (id, ev = k) => () => insertRow(d1, 'coord_decision_evidence', { decide_event: ev.id, review_id: id, consent_id: null });
  const consent = (id, ev = k) => () => insertRow(d1, 'coord_decision_evidence', { decide_event: ev.id, review_id: null, consent_id: id });
  accepts(d1, review(wD), 'a qualifying review');
  accepts(d1, review(wE), 'another');
  accepts(d1, consent(cB), 'a live consent');
  refusedBy(d1, MSG.check, () => insertRow(d1, 'coord_decision_evidence', { decide_event: k.id, review_id: wD, consent_id: cB }), 'both');
  refusedBy(d1, MSG.check, () => insertRow(d1, 'coord_decision_evidence', { decide_event: k.id, review_id: null, consent_id: null }), 'neither');
  // Only a decision event, of the same version.
  refusedBy(d1, MSG.xSeal, review(wD, rEvent(d1, p, v1, E, gE, 'reviewer')), 'a review event');
  const qk = decisionEvent(d1, q, qv, F, gF);
  refusedBy(d1, MSG.xReview, review(wD, qk), "another version's decision");
  refusedBy(d1, MSG.xConsent, consent(cB, qk), "another version's decision, a consent");
  // Requalified now: the decider's own; its grant ended; its reviewer restricted; a negative recommendation.
  refusedBy(d1, MSG.xReview, review(wF), "the decider's own review");
  await applied(revokeP(d1, A, p, E, 'reviewer', gE));
  refusedBy(d1, MSG.xReview, review(wE), 'its grant ended');
  states.restrict(d1, D, K.owned);
  refusedBy(d1, MSG.xReview, review(wD), 'its reviewer restricted');
  states.lift(d1, D, K.owned);
  const gG = await appoint(d1, A, G, 'reviewer', K.owned);
  const wG = (await applied(reviewR(d1, G, p, v1, gG, { verdict: 'revise' }))).review_id;
  refusedBy(d1, MSG.xReview, review(wG), 'revise');
  // Superseded, or withdrawn (with its record as a withdrawal is no review at all).
  const gE2 = await appointP(d1, A, p, E, 'reviewer');
  const wE2 = (await applied(supersedeR(d1, E, p, wE, gE2))).review_id;
  refusedBy(d1, MSG.xReview, review(wE), 'superseded');
  accepts(d1, review(wE2), 'its successor');
  // An 'ok' review superseded, its grant still effective: refused for not being current alone.
  const gS = await appoint(d1, A, S, 'reviewer', K.owned);
  const wS = (await applied(reviewR(d1, S, p, v1, gS))).review_id;
  accepts(d1, review(wS), 'S, current');
  await applied(supersedeR(d1, S, p, wS, gS, { verdict: 'reject' }));
  refusedBy(d1, MSG.xReview, review(wS), 'superseded, its grant effective');
  // Consents: live, of this version, by a participant in good standing.
  states.restrict(d1, B, K.owned);
  refusedBy(d1, MSG.xConsent, consent(cB), 'its consenter restricted');
  states.lift(d1, B, K.owned);
  states.suspend(d1, B);
  refusedBy(d1, MSG.xConsent, consent(cB), 'its consenter suspended');
  states.reinstate(d1, B);
  d1.raw.exec('SAVEPOINT w');
  const wn = event(d1, { actor: B, action: 'consent_withdraw', kind: K.owned, project_id: p, version_id: v1, consent_id: cB });
  d1.raw.prepare('UPDATE coord_consents SET withdrawn_at = ?1, withdraw_event = ?2 WHERE id = ?3').run(wn.at, wn.id, cB);
  refusedBy(d1, MSG.xConsent, consent(cB), 'withdrawn');
  d1.raw.exec('ROLLBACK TO w; RELEASE w');
  // Fresh: each once per decision, in every insertion form; then the decision seals it.
  review(wD)();
  for (const verb of ['INSERT', 'INSERT OR REPLACE', 'REPLACE', 'INSERT OR IGNORE']) {
    refusedBy(d1, MSG.xFresh, () => insertRow(d1, 'coord_decision_evidence', { decide_event: k.id, review_id: wD,
      consent_id: null }, verb), verb);
  }
  consent(cB)();
  insertRow(d1, 'coord_decisions', decisionFrom(k, { outcome: 'accept', reason: null, reviews: 1, consents: 1 }));
  refusedBy(d1, MSG.xSeal, review(wE2), 'a qualifying review after the decision, through its historical event');
  for (const set of ['review_id = NULL', `decide_event = '${wn.id}'`]) {
    refusedBy(d1, MSG.xFixed, () => d1.raw.exec(`UPDATE coord_decision_evidence SET ${set}`), set);
  }
  refusedBy(d1, MSG.xDelete, () => d1.raw.exec('DELETE FROM coord_decision_evidence'), 'delete');
});

test('DX8 decisions: one per version, its event, the head, an effective independent steward, exact evidence and revision; immutable', async () => {
  const x = await scene();
  const { d1, p, mC, v1, q, gA, gD, gF } = x;
  const wD = (await applied(reviewR(d1, D, p, v1, gD))).review_id;
  const cB = (await applied(consentC(d1, B, p, v1))).consent_id;
  // Each attempt writes its own decision event (one per version) inside the rolled-back change.
  const attempt = (v, r, g, { ev: evOver = {}, row = {}, evidence = [], artifacts = [], project_id: pid = p } = {}) => () => {
    const ev = decisionEvent(d1, pid, v, r, g, evOver);
    for (const x2 of evidence) insertRow(d1, 'coord_decision_evidence', { decide_event: ev.id, review_id: null, consent_id: null, ...x2 });
    for (const h of artifacts) insertRow(d1, 'coord_decision_artifacts', { decide_event: ev.id, verification_id: h });
    insertRow(d1, 'coord_decisions', decisionFrom(ev, row));
  };
  accepts(d1, attempt(v1, F, gF), 'a rejection');
  for (const [message, row] of [[MSG.kMatch, { decided_at: T0p(d1) + 1 }], [MSG.kMatch, { id: newId('k') }],
    [MSG.kMatch, { decider: A, grant_id: gA }], [MSG.check, { outcome: 'approve' }], [MSG.check, { reason: null }],
    [MSG.check, { reason: 'Methods' }], [MSG.check, { outcome: 'accept' }],
    [[MSG.check, MSG.kEvidence], { reviews: 1 }], [[MSG.check, MSG.kEvidence], { consents: 1 }],
    [[MSG.check, MSG.kEvidence], { rev: -1 }]]) {
    refusedBy(d1, message, attempt(v1, F, gF, { row }), JSON.stringify(row));
  }
  for (const [why, over] of [['another project', { project_id: q }], ['another kind', { ev: { kind: K.shared } }]]) {
    refusedBy(d1, MSG.kMatch, attempt(v1, F, gF, over), why);
  }
  // An event by A carrying F's grant, and F's decision row under it: only the event's actor differs.
  refusedBy(d1, MSG.kMatch, attempt(v1, A, gF, { row: { decider: F } }), 'another decider than the event\'s actor');
  // Authority: an effective steward grant of the decider covering the project, exactly the one named.
  for (const [why, r, g] of [['a reviewer grant', D, gD], ["another steward's grant", D, gF], ['an unknown grant', F, newId('g')]]) {
    refusedBy(d1, MSG.kAuth, attempt(v1, r, g), why);
  }
  states.suspend(d1, F);
  refusedBy(d1, MSG.kAuth, attempt(v1, F, gF), 'a suspended decider');
  states.reinstate(d1, F);
  // Independence: the owner, a contributor of the subject, however authorized.
  const gB = await appointP(d1, A, p, B, 'steward');
  const gC = await appoint(d1, A, C, 'steward', K.owned);
  refusedBy(d1, MSG.kIndep, attempt(v1, B, gB), 'the owner');
  const byC = (await applied(subjectS(d1, C, p, doc({ title: 'by C' })))).version_id;
  refusedBy(d1, MSG.kIndep, attempt(byC, B, gB), 'the owner, no contributor');
  await applied(leaveProject(d1, DOMAINS, await cred(C), { kind: K.owned, project_id: p, membership_id: mC, nonce: nonce() }));
  refusedBy(d1, MSG.kIndep, attempt(v1, C, gC), 'a contributor who left');
  // A contributor of an earlier version only: E wrote version 2 of a subject whose head, version 3, is B's.
  const s0 = await applied(subjectS(d1, B, p, doc({ title: 'by B' })));
  const mE = await member(d1, B, p, E);
  const sv1 = (await applied(versionS(d1, E, p, s0.subject_id, s0.version_id, doc({ title: 'E wrote this one' })))).version_id;
  const sv2 = (await applied(versionS(d1, B, p, s0.subject_id, sv1, doc({ title: 'B again' })))).version_id;
  const gE2 = await appoint(d1, A, E, 'steward', K.owned);
  await applied(leaveProject(d1, DOMAINS, await cred(E), { kind: K.owned, project_id: p, membership_id: mE, nonce: nonce() }));
  refusedBy(d1, MSG.kIndep, attempt(sv2, E, gE2), 'a contributor of an earlier version only');
  // An acceptance: exactly its evidence, by distinct reviewers, at the current moderation revision.
  const evidence = [{ review_id: wD }, { consent_id: cB }];
  const acceptance = (row = {}, more = []) => attempt(v1, A, gA, { evidence: [...evidence, ...more],
    row: { outcome: 'accept', reason: null, reviews: 1, consents: 1, ...row } });
  accepts(d1, acceptance(), 'an acceptance');
  for (const [why, row] of [['a review more', { reviews: 2 }], ['a consent fewer', { consents: 0 }], ['a stale revision',
    { rev: 1 }], ['a later revision', { rev: 3 }]]) {
    refusedBy(d1, MSG.kEvidence, acceptance(row), why);
  }
  refusedBy(d1, MSG.check, attempt(v1, A, gA, { evidence: [{ consent_id: cB }], row: { outcome: 'accept', reason: null,
    reviews: 0, consents: 1 } }), 'an acceptance counting no review');
  // Two evidence rows of one reviewer: impossible while each identity has one current review; with the chain's
  // uniqueness dropped, the decision's distinct-reviewer count refuses it alone.
  d1.raw.exec('SAVEPOINT two');
  d1.raw.exec('DROP INDEX coord_reviews_first');
  d1.raw.exec('DROP TRIGGER coord_reviews_insert_fresh');
  const second = rawReview(d1, p, v1, D, gD, 'reviewer');
  refusedBy(d1, MSG.kEvidence, acceptance({ reviews: 2, rev: 3 }, [{ review_id: second }]), 'one reviewer counted twice');
  d1.raw.exec('ROLLBACK TO two; RELEASE two');
  // One per version, in every insertion form; never changed or deleted.
  acceptance()();
  const k = get(d1, 'SELECT * FROM coord_decisions WHERE version_id = ?1', v1);
  for (const verb of ['INSERT', 'INSERT OR REPLACE', 'REPLACE', 'INSERT OR IGNORE']) {
    refusedBy(d1, MSG.kFresh, () => insertRow(d1, 'coord_decisions', k, verb), verb);
  }
  refusedBy(d1, MSG.kFresh, () => insertRow(d1, 'coord_decisions', k, 'INSERT',
    " ON CONFLICT (version_id) DO UPDATE SET outcome = 'reject'"), 'upsert');
  refusedBy(d1, MSG.fresh, attempt(v1, F, gF), 'a second decision event for the version');
  for (const set of ["outcome = 'reject'", 'reviews = 0', "reason = 'other'", 'id = id']) {
    refusedBy(d1, MSG.kFixed, () => d1.raw.exec(`UPDATE coord_decisions SET ${set}`), set);
  }
  refusedBy(d1, MSG.kDelete, () => d1.raw.exec('DELETE FROM coord_decisions'), 'delete');
  // The head only. D-E9 as 008F.3 (0010) replaced 0008's refusal: an acceptance of a version declaring artifacts counts
  // the current verification of each (here LABELLED synthetic evidence, coord-artifact-synthetic.js), as its reviews
  // bind; without that evidence it is refused; a rejection needs none.
  const s = await applied(subjectS(d1, B, p, doc({ title: 'first' })));
  await applied(versionS(d1, B, p, s.subject_id, s.version_id, doc({ title: 'next' })));
  refusedBy(d1, MSG.kHead, attempt(s.version_id, F, gF), 'a superseded version');
  await sourced(d1, p); // 008F.3 final review: before the artifact-bearing version (once after it)
  const t = await applied(subjectS(d1, B, p, withRefs(1, { title: 'data' })));
  const [ht] = await verifyAll(d1, t.version_id, await snapshotter(d1));
  const wt = (await applied(reviewR(d1, D, p, t.version_id, gD))).review_id;
  const ct = (await applied(consentC(d1, B, p, t.version_id))).consent_id;
  const art = (outcome, artifacts = []) => attempt(t.version_id, A, gA, outcome === 'accept' ? { evidence: [{ review_id: wt },
    { consent_id: ct }], artifacts, row: { outcome, reason: null, reviews: 1, consents: 1 } } : { artifacts });
  refusedBy(d1, MSG.kArt, art('accept'), 'artifacts');
  accepts(d1, art('accept', [ht]), 'an acceptance counting its verification');
  refusedBy(d1, MSG.kArt, art('reject', [ht]), 'a rejection counting a verification');
  accepts(d1, art('reject'), 'a rejection of it');
});

test('DX9 at most 25 current reviews of a version: a first review beyond them refused; supersession and withdrawal never; a withdrawal frees a place', async () => {
  const x = await scene();
  const { d1, p, o, v1 } = x;
  const many = await reviewers(d1, 27);
  const currentOf = (v) => get(d1, 'SELECT count(*) AS n FROM coord_current_reviews WHERE version_id = ?1', v).n;
  const first = many.slice(0, 25).map(([r, g], i) => rawReview(d1, p, v1, r, g, 'reviewer', { verdict: i % 2 ? 'ok' : 'revise' }));
  assert.equal(currentOf(v1), 25);
  // A 26th first review breaks this rule alone: with it dropped, the same row is accepted.
  const [r25, g25] = many[25];
  const e25 = rEvent(d1, p, v1, r25, g25, 'reviewer');
  for (const verb of ['INSERT', 'INSERT OR REPLACE', 'REPLACE', 'INSERT OR IGNORE']) {
    refusedBy(d1, MSG.wCap, () => insertRow(d1, 'coord_reviews', reviewFrom(e25), verb), `${verb} a 26th current review`);
  }
  assert.equal(without(d1, 'coord_reviews_capacity', () => insertRow(d1, 'coord_reviews', reviewFrom(e25))), 'ok');
  // At 25, a supersession replaces a current review and a withdrawal ends one: neither is limited.
  const [r0, g0] = many[0];
  const s0 = rEvent(d1, p, v1, r0, g0, 'reviewer', { action: 'review_supersede' });
  insertRow(d1, 'coord_reviews', reviewFrom(s0, { verdict: 'reject', supersedes: first[0] }));
  assert.equal(currentOf(v1), 25);
  const wd = rEvent(d1, p, v1, r0, null, null, { action: 'review_withdraw', digest: null });
  insertRow(d1, 'coord_reviews', reviewFrom(wd, { verdict: null, supersedes: s0.review_id }));
  assert.equal(currentOf(v1), 24);
  // The withdrawal freed a place, for another identity; then the version is full again.
  insertRow(d1, 'coord_reviews', reviewFrom(e25));
  assert.equal(currentOf(v1), 25);
  const [r26, g26] = many[26];
  refusedBy(d1, MSG.wCap, () => insertRow(d1, 'coord_reviews', reviewFrom(rEvent(d1, p, v1, r26, g26, 'reviewer'))), 'full again');
  // Each version has its own places: a later version (v1 is then closed by its head rule, not this one).
  const v2 = (await applied(versionS(d1, B, p, o, v1, doc({ title: 'v2 of raw' })))).version_id;
  accepts(d1, () => insertRow(d1, 'coord_reviews', reviewFrom(rEvent(d1, p, v2, r26, g26, 'reviewer'))), 'another version');
  // Every record kept: 25 first reviews, the supersession, the withdrawal and the later first review.
  assert.equal(get(d1, 'SELECT count(*) AS n FROM coord_reviews WHERE version_id = ?1', v1).n, 28);
});
