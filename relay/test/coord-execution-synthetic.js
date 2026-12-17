// LABELLED SYNTHETIC SUPPORT for the 008F.1 tests only (executor-auth, coord-executors, coord-effects,
// coord-execution-rules). Nothing here is a production producer, an executor operation of 008F.2 or a provider adapter:
// migration 0009 registers no effect producer, so every effect these tests create exists because a test registered a
// producer (registerProducer, outboxWorld) in its own node:sqlite store. Secrets, ids, names and content are synthetic.
// Evidence: node:sqlite and Node's WebCrypto, one call at a time.
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { A, ENV, K, applied, cred, nonce, sha, world } from './coord-synthetic.js';
import { executorCredential } from '../public/_worker.js/executor-auth.js';
import { createExecutor, revokeExecutor } from '../public/_worker.js/coord-executors.js';
import { countedAssertion, postAssertion, protectedChange } from '../public/_worker.js/coord-op.js';
import { stmt } from '../public/_worker.js/coord-store.js';
import { outbox } from '../public/_worker.js/coord-effects.js';
import { IS_STEWARD, STEWARD } from '../public/_worker.js/coord-issue.js';
import { actorCheck } from '../public/_worker.js/research-auth.js';

export const XS = sha('synthetic executor secret, kernel tests only');
export const XENV = Object.freeze({ ...ENV, COORD_EXECUTOR_SECRET: XS });
export const DAY = 86400;

// An executor token as executor-auth.js defines it, each part replaceable to forge variants.
const b64 = (s) => Buffer.from(s).toString('base64url');
export const xtoken = (xid, tv = 1, { secret = XS, domain = 'v1x:', prefix = 'plsx1' } = {}) => `${prefix}.`
  + `${b64(`${xid}:${tv}`)}.${createHmac('sha256', Buffer.from(secret, 'hex')).update(`${domain}${xid}:${tv}`).digest('base64url')}`;
export const bearerRequest = (token) => new Request('https://relay.test/coord/x', token === undefined ? {}
  : { headers: { authorization: `Bearer ${token}` } });
export async function xcred(xid, tv = 1, env = XENV) {
  const c = await executorCredential(bearerRequest(xtoken(xid, tv)), env);
  assert.ok(!(c instanceof Response), 'an executor credential');
  return c;
}

// The executor operations, each with a fresh nonce unless the options name one, in syn_owned unless they name a kind.
export async function createX(d1, by, { kind = K.owned, name = `x${nonce().slice(0, 8)}`,
  types = ['artifact_snapshot', 'projection_sync'], env = XENV, binding = d1, tv = 1, ...over } = {}) {
  return createExecutor(binding, env, await cred(by, tv), { kind, name, types, nonce: nonce(), ...over });
}
export const revokeX = async (d1, by, xid, { kind = K.owned, binding = d1, tv = 1, ...over } = {}) => revokeExecutor(
  binding, await cred(by, tv), { kind, executor_id: xid, nonce: nonce(), ...over });
// An executor created by A (steward of syn_owned) unless named: its id and credential.
export async function executor(d1, { by = A, ...options } = {}) {
  const out = await applied(createX(d1, by, options));
  return { xid: out.executor_id, token: out.credential, expires_at: out.expires_at };
}

// LABELLED: a producer registration, as a later reviewed migration would make one. Production 0009 makes none.
export const registerProducer = (d1, type, action) => d1.raw
  .prepare('INSERT INTO coord_effect_producers (type, action) VALUES (?1, ?2)').run(type, action);

// LABELLED: the world of coord-synthetic.js plus a test-only action, syn_outbox, registered as the producer of
// projection_sync, for the runner-only synthetic producer below.
export async function outboxWorld(options) {
  const d1 = await world(options);
  d1.raw.exec("INSERT INTO coord_actions (action) VALUES ('syn_outbox')");
  registerProducer(d1, 'projection_sync', 'syn_outbox');
  return d1;
}

// LABELLED SYNTHETIC PRODUCER through the runner alone: an effective steward of the kind runs syn_outbox, whose change is
// exactly the outbox of `types` (its effect, checks and post-conditions, as a producer adds them). syn_outbox carries
// no project or version (the earlier shape rules keep both empty for an unknown action), so only projection_sync can
// apply. spec(s) may rewrite the spec, to model a defective producer.
export async function syntheticProducer(d1, by, { kind = K.owned, types = ['projection_sync'], binding = d1,
  nonce: n = nonce(), spec = (s) => s } = {}) {
  const box = outbox(types);
  return protectedChange(binding, spec({ action: 'syn_outbox', by: actorCheck(await cred(by), { scope: 'kind', kind }),
    nonce: n, params: { types: types.join() }, values: { ...box.values }, from: [STEWARD],
    event: { grant_id: 'issuer.grant_id' }, checks: [IS_STEWARD, ...box.checks], effects: [box.effect],
    post: box.post }));
}

const PREFIX = 'INSERT INTO coord_assert (ok) SELECT ';
const named = (sql, values) => Object.fromEntries([...new Set([...sql.matchAll(/@([A-Za-z_]\w*)/g)].map((m) => m[1]))]
  .map((k) => { assert.ok(Object.hasOwn(values, k), k); return [k, values[k]]; }));
const built = (sql, values) => stmt(sql, named(sql, values));

// LABELLED SYNTHETIC PRODUCER around a real operation: a binding that adds the outbox statements of `parts` (outbox()
// results) to the operation's own batch, as an integrated producer would. Each part's effect goes before the
// operation's post-condition statement, followed by the runner's own count assertion (countedAssertion); the parts'
// post-conditions join the operation's post-condition statement (postAssertion), so the batch keeps one. Key, attempt
// and event id are this attempt's, read from the guard, whose first four bound values the runner binds as @event_id,
// @key, @fingerprint and @attempt. Over 16 statements (COORD's limit, D11) the batch is refused before it reaches the
// store. The parts' guard checks cannot be added to another operation's guard from outside; the database's insert rule
// stands in for id_collision here. seen.count: the statements of the last batch sent. Each outbox() result says, before
// commit, that the change's effects are exactly its own (one outbox statement per change, F18); split() writes one
// result's intent as one counted statement per type instead, for the budget test, with the whole set's conditions
// once.
export function split(box) {
  const at = box.effect.sql.indexOf(' SELECT ');
  const [head, selects, rows] = [box.effect.sql.slice(0, at), box.effect.sql.slice(at + 1).split(' UNION ALL '),
    box.effect.rows.split(' + ')];
  assert.equal(selects.length, rows.length);
  return selects.map((sel, i) => ({ effect: { sql: `${head} ${sel}`, rows: rows[i] }, values: i ? {} : box.values,
    post: i === selects.length - 1 ? box.post : [] }));
}
export function producing(d1, parts, seen = {}) {
  return {
    prepare: (s) => d1.prepare(s),
    async batch(list) {
      const [guard] = list;
      assert.match(guard.sql, /^INSERT INTO coord_events \(id, key, fingerprint, attempt, /);
      assert.match(guard.sql, / SELECT \?1, \?2, \?3, \?4, /);
      const [eventId, key, , attempt] = guard.values;
      const values = Object.assign({ event_id: eventId, key, attempt }, ...parts.map((p) => p.values));
      const post = list.at(-1);
      assert.ok(post.sql.startsWith(`${PREFIX}NOT EXISTS`), 'the operation ends with its post-condition statement');
      const extra = parts.flatMap((p) => [p.effect.sql, countedAssertion(p.effect.rows)])
        .map((sql) => built(sql, values)).map((s) => d1.prepare(s.sql).bind(...s.params));
      const conditions = parts.flatMap((p) => p.post);
      let joined = post;
      if (conditions.length) {
        const more = built(postAssertion(conditions), values);
        const shift = post.values.length;
        joined = d1.prepare(`${PREFIX}(${post.sql.slice(PREFIX.length)}) AND (${more.sql.slice(PREFIX.length)
          .replace(/\?(\d+)/g, (_, k) => `?${Number(k) + shift}`)})`).bind(...post.values, ...more.params);
      }
      const batch = [...list.slice(0, -1), ...extra, joined];
      seen.count = batch.length;
      if (batch.length > 16) throw new Error('over the 16-statement limit');
      const out = await d1.batch(batch);
      return [...out.slice(0, list.length - 1), out.at(-1)];
    },
  };
}

// Raw rows for rule tests.
export const insertRow = (db, table, row, verb = 'INSERT', tail = '') => {
  const names = Object.keys(row);
  db.raw.prepare(`${verb} INTO ${table} (${names.join(', ')}) VALUES (${names.map((_, i) => `?${i + 1}`).join(', ')})${tail}`)
    .run(...Object.values(row));
};
// Whether a change applies (then undone) or is refused, and the refusing rule's message.
export function outcome(db, change) {
  db.raw.exec('SAVEPOINT outcome');
  try { change(); return 'ok'; } catch (e) { return e.message; } finally { db.raw.exec('ROLLBACK TO outcome; RELEASE outcome'); }
}
export const accepts = (db, change, why) => assert.equal(outcome(db, change), 'ok', why);
export const refusedBy = (db, message, change, why) => {
  const got = outcome(db, change);
  assert.ok((Array.isArray(message) ? message : [message]).some((m) => got.includes(m)), `${why}: ${got}`);
};
// The same change with one rule dropped, in a savepoint rolled back afterwards: what that rule alone decided.
export function without(db, triggers, change) {
  db.raw.exec('SAVEPOINT without');
  try {
    for (const t of [].concat(triggers)) db.raw.exec(`DROP TRIGGER ${t}`);
    return outcome(db, change);
  } finally { db.raw.exec('ROLLBACK TO without; RELEASE without'); }
}
