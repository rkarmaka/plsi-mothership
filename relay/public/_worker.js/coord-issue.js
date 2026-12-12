// Issuing and cancelling codes (contracts/COORD.md §4.3, §6, §8, §9.5; D2, D4, D5, D11). No route uses it yet.
// - The operator, authenticated by the bootstrap secret (coord-bootstrap.js) before it acts as BOOTSTRAP, issues
//   enrollment codes and bootstrap codes bound to an existing identity, for a registered kind not yet initialized, and
//   cancels operator codes at any time, including after the kind is initialized.
// - An effective steward of an initialized kind issues enrollment codes through their steward grant, and cancels any
//   steward's code in that kind.
// A code's text is drawn here and appears only in the answer of the change that stored its digest. The identical
// request after a commit (a lost response) is answered with the original code's id, while the issuer is still
// authenticated and authorized, and never with the code, which is not stored and is never drawn again (D5).
// Replacing a code is two operations: cancel it, then issue another with a new request.
// Quotas count outstanding codes, expired or not. A refusing guard stores no clock, so a check may compare the clock
// only as an upper bound (coord-op.js); a count of unexpired codes is a lower bound, since it falls as time passes. An
// issuer frees quota by cancelling.
import { COORD } from './config.js';
import { BOOTSTRAP, CURRENT, answered, protectedChange } from './coord-op.js';
import { newCode, parseNonce } from './coord-codes.js';
import { isId, newId } from './coord-ids.js';
import { kindInitialized } from './coord-authority.js';
import { actorCheck } from './research-auth.js';
import { bootstrapRefusal } from './coord-bootstrap.js';

const KIND = /^[a-z][a-z0-9_]{0,31}$/;
const validKind = (k) => typeof k === 'string' && KIND.test(k);
const refusal = (error) => answered({ ok: false, outcome: 'refused', error });
const unavailable = () => answered({ ok: false, outcome: 'unavailable' });

// The operator's authentication, then the request's form: a refusal, or null.
async function operator(env, secret, input, valid) {
  const why = await bootstrapRefusal(env, secret);
  if (why === 'coord_unavailable') return unavailable();
  if (why) return refusal(why);
  return valid(input ?? {}) ? null : refusal('bad_request');
}

// The caller's effective steward grant in the scope's kind: at most one row (one live grant per identity, role and
// kind), read through coord_effective_roles, so a stored row alone never counts.
const STEWARD = 'LEFT JOIN coord_effective_roles AS issuer ON issuer.rid = @actor_rid '
  + "AND issuer.role = 'steward' AND issuer.kind = @scope_kind";
const IS_STEWARD = { error: 'not_steward', sql: 'issuer.grant_id IS NOT NULL', replay: true };
const outstanding = (where) => `(SELECT count(*) FROM coord_codes WHERE ${where} AND state = 'outstanding')`;
const UNINITIALIZED = { error: 'kind_initialized', sql: `NOT ${kindInitialized('@scope_kind')}` };

// One issuance: a fresh code and id, then one protected change whose event names the code; its effect inserts the code
// row from the event, and a post-condition ties the stored row to this event, digest, type and lifetime.
async function issue(binding, spec) {
  const { action, by, scope, type, nonce, params = {}, values = {}, from = [], event = {}, checks } = spec;
  let code;
  try { code = await newCode(type); } catch { return unavailable(); }
  const codeId = newId('c');
  const ttl = COORD.ttl[type];
  const result = await protectedChange(binding, {
    action, by, scope, nonce, params: { type, ...params },
    values: { ...values, code_id: codeId, digest: code.digest, ttl },
    from, event: { ...event, code_id: '@code_id' },
    checks: [...checks,
      { error: 'id_collision', sql: 'NOT EXISTS (SELECT 1 FROM coord_codes WHERE id = @code_id OR digest = @digest)' }],
    effects: [{ rows: 1, sql: 'INSERT INTO coord_codes (id, digest, type, kind, role, rid, issuer_grant, issue_event, '
      + `issued_at, expires_at, state) SELECT ev.code_id, @digest, '${type}', ev.kind, ev.role, ev.subject, `
      + `ev.grant_id, ev.id, ev.at, ev.at + @ttl, 'outstanding' FROM ${CURRENT}` }],
    post: ['EXISTS (SELECT 1 FROM coord_codes AS c JOIN coord_events AS ev ON c.issue_event = ev.id '
      + 'WHERE ev.key = @key AND ev.attempt = @attempt AND c.id = ev.code_id AND c.digest = @digest '
      + `AND c.type = '${type}' AND c.state = 'outstanding' AND c.expires_at = ev.at + @ttl)`],
  });
  if (result.outcome === 'replayed') return answered(result, { replay: true, code_id: result.event.code_id });
  if (result.outcome !== 'applied') return answered(result);
  // The text goes out only with the change that stored its digest under this id.
  if (result.event.code_id !== codeId) return answered({ ok: false, outcome: 'inconsistent', violation: 'bad_event' });
  return answered(result, { replay: false, code: code.text, code_id: codeId, expires_at: result.event.at + ttl });
}

// The operator issues an enrollment code for a registered kind not yet initialized (§6, D2). Redeeming it creates one
// identity with no role, and it never redeems once the kind is initialized. input: {kind, nonce}. External on success:
// {ok, replay, code_id} and, the first time only, code and expires_at.
export async function issueOperatorEnrollmentCode(binding, env, secret, input) {
  const stop = await operator(env, secret, input, (i) => validKind(i.kind) && parseNonce(i.nonce) !== null);
  if (stop) return stop;
  return issue(binding, {
    action: 'bootstrap_issue', by: BOOTSTRAP, scope: { scope: 'kind', kind: input.kind }, type: 'enrollment',
    nonce: input.nonce, values: { quota: COORD.quota.operatorEnrollmentPerKind },
    checks: [UNINITIALIZED, { error: 'code_quota',
      sql: `${outstanding("kind = @scope_kind AND type = 'enrollment' AND issuer_grant IS NULL")} < @quota` }],
  });
}

// The operator issues a bootstrap code bound to one existing identity, active and not restricted in the kind, for a
// registered kind not yet initialized (§6, mode B). input: {kind, rid, nonce}. External as above.
export async function issueBootstrapCode(binding, env, secret, input) {
  const stop = await operator(env, secret, input,
    (i) => validKind(i.kind) && isId('r', i.rid) && parseNonce(i.nonce) !== null);
  if (stop) return stop;
  return issue(binding, {
    action: 'bootstrap_issue', by: BOOTSTRAP, scope: { scope: 'kind', kind: input.kind }, type: 'bootstrap',
    nonce: input.nonce, params: { rid: input.rid }, values: { rid: input.rid, quota: COORD.quota.bootstrapPerKind },
    from: ['LEFT JOIN coord_identities AS target ON target.rid = @rid'],
    event: { subject: 'target.rid', role: "'steward'" },
    checks: [UNINITIALIZED,
      { error: 'target_ineligible', sql: "target.status = 'active' AND NOT EXISTS (SELECT 1 FROM coord_restrictions "
        + 'WHERE rid = target.rid AND kind = @scope_kind)' },
      { error: 'code_quota', sql: `${outstanding("kind = @scope_kind AND type = 'bootstrap'")} < @quota` }],
  });
}

// An effective steward of an initialized kind issues an enrollment code through their steward grant (§4.3, D4): the
// code records the grant, and redemption re-checks that it is still effective. cred: from credential(). input: {kind,
// nonce}. External as above.
export async function issueStewardEnrollmentCode(binding, cred, input) {
  const { kind, nonce } = input ?? {};
  if (!validKind(kind) || parseNonce(nonce) === null) return refusal('bad_request');
  return issue(binding, {
    action: 'code_issue', by: actorCheck(cred, { scope: 'kind', kind }), type: 'enrollment', nonce,
    values: { quota: COORD.quota.enrollmentPerGrant },
    from: [STEWARD], event: { grant_id: 'issuer.grant_id' },
    checks: [IS_STEWARD, { error: 'code_quota',
      sql: `${outstanding("issuer_grant = issuer.grant_id AND type = 'enrollment'")} < @quota` }],
  });
}

// One cancellation: the code, in the scope's kind and of the issuer class given, closes as cancelled by this event.
async function cancel(binding, { action, by, scope, nonce, codeId, issuer, from = [], checks = [] }) {
  const result = await protectedChange(binding, {
    action, by, scope, nonce, params: { code_id: codeId }, values: { code_id: codeId },
    from: [...from, 'LEFT JOIN coord_codes AS c ON c.id = @code_id AND c.kind = @scope_kind '
      + `AND c.issuer_grant IS ${issuer}`],
    event: { code_id: 'c.id' },
    checks: [...checks, { error: 'code_not_found', sql: 'c.id IS NOT NULL' },
      { error: 'code_closed', sql: "c.state = 'outstanding'" }],
    effects: [{ rows: 1, sql: "UPDATE coord_codes SET state = 'cancelled', closed_at = ev.at, close_event = ev.id "
      + `FROM ${CURRENT} AND coord_codes.id = ev.code_id AND coord_codes.state = 'outstanding'` }],
    post: ['EXISTS (SELECT 1 FROM coord_codes AS c JOIN coord_events AS ev ON c.close_event = ev.id '
      + "WHERE ev.key = @key AND ev.attempt = @attempt AND c.id = ev.code_id AND c.id = @code_id "
      + "AND c.state = 'cancelled')"],
  });
  return answered(result, { replay: result.outcome === 'replayed', code_id: codeId });
}

// The operator cancels an operator code (enrollment or bootstrap) of the kind, outstanding, expired or not (D5). It
// may do so after the kind is initialized. input: {kind, code_id, nonce}. External on success: {ok, replay, code_id}.
export async function cancelOperatorCode(binding, env, secret, input) {
  const stop = await operator(env, secret, input,
    (i) => validKind(i.kind) && isId('c', i.code_id) && parseNonce(i.nonce) !== null);
  if (stop) return stop;
  return cancel(binding, { action: 'bootstrap_cancel', by: BOOTSTRAP, scope: { scope: 'kind', kind: input.kind },
    nonce: input.nonce, codeId: input.code_id, issuer: 'NULL' });
}

// An effective steward of the kind cancels any steward's code of the kind (§4.3, D5). cred: from credential().
// input: {kind, code_id, nonce}. External as above.
export async function cancelStewardCode(binding, cred, input) {
  const { kind, code_id: codeId, nonce } = input ?? {};
  if (!validKind(kind) || !isId('c', codeId) || parseNonce(nonce) === null) return refusal('bad_request');
  return cancel(binding, { action: 'code_cancel', by: actorCheck(cred, { scope: 'kind', kind }), nonce, codeId,
    issuer: 'NOT NULL', from: [STEWARD], checks: [IS_STEWARD] });
}
