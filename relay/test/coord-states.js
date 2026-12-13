// Identity lifecycle states for the relay tests only (migration 0004): restriction, lift, suspension, reinstatement,
// permanent self-revocation, rotation, and a kind's initialization. Each writer builds its state through events,
// as 008D's operations will. It writes the event, then the voids of the event's set, then the record and the
// identity's status or version, and so satisfies every integrity rule. A test cannot bypass those rules through
// these writers: what the rules refuse, they refuse too.
//
// They skip the operations' guards: no authority, last-steward or expected-prior-state check, and the author of a
// restriction is FIXTURE_ACTOR unless a test names one. So a writer can build a state an operation would refuse, such
// as the suspension of a kind's last effective steward. A test that builds one says so where it does. Each writer runs
// in one savepoint, so it applies whole or not at all. Evidence: node:sqlite only.
import { createHash, randomBytes, randomUUID } from 'node:crypto';

const hex = (bytes) => randomBytes(bytes).toString('hex');
const sha = (s) => createHash('sha256').update(s).digest('hex');
// A research id that stands in for a kind steward as a restriction's author. No identity has it.
export const FIXTURE_ACTOR = `r_${'f'.repeat(32)}`;

const get = (d1, sql, ...v) => d1.raw.prepare(sql).get(...v);
const now = (d1) => get(d1, 'SELECT unixepoch() AS t').t;

function atomically(d1, write) {
  d1.raw.exec('SAVEPOINT coord_states');
  try {
    const out = write();
    d1.raw.exec('RELEASE coord_states');
    return out;
  } catch (e) {
    d1.raw.exec('ROLLBACK TO coord_states');
    d1.raw.exec('RELEASE coord_states');
    throw e;
  }
}

function insert(d1, table, row) {
  const names = Object.keys(row);
  d1.raw.prepare(`INSERT INTO ${table} (${names.join(', ')}) VALUES (${names.map((_, i) => `?${i + 1}`).join(', ')})`)
    .run(...Object.values(row));
}

// An event with a fresh id, request key, fingerprint and attempt, at the service clock.
function event(d1, fields) {
  const e = { id: `e_${hex(16)}`, key: hex(32), fingerprint: hex(32), attempt: randomUUID(), at: now(d1), ...fields };
  insert(d1, 'coord_events', e);
  return e;
}

function identity(d1, rid) {
  const row = get(d1, 'SELECT tv, gen, status FROM coord_identities WHERE rid = ?1', rid);
  if (!row) throw new Error(`coord-states: no identity ${rid}`);
  return row;
}
const voidable = (d1, rid, kind) => get(d1, 'SELECT count(*) AS n FROM coord_voidable WHERE rid = ?1 AND kind IS ?2',
  rid, kind).n;
// Every code of the event's set, voided by it (coord-voids.js does the same in a change's batch).
function voidCodes(d1, e) {
  d1.raw.prepare('INSERT INTO coord_code_voids (code_id, event_id, at) SELECT code_id, ?1, ?2 FROM coord_voidable '
    + 'WHERE rid = ?3 AND kind IS ?4').run(e.id, e.at, e.subject, e.kind ?? null);
}

// A plain active identity at version 1 and generation 0, as enrollment leaves it.
export function addIdentity(d1, rid, handle) {
  insert(d1, 'coord_identities', { rid, handle, tv: 1, status: 'active', created_at: 0 });
}

// The kind, registered if it is not yet, initialized with rid as its first steward through a bootstrap code and its
// redemption. rid defaults to an identity made for the kind alone. Returns the steward grant's id.
export function initKind(d1, kind, rid) {
  return atomically(d1, () => {
    let steward = rid;
    if (!steward) {
      steward = `r_${sha(`coord-states steward ${kind}`).slice(0, 32)}`;
      addIdentity(d1, steward, `fx-${sha(kind).slice(0, 12)}`);
    }
    d1.raw.prepare('INSERT INTO coord_kinds (kind) SELECT ?1 WHERE NOT EXISTS (SELECT 1 FROM coord_kinds WHERE kind = ?1)')
      .run(kind);
    const code = `c_${hex(16)}`;
    const grant = `g_${hex(16)}`;
    const issued = event(d1, { actor: 'bootstrap', action: 'bootstrap_issue', subject: steward, kind, role: 'steward',
      code_id: code });
    insert(d1, 'coord_codes', { id: code, digest: hex(32), type: 'bootstrap', kind, role: 'steward', rid: steward,
      issuer_grant: null, issue_event: issued.id, issued_at: issued.at, expires_at: issued.at + 86400,
      state: 'outstanding' });
    const e = event(d1, { actor: steward, action: 'bootstrap_redeem', subject: steward, kind, role: 'steward',
      code_id: code, grant_id: grant });
    insert(d1, 'coord_kind_init', { kind, rid: steward, code_id: code, event_id: e.id, at: e.at });
    insert(d1, 'coord_roles', { id: grant, rid: steward, role: 'steward', kind, code_id: code, granted_at: e.at,
      grant_event: e.id });
    d1.raw.prepare("UPDATE coord_codes SET state = 'redeemed', closed_at = ?1, close_event = ?2 WHERE id = ?3")
      .run(e.at, e.id, code);
    return grant;
  });
}

// A restriction of rid in an initialized kind, by `by` (another research id), voiding its codes there. Returns
// {id, event}.
export function restrict(d1, rid, kind, { by = FIXTURE_ACTOR, reason = 'test_reason' } = {}) {
  return atomically(d1, () => {
    const id = `x_${hex(16)}`;
    const e = event(d1, { actor: by, action: 'restrict', subject: rid, kind, restriction_id: id,
      voided: voidable(d1, rid, kind) });
    voidCodes(d1, e);
    insert(d1, 'coord_kind_restrictions', { id, rid, kind, reason, restricted_at: e.at, restrict_event: e.id });
    return { id, event: e };
  });
}

// Lifts rid's live restriction in the kind. Returns the event.
export function lift(d1, rid, kind, { by = FIXTURE_ACTOR } = {}) {
  return atomically(d1, () => {
    const live = get(d1, 'SELECT id FROM coord_kind_restrictions WHERE rid = ?1 AND kind = ?2 AND lifted_at IS NULL',
      rid, kind);
    if (!live) throw new Error('coord-states: no live restriction');
    const e = event(d1, { actor: by, action: 'unrestrict', subject: rid, kind, restriction_id: live.id });
    d1.raw.prepare('UPDATE coord_kind_restrictions SET lifted_at = ?1, lift_event = ?2 WHERE id = ?3')
      .run(e.at, e.id, live.id);
    return e;
  });
}

// Lifts every live restriction.
export function liftAll(d1) {
  for (const { rid, kind } of d1.raw.prepare('SELECT rid, kind FROM coord_kind_restrictions WHERE lifted_at IS NULL')
    .all()) lift(d1, rid, kind);
}

// The operator suspends rid (active), voiding its codes in every kind. Returns {id, event}.
export function suspend(d1, rid, { reason = 'test_reason' } = {}) {
  return atomically(d1, () => {
    const i = identity(d1, rid);
    const id = `s_${hex(16)}`;
    const e = event(d1, { actor: 'operator', action: 'suspend', subject: rid, suspension_id: id, gen: i.gen + 1,
      tv: i.tv, voided: voidable(d1, rid, null) });
    voidCodes(d1, e);
    insert(d1, 'coord_suspensions', { id, rid, reason, suspended_at: e.at, suspend_event: e.id });
    d1.raw.prepare("UPDATE coord_identities SET status = 'suspended', gen = ?1 WHERE rid = ?2").run(e.gen, rid);
    return { id, event: e };
  });
}

// The operator reinstates rid, ending its live suspension. Returns the event.
export function reinstate(d1, rid) {
  return atomically(d1, () => {
    const i = identity(d1, rid);
    const live = get(d1, 'SELECT id FROM coord_suspensions WHERE rid = ?1 AND reinstated_at IS NULL', rid);
    if (!live) throw new Error('coord-states: no live suspension');
    const e = event(d1, { actor: 'operator', action: 'reinstate', subject: rid, suspension_id: live.id,
      gen: i.gen + 1, tv: i.tv });
    d1.raw.prepare('UPDATE coord_suspensions SET reinstated_at = ?1, reinstate_event = ?2 WHERE id = ?3')
      .run(e.at, e.id, live.id);
    d1.raw.prepare("UPDATE coord_identities SET status = 'active', gen = ?1 WHERE rid = ?2").run(e.gen, rid);
    return e;
  });
}

// rid (active) revokes itself for good, voiding its codes in every kind. Returns the event.
export function revoke(d1, rid) {
  return atomically(d1, () => {
    const i = identity(d1, rid);
    const e = event(d1, { actor: rid, action: 'revoke_self', subject: rid, gen: i.gen + 1, tv: i.tv,
      voided: voidable(d1, rid, null) });
    voidCodes(d1, e);
    d1.raw.prepare("UPDATE coord_identities SET status = 'revoked', gen = ?1 WHERE rid = ?2").run(e.gen, rid);
    return e;
  });
}

// rid (active) rotates its credential to the next version, with a fresh recovery commitment unless one is given.
// Returns the event; its tv is the new version.
export function rotate(d1, rid, { commitment = hex(32) } = {}) {
  return atomically(d1, () => {
    const i = identity(d1, rid);
    const e = event(d1, { actor: rid, action: 'rotate', subject: rid, gen: i.gen, tv: i.tv + 1, commitment });
    d1.raw.prepare('UPDATE coord_identities SET tv = ?1 WHERE rid = ?2').run(e.tv, rid);
    return e;
  });
}

// rid rotated until it reaches version tv.
export function rotateTo(d1, rid, tv) {
  while (identity(d1, rid).tv < tv) rotate(d1, rid);
}
