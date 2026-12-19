// Snapshot sharing (contracts/COORD.md §4.13; 008F Phase A §11.3, §11.4, §13.4; 008F.4). No route uses it yet, and the
// relay holds no Drive credential: an executor of the kind holding snapshot_share or snapshot_unshare runs each effect
// between its claim and its report (coord-execution.js), and this is its one read before the provider call.
// - A share makes one protected snapshot of a live publication readable by anyone, for the projection's file entries.
//   An unshare removes every such permission from that exact snapshot once its publication has ended and no live
//   publication counts the snapshot's verification: a snapshot belongs to one verification of one version, and a
//   version has at most one live publication, so the only legitimate readers of a snapshot are that publication's,
//   and removing every public permission cannot take away access a current publication needs. Snapshots live in a
//   protected location no project writer can share from (P8, a deployment requirement), so a public permission found on
//   one is either a share of a publication or must go.
// - No provider guarantee is assumed (decided 2026-12-18). Drive permission calls are not treated as idempotent: the
//   adapter looks before it creates (an existing public reader permission is reported as the share), records the
//   permission found or made as its reference, and an unshare that finds none succeeds as already withdrawn. A lost
//   answer is an unknown outcome, resolved by observation first (008F.2). Duplicates and partial changes are blocked
//   for a steward. A share and an unshare of one snapshot are never in flight together (coord-effects.js FREE), so an
//   unshare always runs after a late share has landed or been observed absent; a share that lands after its
//   publication ended is recorded as it happened and its unshare follows.
// - shareOrder: for the caller's own current open attempt within its lease, the snapshot to act on, the publication,
//   and whether the effect applies now: for a share, also whether the kind's domain still allows it
//   (coord-eligibility.js domainEligible: its publication setting, agreement texts and required consents, configuration
//   the claim and the database cannot see). A share that no longer applies is not executed (report it failed,
//   'inapplicable'); an unshare runs whenever it is held, removal being the safe direction. It decides nothing and
//   narrows the race; the provider call can still land after the publication changes, which the exclusion and the
//   corrective unshare cover.
// - Standing (decided 2026-12-18): a share of a live publication whose sealed consenter is restricted, suspended or
//   revoked waits at its claim (coord-effects.js WAITS), and since 009B so does one whose integrity is in doubt.
// - Current eligibility before the call (009B: integrity at the final review, 2026-12-18; standing by the final
//   authorization, 2026-12-19, superseding 008F.4's in-lease rule for calls not yet started): a claim or a running
//   lease never overrides current eligibility. A share that still applies but whose publication is not currently
//   eligible by that same wait (coord-effects.js ELIGIBLE: standing and integrity) is refused here
//   (publication_ineligible) however early it was claimed, so no call starts; the executor sends no report, and the
//   attempt is resolved as any attempt without a call is: an observation once its lease has ended (absent: pending
//   after the backoff, its claim then waiting while the ineligibility stands). Temporary ineligibility ends nothing:
//   restored while the publication is live, the share runs under its own authorization; a revocation waits for a
//   steward's corrective 'ineligible' ending (coord-publications.js), which cancels it. An ending or the domain
//   outranks the wait (not applicable: 'inapplicable', terminal). A call already under way when eligibility is lost
//   may still land; it is recorded as it happened, serving leaves the publication out, and the corrective ending
//   writes its unshare. This read narrows the race and cannot remove it.
import { SCHEMA_EXACT } from './coord.js';
import { answered } from './coord-op.js';
import { exactly } from './coord-fields.js';
import { isId } from './coord-ids.js';
import { APPLICABLE, ELIGIBLE } from './coord-effects.js';
import { domainFor } from './coord-domains.js';
import { domainEligible } from './coord-eligibility.js';
import { CommittedViolation, StoreError, stmt, store } from './coord-store.js';
import { executorCheck, executorRefusal, scopedTo } from './executor-auth.js';

const KIND = /^[a-z][a-z0-9_]{0,31}$/;
const refusal = (error) => answered({ ok: false, outcome: 'refused', error });

// The caller's own current open attempt of a share or unshare in its scope, within its lease. domains: a registry
// (coord-domains.js). cred: from executorCredential(). input: {kind, effect_id, attempt_id}, exactly. Refusals:
// bad_request, kind_unsupported (before the store), coord_schema_mismatch, the executor credential's, attempt_not_held,
// publication_ineligible (a share that applies, its publication not currently eligible by standing or integrity: no
// call, no report). External on success: {ok, kind, effect_id, attempt_id, type, expires_at, snapshot, publication_id,
// verification_id, applicable}: for a share, applicable only if its domain allows it now. One batch of two reads; it
// must read the primary database (COORD §15, P1).
export async function shareOrder(binding, domains, cred, input) {
  if (!exactly(input, ['kind', 'effect_id', 'attempt_id']) || typeof input.kind !== 'string' || !KIND.test(input.kind)
    || !isId('f', input.effect_id) || !isId('a', input.attempt_id)) return refusal('bad_request');
  const domain = domainFor(domains, input.kind);
  if (!domain) return refusal('kind_unsupported');
  const check = executorCheck(cred, { scope: 'kind', kind: input.kind });
  const values = check.bind({ effect_id: input.effect_id, attempt_id: input.attempt_id,
    agreements: JSON.stringify(domain.agreements) });
  const pick = (sql) => Object.fromEntries([...new Set([...sql.matchAll(/@(\w+)/g)].map((m) => m[1]))]
    .map((n) => [n, values[n]]));
  const clock = '(SELECT unixepoch() AS now) AS clock';
  const auth = `SELECT ${SCHEMA_EXACT} AS schema_ok, x.tv, x.kind, x.revoked_at IS NOT NULL AS revoked, `
    + `x.expires_at <= clock.now AS expired FROM ${clock} LEFT JOIN coord_executors AS x ON x.id = @actor_xid`;
  const row = `SELECT f.type, f.locator, f.publication_id, f.verification_id, a.expires_at, ${APPLICABLE} `
    + `AND (f.type <> 'snapshot_share' OR ${domainEligible(domain, 'dl')}) AS applicable, `
    + `${ELIGIBLE} AS eligible `
    + `FROM ${clock} JOIN coord_effects AS f ON f.id = @effect_id AND f.kind = @actor_kind `
    + "AND f.type IN ('snapshot_share', 'snapshot_unshare') AND f.state = 'claimed' AND f.attempt = @attempt_id "
    + 'JOIN coord_effect_attempts AS a ON a.id = f.attempt AND a.executor = @actor_xid AND a.outcome IS NULL '
    + 'AND a.expires_at > clock.now JOIN coord_publications AS dl ON dl.id = f.publication_id '
    + `WHERE ${check.sql} AND ${scopedTo('f')}`;
  let out;
  try {
    out = (await store(binding).batch([stmt(auth, pick(auth)), stmt(row, pick(row))])).map((r) => r.rows);
  } catch (e) {
    if (e instanceof StoreError || e instanceof CommittedViolation) return answered({ ok: false, outcome: 'unavailable' });
    throw e;
  }
  const [[me], found] = out;
  if (me?.schema_ok !== 1) {
    return me?.schema_ok === 0 ? refusal('coord_schema_mismatch') : answered({ ok: false, outcome: 'unavailable' });
  }
  const why = executorRefusal(me.tv === null ? undefined : { tv: me.tv, kind: me.kind, revoked: me.revoked === 1,
    expired: me.expired === 1 }, check.values.actor_xtv, input.kind);
  if (why) return refusal(why[0]);
  if (found.length !== 1) return refusal('attempt_not_held');
  const [r] = found;
  if (r.type === 'snapshot_share' && r.applicable === 1 && r.eligible !== 1) return refusal('publication_ineligible');
  return answered({ ok: true, outcome: 'read' }, { kind: input.kind, effect_id: input.effect_id,
    attempt_id: input.attempt_id, type: r.type, expires_at: r.expires_at, snapshot: r.locator,
    publication_id: r.publication_id, verification_id: r.verification_id, applicable: r.applicable === 1 });
}
