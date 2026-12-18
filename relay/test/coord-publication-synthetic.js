// LABELLED SYNTHETIC SUPPORT for the 008F.4 tests (publication, consent exceptions, shares, projection generations).
// Every operation is the real library; only an executor's provider work is synthetic (fake-shares.js, fake-kv.js), and
// verifications use the 008F.3 helper's honest attested evidence (coord-artifact-synthetic.js verifyAll). Kinds syn_pub
// (listing with files) and syn_list (listing only) are coord-synthetic.js's PUB and LIST. Evidence: node:sqlite and
// Node's WebCrypto, one call at a time; competing requests are interleaved sequentially, never concurrent.
import assert from 'node:assert/strict';
import { A, B, D, DOMAINS, K, PUB, applied, appoint, consentC, cred, decideD, doc, get, initialize, liveConsents, member,
  modRev, nonce, project, reviewR, rows, subjectS, versionS, world } from './coord-synthetic.js';
import { claimX, executor, observeX, reportX, xcred } from './coord-execution-synthetic.js';
import { ref, snapshotsOf, sourced, verifyAll } from './coord-artifact-synthetic.js';
import { requestPublication, withdrawPublication } from '../public/_worker.js/coord-publications.js';
import { observeProjection, refreshProjection, reportProjection } from '../public/_worker.js/coord-generations.js';
import { readPointer, servedProjection, writeProjection } from '../public/_worker.js/coord-projection.js';
import { shareOrder } from '../public/_worker.js/coord-shares.js';
import { domainEligible, goodStanding } from '../public/_worker.js/coord-eligibility.js';
import { FakeKV } from './fake-kv.js';
import { FakeShares, shareAdapter } from './fake-shares.js';
import { doubtVerification, recheckVerification } from '../public/_worker.js/coord-rechecks.js';

export const PUB_TEXT = 'syn_pub/2';
// The world of coord-synthetic.js with syn_pub and syn_list registered and initialized (A their first steward), D a
// reviewer of both, and three executors of syn_pub: V snapshots, W shares and unshares, P syncs; Q syncs syn_list.
export async function pubWorld() {
  const d1 = await world();
  d1.raw.exec("INSERT INTO coord_kinds (kind) VALUES ('syn_pub'), ('syn_list')");
  d1.grants.pub = await initialize(d1, K.pub, A);
  d1.grants.list = await initialize(d1, K.list, A);
  d1.reviewer = { pub: await appoint(d1, A, D, 'reviewer', K.pub), list: await appoint(d1, A, D, 'reviewer', K.list) };
  d1.x = {
    V: (await executor(d1, { kind: K.pub, name: 'pub-snap', types: ['artifact_snapshot'] })).xid,
    W: (await executor(d1, { kind: K.pub, name: 'pub-share', types: ['snapshot_share', 'snapshot_unshare'] })).xid,
    P: (await executor(d1, { kind: K.pub, name: 'pub-sync', types: ['projection_sync'] })).xid,
    Q: (await executor(d1, { kind: K.list, name: 'list-sync', types: ['projection_sync'] })).xid,
  };
  d1.control.calls = 0;
  return d1;
}

// A version's content with the listing fields and n artifact references (salted so each scene's files are its own).
export const content = (n, { title = 'a finding', summary = 'what was found', salt = nonce().slice(0, 6) } = {}) => doc({
  title, summary, ...(n ? { artifacts: Array.from({ length: n }, (_, i) => ref(i + 1, {
    locator: `drive:file/${salt}${'0'.repeat(20)}${i + 1}`.slice(0, 11 + 33) })) } : {}) });

// LABELLED SCENE: a project of `owner` in the kind (each contributor made a live member of a new project), a subject with
// one version (n artifacts, verified by V; the project given a source first), D's review, the consent of the owner and
// of each contributor, and A's acceptance. Returns {p, o, v, k, consents, verifications}.
export async function accepted(d1, { kind = K.pub, n = 0, owner = B, contributors = [], text = PUB_TEXT, p = null,
  o = null, parent = null } = {}) {
  const key = kind === K.pub ? 'pub' : 'list';
  const proj = p ?? await project(d1, owner, kind);
  if (n && !p) await sourced(d1, proj, { kind, grant: d1.grants[key] });
  if (!p) for (const r of contributors) await member(d1, owner, proj, r, kind);
  const out = parent
    ? await applied(versionS(d1, owner, proj, o, parent, content(n), { kind, contributors }))
    : await applied(subjectS(d1, owner, proj, content(n), { kind, contributors }));
  const v = out.version_id;
  if (n) await verifyAll(d1, v, d1.x.V, { kind });
  await applied(reviewR(d1, D, proj, v, d1.reviewer[key], { kind }));
  for (const r of [owner, ...contributors]) {
    await applied(consentC(d1, r, proj, v, { kind, agreement: kind === K.pub ? text : 'syn_list/1' }));
  }
  const k = (await applied(decideD(d1, A, proj, v, d1.grants[key], { kind }))).decision_id;
  return { p: proj, o: o ?? out.subject_id, v, k, consents: liveConsents(d1, v), verifications: boundOf(d1, k) };
}

// The verifications an acceptance bound, ascending.
export const boundOf = (d1, k) => rows(d1, 'SELECT da.verification_id AS id FROM coord_decision_artifacts AS da '
  + 'JOIN coord_decisions AS d ON d.decide_event = da.decide_event WHERE d.id = ?1 ORDER BY da.verification_id', k)
  .map((r) => r.id);
// The subject's live publication, or null.
export const liveOf = (d1, o) => get(d1, 'SELECT id FROM coord_publications WHERE subject_id = ?1 AND ended_at IS NULL',
  o)?.id ?? null;
export const publicationOf = (d1, l) => get(d1, 'SELECT * FROM coord_publications WHERE id = ?1', l);
export const generationOf = (d1, kind = K.pub) => get(d1, 'SELECT coalesce(max(generation), 0) AS g '
  + 'FROM coord_projection_generations WHERE kind = ?1', kind).g;

// The request as an authorized read would build it: the version's moderation revision, its live consents, the
// acceptance's verifications and the subject's live publication; `over` replaces any field.
export async function publishP(d1, s, { by = A, kind = K.pub, grant, binding = d1, n = nonce(), tv = 1,
  domains = DOMAINS, ...over } = {}) {
  return requestPublication(binding, domains, await cred(by, tv), { kind, project_id: s.p, version_id: s.v,
    decision_id: s.k, grant_id: grant ?? d1.grants[kind === K.pub ? 'pub' : 'list'], rev: modRev(d1, s.v),
    consents: liveConsents(d1, s.v), artifacts: boundOf(d1, s.k), supersedes: liveOf(d1, s.o), nonce: n, ...over });
}
export const withdrawP = async (d1, l, { by = A, kind = K.pub, grant, reason = 'withdrawn', binding = d1, n = nonce(),
  tv = 1, ...over } = {}) => withdrawPublication(binding, DOMAINS, await cred(by, tv), { kind, publication_id: l,
  grant_id: grant ?? d1.grants[kind === K.pub ? 'pub' : 'list'], reason, nonce: n, ...over });
export const refreshP = async (d1, { by = A, kind = K.pub, binding = d1, n = nonce(), tv = 1, ...over } = {}) =>
  refreshProjection(binding, DOMAINS, await cred(by, tv), { kind, generation: generationOf(d1, kind), nonce: n, ...over });
// A verification's finding count, as an authorized read gives it (the `rev` a finding names).
export const findingsOf = (d1, h) => get(d1, 'SELECT count(*) AS n FROM coord_artifact_rechecks WHERE verification_id = ?1',
  h).n;
export const recheckX = async (d1, xid, h, { kind = K.pub, binding = d1, n = nonce(), tv = 1, ...over } = {}) => {
  const v = get(d1, 'SELECT * FROM coord_artifact_verifications WHERE id = ?1', h);
  return recheckVerification(binding, await xcred(xid, tv), { kind, verification_id: h, rev: findingsOf(d1, h),
    snapshot_ref: v.snapshot_ref, snapshot_revision: v.snapshot_revision, snapshot_sha256: v.expected_sha256,
    snapshot_bytes: v.expected_bytes, nonce: n, ...over });
};
export const doubtX = async (d1, xid, h, { kind = K.pub, binding = d1, n = nonce(), tv = 1, reason = 'content_unreadable',
  ...over } = {}) => doubtVerification(binding, await xcred(xid, tv), { kind, verification_id: h, rev: findingsOf(d1, h),
  reason, nonce: n, ...over });

// Effects of a type created by an event, or of a publication.
export const effectsOf = (d1, where, ...v) => rows(d1, `SELECT * FROM coord_effects WHERE ${where} ORDER BY id`, ...v);
export const syncOf = (d1, generation, kind = K.pub) => get(d1, "SELECT * FROM coord_effects WHERE type = 'projection_sync' "
  + 'AND kind = ?1 AND generation = ?2', kind, generation);

// LABELLED SYNTHETIC EXECUTOR of a share or unshare: claim, the pre-call read, the adapter, the report. Returns what
// the adapter said and the claim's answer.
export async function runShare(d1, ad, f, { xid = d1.x.W, kind = K.pub, domains = DOMAINS } = {}) {
  const e = get(d1, 'SELECT attempts FROM coord_effects WHERE id = ?1', f);
  const claim = await claimX(d1, xid, f, e.attempts, { kind });
  if (!claim.internal.ok || claim.external.state !== 'claimed') return { claim: claim.external };
  const a = claim.external.attempt.attempt_id;
  const order = await shareOrder(d1, domains, await xcred(xid), { kind, effect_id: f, attempt_id: a });
  assert.equal(order.internal.ok, true, JSON.stringify(order.external));
  const type = get(d1, 'SELECT type FROM coord_effects WHERE id = ?1', f).type;
  const did = type === 'snapshot_share' ? ad.share(order.external) : ad.unshare(order.external);
  const report = await reportX(d1, xid, f, a, did.outcome, { kind, failure: did.failure ?? null,
    ref: did.outcome === 'succeeded' ? did.ref ?? null : null });
  return { claim: claim.external, order: order.external, did, report: report.external, attempt: a };
}
// LABELLED: an observation of a share or unshare in state `state` through the adapter.
export async function observeShare(d1, ad, f, state, { xid = d1.x.W, kind = K.pub } = {}) {
  const e = get(d1, 'SELECT * FROM coord_effects WHERE id = ?1', f);
  const found = ad.observe({ type: e.type, snapshot: e.locator });
  return observeX(d1, xid, f, e.attempt, state, found.result, { kind, ref: found.ref ?? null, detail: found.detail ?? null });
}
// LABELLED SYNTHETIC EXECUTOR of a sync: claim, the relay-side write, the report. Returns each step's answer.
export async function runSync(d1, kv, f, { xid = d1.x.P, kind = K.pub, domains = DOMAINS, report = true } = {}) {
  const e = get(d1, 'SELECT attempts FROM coord_effects WHERE id = ?1', f);
  const claim = await claimX(d1, xid, f, e.attempts, { kind });
  if (!claim.internal.ok || claim.external.state !== 'claimed') return { claim: claim.external };
  const a = claim.external.attempt.attempt_id;
  const wrote = await writeProjection(d1, kv, domains, await xcred(xid), { kind, effect_id: f, attempt_id: a });
  if (!report) return { claim: claim.external, attempt: a, wrote: wrote.external };
  const out = wrote.internal.ok
    ? await reportProjection(d1, await xcred(xid), { kind, effect_id: f, attempt_id: a, generation: wrote.external.generation,
      document: wrote.external.document, nonce: nonce() })
    : await reportX(d1, xid, f, a, wrote.external.error === 'readback_failed' ? 'unknown' : 'failed', { kind,
      failure: wrote.external.error === 'readback_failed' ? null : 'provider_unavailable' });
  return { claim: claim.external, attempt: a, wrote: wrote.external, report: out.external };
}
export const reportSync = async (d1, f, a, generation, document, { xid = d1.x.P, kind = K.pub, n = nonce(),
  binding = d1 } = {}) => reportProjection(binding, await xcred(xid), { kind, effect_id: f, attempt_id: a, generation,
  document, nonce: n });
export const observeSync = async (d1, f, state, generation, document, { xid = d1.x.P, kind = K.pub, n = nonce() } = {}) =>
  observeProjection(d1, await xcred(xid), { kind, effect_id: f, attempt_id: get(d1, 'SELECT attempt FROM coord_effects '
    + 'WHERE id = ?1', f).attempt, state, generation, document, nonce: n });
export const served = (d1, kv, kind = K.pub, domains = DOMAINS) => servedProjection(d1, kv, domains, kind);
export const pointer = (kv, kind = K.pub) => readPointer(kv, kind);
export { snapshotsOf };

// A publication's current eligibility now, as the projection reads it under `domain` (coord-eligibility.js): its sealed
// consenters in good standing and the domain allowing it. The live record is read separately (publicationOf).
export const eligibleNow = (d1, l, domain = PUB) => get(d1, `SELECT (${goodStanding('l')} AND ${domainEligible(domain, 'l')}) `
  .replaceAll('@agreements', '?2') + 'AS e FROM coord_publications AS l WHERE l.id = ?1', l,
JSON.stringify(domain.agreements)).e === 1;

// LABELLED SCENE: an accepted syn_pub version (owner B, n artifacts, each contributor's consent too) published; its
// first share run (that snapshot public), the others pending; the latest generation's sync run (the projection served).
export async function sharedScene(d1, { n = 2, owner = B, contributors = [], kv = new FakeKV() } = {}) {
  const s = await accepted(d1, { n, owner, contributors });
  const l = (await applied(publishP(d1, s))).publication_id;
  const fx = effectsOf(d1, "type = 'snapshot_share' AND publication_id = ?1", l);
  const shares = new FakeShares();
  for (const f of fx) shares.file(f.locator);
  const ad = shareAdapter(shares);
  await runShare(d1, ad, fx[0].id);
  await runSync(d1, kv, syncOf(d1, generationOf(d1)).id);
  return { s, l, fx, shares, ad, kv };
}
