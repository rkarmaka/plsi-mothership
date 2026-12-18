// LABELLED SYNTHETIC SUPPORT for the 008F.3 tests (artifact source scopes, snapshot verification, evidence binding) and
// for the earlier tests whose artifact-bearing versions now need verification. Every operation is the real library; only
// an executor's evidence is synthetic here: verifyAll reports what an honest adapter attests when every step matched
// (fake-drive.js models the procedure itself, against a synthetic Drive). Ids, folders, files and digests are
// synthetic. Evidence: node:sqlite and Node's WebCrypto, one call at a time.
import { A, DOMAINS, K, applied, cred, doc, get, nonce, rows, sha, verifiedNow } from './coord-synthetic.js';
import { claimX, effectOf, executor, xcred } from './coord-execution-synthetic.js';
import { assignSource, endSource } from '../public/_worker.js/coord-sources.js';
import { requestVerification } from '../public/_worker.js/coord-artifacts.js';
import { invalidateVerification, reportSnapshot, snapshotOrder } from '../public/_worker.js/coord-snapshots.js';

// Synthetic Drive ids: 33 hex characters, inside the one locator class.
export const fileOf = (s) => `drive:file/${sha(`synthetic drive file ${s}`).slice(0, 33)}`;
export const folderOf = (s) => `drive:folder/${sha(`synthetic drive folder ${s}`).slice(0, 28)}`;
// A declared reference n, its digest and size those of the synthetic bytes `bytesOf(n)`.
export const bytesOf = (n) => Buffer.from(`synthetic artifact ${n} `.repeat(3 + (n % 5)));
export const ref = (n, over = {}) => ({ name: `a${n}.csv`, locator: fileOf(`a${n}`), bytes_sha256: sha(bytesOf(n)),
  bytes: bytesOf(n).length, media_type: 'text/csv', ...over });
export const withRefs = (n, { title = `finding with ${n}`, over = {} } = {}) => doc({ title,
  ...(n ? { artifacts: Array.from({ length: n }, (_, i) => ref(i + 1, over)) } : {}) });

// The 008F.3 operations, each with a fresh nonce unless `n` names one, in syn_owned unless a kind is named.
export const assignS = async (d1, by, p, folder, grant, { kind = K.owned, binding = d1, n = nonce(), tv = 1,
  ...over } = {}) => assignSource(binding, await cred(by, tv), { kind, project_id: p, folder, grant_id: grant, nonce: n,
  ...over });
export const endS = async (d1, by, p, source, grant, { kind = K.owned, binding = d1, n = nonce(), tv = 1,
  ...over } = {}) => endSource(binding, await cred(by, tv), { kind, project_id: p, source_id: source, grant_id: grant,
  nonce: n, ...over });
export const verifyR = async (d1, by, p, v, { grant = null, kind = K.owned, binding = d1, n = nonce(), tv = 1,
  domains = DOMAINS, ...over } = {}) => requestVerification(binding, domains, await cred(by, tv), { kind, project_id: p,
  version_id: v, grant_id: grant, nonce: n, ...over });
export const orderX = async (d1, xid, f, a, { kind = K.owned, binding = d1, tv = 1, ...over } = {}) => snapshotOrder(
  binding, await xcred(xid, tv), { kind, effect_id: f, attempt_id: a, ...over });
export const snapX = async (d1, xid, f, a, evidence, { kind = K.owned, binding = d1, n = nonce(), tv = 1,
  ...over } = {}) => reportSnapshot(binding, await xcred(xid, tv), { kind, effect_id: f, attempt_id: a, ...evidence,
  nonce: n, ...over });
export const invalidateX = async (d1, xid, h, reason, { kind = K.owned, binding = d1, n = nonce(), tv = 1,
  ...over } = {}) => invalidateVerification(binding, await xcred(xid, tv), { kind, verification_id: h, reason,
  nonce: n, ...over });

// The project's live source, or undefined.
export const liveSource = (d1, p) => get(d1, 'SELECT id FROM coord_artifact_sources WHERE project_id = ?1 '
  + 'AND ended_at IS NULL', p)?.id;
// LABELLED: project p given a live source by the kind's first steward A (syn_owned unless named); its id.
export async function sourced(d1, p, { kind = K.owned, by = A, grant, folder = folderOf(p) } = {}) {
  return (await applied(assignS(d1, by, p, folder, grant ?? d1.grants[Object.keys(K).find((k) => K[k] === kind)],
    { kind }))).source_id;
}
// The evidence an honest executor attests for snapshot effect f once every step matched: the source named, its own
// digest and size of the bytes it read (the declaration's), and a separate snapshot read back with the same.
export const evidenceFor = (d1, f, source, { snapshot = fileOf(`snapshot of ${f}`), revision = 'snap-r1' } = {}) => {
  const e = effectOf(d1, f);
  return { source_id: source, source_revision: 'src-r7', observed_sha256: e.expected_sha256,
    observed_bytes: e.expected_bytes, snapshot_ref: snapshot, snapshot_revision: revision,
    snapshot_sha256: e.expected_sha256, snapshot_bytes: e.expected_bytes };
};
// The snapshot effects of v, in a state (pending unless named), by id.
export const snapshotsOf = (d1, v, state = 'pending') => rows(d1, "SELECT id, attempts FROM coord_effects "
  + "WHERE type = 'artifact_snapshot' AND version_id = ?1 AND state = ?2 ORDER BY id", v, state);
// LABELLED: every pending snapshot effect of v claimed and verified by executor xid with honest synthetic evidence,
// against its project's live source. Returns v's current verification ids, ascending.
export async function verifyAll(d1, v, xid, { kind = K.owned } = {}) {
  for (const e of snapshotsOf(d1, v)) {
    const claim = await applied(claimX(d1, xid, e.id, e.attempts, { kind }));
    const source = get(d1, 'SELECT s.id FROM coord_artifact_sources AS s JOIN coord_effects AS f '
      + 'ON f.project_id = s.project_id WHERE f.id = ?1 AND s.ended_at IS NULL', e.id).id;
    await applied(snapX(d1, xid, e.id, claim.attempt.attempt_id, evidenceFor(d1, e.id, source), { kind }));
  }
  return verifiedNow(d1, v);
}
// LABELLED: an executor of the kind holding artifact_snapshot only, created by the kind's first steward; its id.
export const snapshotter = async (d1, { kind = K.owned, by = A, name = `snap-${nonce().slice(0, 6)}` } = {}) =>
  (await executor(d1, { kind, by, name, types: ['artifact_snapshot'] })).xid;
