// LABELLED SYNTHETIC DRIVE for the 008F.3 tests only (coord-snapshots.test.js). No real Drive, network, service account
// or credential: an in-memory model of the parts of Drive the snapshot procedure relies on, with scripted changes and
// faults, and the executor-side adapter that runs one artifact_snapshot effect against it.
//
// What the model ASSUMES of Drive, each to be verified on Drive before production (P8): a file has one parent folder,
// a size, a kind (binary, native document, shortcut) and a head revision that changes whenever its bytes change; one
// download reads the bytes of one head revision whole; a snapshot written into the dedicated protected location gets
// an id, a head revision and a provider-computed SHA-256 and size, which a read-back returns; protection (only the
// executors' service account writes there; the revision pinned; a read-only restriction) holds until someone with
// manager rights removes it. Drive is not immutable: the model lets a manager change, remove, re-revise or unprotect a
// snapshot, and the adapter must find each. Only the adapter's own steps are modelled; the kernel sees none of them, so
// everything the adapter reports is its attestation (contracts/COORD.md §4.12).
// Source access (008F.3 final review). A writer may move a source file between the adapter's metadata check and its
// read (move_before_download). With `readable` given, the model's service account reads only files whose current parent
// is one of those folders (least privilege, enforced by the provider): a read outside them is denied before any byte
// is returned. Without it, the account reads any file, as a broadly shared account would: only the adapter's checks
// stand between it and a file outside the scope, and they narrow the race without closing it.
// Integrity checks of a snapshot (008F.3 final review). A read-back fails transiently (readback_error, a timeout, an
// outage or a rate limit: retry later, record nothing) or definitively (denied: the account can no longer read the
// snapshot; digestless: the provider no longer reports a digest for it). Only a definitive answer establishes
// integrity_unverifiable.
import { createHash } from 'node:crypto';

const sha = (b) => createHash('sha256').update(b).digest('hex');
const id20 = (prefix, n) => `${prefix}${String(n).padStart(24, '0')}`; // inside the one locator class

export class FakeDrive {
  constructor({ readable = null } = {}) {
    Object.assign(this, { files: new Map(), snapshots: new Map(), log: [], faults: [], next: 1,
      readable: readable ? new Set(readable) : null, elsewhere: 'elsewhereFolder0000000000' });
  }
  // A read the provider refuses under least privilege: the file's current parent is not a folder the account may read.
  outside(f) { return this.readable !== null && !this.readable.has(f.parent); }

  // A source file, out of band (a project writer): its id, parent folder, bytes and kind.
  file(id, { parent, bytes, kind = 'binary' }) {
    this.files.set(id, { id, parent, bytes: Buffer.from(bytes), kind, revision: `rev-${this.next++}` });
    return this;
  }
  // A writer changes the source: new bytes, a new head revision.
  change(id, bytes) {
    const f = this.files.get(id);
    Object.assign(f, { bytes: Buffer.from(bytes), revision: `rev-${this.next++}` });
  }
  // A writer moves the source to another folder (its bytes and revision unchanged).
  move(id, parent) { this.files.get(id).parent = parent; }
  // Script the next fault of an operation: meta_error, change_before_download, move_before_download (to `elsewhere`),
  // move_out_and_back (to `elsewhere` for the read only), upload_reject, upload_lost (applied, answer lost), upload_timeout (not applied, no answer), upload_twice (two
  // copies), upload_unprotected (stored without its protection), readback_wrong, readback_error (transient).
  fault(name) { this.faults.push(name); return this; }
  take(name) {
    const i = this.faults.indexOf(name);
    if (i < 0) return false;
    this.faults.splice(i, 1);
    return true;
  }

  // Metadata only, never bytes: {id, parent, size, revision, kind}, or null when there is no such file; denied (thrown)
  // under least privilege for a file outside the readable folders.
  meta(id) {
    this.log.push(['meta', id]);
    if (this.take('meta_error')) throw new Error('transient');
    const f = this.files.get(id);
    if (f && this.outside(f)) throw Object.assign(new Error('denied'), { denied: true });
    return f ? { id, parent: f.parent, size: f.bytes.length, revision: f.revision, kind: f.kind } : null;
  }
  // One read of the head revision's bytes, whole: a copy, and the revision read. Under least privilege a file outside
  // the readable folders is denied, no byte returned (logged 'download_denied', not counted as a read). The log records
  // the folder each read came from, which the adapter never sees.
  download(id) {
    if (this.take('change_before_download')) this.change(id, Buffer.concat([this.files.get(id).bytes, Buffer.from('!')]));
    const f = this.files.get(id);
    const home = f.parent;
    const back = this.take('move_out_and_back');
    if (back || this.take('move_before_download')) this.move(id, this.elsewhere);
    try {
      if (this.outside(f)) {
        this.log.push(['download_denied', id, f.parent]);
        throw Object.assign(new Error('denied'), { denied: true });
      }
      this.log.push(['download', id, f.parent]);
      return { bytes: Buffer.from(f.bytes), revision: f.revision };
    } finally {
      if (back) this.move(id, home);
    }
  }
  // A new protected snapshot of exactly the bytes given, tagged with the effect id.
  upload(tag, bytes) {
    this.log.push(['upload', tag]);
    if (this.take('upload_reject')) return { ok: false };
    if (this.take('upload_timeout')) throw new Error('timeout');
    const make = () => {
      const s = { id: id20('snap', this.next++), tag, bytes: Buffer.from(bytes), revision: `rev-${this.next++}`,
        protected: !this.take('upload_unprotected') };
      this.snapshots.set(s.id, s);
      return s;
    };
    const s = make();
    if (this.take('upload_twice')) make();
    if (this.take('upload_lost')) throw new Error('timeout');
    return { ok: true, id: s.id };
  }
  list(tag) { this.log.push(['list', tag]); return [...this.snapshots.values()].filter((s) => s.tag === tag); }
  // The provider's own view of a snapshot: its SHA-256 and size as Drive computes them (null when it no longer reports
  // one), its head revision, whether it is protected. null when missing; a thrown error when it cannot be read now
  // (transient: a timeout, an outage, a rate limit) or at all (denied).
  readback(id) {
    this.log.push(['readback', id]);
    if (this.take('readback_error')) throw new Error('transient');
    const s = this.snapshots.get(id);
    if (!s) return null;
    if (s.denied) throw Object.assign(new Error('denied'), { denied: true });
    return { sha256: s.digestless ? null : (this.take('readback_wrong') ? sha('something else') : sha(s.bytes)),
      size: s.bytes.length, revision: s.revision, protected: s.protected };
  }

  // Out of band, as a snapshot-drive manager could: change, remove, re-revise, unprotect or lock out a snapshot.
  alterSnapshot(id, bytes) { Object.assign(this.snapshots.get(id), { bytes: Buffer.from(bytes), revision: `rev-${this.next++}` }); }
  removeSnapshot(id) { this.snapshots.delete(id); }
  reviseSnapshot(id) { this.snapshots.get(id).revision = `rev-${this.next++}`; }
  unprotect(id) { this.snapshots.get(id).protected = false; }
  deny(id) { this.snapshots.get(id).denied = true; }
  stripDigest(id) { this.snapshots.get(id).digestless = true; }
  downloads() { return this.log.filter(([op]) => op === 'download').length; }
}

const fileId = (locator) => locator.slice('drive:file/'.length);
const folderId = (folder) => folder.slice('drive:folder/'.length);

// The executor-side adapter. order: what snapshotOrder answered (the declaration and the authorized source, or none).
// execute(order, {recheck}) runs the procedure once and says what to report: {outcome: 'verified', evidence} for
// reportSnapshot, or {outcome: 'failed', failure} / {outcome: 'unknown'} for reportAttempt. recheck: an async function
// asking the kernel again, immediately before the byte read, whether the order still holds (the attempt still the
// caller's, the source the project's live one); false refuses before any byte is read. defect (LABELLED, for the tests
// of what the kernel can and cannot catch): 'upload_other' uploads other bytes than those hashed; 'trust_upload' skips
// the read-back; 'lie' does both (and attests the hashed digest); 'skip_scope' reads without checking the source.
// The relay cannot authorize a provider read it does not perform: every check here is the executor's, and a check
// before or after a read narrows the window in which the file can move, never closes it (P8: least privilege).
export function snapshotAdapter(drive, { defect = null } = {}) {
  const failed = (failure) => ({ outcome: 'failed', failure });
  const scoped = (m, order) => defect === 'skip_scope' || m.parent === folderId(order.source.folder);
  return Object.freeze({
    async execute(order, { recheck = null } = {}) {
      // 1. Authorization first, from metadata alone: a file outside the project's authorized folder is never read.
      if (!order.source) return failed('source_unauthorized');
      let m;
      try { m = drive.meta(fileId(order.locator)); } catch (e) {
        return failed(e.denied ? 'source_unauthorized' : 'provider_unavailable');
      }
      if (!m) return failed('source_missing');
      if (m.kind !== 'binary') return failed('not_binary');
      if (!scoped(m, order)) return failed('source_unauthorized');
      // 1b. The kernel's authorization again, immediately before the read: a source ended or replaced since the order
      // stops the read here.
      if (recheck && !(await recheck())) return failed('source_unauthorized');
      // 2. One read; the digest and size of exactly those bytes, compared with the immutable declaration. Then the
      // file's metadata again: a parent other than the folder now means the bytes may have come from outside the scope,
      // so they are discarded (never hashed into evidence, never stored). A move out and back between the two checks is
      // not seen.
      let read;
      try { read = drive.download(fileId(order.locator)); } catch (e) {
        return failed(e.denied ? 'source_unauthorized' : 'provider_unavailable');
      }
      let after;
      try { after = drive.meta(fileId(order.locator)); } catch (e) {
        return failed(e.denied ? 'source_unauthorized' : 'provider_unavailable');
      }
      if (!after || !scoped(after, order)) return failed('source_unauthorized');
      const { bytes, revision } = read;
      const digest = sha(bytes);
      if (digest !== order.expected_sha256) return failed('digest_mismatch');
      if (bytes.length !== order.expected_bytes) return failed('size_mismatch');
      // 3. Look before writing: a tagged snapshot of this effect is reused only if it reads back as these bytes.
      const tagged = drive.list(order.effect_id);
      if (tagged.length > 1) return { outcome: 'unknown' };
      let snapshot = tagged[0]?.id;
      if (!snapshot) {
        let up;
        const other = defect === 'upload_other' || defect === 'lie';
        try { up = drive.upload(order.effect_id, other ? Buffer.concat([bytes, Buffer.from('x')]) : bytes); } catch {
          return { outcome: 'unknown' };
        }
        if (!up.ok) return failed('snapshot_write_failed');
        snapshot = up.id;
      }
      // 4. An independent read-back of the stored copy: the provider's digest and size, its revision, its protection.
      let r = { sha256: digest, size: bytes.length, revision: 'unread', protected: true };
      if (defect !== 'trust_upload' && defect !== 'lie') {
        try { r = drive.readback(snapshot); } catch { return { outcome: 'unknown' }; }
        if (!r || r.sha256 !== digest || r.size !== bytes.length || !r.protected) return failed('snapshot_mismatch');
      }
      return { outcome: 'verified', evidence: { source_id: order.source.source_id, source_revision: revision,
        observed_sha256: digest, observed_bytes: bytes.length, snapshot_ref: `drive:file/${snapshot}`,
        snapshot_revision: r.revision, snapshot_sha256: r.sha256, snapshot_bytes: r.size } };
    },
    // An unknown or lapsed attempt, by the effect's tag: none absent (the model's calls land at once), one conflict
    // (partial: written, its evidence never recorded), several duplicate.
    observe(effectId) {
      const tagged = drive.list(effectId);
      if (!tagged.length) return { result: 'absent' };
      return tagged.length > 1 ? { result: 'duplicate', ref: `drive:file/${tagged[0].id}` }
        : { result: 'conflict', detail: 'partial', ref: `drive:file/${tagged[0].id}` };
    },
    // A recorded verification's snapshot, re-read: null when intact or when it cannot be read now (a transient failure:
    // record nothing, check again later), or the invalidation to record. integrity_unverifiable only on a definitive
    // answer: the account denied, or no provider digest any more.
    check(v) {
      let r;
      try { r = drive.readback(fileId(v.snapshot_ref)); } catch (e) { return e.denied ? 'integrity_unverifiable' : null; }
      if (!r) return 'snapshot_missing';
      if (r.sha256 === null) return 'integrity_unverifiable';
      if (r.sha256 !== v.snapshot_sha256 || r.size !== v.snapshot_bytes) return 'snapshot_changed';
      if (r.revision !== v.snapshot_revision) return 'revision_moved';
      if (!r.protected) return 'protection_lost';
      return null;
    },
  });
}
