// LABELLED SYNTHETIC DRIVE PERMISSIONS for the 008F.4 tests only (coord-shares.test.js). No real Drive, network,
// service account or credential: an in-memory model of the permissions of protected snapshot files, and the executor-
// side adapter that runs one snapshot_share or snapshot_unshare effect against it.
//
// What the model ASSUMES of Drive, each to be verified on Drive before production (P8): a file's permissions can be
// listed with their ids, type and role; creating a permission returns a new id and is NOT idempotent (two creations
// make two permissions); deleting one by id removes exactly it; a lost answer may follow an applied call; only the
// executors' service account can change a snapshot's permissions (the snapshot location is protected: a project writer
// cannot share from it). Faults: list_error (transient), create_error (refused, nothing made), create_lost (made, the
// answer lost), create_twice (two made), delete_error (refused), delete_lost (deleted, the answer lost), late (the
// next creation lands only when land() is called: an operation in flight after its client gave up).
const PUBLIC = (p) => p.type === 'anyone';
const fileId = (ref) => ref.slice('drive:file/'.length);

export class FakeShares {
  constructor() { Object.assign(this, { files: new Map(), next: 1, faults: [], log: [], pending: [] }); }
  fault(name) { this.faults.push(name); return this; }
  take(name) {
    const i = this.faults.indexOf(name);
    if (i < 0) return false;
    this.faults.splice(i, 1);
    return true;
  }
  // A protected snapshot file, out of band (the snapshot adapter made it), with no permission.
  file(ref) { this.files.set(fileId(ref), []); return this; }
  vanish(ref) { this.files.delete(fileId(ref)); }
  // Out of band: someone with manager rights adds a permission.
  add(ref, perm) { this.files.get(fileId(ref)).push({ id: `perm${String(this.next++).padStart(4, '0')}`, ...perm }); }
  perms(ref) { return [...(this.files.get(fileId(ref)) ?? [])]; }
  exposed(ref) { return this.perms(ref).filter(PUBLIC).length; }

  list(ref) {
    this.log.push(['list', ref]);
    if (this.take('list_error')) throw new Error('transient');
    const p = this.files.get(fileId(ref));
    return p ? p.map((x) => ({ ...x })) : null;
  }
  create(ref, perm) {
    this.log.push(['create', ref]);
    if (this.take('create_error')) throw new Error('refused');
    const make = () => {
      const made = { id: `perm${String(this.next++).padStart(4, '0')}`, ...perm };
      this.files.get(fileId(ref)).push(made);
      return made.id;
    };
    if (this.take('late')) {
      this.pending.push(() => make());
      throw new Error('timeout');
    }
    const id = make();
    if (this.take('create_twice')) make();
    if (this.take('create_lost')) throw new Error('timeout');
    return id;
  }
  remove(ref, id) {
    this.log.push(['delete', ref, id]);
    if (this.take('delete_error')) throw new Error('refused');
    const p = this.files.get(fileId(ref));
    const i = p.findIndex((x) => x.id === id);
    if (i >= 0) p.splice(i, 1);
    if (this.take('delete_lost')) throw new Error('timeout');
  }
  // An operation still in flight lands now.
  land() { for (const f of this.pending.splice(0)) f(); }
  calls(op) { return this.log.filter(([o]) => o === op).length; }
}

// The executor-side adapter. order: what shareOrder answered for the caller's attempt. Each run says what to report:
// {outcome: 'succeeded', ref}, {outcome: 'failed', failure} or {outcome: 'unknown'}. Never assumed idempotent: a share
// looks before it creates (an existing public reader is the share already made); an unshare lists and removes every
// public permission of the exact snapshot, then lists again. observe(order) says what an unknown or lapsed attempt, or
// a done effect, finds: for a share, present (one public reader), absent, duplicate or conflict (mismatch: public but
// not reader); for an unshare, present when nothing public remains (the withdrawal is in place), else absent (still
// exposed; for a done unshare, drift).
export function shareAdapter(shares) {
  const publicOf = (ref) => { const p = shares.list(ref); return p && p.filter(PUBLIC); };
  return Object.freeze({
    share(order) {
      if (!order.applicable) return { outcome: 'failed', failure: 'inapplicable' };
      let found;
      try { found = publicOf(order.snapshot); } catch { return { outcome: 'failed', failure: 'provider_unavailable' }; }
      if (found === null) return { outcome: 'failed', failure: 'target_missing' };
      if (found.length > 1 || (found.length === 1 && found[0].role !== 'reader')) return { outcome: 'unknown' };
      if (found.length === 1) return { outcome: 'succeeded', ref: found[0].id };
      try { return { outcome: 'succeeded', ref: shares.create(order.snapshot, { type: 'anyone', role: 'reader' }) }; } catch {
        return { outcome: 'unknown' };
      }
    },
    unshare(order) {
      let found;
      try { found = publicOf(order.snapshot); } catch { return { outcome: 'failed', failure: 'provider_unavailable' }; }
      if (found === null) return { outcome: 'succeeded', ref: null }; // no file, no access
      try { for (const p of found) shares.remove(order.snapshot, p.id); } catch { return { outcome: 'unknown' }; }
      let left;
      try { left = publicOf(order.snapshot); } catch { return { outcome: 'unknown' }; }
      return left && left.length ? { outcome: 'unknown' } : { outcome: 'succeeded', ref: null };
    },
    observe(order) {
      const found = publicOf(order.snapshot) ?? [];
      if (order.type === 'snapshot_unshare') return found.length ? { result: 'absent' } : { result: 'present' };
      if (!found.length) return { result: 'absent' };
      if (found.length > 1) return { result: 'duplicate', ref: found[0].id };
      return found[0].role === 'reader' ? { result: 'present', ref: found[0].id }
        : { result: 'conflict', detail: 'mismatch', ref: found[0].id };
    },
  });
}
