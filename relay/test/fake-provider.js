// LABELLED SYNTHETIC PROVIDER ADAPTERS for the 008F.2 tests only (coord-reconcile.test.js). No real provider, Drive, KV
// or network call: a provider here is an in-memory store on the test's service clock (d1.control.now), with scripted
// faults, and an adapter is the executor-side code that turns one effect into provider calls and findings.
//
// Internal execution authority and provider guarantees are different things. The kernel (coord-execution.js) gives an
// effect a stable internal identity (its id), at most one open attempt, a lease that ends execution authority in the
// database, and observe-first resolution. It cannot stop a call already sent, and it never sees the provider. Whether
// repeating an effect is safe is a property of a provider and its adapter, to be verified for each real provider on the
// platform before production (P8). The two models show the two shapes an adapter can take, and what each assumes:
// - keyed: durable idempotency. Every create carries the effect id as the provider's idempotency key; the provider
//   records the key when it accepts the call and answers every repeat with the same object, for good. A repeat is safe
//   whatever happened before, so an observation of absence needs no waiting: a retry converges on one object.
//   ASSUMED of the provider: keys are durable, checked atomically, and bound to the request's content.
// - tagged: no idempotency. Every create makes a new object, tagged with the effect id, and a listing by tag shows an
//   object only `lag` seconds after it lands. The adapter looks by tag before it creates (reuse, never a second), and
//   observes by tag: one object as intended present, none absent, two or more duplicate, one inconsistent with the
//   intent conflict (partial or mismatch). Absence is conclusive only once no earlier call can still land: after the
//   attempt's lease ended (an executor sends nothing for an attempt after its lease: a deployment requirement, the
//   fencing of stale operations), plus the provider's longest in-flight time, plus the lag. Before then the adapter
//   answers uncertain, records nothing, and the effect stays unresolved. ASSUMED of the provider: an accepted call lands
//   within maxInFlight seconds or never, and a listing is complete after lag.
// A done effect is compared with what its attempt recorded: nothing there is absent; a second copy, another object or
// a change is drift (migration 0009 reopens only a projection_sync).
// A provider that breaks its assumption (a call landing later than maxInFlight) can make a second attempt run beside
// the first; the copy is then found, as duplicate while the effect is unresolved or as drift once it is done (reopened,
// then found duplicate and blocked for a steward): a bounded window, detected and never silently accepted. Nothing here
// claims exactly-once execution.

// What an effect intends, as the provider stores it: a fixed text from the effect's identity and parameters only.
export const intent = (e) => `${e.type}|${e.effect_id}|${e.expected_sha256 ?? '-'}`;

export class FakeProvider {
  // clock: () => seconds. mode: 'keyed' or 'tagged'. maxInFlight: the longest an accepted call takes to land (an
  // assumption the adapter relies on); lag: seconds before a landed object is listed.
  constructor(clock, { mode = 'tagged', maxInFlight = 120, lag = 0 } = {}) {
    Object.assign(this, { clock, mode, maxInFlight, lag, objects: new Map(), keys: new Map(), inflight: [], faults: [],
      calls: 0, next: 1 });
  }

  // Script the next create: {reject: code} a definite refusal, nothing applied; {timeout: true} no answer, nothing
  // applied; {lose: true} applied, the answer lost; {delay: s} accepted, lands s seconds later, no answer; {partial:
  // true} applied incompletely (answered as success); {twice: true} applied twice (a provider defect).
  fault(f) { this.faults.push(f); return this; }

  // Land every accepted call whose time has come.
  tick() {
    const now = this.clock();
    for (const op of this.inflight.filter((o) => o.at <= now)) this.land(op);
    this.inflight = this.inflight.filter((o) => o.at > now);
  }

  land({ key, tag, body, partial = false }) {
    const id = `obj${this.next}`;
    this.next += 1;
    this.objects.set(id, { id, tag, body, partial, landed: this.clock() });
    if (key !== undefined) this.keys.set(key, { state: 'done', id });
    return id;
  }

  // One create call: {ok: true, id}, {ok: false, error}, or a thrown timeout (the caller cannot tell what happened).
  create({ key, tag, body }) {
    this.calls += 1;
    this.tick();
    const f = this.faults.shift() ?? {};
    if (f.reject) return { ok: false, error: f.reject };
    if (f.timeout) throw new Error('provider timeout');
    if (this.mode === 'keyed') {
      const known = this.keys.get(key);
      if (known?.state === 'done') return { ok: true, id: known.id };
      if (known) throw new Error('provider timeout'); // still in progress: no answer yet
    }
    if (f.delay) {
      if (this.mode === 'keyed') this.keys.set(key, { state: 'in_progress' });
      this.inflight.push({ at: this.clock() + f.delay, key: this.mode === 'keyed' ? key : undefined, tag, body });
      throw new Error('provider timeout');
    }
    const id = this.land({ key: this.mode === 'keyed' ? key : undefined, tag, body, partial: f.partial === true });
    if (f.twice) this.land({ tag, body });
    if (f.lose) throw new Error('provider timeout');
    return { ok: true, id };
  }

  // Landed objects with the tag, visible after the lag.
  list(tag) {
    this.tick();
    return [...this.objects.values()].filter((o) => o.tag === tag && o.landed + this.lag <= this.clock());
  }

  // Out of band, as a person or another system would: remove an object, change it, or add a stray one.
  remove(id) { this.objects.delete(id); }
  alter(id, body) { this.objects.get(id).body = body; }
  stray(tag, body) { return this.land({ tag, body }); }
}

const ref = (id) => `obj:${id}`;
const idOf = (r) => (typeof r === 'string' && r.startsWith('obj:') ? r.slice(4) : null);

// The executor-side adapter over one provider. execute(effect, attempt) runs the effect once: {outcome: 'succeeded',
// ref}, {outcome: 'failed', failure} (a definite refusal: nothing applied), or {outcome: 'unknown'} (no answer, or
// more than one object found). observe(effect, attempt) says what is there: {result, ref?, detail?} with result
// present, absent, conflict, duplicate or drift, or {uncertain: true} when the adapter cannot yet know.
export function adapter(p) {
  const found = (e, attempt) => {
    const objs = p.list(e.effect_id);
    if (e.state === 'done') {
      // A done effect is checked against what its attempt recorded: nothing there is absent; anything else there (a
      // second copy, another object, a change) is drift. Migration 0009 lets only a projection_sync reopen.
      if (!objs.length) return { result: 'absent' };
      const [o] = objs;
      const recorded = idOf(attempt?.external_ref);
      const same = objs.length === 1 && (!recorded || recorded === o.id) && o.body === intent(e) && !o.partial;
      return { result: same ? 'present' : 'drift', ref: ref(o.id) };
    }
    if (objs.length > 1) return { result: 'duplicate', ref: ref(objs[0].id) };
    if (objs.length === 0) return { result: 'absent' };
    const [o] = objs;
    if (o.partial) return { result: 'conflict', ref: ref(o.id), detail: 'partial' };
    if (o.body !== intent(e)) return { result: 'conflict', ref: ref(o.id), detail: 'mismatch' };
    return { result: 'present', ref: ref(o.id) };
  };
  return Object.freeze({
    execute(e) {
      if (p.mode === 'tagged') {
        const objs = p.list(e.effect_id); // look before creating
        if (objs.length > 1) return { outcome: 'unknown' };
        if (objs.length === 1) return objs[0].body === intent(e) && !objs[0].partial ? { outcome: 'succeeded', ref: ref(objs[0].id) }
          : { outcome: 'unknown' };
      }
      try {
        const r = p.create({ key: e.effect_id, tag: e.effect_id, body: intent(e) });
        return r.ok ? { outcome: 'succeeded', ref: ref(r.id) } : { outcome: 'failed', failure: r.error };
      } catch {
        return { outcome: 'unknown' };
      }
    },
    observe(e, attempt) {
      p.tick();
      if (p.mode === 'keyed' && e.state !== 'done') {
        const k = p.keys.get(e.effect_id);
        if (k?.state === 'in_progress') return { uncertain: true };
        // An unknown key: nothing accepted under it yet; a retry with the same key is safe whatever arrives later.
        if (!k) return p.list(e.effect_id).length ? found(e, attempt) : { result: 'absent' };
        return found(e, attempt);
      }
      // tagged: absence counts only after the last moment an earlier call could land and be listed.
      if (e.state !== 'done' && attempt && p.clock() < attempt.expires_at + p.maxInFlight + p.lag) {
        const seen = found(e, attempt);
        return seen.result === 'absent' ? { uncertain: true } : seen;
      }
      return found(e, attempt);
    },
  });
}
