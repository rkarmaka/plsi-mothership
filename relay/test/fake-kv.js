// LABELLED SYNTHETIC KV for the 008F.4 tests only (coord-projection.test.js). No real KV, binding or network: an
// in-memory map with the four calls the relay-side projection uses (get, put, delete, list by prefix), scripted faults
// and a hook between calls so a test can interleave another writer.
//
// What the model ASSUMES of KV, each to be verified on Cloudflare KV before production (P9): a put of a key replaces its
// value whole; a get after a put from the same caller returns that value (here at once: no propagation delay is
// modelled unless a test scripts one with `stale`); list returns every key of a prefix; there is NO conditional write
// or compare-and-swap, so two writers of the pointer each win in the order their puts land. Faults: put_error (refused,
// nothing written), put_lost (written, the answer lost), get_error, list_error, delete_error; stale (the next get of a
// key returns its previous value, as an edge cache could).
export class FakeKV {
  constructor() {
    Object.assign(this, { data: new Map(), previous: new Map(), log: [], faults: [], between: null });
  }
  fault(name) { this.faults.push(name); return this; }
  take(name) {
    const i = this.faults.indexOf(name);
    if (i < 0) return false;
    this.faults.splice(i, 1);
    return true;
  }
  async hook(op, key) { if (this.between) await this.between(op, key); }
  async get(key) {
    await this.hook('get', key);
    this.log.push(['get', key]);
    if (this.take('get_error')) throw new Error('transient');
    if (this.take('stale')) return this.previous.get(key) ?? null;
    return this.data.get(key) ?? null;
  }
  async put(key, value) {
    await this.hook('put', key);
    this.log.push(['put', key]);
    if (this.take('put_error')) throw new Error('refused');
    if (this.data.has(key)) this.previous.set(key, this.data.get(key));
    this.data.set(key, String(value));
    if (this.take('put_lost')) throw new Error('timeout');
  }
  async delete(key) {
    await this.hook('delete', key);
    this.log.push(['delete', key]);
    if (this.take('delete_error')) throw new Error('transient');
    this.data.delete(key);
  }
  async list({ prefix = '' } = {}) {
    await this.hook('list', prefix);
    this.log.push(['list', prefix]);
    if (this.take('list_error')) throw new Error('transient');
    return { keys: [...this.data.keys()].filter((k) => k.startsWith(prefix)).sort().map((name) => ({ name })),
      list_complete: true };
  }
  // Out of band: a direct write, as a slower writer's late put or an operator would make one.
  set(key, value) { this.data.set(key, String(value)); }
  puts(prefix = '') { return this.log.filter(([op, k]) => op === 'put' && k.startsWith(prefix)).length; }
}
