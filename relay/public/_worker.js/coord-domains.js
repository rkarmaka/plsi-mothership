// Static domain registration (contracts/COORD.md §1.1, §1.2, §4.1, §4.6; D-E13; 008E.1a skeleton, 008E.2 scientific
// choices). No route uses it yet, and no production kind is registered.
// A supported kind's domain is trusted code, reviewed in this repository, defined once with defineDomain() and
// collected with others into a registry(). The trusted caller passes the registry to an operation (coord-projects.js,
// coord-membership.js, coord-subjects.js). A request never names, supplies or selects a domain: the request's kind,
// which is its scope, selects one, and each guard requires the project it names to be of that kind. A kind with no
// domain in the registry is refused before anything is sent (kind_unsupported), whatever coord_kinds holds.
// A domain only chooses from fixed menus and fixed choices, and this module turns each into SQL the kernel owns:
//   kind         the coord_kinds identifier it is registered for
//   ownership    'owner_led' (the creating identity owns the project) or 'communal' (no owner, never a stand-in)
//   create       who may create a project: 'any' (every identity the runner admits in the kind), 'kind_steward'
//   offer        who may offer membership and cancel an offer: 'owner', 'kind_steward'
//   remove       who may remove a member: 'owner', 'kind_steward'
//   author       (008E.2) who may create a scientific subject and a version of one: 'owner', 'member' (a live member
//                of the project). Decided 2026-12-15: participants only; no entry for every identity of the kind, and
//                no reviewer, steward or other role entry, so a grant never confers authorship
//   attribution  (008E.2) whom a version may attribute besides its creator: 'participants' (identities that are the
//                project's owner or a live member, active and unrestricted in the kind) or 'none'
//   artifacts    (008E.2) whether a version's content may reference external artifacts: 'referenced' or 'none'. A
//                reference is a declaration, never verified here (D-E9)
// A communal domain has no owner, so its menus never name 'owner'. Each menu is a non-empty list of distinct entries.
// Nothing else is accepted (exactly(): no SQL, guard, effect, callback, accessor or other field), so a definition can
// neither add a check nor loosen one: every kernel check (schema, kind, credential, status, restriction, request key,
// project scope, expected state, effect counts, post-conditions) runs whatever the domain chose. No menu entry is a
// standing administrator: 'kind_steward' is the existing effective steward authority of the project's own kind, read
// inside the transaction. Domain guards and transactional effects are later stages (008E.4).
import { exactly } from './coord-fields.js';
import { holdsRole } from './coord-authority.js';

const KIND = /^[a-z][a-z0-9_]{0,31}$/;
const OWNERSHIP = Object.freeze(['owner_led', 'communal']);
const MENUS = Object.freeze({ create: Object.freeze(['any', 'kind_steward']),
  offer: Object.freeze(['owner', 'kind_steward']), remove: Object.freeze(['owner', 'kind_steward']),
  author: Object.freeze(['owner', 'member']) });
const CHOICES = Object.freeze({ attribution: Object.freeze(['participants', 'none']),
  artifacts: Object.freeze(['referenced', 'none']) });
const FIELDS = Object.freeze(['kind', 'ownership', 'create', 'offer', 'remove', 'author', 'attribution', 'artifacts']);

// Each menu entry as one SQL condition: the bound caller (@actor_rid) and scope (@scope_kind), and for 'owner' and
// 'member' the project joined as p. Each yields 0 or 1, never NULL, also when no project row was found.
const ENTRY = Object.freeze({ any: '1', owner: 'p.owner IS @actor_rid',
  kind_steward: holdsRole('@actor_rid', 'steward', '@scope_kind'),
  member: 'EXISTS (SELECT 1 FROM coord_memberships WHERE project_id = p.id AND rid = @actor_rid '
    + 'AND ended_at IS NULL)' });

const DOMAINS = new WeakSet(); // only defineDomain() adds to it
const KINDS = new WeakMap(); // registry -> Map(kind -> domain); only registry() adds to it

// A menu: a non-empty array of distinct entries from its fixed list, kept as a frozen copy.
function menu(list, allowed) {
  if (!Array.isArray(list) || !list.length || new Set(list).size !== list.length
    || !list.every((e) => allowed.includes(e))) throw new TypeError('a menu: distinct entries from its fixed list');
  return Object.freeze([...list]);
}

// A frozen, branded domain from its definition: exactly {kind, ownership, create, offer, remove, author, attribution,
// artifacts}. A TypeError for anything else, at definition, so a malformed domain never reaches an operation.
export function defineDomain(def) {
  if (!exactly(def, FIELDS)) throw new TypeError(`a domain is exactly {${FIELDS.join(', ')}}`);
  const { kind, ownership } = def;
  if (typeof kind !== 'string' || !KIND.test(kind)) throw new TypeError('a domain names one kind');
  if (!OWNERSHIP.includes(ownership)) throw new TypeError("ownership is 'owner_led' or 'communal'");
  const menus = Object.fromEntries(Object.keys(MENUS).map((op) => [op, menu(def[op], MENUS[op])]));
  if (ownership === 'communal' && [...menus.offer, ...menus.remove, ...menus.author].includes('owner')) {
    throw new TypeError('a communal domain has no owner');
  }
  for (const [c, list] of Object.entries(CHOICES)) {
    if (!list.includes(def[c])) throw new TypeError(`${c} is one of ${list.join(', ')}`);
  }
  const domain = Object.freeze({ kind, ownership, ...menus, attribution: def.attribution, artifacts: def.artifacts });
  DOMAINS.add(domain);
  return domain;
}

// A frozen, branded registry of domains from defineDomain(), one per kind. A TypeError for anything else.
export function registry(...domains) {
  const byKind = new Map();
  for (const d of domains) {
    if (!DOMAINS.has(d)) throw new TypeError('a domain from defineDomain()');
    if (byKind.has(d.kind)) throw new TypeError('one domain per kind');
    byKind.set(d.kind, d);
  }
  const reg = Object.freeze({ kinds: Object.freeze([...byKind.keys()].sort()) });
  KINDS.set(reg, byKind);
  return reg;
}

// The kind's domain in the registry, or null when it has none (the operation refuses: kind_unsupported). A TypeError
// for anything but a registry from registry(): a caller cannot pass a look-alike.
export function domainFor(domains, kind) {
  const byKind = KINDS.get(domains);
  if (!byKind) throw new TypeError('a registry from registry()');
  return byKind.get(kind) ?? null;
}

// The SQL condition that the caller may act under the domain's menu for op ('create', 'offer', 'remove' or 'author'):
// any of its entries, as the kernel defines them.
export function allowed(domain, op) {
  if (!DOMAINS.has(domain) || !Object.hasOwn(MENUS, op)) throw new TypeError('a domain and one of its menus');
  return `(${domain[op].map((e) => `(${ENTRY[e]})`).join(' OR ')})`;
}
