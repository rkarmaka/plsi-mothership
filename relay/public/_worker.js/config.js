// Every tunable of the relay: lifetimes in seconds, body caps in bytes, rate limits per token or hashed IP per hour.

export const HOUR = 3600;
export const DAY = 86400;
export const TTL = { code: 24 * HOUR, invite: 72 * HOUR, inviteKept: 90 * DAY, park: DAY, ack: 7 * DAY };
export const MAX = { form: 4 * 1024, relay: 256 * 1024, intake: 8 * 1024, ack: 4 * 1024, publish: 5 * 1024 * 1024,
  inviteIds: 100, tokenDays: 366 };
export const LIMITS = { install: 10, professional: 30, forward: 200, ack: 60, join: 20, pro: 20, enroll: 40 };

// COORD (contracts/COORD.md §3.2, §4.1, §4.6, §8.2, §9.4; D7, D11; 008E.1a): code and membership-offer lifetimes, the
// recovery window of enrollment and of rotation (900 seconds from the commit, never extended), the initial issuance
// and project-creation quotas, and the reason codes. The quotas are initial policy, not scientific rules: they may
// change without a migration. migrations/0003 caps each code type at its lifetime here, and migrations/0005 the
// offer's (72 hours, decided 2026-12-13); a longer lifetime needs a migration too. projectsPerCreator (10, decided
// 2026-12-13) counts every project an identity has created in a kind: nothing closes a project yet. contributors (20,
// decided 2026-12-15; 008E.2): the identities one scientific version may attribute besides its creator, who is always
// recorded; migrations/0007 caps a version at 21 contributor rows, so a higher value needs a migration, and the list
// travels as one bound value of at most 1 KiB (D11), which holds 27 ids at most. reviews (25, decided 2026-12-16;
// 008E.3): the current reviews one version may have, of any recommendation; a first review beyond them is refused, and
// a withdrawal frees its place. An acceptance names every qualifying review in one list of at most
// coord-decisions.js MAX_EVIDENCE (25) ids, so this bound keeps every version acceptable; migrations/0008 caps a
// version at 25 current reviews, so a higher value needs a migration and a larger evidence list.
// executor (90 days, decided 2026-12-16; 008F.1): an executor's lifetime from its creation; migrations/0009 caps it at
// 90 days, so a longer one needs a migration. execution (008F Phase A F6; used from 008F.2): the claim lease, the attempts
// an effect may have and the retry backoff (base doubled per attempt, up to the maximum), in seconds; migrations/0009
// caps them at 3,600 seconds, 20 attempts and 21,600 seconds; a claim's lease also ends no later than its executor
// (008F.2). retryable and terminal: the fixed failure codes an executor may report, each in one class (F6); the class
// decides a retry, never a provider's own text; every code keeps migration 0009's format, 1 to 32 of [a-z_]. page: the
// most items one execution read answers (decided 2026-12-17; 008F.2). executorsPerKind (10, decided 2026-12-17;
// 008F.1): the active executors one kind may have, counted inside the creating transaction; a revoked or expired
// executor stays recorded for good but holds no place. A capacity limit on live credentials, not a retention policy:
// nothing is ever deleted.
// artifacts (25, 008F Phase A F8; 008F.3): the external artifact references one new version may declare;
// migrations/0010 caps a new version at 25, every review and acceptance binds one verification per reference in one
// list of at most 25 ids (1 KiB, D11), and an outbox statement draws 25 effect ids. source_unauthorized and
// snapshot_mismatch (terminal, 008F.3): the source file lies outside the project's authorized source, or the stored
// snapshot did not read back as the bytes hashed.
export const COORD = Object.freeze({
  ttl: Object.freeze({ enrollment: 7 * DAY, role: 72 * HOUR, bootstrap: 24 * HOUR, offer: 72 * HOUR,
    executor: 90 * DAY }),
  execution: Object.freeze({ lease: 900, attempts: 5, backoff: 60, backoffMax: 6 * HOUR, page: 25,
    retryable: Object.freeze(['provider_unavailable', 'rate_limited', 'source_inaccessible', 'snapshot_write_failed']),
    terminal: Object.freeze(['source_missing', 'not_binary', 'too_large', 'size_mismatch', 'digest_mismatch',
      'locator_unsupported', 'source_unauthorized', 'snapshot_mismatch']) }),
  recovery: 15 * 60,
  quota: Object.freeze({ enrollmentPerGrant: 10, rolePerGrant: 10, rolePerTarget: 1, bootstrapPerKind: 3,
    operatorEnrollmentPerKind: 3, projectsPerCreator: 10, executorsPerKind: 10 }),
  limits: Object.freeze({ contributors: 20, reviews: 25, artifacts: 25 }),
  // The reason codes a restriction (by a kind steward) and a suspension (by the operator) may record: fixed lists
  // (D7; contents decided 2026-12-12). Policy, not schema: a list may change without a migration, but every code must
  // keep migration 0004's format, 1 to 32 of [a-z_]. A reason is stored on its record, never on the event. decision
  // (008E Phase A D-E12; contents decided 2026-12-16): the reason a scientific decision to revise or reject records
  // (an acceptance records none), in migration 0008's format, the same.
  reasons: Object.freeze({
    restriction: Object.freeze(['conduct', 'security', 'inactive', 'error', 'other']),
    suspension: Object.freeze(['security', 'conduct', 'legal', 'holder_request', 'other']),
    decision: Object.freeze(['scope', 'methods', 'evidence', 'presentation', 'integrity', 'other']),
  }),
});
