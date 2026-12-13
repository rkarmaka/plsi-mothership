// Every tunable of the relay: lifetimes in seconds, body caps in bytes, rate limits per token or hashed IP per hour.

export const HOUR = 3600;
export const DAY = 86400;
export const TTL = { code: 24 * HOUR, invite: 72 * HOUR, inviteKept: 90 * DAY, park: DAY, ack: 7 * DAY };
export const MAX = { form: 4 * 1024, relay: 256 * 1024, intake: 8 * 1024, ack: 4 * 1024, publish: 5 * 1024 * 1024,
  inviteIds: 100, tokenDays: 366 };
export const LIMITS = { install: 10, professional: 30, forward: 200, ack: 60, join: 20, pro: 20, enroll: 40 };

// COORD (contracts/COORD.md §3.2, §8.2, §9.4; D7, D11): code lifetimes, the recovery window of enrollment and of
// rotation (900 seconds from the commit, never extended), the initial issuance quotas, and the reason codes. The
// quotas are initial policy, not scientific rules: they may change without a migration.
// migrations/0003 caps each code type at its lifetime here; a longer lifetime needs a migration too.
export const COORD = Object.freeze({
  ttl: Object.freeze({ enrollment: 7 * DAY, role: 72 * HOUR, bootstrap: 24 * HOUR }),
  recovery: 15 * 60,
  quota: Object.freeze({ enrollmentPerGrant: 10, rolePerGrant: 10, rolePerTarget: 1, bootstrapPerKind: 3,
    operatorEnrollmentPerKind: 3 }),
  // The reason codes a restriction (by a kind steward) and a suspension (by the operator) may record: fixed lists
  // (D7; contents decided 2026-12-12). Policy, not schema: a list may change without a migration, but every code must
  // keep migration 0004's format, 1 to 32 of [a-z_]. A reason is stored on its record, never on the event.
  reasons: Object.freeze({
    restriction: Object.freeze(['conduct', 'security', 'inactive', 'error', 'other']),
    suspension: Object.freeze(['security', 'conduct', 'legal', 'holder_request', 'other']),
  }),
});
