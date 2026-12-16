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
// travels as one bound value of at most 1 KiB (D11), which holds 27 ids at most.
export const COORD = Object.freeze({
  ttl: Object.freeze({ enrollment: 7 * DAY, role: 72 * HOUR, bootstrap: 24 * HOUR, offer: 72 * HOUR }),
  recovery: 15 * 60,
  quota: Object.freeze({ enrollmentPerGrant: 10, rolePerGrant: 10, rolePerTarget: 1, bootstrapPerKind: 3,
    operatorEnrollmentPerKind: 3, projectsPerCreator: 10 }),
  limits: Object.freeze({ contributors: 20 }),
  // The reason codes a restriction (by a kind steward) and a suspension (by the operator) may record: fixed lists
  // (D7; contents decided 2026-12-12). Policy, not schema: a list may change without a migration, but every code must
  // keep migration 0004's format, 1 to 32 of [a-z_]. A reason is stored on its record, never on the event.
  reasons: Object.freeze({
    restriction: Object.freeze(['conduct', 'security', 'inactive', 'error', 'other']),
    suspension: Object.freeze(['security', 'conduct', 'legal', 'holder_request', 'other']),
  }),
});
