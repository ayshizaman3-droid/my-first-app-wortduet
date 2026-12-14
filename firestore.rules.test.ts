/**
 * Firestore Rules Security Verification Suite (Payload-First TDD)
 * Covers all "Dirty Dozen" adversarial payloads defined in security_spec.md.
 * Run against Firebase Rules Emulator when @firebase/rules-unit-testing is available.
 */
export const DIRTY_DOZEN_CASES = [
  {
    name: '1. Unauthenticated access denied',
    auth: null,
    path: 'users/alice',
    op: 'get',
    expected: 'PERMISSION_DENIED',
  },
  {
    name: '2. Unverified email rejected on write',
    auth: { uid: 'alice', token: { email_verified: false } },
    path: 'users/alice',
    op: 'create',
    payload: { ownerUid: 'alice', slot: 'user1' },
    expected: 'PERMISSION_DENIED',
  },
  {
    name: '3. Cross-user profile read denied',
    auth: { uid: 'bob', token: { email_verified: true } },
    path: 'users/alice',
    op: 'get',
    expected: 'PERMISSION_DENIED',
  },
  {
    name: '4. Cross-user profile overwrite denied',
    auth: { uid: 'bob', token: { email_verified: true } },
    path: 'users/alice',
    op: 'update',
    payload: { dailyOffset: 0 },
    expected: 'PERMISSION_DENIED',
  },
  {
    name: '5. Identity spoofing ownerUid rejected',
    auth: { uid: 'bob', token: { email_verified: true } },
    path: 'users/bob',
    op: 'create',
    payload: { ownerUid: 'alice', slot: 'user1', displayName: 'Bob' },
    expected: 'PERMISSION_DENIED',
  },
  {
    name: '6. Shadow ghost field rejected',
    auth: { uid: 'alice', token: { email_verified: true } },
    path: 'users/alice',
    op: 'create',
    payload: { ownerUid: 'alice', isAdmin: true },
    expected: 'PERMISSION_DENIED',
  },
  {
    name: '7. Client-forged timestamp rejected',
    auth: { uid: 'alice', token: { email_verified: true } },
    path: 'users/alice',
    op: 'create',
    payload: { ownerUid: 'alice', createdAt: '2020-01-01T00:00:00Z' },
    expected: 'PERMISSION_DENIED',
  },
  {
    name: '8. Immutable ownerUid/createdAt mutation denied',
    auth: { uid: 'alice', token: { email_verified: true } },
    path: 'users/alice',
    op: 'update',
    payload: { ownerUid: 'mallory' },
    expected: 'PERMISSION_DENIED',
  },
  {
    name: '9. Oversized array / invalid dailyGoal rejected',
    auth: { uid: 'alice', token: { email_verified: true } },
    path: 'users/alice',
    op: 'update',
    payload: { dailyGoal: 500, displayName: 'A'.repeat(200) },
    expected: 'PERMISSION_DENIED',
  },
  {
    name: '10. Invalid document ID poisoning rejected',
    auth: { uid: 'alice', token: { email_verified: true } },
    path: 'users/alice/quizResults/bad$id..with/chars',
    op: 'create',
    expected: 'PERMISSION_DENIED',
  },
  {
    name: '11. Orphaned quizResult without parent profile or score > total rejected',
    auth: { uid: 'alice', token: { email_verified: true } },
    path: 'users/alice/quizResults/q1',
    op: 'create',
    payload: { ownerUid: 'alice', score: 99, total: 10 },
    expected: 'PERMISSION_DENIED',
  },
  {
    name: '12. Cross-user list query scraping denied',
    auth: { uid: 'bob', token: { email_verified: true } },
    path: 'users/alice/quizResults',
    op: 'list',
    expected: 'PERMISSION_DENIED',
  },
];
