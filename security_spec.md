# Security Specification — WortDuet A2 Deutsch–Bangla

## 1. Data Invariants & Access Model
- **Strict Ownership & Zero Cross-User Overwrite**: Every cloud profile lives at `/users/{userId}` where `userId == request.auth.uid` and `request.auth.token.email_verified == true`. User 1 and User 2 sign in with their own Google accounts on their own devices, ensuring one friend's progress, streak, and quiz scores can never read or overwrite the other's.
- **No PII in Firestore**: `/users/{userId}` stores only learning state (`displayName`, `slot`, `dailyGoal`, `dailyOffset`, `knownWordIds`, `reviewWordIds`, `dailyCompletedDates`, `dailyProgressByDate`, timestamps) and never stores `email`, `phone`, or `address`.
- **Subcollection Scalability & Master Gate**: Quiz attempts are stored in `/users/{userId}/quizResults/{resultId}` instead of an unbounded array on `/users/{userId}`. Writes to `quizResults` enforce parent `/users/{userId}` ownership and require `ownerUid == request.auth.uid`.
- **Immutable Audit & Ownership Fields**: `ownerUid` and `createdAt` are immutable after creation; `createdAt` and `updatedAt` must equal `request.time`.
- **Strict Field & Bounds Validation**: All documents enforce `keys().hasAll(...)` + `keys().hasOnly(...)` on creation, `affectedKeys().hasOnly(...)` on action-scoped updates, type checks, string/array `.size()` bounds, and safe ID regexes (`^[a-zA-Z0-9_\-]+$`).

## 2. The "Dirty Dozen" Adversarial Payloads
1. **Unauthenticated Read/Write**: Unauthenticated user attempts `get` or `set` on `/users/alice`. -> `PERMISSION_DENIED`.
2. **Unverified Email Spoof**: Authenticated user with `email_verified: false` attempts to create `/users/alice`. -> `PERMISSION_DENIED`.
3. **Cross-User Read (PII/Progress Leak)**: Authenticated `bob` attempts `get` on `/users/alice`. -> `PERMISSION_DENIED`.
4. **Cross-User Overwrite**: Authenticated `bob` attempts `update` on `/users/alice` to reset Alice's streak. -> `PERMISSION_DENIED`.
5. **Identity Spoofing on Create**: Authenticated `bob` creates `/users/bob` with `ownerUid: "alice"`. -> `PERMISSION_DENIED`.
6. **Shadow / Ghost Field Injection**: Authenticated `alice` creates `/users/alice` with an unexpected field `isAdmin: true`. -> `PERMISSION_DENIED`.
7. **Timestamp Forgery**: Authenticated `alice` creates `/users/alice` with a fake client `createdAt` or `updatedAt` not equal to `request.time`. -> `PERMISSION_DENIED`.
8. **Immutable Field Mutation**: Authenticated `alice` attempts to update `ownerUid` or `createdAt` on `/users/alice`. -> `PERMISSION_DENIED`.
9. **Resource / Denial-of-Wallet Exhaustion**: Authenticated `alice` sends a `displayName` > 50 chars, `dailyGoal: 999`, or `knownWordIds` list > 2000 items. -> `PERMISSION_DENIED`.
10. **Path Variable ID Poisoning**: Authenticated `alice` tries to write `/users/alice/quizResults/bad..id$poison` (>128 chars or invalid chars). -> `PERMISSION_DENIED`.
11. **Orphaned Subcollection Write (Master Gate Bypass)**: Authenticated `alice` writes `/users/alice/quizResults/q1` when `/users/alice` parent doc does not exist, or writes with `score > total`. -> `PERMISSION_DENIED`.
12. **Query Scraping (`allow list`)**: Authenticated `bob` runs a collection query on `/users` or `/users/alice/quizResults` attempting to list another user's documents. -> `PERMISSION_DENIED`.
