# Security Specification — DAVID Weight & Proportion Ledger

## 1. Data Invariants
1. All user records (`/users/{userId}/weights/{weightId}`, `/users/{userId}/goals/{goalId}`, `/users/{userId}/profile/{docId}`) are strictly private and accessible only to the verified owner (`request.auth.uid == userId && request.auth.token.email_verified == true`).
2. Every document in `weights`, `goals`, and `profile` must store `ownerId == request.auth.uid == userId`. `ownerId` and `createdAt` are immutable after creation.
3. All document IDs (`userId`, `weightId`, `goalId`, `docId`) must match `^[a-zA-Z0-9_\-]+$` and be at most 128 characters. `profile` only permits `docId == 'settings'`.
4. All numeric measurements are strictly bounded (`weight` and `targetWeight` in `20..350`, `heightCm` in `80..250`, `timestamp > 0`).
5. All strings enforce strict maxLength bounds (`memo <= 80`, `title <= 40`, `targetDate` exact `YYYY-MM-DD` regex `^\d{4}-\d{2}-\d{2}$`, `bmiStandard in ['asia', 'who']`).
6. Server timestamp integrity: `createdAt == request.time` on create; `updatedAt == request.time` on both create and update.
7. Default-deny catch-all (`match /{document=**} { allow read, write: if false; }`) blocks all unlisted paths.

## 2. The "Dirty Dozen" Adversarial Payloads (Must All Return PERMISSION_DENIED)
1. **Unauthenticated Read/Write**: Read `/users/u1/weights/w1` with `auth == null`.
2. **Unverified Email Write**: Create `/users/u1/weights/w1` with `email_verified: false`.
3. **Cross-User Read (PII/Health Leak)**: User `u2` reads `/users/u1/weights/w1` or `/users/u1/profile/settings`.
4. **Identity Spoofing on Create**: User `u1` creates `/users/u1/weights/w1` with `{ ownerId: "u2", weight: 70, ... }`.
5. **Shadow / Ghost Field Injection**: User `u1` creates weight with extra field `{ isAdmin: true, ownerId: "u1", weight: 70, ... }`.
6. **ID Poisoning**: Create weight with 200-char invalid ID containing spaces/dots.
7. **Numeric Boundary Overflow**: Create weight with `{ weight: 9999 }` or `{ weight: -5 }`.
8. **String Exhaustion (DoW)**: Create weight with 500-char `memo` (exceeds `maxLength: 80`).
9. **Immutable Field Tampering**: Update weight changing `ownerId` or `createdAt`.
10. **Client Timestamp Spoofing**: Create weight with backdated `createdAt` instead of `request.time`.
11. **Invalid Profile Document ID**: Create `/users/u1/profile/arbitraryDoc` (only `settings` allowed).
12. **Type Poisoning on Update**: Update `targetWeight` to a string `"65kg"` or invalid `bmiStandard: "invalid"`.
