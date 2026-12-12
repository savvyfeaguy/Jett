// Security Rules Test Specification for DAVID Weight & Proportion Ledger
// Verifies all 12 Dirty Dozen adversarial payloads are rejected by firestore.rules.

export interface DirtyDozenCase {
  id: number;
  name: string;
  operation: 'get' | 'list' | 'create' | 'update' | 'delete';
  path: string;
  auth: { uid: string; email_verified: boolean } | null;
  payload?: Record<string, unknown>;
  expected: 'PERMISSION_DENIED';
}

export const DIRTY_DOZEN_CASES: DirtyDozenCase[] = [
  {
    id: 1,
    name: 'Unauthenticated read blocked',
    operation: 'get',
    path: 'users/u1/weights/w1',
    auth: null,
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 2,
    name: 'Unverified email write blocked',
    operation: 'create',
    path: 'users/u1/weights/w1',
    auth: { uid: 'u1', email_verified: false },
    payload: { ownerId: 'u1', weight: 70, timestamp: 1700000000000, memo: '' },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 3,
    name: 'Cross-user health data read blocked',
    operation: 'get',
    path: 'users/u1/profile/settings',
    auth: { uid: 'u2', email_verified: true },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 4,
    name: 'Identity spoofing ownerId blocked',
    operation: 'create',
    path: 'users/u1/weights/w1',
    auth: { uid: 'u1', email_verified: true },
    payload: { ownerId: 'u2', weight: 70, timestamp: 1700000000000, memo: '' },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 5,
    name: 'Shadow ghost field injection blocked',
    operation: 'create',
    path: 'users/u1/weights/w1',
    auth: { uid: 'u1', email_verified: true },
    payload: { ownerId: 'u1', weight: 70, timestamp: 1700000000000, memo: '', isAdmin: true },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 6,
    name: 'Document ID poisoning blocked',
    operation: 'create',
    path: 'users/u1/weights/' + 'a'.repeat(160),
    auth: { uid: 'u1', email_verified: true },
    payload: { ownerId: 'u1', weight: 70, timestamp: 1700000000000, memo: '' },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 7,
    name: 'Out-of-bounds weight blocked',
    operation: 'create',
    path: 'users/u1/weights/w2',
    auth: { uid: 'u1', email_verified: true },
    payload: { ownerId: 'u1', weight: 999, timestamp: 1700000000000, memo: '' },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 8,
    name: 'Oversized memo string blocked',
    operation: 'create',
    path: 'users/u1/weights/w3',
    auth: { uid: 'u1', email_verified: true },
    payload: { ownerId: 'u1', weight: 70, timestamp: 1700000000000, memo: 'x'.repeat(200) },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 9,
    name: 'Immutable createdAt tampering on update blocked',
    operation: 'update',
    path: 'users/u1/weights/w1',
    auth: { uid: 'u1', email_verified: true },
    payload: { createdAt: '1999-01-01T00:00:00Z' },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 10,
    name: 'Client-forged timestamp on create blocked',
    operation: 'create',
    path: 'users/u1/goals/g1',
    auth: { uid: 'u1', email_verified: true },
    payload: { ownerId: 'u1', title: 'Phase 1', targetWeight: 65, targetDate: '2026-12-31', createdAt: 12345, updatedAt: 12345 },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 11,
    name: 'Unauthorized profile docId blocked',
    operation: 'create',
    path: 'users/u1/profile/evil',
    auth: { uid: 'u1', email_verified: true },
    payload: { ownerId: 'u1', bmiStandard: 'asia' },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 12,
    name: 'Invalid bmiStandard enum blocked',
    operation: 'update',
    path: 'users/u1/profile/settings',
    auth: { uid: 'u1', email_verified: true },
    payload: { bmiStandard: 'hacked' },
    expected: 'PERMISSION_DENIED',
  },
];
