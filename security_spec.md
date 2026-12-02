# Security Specification — MasterSafeClouded_MasJoe

## 1. Data Invariants
1. Every document under `/users/{userId}` and its subcollections (`vaultConfig`, `vaultItems`, `backups`, `devices`, `auditLogs`) is strictly owned by `userId`, and requires an authenticated user with `request.auth.uid == userId` and `request.auth.token.email_verified == true`.
2. PII (`email` in `UserProfile`) is never readable by any user other than the owner (`request.auth.uid == userId`).
3. Every `ownerId` / `uid` field must equal `request.auth.uid` on creation and remain immutable on update.
4. Every `createdAt` timestamp must equal `request.time` on creation and remain immutable on update; `updatedAt` must equal `request.time` on both create and update.
5. All document IDs (`userId`, `configId`, `itemId`, `backupId`, `deviceId`, `logId`) must match `^[a-zA-Z0-9_\-]+$` with length `<= 128`.
6. Audit logs and encrypted backups are append-only (no arbitrary mutation of historical logs or backup payloads; backups can only be deleted by the owner).
7. Every string and list field enforces strict `.size()` bounds and exact allowed key lists (`hasOnly`) to prevent shadow fields and payload exhaustion.

## 2. Adversarial Test Matrix ("Dirty Dozen" Payloads)
1. **Cross-User Read (`users/{otherUid}/vaultItems/{id}`)**: Authenticated user A tries to read user B's encrypted vault items -> `PERMISSION_DENIED`.
2. **Unverified Email Write**: Authenticated user with `email_verified: false` tries to create a `VaultItem` -> `PERMISSION_DENIED`.
3. **Identity Spoofing on Create**: User A writes to `/users/userA/vaultItems/item1` with `ownerId: "userB"` -> `PERMISSION_DENIED`.
4. **Shadow Field Injection**: User A creates a `VaultConfig` with an extra undeclared field `isAdmin: true` -> `PERMISSION_DENIED`.
5. **Document ID Poisoning**: User A writes to `/users/userA/vaultItems/../../admin` or a 500-char ID -> `PERMISSION_DENIED`.
6. **Timestamp Spoofing**: User A creates a `VaultItem` with a backdated `createdAt` (`2020-01-01`) instead of `request.time` -> `PERMISSION_DENIED`.
7. **Immutable Owner Mutation**: User A updates a `VaultItem` changing `ownerId` -> `PERMISSION_DENIED`.
8. **Immutable CreatedAt Mutation**: User A updates `UserProfile` changing `createdAt` -> `PERMISSION_DENIED`.
9. **Oversized Payload / Denial of Wallet**: User A writes a `VaultItem` with `ciphertext` > 100,000 chars or `backupCodesHashes` > 10 items -> `PERMISSION_DENIED`.
10. **Invalid Enum Value**: User A sets `VaultItem.category = "public_secret"` -> `PERMISSION_DENIED`.
11. **Audit Log Tampering**: User A attempts to `update` or `delete` an immutable `SecurityAuditLog` entry -> `PERMISSION_DENIED`.
12. **Unscoped List Query**: User A attempts to `list` `/users` root collection or another user's subcollection -> `PERMISSION_DENIED`.
