import type { Timestamp } from 'firebase/firestore';

export type VaultCategory = 'password' | 'note' | 'finance' | 'apikey';
export type ThemePreference = 'auto' | 'light' | 'dark';

export type AuditAction =
  | 'vault_init'
  | 'vault_unlock'
  | 'item_create'
  | 'item_update'
  | 'item_delete'
  | 'backup_auto'
  | 'backup_manual'
  | 'backup_restore'
  | 'totp_enable'
  | 'totp_disable'
  | 'totp_verify'
  | 'biometric_add'
  | 'biometric_revoke'
  | 'recovery_used';

export const BLUEPRINT_LIMITS = {
  MAX_ID_LENGTH: 128,
  ID_PATTERN: /^[a-zA-Z0-9_-]+$/,
  MAX_DISPLAY_NAME: 120,
  MAX_EMAIL: 200,
  MAX_CIPHERTEXT: 100000,
  MAX_BACKUP_PAYLOAD: 500000,
  MAX_SUMMARY: 240,
  MAX_DEVICE_NAME: 120,
  MAX_BACKUP_LABEL: 120,
  MAX_BACKUP_CODES: 10,
} as const;

export interface UserProfile {
  uid: string;
  displayName: string;
  email: string;
  themePreference: ThemePreference;
  autoBackupEnabled: boolean;
  createdAt: Timestamp;
  updatedAt: Timestamp;
}

export interface VaultConfigDoc {
  ownerId: string;
  saltBase64: string;
  pbkdf2Iterations: number;
  wrappedKeyByPassphrase: string;
  passphraseIv: string;
  wrappedKeyByRecovery: string;
  recoveryIv: string;
  recoveryKeyFingerprint: string;
  totpEnabled: boolean;
  encryptedTotpSecret: string;
  totpIv: string;
  backupCodesHashes: string[];
  lastBackupAt?: Timestamp;
  createdAt: Timestamp;
  updatedAt: Timestamp;
}

export interface VaultItemDoc {
  id: string;
  ownerId: string;
  category: VaultCategory;
  ciphertext: string;
  iv: string;
  sizeBytes: number;
  strengthScore: number;
  isFavorite: boolean;
  syncVersion: number;
  createdAt: Timestamp;
  updatedAt: Timestamp;
}

export interface DecryptedVaultPayload {
  title: string;
  username?: string;
  secretValue: string;
  url?: string;
  notes?: string;
  tags?: string[];
  cardLast4?: string;
  cardExpiry?: string;
  environment?: string;
}

export interface DecryptedVaultItem {
  id: string;
  category: VaultCategory;
  payload: DecryptedVaultPayload;
  sizeBytes: number;
  strengthScore: number;
  isFavorite: boolean;
  syncVersion: number;
  createdAtMs: number;
  updatedAtMs: number;
  decryptionError?: boolean;
}

export interface EncryptedBackupDoc {
  id: string;
  ownerId: string;
  label: string;
  backupType: 'auto' | 'manual';
  itemCount: number;
  totalBytes: number;
  sha256Checksum: string;
  encryptedPayload: string;
  iv: string;
  deviceLabel: string;
  createdAt: Timestamp;
}

export interface TrustedDeviceDoc {
  id: string;
  ownerId: string;
  deviceName: string;
  platform: string;
  biometricType: 'webauthn' | 'passkey_local';
  credentialId: string;
  wrappedKeyByDevice: string;
  deviceIv: string;
  lastSyncAt: Timestamp;
  createdAt: Timestamp;
}

export interface AuditLogDoc {
  id: string;
  ownerId: string;
  action: AuditAction;
  summary: string;
  deviceLabel: string;
  createdAt: Timestamp;
}

export type ActiveTab = 'dashboard' | 'vault' | 'backups' | 'security';
