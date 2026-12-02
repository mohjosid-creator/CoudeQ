import {
  collection,
  deleteDoc,
  doc,
  getDoc,
  serverTimestamp,
  setDoc,
  updateDoc,
} from 'firebase/firestore';
import { db, handleFirestoreError, OperationType } from './firebase';
import { generateSafeId } from './crypto';
import type {
  AuditAction,
  ThemePreference,
  VaultCategory,
  VaultConfigDoc,
} from '../types/vault';
import { BLUEPRINT_LIMITS } from '../types/vault';

function clampStr(val: string, maxLen: number): string {
  return val.slice(0, maxLen);
}

export async function ensureUserProfile(
  uid: string,
  displayName: string,
  email: string
): Promise<void> {
  const path = `users/${uid}`;
  const ref = doc(db, 'users', uid);
  try {
    const snap = await getDoc(ref);
    if (!snap.exists()) {
      await setDoc(ref, {
        uid,
        displayName: clampStr(displayName || 'Pengguna Brankas', BLUEPRINT_LIMITS.MAX_DISPLAY_NAME),
        email: clampStr(email, BLUEPRINT_LIMITS.MAX_EMAIL),
        themePreference: 'auto',
        autoBackupEnabled: true,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    }
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

export async function updateUserPreferences(
  uid: string,
  updates: {
    themePreference?: ThemePreference;
    autoBackupEnabled?: boolean;
  }
): Promise<void> {
  const path = `users/${uid}`;
  try {
    await updateDoc(doc(db, 'users', uid), {
      ...updates,
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

export async function createVaultConfig(
  uid: string,
  config: Omit<VaultConfigDoc, 'ownerId' | 'createdAt' | 'updatedAt' | 'lastBackupAt'>
): Promise<void> {
  const path = `users/${uid}/vaultConfig/main`;
  try {
    await setDoc(doc(db, 'users', uid, 'vaultConfig', 'main'), {
      ownerId: uid,
      ...config,
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}

export async function updateVaultPassphraseWrap(
  uid: string,
  payload: {
    saltBase64: string;
    pbkdf2Iterations: number;
    wrappedKeyByPassphrase: string;
    passphraseIv: string;
  }
): Promise<void> {
  const path = `users/${uid}/vaultConfig/main`;
  try {
    await updateDoc(doc(db, 'users', uid, 'vaultConfig', 'main'), {
      ...payload,
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

export async function updateVaultRecoveryWrap(
  uid: string,
  payload: {
    wrappedKeyByRecovery: string;
    recoveryIv: string;
    recoveryKeyFingerprint: string;
  }
): Promise<void> {
  const path = `users/${uid}/vaultConfig/main`;
  try {
    await updateDoc(doc(db, 'users', uid, 'vaultConfig', 'main'), {
      ...payload,
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

export async function updateVaultTotpConfig(
  uid: string,
  payload: {
    totpEnabled: boolean;
    encryptedTotpSecret: string;
    totpIv: string;
    backupCodesHashes: string[];
  }
): Promise<void> {
  const path = `users/${uid}/vaultConfig/main`;
  try {
    await updateDoc(doc(db, 'users', uid, 'vaultConfig', 'main'), {
      ...payload,
      backupCodesHashes: payload.backupCodesHashes.slice(0, BLUEPRINT_LIMITS.MAX_BACKUP_CODES),
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

export async function consumeBackupCodeHash(
  uid: string,
  remainingHashes: string[]
): Promise<void> {
  const path = `users/${uid}/vaultConfig/main`;
  try {
    await updateDoc(doc(db, 'users', uid, 'vaultConfig', 'main'), {
      backupCodesHashes: remainingHashes.slice(0, BLUEPRINT_LIMITS.MAX_BACKUP_CODES),
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

export async function saveVaultItem(
  uid: string,
  itemId: string,
  data: {
    category: VaultCategory;
    ciphertext: string;
    iv: string;
    sizeBytes: number;
    strengthScore: number;
    isFavorite: boolean;
    syncVersion: number;
  },
  isNew: boolean
): Promise<void> {
  if (data.ciphertext.length > BLUEPRINT_LIMITS.MAX_CIPHERTEXT) {
    throw new Error('Ukuran data melebihi batas enkripsi item (100 KB).');
  }
  const path = `users/${uid}/vaultItems/${itemId}`;
  try {
    if (isNew) {
      await setDoc(doc(db, 'users', uid, 'vaultItems', itemId), {
        ownerId: uid,
        ...data,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    } else {
      await updateDoc(doc(db, 'users', uid, 'vaultItems', itemId), {
        ...data,
        updatedAt: serverTimestamp(),
      });
    }
  } catch (error) {
    handleFirestoreError(error, isNew ? OperationType.CREATE : OperationType.UPDATE, path);
  }
}

export async function toggleVaultItemFavorite(
  uid: string,
  itemId: string,
  isFavorite: boolean,
  nextSyncVersion: number
): Promise<void> {
  const path = `users/${uid}/vaultItems/${itemId}`;
  try {
    await updateDoc(doc(db, 'users', uid, 'vaultItems', itemId), {
      isFavorite,
      syncVersion: nextSyncVersion,
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

export async function deleteVaultItem(uid: string, itemId: string): Promise<void> {
  const path = `users/${uid}/vaultItems/${itemId}`;
  try {
    await deleteDoc(doc(db, 'users', uid, 'vaultItems', itemId));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}

export async function createEncryptedBackup(
  uid: string,
  data: {
    label: string;
    backupType: 'auto' | 'manual';
    itemCount: number;
    totalBytes: number;
    sha256Checksum: string;
    encryptedPayload: string;
    iv: string;
    deviceLabel: string;
  }
): Promise<string> {
  if (data.encryptedPayload.length > BLUEPRINT_LIMITS.MAX_BACKUP_PAYLOAD) {
    throw new Error('Ukuran snapshot cadangan melebihi batas cloud (500 KB).');
  }
  const backupId = generateSafeId('bkp');
  const path = `users/${uid}/backups/${backupId}`;
  try {
    await setDoc(doc(db, 'users', uid, 'backups', backupId), {
      ownerId: uid,
      label: clampStr(data.label, BLUEPRINT_LIMITS.MAX_BACKUP_LABEL),
      backupType: data.backupType,
      itemCount: data.itemCount,
      totalBytes: data.totalBytes,
      sha256Checksum: data.sha256Checksum,
      encryptedPayload: data.encryptedPayload,
      iv: data.iv,
      deviceLabel: clampStr(data.deviceLabel, BLUEPRINT_LIMITS.MAX_DEVICE_NAME),
      createdAt: serverTimestamp(),
    });

    await updateDoc(doc(db, 'users', uid, 'vaultConfig', 'main'), {
      lastBackupAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
    return backupId;
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}

export async function deleteEncryptedBackup(uid: string, backupId: string): Promise<void> {
  const path = `users/${uid}/backups/${backupId}`;
  try {
    await deleteDoc(doc(db, 'users', uid, 'backups', backupId));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}

export async function registerTrustedDeviceDoc(
  uid: string,
  deviceId: string,
  data: {
    deviceName: string;
    platform: string;
    biometricType: 'webauthn' | 'passkey_local';
    credentialId: string;
    wrappedKeyByDevice: string;
    deviceIv: string;
  }
): Promise<void> {
  const path = `users/${uid}/devices/${deviceId}`;
  try {
    await setDoc(doc(db, 'users', uid, 'devices', deviceId), {
      ownerId: uid,
      deviceName: clampStr(data.deviceName, BLUEPRINT_LIMITS.MAX_DEVICE_NAME),
      platform: clampStr(data.platform, 80),
      biometricType: data.biometricType,
      credentialId: data.credentialId,
      wrappedKeyByDevice: data.wrappedKeyByDevice,
      deviceIv: data.deviceIv,
      lastSyncAt: serverTimestamp(),
      createdAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}

export async function touchTrustedDeviceSync(
  uid: string,
  deviceId: string,
  deviceName: string
): Promise<void> {
  const path = `users/${uid}/devices/${deviceId}`;
  try {
    await updateDoc(doc(db, 'users', uid, 'devices', deviceId), {
      deviceName: clampStr(deviceName, BLUEPRINT_LIMITS.MAX_DEVICE_NAME),
      lastSyncAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

export async function removeTrustedDeviceDoc(uid: string, deviceId: string): Promise<void> {
  const path = `users/${uid}/devices/${deviceId}`;
  try {
    await deleteDoc(doc(db, 'users', uid, 'devices', deviceId));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}

export async function recordAuditLog(
  uid: string,
  action: AuditAction,
  summary: string,
  deviceLabel: string
): Promise<void> {
  const logId = generateSafeId('log');
  const path = `users/${uid}/auditLogs/${logId}`;
  try {
    await setDoc(doc(collection(db, 'users', uid, 'auditLogs'), logId), {
      ownerId: uid,
      action,
      summary: clampStr(summary, BLUEPRINT_LIMITS.MAX_SUMMARY),
      deviceLabel: clampStr(deviceLabel, BLUEPRINT_LIMITS.MAX_DEVICE_NAME),
      createdAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}
