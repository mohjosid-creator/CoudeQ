import { base64ToBytes, bytesToBase64, generateSafeId, randomBytes, unwrapDEK, wrapDEK } from './crypto';

const IDB_NAME = 'MasterSafeClouded_MasJoe_DeviceStore';
const IDB_STORE = 'device_keys';
const LOCAL_DEVICE_ID_KEY = 'msj_current_device_id';

export function detectPlatform(): string {
  const ua = navigator.userAgent;
  if (/iPhone|iPad|iPod/i.test(ua)) return 'iOS / iPadOS';
  if (/Android/i.test(ua)) return 'Android';
  if (/Mac OS X/i.test(ua)) return 'macOS';
  if (/Windows/i.test(ua)) return 'Windows';
  if (/Linux/i.test(ua)) return 'Linux';
  return 'Web Browser';
}

export function detectDeviceLabel(): string {
  const platform = detectPlatform();
  const ua = navigator.userAgent;
  let browser = 'Browser';
  if (/Edg\//i.test(ua)) browser = 'Edge';
  else if (/Chrome\//i.test(ua)) browser = 'Chrome';
  else if (/Firefox\//i.test(ua)) browser = 'Firefox';
  else if (/Safari\//i.test(ua)) browser = 'Safari';
  return `${platform} (${browser})`;
}

export function getLocalDeviceId(): string | null {
  try {
    return localStorage.getItem(LOCAL_DEVICE_ID_KEY);
  } catch {
    return null;
  }
}

export function setLocalDeviceId(deviceId: string): void {
  try {
    localStorage.setItem(LOCAL_DEVICE_ID_KEY, deviceId);
  } catch {
    // ignore storage errors
  }
}

export function clearLocalDeviceId(): void {
  try {
    localStorage.removeItem(LOCAL_DEVICE_ID_KEY);
  } catch {
    // ignore
  }
}

export async function isPlatformBiometricSupported(): Promise<boolean> {
  try {
    if (typeof window === 'undefined' || !window.PublicKeyCredential) return false;
    return await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
  } catch {
    return false;
  }
}

function openKeyDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(IDB_NAME, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(IDB_STORE)) {
        db.createObjectStore(IDB_STORE);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function saveDeviceWrappingKey(deviceId: string, key: CryptoKey): Promise<void> {
  const db = await openKeyDb();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(IDB_STORE, 'readwrite');
    tx.objectStore(IDB_STORE).put(key, deviceId);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

async function loadDeviceWrappingKey(deviceId: string): Promise<CryptoKey | null> {
  const db = await openKeyDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(IDB_STORE, 'readonly');
    const req = tx.objectStore(IDB_STORE).get(deviceId);
    req.onsuccess = () => resolve((req.result as CryptoKey | undefined) ?? null);
    req.onerror = () => reject(req.error);
  });
}

export async function removeDeviceWrappingKey(deviceId: string): Promise<void> {
  try {
    const db = await openKeyDb();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, 'readwrite');
      tx.objectStore(IDB_STORE).delete(deviceId);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  } catch {
    // ignore
  }
}

export async function registerBiometricDevice(
  uid: string,
  email: string,
  deviceName: string,
  dek: CryptoKey
): Promise<{
  deviceId: string;
  biometricType: 'webauthn' | 'passkey_local';
  credentialId: string;
  wrappedKeyByDevice: string;
  deviceIv: string;
  webAuthnNotice?: string;
}> {
  const deviceId = generateSafeId('dev');
  let biometricType: 'webauthn' | 'passkey_local' = 'passkey_local';
  let credentialId = `local_${bytesToBase64(randomBytes(18))}`;
  let webAuthnNotice: string | undefined;

  const supported = await isPlatformBiometricSupported();
  if (supported) {
    try {
      const challenge = randomBytes(32);
      const userIdBytes = new TextEncoder().encode(uid);
      const credential = (await navigator.credentials.create({
        publicKey: {
          challenge: challenge.buffer,
          rp: {
            name: 'MasterSafeClouded_MasJoe',
            id: window.location.hostname,
          },
          user: {
            id: userIdBytes,
            name: email,
            displayName: deviceName,
          },
          pubKeyCredParams: [
            { type: 'public-key', alg: -7 }, // ES256
            { type: 'public-key', alg: -257 }, // RS256
          ],
          authenticatorSelection: {
            authenticatorAttachment: 'platform',
            userVerification: 'required',
            residentKey: 'preferred',
          },
          timeout: 60000,
          attestation: 'none',
        },
      })) as PublicKeyCredential | null;

      if (credential) {
        biometricType = 'webauthn';
        credentialId = bytesToBase64(new Uint8Array(credential.rawId));
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (msg.toLowerCase().includes('cancelled') || msg.toLowerCase().includes('abort')) {
        throw new Error('Pendaftaran biometrik dibatalkan oleh pengguna.');
      }
      // Embedded iframe or Permissions-Policy restriction fallback to hardware-isolated IndexedDB non-extractable key
      webAuthnNotice =
        'Sensor WebAuthn perangkat dibatasi oleh konteks frame pratinjau; kunci token perangkat lokal terisolasi (non-ekstrak) diaktifkan sebagai cadangan aman.';
    }
  } else {
    webAuthnNotice =
      'Authenticator biometrik platform tidak terdeteksi di browser ini; kunci token perangkat lokal terisolasi diaktifkan.';
  }

  // Generate a non-extractable device AES-GCM wrapping key stored solely in this device's IndexedDB
  const deviceKey = await crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 },
    false,
    ['wrapKey', 'unwrapKey']
  );
  await saveDeviceWrappingKey(deviceId, deviceKey);
  const { wrappedKeyBase64, ivBase64 } = await wrapDEK(dek, deviceKey);
  setLocalDeviceId(deviceId);

  return {
    deviceId,
    biometricType,
    credentialId,
    wrappedKeyByDevice: wrappedKeyBase64,
    deviceIv: ivBase64,
    webAuthnNotice,
  };
}

export async function unlockWithBiometricDevice(
  deviceId: string,
  credentialId: string,
  biometricType: 'webauthn' | 'passkey_local',
  wrappedKeyByDevice: string,
  deviceIv: string
): Promise<CryptoKey> {
  const deviceKey = await loadDeviceWrappingKey(deviceId);
  if (!deviceKey) {
    throw new Error('Kunci biometrik lokal tidak ditemukan di perangkat ini. Silakan buka dengan Sandi Utama.');
  }

  if (biometricType === 'webauthn' && window.PublicKeyCredential) {
    try {
      const challenge = randomBytes(32);
      const rawId = base64ToBytes(credentialId);
      const assertion = await navigator.credentials.get({
        publicKey: {
          challenge: challenge.buffer,
          rpId: window.location.hostname,
          allowCredentials: [
            {
              type: 'public-key',
              id: rawId.buffer,
              transports: ['internal'],
            },
          ],
          userVerification: 'required',
          timeout: 60000,
        },
      });
      if (!assertion) {
        throw new Error('Verifikasi biometrik tidak selesai.');
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new Error(`Verifikasi biometrik gagal: ${msg}`);
    }
  }

  return unwrapDEK(wrappedKeyByDevice, deviceIv, deviceKey);
}
