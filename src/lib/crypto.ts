import type { VaultCategory } from '../types/vault';

export const PBKDF2_ITERATIONS = 310000;
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

export function base64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  const binary = atob(b64);
  const buffer = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  const buffer = new ArrayBuffer(length);
  const bytes = new Uint8Array(buffer);
  crypto.getRandomValues(bytes);
  return bytes;
}

export function generateSafeId(prefix = 'id'): string {
  const bytes = randomBytes(12);
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return `${prefix}_${hex}`;
}

export async function sha256Hex(input: string | Uint8Array): Promise<string> {
  const data = typeof input === 'string' ? new TextEncoder().encode(input) : input;
  const copy = new Uint8Array(new ArrayBuffer(data.byteLength));
  copy.set(data);
  const hashBuffer = await crypto.subtle.digest('SHA-256', copy.buffer);
  return Array.from(new Uint8Array(hashBuffer), (b) => b.toString(16).padStart(2, '0')).join('');
}

export async function generateDEK(): Promise<CryptoKey> {
  return crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt']
  );
}

export async function exportDEKRaw(dek: CryptoKey): Promise<Uint8Array<ArrayBuffer>> {
  const raw = await crypto.subtle.exportKey('raw', dek);
  const copy = new Uint8Array(new ArrayBuffer(raw.byteLength));
  copy.set(new Uint8Array(raw));
  return copy;
}

export async function importDEKRaw(rawBytes: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    'raw',
    rawBytes.buffer,
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt']
  );
}

export async function deriveKEKFromPassphrase(
  passphrase: string,
  saltBase64: string,
  iterations = PBKDF2_ITERATIONS
): Promise<CryptoKey> {
  const encoder = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    encoder.encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey']
  );
  const salt = base64ToBytes(saltBase64);
  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: salt.buffer,
      iterations,
      hash: 'SHA-256',
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['wrapKey', 'unwrapKey', 'encrypt', 'decrypt']
  );
}

export async function wrapDEK(
  dek: CryptoKey,
  wrappingKey: CryptoKey
): Promise<{ wrappedKeyBase64: string; ivBase64: string }> {
  const iv = randomBytes(12);
  const wrapped = await crypto.subtle.wrapKey('raw', dek, wrappingKey, {
    name: 'AES-GCM',
    iv: iv.buffer,
  });
  return {
    wrappedKeyBase64: bytesToBase64(new Uint8Array(wrapped)),
    ivBase64: bytesToBase64(iv),
  };
}

export async function unwrapDEK(
  wrappedKeyBase64: string,
  ivBase64: string,
  wrappingKey: CryptoKey
): Promise<CryptoKey> {
  const wrappedBytes = base64ToBytes(wrappedKeyBase64);
  const iv = base64ToBytes(ivBase64);
  return crypto.subtle.unwrapKey(
    'raw',
    wrappedBytes.buffer,
    wrappingKey,
    { name: 'AES-GCM', iv: iv.buffer },
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt']
  );
}

function encodeBase32(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let output = '';
  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8) | bytes[i];
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

export function normalizeRecoveryKey(input: string): string {
  return input
    .toUpperCase()
    .replace(/^MSJ-/, '')
    .replace(/[^A-Z2-7]/g, '');
}

export function formatRecoveryKey(rawBase32: string): string {
  const clean = normalizeRecoveryKey(rawBase32);
  const groups = clean.match(/.{1,4}/g) || [];
  return `MSJ-${groups.join('-')}`;
}

export async function deriveKEKFromRecoveryKey(recoveryInput: string): Promise<CryptoKey> {
  const normalized = normalizeRecoveryKey(recoveryInput);
  if (normalized.length < 24) {
    throw new Error('Format Kunci Darurat Offline tidak valid.');
  }
  const encoder = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    encoder.encode(`MasterSafeClouded_MasJoe::Recovery::${normalized}`),
    'PBKDF2',
    false,
    ['deriveKey']
  );
  const domainSalt = encoder.encode('MasterSafeClouded_MasJoe_OfflineRecovery_v1');
  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: domainSalt,
      iterations: 150000,
      hash: 'SHA-256',
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['wrapKey', 'unwrapKey']
  );
}

export async function createRecoveryMaterial(dek: CryptoKey): Promise<{
  recoveryKeyDisplay: string;
  wrappedKeyByRecovery: string;
  recoveryIv: string;
  recoveryKeyFingerprint: string;
}> {
  const secretBytes = randomBytes(20); // 160-bit entropy = 32 Base32 chars
  const base32 = encodeBase32(secretBytes);
  const recoveryKeyDisplay = formatRecoveryKey(base32);
  const recoveryKEK = await deriveKEKFromRecoveryKey(recoveryKeyDisplay);
  const { wrappedKeyBase64, ivBase64 } = await wrapDEK(dek, recoveryKEK);
  const fullHash = await sha256Hex(`FP::${base32}`);
  const recoveryKeyFingerprint = fullHash.slice(0, 16).toUpperCase();
  return {
    recoveryKeyDisplay,
    wrappedKeyByRecovery: wrappedKeyBase64,
    recoveryIv: ivBase64,
    recoveryKeyFingerprint,
  };
}

export async function encryptJSON<T>(
  dek: CryptoKey,
  data: T,
  aadContext: string
): Promise<{ ciphertext: string; iv: string; sizeBytes: number }> {
  const json = JSON.stringify(data);
  const plaintextBytes = new TextEncoder().encode(json);
  const iv = randomBytes(12);
  const aad = new TextEncoder().encode(aadContext);
  const encrypted = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: iv.buffer,
      additionalData: aad,
    },
    dek,
    plaintextBytes
  );
  const ciphertext = bytesToBase64(new Uint8Array(encrypted));
  return {
    ciphertext,
    iv: bytesToBase64(iv),
    sizeBytes: plaintextBytes.byteLength,
  };
}

export async function decryptJSON<T>(
  dek: CryptoKey,
  ciphertextBase64: string,
  ivBase64: string,
  aadContext: string
): Promise<T> {
  const ciphertext = base64ToBytes(ciphertextBase64);
  const iv = base64ToBytes(ivBase64);
  const aad = new TextEncoder().encode(aadContext);
  const decrypted = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: iv.buffer,
      additionalData: aad,
    },
    dek,
    ciphertext.buffer
  );
  const json = new TextDecoder().decode(decrypted);
  return JSON.parse(json) as T;
}

export async function encryptString(
  dek: CryptoKey,
  plaintext: string,
  aadContext: string
): Promise<{ ciphertext: string; iv: string }> {
  const bytes = new TextEncoder().encode(plaintext);
  const iv = randomBytes(12);
  const aad = new TextEncoder().encode(aadContext);
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv.buffer, additionalData: aad },
    dek,
    bytes
  );
  return {
    ciphertext: bytesToBase64(new Uint8Array(encrypted)),
    iv: bytesToBase64(iv),
  };
}

export async function decryptString(
  dek: CryptoKey,
  ciphertextBase64: string,
  ivBase64: string,
  aadContext: string
): Promise<string> {
  const ciphertext = base64ToBytes(ciphertextBase64);
  const iv = base64ToBytes(ivBase64);
  const aad = new TextEncoder().encode(aadContext);
  const decrypted = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: iv.buffer, additionalData: aad },
    dek,
    ciphertext.buffer
  );
  return new TextDecoder().decode(decrypted);
}

export function calculateSecretStrength(secret: string, category: VaultCategory): number {
  if (!secret || secret.trim().length === 0) return 10;
  if (category === 'note') {
    return secret.trim().length >= 24 ? 90 : 72;
  }
  let score = 0;
  const len = secret.length;
  score += Math.min(45, len * 2.5);
  if (/[a-z]/.test(secret)) score += 12;
  if (/[A-Z]/.test(secret)) score += 14;
  if (/[0-9]/.test(secret)) score += 14;
  if (/[^a-zA-Z0-9]/.test(secret)) score += 15;
  const uniqueChars = new Set(secret).size;
  if (uniqueChars < Math.min(6, len)) score -= 20;
  if (/^(password|123456|qwerty|admin|letmein)/i.test(secret)) score = Math.min(score, 20);
  return Math.max(5, Math.min(100, Math.round(score)));
}

export function generateStrongPassword(length = 20, includeSymbols = true): string {
  const lower = 'abcdefghijkmnopqrstuvwxyz';
  const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
  const digits = '23456789';
  const symbols = '!@#$%^&*()-_=+[]{}';
  const pool = lower + upper + digits + (includeSymbols ? symbols : '');
  const rnd = randomBytes(length);
  const chars: string[] = [];
  for (let i = 0; i < length; i++) {
    chars.push(pool[rnd[i] % pool.length]);
  }
  // Ensure at least one of each required class
  if (length >= 4) {
    const r = randomBytes(4);
    chars[0] = lower[r[0] % lower.length];
    chars[1] = upper[r[1] % upper.length];
    chars[2] = digits[r[2] % digits.length];
    if (includeSymbols) chars[3] = symbols[r[3] % symbols.length];
    // Shuffle Fisher-Yates
    const s = randomBytes(length);
    for (let i = length - 1; i > 0; i--) {
      const j = s[i] % (i + 1);
      const tmp = chars[i];
      chars[i] = chars[j];
      chars[j] = tmp;
    }
  }
  return chars.join('');
}
