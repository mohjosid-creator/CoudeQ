import { randomBytes, sha256Hex } from './crypto';

const BASE32_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function generateTotpSecret(): string {
  const bytes = randomBytes(20); // 160 bits
  let bits = 0;
  let value = 0;
  let secret = '';
  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8) | bytes[i];
    bits += 8;
    while (bits >= 5) {
      secret += BASE32_CHARS[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    secret += BASE32_CHARS[(value << (5 - bits)) & 31];
  }
  return secret;
}

function decodeBase32(base32: string): Uint8Array<ArrayBuffer> {
  const clean = base32.toUpperCase().replace(/[^A-Z2-7]/g, '');
  const output: number[] = [];
  let bits = 0;
  let value = 0;
  for (let i = 0; i < clean.length; i++) {
    const idx = BASE32_CHARS.indexOf(clean[i]);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      output.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  const buffer = new ArrayBuffer(output.length);
  const result = new Uint8Array(buffer);
  result.set(output);
  return result;
}

export async function generateTotpCode(
  base32Secret: string,
  timestampMs = Date.now(),
  period = 30
): Promise<string> {
  const keyBytes = decodeBase32(base32Secret);
  const counter = Math.floor(timestampMs / 1000 / period);
  const counterBuffer = new ArrayBuffer(8);
  const counterView = new DataView(counterBuffer);
  const high = Math.floor(counter / 0x100000000);
  const low = counter >>> 0;
  counterView.setUint32(0, high, false);
  counterView.setUint32(4, low, false);

  const hmacKey = await crypto.subtle.importKey(
    'raw',
    keyBytes.buffer,
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign']
  );

  const signature = await crypto.subtle.sign('HMAC', hmacKey, counterBuffer);
  const hash = new Uint8Array(signature);
  const offset = hash[hash.length - 1] & 0x0f;
  const binary =
    ((hash[offset] & 0x7f) << 24) |
    ((hash[offset + 1] & 0xff) << 16) |
    ((hash[offset + 2] & 0xff) << 8) |
    (hash[offset + 3] & 0xff);

  const otp = binary % 1000000;
  return otp.toString().padStart(6, '0');
}

export async function verifyTotpCode(
  base32Secret: string,
  codeInput: string,
  windowSteps = 1
): Promise<boolean> {
  const cleanCode = codeInput.replace(/\s+/g, '');
  if (!/^\d{6}$/.test(cleanCode)) return false;
  const now = Date.now();
  for (let delta = -windowSteps; delta <= windowSteps; delta++) {
    const candidate = await generateTotpCode(base32Secret, now + delta * 30000);
    if (candidate === cleanCode) return true;
  }
  return false;
}

export function getTotpRemainingSeconds(period = 30): number {
  const seconds = Math.floor(Date.now() / 1000);
  return period - (seconds % period);
}

export function buildOtpAuthUri(
  secret: string,
  accountEmail: string,
  issuer = 'MasterSafeClouded_MasJoe'
): string {
  const label = encodeURIComponent(`${issuer}:${accountEmail}`);
  const params = new URLSearchParams({
    secret,
    issuer,
    algorithm: 'SHA1',
    digits: '6',
    period: '30',
  });
  return `otpauth://totp/${label}?${params.toString()}`;
}

export async function generateBackupCodes(count = 8): Promise<{
  plainCodes: string[];
  hashedCodes: string[];
}> {
  const plainCodes: string[] = [];
  const hashedCodes: string[] = [];
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  for (let i = 0; i < count; i++) {
    const rnd = randomBytes(8);
    let raw = '';
    for (let j = 0; j < 8; j++) {
      raw += alphabet[rnd[j] % alphabet.length];
    }
    const formatted = `${raw.slice(0, 4)}-${raw.slice(4, 8)}`;
    plainCodes.push(formatted);
    hashedCodes.push(await sha256Hex(`BACKUP2FA::${raw}`));
  }
  return { plainCodes, hashedCodes };
}

export async function hashBackupCodeInput(input: string): Promise<string> {
  const normalized = input.toUpperCase().replace(/[^A-Z0-9]/g, '');
  return sha256Hex(`BACKUP2FA::${normalized}`);
}
