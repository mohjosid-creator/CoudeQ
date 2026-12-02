import React, { useEffect, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  Fingerprint,
  KeyRound,
  Laptop,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import type { TrustedDeviceDoc, VaultConfigDoc } from '../types/vault';
import { QrCodeSvg } from './QrCodeSvg';
import {
  createRecoveryMaterial,
  deriveKEKFromRecoveryKey,
  encryptString,
  unwrapDEK,
} from '../lib/crypto';
import {
  buildOtpAuthUri,
  generateBackupCodes,
  generateTotpSecret,
  getTotpRemainingSeconds,
  verifyTotpCode,
} from '../lib/totp';
import {
  clearLocalDeviceId,
  detectDeviceLabel,
  detectPlatform,
  getLocalDeviceId,
  isPlatformBiometricSupported,
  registerBiometricDevice,
  removeDeviceWrappingKey,
} from '../lib/biometric';
import {
  recordAuditLog,
  registerTrustedDeviceDoc,
  removeTrustedDeviceDoc,
  updateVaultRecoveryWrap,
  updateVaultTotpConfig,
} from '../lib/vaultService';

interface SecurityCenterProps {
  uid: string;
  userEmail: string;
  dek: CryptoKey;
  vaultConfig: VaultConfigDoc;
  devices: TrustedDeviceDoc[];
}

export function SecurityCenter({
  uid,
  userEmail,
  dek,
  vaultConfig,
  devices,
}: SecurityCenterProps) {
  // 2FA TOTP Setup State
  const [setupSecret, setSetupSecret] = useState<string | null>(null);
  const [totpVerifyInput, setTotpVerifyInput] = useState('');
  const [remainingSec, setRemainingSec] = useState(getTotpRemainingSeconds());
  const [generatedBackupCodes, setGeneratedBackupCodes] = useState<string[] | null>(null);
  const [totpStatus, setTotpStatus] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);
  const [totpBusy, setTotpBusy] = useState(false);

  // Biometric Device Registration State
  const [deviceNameInput, setDeviceNameInput] = useState(detectDeviceLabel());
  const [platformBioSupported, setPlatformBioSupported] = useState<boolean | null>(null);
  const [bioStatus, setBioStatus] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);
  const [bioBusy, setBioBusy] = useState(false);

  // Offline Recovery Key State
  const [testRecoveryInput, setTestRecoveryInput] = useState('');
  const [rotatedRecoveryKey, setRotatedRecoveryKey] = useState<string | null>(null);
  const [rotatedFingerprint, setRotatedFingerprint] = useState<string | null>(null);
  const [recoveryStatus, setRecoveryStatus] = useState<{ type: 'ok' | 'err'; text: string } | null>(
    null
  );
  const [recoveryBusy, setRecoveryBusy] = useState(false);
  const [plateImgError, setPlateImgError] = useState(false);
  const [copiedKey, setCopiedKey] = useState(false);

  const localDeviceId = getLocalDeviceId();

  useEffect(() => {
    void isPlatformBiometricSupported().then(setPlatformBioSupported);
  }, []);

  useEffect(() => {
    if (!setupSecret) return;
    const timer = setInterval(() => {
      setRemainingSec(getTotpRemainingSeconds());
    }, 1000);
    return () => clearInterval(timer);
  }, [setupSecret]);

  // --- 2FA Handlers ---
  const handleStart2FASetup = () => {
    setTotpStatus(null);
    setGeneratedBackupCodes(null);
    setSetupSecret(generateTotpSecret());
    setTotpVerifyInput('');
  };

  const handleConfirm2FASetup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!setupSecret) return;
    setTotpStatus(null);
    setTotpBusy(true);
    try {
      const ok = await verifyTotpCode(setupSecret, totpVerifyInput);
      if (!ok) {
        setTotpStatus({
          type: 'err',
          text: 'Kode 6-digit tidak cocok. Pastikan waktu perangkat Anda sinkron.',
        });
        setTotpBusy(false);
        return;
      }
      const { ciphertext, iv } = await encryptString(dek, setupSecret, `${uid}:totp`);
      const { plainCodes, hashedCodes } = await generateBackupCodes(8);

      await updateVaultTotpConfig(uid, {
        totpEnabled: true,
        encryptedTotpSecret: ciphertext,
        totpIv: iv,
        backupCodesHashes: hashedCodes,
      });

      await recordAuditLog(
        uid,
        'totp_enable',
        'Otentikasi Dua Faktor (2FA TOTP) diaktifkan untuk brankas.',
        detectDeviceLabel()
      );

      setGeneratedBackupCodes(plainCodes);
      setSetupSecret(null);
      setTotpVerifyInput('');
      setTotpStatus({
        type: 'ok',
        text: 'Otentikasi Dua Faktor (2FA) aktif. Simpan 8 kode cadangan di bawah ini.',
      });
    } catch (err) {
      setTotpStatus({
        type: 'err',
        text: err instanceof Error ? err.message : 'Gagal mengaktifkan 2FA.',
      });
    } finally {
      setTotpBusy(false);
    }
  };

  const handleDisable2FA = async () => {
    setTotpBusy(true);
    setTotpStatus(null);
    try {
      await updateVaultTotpConfig(uid, {
        totpEnabled: false,
        encryptedTotpSecret: '',
        totpIv: '',
        backupCodesHashes: [],
      });
      await recordAuditLog(
        uid,
        'totp_disable',
        'Otentikasi Dua Faktor (2FA) dinonaktifkan oleh pemilik.',
        detectDeviceLabel()
      );
      setGeneratedBackupCodes(null);
      setTotpStatus({ type: 'ok', text: 'Otentikasi Dua Faktor (2FA) telah dinonaktifkan.' });
    } finally {
      setTotpBusy(false);
    }
  };

  // --- Biometric Handlers ---
  const handleRegisterCurrentDevice = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!deviceNameInput.trim()) return;
    setBioStatus(null);
    setBioBusy(true);
    try {
      const reg = await registerBiometricDevice(uid, userEmail, deviceNameInput.trim(), dek);
      await registerTrustedDeviceDoc(uid, reg.deviceId, {
        deviceName: deviceNameInput.trim(),
        platform: detectPlatform(),
        biometricType: reg.biometricType,
        credentialId: reg.credentialId,
        wrappedKeyByDevice: reg.wrappedKeyByDevice,
        deviceIv: reg.deviceIv,
      });
      await recordAuditLog(
        uid,
        'biometric_add',
        `Perangkat "${deviceNameInput.trim()}" didaftarkan untuk akses cepat biometrik.`,
        detectDeviceLabel()
      );
      setBioStatus({
        type: 'ok',
        text: reg.webAuthnNotice
          ? `Perangkat terdaftar. ${reg.webAuthnNotice}`
          : 'Biometrik perangkat berhasil didaftarkan untuk akses cepat.',
      });
    } catch (err) {
      setBioStatus({
        type: 'err',
        text: err instanceof Error ? err.message : 'Gagal mendaftarkan biometrik perangkat.',
      });
    } finally {
      setBioBusy(false);
    }
  };

  const handleRevokeDevice = async (device: TrustedDeviceDoc) => {
    await removeTrustedDeviceDoc(uid, device.id);
    if (device.id === localDeviceId) {
      await removeDeviceWrappingKey(device.id);
      clearLocalDeviceId();
    }
    await recordAuditLog(
      uid,
      'biometric_revoke',
      `Akses biometrik perangkat "${device.deviceName}" dicabut.`,
      detectDeviceLabel()
    );
  };

  // --- Offline Recovery Key Handlers ---
  const handleVerifyRecoveryKey = async (e: React.FormEvent) => {
    e.preventDefault();
    setRecoveryStatus(null);
    setRecoveryBusy(true);
    try {
      const kek = await deriveKEKFromRecoveryKey(testRecoveryInput);
      await unwrapDEK(vaultConfig.wrappedKeyByRecovery, vaultConfig.recoveryIv, kek);
      setRecoveryStatus({
        type: 'ok',
        text: 'Terverifikasi! Kunci Enkripsi Darurat Offline Anda cocok dan valid untuk memulihkan brankas.',
      });
      setTestRecoveryInput('');
    } catch {
      setRecoveryStatus({
        type: 'err',
        text: 'Kunci Darurat tidak cocok dengan brankas ini. Pertimbangkan untuk membuat kunci darurat baru.',
      });
    } finally {
      setRecoveryBusy(false);
    }
  };

  const handleRotateRecoveryKey = async () => {
    setRecoveryStatus(null);
    setRecoveryBusy(true);
    try {
      const material = await createRecoveryMaterial(dek);
      await updateVaultRecoveryWrap(uid, {
        wrappedKeyByRecovery: material.wrappedKeyByRecovery,
        recoveryIv: material.recoveryIv,
        recoveryKeyFingerprint: material.recoveryKeyFingerprint,
      });
      await recordAuditLog(
        uid,
        'recovery_used',
        `Kunci Enkripsi Darurat Offline diperbarui (ID: ${material.recoveryKeyFingerprint.slice(0, 8)}).`,
        detectDeviceLabel()
      );
      setRotatedRecoveryKey(material.recoveryKeyDisplay);
      setRotatedFingerprint(material.recoveryKeyFingerprint);
      setRecoveryStatus({
        type: 'ok',
        text: 'Kunci Darurat Offline baru berhasil dibuat. Unduh atau catat kunci baru ini sekarang.',
      });
    } finally {
      setRecoveryBusy(false);
    }
  };

  const downloadRecoveryFile = (key: string, fp: string) => {
    const content = [
      'MasterSafeClouded_MasJoe — KUNCI ENKRIPSI DARURAT OFFLINE',
      `Akun       : ${userEmail}`,
      `Sidik Jari : ${fp}`,
      `Tanggal    : ${new Date().toLocaleString('id-ID')}`,
      '',
      `KUNCI      : ${key}`,
    ].join('\n');
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `MasterSafeClouded_MasJoe_Recovery_${fp.slice(0, 8)}.txt`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-8">
      <div className="space-y-1">
        <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-50">
          Pusat Keamanan, 2FA & Biometrik
        </h1>
        <p className="text-sm text-slate-600 dark:text-slate-400">
          Kelola Otentikasi Dua Faktor (TOTP), akses cepat biometrik lintas perangkat, dan Kunci Darurat Offline.
        </p>
      </div>

      {/* Section 1: Two-Factor Authentication (2FA TOTP) */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              {vaultConfig.totpEnabled ? (
                <ShieldCheck className="w-5 h-5 text-emerald-600 dark:text-emerald-400" />
              ) : (
                <ShieldAlert className="w-5 h-5 text-amber-600 dark:text-amber-400" />
              )}
              <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-slate-100">
                Otentikasi Dua Faktor (2FA TOTP)
              </h2>
            </div>
            <p className="text-xs text-slate-600 dark:text-slate-400">
              {vaultConfig.totpEnabled
                ? `Aktif · ${vaultConfig.backupCodesHashes.length} kode cadangan satu kali tersisa.`
                : 'Lindungi proses pembukaan brankas dengan kode 6-digit dari Google Authenticator atau Authy.'}
            </p>
          </div>

          {!vaultConfig.totpEnabled && !setupSecret && (
            <button
              type="button"
              onClick={handleStart2FASetup}
              className="px-4 py-2 rounded-lg bg-teal-600 hover:bg-teal-700 text-white text-xs font-semibold whitespace-nowrap shrink-0"
            >
              Aktifkan 2FA Sekarang
            </button>
          )}

          {vaultConfig.totpEnabled && (
            <button
              type="button"
              disabled={totpBusy}
              onClick={handleDisable2FA}
              className="px-4 py-2 rounded-lg border border-rose-300 dark:border-rose-800 text-rose-700 dark:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-950/50 text-xs font-semibold whitespace-nowrap shrink-0"
            >
              Nonaktifkan 2FA
            </button>
          )}
        </div>

        {setupSecret && (
          <div className="pt-4 border-t border-slate-200 dark:border-slate-800 grid grid-cols-1 md:grid-cols-12 gap-6 items-start">
            <div className="md:col-span-5 flex flex-col items-center space-y-3">
              <QrCodeSvg value={buildOtpAuthUri(setupSecret, userEmail)} size={184} />
              <div className="text-center space-y-1">
                <p className="text-[11px] text-slate-500 dark:text-slate-400">
                  Kunci Rahasia Manual (Base32)
                </p>
                <p className="font-mono text-xs font-semibold text-slate-800 dark:text-slate-200 select-all">
                  {setupSecret}
                </p>
              </div>
            </div>

            <form onSubmit={handleConfirm2FASetup} className="md:col-span-7 space-y-4">
              <div className="space-y-1">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Pindai Kode QR & Verifikasi
                </h3>
                <p className="text-xs text-slate-600 dark:text-slate-400">
                  Buka aplikasi authenticator di ponsel Anda, pindai kode QR di samping, lalu masukkan kode 6-digit yang muncul.
                </p>
              </div>

              <div>
                <div className="flex items-center justify-between text-xs mb-1.5">
                  <label className="font-medium text-slate-700 dark:text-slate-300">
                    Kode Verifikasi 6-Digit
                  </label>
                  <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
                    Rotasi dalam {remainingSec}s
                  </span>
                </div>
                <input
                  type="text"
                  required
                  value={totpVerifyInput}
                  onChange={(e) => setTotpVerifyInput(e.target.value)}
                  placeholder="000000"
                  className="w-full max-w-xs px-3.5 py-2.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono text-base tracking-widest focus:outline-none focus:ring-2 focus:ring-teal-500"
                />
              </div>

              <div className="flex items-center gap-3">
                <button
                  type="submit"
                  disabled={totpBusy || totpVerifyInput.trim().length < 6}
                  className="px-4 py-2 rounded-lg bg-teal-600 hover:bg-teal-700 disabled:opacity-50 text-white text-xs font-semibold"
                >
                  {totpBusy ? 'Memverifikasi...' : 'Verifikasi & Aktifkan 2FA'}
                </button>
                <button
                  type="button"
                  onClick={() => setSetupSecret(null)}
                  className="px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-medium text-slate-600 dark:text-slate-300"
                >
                  Batal
                </button>
              </div>
            </form>
          </div>
        )}

        {generatedBackupCodes && (
          <div className="p-4 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                Kode Cadangan 2FA Satu Kali
              </span>
              <button
                type="button"
                onClick={() => {
                  const blob = new Blob([generatedBackupCodes.join('\n')], { type: 'text/plain' });
                  const url = URL.createObjectURL(blob);
                  const a = document.createElement('a');
                  a.href = url;
                  a.download = 'MasterSafeClouded_MasJoe_2FA_BackupCodes.txt';
                  a.click();
                  URL.revokeObjectURL(url);
                }}
                className="inline-flex items-center gap-1.5 text-xs font-medium text-teal-700 dark:text-teal-400 hover:underline"
              >
                <Download className="w-3.5 h-3.5" />
                Unduh Kode
              </button>
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
              {generatedBackupCodes.map((code) => (
                <div
                  key={code}
                  className="px-3 py-1.5 rounded bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 font-mono text-xs text-center text-slate-800 dark:text-slate-200 select-all"
                >
                  {code}
                </div>
              ))}
            </div>
          </div>
        )}

        {totpStatus && (
          <p
            className={`text-xs font-medium ${
              totpStatus.type === 'ok'
                ? 'text-emerald-600 dark:text-emerald-400'
                : 'text-rose-600 dark:text-rose-400'
            }`}
          >
            {totpStatus.text}
          </p>
        )}
      </section>

      {/* Section 2: Biometric Integration per Device */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <Fingerprint className="w-5 h-5 text-teal-600 dark:text-teal-400" />
            <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-slate-100">
              Integrasi Biometrik & Perangkat Terpercaya
            </h2>
          </div>
          <p className="text-xs text-slate-600 dark:text-slate-400">
            Daftarkan sidik jari, Face ID, atau Windows Hello pada tiap perangkat untuk membuka brankas lebih cepat tanpa mengetik ulang Sandi Utama.
          </p>
        </div>

        <form
          onSubmit={handleRegisterCurrentDevice}
          className="flex flex-col sm:flex-row items-stretch sm:items-end gap-3"
        >
          <div className="flex-1">
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
              Nama Perangkat Ini ({platformBioSupported ? 'Biometrik Platform Tersedia' : 'Mode Token Lokal'})
            </label>
            <input
              type="text"
              required
              maxLength={120}
              value={deviceNameInput}
              onChange={(e) => setDeviceNameInput(e.target.value)}
              className="w-full px-3.5 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-sm focus:outline-none focus:ring-2 focus:ring-teal-500"
            />
          </div>
          <button
            type="submit"
            disabled={bioBusy}
            className="inline-flex items-center justify-center gap-2 px-4 py-2 rounded-lg bg-teal-600 hover:bg-teal-700 disabled:opacity-50 text-white text-xs font-semibold whitespace-nowrap shrink-0"
          >
            <Fingerprint className="w-4 h-4" />
            {bioBusy ? 'Mendaftarkan...' : 'Daftarkan Biometrik Perangkat Ini'}
          </button>
        </form>

        {bioStatus && (
          <p
            className={`text-xs font-medium ${
              bioStatus.type === 'ok'
                ? 'text-emerald-600 dark:text-emerald-400'
                : 'text-rose-600 dark:text-rose-400'
            }`}
          >
            {bioStatus.text}
          </p>
        )}

        <div className="border-t border-slate-200 dark:border-slate-800 pt-4 space-y-2">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Perangkat Tersinkronisasi ({devices.length})
          </div>
          {devices.length === 0 ? (
            <p className="text-xs text-slate-500 dark:text-slate-400 py-2">
              Belum ada perangkat biometrik yang didaftarkan.
            </p>
          ) : (
            <div className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {devices.map((dev) => {
                const isCurrent = dev.id === localDeviceId;
                const lastSync = dev.lastSyncAt?.toDate ? dev.lastSyncAt.toDate() : new Date();
                return (
                  <div
                    key={dev.id}
                    className="py-3 flex items-center justify-between gap-4"
                  >
                    <div className="flex items-center gap-3 min-w-0">
                      <Laptop className="w-4 h-4 text-slate-400 shrink-0" />
                      <div className="min-w-0">
                        <div className="text-sm font-medium text-slate-900 dark:text-slate-100 truncate">
                          {dev.deviceName} {isCurrent ? '(Perangkat Ini)' : ''}
                        </div>
                        <div className="text-xs text-slate-500 dark:text-slate-400 flex flex-wrap items-center gap-2">
                          <span>{dev.platform}</span>
                          <span aria-hidden="true">·</span>
                          <span>
                            {dev.biometricType === 'webauthn'
                              ? 'WebAuthn Biometrik'
                              : 'Token Perangkat Terisolasi'}
                          </span>
                          <span aria-hidden="true">·</span>
                          <span className="font-mono tabular-nums">
                            Sinkron: {lastSync.toLocaleDateString('id-ID')}
                          </span>
                        </div>
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => handleRevokeDevice(dev)}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-rose-50 dark:hover:bg-rose-950/50 text-xs font-medium text-slate-600 hover:text-rose-600 dark:text-slate-300 dark:hover:text-rose-400 whitespace-nowrap shrink-0"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                      Cabut
                    </button>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </section>

      {/* Section 3: Offline Emergency Recovery Key */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="grid grid-cols-1 lg:grid-cols-12 items-stretch">
          <div className="lg:col-span-7 p-6 space-y-5">
            <div className="space-y-1">
              <div className="flex items-center gap-2">
                <KeyRound className="w-5 h-5 text-teal-600 dark:text-teal-400" />
                <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-slate-100">
                  Kunci Enkripsi Darurat Offline
                </h2>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-400">
                Sidik Jari Kunci Aktif:{' '}
                <span className="font-mono font-semibold text-slate-800 dark:text-slate-200">
                  {vaultConfig.recoveryKeyFingerprint}
                </span>
              </p>
            </div>

            <form onSubmit={handleVerifyRecoveryKey} className="space-y-3">
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Uji Kecocokan Kunci Darurat Offline Anda
              </label>
              <div className="flex flex-col sm:flex-row gap-2">
                <input
                  type="text"
                  required
                  value={testRecoveryInput}
                  onChange={(e) => setTestRecoveryInput(e.target.value)}
                  placeholder="MSJ-XXXX-XXXX-XXXX-..."
                  className="flex-1 px-3.5 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono text-xs focus:outline-none focus:ring-2 focus:ring-teal-500"
                />
                <button
                  type="submit"
                  disabled={recoveryBusy}
                  className="px-4 py-2 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-semibold whitespace-nowrap shrink-0"
                >
                  Uji Kunci
                </button>
              </div>
            </form>

            <div className="pt-2 border-t border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
              <span className="text-xs text-slate-500 dark:text-slate-400">
                Kehilangan salinan offline? Buat Kunci Darurat baru sementara brankas masih terbuka.
              </span>
              <button
                type="button"
                disabled={recoveryBusy}
                onClick={handleRotateRecoveryKey}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 hover:bg-slate-800 dark:hover:bg-slate-200 text-xs font-semibold whitespace-nowrap"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                Buat Kunci Darurat Baru
              </button>
            </div>

            {rotatedRecoveryKey && rotatedFingerprint && (
              <div className="p-4 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 space-y-3">
                <div className="font-mono text-xs font-semibold text-teal-700 dark:text-teal-300 break-all select-all">
                  {rotatedRecoveryKey}
                </div>
                <div className="flex items-center gap-3">
                  <button
                    type="button"
                    onClick={() => {
                      void navigator.clipboard.writeText(rotatedRecoveryKey);
                      setCopiedKey(true);
                      setTimeout(() => setCopiedKey(false), 2000);
                    }}
                    className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 hover:underline"
                  >
                    {copiedKey ? <Check className="w-3.5 h-3.5 text-teal-600" /> : <Copy className="w-3.5 h-3.5" />}
                    {copiedKey ? 'Tersalin' : 'Salin'}
                  </button>
                  <button
                    type="button"
                    onClick={() => downloadRecoveryFile(rotatedRecoveryKey, rotatedFingerprint)}
                    className="inline-flex items-center gap-1.5 text-xs font-medium text-teal-700 dark:text-teal-400 hover:underline"
                  >
                    <Download className="w-3.5 h-3.5" />
                    Unduh File Pemulihan (.txt)
                  </button>
                </div>
              </div>
            )}

            {recoveryStatus && (
              <p
                className={`text-xs font-medium ${
                  recoveryStatus.type === 'ok'
                    ? 'text-emerald-600 dark:text-emerald-400'
                    : 'text-rose-600 dark:text-rose-400'
                }`}
              >
                {recoveryStatus.text}
              </p>
            )}
          </div>

          <div className="lg:col-span-5 bg-slate-900 min-h-[200px] relative">
            {!plateImgError ? (
              <img
                src="/src/assets/images/offline_key_plate_1796175957566.jpg"
                alt="Pelat Kunci Pemulihan Darurat Offline"
                referrerPolicy="no-referrer"
                onError={() => setPlateImgError(true)}
                className="w-full h-full object-cover"
              />
            ) : (
              <div className="w-full h-full bg-gradient-to-br from-slate-900 to-slate-800 flex items-center justify-center p-6 text-center">
                <KeyRound className="w-10 h-10 text-teal-400" />
              </div>
            )}
            <div className="absolute inset-0 bg-gradient-to-t from-black/80 via-black/30 to-transparent flex items-end p-5">
              <p className="text-xs text-slate-200 leading-relaxed">
                Simpan kunci darurat terpisah dari perangkat utama untuk pemulihan akun tanpa kehilangan data.
              </p>
            </div>
          </div>
        </div>
      </section>
    </div>
  );
}
