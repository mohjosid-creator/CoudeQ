import React, { useState } from 'react';
import type { User } from 'firebase/auth';
import {
  Check,
  Copy,
  Download,
  Eye,
  EyeOff,
  Fingerprint,
  KeyRound,
  Lock,
  ShieldCheck,
  Smartphone,
  Sun,
  Moon,
  Monitor,
} from 'lucide-react';
import type { ThemePreference, TrustedDeviceDoc, VaultConfigDoc } from '../types/vault';
import {
  bytesToBase64,
  createRecoveryMaterial,
  decryptString,
  deriveKEKFromPassphrase,
  deriveKEKFromRecoveryKey,
  generateDEK,
  PBKDF2_ITERATIONS,
  randomBytes,
  unwrapDEK,
  wrapDEK,
} from '../lib/crypto';
import { hashBackupCodeInput, verifyTotpCode } from '../lib/totp';
import { detectDeviceLabel, getLocalDeviceId, unlockWithBiometricDevice } from '../lib/biometric';
import {
  consumeBackupCodeHash,
  createVaultConfig,
  recordAuditLog,
  touchTrustedDeviceSync,
  updateVaultPassphraseWrap,
} from '../lib/vaultService';

interface VaultAuthGateProps {
  user: User | null;
  authLoading: boolean;
  vaultConfig: VaultConfigDoc | null;
  configLoading: boolean;
  devices: TrustedDeviceDoc[];
  themePreference: ThemePreference;
  onChangeTheme: (pref: ThemePreference) => void;
  onSignInGoogle: () => Promise<void>;
  onSignOut: () => Promise<void>;
  onUnlocked: (dek: CryptoKey) => void;
}

type UnlockMode = 'passphrase' | 'recovery';

export function VaultAuthGate({
  user,
  authLoading,
  vaultConfig,
  configLoading,
  devices,
  themePreference,
  onChangeTheme,
  onSignInGoogle,
  onSignOut,
  onUnlocked,
}: VaultAuthGateProps) {
  const [passphrase, setPassphrase] = useState('');
  const [confirmPassphrase, setConfirmPassphrase] = useState('');
  const [showPassphrase, setShowPassphrase] = useState(false);

  const [unlockMode, setUnlockMode] = useState<UnlockMode>('passphrase');
  const [recoveryInput, setRecoveryInput] = useState('');
  const [newPassphrase, setNewPassphrase] = useState('');
  const [confirmNewPassphrase, setConfirmNewPassphrase] = useState('');

  // 2FA challenge state (after DEK unwrapped, before entering workspace)
  const [pendingDek, setPendingDek] = useState<CryptoKey | null>(null);
  const [totpCode, setTotpCode] = useState('');
  const [useBackupCode, setUseBackupCode] = useState(false);

  // First-time setup recovery key confirmation step
  const [generatedRecoveryKey, setGeneratedRecoveryKey] = useState<string | null>(null);
  const [generatedFingerprint, setGeneratedFingerprint] = useState<string | null>(null);
  const [pendingInitDek, setPendingInitDek] = useState<CryptoKey | null>(null);
  const [recoveryDownloaded, setRecoveryDownloaded] = useState(false);
  const [copiedRecovery, setCopiedRecovery] = useState(false);

  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [imgError, setImgError] = useState(false);

  const localDeviceId = getLocalDeviceId();
  const matchedLocalDevice = devices.find((d) => d.id === localDeviceId) ?? null;

  const handleDownloadRecoveryKit = (recoveryKey: string, fingerprint: string, email: string) => {
    const content = [
      '====================================================================',
      'MasterSafeClouded_MasJoe — KUNCI ENKRIPSI DARURAT OFFLINE',
      '====================================================================',
      '',
      `Akun Terkait     : ${email}`,
      `Sidik Jari Kunci : ${fingerprint}`,
      `Dibuat Pada      : ${new Date().toLocaleString('id-ID')}`,
      '',
      'KUNCI PEMULIHAN DARURAT:',
      recoveryKey,
      '',
      'PETUNJUK KEAMANAN:',
      '1. Simpan dokumen ini secara offline (cetak atau simpan di USB terpisah).',
      '2. Jangan unggah kunci ini ke cloud atau bagikan kepada siapa pun.',
      '3. Gunakan kunci ini apabila Anda lupa Sandi Utama brankas Anda.',
      '====================================================================',
    ].join('\n');

    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `MasterSafeClouded_MasJoe_RecoveryKey_${fingerprint.slice(0, 8)}.txt`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    setRecoveryDownloaded(true);
  };

  const handleCreateVault = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user) return;
    setErrorMsg(null);

    if (passphrase.length < 10) {
      setErrorMsg('Sandi Utama minimal 10 karakter untuk keamanan enkripsi tingkat lanjut.');
      return;
    }
    if (passphrase !== confirmPassphrase) {
      setErrorMsg('Konfirmasi Sandi Utama tidak cocok.');
      return;
    }

    setBusy(true);
    try {
      const dek = await generateDEK();
      const salt = randomBytes(16);
      const saltBase64 = bytesToBase64(salt);
      const kek = await deriveKEKFromPassphrase(passphrase, saltBase64, PBKDF2_ITERATIONS);
      const { wrappedKeyBase64: wrappedKeyByPassphrase, ivBase64: passphraseIv } = await wrapDEK(
        dek,
        kek
      );
      const recovery = await createRecoveryMaterial(dek);

      await createVaultConfig(user.uid, {
        saltBase64,
        pbkdf2Iterations: PBKDF2_ITERATIONS,
        wrappedKeyByPassphrase,
        passphraseIv,
        wrappedKeyByRecovery: recovery.wrappedKeyByRecovery,
        recoveryIv: recovery.recoveryIv,
        recoveryKeyFingerprint: recovery.recoveryKeyFingerprint,
        totpEnabled: false,
        encryptedTotpSecret: '',
        totpIv: '',
        backupCodesHashes: [],
      });

      await recordAuditLog(
        user.uid,
        'vault_init',
        'Brankas terenkripsi AES-256-GCM dan Kunci Darurat Offline berhasil dibuat.',
        detectDeviceLabel()
      );

      setGeneratedRecoveryKey(recovery.recoveryKeyDisplay);
      setGeneratedFingerprint(recovery.recoveryKeyFingerprint);
      setPendingInitDek(dek);
      setPassphrase('');
      setConfirmPassphrase('');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Gagal membuat brankas terenkripsi.');
    } finally {
      setBusy(false);
    }
  };

  const finishUnlockWithTotpCheck = async (dek: CryptoKey) => {
    if (!user || !vaultConfig) return;
    if (vaultConfig.totpEnabled && vaultConfig.encryptedTotpSecret) {
      setPendingDek(dek);
      setErrorMsg(null);
      return;
    }
    await recordAuditLog(
      user.uid,
      'vault_unlock',
      'Brankas dibuka dengan Sandi Utama.',
      detectDeviceLabel()
    );
    onUnlocked(dek);
  };

  const handleUnlockPassphrase = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user || !vaultConfig) return;
    setErrorMsg(null);
    setBusy(true);
    try {
      const kek = await deriveKEKFromPassphrase(
        passphrase,
        vaultConfig.saltBase64,
        vaultConfig.pbkdf2Iterations
      );
      const dek = await unwrapDEK(
        vaultConfig.wrappedKeyByPassphrase,
        vaultConfig.passphraseIv,
        kek
      );
      setPassphrase('');
      await finishUnlockWithTotpCheck(dek);
    } catch {
      setErrorMsg('Sandi Utama salah atau gagal mendekripsi kunci brankas.');
    } finally {
      setBusy(false);
    }
  };

  const handleBiometricUnlock = async () => {
    if (!user || !vaultConfig || !matchedLocalDevice) return;
    setErrorMsg(null);
    setBusy(true);
    try {
      const dek = await unlockWithBiometricDevice(
        matchedLocalDevice.id,
        matchedLocalDevice.credentialId,
        matchedLocalDevice.biometricType,
        matchedLocalDevice.wrappedKeyByDevice,
        matchedLocalDevice.deviceIv
      );
      await touchTrustedDeviceSync(user.uid, matchedLocalDevice.id, matchedLocalDevice.deviceName);
      if (vaultConfig.totpEnabled && vaultConfig.encryptedTotpSecret) {
        setPendingDek(dek);
      } else {
        await recordAuditLog(
          user.uid,
          'vault_unlock',
          `Brankas dibuka cepat via biometrik (${matchedLocalDevice.deviceName}).`,
          detectDeviceLabel()
        );
        onUnlocked(dek);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Otentikasi biometrik gagal.');
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyTotp = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user || !vaultConfig || !pendingDek) return;
    setErrorMsg(null);
    setBusy(true);
    try {
      if (useBackupCode) {
        const hashed = await hashBackupCodeInput(totpCode);
        const idx = vaultConfig.backupCodesHashes.indexOf(hashed);
        if (idx === -1) {
          setErrorMsg('Kode cadangan 2FA tidak valid atau sudah digunakan.');
          setBusy(false);
          return;
        }
        const remaining = vaultConfig.backupCodesHashes.filter((_, i) => i !== idx);
        await consumeBackupCodeHash(user.uid, remaining);
        await recordAuditLog(
          user.uid,
          'totp_verify',
          'Verifikasi 2FA berhasil menggunakan kode cadangan satu kali.',
          detectDeviceLabel()
        );
        onUnlocked(pendingDek);
      } else {
        const secret = await decryptString(
          pendingDek,
          vaultConfig.encryptedTotpSecret,
          vaultConfig.totpIv,
          `${user.uid}:totp`
        );
        const valid = await verifyTotpCode(secret, totpCode);
        if (!valid) {
          setErrorMsg('Kode 6-digit TOTP salah atau kedaluwarsa. Periksa aplikasi authenticator Anda.');
          setBusy(false);
          return;
        }
        await recordAuditLog(
          user.uid,
          'totp_verify',
          'Verifikasi otentikasi dua faktor (TOTP) berhasil.',
          detectDeviceLabel()
        );
        onUnlocked(pendingDek);
      }
    } catch {
      setErrorMsg('Gagal memverifikasi otentikasi dua faktor.');
    } finally {
      setBusy(false);
    }
  };

  const handleRecoveryReset = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user || !vaultConfig) return;
    setErrorMsg(null);

    if (newPassphrase.length < 10) {
      setErrorMsg('Sandi Utama baru minimal 10 karakter.');
      return;
    }
    if (newPassphrase !== confirmNewPassphrase) {
      setErrorMsg('Konfirmasi Sandi Utama baru tidak cocok.');
      return;
    }

    setBusy(true);
    try {
      const recoveryKEK = await deriveKEKFromRecoveryKey(recoveryInput);
      const dek = await unwrapDEK(
        vaultConfig.wrappedKeyByRecovery,
        vaultConfig.recoveryIv,
        recoveryKEK
      );
      const newSalt = bytesToBase64(randomBytes(16));
      const newKEK = await deriveKEKFromPassphrase(newPassphrase, newSalt, PBKDF2_ITERATIONS);
      const { wrappedKeyBase64, ivBase64 } = await wrapDEK(dek, newKEK);

      await updateVaultPassphraseWrap(user.uid, {
        saltBase64: newSalt,
        pbkdf2Iterations: PBKDF2_ITERATIONS,
        wrappedKeyByPassphrase: wrappedKeyBase64,
        passphraseIv: ivBase64,
      });

      await recordAuditLog(
        user.uid,
        'recovery_used',
        'Akses brankas dipulihkan menggunakan Kunci Darurat Offline dan Sandi Utama diperbarui.',
        detectDeviceLabel()
      );

      setRecoveryInput('');
      setNewPassphrase('');
      setConfirmNewPassphrase('');
      await finishUnlockWithTotpCheck(dek);
    } catch {
      setErrorMsg('Kunci Enkripsi Darurat tidak valid atau tidak cocok dengan brankas ini.');
    } finally {
      setBusy(false);
    }
  };

  const ThemeSwitcher = () => (
    <div className="inline-flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700">
      {(
        [
          { id: 'auto', label: 'Otomatis', Icon: Monitor },
          { id: 'light', label: 'Terang', Icon: Sun },
          { id: 'dark', label: 'Gelap', Icon: Moon },
        ] as const
      ).map(({ id, label, Icon }) => (
        <button
          key={id}
          type="button"
          onClick={() => onChangeTheme(id)}
          className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
            themePreference === id
              ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-sm'
              : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
          }`}
        >
          <Icon className="w-3.5 h-3.5" />
          {label}
        </button>
      ))}
    </div>
  );

  // Loading auth or config
  if (authLoading || (user && configLoading)) {
    return (
      <div className="min-h-screen bg-slate-50 dark:bg-slate-950 flex flex-col items-center justify-center p-6">
        <div className="w-full max-w-md bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-8 space-y-5">
          <div className="h-6 w-48 bg-slate-200 dark:bg-slate-800 rounded animate-pulse" />
          <div className="h-4 w-full bg-slate-100 dark:bg-slate-800/70 rounded animate-pulse" />
          <div className="h-11 w-full bg-slate-200 dark:bg-slate-800 rounded-lg animate-pulse" />
        </div>
      </div>
    );
  }

  // Step 1: Not signed in -> Clean split hero gate
  if (!user) {
    return (
      <div className="min-h-screen bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 flex flex-col">
        <header className="w-full border-b border-slate-200 dark:border-slate-800 bg-white/80 dark:bg-slate-900/80 backdrop-blur-sm">
          <div className="max-w-6xl mx-auto px-6 py-4 flex items-center justify-between gap-8">
            <span className="font-display text-lg font-bold tracking-tight whitespace-nowrap shrink-0">
              MasterSafeClouded_MasJoe
            </span>
            <ThemeSwitcher />
          </div>
        </header>

        <main className="flex-1 flex items-center justify-center px-6 py-12">
          <div className="max-w-5xl w-full grid grid-cols-1 lg:grid-cols-12 gap-10 items-stretch">
            <div className="lg:col-span-7 flex flex-col justify-center space-y-6">
              <div className="space-y-3">
                <p className="text-xs font-medium text-teal-700 dark:text-teal-400 tracking-wide">
                  Enkripsi Ujung-ke-Ujung AES-256-GCM · Sinkronisasi Lintas Perangkat
                </p>
                <h1 className="font-display text-3xl sm:text-4xl font-bold tracking-tight text-slate-900 dark:text-slate-50 [text-wrap:balance]">
                  Brankas Data Pribadi dengan Kendali Kunci Penuh di Tangan Anda
                </h1>
                <p className="text-base text-slate-600 dark:text-slate-300 leading-relaxed max-w-xl">
                  Simpan kata sandi, dokumen sensitif, kartu keuangan, dan kunci API secara terenkripsi sebelum meninggalkan perangkat Anda. Dilengkapi cadangan cloud otomatis, otentikasi dua faktor, akses biometrik perangkat, dan pemulihan kunci darurat offline.
                </p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-2 border-t border-slate-200 dark:border-slate-800">
                <div className="space-y-1">
                  <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
                    <ShieldCheck className="w-4 h-4 text-teal-600 dark:text-teal-400" />
                    Zero-Knowledge AES-256-GCM
                  </div>
                  <p className="text-xs text-slate-600 dark:text-slate-400">
                    Kunci enkripsi diturunkan di perangkat dengan PBKDF2-SHA256 310.000 iterasi.
                  </p>
                </div>
                <div className="space-y-1">
                  <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
                    <Fingerprint className="w-4 h-4 text-teal-600 dark:text-teal-400" />
                    Biometrik & 2FA TOTP
                  </div>
                  <p className="text-xs text-slate-600 dark:text-slate-400">
                    Buka cepat di setiap perangkat terpercaya dengan perlindungan kode 2FA.
                  </p>
                </div>
              </div>

              <div className="pt-2">
                <button
                  type="button"
                  onClick={onSignInGoogle}
                  className="inline-flex items-center justify-center gap-3 px-6 py-3 rounded-lg bg-teal-600 hover:bg-teal-700 text-white text-sm font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <Lock className="w-4 h-4" />
                  Masuk dengan Akun Google
                </button>
              </div>
            </div>

            <div className="lg:col-span-5 flex">
              <div className="w-full rounded-xl overflow-hidden border border-slate-200 dark:border-slate-800 bg-slate-900 flex flex-col justify-between">
                {!imgError ? (
                  <img
                    src="/src/assets/images/vault_emblem_1796175957157.jpg"
                    alt="Modul Perangkat Keras Keamanan Brankas MasterSafeClouded_MasJoe"
                    referrerPolicy="no-referrer"
                    onError={() => setImgError(true)}
                    className="w-full h-72 lg:h-full object-cover"
                  />
                ) : (
                  <div className="w-full h-72 lg:h-full bg-gradient-to-br from-slate-900 via-slate-800 to-teal-950 flex flex-col items-center justify-center p-8 text-center space-y-3">
                    <ShieldCheck className="w-12 h-12 text-teal-400" />
                    <span className="font-display text-base font-semibold text-slate-100">
                      Arsitektur Enkripsi Lokal
                    </span>
                  </div>
                )}
              </div>
            </div>
          </div>
        </main>
      </div>
    );
  }

  // Step 2: Recovery Key Confirmation right after vault initialization
  if (generatedRecoveryKey && generatedFingerprint && pendingInitDek) {
    return (
      <div className="min-h-screen bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 flex items-center justify-center p-6">
        <div className="max-w-xl w-full bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 sm:p-8 space-y-6">
          <div className="space-y-2">
            <p className="text-xs font-medium text-teal-700 dark:text-teal-400">
              Langkah Terakhir · Simpan Kunci Darurat Offline
            </p>
            <h1 className="font-display text-2xl font-bold text-slate-900 dark:text-slate-50">
              Kunci Enkripsi Darurat Anda Siap
            </h1>
            <p className="text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
              Karena kami menerapkan enkripsi ujung-ke-ujung tanpa menyimpan Sandi Utama Anda di server, kunci ini adalah satu-satunya cara memulihkan brankas jika Anda lupa kata sandi.
            </p>
          </div>

          <div className="p-4 rounded-lg bg-slate-100 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 space-y-2">
            <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
              <span>Kunci Darurat Offline</span>
              <span className="font-mono tabular-nums">ID: {generatedFingerprint.slice(0, 8)}</span>
            </div>
            <div className="font-mono text-sm sm:text-base font-semibold text-slate-900 dark:text-teal-300 break-all select-all leading-relaxed">
              {generatedRecoveryKey}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={() => {
                void navigator.clipboard.writeText(generatedRecoveryKey);
                setCopiedRecovery(true);
                setTimeout(() => setCopiedRecovery(false), 2000);
              }}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-sm font-medium transition-colors whitespace-nowrap"
            >
              {copiedRecovery ? <Check className="w-4 h-4 text-teal-600" /> : <Copy className="w-4 h-4" />}
              {copiedRecovery ? 'Tersalin' : 'Salin Kunci'}
            </button>

            <button
              type="button"
              onClick={() =>
                handleDownloadRecoveryKit(
                  generatedRecoveryKey,
                  generatedFingerprint,
                  user.email || 'pengguna'
                )
              }
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 hover:bg-slate-800 dark:hover:bg-slate-200 text-sm font-medium transition-colors whitespace-nowrap"
            >
              <Download className="w-4 h-4" />
              Unduh File Pemulihan (.txt)
            </button>
          </div>

          <div className="pt-4 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4">
            <span className="text-xs text-slate-500 dark:text-slate-400">
              {recoveryDownloaded
                ? 'File pemulihan telah diunduh.'
                : 'Disarankan mengunduh atau mencatat kunci sebelum masuk.'}
            </span>
            <button
              type="button"
              onClick={() => onUnlocked(pendingInitDek)}
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-teal-600 hover:bg-teal-700 text-white text-sm font-semibold transition-colors whitespace-nowrap shrink-0"
            >
              Masuk ke Brankas
            </button>
          </div>
        </div>
      </div>
    );
  }

  // Step 3: 2FA Challenge Screen (when passphrase/biometric succeeded & totpEnabled is true)
  if (pendingDek && vaultConfig?.totpEnabled) {
    return (
      <div className="min-h-screen bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 flex items-center justify-center p-6">
        <div className="max-w-md w-full bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 sm:p-8 space-y-6">
          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-teal-700 dark:text-teal-400">
                Otentikasi Dua Faktor (2FA)
              </span>
              <button
                type="button"
                onClick={() => {
                  setPendingDek(null);
                  setTotpCode('');
                  setErrorMsg(null);
                }}
                className="text-xs text-slate-500 hover:text-slate-800 dark:hover:text-slate-200"
              >
                Kembali
              </button>
            </div>
            <h1 className="font-display text-xl font-bold text-slate-900 dark:text-slate-50">
              Masukkan Kode Verifikasi
            </h1>
            <p className="text-sm text-slate-600 dark:text-slate-400">
              {useBackupCode
                ? 'Masukkan salah satu kode cadangan 8-karakter satu kali Anda.'
                : 'Masukkan kode 6-digit dari aplikasi authenticator Anda.'}
            </p>
          </div>

          <form onSubmit={handleVerifyTotp} className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                {useBackupCode ? 'Kode Cadangan 2FA' : 'Kode 6-Digit TOTP'}
              </label>
              <input
                type="text"
                autoFocus
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value)}
                placeholder={useBackupCode ? 'ABCD-1234' : '000000'}
                className="w-full px-3.5 py-2.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 font-mono text-lg tracking-widest text-center focus:outline-none focus:ring-2 focus:ring-teal-500"
              />
            </div>

            {errorMsg && (
              <p className="text-xs text-rose-600 dark:text-rose-400" role="alert">
                {errorMsg}
              </p>
            )}

            <button
              type="submit"
              disabled={busy || !totpCode.trim()}
              className="w-full py-2.5 px-4 rounded-lg bg-teal-600 hover:bg-teal-700 disabled:opacity-50 text-white text-sm font-semibold transition-colors"
            >
              {busy ? 'Memverifikasi...' : 'Verifikasi & Buka Brankas'}
            </button>
          </form>

          <button
            type="button"
            onClick={() => {
              setUseBackupCode((prev) => !prev);
              setTotpCode('');
              setErrorMsg(null);
            }}
            className="w-full text-center text-xs text-slate-600 dark:text-slate-400 hover:text-teal-600 dark:hover:text-teal-400 transition-colors"
          >
            {useBackupCode ? 'Gunakan kode aplikasi Authenticator' : 'Gunakan kode cadangan satu kali'}
          </button>
        </div>
      </div>
    );
  }

  // Step 4: Initialize Vault OR Unlock Existing Vault
  return (
    <div className="min-h-screen bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 flex flex-col">
      <header className="w-full border-b border-slate-200 dark:border-slate-800 bg-white/80 dark:bg-slate-900/80 backdrop-blur-sm">
        <div className="max-w-5xl mx-auto px-6 py-3.5 flex items-center justify-between gap-6">
          <span className="font-display text-base font-bold tracking-tight whitespace-nowrap shrink-0">
            MasterSafeClouded_MasJoe
          </span>
          <div className="flex items-center gap-4">
            <ThemeSwitcher />
            <button
              type="button"
              onClick={onSignOut}
              className="text-xs font-medium text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 whitespace-nowrap"
            >
              Keluar ({user.email})
            </button>
          </div>
        </div>
      </header>

      <main className="flex-1 flex items-center justify-center p-6">
        <div className="max-w-md w-full bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 sm:p-8 space-y-6">
          {!vaultConfig ? (
            <>
              <div className="space-y-1.5">
                <p className="text-xs font-medium text-teal-700 dark:text-teal-400">
                  Inisialisasi Brankas Baru
                </p>
                <h1 className="font-display text-2xl font-bold text-slate-900 dark:text-slate-50">
                  Buat Sandi Utama Brankas
                </h1>
                <p className="text-sm text-slate-600 dark:text-slate-400">
                  Sandi ini mengenkripsi seluruh data Anda secara lokal sebelum dikirim ke cloud.
                </p>
              </div>

              <form onSubmit={handleCreateVault} className="space-y-4">
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                    Sandi Utama (min. 10 karakter)
                  </label>
                  <div className="relative">
                    <input
                      type={showPassphrase ? 'text' : 'password'}
                      required
                      value={passphrase}
                      onChange={(e) => setPassphrase(e.target.value)}
                      placeholder="Masukkan sandi utama yang kuat"
                      className="w-full px-3.5 py-2.5 pr-10 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-sm focus:outline-none focus:ring-2 focus:ring-teal-500"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassphrase((v) => !v)}
                      aria-label="Tampilkan sandi"
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 p-1"
                    >
                      {showPassphrase ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>
                </div>

                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                    Konfirmasi Sandi Utama
                  </label>
                  <input
                    type={showPassphrase ? 'text' : 'password'}
                    required
                    value={confirmPassphrase}
                    onChange={(e) => setConfirmPassphrase(e.target.value)}
                    placeholder="Ulangi sandi utama"
                    className="w-full px-3.5 py-2.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-sm focus:outline-none focus:ring-2 focus:ring-teal-500"
                  />
                </div>

                {errorMsg && (
                  <p className="text-xs text-rose-600 dark:text-rose-400" role="alert">
                    {errorMsg}
                  </p>
                )}

                <button
                  type="submit"
                  disabled={busy}
                  className="w-full py-2.5 px-4 rounded-lg bg-teal-600 hover:bg-teal-700 disabled:opacity-50 text-white text-sm font-semibold transition-colors"
                >
                  {busy ? 'Menyiapkan Enkripsi AES-256...' : 'Aktifkan Brankas Terenkripsi'}
                </button>
              </form>
            </>
          ) : (
            <>
              <div className="space-y-1.5">
                <p className="text-xs font-medium text-teal-700 dark:text-teal-400">
                  {user.email} · {vaultConfig.totpEnabled ? '2FA Aktif' : 'Sandi Utama'}
                </p>
                <h1 className="font-display text-2xl font-bold text-slate-900 dark:text-slate-50">
                  Buka Brankas Anda
                </h1>
                <p className="text-sm text-slate-600 dark:text-slate-400">
                  Dekripsi kunci lokal untuk mengakses seluruh catatan dan kredensial tersinkronisasi.
                </p>
              </div>

              <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700">
                <button
                  type="button"
                  onClick={() => {
                    setUnlockMode('passphrase');
                    setErrorMsg(null);
                  }}
                  className={`flex-1 py-1.5 px-3 rounded-md text-xs font-medium transition-colors whitespace-nowrap ${
                    unlockMode === 'passphrase'
                      ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-sm'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900'
                  }`}
                >
                  Sandi Utama
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setUnlockMode('recovery');
                    setErrorMsg(null);
                  }}
                  className={`flex-1 py-1.5 px-3 rounded-md text-xs font-medium transition-colors whitespace-nowrap ${
                    unlockMode === 'recovery'
                      ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-sm'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900'
                  }`}
                >
                  Kunci Darurat Offline
                </button>
              </div>

              {unlockMode === 'passphrase' ? (
                <div className="space-y-4">
                  {matchedLocalDevice && (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={handleBiometricUnlock}
                      className="w-full flex items-center justify-center gap-2.5 py-2.5 px-4 rounded-lg border border-teal-600/40 bg-teal-50 dark:bg-teal-950/40 text-teal-800 dark:text-teal-300 hover:bg-teal-100 dark:hover:bg-teal-950/70 text-sm font-semibold transition-colors"
                    >
                      <Fingerprint className="w-4 h-4" />
                      Buka Cepat Biometrik ({matchedLocalDevice.deviceName})
                    </button>
                  )}

                  <form onSubmit={handleUnlockPassphrase} className="space-y-4">
                    <div>
                      <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                        Sandi Utama Brankas
                      </label>
                      <div className="relative">
                        <input
                          type={showPassphrase ? 'text' : 'password'}
                          required
                          autoFocus
                          value={passphrase}
                          onChange={(e) => setPassphrase(e.target.value)}
                          placeholder="Masukkan Sandi Utama"
                          className="w-full px-3.5 py-2.5 pr-10 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-sm focus:outline-none focus:ring-2 focus:ring-teal-500"
                        />
                        <button
                          type="button"
                          onClick={() => setShowPassphrase((v) => !v)}
                          aria-label="Tampilkan sandi"
                          className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 p-1"
                        >
                          {showPassphrase ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                        </button>
                      </div>
                    </div>

                    {errorMsg && (
                      <p className="text-xs text-rose-600 dark:text-rose-400" role="alert">
                        {errorMsg}
                      </p>
                    )}

                    <button
                      type="submit"
                      disabled={busy || !passphrase}
                      className="w-full py-2.5 px-4 rounded-lg bg-teal-600 hover:bg-teal-700 disabled:opacity-50 text-white text-sm font-semibold transition-colors"
                    >
                      {busy ? 'Mendekripsi...' : 'Buka Brankas'}
                    </button>
                  </form>

                  {devices.length > 0 && !matchedLocalDevice && (
                    <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400 pt-1">
                      <Smartphone className="w-3.5 h-3.5 shrink-0" />
                      <span>
                        {devices.length} perangkat biometrik terdaftar di akun ini. Buka dengan Sandi Utama untuk mendaftarkan browser ini.
                      </span>
                    </div>
                  )}
                </div>
              ) : (
                <form onSubmit={handleRecoveryReset} className="space-y-4">
                  <div>
                    <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                      Kunci Enkripsi Darurat Offline (MSJ-...)
                    </label>
                    <input
                      type="text"
                      required
                      value={recoveryInput}
                      onChange={(e) => setRecoveryInput(e.target.value)}
                      placeholder="MSJ-XXXX-XXXX-XXXX-XXXX-..."
                      className="w-full px-3.5 py-2.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono text-xs focus:outline-none focus:ring-2 focus:ring-teal-500"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                      Sandi Utama Baru (min. 10 karakter)
                    </label>
                    <input
                      type="password"
                      required
                      value={newPassphrase}
                      onChange={(e) => setNewPassphrase(e.target.value)}
                      placeholder="Buat Sandi Utama baru"
                      className="w-full px-3.5 py-2.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-sm focus:outline-none focus:ring-2 focus:ring-teal-500"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                      Konfirmasi Sandi Utama Baru
                    </label>
                    <input
                      type="password"
                      required
                      value={confirmNewPassphrase}
                      onChange={(e) => setConfirmNewPassphrase(e.target.value)}
                      placeholder="Ulangi Sandi Utama baru"
                      className="w-full px-3.5 py-2.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-sm focus:outline-none focus:ring-2 focus:ring-teal-500"
                    />
                  </div>

                  {errorMsg && (
                    <p className="text-xs text-rose-600 dark:text-rose-400" role="alert">
                      {errorMsg}
                    </p>
                  )}

                  <button
                    type="submit"
                    disabled={busy}
                    className="w-full inline-flex items-center justify-center gap-2 py-2.5 px-4 rounded-lg bg-teal-600 hover:bg-teal-700 disabled:opacity-50 text-white text-sm font-semibold transition-colors"
                  >
                    <KeyRound className="w-4 h-4" />
                    {busy ? 'Memulihkan Kunci...' : 'Pulihkan Akses & Atur Sandi Baru'}
                  </button>
                </form>
              )}
            </>
          )}
        </div>
      </main>
    </div>
  );
}
