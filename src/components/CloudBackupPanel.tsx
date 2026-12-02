import { useState } from 'react';
import { Cloud, Download, RotateCcw, ShieldCheck, Trash2 } from 'lucide-react';
import type { DecryptedVaultItem, DecryptedVaultPayload, EncryptedBackupDoc } from '../types/vault';
import {
  calculateSecretStrength,
  decryptJSON,
  encryptJSON,
  generateSafeId,
  sha256Hex,
} from '../lib/crypto';
import {
  deleteEncryptedBackup,
  recordAuditLog,
  saveVaultItem,
  updateUserPreferences,
} from '../lib/vaultService';
import { detectDeviceLabel } from '../lib/biometric';

interface CloudBackupPanelProps {
  uid: string;
  dek: CryptoKey;
  items: DecryptedVaultItem[];
  backups: EncryptedBackupDoc[];
  autoBackupEnabled: boolean;
  onTriggerManualBackup: () => Promise<void>;
}

interface SnapshotBundle {
  exportedAt: string;
  items: Array<{
    id: string;
    category: DecryptedVaultItem['category'];
    isFavorite: boolean;
    payload: DecryptedVaultPayload;
  }>;
}

export function CloudBackupPanel({
  uid,
  dek,
  items,
  backups,
  autoBackupEnabled,
  onTriggerManualBackup,
}: CloudBackupPanelProps) {
  const [creating, setCreating] = useState(false);
  const [restoringId, setRestoringId] = useState<string | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  const handleToggleAutoBackup = async () => {
    setFeedback(null);
    await updateUserPreferences(uid, { autoBackupEnabled: !autoBackupEnabled });
    setFeedback({
      type: 'ok',
      text: !autoBackupEnabled
        ? 'Cadangan otomatis terenkripsi ke cloud diaktifkan.'
        : 'Cadangan otomatis dinonaktifkan; Anda tetap dapat mencadangkan secara manual.',
    });
  };

  const handleCreateManual = async () => {
    setFeedback(null);
    setCreating(true);
    try {
      await onTriggerManualBackup();
      setFeedback({
        type: 'ok',
        text: 'Snapshot cadangan cloud terenkripsi AES-256-GCM berhasil disimpan.',
      });
    } catch (err) {
      setFeedback({
        type: 'err',
        text: err instanceof Error ? err.message : 'Gagal membuat cadangan cloud.',
      });
    } finally {
      setCreating(false);
    }
  };

  const handleRestoreSnapshot = async (backup: EncryptedBackupDoc) => {
    setFeedback(null);
    setRestoringId(backup.id);
    try {
      const bundle = await decryptJSON<SnapshotBundle>(
        dek,
        backup.encryptedPayload,
        backup.iv,
        `${uid}:backup`
      );
      const computedHash = await sha256Hex(JSON.stringify(bundle));
      if (computedHash !== backup.sha256Checksum) {
        throw new Error('Verifikasi integritas SHA-256 snapshot gagal.');
      }

      const existingIds = new Set(items.map((i) => i.id));
      let restoredCount = 0;

      for (const entry of bundle.items) {
        const targetId = entry.id || generateSafeId('itm');
        const isNew = !existingIds.has(targetId);
        const { ciphertext, iv, sizeBytes } = await encryptJSON(
          dek,
          entry.payload,
          `${uid}:${targetId}`
        );
        await saveVaultItem(
          uid,
          targetId,
          {
            category: entry.category,
            ciphertext,
            iv,
            sizeBytes,
            strengthScore: calculateSecretStrength(entry.payload.secretValue, entry.category),
            isFavorite: Boolean(entry.isFavorite),
            syncVersion: 1,
          },
          isNew
        );
        restoredCount += 1;
      }

      await recordAuditLog(
        uid,
        'backup_restore',
        `Memulihkan ${restoredCount} entri dari snapshot cloud "${backup.label}".`,
        detectDeviceLabel()
      );

      setFeedback({
        type: 'ok',
        text: `${restoredCount} entri berhasil didekripsi dan dipulihkan ke brankas aktif.`,
      });
    } catch (err) {
      setFeedback({
        type: 'err',
        text: err instanceof Error ? err.message : 'Gagal memulihkan snapshot.',
      });
    } finally {
      setRestoringId(null);
    }
  };

  const handleDownloadOfflineEncrypted = (backup: EncryptedBackupDoc) => {
    const fileObj = {
      app: 'MasterSafeClouded_MasJoe',
      algorithm: 'AES-256-GCM',
      createdAt: backup.createdAt?.toDate ? backup.createdAt.toDate().toISOString() : new Date().toISOString(),
      itemCount: backup.itemCount,
      sha256Checksum: backup.sha256Checksum,
      iv: backup.iv,
      encryptedPayload: backup.encryptedPayload,
    };
    const blob = new Blob([JSON.stringify(fileObj, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `MasterSafeClouded_MasJoe_Backup_${backup.id.slice(0, 10)}.msjvault.enc.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div className="space-y-1">
          <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-50">
            Cadangan Cloud Terenkripsi & Sinkronisasi
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            Snapshot penuh terenkripsi AES-256-GCM dengan verifikasi checksum SHA-256.
          </p>
        </div>

        <button
          type="button"
          disabled={creating}
          onClick={handleCreateManual}
          className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg bg-teal-600 hover:bg-teal-700 disabled:opacity-50 text-white text-xs font-semibold transition-colors whitespace-nowrap shrink-0"
        >
          <Cloud className="w-4 h-4" />
          {creating ? 'Membuat Snapshot...' : 'Cadangkan Sekarang'}
        </button>
      </div>

      {/* Auto-Backup Policy Bar */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-teal-600 dark:text-teal-400" />
            <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Cadangan Otomatis ke Cloud
            </span>
          </div>
          <p className="text-xs text-slate-600 dark:text-slate-400">
            Secara otomatis membuat snapshot cadangan terenkripsi setiap kali ada perubahan data pada brankas Anda.
          </p>
        </div>
        <button
          type="button"
          onClick={handleToggleAutoBackup}
          className={`px-4 py-2 rounded-lg text-xs font-semibold transition-colors whitespace-nowrap shrink-0 ${
            autoBackupEnabled
              ? 'bg-teal-600 text-white hover:bg-teal-700'
              : 'bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 border border-slate-300 dark:border-slate-700'
          }`}
        >
          {autoBackupEnabled ? 'Aktif (Klik untuk Nonaktifkan)' : 'Nonaktif (Klik untuk Aktifkan)'}
        </button>
      </div>

      {feedback && (
        <div
          className={`p-4 rounded-xl border text-xs font-medium ${
            feedback.type === 'ok'
              ? 'bg-emerald-50 dark:bg-emerald-950/40 border-emerald-200 dark:border-emerald-800 text-emerald-800 dark:text-emerald-300'
              : 'bg-rose-50 dark:bg-rose-950/40 border-rose-200 dark:border-rose-800 text-rose-800 dark:text-rose-300'
          }`}
        >
          {feedback.text}
        </div>
      )}

      {/* Snapshot History List */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
            Riwayat Snapshot Cloud Terenkripsi
          </h2>
          <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
            {backups.length} snapshot tersimpan
          </span>
        </div>

        {backups.length === 0 ? (
          <div className="p-10 text-center text-sm text-slate-500 dark:text-slate-400">
            Belum ada snapshot cadangan cloud. Klik "Cadangkan Sekarang" untuk membuat snapshot pertama.
          </div>
        ) : (
          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {backups.map((bkp) => {
              const dt = bkp.createdAt?.toDate ? bkp.createdAt.toDate() : new Date();
              const isRestoring = restoringId === bkp.id;
              const isConfirmDelete = confirmDeleteId === bkp.id;

              return (
                <div
                  key={bkp.id}
                  className="p-4 sm:px-6 flex flex-col lg:flex-row lg:items-center justify-between gap-4 hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors"
                >
                  <div className="space-y-1 min-w-0">
                    <div className="text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
                      {bkp.label}
                    </div>
                    <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                      <span>{bkp.backupType === 'auto' ? 'Otomatis' : 'Manual'}</span>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono tabular-nums">{bkp.itemCount} entri</span>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono tabular-nums">
                        {(bkp.totalBytes / 1024).toFixed(1)} KB
                      </span>
                      <span aria-hidden="true">·</span>
                      <span>{bkp.deviceLabel}</span>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono tabular-nums">
                        {dt.toLocaleString('id-ID', {
                          day: '2-digit',
                          month: 'short',
                          hour: '2-digit',
                          minute: '2-digit',
                        })}
                      </span>
                    </div>
                    <div className="text-[11px] font-mono text-slate-400 dark:text-slate-500 truncate">
                      SHA-256: {bkp.sha256Checksum}
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2 shrink-0">
                    <button
                      type="button"
                      disabled={isRestoring}
                      onClick={() => handleRestoreSnapshot(bkp)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-medium text-slate-700 dark:text-slate-200 whitespace-nowrap"
                    >
                      <RotateCcw className="w-3.5 h-3.5" />
                      {isRestoring ? 'Memulihkan...' : 'Pulihkan'}
                    </button>

                    <button
                      type="button"
                      onClick={() => handleDownloadOfflineEncrypted(bkp)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-medium text-slate-700 dark:text-slate-200 whitespace-nowrap"
                    >
                      <Download className="w-3.5 h-3.5" />
                      Ekspor Terenkripsi
                    </button>

                    {!isConfirmDelete ? (
                      <button
                        type="button"
                        onClick={() => setConfirmDeleteId(bkp.id)}
                        aria-label="Hapus snapshot"
                        className="p-1.5 rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-rose-50 dark:hover:bg-rose-950/50 text-slate-500 hover:text-rose-600 dark:hover:text-rose-400"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    ) : (
                      <div className="inline-flex items-center gap-1">
                        <button
                          type="button"
                          onClick={async () => {
                            await deleteEncryptedBackup(uid, bkp.id);
                            setConfirmDeleteId(null);
                          }}
                          className="px-2.5 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-700 text-white text-xs font-semibold"
                        >
                          Hapus
                        </button>
                        <button
                          type="button"
                          onClick={() => setConfirmDeleteId(null)}
                          className="px-2 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 text-xs"
                        >
                          Batal
                        </button>
                      </div>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
