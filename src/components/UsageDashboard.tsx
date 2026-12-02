import { useMemo, useState } from 'react';
import {
  ArrowUpRight,
  Cloud,
  Fingerprint,
  HardDrive,
  KeyRound,
  Lock,
  ShieldCheck,
} from 'lucide-react';
import type {
  ActiveTab,
  AuditLogDoc,
  DecryptedVaultItem,
  EncryptedBackupDoc,
  TrustedDeviceDoc,
  VaultCategory,
  VaultConfigDoc,
} from '../types/vault';

interface UsageDashboardProps {
  items: DecryptedVaultItem[];
  backups: EncryptedBackupDoc[];
  devices: TrustedDeviceDoc[];
  auditLogs: AuditLogDoc[];
  vaultConfig: VaultConfigDoc;
  autoBackupEnabled: boolean;
  onNavigateTab: (tab: ActiveTab, filterCategory?: VaultCategory | 'all') => void;
  onTriggerManualBackup: () => Promise<void>;
}

type RangeWindow = '7d' | '30d' | 'all';

const CATEGORY_LABELS: Record<VaultCategory, string> = {
  password: 'Kata Sandi & Login',
  note: 'Catatan & Dokumen Pribadi',
  finance: 'Kartu & Keuangan',
  apikey: 'Kunci API & Sertifikat',
};

const CATEGORY_COLORS: Record<VaultCategory, string> = {
  password: 'bg-teal-600 dark:bg-teal-500',
  note: 'bg-sky-600 dark:bg-sky-500',
  finance: 'bg-amber-600 dark:bg-amber-500',
  apikey: 'bg-indigo-600 dark:bg-indigo-500',
};

export function UsageDashboard({
  items,
  backups,
  devices,
  auditLogs,
  vaultConfig,
  autoBackupEnabled,
  onNavigateTab,
  onTriggerManualBackup,
}: UsageDashboardProps) {
  const [range, setRange] = useState<RangeWindow>('7d');
  const [hoveredDayIdx, setHoveredDayIdx] = useState<number | null>(null);
  const [backingUp, setBackingUp] = useState(false);

  const stats = useMemo(() => {
    const totalBytes = items.reduce((acc, item) => acc + item.sizeBytes, 0);
    const avgStrength =
      items.length > 0
        ? Math.round(items.reduce((acc, item) => acc + item.strengthScore, 0) / items.length)
        : 100;
    const weakCount = items.filter((item) => item.strengthScore < 60).length;
    const byCategory: Record<VaultCategory, { count: number; bytes: number }> = {
      password: { count: 0, bytes: 0 },
      note: { count: 0, bytes: 0 },
      finance: { count: 0, bytes: 0 },
      apikey: { count: 0, bytes: 0 },
    };
    for (const item of items) {
      byCategory[item.category].count += 1;
      byCategory[item.category].bytes += item.sizeBytes;
    }
    return { totalBytes, avgStrength, weakCount, byCategory };
  }, [items]);

  // Build interactive activity series from real auditLogs + items timestamps
  const chartSeries = useMemo(() => {
    const daysCount = range === '7d' ? 7 : range === '30d' ? 14 : 12;
    const now = new Date();
    const buckets: {
      label: string;
      events: number;
      backups: number;
      dateKey: string;
    }[] = [];

    for (let i = daysCount - 1; i >= 0; i--) {
      const d = new Date(now);
      if (range === '30d') {
        d.setDate(now.getDate() - i * 2);
      } else {
        d.setDate(now.getDate() - i);
      }
      const dateKey = d.toISOString().slice(0, 10);
      const label = d.toLocaleDateString('id-ID', { day: '2-digit', month: 'short' });
      buckets.push({ label, events: 0, backups: 0, dateKey });
    }

    for (const log of auditLogs) {
      const ts = log.createdAt?.toDate ? log.createdAt.toDate() : new Date();
      const key = ts.toISOString().slice(0, 10);
      const bucket = buckets.find((b) => b.dateKey === key) ?? buckets[buckets.length - 1];
      if (bucket) {
        bucket.events += 1;
        if (log.action === 'backup_auto' || log.action === 'backup_manual') {
          bucket.backups += 1;
        }
      }
    }

    for (const item of items) {
      const key = new Date(item.updatedAtMs).toISOString().slice(0, 10);
      const bucket = buckets.find((b) => b.dateKey === key);
      if (bucket) {
        bucket.events += 1;
      }
    }

    return buckets;
  }, [auditLogs, items, range]);

  const maxChartVal = Math.max(4, ...chartSeries.map((d) => d.events + d.backups));

  const latestBackupLabel = useMemo(() => {
    if (backups.length === 0) return 'Belum ada snapshot';
    const latest = backups[0];
    const dt = latest.createdAt?.toDate ? latest.createdAt.toDate() : new Date();
    return dt.toLocaleString('id-ID', {
      day: '2-digit',
      month: 'short',
      hour: '2-digit',
      minute: '2-digit',
    });
  }, [backups]);

  const formatBytes = (bytes: number) => {
    if (bytes < 1024) return `${bytes} B`;
    return `${(bytes / 1024).toFixed(1)} KB`;
  };

  const handleQuickBackup = async () => {
    setBackingUp(true);
    try {
      await onTriggerManualBackup();
    } finally {
      setBackingUp(false);
    }
  };

  return (
    <div className="space-y-8">
      {/* Header Row */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div className="space-y-1">
          <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-50">
            Dasbor Ringkasan Penggunaan
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            Pantau kapasitas terenkripsi, kesehatan sandi, sinkronisasi cloud, dan perangkat biometrik Anda.
          </p>
        </div>
        <div className="flex items-center gap-3">
          <button
            type="button"
            disabled={backingUp}
            onClick={handleQuickBackup}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-800 dark:text-slate-200 text-xs font-semibold transition-colors whitespace-nowrap shrink-0"
          >
            <Cloud className="w-4 h-4 text-teal-600 dark:text-teal-400" />
            {backingUp ? 'Mencadangkan...' : 'Cadangkan ke Cloud'}
          </button>
          <button
            type="button"
            onClick={() => onNavigateTab('vault', 'all')}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-teal-600 hover:bg-teal-700 text-white text-xs font-semibold transition-colors whitespace-nowrap shrink-0"
          >
            Kelola Data Brankas
            <ArrowUpRight className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* 4-Column KPI Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-2">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Total Data Terenkripsi</span>
            <HardDrive className="w-4 h-4 text-slate-400" />
          </div>
          <div className="flex items-baseline gap-2">
            <span className="font-display text-2xl font-bold tabular-nums text-slate-900 dark:text-slate-50">
              {items.length}
            </span>
            <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
              entri · {formatBytes(stats.totalBytes)}
            </span>
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            AES-256-GCM aktif pada semua item
          </div>
        </div>

        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-2">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Kesehatan Sandi & Rahasia</span>
            <ShieldCheck className="w-4 h-4 text-slate-400" />
          </div>
          <div className="flex items-baseline gap-2">
            <span className="font-display text-2xl font-bold tabular-nums text-slate-900 dark:text-slate-50">
              {stats.avgStrength}%
            </span>
            <span
              className={`text-xs font-medium ${
                stats.weakCount === 0
                  ? 'text-emerald-600 dark:text-emerald-400'
                  : 'text-amber-600 dark:text-amber-400'
              }`}
            >
              {stats.weakCount === 0 ? 'Sangat Kuat' : `${stats.weakCount} perlu diperkuat`}
            </span>
          </div>
          <div className="w-full h-1.5 rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
            <div
              className={`h-full rounded-full ${
                stats.avgStrength >= 75
                  ? 'bg-emerald-600 dark:bg-emerald-500'
                  : 'bg-amber-500'
              }`}
              style={{ width: `${stats.avgStrength}%` }}
            />
          </div>
        </div>

        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-2">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Cadangan Cloud Terenkripsi</span>
            <Cloud className="w-4 h-4 text-slate-400" />
          </div>
          <div className="flex items-baseline gap-2">
            <span className="font-display text-2xl font-bold tabular-nums text-slate-900 dark:text-slate-50">
              {backups.length}
            </span>
            <span className="text-xs text-slate-500 dark:text-slate-400">
              snapshot · {autoBackupEnabled ? 'Otomatis Aktif' : 'Manual'}
            </span>
          </div>
          <div className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400 truncate">
            Terakhir: {latestBackupLabel}
          </div>
        </div>

        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-2">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Lapisan Akses & Biometrik</span>
            <Fingerprint className="w-4 h-4 text-slate-400" />
          </div>
          <div className="flex items-baseline gap-2">
            <span className="font-display text-2xl font-bold tabular-nums text-slate-900 dark:text-slate-50">
              {devices.length}
            </span>
            <span className="text-xs text-slate-500 dark:text-slate-400">
              perangkat terpercaya
            </span>
          </div>
          <div className="text-xs flex items-center gap-1.5">
            <Lock className="w-3 h-3 text-teal-600 dark:text-teal-400" />
            <span
              className={
                vaultConfig.totpEnabled
                  ? 'text-emerald-600 dark:text-emerald-400 font-medium'
                  : 'text-amber-600 dark:text-amber-400 font-medium'
              }
            >
              {vaultConfig.totpEnabled ? '2FA TOTP Aktif' : '2FA Belum Diaktifkan'}
            </span>
          </div>
        </div>
      </div>

      {/* Main Interactive Analytics Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Interactive SVG Activity Chart */}
        <div className="lg:col-span-7 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                Aktivitas Enkripsi & Sinkronisasi
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Arahkan kursor pada batang grafik untuk melihat rincian harian.
              </p>
            </div>
            <div className="inline-flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700">
              {(
                [
                  { id: '7d', label: '7 Hari' },
                  { id: '30d', label: '30 Hari' },
                  { id: 'all', label: 'Semua' },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setRange(tab.id)}
                  className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                    range === tab.id
                      ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-sm'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          </div>

          {/* Interactive Bar Chart */}
          <div className="relative pt-4">
            <div className="h-52 flex items-end gap-2 sm:gap-3 border-b border-slate-200 dark:border-slate-800 pb-2">
              {chartSeries.map((bucket, idx) => {
                const total = bucket.events + bucket.backups;
                const heightPct = Math.max(6, Math.round((total / maxChartVal) * 100));
                const backupPct =
                  total > 0 ? Math.round((bucket.backups / total) * heightPct) : 0;
                const isHovered = hoveredDayIdx === idx;

                return (
                  <div
                    key={bucket.dateKey}
                    onMouseEnter={() => setHoveredDayIdx(idx)}
                    onMouseLeave={() => setHoveredDayIdx(null)}
                    className="flex-1 h-full flex flex-col justify-end items-center group cursor-pointer relative"
                  >
                    {isHovered && (
                      <div className="absolute -top-9 z-10 px-2.5 py-1 rounded-md bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 text-[11px] font-mono tabular-nums whitespace-nowrap shadow-sm pointer-events-none">
                        {bucket.label}: {bucket.events} aktivitas · {bucket.backups} cadangan
                      </div>
                    )}
                    <div className="w-full max-w-[32px] h-full flex flex-col justify-end gap-0.5">
                      {backupPct > 0 && (
                        <div
                          className="w-full rounded-t bg-sky-500/80 dark:bg-sky-400/80 transition-all duration-150"
                          style={{ height: `${backupPct}%` }}
                        />
                      )}
                      <div
                        className={`w-full ${backupPct > 0 ? 'rounded-b' : 'rounded-t'} transition-all duration-150 ${
                          isHovered
                            ? 'bg-teal-500 dark:bg-teal-400'
                            : 'bg-teal-600/85 dark:bg-teal-500/75'
                        }`}
                        style={{ height: `${Math.max(4, heightPct - backupPct)}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
            <div className="flex items-center justify-between pt-2 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
              <span>{chartSeries[0]?.label}</span>
              <span>{chartSeries[Math.floor(chartSeries.length / 2)]?.label}</span>
              <span>{chartSeries[chartSeries.length - 1]?.label}</span>
            </div>
            <div className="flex items-center gap-6 pt-3 text-xs text-slate-600 dark:text-slate-400">
              <span className="inline-flex items-center gap-2">
                <span className="w-2.5 h-2.5 rounded-sm bg-teal-600 dark:bg-teal-500" />
                Operasi Brankas & Sinkronisasi
              </span>
              <span className="inline-flex items-center gap-2">
                <span className="w-2.5 h-2.5 rounded-sm bg-sky-500 dark:bg-sky-400" />
                Snapshot Cadangan Cloud
              </span>
            </div>
          </div>
        </div>

        {/* Interactive Category Distribution */}
        <div className="lg:col-span-5 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                Distribusi Kategori Data
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Klik kategori untuk membuka item terenkripsi terkait.
              </p>
            </div>
            <KeyRound className="w-4 h-4 text-slate-400" />
          </div>

          <div className="space-y-3.5">
            {(Object.keys(CATEGORY_LABELS) as VaultCategory[]).map((cat) => {
              const info = stats.byCategory[cat];
              const pct = items.length > 0 ? Math.round((info.count / items.length) * 100) : 0;
              return (
                <button
                  key={cat}
                  type="button"
                  onClick={() => onNavigateTab('vault', cat)}
                  className="w-full text-left group space-y-1.5 p-2 -mx-2 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-800/60 transition-colors"
                >
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-medium text-slate-800 dark:text-slate-200 group-hover:text-teal-700 dark:group-hover:text-teal-400 transition-colors">
                      {CATEGORY_LABELS[cat]}
                    </span>
                    <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
                      {info.count} entri · {formatBytes(info.bytes)} ({pct}%)
                    </span>
                  </div>
                  <div className="w-full h-2 rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
                    <div
                      className={`h-full rounded-full transition-all duration-300 ${CATEGORY_COLORS[cat]}`}
                      style={{ width: `${Math.max(info.count > 0 ? 6 : 0, pct)}%` }}
                    />
                  </div>
                </button>
              );
            })}
          </div>

          <div className="pt-3 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between text-xs">
            <span className="text-slate-500 dark:text-slate-400">
              Sidik Jari Kunci Darurat:
            </span>
            <button
              type="button"
              onClick={() => onNavigateTab('security')}
              className="font-mono tabular-nums text-teal-700 dark:text-teal-400 hover:underline"
            >
              {vaultConfig.recoveryKeyFingerprint.slice(0, 12)}
            </button>
          </div>
        </div>
      </div>

      {/* Audit & Sync History Table */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
              Log Aktivitas Keamanan & Sinkronisasi
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Catatan kronologis lintas perangkat dari Cloud Firestore.
            </p>
          </div>
          <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
            {auditLogs.length} peristiwa tercatat
          </span>
        </div>

        {auditLogs.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-500 dark:text-slate-400">
            Belum ada riwayat aktivitas brankas.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
                  <th className="py-3 px-6 font-medium">Peristiwa</th>
                  <th className="py-3 px-4 font-medium">Perangkat Asal</th>
                  <th className="py-3 px-6 font-medium text-right">Waktu</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70 text-sm">
                {auditLogs.slice(0, 8).map((log) => {
                  const ts = log.createdAt?.toDate ? log.createdAt.toDate() : new Date();
                  return (
                    <tr
                      key={log.id}
                      className="hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors"
                    >
                      <td className="py-3 px-6 text-slate-800 dark:text-slate-200">
                        {log.summary}
                      </td>
                      <td className="py-3 px-4 text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
                        {log.deviceLabel}
                      </td>
                      <td className="py-3 px-6 text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400 text-right whitespace-nowrap">
                        {ts.toLocaleString('id-ID', {
                          day: '2-digit',
                          month: 'short',
                          hour: '2-digit',
                          minute: '2-digit',
                        })}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
