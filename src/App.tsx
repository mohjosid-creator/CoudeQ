import { useCallback, useEffect, useRef, useState } from 'react';
import { onAuthStateChanged, signInWithPopup, signOut, type User } from 'firebase/auth';
import {
  collection,
  doc,
  limit,
  onSnapshot,
  orderBy,
  query,
} from 'firebase/firestore';
import {
  Cloud,
  Database,
  LayoutDashboard,
  Lock,
  LogOut,
  Menu,
  Monitor,
  Moon,
  ShieldCheck,
  Sun,
  X,
} from 'lucide-react';
import {
  auth,
  db,
  googleProvider,
  handleFirestoreError,
  OperationType,
} from './lib/firebase';
import { decryptJSON, encryptJSON, sha256Hex } from './lib/crypto';
import { detectDeviceLabel } from './lib/biometric';
import {
  createEncryptedBackup,
  ensureUserProfile,
  recordAuditLog,
  updateUserPreferences,
} from './lib/vaultService';
import type {
  ActiveTab,
  AuditLogDoc,
  DecryptedVaultItem,
  DecryptedVaultPayload,
  EncryptedBackupDoc,
  ThemePreference,
  TrustedDeviceDoc,
  UserProfile,
  VaultCategory,
  VaultConfigDoc,
  VaultItemDoc,
} from './types/vault';
import { VaultAuthGate } from './components/VaultAuthGate';
import { UsageDashboard } from './components/UsageDashboard';
import { VaultWorkspace } from './components/VaultWorkspace';
import { CloudBackupPanel } from './components/CloudBackupPanel';
import { SecurityCenter } from './components/SecurityCenter';

const TAB_LABELS: Record<ActiveTab, string> = {
  dashboard: 'Dasbor Ringkasan',
  vault: 'Brankas Data',
  backups: 'Cadangan Cloud',
  security: 'Keamanan & 2FA',
};

export default function App() {
  const [user, setUser] = useState<User | null>(null);
  const [authLoading, setAuthLoading] = useState(true);

  const [userProfile, setUserProfile] = useState<UserProfile | null>(null);
  const [vaultConfig, setVaultConfig] = useState<VaultConfigDoc | null>(null);
  const [configLoading, setConfigLoading] = useState(false);

  const [dek, setDek] = useState<CryptoKey | null>(null);

  const [items, setItems] = useState<DecryptedVaultItem[]>([]);
  const [backups, setBackups] = useState<EncryptedBackupDoc[]>([]);
  const [devices, setDevices] = useState<TrustedDeviceDoc[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogDoc[]>([]);

  const [activeTab, setActiveTab] = useState<ActiveTab>('dashboard');
  const [vaultCategoryFilter, setVaultCategoryFilter] = useState<
    VaultCategory | 'all' | 'favorites'
  >('all');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  // Theme management (defaults to 'auto')
  const [themePreference, setThemePreference] = useState<ThemePreference>(() => {
    try {
      const saved = localStorage.getItem('msj_theme_pref') as ThemePreference | null;
      return saved === 'light' || saved === 'dark' || saved === 'auto' ? saved : 'auto';
    } catch {
      return 'auto';
    }
  });

  // Apply .dark class to <html> based on themePreference and OS preference
  useEffect(() => {
    const media = window.matchMedia('(prefers-color-scheme: dark)');
    const applyTheme = () => {
      const hour = new Date().getHours();
      const isNightHours = hour >= 19 || hour < 6;
      const shouldBeDark =
        themePreference === 'dark' ||
        (themePreference === 'auto' && (media.matches || isNightHours));

      document.documentElement.classList.toggle('dark', shouldBeDark);
    };

    applyTheme();
    media.addEventListener('change', applyTheme);
    const interval = setInterval(applyTheme, 60000);
    return () => {
      media.removeEventListener('change', applyTheme);
      clearInterval(interval);
    };
  }, [themePreference]);

  const handleThemeChange = useCallback(
    (pref: ThemePreference) => {
      setThemePreference(pref);
      try {
        localStorage.setItem('msj_theme_pref', pref);
      } catch {
        // ignore
      }
      if (user) {
        void updateUserPreferences(user.uid, { themePreference: pref });
      }
    },
    [user]
  );

  // Auth listener
  useEffect(() => {
    const unsub = onAuthStateChanged(auth, (firebaseUser) => {
      setUser(firebaseUser);
      setAuthLoading(false);
      if (!firebaseUser) {
        setDek(null);
        setUserProfile(null);
        setVaultConfig(null);
        setItems([]);
        setBackups([]);
        setDevices([]);
        setAuditLogs([]);
      } else {
        void ensureUserProfile(
          firebaseUser.uid,
          firebaseUser.displayName || 'Pengguna',
          firebaseUser.email || ''
        );
      }
    });
    return unsub;
  }, []);

  // Sync user profile, vaultConfig, and devices whenever signed in
  useEffect(() => {
    if (!user) return;
    setConfigLoading(true);

    const profilePath = `users/${user.uid}`;
    const unsubProfile = onSnapshot(
      doc(db, 'users', user.uid),
      (snap) => {
        if (snap.exists()) {
          const data = snap.data() as UserProfile;
          setUserProfile(data);
          if (data.themePreference) {
            setThemePreference(data.themePreference);
          }
        }
      },
      (error) => handleFirestoreError(error, OperationType.GET, profilePath)
    );

    const configPath = `users/${user.uid}/vaultConfig/main`;
    const unsubConfig = onSnapshot(
      doc(db, 'users', user.uid, 'vaultConfig', 'main'),
      (snap) => {
        setVaultConfig(snap.exists() ? (snap.data() as VaultConfigDoc) : null);
        setConfigLoading(false);
      },
      (error) => handleFirestoreError(error, OperationType.GET, configPath)
    );

    const devicesPath = `users/${user.uid}/devices`;
    const unsubDevices = onSnapshot(
      query(collection(db, 'users', user.uid, 'devices'), orderBy('lastSyncAt', 'desc')),
      (snap) => {
        setDevices(
          snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<TrustedDeviceDoc, 'id'>) }))
        );
      },
      (error) => handleFirestoreError(error, OperationType.LIST, devicesPath)
    );

    return () => {
      unsubProfile();
      unsubConfig();
      unsubDevices();
    };
  }, [user]);

  // Sync and decrypt vaultItems, backups, and auditLogs ONLY when vault is unlocked (dek != null)
  useEffect(() => {
    if (!user || !dek) return;

    const itemsPath = `users/${user.uid}/vaultItems`;
    const unsubItems = onSnapshot(
      query(collection(db, 'users', user.uid, 'vaultItems'), orderBy('updatedAt', 'desc')),
      async (snap) => {
        const docs = snap.docs.map((d) => ({
          id: d.id,
          ...(d.data() as Omit<VaultItemDoc, 'id'>),
        }));
        const decrypted = await Promise.all(
          docs.map(async (item): Promise<DecryptedVaultItem> => {
            try {
              const payload = await decryptJSON<DecryptedVaultPayload>(
                dek,
                item.ciphertext,
                item.iv,
                `${user.uid}:${item.id}`
              );
              return {
                id: item.id,
                category: item.category,
                payload,
                sizeBytes: item.sizeBytes,
                strengthScore: item.strengthScore,
                isFavorite: item.isFavorite,
                syncVersion: item.syncVersion,
                createdAtMs: item.createdAt?.toMillis ? item.createdAt.toMillis() : Date.now(),
                updatedAtMs: item.updatedAt?.toMillis ? item.updatedAt.toMillis() : Date.now(),
              };
            } catch {
              return {
                id: item.id,
                category: item.category,
                payload: {
                  title: 'Entri Tidak Dapat Didekripsi',
                  secretValue: '',
                },
                sizeBytes: item.sizeBytes,
                strengthScore: item.strengthScore,
                isFavorite: item.isFavorite,
                syncVersion: item.syncVersion,
                createdAtMs: Date.now(),
                updatedAtMs: Date.now(),
                decryptionError: true,
              };
            }
          })
        );
        setItems(decrypted);
      },
      (error) => handleFirestoreError(error, OperationType.LIST, itemsPath)
    );

    const backupsPath = `users/${user.uid}/backups`;
    const unsubBackups = onSnapshot(
      query(
        collection(db, 'users', user.uid, 'backups'),
        orderBy('createdAt', 'desc'),
        limit(30)
      ),
      (snap) => {
        setBackups(
          snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<EncryptedBackupDoc, 'id'>) }))
        );
      },
      (error) => handleFirestoreError(error, OperationType.LIST, backupsPath)
    );

    const logsPath = `users/${user.uid}/auditLogs`;
    const unsubLogs = onSnapshot(
      query(
        collection(db, 'users', user.uid, 'auditLogs'),
        orderBy('createdAt', 'desc'),
        limit(40)
      ),
      (snap) => {
        setAuditLogs(
          snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<AuditLogDoc, 'id'>) }))
        );
      },
      (error) => handleFirestoreError(error, OperationType.LIST, logsPath)
    );

    return () => {
      unsubItems();
      unsubBackups();
      unsubLogs();
    };
  }, [user, dek]);

  const itemsRef = useRef(items);
  itemsRef.current = items;
  const autoBackupTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const runEncryptedBackup = useCallback(
    async (backupType: 'auto' | 'manual') => {
      if (!user || !dek) return;
      const currentItems = itemsRef.current.filter((i) => !i.decryptionError);
      const bundle = {
        exportedAt: new Date().toISOString(),
        items: currentItems.map((i) => ({
          id: i.id,
          category: i.category,
          isFavorite: i.isFavorite,
          payload: i.payload,
        })),
      };
      const sha256Checksum = await sha256Hex(JSON.stringify(bundle));
      const { ciphertext, iv, sizeBytes } = await encryptJSON(dek, bundle, `${user.uid}:backup`);
      const deviceLabel = detectDeviceLabel();
      const timestampLabel = new Date().toLocaleString('id-ID', {
        day: '2-digit',
        month: 'short',
        hour: '2-digit',
        minute: '2-digit',
      });

      await createEncryptedBackup(user.uid, {
        label:
          backupType === 'auto'
            ? `Cadangan Otomatis · ${timestampLabel}`
            : `Cadangan Manual · ${timestampLabel}`,
        backupType,
        itemCount: currentItems.length,
        totalBytes: sizeBytes,
        sha256Checksum,
        encryptedPayload: ciphertext,
        iv,
        deviceLabel,
      });

      await recordAuditLog(
        user.uid,
        backupType === 'auto' ? 'backup_auto' : 'backup_manual',
        `Snapshot ${backupType === 'auto' ? 'otomatis' : 'manual'} (${currentItems.length} entri) tersinkron ke cloud.`,
        deviceLabel
      );
    },
    [user, dek]
  );

  const handleAfterVaultMutation = useCallback(() => {
    if (!userProfile?.autoBackupEnabled) return;
    if (autoBackupTimerRef.current) clearTimeout(autoBackupTimerRef.current);
    autoBackupTimerRef.current = setTimeout(() => {
      void runEncryptedBackup('auto');
    }, 2200);
  }, [userProfile?.autoBackupEnabled, runEncryptedBackup]);

  useEffect(() => {
    return () => {
      if (autoBackupTimerRef.current) clearTimeout(autoBackupTimerRef.current);
    };
  }, []);

  const handleSignInGoogle = async () => {
    await signInWithPopup(auth, googleProvider);
  };

  const handleSignOut = async () => {
    setDek(null);
    await signOut(auth);
  };

  const handleLockVault = () => {
    setDek(null);
    setItems([]);
    setBackups([]);
    setAuditLogs([]);
  };

  if (!user || !dek || !vaultConfig) {
    return (
      <VaultAuthGate
        user={user}
        authLoading={authLoading}
        vaultConfig={vaultConfig}
        configLoading={configLoading}
        devices={devices}
        themePreference={themePreference}
        onChangeTheme={handleThemeChange}
        onSignInGoogle={handleSignInGoogle}
        onSignOut={handleSignOut}
        onUnlocked={(unlockedDek) => setDek(unlockedDek)}
      />
    );
  }

  const navItems: Array<{ id: ActiveTab; label: string; Icon: typeof LayoutDashboard }> = [
    { id: 'dashboard', label: 'Dasbor Ringkasan', Icon: LayoutDashboard },
    { id: 'vault', label: 'Brankas Data', Icon: Database },
    { id: 'backups', label: 'Cadangan Cloud', Icon: Cloud },
    { id: 'security', label: 'Keamanan & 2FA', Icon: ShieldCheck },
  ];

  const autoBackupEnabled = userProfile?.autoBackupEnabled ?? true;

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:flex-col lg:w-64 lg:shrink-0 border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
        <div className="px-6 py-5 border-b border-slate-200 dark:border-slate-800">
          <span className="font-display text-base font-bold tracking-tight text-slate-900 dark:text-slate-50 whitespace-nowrap">
            MasterSafeClouded_MasJoe
          </span>
        </div>

        <nav className="flex-1 px-3 py-5 space-y-1">
          {navItems.map(({ id, label, Icon }) => {
            const active = activeTab === id;
            return (
              <button
                key={id}
                type="button"
                onClick={() => setActiveTab(id)}
                className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-teal-50 dark:bg-teal-950/60 text-teal-800 dark:text-teal-300'
                    : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/70 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                {label}
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-200 dark:border-slate-800 space-y-4">
          <div className="space-y-1.5">
            <span className="block text-[11px] font-medium text-slate-500 dark:text-slate-400">
              Mode Tampilan
            </span>
            <div className="grid grid-cols-3 gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700">
              {(
                [
                  { id: 'auto', label: 'Auto', Icon: Monitor },
                  { id: 'light', label: 'Terang', Icon: Sun },
                  { id: 'dark', label: 'Gelap', Icon: Moon },
                ] as const
              ).map(({ id, label, Icon }) => (
                <button
                  key={id}
                  type="button"
                  onClick={() => handleThemeChange(id)}
                  className={`flex items-center justify-center gap-1 py-1.5 rounded text-[11px] font-medium transition-colors whitespace-nowrap ${
                    themePreference === id
                      ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-sm'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900'
                  }`}
                >
                  <Icon className="w-3 h-3" />
                  {label}
                </button>
              ))}
            </div>
          </div>

          <div className="pt-2 border-t border-slate-200 dark:border-slate-800 space-y-2">
            <div className="text-xs text-slate-700 dark:text-slate-300 font-medium truncate">
              {user.displayName || user.email}
            </div>
            <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
              {user.email}
            </div>
            <button
              type="button"
              onClick={handleSignOut}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 hover:text-rose-600 dark:hover:text-rose-400 transition-colors pt-1"
            >
              <LogOut className="w-3.5 h-3.5" />
              Keluar Akun
            </button>
          </div>
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-slate-950/60"
            onClick={() => setMobileMenuOpen(false)}
          />
          <div className="relative w-72 max-w-full bg-white dark:bg-slate-900 border-r border-slate-200 dark:border-slate-800 flex flex-col z-10">
            <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <span className="font-display text-sm font-bold truncate">
                MasterSafeClouded_MasJoe
              </span>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                aria-label="Tutup menu"
                className="p-1 text-slate-500"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            <nav className="flex-1 p-3 space-y-1">
              {navItems.map(({ id, label, Icon }) => (
                <button
                  key={id}
                  type="button"
                  onClick={() => {
                    setActiveTab(id);
                    setMobileMenuOpen(false);
                  }}
                  className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium ${
                    activeTab === id
                      ? 'bg-teal-50 dark:bg-teal-950/60 text-teal-800 dark:text-teal-300'
                      : 'text-slate-600 dark:text-slate-400'
                  }`}
                >
                  <Icon className="w-4 h-4" />
                  {label}
                </button>
              ))}
            </nav>
            <div className="p-4 border-t border-slate-200 dark:border-slate-800 space-y-3">
              <div className="grid grid-cols-3 gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-800">
                {(
                  [
                    { id: 'auto', label: 'Auto' },
                    { id: 'light', label: 'Terang' },
                    { id: 'dark', label: 'Gelap' },
                  ] as const
                ).map(({ id, label }) => (
                  <button
                    key={id}
                    type="button"
                    onClick={() => handleThemeChange(id)}
                    className={`py-1.5 rounded text-xs font-medium ${
                      themePreference === id
                        ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100'
                        : 'text-slate-500'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
              <button
                type="button"
                onClick={handleSignOut}
                className="w-full flex items-center justify-center gap-2 py-2 rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-medium text-rose-600 dark:text-rose-400"
              >
                <LogOut className="w-3.5 h-3.5" />
                Keluar Akun
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Main Viewport */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="sticky top-0 z-30 border-b border-slate-200 dark:border-slate-800 bg-white/90 dark:bg-slate-900/90 backdrop-blur-sm">
          <div className="px-4 sm:px-8 py-3.5 flex items-center justify-between gap-6">
            <div className="flex items-center gap-3 min-w-0">
              <button
                type="button"
                onClick={() => setMobileMenuOpen(true)}
                aria-label="Buka navigasi"
                className="lg:hidden p-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300"
              >
                <Menu className="w-4 h-4" />
              </button>
              <div className="flex items-center gap-2 text-xs sm:text-sm text-slate-500 dark:text-slate-400 truncate">
                <span className="hidden sm:inline">MasterSafeClouded_MasJoe</span>
                <span className="hidden sm:inline" aria-hidden="true">
                  /
                </span>
                <span className="font-semibold text-slate-900 dark:text-slate-100 truncate">
                  {TAB_LABELS[activeTab]}
                </span>
              </div>
            </div>

            <button
              type="button"
              onClick={handleLockVault}
              className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-semibold text-slate-800 dark:text-slate-200 transition-colors whitespace-nowrap shrink-0"
            >
              <Lock className="w-3.5 h-3.5 text-teal-600 dark:text-teal-400" />
              Kunci Brankas
            </button>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-8 max-w-6xl w-full mx-auto">
          {activeTab === 'dashboard' && (
            <UsageDashboard
              items={items}
              backups={backups}
              devices={devices}
              auditLogs={auditLogs}
              vaultConfig={vaultConfig}
              autoBackupEnabled={autoBackupEnabled}
              onNavigateTab={(tab, filterCategory) => {
                if (filterCategory) {
                  setVaultCategoryFilter(filterCategory);
                }
                setActiveTab(tab);
              }}
              onTriggerManualBackup={() => runEncryptedBackup('manual')}
            />
          )}

          {activeTab === 'vault' && (
            <VaultWorkspace
              uid={user.uid}
              dek={dek}
              items={items}
              activeCategory={vaultCategoryFilter}
              onChangeCategory={setVaultCategoryFilter}
              onAfterVaultMutation={handleAfterVaultMutation}
            />
          )}

          {activeTab === 'backups' && (
            <CloudBackupPanel
              uid={user.uid}
              dek={dek}
              items={items}
              backups={backups}
              autoBackupEnabled={autoBackupEnabled}
              onTriggerManualBackup={() => runEncryptedBackup('manual')}
            />
          )}

          {activeTab === 'security' && (
            <SecurityCenter
              uid={user.uid}
              userEmail={user.email || 'pengguna'}
              dek={dek}
              vaultConfig={vaultConfig}
              devices={devices}
            />
          )}
        </main>
      </div>
    </div>
  );
}
