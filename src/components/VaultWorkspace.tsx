import React, { useMemo, useState } from 'react';
import {
  Check,
  Copy,
  Eye,
  EyeOff,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Star,
  Trash2,
  X,
} from 'lucide-react';
import type { DecryptedVaultItem, DecryptedVaultPayload, VaultCategory } from '../types/vault';
import {
  calculateSecretStrength,
  encryptJSON,
  generateSafeId,
  generateStrongPassword,
} from '../lib/crypto';
import {
  deleteVaultItem,
  recordAuditLog,
  saveVaultItem,
  toggleVaultItemFavorite,
} from '../lib/vaultService';
import { detectDeviceLabel } from '../lib/biometric';

interface VaultWorkspaceProps {
  uid: string;
  dek: CryptoKey;
  items: DecryptedVaultItem[];
  activeCategory: VaultCategory | 'all' | 'favorites';
  onChangeCategory: (cat: VaultCategory | 'all' | 'favorites') => void;
  onAfterVaultMutation: () => void;
}

const CATEGORY_META: Record<VaultCategory, { label: string; secretLabel: string }> = {
  password: { label: 'Kata Sandi', secretLabel: 'Kata Sandi / PIN' },
  note: { label: 'Catatan Pribadi', secretLabel: 'Isi Catatan Rahasia' },
  finance: { label: 'Keuangan & Kartu', secretLabel: 'Nomor Rekening / Kartu / CVV' },
  apikey: { label: 'Kunci API & Token', secretLabel: 'Secret Key / Bearer Token' },
};

export function VaultWorkspace({
  uid,
  dek,
  items,
  activeCategory,
  onChangeCategory,
  onAfterVaultMutation,
}: VaultWorkspaceProps) {
  const [searchQuery, setSearchQuery] = useState('');
  const [revealedIds, setRevealedIds] = useState<Record<string, boolean>>({});
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);

  // Modal state
  const [modalOpen, setModalOpen] = useState(false);
  const [editingItem, setEditingItem] = useState<DecryptedVaultItem | null>(null);
  const [formCategory, setFormCategory] = useState<VaultCategory>('password');
  const [formTitle, setFormTitle] = useState('');
  const [formUsername, setFormUsername] = useState('');
  const [formSecret, setFormSecret] = useState('');
  const [formUrl, setFormUrl] = useState('');
  const [formNotes, setFormNotes] = useState('');
  const [formFavorite, setFormFavorite] = useState(false);
  const [showModalSecret, setShowModalSecret] = useState(false);
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const filteredItems = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return items.filter((item) => {
      if (activeCategory === 'favorites' && !item.isFavorite) return false;
      if (
        activeCategory !== 'all' &&
        activeCategory !== 'favorites' &&
        item.category !== activeCategory
      ) {
        return false;
      }
      if (!q) return true;
      const haystack = [
        item.payload.title,
        item.payload.username || '',
        item.payload.url || '',
        item.payload.notes || '',
      ]
        .join(' ')
        .toLowerCase();
      return haystack.includes(q);
    });
  }, [items, activeCategory, searchQuery]);

  const openCreateModal = () => {
    setEditingItem(null);
    setFormCategory(
      activeCategory !== 'all' && activeCategory !== 'favorites' ? activeCategory : 'password'
    );
    setFormTitle('');
    setFormUsername('');
    setFormSecret('');
    setFormUrl('');
    setFormNotes('');
    setFormFavorite(false);
    setShowModalSecret(false);
    setFormError(null);
    setModalOpen(true);
  };

  const openEditModal = (item: DecryptedVaultItem) => {
    setEditingItem(item);
    setFormCategory(item.category);
    setFormTitle(item.payload.title);
    setFormUsername(item.payload.username || '');
    setFormSecret(item.payload.secretValue);
    setFormUrl(item.payload.url || '');
    setFormNotes(item.payload.notes || '');
    setFormFavorite(item.isFavorite);
    setShowModalSecret(false);
    setFormError(null);
    setModalOpen(true);
  };

  const handleCopy = (id: string, value: string) => {
    void navigator.clipboard.writeText(value);
    setCopiedId(id);
    setTimeout(() => {
      setCopiedId((curr) => (curr === id ? null : curr));
    }, 2000);
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);

    if (!formTitle.trim()) {
      setFormError('Judul entri wajib diisi.');
      return;
    }
    if (!formSecret.trim()) {
      setFormError('Nilai rahasia wajib diisi.');
      return;
    }

    setSaving(true);
    try {
      const itemId = editingItem ? editingItem.id : generateSafeId('itm');
      const payload: DecryptedVaultPayload = {
        title: formTitle.trim().slice(0, 140),
        username: formUsername.trim().slice(0, 140) || undefined,
        secretValue: formSecret,
        url: formUrl.trim().slice(0, 300) || undefined,
        notes: formNotes.trim().slice(0, 4000) || undefined,
      };
      const { ciphertext, iv, sizeBytes } = await encryptJSON(
        dek,
        payload,
        `${uid}:${itemId}`
      );
      const strengthScore = calculateSecretStrength(formSecret, formCategory);
      const syncVersion = editingItem ? editingItem.syncVersion + 1 : 1;

      await saveVaultItem(
        uid,
        itemId,
        {
          category: formCategory,
          ciphertext,
          iv,
          sizeBytes,
          strengthScore,
          isFavorite: formFavorite,
          syncVersion,
        },
        !editingItem
      );

      await recordAuditLog(
        uid,
        editingItem ? 'item_update' : 'item_create',
        `${editingItem ? 'Memperbarui' : 'Menambahkan'} entri terenkripsi "${payload.title}" (${CATEGORY_META[formCategory].label}).`,
        detectDeviceLabel()
      );

      setModalOpen(false);
      onAfterVaultMutation();
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Gagal menyimpan data terenkripsi.');
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async (item: DecryptedVaultItem) => {
    await deleteVaultItem(uid, item.id);
    await recordAuditLog(
      uid,
      'item_delete',
      `Menghapus entri "${item.payload.title}" dari brankas cloud.`,
      detectDeviceLabel()
    );
    setConfirmDeleteId(null);
    onAfterVaultMutation();
  };

  const handleToggleFavorite = async (item: DecryptedVaultItem) => {
    await toggleVaultItemFavorite(uid, item.id, !item.isFavorite, item.syncVersion + 1);
  };

  const currentStrength = calculateSecretStrength(formSecret, formCategory);

  return (
    <div className="space-y-6">
      {/* Header & Action */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div className="space-y-1">
          <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-50">
            Brankas Data Terenkripsi
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            Semua entri dienkripsi lokal dengan AES-256-GCM sebelum disinkronkan lintas perangkat.
          </p>
        </div>
        <button
          type="button"
          onClick={openCreateModal}
          className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg bg-teal-600 hover:bg-teal-700 text-white text-xs font-semibold transition-colors whitespace-nowrap shrink-0"
        >
          <Plus className="w-4 h-4" />
          Tambah Data Rahasia
        </button>
      </div>

      {/* Filter Toolbar */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700">
          {(
            [
              { id: 'all', label: 'Semua' },
              { id: 'password', label: 'Kata Sandi' },
              { id: 'note', label: 'Catatan' },
              { id: 'finance', label: 'Keuangan' },
              { id: 'apikey', label: 'Kunci API' },
              { id: 'favorites', label: 'Favorit' },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => onChangeCategory(tab.id)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                activeCategory === tab.id
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-sm'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="relative w-full lg:w-72">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="search"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Cari di memori lokal..."
            className="w-full pl-9 pr-3.5 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-sm text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-teal-500"
          />
        </div>
      </div>

      {/* Data Grid */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        {filteredItems.length === 0 ? (
          <div className="p-12 text-center space-y-3">
            <p className="text-sm font-medium text-slate-700 dark:text-slate-300">
              {items.length === 0
                ? 'Brankas Anda masih kosong.'
                : 'Tidak ada entri yang cocok dengan filter saat ini.'}
            </p>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Tambahkan kata sandi, catatan pribadi, data keuangan, atau kunci API untuk mulai mengenkripsi.
            </p>
            {items.length === 0 && (
              <button
                type="button"
                onClick={openCreateModal}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-teal-600 hover:bg-teal-700 text-white text-xs font-semibold transition-colors"
              >
                <Plus className="w-4 h-4" />
                Simpan Entri Pertama
              </button>
            )}
          </div>
        ) : (
          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {filteredItems.map((item) => {
              const isRevealed = Boolean(revealedIds[item.id]);
              const isConfirmDelete = confirmDeleteId === item.id;
              return (
                <div
                  key={item.id}
                  className="p-4 sm:px-6 flex flex-col md:flex-row md:items-center justify-between gap-4 hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors"
                >
                  <div className="min-w-0 space-y-1">
                    <div className="flex items-center gap-2.5">
                      <button
                        type="button"
                        onClick={() => handleToggleFavorite(item)}
                        aria-label={item.isFavorite ? 'Hapus dari favorit' : 'Tandai favorit'}
                        className="text-slate-400 hover:text-amber-500 transition-colors shrink-0"
                      >
                        <Star
                          className={`w-4 h-4 ${
                            item.isFavorite ? 'fill-amber-400 text-amber-500' : ''
                          }`}
                        />
                      </button>
                      <h3 className="font-semibold text-sm text-slate-900 dark:text-slate-100 truncate">
                        {item.payload.title}
                      </h3>
                    </div>

                    <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400 pl-6">
                      <span>{CATEGORY_META[item.category].label}</span>
                      {item.payload.username && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span className="font-mono text-slate-700 dark:text-slate-300 truncate max-w-[200px]">
                            {item.payload.username}
                          </span>
                        </>
                      )}
                      <span aria-hidden="true">·</span>
                      <span
                        className={`tabular-nums ${
                          item.strengthScore >= 75
                            ? 'text-emerald-600 dark:text-emerald-400'
                            : item.strengthScore >= 50
                              ? 'text-amber-600 dark:text-amber-400'
                              : 'text-rose-600 dark:text-rose-400'
                        }`}
                      >
                        Kekuatan {item.strengthScore}%
                      </span>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono tabular-nums">v{item.syncVersion}</span>
                    </div>

                    {isRevealed && (
                      <div className="pl-6 pt-2 space-y-1.5">
                        <div className="p-2.5 rounded-lg bg-slate-100 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 font-mono text-xs text-slate-900 dark:text-teal-300 break-all whitespace-pre-wrap">
                          {item.payload.secretValue}
                        </div>
                        {item.payload.notes && (
                          <p className="text-xs text-slate-600 dark:text-slate-400">
                            {item.payload.notes}
                          </p>
                        )}
                      </div>
                    )}
                  </div>

                  <div className="flex items-center gap-1.5 pl-6 md:pl-0 shrink-0">
                    <button
                      type="button"
                      onClick={() =>
                        setRevealedIds((prev) => ({ ...prev, [item.id]: !prev[item.id] }))
                      }
                      className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-medium text-slate-700 dark:text-slate-300 transition-colors whitespace-nowrap"
                    >
                      {isRevealed ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                      {isRevealed ? 'Tutup' : 'Lihat'}
                    </button>

                    <button
                      type="button"
                      onClick={() => handleCopy(item.id, item.payload.secretValue)}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-medium text-slate-700 dark:text-slate-300 transition-colors whitespace-nowrap"
                    >
                      {copiedId === item.id ? (
                        <Check className="w-3.5 h-3.5 text-teal-600" />
                      ) : (
                        <Copy className="w-3.5 h-3.5" />
                      )}
                      {copiedId === item.id ? 'Disalin' : 'Salin'}
                    </button>

                    <button
                      type="button"
                      onClick={() => openEditModal(item)}
                      aria-label="Ubah entri"
                      className="p-1.5 rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-600 dark:text-slate-300 transition-colors"
                    >
                      <Pencil className="w-3.5 h-3.5" />
                    </button>

                    {!isConfirmDelete ? (
                      <button
                        type="button"
                        onClick={() => setConfirmDeleteId(item.id)}
                        aria-label="Hapus entri"
                        className="p-1.5 rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-rose-50 dark:hover:bg-rose-950/50 text-slate-500 hover:text-rose-600 dark:hover:text-rose-400 transition-colors"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    ) : (
                      <div className="inline-flex items-center gap-1">
                        <button
                          type="button"
                          onClick={() => handleDelete(item)}
                          className="px-2.5 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-700 text-white text-xs font-semibold whitespace-nowrap"
                        >
                          Hapus
                        </button>
                        <button
                          type="button"
                          onClick={() => setConfirmDeleteId(null)}
                          className="px-2 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-xs text-slate-600 dark:text-slate-300"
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

      {/* Add/Edit Modal */}
      {modalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-950/60 backdrop-blur-xs flex items-center justify-center p-4">
          <div className="w-full max-w-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl shadow-lg overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <h2 className="font-display text-base font-bold text-slate-900 dark:text-slate-50">
                {editingItem ? 'Ubah Data Terenkripsi' : 'Simpan Data Rahasia Baru'}
              </h2>
              <button
                type="button"
                onClick={() => setModalOpen(false)}
                aria-label="Tutup modal"
                className="p-1 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <form onSubmit={handleSave} className="p-6 space-y-4 max-h-[80vh] overflow-y-auto">
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Kategori Data
                </label>
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-1.5">
                  {(Object.keys(CATEGORY_META) as VaultCategory[]).map((cat) => (
                    <button
                      key={cat}
                      type="button"
                      onClick={() => setFormCategory(cat)}
                      className={`py-2 px-2.5 rounded-lg border text-xs font-medium transition-colors whitespace-nowrap ${
                        formCategory === cat
                          ? 'border-teal-600 bg-teal-50 dark:bg-teal-950/50 text-teal-800 dark:text-teal-300'
                          : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-800'
                      }`}
                    >
                      {CATEGORY_META[cat].label}
                    </button>
                  ))}
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Judul / Nama Layanan
                </label>
                <input
                  type="text"
                  required
                  maxLength={140}
                  value={formTitle}
                  onChange={(e) => setFormTitle(e.target.value)}
                  placeholder="Contoh: Akun Perbankan Utama atau Server Produksi"
                  className="w-full px-3.5 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-sm focus:outline-none focus:ring-2 focus:ring-teal-500"
                />
              </div>

              {formCategory !== 'note' && (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                      Nama Pengguna / Email / ID
                    </label>
                    <input
                      type="text"
                      maxLength={140}
                      value={formUsername}
                      onChange={(e) => setFormUsername(e.target.value)}
                      placeholder="user@domain.com"
                      className="w-full px-3.5 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-sm focus:outline-none focus:ring-2 focus:ring-teal-500"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                      URL / Situs (Opsional)
                    </label>
                    <input
                      type="text"
                      maxLength={300}
                      value={formUrl}
                      onChange={(e) => setFormUrl(e.target.value)}
                      placeholder="https://..."
                      className="w-full px-3.5 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-sm focus:outline-none focus:ring-2 focus:ring-teal-500"
                    />
                  </div>
                </div>
              )}

              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <label className="text-xs font-medium text-slate-700 dark:text-slate-300">
                    {CATEGORY_META[formCategory].secretLabel}
                  </label>
                  {formCategory !== 'note' && (
                    <button
                      type="button"
                      onClick={() => {
                        setFormSecret(generateStrongPassword(20, true));
                        setShowModalSecret(true);
                      }}
                      className="inline-flex items-center gap-1 text-xs font-medium text-teal-700 dark:text-teal-400 hover:underline"
                    >
                      <RefreshCw className="w-3 h-3" />
                      Buat Sandi Acak Kuat
                    </button>
                  )}
                </div>

                {formCategory === 'note' ? (
                  <textarea
                    required
                    rows={4}
                    value={formSecret}
                    onChange={(e) => setFormSecret(e.target.value)}
                    placeholder="Tulis catatan sensitif Anda di sini..."
                    className="w-full px-3.5 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-sm font-mono focus:outline-none focus:ring-2 focus:ring-teal-500"
                  />
                ) : (
                  <div className="relative">
                    <input
                      type={showModalSecret ? 'text' : 'password'}
                      required
                      value={formSecret}
                      onChange={(e) => setFormSecret(e.target.value)}
                      placeholder="Masukkan nilai rahasia"
                      className="w-full px-3.5 py-2 pr-10 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono text-sm focus:outline-none focus:ring-2 focus:ring-teal-500"
                    />
                    <button
                      type="button"
                      onClick={() => setShowModalSecret((v) => !v)}
                      aria-label="Tampilkan rahasia"
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 p-1"
                    >
                      {showModalSecret ? (
                        <EyeOff className="w-4 h-4" />
                      ) : (
                        <Eye className="w-4 h-4" />
                      )}
                    </button>
                  </div>
                )}

                <div className="mt-2 flex items-center justify-between text-xs">
                  <div className="w-40 h-1.5 rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
                    <div
                      className={`h-full rounded-full transition-all ${
                        currentStrength >= 75
                          ? 'bg-emerald-600'
                          : currentStrength >= 50
                            ? 'bg-amber-500'
                            : 'bg-rose-500'
                      }`}
                      style={{ width: `${currentStrength}%` }}
                    />
                  </div>
                  <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
                    Kekuatan: {currentStrength}%
                  </span>
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Catatan Tambahan (Opsional)
                </label>
                <textarea
                  rows={2}
                  maxLength={4000}
                  value={formNotes}
                  onChange={(e) => setFormNotes(e.target.value)}
                  placeholder="Informasi pemulihan atau keterangan tambahan"
                  className="w-full px-3.5 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-sm focus:outline-none focus:ring-2 focus:ring-teal-500"
                />
              </div>

              <label className="inline-flex items-center gap-2 text-xs font-medium text-slate-700 dark:text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={formFavorite}
                  onChange={(e) => setFormFavorite(e.target.checked)}
                  className="rounded border-slate-300 text-teal-600 focus:ring-teal-500"
                />
                Tandai sebagai data favorit
              </label>

              {formError && (
                <p className="text-xs text-rose-600 dark:text-rose-400" role="alert">
                  {formError}
                </p>
              )}

              <div className="pt-2 border-t border-slate-200 dark:border-slate-800 flex items-center justify-end gap-3">
                <button
                  type="button"
                  onClick={() => setModalOpen(false)}
                  className="px-4 py-2 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800"
                >
                  Batal
                </button>
                <button
                  type="submit"
                  disabled={saving}
                  className="px-5 py-2 rounded-lg bg-teal-600 hover:bg-teal-700 disabled:opacity-50 text-white text-xs font-semibold"
                >
                  {saving ? 'Mengenkripsi...' : 'Enkripsi & Simpan ke Cloud'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
