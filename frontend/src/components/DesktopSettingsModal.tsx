import { AlertCircle, Bot, Loader2, Network, Shield, X } from "lucide-react";
import { useEffect, useState } from "react";
import { updateDesktopSettings } from "../api/client";
import type { TranslationKey } from "../i18n";

interface Props {
  open: boolean;
  onClose: () => void;
  aiEnabled: boolean;
  snmpEnabled: boolean;
  onChange: (next: { ai_enabled: boolean; snmp_enabled: boolean }) => void;
  t: (key: TranslationKey) => string;
}

export function DesktopSettingsModal({
  open,
  onClose,
  aiEnabled,
  snmpEnabled,
  onChange,
  t,
}: Props) {
  const [savingKey, setSavingKey] = useState<"ai" | "snmp" | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  const handleToggle = async (target: "ai" | "snmp") => {
    if (savingKey) return;
    setSavingKey(target);
    setError(null);
    try {
      const payload =
        target === "ai" ? { ai_enabled: !aiEnabled } : { snmp_enabled: !snmpEnabled };
      const updated = await updateDesktopSettings(payload);
      onChange(updated);
    } catch (err) {
      setError(err instanceof Error ? err.message : t("desktopSettingsError"));
    } finally {
      setSavingKey(null);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={t("desktopSettingsTitle")}
      className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4"
      onClick={onClose}
    >
      <div
        className="w-full max-w-md rounded-2xl bg-slate-900 text-white border border-slate-700 shadow-2xl overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between gap-4">
          <div className="min-w-0">
            <h2 className="font-semibold text-base">{t("desktopSettingsTitle")}</h2>
            <p className="text-[11px] text-slate-400 mt-0.5 leading-snug">
              {t("desktopSettingsSubtitle")}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label={t("closeLabel")}
            className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition-colors shrink-0"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="p-5 space-y-3">
          {/* AI Diagnostics Toggle */}
          <div className="flex items-start justify-between gap-4 p-3.5 rounded-xl bg-slate-950/70 border border-slate-800">
            <div className="flex items-start gap-3 min-w-0">
              <Bot className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
              <div className="min-w-0">
                <div className="text-sm font-medium text-white">{t("desktopAiLabel")}</div>
                <p className="text-xs text-slate-400 mt-0.5 leading-relaxed">
                  {t("desktopAiDesc")}
                </p>
              </div>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={aiEnabled}
              aria-label={t("desktopAiLabel")}
              disabled={savingKey !== null}
              onClick={() => handleToggle("ai")}
              className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full border transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 disabled:opacity-60 ${
                aiEnabled
                  ? "bg-emerald-500 border-emerald-400"
                  : "bg-slate-800 border-slate-600"
              }`}
            >
              <span
                className={`inline-block h-4 w-4 transform rounded-full bg-white shadow transition-transform ${
                  aiEnabled ? "translate-x-6" : "translate-x-1"
                }`}
              />
            </button>
          </div>

          {/* SNMP Check Toggle */}
          <div className="flex items-start justify-between gap-4 p-3.5 rounded-xl bg-slate-950/70 border border-slate-800">
            <div className="flex items-start gap-3 min-w-0">
              <Network className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
              <div className="min-w-0">
                <div className="text-sm font-medium text-white">{t("desktopSnmpLabel")}</div>
                <p className="text-xs text-slate-400 mt-0.5 leading-relaxed">
                  {t("desktopSnmpDesc")}
                </p>
              </div>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={snmpEnabled}
              aria-label={t("desktopSnmpLabel")}
              disabled={savingKey !== null}
              onClick={() => handleToggle("snmp")}
              className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full border transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 disabled:opacity-60 ${
                snmpEnabled
                  ? "bg-emerald-500 border-emerald-400"
                  : "bg-slate-800 border-slate-600"
              }`}
            >
              <span
                className={`inline-block h-4 w-4 transform rounded-full bg-white shadow transition-transform ${
                  snmpEnabled ? "translate-x-6" : "translate-x-1"
                }`}
              />
            </button>
          </div>

          {savingKey && (
            <div className="flex items-center gap-2 text-xs text-slate-400 px-1">
              <Loader2 className="w-3.5 h-3.5 animate-spin text-emerald-400" />
              {t("desktopSettingsSaving")}
            </div>
          )}

          {error && (
            <div className="flex items-start gap-2 rounded-lg bg-red-500/10 border border-red-500/30 px-3 py-2 text-xs text-red-300">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          <div className="flex items-start gap-2.5 rounded-xl bg-emerald-500/10 border border-emerald-500/20 px-3.5 py-2.5 text-[11px] text-emerald-200 leading-relaxed">
            <Shield className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
            <span>{t("desktopSessionNote")}</span>
          </div>
        </div>

        <div className="px-5 py-3 border-t border-slate-800 flex justify-end">
          <button
            type="button"
            onClick={onClose}
            className="inline-flex items-center h-9 px-4 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium text-white border border-slate-700 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
          >
            {t("closeLabel")}
          </button>
        </div>
      </div>
    </div>
  );
}
