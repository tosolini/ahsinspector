import {
  AlertCircle,
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  Loader2,
  Lock,
  Network,
  RefreshCw,
  ShieldCheck,
  TrendingDown,
  TrendingUp,
  X,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { compareWithSnmp, testSnmpConnection } from "../api/client";
import type { TranslationKey } from "../i18n";
import type {
  AhsAnalysisResult,
  SnmpAuthProtocol,
  SnmpComparisonResult,
  SnmpCredentials,
  SnmpDefaults,
  SnmpDiffEntry,
  SnmpPrivProtocol,
  SnmpScope,
  SnmpTestResponse,
  SnmpVersion,
} from "../types/ahs";
import { formatDiffValue } from "../utils/snmpMerge";

interface Props {
  open: boolean;
  onClose: () => void;
  analysis: AhsAnalysisResult;
  defaults?: SnmpDefaults;
  onApply: (comparison: SnmpComparisonResult, selectedIds: Set<string>) => void;
  t: (key: TranslationKey) => string;
}

type Step = 1 | 2 | 3 | 4;
type DiffFilter = "all" | "missing_in_ahs" | "changed" | "new_event" | "unchanged" | "only_in_ahs";

const DEFAULT_CREDS: SnmpCredentials = {
  version: "2c",
  community: "public",
  username: "",
  auth_protocol: "sha256",
  auth_key: "",
  priv_protocol: "aes",
  priv_key: "",
};

function buildInitialScope(analysis: AhsAnalysisResult): SnmpScope {
  // Always query identity, health, firmware, and IML; pre-select missing subsystems
  return {
    system_ilo: true,
    health: true,
    cpus_memory: analysis.inventory.hardware.memory.length === 0 || analysis.inventory.hardware.cpus.length === 0,
    storage: true,
    nics: true,
    power_thermal: true,
    firmware: true,
    iml_recent: true,
  };
}

function StatusBadge({ entry, t }: { entry: SnmpDiffEntry; t: (key: TranslationKey) => string }) {
  if (entry.transition === "fail_to_ok") {
    return (
      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-semibold bg-emerald-100 text-emerald-800 border border-emerald-200">
        <TrendingUp className="w-3 h-3" />
        {t("snmpTransitionFailToOk")}
      </span>
    );
  }
  if (entry.transition === "ok_to_fail") {
    return (
      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-semibold bg-red-100 text-red-800 border border-red-200">
        <TrendingDown className="w-3 h-3" />
        {t("snmpTransitionOkToFail")}
      </span>
    );
  }
  if (entry.status === "new_event") {
    return (
      <span className="inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-semibold bg-violet-100 text-violet-800 border border-violet-200">
        {t("snmpTransitionNew")}
      </span>
    );
  }
  if (entry.status === "missing_in_ahs") {
    return (
      <span className="inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-semibold bg-sky-100 text-sky-800 border border-sky-200">
        {t("snmpFilterMissing")}
      </span>
    );
  }
  if (entry.status === "changed") {
    return (
      <span className="inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-semibold bg-amber-100 text-amber-800 border border-amber-200">
        {t("snmpFilterChanged")}
      </span>
    );
  }
  if (entry.status === "only_in_ahs") {
    return (
      <span className="inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-semibold bg-slate-100 text-slate-600 border border-slate-200">
        {t("snmpFilterOnlyAhs")}
      </span>
    );
  }
  return (
    <span className="inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-semibold bg-slate-50 text-slate-500 border border-slate-200">
      {t("snmpFilterMatches")}
    </span>
  );
}

export function SnmpWizardModal({ open, onClose, analysis, defaults, onApply, t }: Props) {
  const [step, setStep] = useState<Step>(1);
  const [target, setTarget] = useState("");
  const [port, setPort] = useState(defaults?.port ?? 161);
  const [timeoutSec, setTimeoutSec] = useState(defaults?.timeout ?? 3);
  const [retries, setRetries] = useState(defaults?.retries ?? 1);
  const [creds, setCreds] = useState<SnmpCredentials>(DEFAULT_CREDS);
  const [scope, setScope] = useState<SnmpScope>(() => buildInitialScope(analysis));

  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<SnmpTestResponse | null>(null);
  const [polling, setPolling] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [comparison, setComparison] = useState<SnmpComparisonResult | null>(null);
  const [filter, setFilter] = useState<DiffFilter>("all");
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());

  useEffect(() => {
    if (!open) return;
    setScope(buildInitialScope(analysis));
    setError(null);
  }, [open, analysis.metadata.filename]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  const filteredEntries = useMemo(() => {
    if (!comparison) return [];
    if (filter === "all") return comparison.entries;
    return comparison.entries.filter((e) => e.status === filter);
  }, [comparison, filter]);

  const selectedEntries = useMemo(() => {
    if (!comparison) return [];
    return comparison.entries.filter((e) => selectedIds.has(e.id) && e.apply_supported);
  }, [comparison, selectedIds]);

  if (!open) return null;

  const handleTest = async () => {
    if (!target.trim()) return;
    setError(null);
    setTesting(true);
    setTestResult(null);
    try {
      const res = await testSnmpConnection({
        target: target.trim(),
        port,
        timeout: timeoutSec,
        retries,
        credentials: creds,
      });
      setTestResult(res);
      if (!res.reachable && res.error_message) {
        setError(res.error_message);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setTesting(false);
    }
  };

  const handleRunCompare = async () => {
    if (!target.trim()) {
      setStep(1);
      return;
    }
    setError(null);
    setPolling(true);
    try {
      const res = await compareWithSnmp({
        target: target.trim(),
        port,
        timeout: timeoutSec,
        retries,
        credentials: creds,
        scope,
        analysis,
      });
      setComparison(res);
      const autoSelect = new Set<string>();
      for (const e of res.entries) {
        if (
          e.apply_supported &&
          (e.status === "missing_in_ahs" ||
            e.status === "changed" ||
            e.status === "new_event")
        ) {
          autoSelect.add(e.id);
        }
      }
      setSelectedIds(autoSelect);
      setFilter(
        res.counts.missing_in_ahs + res.counts.changed + res.counts.new_events > 0
          ? "all"
          : "unchanged"
      );
      setStep(3);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setPolling(false);
    }
  };

  const toggleId = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const selectByStatus = (targetStatus: SnmpDiffEntry["status"]) => {
    if (!comparison) return;
    setSelectedIds((prev) => {
      const next = new Set(prev);
      for (const e of comparison.entries) {
        if (e.apply_supported && e.status === targetStatus) next.add(e.id);
      }
      return next;
    });
  };

  const stepsMeta: { id: Step; label: string }[] = [
    { id: 1, label: t("snmpStep1") },
    { id: 2, label: t("snmpStep2") },
    { id: 3, label: t("snmpStep3") },
    { id: 4, label: t("snmpStep4") },
  ];

  const scopeItems: { key: keyof SnmpScope; label: string }[] = [
    { key: "system_ilo", label: t("snmpScopeSystem") },
    { key: "health", label: t("snmpScopeHealth") },
    { key: "cpus_memory", label: t("snmpScopeCpuMem") },
    { key: "storage", label: t("snmpScopeStorage") },
    { key: "power_thermal", label: t("snmpScopePower") },
    { key: "nics", label: t("snmpScopeNics") },
    { key: "firmware", label: t("snmpScopeFirmware") },
    { key: "iml_recent", label: t("snmpScopeIml") },
  ];

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={t("snmpModalTitle")}
      className="fixed inset-0 z-50 bg-slate-950/75 backdrop-blur-sm flex items-center justify-center p-4"
      onClick={onClose}
    >
      <div
        className="w-full max-w-4xl max-h-[90vh] flex flex-col rounded-2xl bg-white shadow-2xl border border-slate-200 overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="bg-slate-950 text-white px-6 py-4 flex items-start justify-between gap-4">
          <div className="flex items-start gap-3">
            <div className="w-10 h-10 rounded-xl bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center shrink-0">
              <Network className="w-5 h-5 text-emerald-400" />
            </div>
            <div>
              <h2 className="text-base sm:text-lg font-semibold">{t("snmpModalTitle")}</h2>
              <p className="text-xs text-slate-400 mt-0.5">{t("snmpModalSubtitle")}</p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label={t("closeLabel")}
            className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition-colors"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Stepper */}
        <div className="bg-slate-900 px-6 py-2.5 flex items-center gap-2 overflow-x-auto border-b border-slate-800">
          {stepsMeta.map((s) => {
            const active = step === s.id;
            const done = step > s.id;
            const disabled = (s.id === 3 || s.id === 4) && !comparison;
            return (
              <button
                key={s.id}
                type="button"
                disabled={disabled}
                onClick={() => setStep(s.id)}
                className={`px-3 py-1 rounded-full text-xs font-medium whitespace-nowrap transition-colors ${
                  active
                    ? "bg-emerald-500 text-slate-950"
                    : done
                    ? "bg-slate-800 text-emerald-300"
                    : "text-slate-400 disabled:opacity-40"
                }`}
              >
                {s.label}
              </button>
            );
          })}
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto p-6 space-y-5">
          {error && (
            <div className="rounded-xl bg-red-50 border border-red-200 px-4 py-3 text-sm text-red-800 flex items-start gap-2.5">
              <AlertCircle className="w-4 h-4 mt-0.5 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          {/* STEP 1: CONNECTION */}
          {step === 1 && (
            <div className="space-y-4">
              <div className="rounded-xl bg-slate-50 border border-slate-200 px-4 py-2.5 text-xs text-slate-600 flex items-center gap-2">
                <Lock className="w-3.5 h-3.5 text-emerald-600 shrink-0" />
                {t("snmpMemoryOnlyNotice")}
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                <div className="sm:col-span-2">
                  <label className="block text-xs font-semibold text-slate-700 mb-1">
                    {t("snmpTargetLabel")}
                  </label>
                  <input
                    type="text"
                    value={target}
                    onChange={(e) => setTarget(e.target.value)}
                    placeholder={t("snmpTargetPlaceholder")}
                    className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-emerald-500/30"
                  />
                </div>
                <div>
                  <label className="block text-xs font-semibold text-slate-700 mb-1">
                    {t("snmpPortLabel")}
                  </label>
                  <input
                    type="number"
                    min={1}
                    max={65535}
                    value={port}
                    onChange={(e) => setPort(Number(e.target.value) || 161)}
                    className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-emerald-500/30"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                <div>
                  <label className="block text-xs font-semibold text-slate-700 mb-1">
                    {t("snmpVersionLabel")}
                  </label>
                  <select
                    value={creds.version}
                    onChange={(e) =>
                      setCreds((c) => ({ ...c, version: e.target.value as SnmpVersion }))
                    }
                    className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white focus:outline-none focus:ring-2 focus:ring-emerald-500/30"
                  >
                    <option value="2c">SNMPv2c</option>
                    <option value="1">SNMPv1</option>
                    <option value="3">SNMPv3</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-semibold text-slate-700 mb-1">
                    {t("snmpTimeoutLabel")}
                  </label>
                  <input
                    type="number"
                    step={0.5}
                    min={0.5}
                    max={15}
                    value={timeoutSec}
                    onChange={(e) => setTimeoutSec(Number(e.target.value) || 3)}
                    className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-emerald-500/30"
                  />
                </div>
                <div>
                  <label className="block text-xs font-semibold text-slate-700 mb-1">
                    {t("snmpRetriesLabel")}
                  </label>
                  <input
                    type="number"
                    min={0}
                    max={3}
                    value={retries}
                    onChange={(e) => setRetries(Number(e.target.value))}
                    className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-emerald-500/30"
                  />
                </div>
              </div>

              {creds.version === "3" ? (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 rounded-xl border border-slate-200 p-4 bg-slate-50/70">
                  <div className="sm:col-span-2">
                    <label className="block text-xs font-semibold text-slate-700 mb-1">
                      {t("snmpUsernameLabel")}
                    </label>
                    <input
                      type="text"
                      value={creds.username}
                      onChange={(e) => setCreds((c) => ({ ...c, username: e.target.value }))}
                      className="w-full px-3 py-2 text-sm font-mono bg-white border border-slate-300 rounded-lg"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-semibold text-slate-700 mb-1">
                      {t("snmpAuthProtoLabel")}
                    </label>
                    <select
                      value={creds.auth_protocol}
                      onChange={(e) =>
                        setCreds((c) => ({ ...c, auth_protocol: e.target.value as SnmpAuthProtocol }))
                      }
                      className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-lg"
                    >
                      <option value="none">None</option>
                      <option value="md5">MD5</option>
                      <option value="sha">SHA-1</option>
                      <option value="sha224">SHA-224</option>
                      <option value="sha256">SHA-256</option>
                      <option value="sha384">SHA-384</option>
                      <option value="sha512">SHA-512</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-xs font-semibold text-slate-700 mb-1">
                      {t("snmpAuthKeyLabel")}
                    </label>
                    <input
                      type="password"
                      autoComplete="off"
                      value={creds.auth_key}
                      disabled={creds.auth_protocol === "none"}
                      onChange={(e) => setCreds((c) => ({ ...c, auth_key: e.target.value }))}
                      className="w-full px-3 py-2 text-sm font-mono bg-white border border-slate-300 rounded-lg disabled:bg-slate-100"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-semibold text-slate-700 mb-1">
                      {t("snmpPrivProtoLabel")}
                    </label>
                    <select
                      value={creds.priv_protocol}
                      onChange={(e) =>
                        setCreds((c) => ({ ...c, priv_protocol: e.target.value as SnmpPrivProtocol }))
                      }
                      className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-lg"
                    >
                      <option value="none">None</option>
                      <option value="des">DES</option>
                      <option value="aes">AES-128</option>
                      <option value="aes192">AES-192</option>
                      <option value="aes256">AES-256</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-xs font-semibold text-slate-700 mb-1">
                      {t("snmpPrivKeyLabel")}
                    </label>
                    <input
                      type="password"
                      autoComplete="off"
                      value={creds.priv_key}
                      disabled={creds.priv_protocol === "none"}
                      onChange={(e) => setCreds((c) => ({ ...c, priv_key: e.target.value }))}
                      className="w-full px-3 py-2 text-sm font-mono bg-white border border-slate-300 rounded-lg disabled:bg-slate-100"
                    />
                  </div>
                </div>
              ) : (
                <div>
                  <label className="block text-xs font-semibold text-slate-700 mb-1">
                    {t("snmpCommunityLabel")}
                  </label>
                  <input
                    type="text"
                    autoComplete="off"
                    value={creds.community}
                    onChange={(e) => setCreds((c) => ({ ...c, community: e.target.value }))}
                    placeholder="public"
                    className="w-full sm:max-w-sm px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-emerald-500/30"
                  />
                </div>
              )}

              <div className="flex flex-wrap items-center gap-3 pt-2">
                <button
                  type="button"
                  disabled={testing || !target.trim()}
                  onClick={handleTest}
                  className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 text-white text-sm font-medium disabled:opacity-50"
                >
                  {testing ? <Loader2 className="w-4 h-4 animate-spin" /> : <RefreshCw className="w-4 h-4" />}
                  {testing ? t("snmpTesting") : t("snmpTestBtn")}
                </button>
              </div>

              {testResult && testResult.reachable && (
                <div className="rounded-xl bg-emerald-50 border border-emerald-200 p-4 text-sm space-y-1">
                  <div className="font-semibold text-emerald-800 flex items-center gap-2">
                    <CheckCircle2 className="w-4 h-4" />
                    {t("snmpTestOk")}
                    {testResult.latency_ms !== null && (
                      <span className="font-mono text-xs font-normal text-emerald-700">
                        ({testResult.latency_ms} ms)
                      </span>
                    )}
                  </div>
                  <div className="text-xs font-mono text-emerald-900 grid grid-cols-1 sm:grid-cols-2 gap-1 pt-1">
                    <span>Model: {testResult.server_model || "—"}</span>
                    <span>iLO: {testResult.ilo_generation} {testResult.ilo_firmware_version || ""}</span>
                    <span>Hostname: {testResult.sys_name || "—"}</span>
                    <span>Uptime: {testResult.sys_uptime || "—"}</span>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* STEP 2: SCOPE & POLL */}
          {step === 2 && (
            <div className="space-y-4">
              <p className="text-sm text-slate-600">{t("snmpScopeDesc")}</p>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                {scopeItems.map(({ key, label }) => (
                  <label
                    key={key}
                    className={`flex items-center gap-3 p-3.5 rounded-xl border cursor-pointer transition-colors ${
                      scope[key]
                        ? "border-emerald-300 bg-emerald-50/50 text-slate-900"
                        : "border-slate-200 bg-white text-slate-600"
                    }`}
                  >
                    <input
                      type="checkbox"
                      checked={scope[key]}
                      onChange={(e) => setScope((s) => ({ ...s, [key]: e.target.checked }))}
                      className="w-4 h-4 accent-emerald-600"
                    />
                    <span className="text-sm font-medium">{label}</span>
                  </label>
                ))}
              </div>
              <div className="rounded-xl bg-amber-50 border border-amber-200 px-4 py-2.5 text-xs text-amber-900 flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                {t("snmpAmsHint")}
              </div>
            </div>
          )}

          {/* STEP 3: DIFF REVIEW */}
          {step === 3 && comparison && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono bg-slate-50 border border-slate-200 rounded-xl px-4 py-2.5">
                <span>
                  <strong className="text-slate-700">{t("snmpStaticLabel")}:</strong>{" "}
                  {comparison.ahs_log_end || "N/A"}
                </span>
                <span>
                  <strong className="text-emerald-700">{t("snmpLiveLabel")}:</strong>{" "}
                  {comparison.snmp_checked_at} (SNMPv{comparison.version_used})
                </span>
              </div>

              {/* KPI Transition & Diff Summary */}
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
                <div className="rounded-xl border border-sky-200 bg-sky-50 px-3 py-2">
                  <div className="text-sky-700 font-semibold">{t("snmpFilterMissing")}</div>
                  <div className="text-lg font-mono font-bold text-sky-900">{comparison.counts.missing_in_ahs}</div>
                </div>
                <div className="rounded-xl border border-amber-200 bg-amber-50 px-3 py-2">
                  <div className="text-amber-700 font-semibold">{t("snmpFilterChanged")}</div>
                  <div className="text-lg font-mono font-bold text-amber-900">{comparison.counts.changed}</div>
                </div>
                <div className="rounded-xl border border-emerald-200 bg-emerald-50 px-3 py-2">
                  <div className="text-emerald-700 font-semibold">{t("snmpTransitionFailToOk")}</div>
                  <div className="text-lg font-mono font-bold text-emerald-900">{comparison.counts.fail_to_ok}</div>
                </div>
                <div className="rounded-xl border border-red-200 bg-red-50 px-3 py-2">
                  <div className="text-red-700 font-semibold">{t("snmpTransitionOkToFail")}</div>
                  <div className="text-lg font-mono font-bold text-red-900">{comparison.counts.ok_to_fail}</div>
                </div>
              </div>

              {/* Probe Status Pills */}
              <div className="flex flex-wrap gap-1.5">
                {comparison.probes.map((p) => {
                  const cls =
                    p.status === "ok"
                      ? "bg-emerald-50 text-emerald-700 border-emerald-200"
                      : p.status === "empty"
                      ? "bg-amber-50 text-amber-800 border-amber-200"
                      : "bg-red-50 text-red-700 border-red-200";
                  return (
                    <span
                      key={p.group}
                      title={p.note || undefined}
                      className={`px-2 py-0.5 rounded border text-[11px] font-mono ${cls}`}
                    >
                      {p.group}: {p.status} ({p.items_found})
                    </span>
                  );
                })}
              </div>

              {/* Filters & Bulk Select */}
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap gap-1">
                  {(
                    [
                      ["all", `${t("snmpFilterAll")} (${comparison.entries.length})`],
                      ["missing_in_ahs", `${t("snmpFilterMissing")} (${comparison.counts.missing_in_ahs})`],
                      ["changed", `${t("snmpFilterChanged")} (${comparison.counts.changed})`],
                      ["new_event", `${t("snmpFilterNewEvents")} (${comparison.counts.new_events})`],
                      ["unchanged", `${t("snmpFilterMatches")} (${comparison.counts.unchanged})`],
                      ["only_in_ahs", `${t("snmpFilterOnlyAhs")} (${comparison.counts.only_in_ahs})`],
                    ] as [DiffFilter, string][]
                  ).map(([id, label]) => (
                    <button
                      key={id}
                      type="button"
                      onClick={() => setFilter(id)}
                      className={`px-2.5 py-1 rounded-lg text-xs font-medium border transition-colors ${
                        filter === id
                          ? "bg-slate-900 text-white border-slate-900"
                          : "bg-white text-slate-600 border-slate-200 hover:bg-slate-50"
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
                <div className="flex gap-1.5">
                  <button
                    type="button"
                    onClick={() => selectByStatus("missing_in_ahs")}
                    className="px-2 py-1 text-[11px] font-medium rounded border border-sky-200 text-sky-700 hover:bg-sky-50"
                  >
                    {t("snmpSelectMissing")}
                  </button>
                  <button
                    type="button"
                    onClick={() => selectByStatus("changed")}
                    className="px-2 py-1 text-[11px] font-medium rounded border border-amber-200 text-amber-700 hover:bg-amber-50"
                  >
                    {t("snmpSelectChanged")}
                  </button>
                  <button
                    type="button"
                    onClick={() => setSelectedIds(new Set())}
                    className="px-2 py-1 text-[11px] font-medium rounded border border-slate-200 text-slate-600 hover:bg-slate-50"
                  >
                    {t("snmpSelectNone")}
                  </button>
                </div>
              </div>

              {/* Diff Table */}
              <div className="border border-slate-200 rounded-xl overflow-hidden">
                <div className="max-h-72 overflow-y-auto divide-y divide-slate-100">
                  {filteredEntries.length === 0 ? (
                    <p className="p-6 text-center text-sm text-slate-500">{t("snmpNoDiffItems")}</p>
                  ) : (
                    filteredEntries.map((entry) => {
                      const checked = selectedIds.has(entry.id);
                      return (
                        <label
                          key={entry.id}
                          className={`flex items-start gap-3 px-4 py-3 text-xs transition-colors ${
                            entry.apply_supported ? "cursor-pointer hover:bg-slate-50" : "opacity-75"
                          } ${checked ? "bg-emerald-50/30" : ""}`}
                        >
                          <input
                            type="checkbox"
                            disabled={!entry.apply_supported}
                            checked={checked}
                            onChange={() => toggleId(entry.id)}
                            className="mt-1 w-4 h-4 accent-emerald-600 shrink-0"
                          />
                          <div className="flex-1 min-w-0 space-y-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="font-semibold text-slate-900">{entry.label}</span>
                              <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-600 font-mono text-[10px] uppercase">
                                {entry.section}
                              </span>
                              <StatusBadge entry={entry} t={t} />
                            </div>
                            <div className="grid grid-cols-1 md:grid-cols-2 gap-2 font-mono text-[11px]">
                              <div className="rounded bg-slate-50 border border-slate-200 px-2 py-1 text-slate-600 break-words">
                                <span className="text-[10px] uppercase text-slate-400 block">
                                  {t("snmpStaticLabel")}
                                </span>
                                {formatDiffValue(entry.ahs_value)}
                              </div>
                              <div className="rounded bg-emerald-50/40 border border-emerald-200/70 px-2 py-1 text-slate-800 break-words">
                                <span className="text-[10px] uppercase text-emerald-700 block">
                                  {t("snmpLiveLabel")}
                                </span>
                                {formatDiffValue(entry.snmp_value)}
                              </div>
                            </div>
                          </div>
                        </label>
                      );
                    })
                  )}
                </div>
              </div>
            </div>
          )}

          {/* STEP 4: APPLY SUMMARY */}
          {step === 4 && comparison && (
            <div className="space-y-4">
              <div className="rounded-xl bg-emerald-50 border border-emerald-200 p-4 space-y-1">
                <div className="font-semibold text-emerald-900 flex items-center gap-2">
                  <ShieldCheck className="w-4 h-4" />
                  {t("snmpApplySummaryTitle")} ({selectedEntries.length} {t("snmpSelectedCount")})
                </div>
                <p className="text-xs text-emerald-800">{t("snmpApplySummaryDesc")}</p>
              </div>
              <div className="border border-slate-200 rounded-xl max-h-64 overflow-y-auto divide-y divide-slate-100">
                {selectedEntries.map((entry) => (
                  <div key={entry.id} className="px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs">
                    <span className="font-medium text-slate-900">{entry.label}</span>
                    <StatusBadge entry={entry} t={t} />
                  </div>
                ))}
                {selectedEntries.length === 0 && (
                  <p className="p-6 text-center text-sm text-slate-500">{t("snmpNoDiffItems")}</p>
                )}
              </div>
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="px-6 py-4 bg-slate-50 border-t border-slate-200 flex items-center justify-between gap-3">
          <button
            type="button"
            onClick={() => (step === 1 ? onClose() : setStep((s) => (s - 1) as Step))}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg border border-slate-300 bg-white hover:bg-slate-100 text-sm font-medium text-slate-700"
          >
            {step > 1 && <ArrowLeft className="w-4 h-4" />}
            {step === 1 ? t("closeLabel") : t("snmpBack")}
          </button>

          <div className="flex items-center gap-2">
            {step === 1 && (
              <button
                type="button"
                disabled={!target.trim()}
                onClick={() => setStep(2)}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-medium disabled:opacity-50"
              >
                {t("snmpNext")}
                <ArrowRight className="w-4 h-4" />
              </button>
            )}
            {step === 2 && (
              <button
                type="button"
                disabled={polling || !Object.values(scope).some(Boolean)}
                onClick={handleRunCompare}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-medium disabled:opacity-50"
              >
                {polling ? <Loader2 className="w-4 h-4 animate-spin" /> : <Network className="w-4 h-4" />}
                {polling ? t("snmpPolling") : t("snmpRunPollBtn")}
              </button>
            )}
            {step === 3 && (
              <button
                type="button"
                onClick={() => setStep(4)}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-medium"
              >
                {t("snmpNext")} ({selectedEntries.length})
                <ArrowRight className="w-4 h-4" />
              </button>
            )}
            {step === 4 && comparison && (
              <button
                type="button"
                disabled={selectedEntries.length === 0}
                onClick={() => {
                  onApply(comparison, selectedIds);
                  onClose();
                }}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-medium disabled:opacity-50"
              >
                <CheckCircle2 className="w-4 h-4" />
                {t("snmpApplyBtn")}
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
