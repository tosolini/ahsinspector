import {
  AlertCircle,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Cpu,
  Info,
  Maximize2,
  Network,
  RotateCcw,
  Server,
  ShieldAlert,
  TrendingDown,
  TrendingUp,
  X,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import type { TranslationKey } from "../i18n";
import type { AhsAnalysisResult, Severity } from "../types/ahs";
import { resolveServerImage } from "../utils/serverImage";
import { detectAhsGaps, formatDiffValue } from "../utils/snmpMerge";
import { SeverityBadge } from "./SeverityBadge";

export interface EventFilterPreset {
  severity: Severity | "ALL";
  repaired: "ALL" | "ACTIVE" | "REPAIRED";
  search?: string;
}

interface Props {
  data: AhsAnalysisResult;
  t: (key: TranslationKey) => string;
  onFilterEvents: (preset: EventFilterPreset) => void;
  snmpEnabled?: boolean;
  onOpenSnmp?: () => void;
  onResetSnmp?: () => void;
}

export function HealthCockpit({
  data,
  t,
  onFilterEvents,
  snmpEnabled = false,
  onOpenSnmp,
  onResetSnmp,
}: Props) {
  const { metadata: m, summary: s } = data;
  const gaps = useMemo(() => detectAhsGaps(data), [data]);

  const serverMatch = useMemo(
    () =>
      resolveServerImage({
        server_model: m.server_model,
        product_id: m.product_id,
      }),
    [m.server_model, m.product_id]
  );

  const [frontError, setFrontError] = useState(false);
  const [rearError, setRearError] = useState(false);
  const [previewSide, setPreviewSide] = useState<"front" | "rear" | null>(null);
  const [showAllSnmpChanges, setShowAllSnmpChanges] = useState(false);

  const snmpHighlights = useMemo(() => {
    const entries = data.snmp_enrichment?.applied_entries ?? [];
    const rank = (e: (typeof entries)[number]) => {
      if (e.transition === "ok_to_fail") return 0;
      if (e.transition === "fail_to_ok") return 1;
      if (e.status === "new_event") return 2;
      if (e.status === "changed") return 3;
      return 4;
    };
    return entries
      .filter((e) => e.transition === "ok_to_fail" || e.transition === "fail_to_ok" || e.status === "new_event" || e.status === "changed")
      .sort((a, b) => rank(a) - rank(b));
  }, [data.snmp_enrichment]);

  useEffect(() => {
    setFrontError(false);
    setRearError(false);
    setPreviewSide(null);
  }, [serverMatch?.slug, m.filename]);

  useEffect(() => {
    if (!previewSide) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setPreviewSide(null);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [previewSide]);

  const frontSrc = serverMatch && !frontError ? serverMatch.front_image : null;
  const rearSrc = serverMatch && !rearError ? serverMatch.rear_image : null;
  const hasAnyElevation = Boolean(frontSrc || rearSrc);
  const elevationViews: {
    side: "front" | "rear";
    label: string;
    alt: string;
    src: string | null;
    onError: () => void;
  }[] = [
    {
      side: "front",
      label: t("serverFrontLabel"),
      alt: `${m.server_model || serverMatch?.model || "Server"} — ${t("serverImageAlt")}`,
      src: frontSrc,
      onError: () => setFrontError(true),
    },
    {
      side: "rear",
      label: t("serverRearLabel"),
      alt: `${m.server_model || serverMatch?.model || "Server"} — ${t("serverRearAlt")}`,
      src: rearSrc,
      onError: () => setRearError(true),
    },
  ];
  const activePreviewView = previewSide
    ? elevationViews.find((v) => v.side === previewSide && v.src) ?? null
    : null;

  const overallStatus =
    s.critical > 0
      ? {
          label: t("statusCritical"),
          cls: "bg-red-500/15 text-red-200 border-red-400/30",
          Icon: AlertCircle,
        }
      : s.caution > 0
      ? {
          label: t("statusCaution"),
          cls: "bg-amber-500/15 text-amber-200 border-amber-400/30",
          Icon: AlertTriangle,
        }
      : {
          label: t("statusHealthy"),
          cls: "bg-emerald-500/15 text-emerald-200 border-emerald-400/30",
          Icon: CheckCircle2,
        };

  const kpis: {
    key: string;
    label: string;
    desc: string;
    count: number;
    preset: EventFilterPreset;
    accent: string;
    Icon: typeof AlertCircle;
  }[] = [
    {
      key: "critical",
      label: t("kpiCritical"),
      desc: t("kpiCriticalDesc"),
      count: s.critical,
      preset: { severity: "Critical", repaired: "ACTIVE" },
      accent: "border-l-4 border-l-red-500 hover:border-red-300 text-red-700",
      Icon: AlertCircle,
    },
    {
      key: "caution",
      label: t("kpiCaution"),
      desc: t("kpiCautionDesc"),
      count: s.caution,
      preset: { severity: "Caution", repaired: "ACTIVE" },
      accent: "border-l-4 border-l-amber-500 hover:border-amber-300 text-amber-700",
      Icon: AlertTriangle,
    },
    {
      key: "repaired",
      label: t("kpiRepaired"),
      desc: t("kpiRepairedDesc"),
      count: s.repaired,
      preset: { severity: "Repaired", repaired: "REPAIRED" },
      accent: "border-l-4 border-l-sky-500 hover:border-sky-300 text-sky-700",
      Icon: CheckCircle2,
    },
    {
      key: "info",
      label: t("kpiInfo"),
      desc: t("kpiInfoDesc"),
      count: s.informational,
      preset: { severity: "Informational", repaired: "ACTIVE" },
      accent: "border-l-4 border-l-slate-400 hover:border-slate-300 text-slate-700",
      Icon: Info,
    },
  ];

  return (
    <div className="space-y-6">
      {/* SNMP Overlay Status / Missing Data Hint */}
      {data.snmp_enrichment && (
        <div className="rounded-xl bg-emerald-50 border border-emerald-200 px-4 py-3 flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="flex flex-wrap items-center gap-2 text-emerald-900">
            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-emerald-600 text-white font-semibold">
              <Network className="w-3 h-3" />
              {t("snmpOverlayBadge")}
            </span>
            <span className="font-mono">
              {data.snmp_enrichment.applied_count} updates · {data.snmp_enrichment.checked_at}
            </span>
            {data.snmp_enrichment.fail_to_ok > 0 && (
              <span className="px-2 py-0.5 rounded-full bg-emerald-100 text-emerald-800 font-semibold border border-emerald-300">
                {t("snmpTransitionFailToOk")}: {data.snmp_enrichment.fail_to_ok}
              </span>
            )}
            {data.snmp_enrichment.ok_to_fail > 0 && (
              <span className="px-2 py-0.5 rounded-full bg-red-100 text-red-800 font-semibold border border-red-300">
                {t("snmpTransitionOkToFail")}: {data.snmp_enrichment.ok_to_fail}
              </span>
            )}
          </div>
          {onResetSnmp && (
            <button
              type="button"
              onClick={onResetSnmp}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-white border border-emerald-300 text-emerald-800 hover:bg-emerald-100 font-medium"
            >
              <RotateCcw className="w-3 h-3" />
              {t("snmpResetBtn")}
            </button>
          )}
        </div>
      )}

      {!data.snmp_enrichment && snmpEnabled && gaps.length > 0 && onOpenSnmp && (
        <div className="rounded-xl bg-sky-50 border border-sky-200 px-4 py-3 flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="flex items-start gap-2 text-sky-900">
            <Info className="w-4 h-4 text-sky-600 shrink-0 mt-0.5" />
            <div>
              <strong>{t("snmpMissingBanner")}:</strong>{" "}
              <span className="font-mono">{gaps.join(", ")}</span>. {t("snmpMissingHint")}
            </div>
          </div>
          <button
            type="button"
            onClick={onOpenSnmp}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white font-medium shrink-0"
          >
            <Network className="w-3.5 h-3.5" />
            {t("snmpWizardBtn")}
          </button>
        </div>
      )}

      {/* Server Summary Banner */}
      <div className="rounded-2xl bg-slate-900 text-white p-6 shadow-sm border border-slate-800">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div className="flex items-start gap-4">
            <div className="w-12 h-12 rounded-xl bg-slate-800 border border-slate-700 flex items-center justify-center shrink-0">
              <Server className="w-6 h-6 text-emerald-400" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2.5">
                <h2 className="text-xl font-semibold tracking-tight">
                  {m.server_model || m.filename}
                </h2>
                <span className="px-2.5 py-0.5 rounded-full text-xs font-mono bg-slate-800 text-emerald-300 border border-slate-700">
                  {m.ilo_generation}
                </span>
                {m.ilo_firmware_version && (
                  <span className="px-2.5 py-0.5 rounded-full text-xs font-mono bg-slate-800/80 text-slate-200 border border-slate-700">
                    {m.ilo_firmware_version}
                  </span>
                )}
              </div>
              <p className="text-xs text-slate-400 font-mono mt-1">
                {m.filename} · {(m.file_size_bytes / (1024 * 1024)).toFixed(2)} MB
              </p>
            </div>
          </div>

          <div
            className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-xl border text-sm font-medium self-start ${overallStatus.cls}`}
          >
            <overallStatus.Icon className="w-4 h-4 shrink-0" />
            {overallStatus.label}
          </div>
        </div>

        {/* Server Front & Rear Elevation Row / Generic Placeholder */}
        {hasAnyElevation && serverMatch ? (
          <div className="mt-5 grid grid-cols-1 md:grid-cols-2 gap-3">
            {elevationViews.map((view) =>
              view.src ? (
                <button
                  key={view.side}
                  type="button"
                  onClick={() => setPreviewSide(view.side)}
                  className="w-full group rounded-xl bg-slate-950/75 hover:bg-slate-950 border border-slate-800 hover:border-slate-700 px-4 py-3 transition-colors text-left flex flex-col justify-between"
                >
                  <div className="flex items-center justify-between gap-2 mb-2.5 text-[11px] text-slate-400">
                    <div className="flex items-center gap-2 min-w-0">
                      <span className="px-1.5 py-0.5 rounded bg-slate-800/90 text-emerald-300 font-mono text-[10px] uppercase tracking-wider border border-slate-700 shrink-0">
                        {view.label}
                      </span>
                      <span className="font-mono text-slate-300 truncate">{serverMatch.model}</span>
                      {serverMatch.u_height != null && serverMatch.u_height > 0 && (
                        <span className="px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 font-mono text-[10px] border border-slate-700 shrink-0">
                          {serverMatch.u_height}U
                        </span>
                      )}
                    </div>
                    <span className="inline-flex items-center gap-1 text-slate-400 group-hover:text-emerald-300 transition-colors shrink-0">
                      <Maximize2 className="w-3 h-3" />
                      {t("serverImageInspect")}
                    </span>
                  </div>
                  <div className="flex items-center justify-center py-1 min-h-[5.5rem]">
                    <img
                      src={view.src}
                      alt={view.alt}
                      onError={view.onError}
                      className="max-h-24 w-auto max-w-full object-contain rounded-sm"
                    />
                  </div>
                </button>
              ) : (
                <div
                  key={view.side}
                  className="w-full rounded-xl bg-slate-950/45 border border-dashed border-slate-800 px-4 py-3 flex flex-col justify-between"
                >
                  <div className="flex items-center gap-2 text-[11px] text-slate-500">
                    <span className="px-1.5 py-0.5 rounded bg-slate-900 text-slate-400 font-mono text-[10px] uppercase tracking-wider border border-slate-800">
                      {view.label}
                    </span>
                    <span className="font-mono truncate">{t("serverSideUnavailable")}</span>
                  </div>
                  <div className="flex items-center justify-center py-4 min-h-[5.5rem]">
                    <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-slate-900/80 border border-slate-800">
                      <Server className="w-4 h-4 text-slate-500 shrink-0" />
                      <span className="font-mono text-xs font-semibold tracking-[0.25em] text-slate-400 uppercase">
                        {t("serverPlaceholderLabel")}
                      </span>
                    </div>
                  </div>
                </div>
              )
            )}
          </div>
        ) : (
          <div className="mt-5 w-full rounded-xl bg-slate-950/55 border border-dashed border-slate-800 px-4 py-4 flex flex-col sm:flex-row items-center justify-between gap-3">
            <div className="flex items-center gap-3 w-full sm:w-auto">
              <div className="flex items-center gap-2.5 px-3.5 py-2 rounded-lg bg-slate-900/90 border border-slate-800">
                <div className="flex flex-col gap-1 shrink-0" aria-hidden="true">
                  <span className="w-1.5 h-1.5 rounded-full bg-emerald-400/70 block" />
                  <span className="w-1.5 h-1.5 rounded-full bg-slate-600 block" />
                </div>
                <div className="h-5 w-px bg-slate-800" aria-hidden="true" />
                <Server className="w-4 h-4 text-slate-400 shrink-0" />
                <span className="font-mono text-xs font-semibold tracking-[0.28em] text-slate-300 uppercase">
                  {t("serverPlaceholderLabel")}
                </span>
              </div>
              <div className="hidden md:flex items-center gap-1.5 opacity-40" aria-hidden="true">
                {Array.from({ length: 6 }).map((_, idx) => (
                  <span
                    key={idx}
                    className="w-4 h-6 rounded-sm border border-slate-700 bg-slate-900/80 block"
                  />
                ))}
              </div>
            </div>
            <span className="text-[11px] text-slate-500 font-mono text-center sm:text-right">
              {t("serverPlaceholderHint")}
            </span>
          </div>
        )}

        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-4 mt-6 pt-5 border-t border-slate-800 text-xs">
          <div>
            <div className="text-slate-400">{t("biosVersion")}</div>
            <div className="font-mono text-slate-100 mt-0.5">{m.bios_version || "N/A"}</div>
          </div>
          <div>
            <div className="text-slate-400">{t("serialNumber")}</div>
            <div className="font-mono text-slate-100 mt-0.5">{m.serial_number || "N/A"}</div>
          </div>
          <div>
            <div className="text-slate-400">{t("productId")}</div>
            <div className="font-mono text-slate-100 mt-0.5">{m.product_id || "N/A"}</div>
          </div>
          <div>
            <div className="text-slate-400">{t("hostname")}</div>
            <div className="font-mono text-slate-100 mt-0.5">{m.hostname || "N/A"}</div>
          </div>
          <div>
            <div className="text-slate-400">{t("logRange")}</div>
            <div className="font-mono text-slate-100 mt-0.5">
              {m.log_start || "?"} → {m.log_end || "?"}
            </div>
          </div>
          <div>
            <div className="text-slate-400">{t("totalEvents")}</div>
            <div className="font-mono text-slate-100 mt-0.5 font-semibold">
              {s.total_events.toLocaleString()}
            </div>
          </div>
        </div>
      </div>

      {/* 4 Clickable KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {kpis.map((kpi) => (
          <button
            key={kpi.key}
            type="button"
            onClick={() => onFilterEvents(kpi.preset)}
            className={`text-left bg-white rounded-xl border border-slate-200 p-5 shadow-sm transition-all hover:shadow ${kpi.accent}`}
          >
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold uppercase tracking-wider text-slate-500">
                {kpi.label}
              </span>
              <kpi.Icon className="w-5 h-5 opacity-80" />
            </div>
            <div className="text-3xl font-bold text-slate-900 mt-2 font-mono">
              {kpi.count.toLocaleString()}
            </div>
            <div className="text-xs text-slate-500 mt-1">{kpi.desc}</div>
            <div className="text-[11px] font-medium text-slate-400 mt-3 inline-flex items-center gap-1">
              {t("clickToFilter")} <ArrowRight className="w-3 h-3" />
            </div>
          </button>
        ))}
      </div>

      {/* Priority Fault Detection Box */}
      {data.snmp_enrichment && snmpHighlights.length > 0 && (
        <div className="bg-white rounded-2xl border border-emerald-200 shadow-sm overflow-hidden">
          <div className="px-6 py-4 border-b border-emerald-100 flex flex-wrap items-center justify-between gap-3 bg-emerald-50/60">
            <div className="flex items-center gap-2.5">
              <Network className="w-5 h-5 text-emerald-700" />
              <div>
                <h3 className="text-base font-semibold text-slate-900">
                  {t("snmpChangesTitle")}
                </h3>
                <p className="text-xs text-slate-600">{t("snmpChangesDesc")}</p>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <span className="text-xs font-mono px-2.5 py-1 rounded-full bg-emerald-100 text-emerald-800 border border-emerald-200">
                {snmpHighlights.length}
              </span>
              {snmpHighlights.length > 6 && (
                <button
                  type="button"
                  onClick={() => setShowAllSnmpChanges((v) => !v)}
                  className="text-xs font-medium text-emerald-800 hover:text-emerald-950 underline-offset-2 hover:underline"
                >
                  {showAllSnmpChanges ? t("snmpShowLess") : t("snmpShowAll")}
                </button>
              )}
            </div>
          </div>

          <div className="divide-y divide-slate-100">
            {(showAllSnmpChanges ? snmpHighlights : snmpHighlights.slice(0, 6)).map((entry) => (
              <div
                key={entry.id}
                className="p-4 sm:px-6 flex flex-col md:flex-row md:items-center justify-between gap-3 text-xs"
              >
                <div className="space-y-1 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    {entry.transition === "ok_to_fail" && (
                      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-semibold bg-red-100 text-red-800 border border-red-200">
                        <TrendingDown className="w-3 h-3" />
                        {t("snmpTransitionOkToFail")}
                      </span>
                    )}
                    {entry.transition === "fail_to_ok" && (
                      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-semibold bg-emerald-100 text-emerald-800 border border-emerald-200">
                        <TrendingUp className="w-3 h-3" />
                        {t("snmpTransitionFailToOk")}
                      </span>
                    )}
                    {entry.status === "new_event" && (
                      <span className="inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-semibold bg-violet-100 text-violet-800 border border-violet-200">
                        {t("snmpTransitionNew")}
                      </span>
                    )}
                    {entry.status === "changed" && !entry.transition && (
                      <span className="inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-semibold bg-amber-100 text-amber-800 border border-amber-200">
                        {t("snmpFilterChanged")}
                      </span>
                    )}
                    <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-600 font-mono text-[10px] uppercase">
                      {entry.section}
                    </span>
                    <span className="font-semibold text-slate-900">{entry.label}</span>
                  </div>
                  <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-slate-600">
                    <span className="px-2 py-0.5 rounded bg-slate-50 border border-slate-200 break-words">
                      {t("snmpStaticLabel")}: {formatDiffValue(entry.ahs_value)}
                    </span>
                    <ArrowRight className="w-3 h-3 text-slate-400 shrink-0" />
                    <span className="px-2 py-0.5 rounded bg-emerald-50 border border-emerald-200 text-slate-900 break-words">
                      {t("snmpLiveLabel")}: {formatDiffValue(entry.snmp_value)}
                    </span>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="bg-white rounded-2xl border border-slate-200 shadow-sm overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between gap-4 bg-slate-50/70">
          <div className="flex items-center gap-2.5">
            <ShieldAlert className="w-5 h-5 text-red-600" />
            <div>
              <h3 className="text-base font-semibold text-slate-900">
                {t("faultDetectionTitle")}
              </h3>
              <p className="text-xs text-slate-500">{t("faultDetectionDesc")}</p>
            </div>
          </div>
          <span className="text-xs font-mono px-2.5 py-1 rounded-full bg-slate-200/70 text-slate-700">
            {s.top_faults.length}
          </span>
        </div>

        {s.top_faults.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-500 flex flex-col items-center gap-2">
            <CheckCircle2 className="w-8 h-8 text-emerald-500" />
            {t("noActiveFaults")}
          </div>
        ) : (
          <div className="divide-y divide-slate-100">
            {s.top_faults.map((fg) => (
              <div
                key={fg.fingerprint}
                className="p-4 sm:px-6 hover:bg-slate-50/80 transition-colors flex flex-col md:flex-row md:items-center justify-between gap-3"
              >
                <div className="space-y-1.5 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={fg.severity} />
                    <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-700 text-xs font-mono border border-slate-200">
                      {fg.source}
                    </span>
                    <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-700 text-xs font-medium">
                      {fg.event_class}
                    </span>
                    {fg.fingerprint.startsWith("snmp-") && (
                      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-emerald-100 text-emerald-800 border border-emerald-200 text-[11px] font-semibold">
                        <Network className="w-3 h-3" />
                        {t("snmpLiveBadge")}
                      </span>
                    )}
                    <span className="px-2 py-0.5 rounded-full bg-slate-900 text-white text-xs font-mono">
                      ×{fg.count} {t("occurrences")}
                    </span>
                  </div>
                  <p className="text-sm text-slate-900 font-medium break-words">
                    {fg.message}
                  </p>
                  <p className="text-xs text-slate-500 font-mono">
                    {t("firstSeen")}: {fg.first_seen || "N/A"} · {t("lastSeen")}:{" "}
                    {fg.last_seen || "N/A"}
                  </p>
                </div>

                <button
                  type="button"
                  onClick={() =>
                    onFilterEvents({
                      severity: fg.severity,
                      repaired: "ACTIVE",
                      search: fg.message.slice(0, 48),
                    })
                  }
                  className="shrink-0 inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 text-xs font-medium text-slate-700 hover:bg-slate-100 transition-colors self-start md:self-center"
                >
                  {t("viewEvents")}
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Quick Customer Info / Hardware Strip */}
      {Object.keys(m.customer_info).length > 0 && (
        <div className="bg-white rounded-xl border border-slate-200 p-4 flex flex-wrap items-center gap-6 text-xs">
          <span className="inline-flex items-center gap-1.5 font-semibold text-slate-700">
            <Cpu className="w-4 h-4 text-slate-500" />
            {t("customerInfoTitle")}:
          </span>
          {Object.entries(m.customer_info).map(([k, v]) => (
            <span key={k} className="text-slate-600">
              <strong className="font-mono text-slate-800">{k}:</strong> {v}
            </span>
          ))}
        </div>
      )}

      {/* Server Elevation Lightbox Modal */}
      {activePreviewView && serverMatch && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label={m.server_model || serverMatch.model}
          className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4"
          onClick={() => setPreviewSide(null)}
        >
          <div
            className="w-full max-w-4xl rounded-2xl bg-slate-900 text-white border border-slate-700 shadow-2xl overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="px-5 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-4">
              <div className="flex items-center gap-2.5 min-w-0">
                <Server className="w-5 h-5 text-emerald-400 shrink-0" />
                <h3 className="font-semibold text-base truncate">
                  {m.server_model || serverMatch.model}
                </h3>
                {serverMatch.u_height != null && serverMatch.u_height > 0 && (
                  <span className="px-2 py-0.5 rounded bg-slate-800 text-emerald-300 font-mono text-xs border border-slate-700 shrink-0">
                    {serverMatch.u_height}U
                  </span>
                )}
              </div>
              <div className="flex items-center gap-2">
                <div className="inline-flex rounded-lg bg-slate-950 p-0.5 border border-slate-800">
                  {elevationViews
                    .filter((v) => v.src)
                    .map((v) => (
                      <button
                        key={v.side}
                        type="button"
                        onClick={() => setPreviewSide(v.side)}
                        className={`px-2.5 py-1 rounded-md text-xs font-mono transition-colors ${
                          activePreviewView.side === v.side
                            ? "bg-slate-800 text-emerald-300"
                            : "text-slate-400 hover:text-white"
                        }`}
                      >
                        {v.label}
                      </button>
                    ))}
                </div>
                <button
                  type="button"
                  onClick={() => setPreviewSide(null)}
                  aria-label={t("closeLabel")}
                  className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition-colors"
                >
                  <X className="w-5 h-5" />
                </button>
              </div>
            </div>
            <div className="p-6 bg-slate-950 flex items-center justify-center">
              <img
                src={activePreviewView.src!}
                alt={activePreviewView.alt}
                className="max-h-[55vh] w-auto max-w-full object-contain"
              />
            </div>
            <div className="px-5 py-3 border-t border-slate-800 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400 font-mono">
              <span>{serverMatch.slug}</span>
              <span>{t("serverImageSource")}</span>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
