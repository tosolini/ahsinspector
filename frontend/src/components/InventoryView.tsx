import {
  Activity,
  ArrowRight,
  Cpu,
  HardDrive,
  MemoryStick,
  Network,
  Search,
  Server,
  ShieldCheck,
  Zap,
} from "lucide-react";
import { useMemo, useState } from "react";
import type { TranslationKey } from "../i18n";
import type { AhsInventory } from "../types/ahs";

interface Props {
  inventory: AhsInventory;
  t: (key: TranslationKey) => string;
}

function KeyValueTable({
  rows,
  emptyLabel,
}: {
  rows: Record<string, unknown>[];
  emptyLabel: string;
}) {
  if (rows.length === 0) {
    return <p className="text-sm text-slate-500 py-3">{emptyLabel}</p>;
  }
  const cols = Array.from(
    rows.reduce<Set<string>>((set, row) => {
      Object.keys(row).forEach((k) => set.add(k));
      return set;
    }, new Set<string>())
  );

  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left border-collapse text-xs">
        <thead>
          <tr className="border-b border-slate-200 bg-slate-50 text-slate-600 uppercase tracking-wider">
            {cols.map((c) => (
              <th key={c} className="py-2 px-3 font-semibold whitespace-nowrap">
                {c.replace(/_/g, " ")}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-100">
          {rows.map((r, idx) => (
            <tr key={idx} className="hover:bg-slate-50">
              {cols.map((c) => (
                <td key={c} className="py-2 px-3 font-mono text-slate-800 whitespace-nowrap">
                  {r[c] === null || r[c] === undefined ? "—" : String(r[c])}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function parseIloFwEntry(raw: string): { version: string; date: string | null } {
  const m = raw.match(/^(?:iLO\s*\d+\s+)?(v?\d+(?:\.\d+)+(?:p\d+)?)\s+(?:built\s+on\s+)?(.+)$/i);
  if (m) {
    return { version: m[1].trim(), date: m[2].trim() };
  }
  return { version: raw.trim(), date: null };
}

export function InventoryView({ inventory, t }: Props) {
  const [fwSearch, setFwSearch] = useState("");
  const { hardware: hw, firmware } = inventory;

  const totalRamGb = useMemo(() => {
    const mb = hw.memory.reduce((acc, d) => acc + (Number(d.size_mb) || 0), 0);
    return mb > 0 ? Math.round((mb / 1024) * 10) / 10 : 0;
  }, [hw.memory]);

  const filteredFw = useMemo(() => {
    const q = fwSearch.trim().toLowerCase();
    if (!q) return firmware;
    return firmware.filter((f) =>
      `${f.name} ${f.version} ${f.component || ""} ${f.source}`.toLowerCase().includes(q)
    );
  }, [firmware, fwSearch]);

  const sections: {
    title: string;
    badge?: string;
    Icon: typeof Cpu;
    rows: Record<string, unknown>[];
  }[] = [
    { title: t("cpus"), badge: `${hw.cpus.length}`, Icon: Cpu, rows: hw.cpus },
    {
      title: t("memory"),
      badge: totalRamGb > 0 ? `${hw.memory.length} (${totalRamGb} GB)` : `${hw.memory.length}`,
      Icon: MemoryStick,
      rows: hw.memory,
    },
    { title: t("storage"), badge: `${hw.storage.length}`, Icon: HardDrive, rows: hw.storage },
    { title: t("powerThermal"), badge: `${hw.power_thermal.length}`, Icon: Zap, rows: hw.power_thermal },
    { title: t("nics"), badge: `${hw.nics.length}`, Icon: Network, rows: hw.nics },
    { title: t("slots"), badge: `${hw.slots.length}`, Icon: Server, rows: hw.slots },
  ];

  const ilo = inventory.ilo_status;
  const panelEntries = Object.entries(ilo?.health_panel || {});
  const healthBadgeCls =
    ilo?.health_status === "Critical"
      ? "bg-red-50 text-red-700 border-red-200"
      : ilo?.health_status === "Caution" || ilo?.health_status === "Degraded"
      ? "bg-amber-50 text-amber-800 border-amber-200"
      : "bg-emerald-50 text-emerald-700 border-emerald-200";

  return (
    <div className="space-y-6">
      {/* iLO Controller & Health Status */}
      {ilo && (
        <div className="bg-white rounded-2xl border border-slate-200 shadow-sm overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 bg-slate-50/70 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2 font-semibold text-sm text-slate-900">
              <ShieldCheck className="w-4 h-4 text-emerald-600" />
              {t("iloStatusTitle")}
            </div>
            {ilo.health_status && (
              <span
                className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold border ${healthBadgeCls}`}
              >
                <Activity className="w-3.5 h-3.5" />
                {ilo.health_status}
              </span>
            )}
          </div>

          <div className="p-5 space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 text-xs">
              <div>
                <div className="text-slate-500">{t("iloGen")}</div>
                <div className="font-mono font-semibold text-slate-900 mt-0.5">
                  {ilo.generation || "Unknown"}
                </div>
              </div>
              <div>
                <div className="text-slate-500">{t("iloActiveFw")}</div>
                <div className="font-mono font-semibold text-slate-900 mt-0.5">
                  {ilo.firmware_version || "N/A"}
                </div>
              </div>
              <div>
                <div className="text-slate-500">{t("iloIelCount")}</div>
                <div className="font-mono font-semibold text-slate-900 mt-0.5">
                  {ilo.iel_events_count ?? 0}{" "}
                  <span className="text-slate-500 font-normal">
                    (Crit: {ilo.ilo_active_critical ?? 0}, Caut: {ilo.ilo_active_caution ?? 0})
                  </span>
                </div>
              </div>
              <div>
                <div className="text-slate-500">{t("iloHealthLed")}</div>
                <div className="font-mono font-semibold text-slate-900 mt-0.5">
                  {ilo.health_led || "N/A"}
                </div>
              </div>
            </div>

            {ilo.firmware_history && ilo.firmware_history.length > 1 && (
              <div className="pt-3 border-t border-slate-100">
                <div className="flex items-center gap-2 mb-2.5">
                  <span className="text-xs font-semibold text-slate-600">{t("iloFwHistory")}</span>
                  <span className="px-1.5 py-0.5 rounded-full bg-slate-100 text-slate-600 font-mono text-[10px] tabular-nums">
                    {ilo.firmware_history.length}
                  </span>
                </div>
                <ol className="flex flex-wrap items-center gap-1.5">
                  {ilo.firmware_history.map((raw, idx) => {
                    const parsed = parseIloFwEntry(raw);
                    const isLatest =
                      idx === ilo.firmware_history!.length - 1 ||
                      (Boolean(ilo.firmware_version) && raw.trim() === ilo.firmware_version!.trim());
                    return (
                      <li key={`${raw}-${idx}`} className="flex items-center gap-1.5">
                        {idx > 0 && (
                          <ArrowRight className="w-3.5 h-3.5 text-slate-300 shrink-0" aria-hidden="true" />
                        )}
                        <div
                          title={raw}
                          className={`px-3 py-1.5 rounded-lg border whitespace-nowrap ${
                            isLatest
                              ? "bg-emerald-50/80 border-emerald-200 text-emerald-950"
                              : "bg-slate-50/90 border-slate-200/80 text-slate-700"
                          }`}
                        >
                          <div className="flex items-center gap-1.5">
                            <span className="font-mono text-xs font-semibold tabular-nums">
                              {parsed.version}
                            </span>
                            {isLatest && (
                              <span className="inline-flex items-center gap-1 px-1.5 py-px rounded-full bg-emerald-100 text-emerald-800 text-[10px] font-medium leading-tight">
                                <span className="w-1.5 h-1.5 rounded-full bg-emerald-500" aria-hidden="true" />
                                {t("iloFwCurrent")}
                              </span>
                            )}
                          </div>
                          {parsed.date && (
                            <div
                              className={`text-[10px] font-mono tabular-nums mt-0.5 ${
                                isLatest ? "text-emerald-700/80" : "text-slate-400"
                              }`}
                            >
                              {parsed.date}
                            </div>
                          )}
                        </div>
                      </li>
                    );
                  })}
                </ol>
              </div>
            )}

            {panelEntries.length > 0 && (
              <div className="pt-3 border-t border-slate-100">
                <div className="text-xs font-semibold text-slate-600 mb-2">
                  {t("iloHealthPanel")}
                </div>
                <div className="flex flex-wrap gap-2">
                  {panelEntries.map(([sub, val]) => {
                    const pillCls =
                      val === "OK"
                        ? "bg-emerald-50 text-emerald-700 border-emerald-200"
                        : val === "Degraded"
                        ? "bg-amber-50 text-amber-800 border-amber-200"
                        : val === "Critical"
                        ? "bg-red-50 text-red-700 border-red-200"
                        : "bg-slate-100 text-slate-600 border-slate-200";
                    return (
                      <span
                        key={sub}
                        className={`px-2.5 py-1 rounded-lg border text-xs font-mono ${pillCls}`}
                      >
                        <strong className="uppercase">{sub}:</strong> {val}
                      </span>
                    );
                  })}
                </div>
              </div>
            )}

            {ilo.ahs_counters && ilo.ahs_counters.length > 0 && (
              <div className="pt-3 border-t border-slate-100">
                <div className="text-xs font-semibold text-slate-600 mb-2">
                  {t("iloCounters")}
                </div>
                <div className="flex flex-wrap gap-2">
                  {ilo.ahs_counters.map((c) => (
                    <span
                      key={c.id}
                      className="px-2.5 py-1 rounded-lg bg-slate-50 border border-slate-200 text-xs font-mono text-slate-700"
                    >
                      {c.name}: <strong>{c.value.toLocaleString()}</strong>
                    </span>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {sections.map(({ title, badge, Icon, rows }) => (
          <div
            key={title}
            className="bg-white rounded-2xl border border-slate-200 shadow-sm overflow-hidden"
          >
            <div className="px-5 py-3.5 border-b border-slate-200 bg-slate-50/70 flex items-center justify-between">
              <div className="flex items-center gap-2 font-semibold text-sm text-slate-900">
                <Icon className="w-4 h-4 text-slate-600" />
                {title}
              </div>
              {badge && (
                <span className="px-2 py-0.5 rounded-full bg-slate-200/80 text-slate-700 font-mono text-xs">
                  {badge}
                </span>
              )}
            </div>
            <div className="p-3">
              <KeyValueTable rows={rows} emptyLabel={t("noData")} />
            </div>
          </div>
        ))}
      </div>

      {/* Firmware Table */}
      <div className="bg-white rounded-2xl border border-slate-200 shadow-sm overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 bg-slate-50/70 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="font-semibold text-base text-slate-900">
            {t("firmwareTitle")} ({filteredFw.length})
          </div>
          <div className="relative w-full sm:w-72">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={fwSearch}
              onChange={(e) => setFwSearch(e.target.value)}
              placeholder={t("searchFirmware")}
              className="w-full pl-9 pr-3 py-1.5 text-sm bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-slate-900/15"
            />
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600 uppercase">
                <th className="py-2.5 px-4">Component</th>
                <th className="py-2.5 px-4">Version</th>
                <th className="py-2.5 px-4">Source</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {filteredFw.map((fw, i) => (
                <tr key={`${fw.name}-${fw.version}-${i}`} className="hover:bg-slate-50">
                  <td className="py-2.5 px-4 font-medium text-slate-900">{fw.name}</td>
                  <td className="py-2.5 px-4 font-mono text-xs text-slate-800">{fw.version}</td>
                  <td className="py-2.5 px-4 text-xs font-mono">
                    {fw.source.includes("SNMP Live") ? (
                      <span className="px-2 py-0.5 rounded-full bg-emerald-100 text-emerald-800 border border-emerald-200 font-semibold">
                        {fw.source}
                      </span>
                    ) : (
                      <span className="text-slate-500">{fw.source}</span>
                    )}
                  </td>
                </tr>
              ))}
              {filteredFw.length === 0 && (
                <tr>
                  <td colSpan={3} className="py-6 text-center text-sm text-slate-500">
                    {t("noData")}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
