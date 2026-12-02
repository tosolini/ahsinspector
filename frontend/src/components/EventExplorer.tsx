import {
  ArrowDownUp,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ChevronUp,
  Search,
} from "lucide-react";
import { Fragment, useEffect, useMemo, useState } from "react";
import type { TranslationKey } from "../i18n";
import type { AhsEvent, EventSource, Severity } from "../types/ahs";
import type { EventFilterPreset } from "./HealthCockpit";
import { SeverityBadge } from "./SeverityBadge";

interface Props {
  events: AhsEvent[];
  t: (key: TranslationKey) => string;
  preset: EventFilterPreset | null;
}

const PAGE_SIZE = 100;

export function EventExplorer({ events, t, preset }: Props) {
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState<Severity | "ALL">("ALL");
  const [source, setSource] = useState<EventSource | "ALL">("ALL");
  const [eventClass, setEventClass] = useState<string>("ALL");
  const [repairedFilter, setRepairedFilter] = useState<"ALL" | "ACTIVE" | "REPAIRED">("ALL");
  const [newestFirst, setNewestFirst] = useState(true);
  const [page, setPage] = useState(1);
  const [expandedId, setExpandedId] = useState<string | null>(null);

  useEffect(() => {
    if (!preset) return;
    setSeverity(preset.severity);
    setRepairedFilter(preset.repaired);
    setSearch(preset.search ?? "");
    setPage(1);
  }, [preset]);

  const availableClasses = useMemo(() => {
    return Array.from(new Set(events.map((e) => e.event_class))).sort();
  }, [events]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = events.filter((ev) => {
      if (severity !== "ALL" && ev.severity !== severity) return false;
      if (source !== "ALL" && ev.source !== source) return false;
      if (eventClass !== "ALL" && ev.event_class !== eventClass) return false;
      if (repairedFilter === "ACTIVE" && ev.repaired) return false;
      if (repairedFilter === "REPAIRED" && !ev.repaired) return false;
      if (q) {
        const hay = `${ev.message} ${ev.event_class} ${ev.source} ${ev.timestamp_raw || ""} ${JSON.stringify(ev.raw_ref)}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
    return newestFirst ? list : [...list].reverse();
  }, [events, search, severity, source, eventClass, repairedFilter, newestFirst]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages);
  const pageItems = filtered.slice((safePage - 1) * PAGE_SIZE, safePage * PAGE_SIZE);

  return (
    <div className="bg-white rounded-2xl border border-slate-200 shadow-sm overflow-hidden">
      {/* Filters Bar */}
      <div className="p-4 border-b border-slate-200 bg-slate-50/60 space-y-3">
        <div className="flex flex-col lg:flex-row gap-3">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
              placeholder={t("searchPlaceholder")}
              className="w-full pl-9 pr-3 py-2 text-sm bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-slate-900/15"
            />
          </div>

          <div className="flex flex-wrap gap-2">
            <select
              value={severity}
              onChange={(e) => {
                setSeverity(e.target.value as Severity | "ALL");
                setPage(1);
              }}
              className="px-3 py-2 text-sm bg-white border border-slate-300 rounded-lg"
            >
              <option value="ALL">{t("allSeverities")}</option>
              <option value="Critical">Critical</option>
              <option value="Caution">Caution</option>
              <option value="Repaired">Repaired</option>
              <option value="Informational">Informational</option>
            </select>

            <select
              value={source}
              onChange={(e) => {
                setSource(e.target.value as EventSource | "ALL");
                setPage(1);
              }}
              className="px-3 py-2 text-sm bg-white border border-slate-300 rounded-lg"
            >
              <option value="ALL">{t("allSources")}</option>
              <option value="IML">IML</option>
              <option value="IEL">IEL</option>
              <option value="BB">BB</option>
            </select>

            <select
              value={eventClass}
              onChange={(e) => {
                setEventClass(e.target.value);
                setPage(1);
              }}
              className="px-3 py-2 text-sm bg-white border border-slate-300 rounded-lg"
            >
              <option value="ALL">{t("allClasses")}</option>
              {availableClasses.map((c) => (
                <option key={c} value={c}>
                  {c}
                </option>
              ))}
            </select>

            <select
              value={repairedFilter}
              onChange={(e) => {
                setRepairedFilter(e.target.value as "ALL" | "ACTIVE" | "REPAIRED");
                setPage(1);
              }}
              className="px-3 py-2 text-sm bg-white border border-slate-300 rounded-lg"
            >
              <option value="ALL">{t("allStates")}</option>
              <option value="ACTIVE">{t("activeOnly")}</option>
              <option value="REPAIRED">{t("repairedOnly")}</option>
            </select>

            <button
              type="button"
              onClick={() => setNewestFirst((v) => !v)}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-sm bg-white border border-slate-300 rounded-lg hover:bg-slate-50"
            >
              <ArrowDownUp className="w-4 h-4 text-slate-500" />
              {newestFirst ? t("sortNewest") : t("sortOldest")}
            </button>
          </div>
        </div>

        {/* Pagination summary */}
        <div className="flex items-center justify-between text-xs text-slate-600">
          <div>
            {t("showingEvents")}{" "}
            <strong className="font-mono">
              {filtered.length === 0 ? 0 : (safePage - 1) * PAGE_SIZE + 1}–
              {Math.min(safePage * PAGE_SIZE, filtered.length)}
            </strong>{" "}
            {t("of")} <strong className="font-mono">{filtered.length.toLocaleString()}</strong>{" "}
            {t("eventsLabel")}
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={safePage <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-300 bg-white disabled:opacity-40 hover:bg-slate-50"
            >
              <ChevronLeft className="w-3.5 h-3.5" />
              {t("prev")}
            </button>
            <span className="font-mono">
              {t("page")} {safePage} / {totalPages}
            </span>
            <button
              type="button"
              disabled={safePage >= totalPages}
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-300 bg-white disabled:opacity-40 hover:bg-slate-50"
            >
              {t("next")}
              <ChevronRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </div>

      {/* Table */}
      <div className="overflow-x-auto">
        <table className="w-full text-left border-collapse text-sm">
          <thead>
            <tr className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600 uppercase tracking-wider">
              <th className="py-3 px-4 w-44">{t("colTime")}</th>
              <th className="py-3 px-3 w-20">{t("colSource")}</th>
              <th className="py-3 px-3 w-32">{t("colSeverity")}</th>
              <th className="py-3 px-3 w-28">{t("colClass")}</th>
              <th className="py-3 px-3">{t("colMessage")}</th>
              <th className="py-3 px-4 w-24 text-right">{t("colState")}</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {pageItems.length === 0 ? (
              <tr>
                <td colSpan={6} className="py-10 text-center text-slate-500">
                  {t("noEventsMatch")}
                </td>
              </tr>
            ) : (
              pageItems.map((ev) => {
                const isOpen = expandedId === ev.id;
                return (
                  <Fragment key={ev.id}>
                    <tr
                      onClick={() => setExpandedId(isOpen ? null : ev.id)}
                      className="hover:bg-slate-50 cursor-pointer transition-colors"
                    >
                      <td className="py-2.5 px-4 font-mono text-xs text-slate-600 whitespace-nowrap">
                        <span className="inline-flex items-center gap-1.5">
                          {isOpen ? (
                            <ChevronUp className="w-3.5 h-3.5 text-slate-400" />
                          ) : (
                            <ChevronDown className="w-3.5 h-3.5 text-slate-400" />
                          )}
                          {ev.timestamp || ev.timestamp_raw || "N/A"}
                        </span>
                      </td>
                      <td className="py-2.5 px-3">
                        <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-700 font-mono text-xs border border-slate-200">
                          {ev.source}
                        </span>
                      </td>
                      <td className="py-2.5 px-3">
                        <SeverityBadge severity={ev.severity} />
                      </td>
                      <td className="py-2.5 px-3 text-xs font-medium text-slate-700">
                        {ev.event_class}
                      </td>
                      <td className="py-2.5 px-3 text-slate-800 break-words">
                        {ev.message}
                        {ev.repeat_count > 1 && (
                          <span className="ml-2 px-1.5 py-0.5 rounded bg-slate-200 text-slate-700 font-mono text-[11px]">
                            ×{ev.repeat_count}
                          </span>
                        )}
                      </td>
                      <td className="py-2.5 px-4 text-right whitespace-nowrap">
                        <span
                          className={`text-xs font-medium ${
                            ev.repaired ? "text-sky-700" : "text-slate-600"
                          }`}
                        >
                          {ev.repaired ? t("stateRepaired") : t("stateActive")}
                        </span>
                      </td>
                    </tr>
                    {isOpen && (
                      <tr className="bg-slate-50/90">
                        <td colSpan={6} className="px-6 py-4">
                          <div className="text-xs font-semibold text-slate-600 mb-2">
                            {t("rawDetails")} ({ev.id})
                          </div>
                          <pre className="text-xs font-mono bg-slate-900 text-slate-100 p-3 rounded-lg overflow-x-auto">
                            {JSON.stringify(
                              {
                                id: ev.id,
                                timestamp_raw: ev.timestamp_raw,
                                repeat_count: ev.repeat_count,
                                raw_ref: ev.raw_ref,
                              },
                              null,
                              2
                            )}
                          </pre>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
