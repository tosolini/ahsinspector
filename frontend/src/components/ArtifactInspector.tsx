import { AlertTriangle, CheckCircle2, FileCode2, Search } from "lucide-react";
import { useMemo, useState } from "react";
import type { TranslationKey } from "../i18n";
import type { AhsArtifact, ParserWarning } from "../types/ahs";

interface Props {
  artifacts: AhsArtifact[];
  warnings: ParserWarning[];
  t: (key: TranslationKey) => string;
}

export function ArtifactInspector({ artifacts, warnings, t }: Props) {
  const [query, setQuery] = useState("");
  const [selectedName, setSelectedName] = useState<string>(
    artifacts.find((a) => a.preview)?.name || artifacts[0]?.name || ""
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return artifacts;
    return artifacts.filter((a) => a.name.toLowerCase().includes(q));
  }, [artifacts, query]);

  const active = artifacts.find((a) => a.name === selectedName) || filtered[0] || null;

  return (
    <div className="space-y-6">
      <div className="bg-white rounded-2xl border border-slate-200 shadow-sm overflow-hidden grid grid-cols-1 lg:grid-cols-12 min-h-[480px]">
        {/* Left List */}
        <div className="lg:col-span-4 border-b lg:border-b-0 lg:border-r border-slate-200 flex flex-col">
          <div className="p-3 border-b border-slate-200 bg-slate-50">
            <div className="text-xs font-semibold text-slate-700 uppercase tracking-wider mb-2">
              {t("artifactsTitle")} ({artifacts.length})
            </div>
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder={t("searchArtifacts")}
                className="w-full pl-8 pr-2.5 py-1.5 text-xs bg-white border border-slate-300 rounded-md"
              />
            </div>
          </div>

          <div className="divide-y divide-slate-100 overflow-y-auto max-h-[520px]">
            {filtered.map((art) => {
              const isSelected = active?.name === art.name;
              return (
                <button
                  key={`${art.name}-${art.file_no}`}
                  type="button"
                  onClick={() => setSelectedName(art.name)}
                  className={`w-full text-left px-3.5 py-2.5 transition-colors flex items-center justify-between gap-2 ${
                    isSelected ? "bg-slate-900 text-white" : "hover:bg-slate-50 text-slate-800"
                  }`}
                >
                  <div className="min-w-0">
                    <div className="font-mono text-xs font-medium truncate">{art.name}</div>
                    <div
                      className={`text-[11px] mt-0.5 ${
                        isSelected ? "text-slate-300" : "text-slate-500"
                      }`}
                    >
                      {art.size_bytes.toLocaleString()} {t("bytesLabel")} ·{" "}
                      {art.compressed ? t("compressedLabel") : t("rawLabel")}
                    </div>
                  </div>
                  {art.preview && (
                    <FileCode2
                      className={`w-4 h-4 shrink-0 ${
                        isSelected ? "text-emerald-400" : "text-emerald-600"
                      }`}
                    />
                  )}
                </button>
              );
            })}
          </div>
        </div>

        {/* Right Preview */}
        <div className="lg:col-span-8 flex flex-col bg-slate-950 text-slate-100">
          {active ? (
            <>
              <div className="px-4 py-3 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2 text-xs bg-slate-900">
                <div className="font-mono font-semibold text-emerald-300">{active.name}</div>
                <div className="text-slate-400 font-mono">
                  {active.content_type} · role={active.role}
                  {active.decompressed_size_bytes
                    ? ` · unpacked=${active.decompressed_size_bytes.toLocaleString()} B`
                    : ""}
                </div>
              </div>
              {active.truncated && (
                <div className="px-4 py-1.5 bg-amber-950/60 border-b border-amber-800/40 text-amber-200 text-xs">
                  {t("truncatedNotice")}
                </div>
              )}
              <div className="p-4 overflow-auto flex-1 max-h-[500px]">
                {active.preview ? (
                  <pre className="text-xs font-mono whitespace-pre-wrap break-words leading-relaxed">
                    {active.preview}
                  </pre>
                ) : (
                  <p className="text-sm text-slate-400 italic">{t("noPreview")}</p>
                )}
              </div>
            </>
          ) : (
            <div className="p-8 text-sm text-slate-400">{t("selectArtifact")}</div>
          )}
        </div>
      </div>

      {/* Parser Warnings */}
      <div className="bg-white rounded-2xl border border-slate-200 shadow-sm overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 bg-slate-50/70 flex items-center gap-2 font-semibold text-sm text-slate-900">
          <AlertTriangle className="w-4 h-4 text-amber-600" />
          {t("warningsTitle")} ({warnings.length})
        </div>
        {warnings.length === 0 ? (
          <div className="p-6 text-sm text-slate-500 flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-500" />
            {t("noWarnings")}
          </div>
        ) : (
          <div className="divide-y divide-slate-100">
            {warnings.map((w, idx) => (
              <div key={idx} className="p-4 text-xs space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="px-2 py-0.5 rounded bg-amber-50 text-amber-800 border border-amber-200 font-mono font-semibold">
                    {w.stage}
                  </span>
                  {w.artifact && (
                    <span className="font-mono text-slate-700 font-medium">{w.artifact}</span>
                  )}
                </div>
                <div className="text-sm text-slate-800">{w.message}</div>
                {w.detail && <div className="font-mono text-slate-500">{w.detail}</div>}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
