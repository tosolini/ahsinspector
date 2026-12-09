import {
  Activity,
  Bot,
  Cpu,
  Download,
  FileText,
  FolderArchive,
  Info,
  Languages,
  ListFilter,
  Lock,
  Server,
  Upload,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import {
  analyzeAhsFile,
  exportJsonReport,
  exportMarkdownReport,
  fetchHealth,
} from "./api/client";
import { AiDiagnosticsTab } from "./components/AiDiagnosticsTab";
import { ArtifactInspector } from "./components/ArtifactInspector";
import { CreditsModal } from "./components/CreditsModal";
import { EventExplorer } from "./components/EventExplorer";
import { type EventFilterPreset, HealthCockpit } from "./components/HealthCockpit";
import { InventoryView } from "./components/InventoryView";
import { UploadDropzone } from "./components/UploadDropzone";
import { detectInitialLocale, TRANSLATIONS, type TranslationKey } from "./i18n";
import type { AhsAnalysisResult, AiDefaults, Locale } from "./types/ahs";

type TabId = "overview" | "events" | "inventory" | "artifacts" | "ai";

export function App() {
  const [locale, setLocale] = useState<Locale>(() => detectInitialLocale());
  const [maxUploadMb, setMaxUploadMb] = useState<number>(250);
  const [aiEnabled, setAiEnabled] = useState<boolean>(false);
  const [aiDefaults, setAiDefaults] = useState<AiDefaults | undefined>(undefined);
  const [result, setResult] = useState<AhsAnalysisResult | null>(null);
  const [activeTab, setActiveTab] = useState<TabId>("overview");
  const [eventPreset, setEventPreset] = useState<EventFilterPreset | null>(null);
  const [loading, setLoading] = useState(false);
  const [progress, setProgress] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [exportingMd, setExportingMd] = useState(false);
  const [creditsOpen, setCreditsOpen] = useState(false);

  const t = useCallback((key: TranslationKey) => TRANSLATIONS[locale][key], [locale]);

  useEffect(() => {
    fetchHealth().then((h) => {
      if (!h) return;
      setMaxUploadMb(h.max_upload_mb || 250);
      setAiEnabled(Boolean(h.ai_enabled));
      setAiDefaults(h.ai_defaults);
      if (!localStorage.getItem("ahs_locale")) {
        setLocale(detectInitialLocale(h.default_locale));
      }
    });
  }, []);

  const toggleLocale = () => {
    const next: Locale = locale === "en" ? "it" : "en";
    setLocale(next);
    localStorage.setItem("ahs_locale", next);
  };

  const handleSelectFile = async (file: File) => {
    if (!file.name.toLowerCase().endsWith(".ahs")) {
      setError(t("invalidExtension"));
      return;
    }
    setError(null);
    setLoading(true);
    setProgress(0);
    try {
      const parsed = await analyzeAhsFile(file, setProgress);
      setResult(parsed);
      setActiveTab("overview");
      setEventPreset(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  };

  const handleMarkdownExport = async () => {
    if (!result || exportingMd) return;
    setExportingMd(true);
    try {
      await exportMarkdownReport(result, locale);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setExportingMd(false);
    }
  };

  const handleFilterFromCockpit = (preset: EventFilterPreset) => {
    setEventPreset({ ...preset });
    setActiveTab("events");
  };

  const tabs: { id: TabId; label: string; Icon: typeof Activity }[] = [
    { id: "overview", label: t("tabOverview"), Icon: Activity },
    { id: "events", label: t("tabEvents"), Icon: ListFilter },
    { id: "inventory", label: t("tabInventory"), Icon: Cpu },
    { id: "artifacts", label: t("tabArtifacts"), Icon: FolderArchive },
    { id: "ai", label: t("tabAi"), Icon: Bot },
  ];

  return (
    <div className="min-h-screen flex flex-col bg-slate-50 text-slate-900">
      {/* Top Navbar */}
      <header className="sticky top-0 z-20 bg-slate-950 text-white border-b border-slate-800">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-lg bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center">
              <Server className="w-5 h-5 text-emerald-400" />
            </div>
            <div>
              <div className="flex items-center gap-1.5 font-semibold text-sm sm:text-base leading-tight">
                <span>{t("appTitle")}</span>
                <span className="px-1 py-px rounded text-[9px] leading-none font-mono font-normal bg-slate-800/80 text-slate-400 border border-slate-700/80">
                  v{__APP_VERSION__}
                </span>
              </div>
              <div className="text-[11px] text-slate-400 hidden sm:block">
                {t("appSubtitle")}
              </div>
            </div>
            <span className="hidden md:inline-flex items-center gap-1 ml-2 px-2.5 py-0.5 rounded-full text-[11px] font-medium bg-emerald-500/10 text-emerald-300 border border-emerald-500/20">
              <Lock className="w-3 h-3" />
              {t("offlineBadge")}
            </span>
          </div>

          <div className="flex items-center gap-2">
            {result && (
              <>
                <button
                  type="button"
                  onClick={() => exportJsonReport(result)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium border border-slate-700 transition-colors"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span className="hidden sm:inline">{t("exportJson")}</span>
                  <span className="sm:hidden">JSON</span>
                </button>
                <button
                  type="button"
                  disabled={exportingMd}
                  onClick={handleMarkdownExport}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium border border-slate-700 transition-colors disabled:opacity-50"
                >
                  <FileText className="w-3.5 h-3.5" />
                  <span className="hidden sm:inline">
                    {exportingMd ? t("exporting") : t("exportMarkdown")}
                  </span>
                  <span className="sm:hidden">MD</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setResult(null);
                    setError(null);
                  }}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-medium transition-colors"
                >
                  <Upload className="w-3.5 h-3.5" />
                  <span className="hidden sm:inline">{t("uploadNew")}</span>
                </button>
              </>
            )}

            <button
              type="button"
              onClick={toggleLocale}
              title="Switch language (EN / IT)"
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-mono uppercase transition-colors"
            >
              <Languages className="w-3.5 h-3.5 text-emerald-400" />
              {locale}
            </button>

            <button
              type="button"
              onClick={() => setCreditsOpen(true)}
              title={t("creditsTitle")}
              aria-label={t("creditsTitle")}
              className="inline-flex items-center justify-center p-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300 hover:text-emerald-400 transition-colors"
            >
              <Info className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Navigation Tabs when file loaded */}
        {result && (
          <div className="bg-slate-900 border-t border-slate-800">
            <div className="max-w-7xl mx-auto px-4 sm:px-6 flex gap-1 overflow-x-auto">
              {tabs.map(({ id, label, Icon }) => {
                const active = activeTab === id;
                return (
                  <button
                    key={id}
                    type="button"
                    onClick={() => setActiveTab(id)}
                    className={`inline-flex items-center gap-2 px-4 py-3 text-xs sm:text-sm font-medium border-b-2 whitespace-nowrap transition-colors ${
                      active
                        ? "border-emerald-400 text-white"
                        : "border-transparent text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    <Icon className="w-4 h-4" />
                    {label}
                  </button>
                );
              })}
            </div>
          </div>
        )}
      </header>

      {/* Main Content */}
      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 py-6">
        {!result ? (
          <UploadDropzone
            t={t}
            maxUploadMb={maxUploadMb}
            loading={loading}
            progress={progress}
            error={error}
            onSelectFile={handleSelectFile}
          />
        ) : (
          <>
            {activeTab === "overview" && (
              <HealthCockpit data={result} t={t} onFilterEvents={handleFilterFromCockpit} />
            )}
            {activeTab === "events" && (
              <EventExplorer events={result.events} t={t} preset={eventPreset} />
            )}
            {activeTab === "inventory" && <InventoryView inventory={result.inventory} t={t} />}
            {activeTab === "artifacts" && (
              <ArtifactInspector
                artifacts={result.artifacts}
                warnings={result.parser_warnings}
                t={t}
              />
            )}
            <div className={activeTab === "ai" ? undefined : "hidden"} aria-hidden={activeTab !== "ai"}>
              <AiDiagnosticsTab
                data={result}
                locale={locale}
                aiEnabled={aiEnabled}
                aiDefaults={aiDefaults}
                t={t}
              />
            </div>
          </>
        )}
      </main>

      <CreditsModal open={creditsOpen} onClose={() => setCreditsOpen(false)} t={t} />
    </div>
  );
}

export default App;
