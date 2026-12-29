import {
  Activity,
  Bot,
  ChevronDown,
  Cpu,
  Download,
  FileText,
  FolderArchive,
  Info,
  Languages,
  ListFilter,
  Lock,
  Network,
  RotateCcw,
  Server,
  Settings,
  Upload,
} from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import {
  analyzeAhsFile,
  exportJsonReport,
  exportMarkdownReport,
  fetchHealth,
} from "./api/client";
import { AiDiagnosticsTab } from "./components/AiDiagnosticsTab";
import { ArtifactInspector } from "./components/ArtifactInspector";
import { CreditsModal } from "./components/CreditsModal";
import { DesktopSettingsModal } from "./components/DesktopSettingsModal";
import { EventExplorer } from "./components/EventExplorer";
import { type EventFilterPreset, HealthCockpit } from "./components/HealthCockpit";
import { InventoryView } from "./components/InventoryView";
import { SnmpWizardModal } from "./components/SnmpWizardModal";
import { UploadDropzone } from "./components/UploadDropzone";
import { detectInitialLocale, TRANSLATIONS, type TranslationKey } from "./i18n";
import type {
  AhsAnalysisResult,
  AiDefaults,
  Locale,
  SnmpComparisonResult,
  SnmpDefaults,
} from "./types/ahs";
import { applySnmpOverlay } from "./utils/snmpMerge";

type TabId = "overview" | "events" | "inventory" | "artifacts" | "ai";

export function App() {
  const [locale, setLocale] = useState<Locale>(() => detectInitialLocale());
  const [maxUploadMb, setMaxUploadMb] = useState<number>(250);
  const [aiEnabled, setAiEnabled] = useState<boolean>(false);
  const [aiDefaults, setAiDefaults] = useState<AiDefaults | undefined>(undefined);
  const [snmpEnabled, setSnmpEnabled] = useState<boolean>(false);
  const [snmpDefaults, setSnmpDefaults] = useState<SnmpDefaults | undefined>(undefined);
  const [snmpOpen, setSnmpOpen] = useState<boolean>(false);
  const [desktopMode, setDesktopMode] = useState<boolean>(false);
  const [desktopSettingsOpen, setDesktopSettingsOpen] = useState<boolean>(false);
  const [originalResult, setOriginalResult] = useState<AhsAnalysisResult | null>(null);
  const [result, setResult] = useState<AhsAnalysisResult | null>(null);
  const [activeTab, setActiveTab] = useState<TabId>("overview");
  const [eventPreset, setEventPreset] = useState<EventFilterPreset | null>(null);
  const [loading, setLoading] = useState(false);
  const [progress, setProgress] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [exportingMd, setExportingMd] = useState(false);
  const [exportMenuOpen, setExportMenuOpen] = useState(false);
  const [creditsOpen, setCreditsOpen] = useState(false);
  const exportMenuRef = useRef<HTMLDivElement>(null);

  const t = useCallback((key: TranslationKey) => TRANSLATIONS[locale][key], [locale]);

  useEffect(() => {
    if (!exportMenuOpen) return;
    const onPointerDown = (e: MouseEvent) => {
      if (exportMenuRef.current && !exportMenuRef.current.contains(e.target as Node)) {
        setExportMenuOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setExportMenuOpen(false);
    };
    document.addEventListener("mousedown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [exportMenuOpen]);

  useEffect(() => {
    fetchHealth().then((h) => {
      if (!h) return;
      setMaxUploadMb(h.max_upload_mb || 250);
      setAiEnabled(Boolean(h.ai_enabled));
      setAiDefaults(h.ai_defaults);
      setSnmpEnabled(Boolean(h.snmp_enabled));
      setSnmpDefaults(h.snmp_defaults);
      setDesktopMode(Boolean(h.desktop_mode));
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
      setOriginalResult(parsed);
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

  const handleApplySnmp = (comparison: SnmpComparisonResult, selectedIds: Set<string>) => {
    const base = originalResult || result;
    if (!base) return;
    setResult(applySnmpOverlay(base, comparison, selectedIds));
  };

  const handleResetSnmp = () => {
    if (originalResult) setResult(originalResult);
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
      <header className="sticky top-0 z-30 bg-slate-950 text-white border-b border-slate-800">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <div className="w-9 h-9 rounded-lg bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center shrink-0">
              <Server className="w-5 h-5 text-emerald-400" />
            </div>
            <div className="min-w-0">
              <div className="flex items-center gap-1.5 font-semibold text-sm sm:text-base leading-none whitespace-nowrap">
                <span>{t("appTitle")}</span>
                <span className="px-1.5 py-0.5 rounded text-[10px] leading-none font-mono font-normal bg-slate-800/80 text-slate-400 border border-slate-700/80 shrink-0">
                  v{__APP_VERSION__}
                </span>
              </div>
              {!result && (
                <div className="text-[11px] text-slate-400 hidden sm:block whitespace-nowrap truncate mt-1">
                  {t("appSubtitle")}
                </div>
              )}
            </div>
            <span
              title={t("offlineBadge")}
              className={`items-center gap-1.5 ml-1 px-2.5 h-7 rounded-full text-[11px] font-medium bg-emerald-500/10 text-emerald-300 border border-emerald-500/20 whitespace-nowrap shrink-0 ${
                result ? "hidden lg:inline-flex" : "hidden md:inline-flex"
              }`}
            >
              <Lock className="w-3 h-3 shrink-0" />
              {result ? t("offlineBadgeShort") : t("offlineBadge")}
            </span>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {result && (
              <>
                {snmpEnabled && (
                  <div className="inline-flex items-center h-9 rounded-lg bg-slate-900 border border-emerald-500/35 overflow-hidden shrink-0">
                    <button
                      type="button"
                      onClick={() => setSnmpOpen(true)}
                      className="inline-flex items-center gap-1.5 h-full px-3 text-xs font-medium text-emerald-300 hover:bg-emerald-500/10 whitespace-nowrap transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-emerald-400"
                    >
                      <Network className="w-3.5 h-3.5 shrink-0" />
                      {result.snmp_enrichment && (
                        <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 shrink-0" aria-hidden="true" />
                      )}
                      <span className="hidden sm:inline">{t("snmpNavBtn")}</span>
                      <span className="sm:hidden">SNMP</span>
                    </button>
                    {result.snmp_enrichment && (
                      <button
                        type="button"
                        onClick={handleResetSnmp}
                        title={t("snmpResetBtn")}
                        aria-label={t("snmpResetBtn")}
                        className="inline-flex items-center justify-center h-full px-2.5 border-l border-emerald-500/25 text-amber-300 hover:bg-amber-500/15 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-amber-400"
                      >
                        <RotateCcw className="w-3.5 h-3.5 shrink-0" />
                      </button>
                    )}
                  </div>
                )}

                <div ref={exportMenuRef} className="relative shrink-0">
                  <button
                    type="button"
                    aria-haspopup="menu"
                    aria-expanded={exportMenuOpen}
                    onClick={() => setExportMenuOpen((v) => !v)}
                    className="inline-flex items-center gap-1.5 h-9 px-3 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-100 text-xs font-medium border border-slate-700 whitespace-nowrap transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
                  >
                    <Download className="w-3.5 h-3.5 shrink-0" />
                    <span className="hidden sm:inline">
                      {exportingMd ? t("exporting") : t("exportMenu")}
                    </span>
                    <ChevronDown
                      className={`w-3.5 h-3.5 shrink-0 text-slate-400 transition-transform ${
                        exportMenuOpen ? "rotate-180" : ""
                      }`}
                    />
                  </button>

                  {exportMenuOpen && (
                    <div
                      role="menu"
                      aria-label={t("exportMenu")}
                      className="absolute right-0 mt-2 w-60 rounded-xl bg-slate-900 border border-slate-700 shadow-2xl py-1.5 z-40"
                    >
                      <button
                        type="button"
                        role="menuitem"
                        onClick={() => {
                          setExportMenuOpen(false);
                          exportJsonReport(result);
                        }}
                        className="w-full px-3.5 py-2.5 flex items-start gap-2.5 text-left hover:bg-slate-800 transition-colors focus-visible:outline-none focus-visible:bg-slate-800"
                      >
                        <Download className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                        <div className="min-w-0">
                          <div className="text-xs font-semibold text-white whitespace-nowrap">
                            {t("exportJson")}
                          </div>
                          <div className="text-[11px] text-slate-400 leading-snug">
                            {t("exportJsonDesc")}
                          </div>
                        </div>
                      </button>
                      <button
                        type="button"
                        role="menuitem"
                        disabled={exportingMd}
                        onClick={() => {
                          setExportMenuOpen(false);
                          handleMarkdownExport();
                        }}
                        className="w-full px-3.5 py-2.5 flex items-start gap-2.5 text-left hover:bg-slate-800 transition-colors disabled:opacity-50 focus-visible:outline-none focus-visible:bg-slate-800"
                      >
                        <FileText className="w-4 h-4 text-sky-400 shrink-0 mt-0.5" />
                        <div className="min-w-0">
                          <div className="text-xs font-semibold text-white whitespace-nowrap">
                            {exportingMd ? t("exporting") : t("exportMarkdown")}
                          </div>
                          <div className="text-[11px] text-slate-400 leading-snug">
                            {t("exportMarkdownDesc")}
                          </div>
                        </div>
                      </button>
                    </div>
                  )}
                </div>

                <button
                  type="button"
                  onClick={() => {
                    setExportMenuOpen(false);
                    setResult(null);
                    setOriginalResult(null);
                    setError(null);
                  }}
                  className="inline-flex items-center gap-1.5 h-9 px-3 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold whitespace-nowrap shrink-0 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-300"
                >
                  <Upload className="w-3.5 h-3.5 shrink-0" />
                  <span className="hidden sm:inline">{t("uploadNew")}</span>
                </button>

                <span className="h-5 w-px bg-slate-800 mx-0.5 hidden sm:block shrink-0" aria-hidden="true" />
              </>
            )}

            <button
              type="button"
              onClick={toggleLocale}
              title="Switch language (EN / IT)"
              aria-label={`Switch language (current: ${locale.toUpperCase()})`}
              className="inline-flex items-center gap-1.5 h-9 px-2.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-mono uppercase whitespace-nowrap shrink-0 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
            >
              <Languages className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
              {locale}
            </button>

            {desktopMode && (
              <button
                type="button"
                onClick={() => setDesktopSettingsOpen(true)}
                title={t("desktopSettingsBtn")}
                aria-label={t("desktopSettingsBtn")}
                className="inline-flex items-center justify-center h-9 w-9 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300 hover:text-emerald-400 shrink-0 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
              >
                <Settings className="w-4 h-4 shrink-0" />
              </button>
            )}

            <button
              type="button"
              onClick={() => setCreditsOpen(true)}
              title={t("creditsTitle")}
              aria-label={t("creditsTitle")}
              className="inline-flex items-center justify-center h-9 w-9 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300 hover:text-emerald-400 shrink-0 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
            >
              <Info className="w-4 h-4 shrink-0" />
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
              <HealthCockpit
                data={result}
                t={t}
                onFilterEvents={handleFilterFromCockpit}
                snmpEnabled={snmpEnabled}
                onOpenSnmp={() => setSnmpOpen(true)}
                onResetSnmp={handleResetSnmp}
              />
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
      {desktopMode && (
        <DesktopSettingsModal
          open={desktopSettingsOpen}
          onClose={() => setDesktopSettingsOpen(false)}
          aiEnabled={aiEnabled}
          snmpEnabled={snmpEnabled}
          onChange={(next) => {
            setAiEnabled(next.ai_enabled);
            setSnmpEnabled(next.snmp_enabled);
          }}
          t={t}
        />
      )}
      {result && snmpEnabled && (
        <SnmpWizardModal
          open={snmpOpen}
          onClose={() => setSnmpOpen(false)}
          analysis={originalResult || result}
          defaults={snmpDefaults}
          onApply={handleApplySnmp}
          t={t}
        />
      )}
    </div>
  );
}

export default App;
