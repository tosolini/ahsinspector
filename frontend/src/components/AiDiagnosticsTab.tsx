import {
  AlertCircle,
  Bot,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  Download,
  Eye,
  EyeOff,
  Loader2,
  Lock,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { useState, type ReactNode } from "react";
import { previewAiPayload, runAiAnalysis } from "../api/client";
import type { TranslationKey } from "../i18n";
import type {
  AhsAnalysisResult,
  AiAnalyzeResponse,
  AiDefaults,
  AiPreviewResponse,
  Locale,
} from "../types/ahs";

interface Props {
  data: AhsAnalysisResult;
  locale: Locale;
  aiEnabled: boolean;
  aiDefaults?: AiDefaults;
  t: (key: TranslationKey) => string;
}

function renderInline(text: string): ReactNode[] {
  const parts = text.split(/(\*\*[^*]+\*\*|`[^`]+`)/g);
  return parts.map((part, i) => {
    if (part.startsWith("**") && part.endsWith("**")) {
      return (
        <strong key={i} className="font-semibold text-slate-900">
          {part.slice(2, -2)}
        </strong>
      );
    }
    if (part.startsWith("`") && part.endsWith("`")) {
      return (
        <code
          key={i}
          className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-800 font-mono text-xs"
        >
          {part.slice(1, -1)}
        </code>
      );
    }
    return part;
  });
}

function SafeMarkdownView({ content }: { content: string }) {
  const blocks: ReactNode[] = [];
  const lines = content.split("\n");
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];

    if (line.trim().startsWith("```")) {
      const codeLines: string[] = [];
      i++;
      while (i < lines.length && !lines[i].trim().startsWith("```")) {
        codeLines.push(lines[i]);
        i++;
      }
      blocks.push(
        <pre
          key={`code-${i}`}
          className="bg-slate-950 text-slate-100 rounded-lg p-3 overflow-x-auto text-xs font-mono my-3"
        >
          {codeLines.join("\n")}
        </pre>
      );
      i++;
      continue;
    }

    if (line.startsWith("### ")) {
      blocks.push(
        <h4 key={i} className="text-sm font-semibold text-slate-900 mt-4 mb-1.5">
          {renderInline(line.slice(4))}
        </h4>
      );
    } else if (line.startsWith("## ")) {
      blocks.push(
        <h3
          key={i}
          className="text-base font-semibold text-slate-900 mt-5 mb-2 pb-1 border-b border-slate-200"
        >
          {renderInline(line.slice(3))}
        </h3>
      );
    } else if (line.startsWith("# ")) {
      blocks.push(
        <h2 key={i} className="text-lg font-bold text-slate-900 mt-4 mb-2">
          {renderInline(line.slice(2))}
        </h2>
      );
    } else if (/^\s*[-*]\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*[-*]\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\s*[-*]\s+/, ""));
        i++;
      }
      blocks.push(
        <ul key={`ul-${i}`} className="list-disc pl-5 space-y-1 text-sm text-slate-700 my-2">
          {items.map((item, idx) => (
            <li key={idx}>{renderInline(item)}</li>
          ))}
        </ul>
      );
      continue;
    } else if (/^\s*\d+\.\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\s*\d+\.\s+/, ""));
        i++;
      }
      blocks.push(
        <ol key={`ol-${i}`} className="list-decimal pl-5 space-y-1 text-sm text-slate-700 my-2">
          {items.map((item, idx) => (
            <li key={idx}>{renderInline(item)}</li>
          ))}
        </ol>
      );
      continue;
    } else if (line.trim() !== "") {
      blocks.push(
        <p key={i} className="text-sm text-slate-700 leading-relaxed my-2">
          {renderInline(line)}
        </p>
      );
    }
    i++;
  }

  return <div>{blocks}</div>;
}

const CONTROL_CLS =
  "w-full h-10 px-3 text-sm bg-white border border-slate-300 rounded-lg text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-emerald-500/25 focus:border-emerald-500 transition-colors";

export function AiDiagnosticsTab({ data, locale, aiEnabled, aiDefaults, t }: Props) {
  const [provider, setProvider] = useState<"ollama" | "openai-compatible">(
    aiDefaults?.provider === "openai" ||
      aiDefaults?.provider === "openai-compatible" ||
      aiDefaults?.base_url?.trim().endsWith("/v1")
      ? "openai-compatible"
      : "ollama"
  );
  const [baseUrl, setBaseUrl] = useState(
    aiDefaults?.base_url || "http://host.docker.internal:11434"
  );
  const [model, setModel] = useState(aiDefaults?.model || "llama3.1");
  const [apiKey, setApiKey] = useState("");
  const [showApiKey, setShowApiKey] = useState(false);
  const [anonymize, setAnonymize] = useState(true);

  const [previewOpen, setPreviewOpen] = useState(false);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewData, setPreviewData] = useState<AiPreviewResponse | null>(null);

  const [analyzing, setAnalyzing] = useState(false);
  const [result, setResult] = useState<AiAnalyzeResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  if (!aiEnabled) {
    return (
      <div className="max-w-2xl mx-auto mt-8 bg-white rounded-2xl border border-slate-200 shadow-sm p-8 text-center">
        <div className="mx-auto w-12 h-12 rounded-xl bg-slate-100 text-slate-700 flex items-center justify-center mb-4">
          <Lock className="w-6 h-6" />
        </div>
        <h3 className="text-lg font-semibold text-slate-900">{t("aiDisabledTitle")}</h3>
        <p className="text-sm text-slate-600 mt-2 leading-relaxed">{t("aiDisabledDesc")}</p>
        <pre className="mt-4 inline-block px-4 py-2 rounded-lg bg-slate-900 text-emerald-300 text-xs font-mono">
          ENABLE_AI_DIAGNOSTICS=true
        </pre>
      </div>
    );
  }

  const handleProviderChange = (next: "ollama" | "openai-compatible") => {
    setProvider(next);
    let parsed: URL | null = null;
    try {
      parsed = new URL(baseUrl.trim());
    } catch {
      parsed = null;
    }
    if (
      next === "ollama" &&
      parsed &&
      (parsed.hostname === "api.openai.com" || parsed.hostname.endsWith(".openai.com"))
    ) {
      setBaseUrl("http://host.docker.internal:11434");
      setModel("llama3.1");
    } else if (next === "openai-compatible" && parsed?.port === "11434") {
      setBaseUrl("https://api.openai.com/v1");
      setModel("gpt-4o-mini");
    }
  };

  const loadPreview = async (nextAnonymize = anonymize) => {
    setPreviewLoading(true);
    setError(null);
    try {
      const resp = await previewAiPayload({
        analysis: data,
        anonymize: nextAnonymize,
        max_events: aiDefaults?.max_events,
        max_chars: aiDefaults?.max_chars,
      });
      setPreviewData(resp);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setPreviewLoading(false);
    }
  };

  const handleTogglePreview = async () => {
    const nextOpen = !previewOpen;
    setPreviewOpen(nextOpen);
    if (nextOpen) {
      await loadPreview(anonymize);
    }
  };

  const handleAnonymizeChange = async (checked: boolean) => {
    setAnonymize(checked);
    if (previewOpen) {
      await loadPreview(checked);
    }
  };

  const handleRunAnalysis = async () => {
    setAnalyzing(true);
    setError(null);
    try {
      const resp = await runAiAnalysis({
        analysis: data,
        anonymize,
        lang: locale,
        provider,
        base_url: baseUrl,
        model,
        api_key: apiKey || undefined,
        max_events: aiDefaults?.max_events,
        max_chars: aiDefaults?.max_chars,
      });
      setResult(resp);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setAnalyzing(false);
    }
  };

  const handleCopy = async () => {
    if (!result) return;
    await navigator.clipboard.writeText(result.diagnosis_markdown);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const handleDownloadMd = () => {
    if (!result) return;
    const blob = new Blob([result.diagnosis_markdown], {
      type: "text/markdown;charset=utf-8",
    });
    const url = URL.createObjectURL(blob);
    const stem = data.metadata.filename.replace(/\.ahs$/i, "") || "ahs";
    const a = document.createElement("a");
    a.href = url;
    a.download = `${stem}_ai_diagnosis_${locale}.md`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      {/* Config Panel */}
      <div className="bg-white rounded-2xl border border-slate-200 shadow-sm p-6 space-y-5">
        <div className="flex items-start gap-3">
          <div className="w-10 h-10 rounded-xl bg-slate-900 text-emerald-400 flex items-center justify-center shrink-0">
            <Bot className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-lg font-semibold text-slate-900">{t("aiTitle")}</h2>
            <p className="text-xs text-slate-500 mt-0.5">{t("aiSubtitle")}</p>
          </div>
        </div>

        <div className="rounded-xl bg-slate-50/70 border border-slate-200/80 p-4">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-semibold text-slate-700 mb-1.5">
                {t("aiProvider")}
              </label>
              <div className="relative">
                <select
                  value={provider}
                  onChange={(e) =>
                    handleProviderChange(e.target.value as "ollama" | "openai-compatible")
                  }
                  className={`${CONTROL_CLS} pr-9 appearance-none`}
                >
                  <option value="ollama">{t("aiProviderOllama")}</option>
                  <option value="openai-compatible">{t("aiProviderOpenAi")}</option>
                </select>
                <ChevronDown className="w-4 h-4 text-slate-400 pointer-events-none absolute right-3 top-1/2 -translate-y-1/2" />
              </div>
            </div>

            <div>
              <label className="block text-xs font-semibold text-slate-700 mb-1.5">
                {t("aiModel")}
              </label>
              <input
                type="text"
                value={model}
                onChange={(e) => setModel(e.target.value)}
                className={`${CONTROL_CLS} font-mono`}
              />
            </div>

            <div>
              <label className="block text-xs font-semibold text-slate-700 mb-1.5">
                {t("aiEndpoint")}
              </label>
              <input
                type="text"
                value={baseUrl}
                onChange={(e) => setBaseUrl(e.target.value)}
                className={`${CONTROL_CLS} font-mono`}
              />
              <p className="text-[11px] text-slate-500 mt-1.5 leading-snug">
                {t("aiEndpointHint")}
              </p>
            </div>

            <div>
              <label className="block text-xs font-semibold text-slate-700 mb-1.5">
                {t("aiApiKey")}
              </label>
              <div className="relative">
                <input
                  type={showApiKey ? "text" : "password"}
                  autoComplete="off"
                  value={apiKey}
                  onChange={(e) => setApiKey(e.target.value)}
                  placeholder={t("aiApiKeyPlaceholder")}
                  className={`${CONTROL_CLS} pr-10`}
                />
                <button
                  type="button"
                  onClick={() => setShowApiKey((v) => !v)}
                  aria-label={showApiKey ? "Hide API Key" : "Show API Key"}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 rounded text-slate-400 hover:text-slate-700 transition-colors"
                >
                  {showApiKey ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
              <p className="text-[11px] text-slate-500 mt-1.5 leading-snug">
                {t("aiApiKeyHint")}
              </p>
            </div>
          </div>
        </div>

        {/* Privacy Toggle */}
        <div className="rounded-xl bg-emerald-50/70 border border-emerald-200 p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <label className="flex items-start gap-3 cursor-pointer">
            <input
              type="checkbox"
              checked={anonymize}
              onChange={(e) => handleAnonymizeChange(e.target.checked)}
              className="mt-1 h-4 w-4 rounded border-emerald-400 text-emerald-600 focus:ring-emerald-500"
            />
            <div>
              <div className="text-sm font-semibold text-emerald-950 flex items-center gap-1.5">
                <ShieldCheck className="w-4 h-4 text-emerald-600" />
                {t("aiAnonymizeToggle")}
              </div>
              <div className="text-xs text-emerald-800 mt-0.5">{t("aiAnonymizeDesc")}</div>
            </div>
          </label>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleTogglePreview}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-slate-300 bg-white hover:bg-slate-50 text-xs font-medium text-slate-700"
            >
              <Eye className="w-4 h-4" />
              {previewOpen ? t("aiHideInspectBtn") : t("aiInspectBtn")}
              {previewOpen ? (
                <ChevronUp className="w-3.5 h-3.5" />
              ) : (
                <ChevronDown className="w-3.5 h-3.5" />
              )}
            </button>

            <button
              type="button"
              disabled={analyzing}
              onClick={handleRunAnalysis}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 text-white text-xs font-semibold disabled:opacity-50"
            >
              {analyzing ? (
                <Loader2 className="w-4 h-4 animate-spin" />
              ) : (
                <Sparkles className="w-4 h-4 text-emerald-400" />
              )}
              {analyzing ? t("aiAnalyzing") : t("aiStartBtn")}
            </button>
          </div>
        </div>

        {/* Payload Inspector */}
        {previewOpen && (
          <div className="rounded-xl border border-slate-200 overflow-hidden">
            <div className="px-4 py-2.5 bg-slate-100 border-b border-slate-200 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-700">
              {previewLoading ? (
                <span>{t("aiLoadingPreview")}</span>
              ) : previewData ? (
                <>
                  <span className="font-mono">
                    {t("aiPayloadMeta")}: <strong>{previewData.serialized_chars}</strong>{" "}
                    {t("aiChars")}
                    {previewData.truncated ? ` (${t("aiTruncatedWarning")})` : ""}
                  </span>
                  <span className="font-mono text-emerald-700">
                    {Object.keys(previewData.redaction_stats).length > 0
                      ? `${t("aiRedactions")}: ${Object.entries(previewData.redaction_stats)
                          .map(([k, v]) => `${k}=${v}`)
                          .join(", ")}`
                      : t("aiNoRedactions")}
                  </span>
                </>
              ) : null}
            </div>
            {previewData && (
              <pre className="p-4 bg-slate-950 text-slate-100 text-xs font-mono overflow-auto max-h-96">
                {JSON.stringify(previewData.payload, null, 2)}
              </pre>
            )}
          </div>
        )}

        {error && (
          <div className="rounded-xl bg-red-50 border border-red-200 p-4 flex items-start gap-2.5 text-sm text-red-800">
            <AlertCircle className="w-4 h-4 text-red-600 shrink-0 mt-0.5" />
            <div className="font-mono text-xs">{error}</div>
          </div>
        )}
      </div>

      {/* Diagnosis Result */}
      {result && (
        <div className="bg-white rounded-2xl border border-slate-200 shadow-sm overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 bg-slate-50/70 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-base font-semibold text-slate-900">
                {t("aiDiagnosisTitle")}
              </h3>
              <p className="text-xs text-slate-500 font-mono">
                {result.provider} / {result.model} · {result.payload_chars} {t("aiChars")}
              </p>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={handleCopy}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 bg-white hover:bg-slate-50 text-xs font-medium text-slate-700"
              >
                {copied ? (
                  <Check className="w-3.5 h-3.5 text-emerald-600" />
                ) : (
                  <Copy className="w-3.5 h-3.5" />
                )}
                {copied ? t("aiCopied") : t("aiCopy")}
              </button>
              <button
                type="button"
                onClick={handleDownloadMd}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-white text-xs font-medium"
              >
                <Download className="w-3.5 h-3.5" />
                {t("aiDownloadMd")}
              </button>
            </div>
          </div>
          <div className="p-6">
            <SafeMarkdownView content={result.diagnosis_markdown} />
          </div>
        </div>
      )}
    </div>
  );
}
