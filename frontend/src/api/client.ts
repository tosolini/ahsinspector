import type {
  AhsAnalysisResult,
  AiAnalyzeResponse,
  AiPreviewResponse,
  HealthResponse,
  Locale,
  SnmpComparisonResult,
  SnmpCredentials,
  SnmpScope,
  SnmpTestResponse,
} from "../types/ahs";
import { getApiUrl, getAuthHeaders, initRuntimeConfig, saveTextFile } from "../utils/runtime";

async function apiFetch(path: string, init?: RequestInit): Promise<Response> {
  await initRuntimeConfig();
  const headers = new Headers(init?.headers);
  for (const [key, value] of Object.entries(getAuthHeaders())) {
    headers.set(key, value);
  }
  return fetch(getApiUrl(path), { ...init, headers });
}

export async function fetchHealth(): Promise<HealthResponse | null> {
  try {
    const resp = await apiFetch("/api/health");
    if (!resp.ok) return null;
    return (await resp.json()) as HealthResponse;
  } catch {
    return null;
  }
}

export async function updateDesktopSettings(params: {
  ai_enabled?: boolean;
  snmp_enabled?: boolean;
}): Promise<{ ai_enabled: boolean; snmp_enabled: boolean }> {
  const resp = await apiFetch("/api/desktop/settings", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(params),
  });
  if (!resp.ok) {
    const err = (await resp.json().catch(() => ({}))) as { detail?: string };
    throw new Error(err.detail || `HTTP ${resp.status}`);
  }
  return (await resp.json()) as { ai_enabled: boolean; snmp_enabled: boolean };
}

export function analyzeAhsFile(
  file: File,
  onUploadProgress: (percent: number) => void
): Promise<AhsAnalysisResult> {
  return new Promise((resolve, reject) => {
    initRuntimeConfig()
      .then(() => {
        const xhr = new XMLHttpRequest();
        xhr.open("POST", getApiUrl("/api/analyze"));
        for (const [key, value] of Object.entries(getAuthHeaders())) {
          xhr.setRequestHeader(key, value);
        }
        xhr.timeout = 300_000;

        xhr.upload.onprogress = (evt) => {
          if (evt.lengthComputable && evt.total > 0) {
            onUploadProgress(Math.round((evt.loaded / evt.total) * 100));
          }
        };

        xhr.onload = () => {
          if (xhr.status >= 200 && xhr.status < 300) {
            try {
              resolve(JSON.parse(xhr.responseText) as AhsAnalysisResult);
            } catch {
              reject(new Error("Invalid JSON response from backend."));
            }
          } else {
            try {
              const err = JSON.parse(xhr.responseText) as { detail?: string };
              reject(new Error(err.detail || `HTTP ${xhr.status}`));
            } catch {
              reject(new Error(`HTTP ${xhr.status}: ${xhr.statusText}`));
            }
          }
        };

        xhr.onerror = () =>
          reject(new Error("Network error while communicating with backend API."));
        xhr.ontimeout = () => reject(new Error("Analysis timed out."));

        const form = new FormData();
        form.append("file", file);
        xhr.send(form);
      })
      .catch((err) => {
        reject(err instanceof Error ? err : new Error(String(err)));
      });
  });
}

export async function exportMarkdownReport(
  result: AhsAnalysisResult,
  lang: Locale
): Promise<boolean> {
  const resp = await apiFetch(`/api/export/markdown?lang=${encodeURIComponent(lang)}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(result),
  });
  if (!resp.ok) {
    throw new Error(`HTTP ${resp.status}`);
  }
  const content = await resp.text();
  const stem = result.metadata.filename.replace(/\.ahs$/i, "") || "ahs_report";
  return saveTextFile(`${stem}_report_${lang}.md`, content, "text/markdown;charset=utf-8");
}

export async function exportJsonReport(result: AhsAnalysisResult): Promise<boolean> {
  const stem = result.metadata.filename.replace(/\.ahs$/i, "") || "ahs_analysis";
  return saveTextFile(
    `${stem}_analysis.json`,
    JSON.stringify(result, null, 2),
    "application/json;charset=utf-8"
  );
}

export async function previewAiPayload(params: {
  analysis: AhsAnalysisResult;
  anonymize: boolean;
  max_events?: number;
  max_chars?: number;
}): Promise<AiPreviewResponse> {
  const resp = await apiFetch("/api/ai/preview-payload", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(params),
  });
  if (!resp.ok) {
    const err = (await resp.json().catch(() => ({}))) as { detail?: string };
    throw new Error(err.detail || `HTTP ${resp.status}`);
  }
  return (await resp.json()) as AiPreviewResponse;
}

export async function runAiAnalysis(params: {
  analysis: AhsAnalysisResult;
  anonymize: boolean;
  lang: Locale;
  provider: "ollama" | "openai-compatible";
  base_url: string;
  model: string;
  api_key?: string;
  max_events?: number;
  max_chars?: number;
}): Promise<AiAnalyzeResponse> {
  const resp = await apiFetch("/api/ai/analyze", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(params),
  });
  if (!resp.ok) {
    const err = (await resp.json().catch(() => ({}))) as { detail?: string };
    throw new Error(err.detail || `HTTP ${resp.status}`);
  }
  return (await resp.json()) as AiAnalyzeResponse;
}

export async function testSnmpConnection(params: {
  target: string;
  port: number;
  timeout: number;
  retries: number;
  credentials: SnmpCredentials;
}): Promise<SnmpTestResponse> {
  const resp = await apiFetch("/api/snmp/test", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(params),
  });
  if (!resp.ok) {
    const err = (await resp.json().catch(() => ({}))) as { detail?: string };
    throw new Error(err.detail || `HTTP ${resp.status}`);
  }
  return (await resp.json()) as SnmpTestResponse;
}

export async function compareWithSnmp(params: {
  target: string;
  port: number;
  timeout: number;
  retries: number;
  credentials: SnmpCredentials;
  scope: SnmpScope;
  analysis: AhsAnalysisResult;
}): Promise<SnmpComparisonResult> {
  const resp = await apiFetch("/api/snmp/compare", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(params),
  });
  if (!resp.ok) {
    const err = (await resp.json().catch(() => ({}))) as { detail?: string };
    throw new Error(err.detail || `HTTP ${resp.status}`);
  }
  return (await resp.json()) as SnmpComparisonResult;
}
