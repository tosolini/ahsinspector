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

export async function fetchHealth(): Promise<HealthResponse | null> {
  try {
    const resp = await fetch("/api/health");
    if (!resp.ok) return null;
    return (await resp.json()) as HealthResponse;
  } catch {
    return null;
  }
}

export function analyzeAhsFile(
  file: File,
  onUploadProgress: (percent: number) => void
): Promise<AhsAnalysisResult> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", "/api/analyze");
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

    xhr.onerror = () => reject(new Error("Network error while communicating with backend API."));
    xhr.ontimeout = () => reject(new Error("Analysis timed out."));

    const form = new FormData();
    form.append("file", file);
    xhr.send(form);
  });
}

export async function exportMarkdownReport(
  result: AhsAnalysisResult,
  lang: Locale
): Promise<void> {
  const resp = await fetch(`/api/export/markdown?lang=${encodeURIComponent(lang)}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(result),
  });
  if (!resp.ok) {
    throw new Error(`HTTP ${resp.status}`);
  }
  const blob = await resp.blob();
  const url = URL.createObjectURL(blob);
  const stem = result.metadata.filename.replace(/\.ahs$/i, "") || "ahs_report";
  const a = document.createElement("a");
  a.href = url;
  a.download = `${stem}_report_${lang}.md`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export function exportJsonReport(result: AhsAnalysisResult): void {
  const blob = new Blob([JSON.stringify(result, null, 2)], {
    type: "application/json;charset=utf-8",
  });
  const url = URL.createObjectURL(blob);
  const stem = result.metadata.filename.replace(/\.ahs$/i, "") || "ahs_analysis";
  const a = document.createElement("a");
  a.href = url;
  a.download = `${stem}_analysis.json`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export async function previewAiPayload(params: {
  analysis: AhsAnalysisResult;
  anonymize: boolean;
  max_events?: number;
  max_chars?: number;
}): Promise<AiPreviewResponse> {
  const resp = await fetch("/api/ai/preview-payload", {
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
  const resp = await fetch("/api/ai/analyze", {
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
  const resp = await fetch("/api/snmp/test", {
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
  const resp = await fetch("/api/snmp/compare", {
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
