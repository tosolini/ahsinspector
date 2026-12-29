export interface RuntimeConfig {
  apiBaseUrl: string;
  sessionToken: string;
  isDesktop: boolean;
}

interface TauriInternals {
  invoke?: <T>(cmd: string, args?: Record<string, unknown>) => Promise<T>;
}

const WEB_DEFAULT_CONFIG: RuntimeConfig = {
  apiBaseUrl: "",
  sessionToken: "",
  isDesktop: false,
};

let cachedConfig: RuntimeConfig | null = null;
let initPromise: Promise<RuntimeConfig> | null = null;

function getTauriInternals(): TauriInternals | undefined {
  if (typeof window === "undefined") return undefined;
  return (window as Window & { __TAURI_INTERNALS__?: TauriInternals }).__TAURI_INTERNALS__;
}

export function isTauri(): boolean {
  return Boolean(getTauriInternals());
}

export async function initRuntimeConfig(): Promise<RuntimeConfig> {
  if (cachedConfig) return cachedConfig;
  if (initPromise) return initPromise;

  initPromise = (async () => {
    const internals = getTauriInternals();
    if (!internals || typeof internals.invoke !== "function") {
      cachedConfig = WEB_DEFAULT_CONFIG;
      return cachedConfig;
    }

    try {
      const cfg = await internals.invoke<Partial<RuntimeConfig>>("get_runtime_config");
      cachedConfig = {
        apiBaseUrl: typeof cfg?.apiBaseUrl === "string" ? cfg.apiBaseUrl.replace(/\/+$/, "") : "",
        sessionToken: typeof cfg?.sessionToken === "string" ? cfg.sessionToken : "",
        isDesktop: Boolean(cfg?.isDesktop),
      };
    } catch {
      cachedConfig = WEB_DEFAULT_CONFIG;
    }
    return cachedConfig;
  })();

  return initPromise;
}

export function getApiUrl(path: string): string {
  const normalizedPath = path.startsWith("/") ? path : `/${path}`;
  const base = cachedConfig?.apiBaseUrl || "";
  return base ? `${base}${normalizedPath}` : normalizedPath;
}

export function getAuthHeaders(): Record<string, string> {
  const token = cachedConfig?.sessionToken;
  return token ? { "X-AHS-Token": token } : {};
}

export async function saveTextFile(
  filename: string,
  content: string,
  mimeType: string
): Promise<boolean> {
  const internals = getTauriInternals();
  if (internals && typeof internals.invoke === "function") {
    return internals.invoke<boolean>("save_file", { filename, content });
  }

  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
  return true;
}
