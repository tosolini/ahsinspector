export type Severity = "Critical" | "Caution" | "Repaired" | "Informational";
export type EventSource = "IML" | "IEL" | "BB";
export type Locale = "en" | "it";

export interface AiDefaults {
  provider: "ollama" | "openai" | "openai-compatible";
  base_url: string;
  model: string;
  max_events: number;
  max_chars: number;
}

export interface HealthResponse {
  status: string;
  default_locale: Locale;
  supported_locales: string[];
  max_upload_mb: number;
  ai_enabled: boolean;
  ai_defaults?: AiDefaults;
}

export interface AiPreviewResponse {
  payload: Record<string, unknown>;
  serialized_chars: number;
  truncated: boolean;
  anonymized: boolean;
  redaction_stats: Record<string, number>;
}

export interface AiAnalyzeResponse {
  diagnosis_markdown: string;
  provider: string;
  model: string;
  anonymized: boolean;
  payload_chars: number;
  truncated: boolean;
  redaction_stats: Record<string, number>;
}

export interface AhsMetadata {
  filename: string;
  file_size_bytes: number;
  ilo_generation: string;
  ilo_firmware_version: string | null;
  server_model: string | null;
  manufacturer: string | null;
  serial_number: string | null;
  product_id: string | null;
  hostname: string | null;
  bios_version: string | null;
  log_start: string | null;
  log_end: string | null;
  container_versions: string[];
  customer_info: Record<string, string>;
}

export interface FaultGroup {
  fingerprint: string;
  source: EventSource;
  severity: "Critical" | "Caution";
  event_class: string;
  message: string;
  count: number;
  first_seen: string | NoneOrStr;
  last_seen: string | NoneOrStr;
  sample_event_id: string;
}

type NoneOrStr = string | null;

export interface AhsSummary {
  critical: number;
  caution: number;
  repaired: number;
  informational: number;
  total_events: number;
  top_faults: FaultGroup[];
}

export interface AhsEvent {
  id: string;
  source: EventSource;
  timestamp: string | null;
  timestamp_raw: string | null;
  severity: Severity;
  event_class: string;
  message: string;
  repaired: boolean;
  repeat_count: number;
  raw_ref: Record<string, unknown>;
}

export interface HardwareInventory {
  system: Record<string, unknown>;
  cpus: Record<string, unknown>[];
  memory: Record<string, unknown>[];
  storage: Record<string, unknown>[];
  power_thermal: Record<string, unknown>[];
  nics: Record<string, unknown>[];
  slots: Record<string, unknown>[];
}

export interface FirmwareEntry {
  name: string;
  version: string;
  component: string | null;
  source: string;
}

export interface IloStatus {
  generation?: string;
  firmware_version?: string | null;
  firmware_history?: string[];
  health_status?: "OK" | "Caution" | "Critical" | string;
  health_led?: string | null;
  health_panel?: Record<string, string>;
  iel_events_count?: number;
  ilo_active_critical?: number;
  ilo_active_caution?: number;
  ahs_counters?: { id: number; value: number; name: string }[];
}

export interface AhsInventory {
  ilo_status?: IloStatus;
  hardware: HardwareInventory;
  firmware: FirmwareEntry[];
}

export interface AhsArtifact {
  name: string;
  entry_type: number;
  role: string;
  file_no: number;
  compressed: boolean;
  size_bytes: number;
  decompressed_size_bytes: number | null;
  content_type: string;
  preview: string | null;
  truncated: boolean;
}

export interface ParserWarning {
  stage: string;
  artifact: string | null;
  message: string;
  detail: string | null;
}

export interface AhsAnalysisResult {
  schema_version: string;
  metadata: AhsMetadata;
  summary: AhsSummary;
  events: AhsEvent[];
  inventory: AhsInventory;
  artifacts: AhsArtifact[];
  parser_warnings: ParserWarning[];
}
