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

export interface SnmpDefaults {
  port: number;
  timeout: number;
  retries: number;
}

export interface HealthResponse {
  status: string;
  default_locale: Locale;
  supported_locales: string[];
  max_upload_mb: number;
  ai_enabled: boolean;
  ai_defaults?: AiDefaults;
  snmp_enabled?: boolean;
  snmp_defaults?: SnmpDefaults;
  desktop_mode?: boolean;
}

export type SnmpVersion = "1" | "2c" | "3";
export type SnmpAuthProtocol = "none" | "md5" | "sha" | "sha224" | "sha256" | "sha384" | "sha512";
export type SnmpPrivProtocol = "none" | "des" | "aes" | "aes192" | "aes256";
export type SnmpDiffStatus =
  | "missing_in_ahs"
  | "changed"
  | "unchanged"
  | "only_in_ahs"
  | "unavailable"
  | "new_event";
export type SnmpDiffTransition = "fail_to_ok" | "ok_to_fail" | "changed" | "new";

export interface SnmpCredentials {
  version: SnmpVersion;
  community: string;
  username: string;
  auth_protocol: SnmpAuthProtocol;
  auth_key: string;
  priv_protocol: SnmpPrivProtocol;
  priv_key: string;
}

export interface SnmpScope {
  system_ilo: boolean;
  health: boolean;
  cpus_memory: boolean;
  storage: boolean;
  nics: boolean;
  power_thermal: boolean;
  firmware: boolean;
  iml_recent: boolean;
}

export interface SnmpTestResponse {
  reachable: boolean;
  latency_ms: number | null;
  version_used: SnmpVersion | null;
  sys_descr: string | null;
  sys_name: string | null;
  sys_object_id: string | null;
  sys_uptime: string | null;
  ilo_generation: string;
  ilo_firmware_version: string | null;
  server_model: string | null;
  error_kind: string | null;
  error_message: string | null;
}

export interface SnmpProbeStatus {
  group: string;
  status: "ok" | "empty" | "unsupported" | "timeout" | "auth_error" | "error";
  items_found: number;
  note: string | null;
}

export interface SnmpDiffEntry {
  id: string;
  section:
    | "metadata"
    | "health"
    | "cpus"
    | "memory"
    | "storage"
    | "power_thermal"
    | "nics"
    | "firmware"
    | "iml";
  key: string;
  label: string;
  status: SnmpDiffStatus;
  transition: SnmpDiffTransition | null;
  ahs_value: unknown;
  snmp_value: unknown;
  detail: string | null;
  apply_supported: boolean;
}

export interface SnmpComparisonCounts {
  missing_in_ahs: number;
  changed: number;
  unchanged: number;
  only_in_ahs: number;
  unavailable: number;
  new_events: number;
  fail_to_ok: number;
  ok_to_fail: number;
}

export interface SnmpComparisonResult {
  ahs_log_end: string | null;
  snmp_checked_at: string;
  version_used: SnmpVersion;
  counts: SnmpComparisonCounts;
  entries: SnmpDiffEntry[];
  probes: SnmpProbeStatus[];
  snapshot: {
    checked_at: string;
    version_used: SnmpVersion;
    metadata: Record<string, unknown>;
    ilo_status: Record<string, unknown>;
    hardware: Record<string, Record<string, unknown>[]>;
    firmware: Record<string, unknown>[];
    iml_events: Record<string, unknown>[];
    probes: SnmpProbeStatus[];
    warnings: string[];
  };
}

export interface SnmpEnrichmentEntry {
  id: string;
  section: string;
  label: string;
  status: string;
  transition: string | null;
  ahs_value: unknown;
  snmp_value: unknown;
}

export interface SnmpEnrichmentSummary {
  checked_at: string;
  version_used: string;
  applied_count: number;
  fail_to_ok: number;
  ok_to_fail: number;
  new_events: number;
  applied_entries: SnmpEnrichmentEntry[];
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
  snmp_enrichment?: SnmpEnrichmentSummary | null;
}
