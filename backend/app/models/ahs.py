"""Pydantic v2 normalized schema for AHS analysis results."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

Severity = Literal["Critical", "Caution", "Repaired", "Informational"]
EventSource = Literal["IML", "IEL", "BB"]


class AhsMetadata(BaseModel):
    """High-level server and log metadata extracted from an AHS file."""

    filename: str
    file_size_bytes: int
    ilo_generation: str = "Unknown"
    ilo_firmware_version: str | None = None
    server_model: str | None = None
    manufacturer: str | None = None
    serial_number: str | None = None
    product_id: str | None = None
    hostname: str | None = None
    bios_version: str | None = None
    log_start: str | None = None
    log_end: str | None = None
    container_versions: list[str] = Field(default_factory=list)
    customer_info: dict[str, str] = Field(default_factory=dict)


class FaultGroup(BaseModel):
    """Deduplicated group of active Critical or Caution faults."""

    fingerprint: str
    source: EventSource
    severity: Literal["Critical", "Caution"]
    event_class: str
    message: str
    count: int = 1
    first_seen: str | None = None
    last_seen: str | None = None
    sample_event_id: str


class AhsSummary(BaseModel):
    """Mutually exclusive severity KPI counts and prioritized active faults."""

    critical: int = 0
    caution: int = 0
    repaired: int = 0
    informational: int = 0
    total_events: int = 0
    top_faults: list[FaultGroup] = Field(default_factory=list)


class AhsEvent(BaseModel):
    """Normalized diagnostic event from IML, IEL, or Black Box records."""

    id: str
    source: EventSource
    timestamp: str | None = None
    timestamp_raw: str | None = None
    severity: Severity
    event_class: str
    message: str
    repaired: bool = False
    repeat_count: int = 1
    raw_ref: dict[str, Any] = Field(default_factory=dict)


class HardwareInventory(BaseModel):
    """Structured hardware inventory extracted from SMBIOS, FRU, Redfish, and XML."""

    system: dict[str, Any] = Field(default_factory=dict)
    cpus: list[dict[str, Any]] = Field(default_factory=list)
    memory: list[dict[str, Any]] = Field(default_factory=list)
    storage: list[dict[str, Any]] = Field(default_factory=list)
    power_thermal: list[dict[str, Any]] = Field(default_factory=list)
    nics: list[dict[str, Any]] = Field(default_factory=list)
    slots: list[dict[str, Any]] = Field(default_factory=list)


class FirmwareEntry(BaseModel):
    """Single firmware or BIOS component entry."""

    name: str
    version: str
    component: str | None = None
    source: str


class AhsInventory(BaseModel):
    """Hardware and firmware inventory container."""

    ilo_status: dict[str, Any] = Field(default_factory=dict)
    hardware: HardwareInventory = Field(default_factory=HardwareInventory)
    firmware: list[FirmwareEntry] = Field(default_factory=list)


class AhsArtifact(BaseModel):
    """Index record for an embedded file inside the AHS container."""

    name: str
    entry_type: int
    role: str
    file_no: int
    compressed: bool = False
    size_bytes: int
    decompressed_size_bytes: int | None = None
    content_type: str = "application/octet-stream"
    preview: str | None = None
    truncated: bool = False


class ParserWarning(BaseModel):
    """Structured non-fatal warning captured during best-effort parsing."""

    stage: str
    artifact: str | None = None
    message: str
    detail: str | None = None


class SnmpEnrichmentEntry(BaseModel):
    """Provenance record for a single field/item overlaid from live SNMP."""

    id: str
    section: str
    label: str
    status: str
    transition: str | None = None
    ahs_value: Any = None
    snmp_value: Any = None


class SnmpEnrichmentSummary(BaseModel):
    """Reversible live SNMP overlay metadata attached to an AHS analysis."""

    checked_at: str
    version_used: str
    applied_count: int = 0
    fail_to_ok: int = 0
    ok_to_fail: int = 0
    new_events: int = 0
    applied_entries: list[SnmpEnrichmentEntry] = Field(default_factory=list)


class AhsAnalysisResult(BaseModel):
    """Root normalized output for AHS Inspector."""

    schema_version: str = "1.0.0"
    metadata: AhsMetadata
    summary: AhsSummary
    events: list[AhsEvent] = Field(default_factory=list)
    inventory: AhsInventory = Field(default_factory=AhsInventory)
    artifacts: list[AhsArtifact] = Field(default_factory=list)
    parser_warnings: list[ParserWarning] = Field(default_factory=list)
    snmp_enrichment: SnmpEnrichmentSummary | None = None
