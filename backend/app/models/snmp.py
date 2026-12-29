"""Pydantic v2 models for live SNMP checks and AHS vs SNMP reconciliation."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

SnmpVersion = Literal["1", "2c", "3"]
SnmpAuthProtocol = Literal["none", "md5", "sha", "sha224", "sha256", "sha384", "sha512"]
SnmpPrivProtocol = Literal["none", "des", "aes", "aes192", "aes256"]
SnmpProbeState = Literal["ok", "empty", "unsupported", "timeout", "auth_error", "error"]
DiffStatus = Literal[
    "missing_in_ahs",
    "changed",
    "unchanged",
    "only_in_ahs",
    "unavailable",
    "new_event",
]
DiffTransition = Literal["fail_to_ok", "ok_to_fail", "changed", "new"]


class SnmpCredentials(BaseModel):
    """Ephemeral session-only SNMP credentials (never persisted or logged)."""

    version: SnmpVersion = "2c"
    community: str = Field(default="", max_length=128, repr=False)
    username: str = Field(default="", max_length=128)
    auth_protocol: SnmpAuthProtocol = "none"
    auth_key: str = Field(default="", max_length=256, repr=False)
    priv_protocol: SnmpPrivProtocol = "none"
    priv_key: str = Field(default="", max_length=256, repr=False)


class SnmpScope(BaseModel):
    """Subsystems requested during an SNMP reconciliation poll."""

    system_ilo: bool = True
    health: bool = True
    cpus_memory: bool = True
    storage: bool = True
    nics: bool = True
    power_thermal: bool = True
    firmware: bool = True
    iml_recent: bool = True


class SnmpTestRequest(BaseModel):
    """Request payload for verifying SNMP reachability and iLO identity."""

    target: str = Field(min_length=1, max_length=255)
    port: int = Field(default=161, ge=1, le=65535)
    timeout: float = Field(default=3.0, ge=0.5, le=15.0)
    retries: int = Field(default=1, ge=0, le=3)
    credentials: SnmpCredentials = Field(default_factory=SnmpCredentials)


class SnmpTestResponse(BaseModel):
    """Result of a quick SNMP identity probe."""

    reachable: bool
    latency_ms: int | None = None
    version_used: SnmpVersion | None = None
    sys_descr: str | None = None
    sys_name: str | None = None
    sys_object_id: str | None = None
    sys_uptime: str | None = None
    ilo_generation: str = "Unknown"
    ilo_firmware_version: str | None = None
    server_model: str | None = None
    error_kind: Literal["timeout", "auth_error", "unsupported", "network", "error"] | None = None
    error_message: str | None = None


class SnmpProbeStatus(BaseModel):
    """Execution status of a single MIB group poll."""

    group: str
    status: SnmpProbeState
    items_found: int = 0
    note: str | None = None


class SnmpImlEvent(BaseModel):
    """Live IML event entry retrieved via cpqHeEventLogTable."""

    event_number: int
    severity: Literal["Critical", "Caution", "Repaired", "Informational"]
    event_class: str
    count: int = 1
    first_seen: str | None = None
    last_seen: str | None = None
    message: str


class SnmpSnapshot(BaseModel):
    """Normalized dynamic snapshot returned from an HPE iLO via SNMP."""

    checked_at: str
    version_used: SnmpVersion
    metadata: dict[str, Any] = Field(default_factory=dict)
    ilo_status: dict[str, Any] = Field(default_factory=dict)
    hardware: dict[str, list[dict[str, Any]]] = Field(default_factory=dict)
    firmware: list[dict[str, Any]] = Field(default_factory=list)
    iml_events: list[SnmpImlEvent] = Field(default_factory=list)
    probes: list[SnmpProbeStatus] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class SnmpDiffEntry(BaseModel):
    """Single comparison row between static AHS data and dynamic SNMP data."""

    id: str
    section: Literal[
        "metadata",
        "health",
        "cpus",
        "memory",
        "storage",
        "power_thermal",
        "nics",
        "firmware",
        "iml",
    ]
    key: str
    label: str
    status: DiffStatus
    transition: DiffTransition | None = None
    ahs_value: Any = None
    snmp_value: Any = None
    detail: str | None = None
    apply_supported: bool = True


class SnmpComparisonCounts(BaseModel):
    """KPI summary of AHS vs SNMP comparison states."""

    missing_in_ahs: int = 0
    changed: int = 0
    unchanged: int = 0
    only_in_ahs: int = 0
    unavailable: int = 0
    new_events: int = 0
    fail_to_ok: int = 0
    ok_to_fail: int = 0


class SnmpComparisonResult(BaseModel):
    """Full comparison output returned by POST /api/snmp/compare."""

    ahs_log_end: str | None = None
    snmp_checked_at: str
    version_used: SnmpVersion
    counts: SnmpComparisonCounts
    entries: list[SnmpDiffEntry] = Field(default_factory=list)
    probes: list[SnmpProbeStatus] = Field(default_factory=list)
    snapshot: SnmpSnapshot
