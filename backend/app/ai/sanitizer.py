"""Deterministic privacy-first sanitizer and compact LLM context builder."""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from typing import Any

from app.models.ahs import AhsAnalysisResult

IPV4_RE = re.compile(
    r"\b(?:25[0-5]|2[0-4]\d|[01]?\d\d?)(?:\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)){3}\b"
)
# Broad colon-hex candidate regex validated via stdlib ipaddress.IPv6Address
IPV6_CANDIDATE_RE = re.compile(
    r"(?<![:\w])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:%[A-Za-z0-9_.-]+)?(?![:\w])"
)
MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
UUID_RE = re.compile(
    r"\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\b"
)
SERIAL_INLINE_RE = re.compile(
    r"(?i)(\b(?:serial(?:\s+number)?|s/n|sn)\s*[:=#]\s*)([A-Z0-9-]{6,20})"
)


@dataclass
class SanitizerState:
    """Tracks deterministic redaction tokens across an entire AI payload."""

    known_secrets: list[tuple[str, str]] = field(default_factory=list)
    token_maps: dict[str, dict[str, str]] = field(default_factory=dict)
    counts: dict[str, int] = field(default_factory=dict)

    def _token(self, category: str, value: str) -> str:
        bucket = self.token_maps.setdefault(category, {})
        if value not in bucket:
            idx = len(bucket) + 1
            bucket[value] = f"[REDACTED_{category}_{idx}]"
            self.counts[category] = self.counts.get(category, 0) + 1
        return bucket[value]

    def redact_text(self, text: str) -> str:
        if not text:
            return text
        out = text

        # 1. Exact known sensitive strings (serial, hostname, CUST_INFO values)
        for val, category in self.known_secrets:
            if val and len(val) >= 3 and val in out:
                out = out.replace(val, self._token(category, val))

        # 2. Inline serial markers
        def _sub_serial(m: re.Match[str]) -> str:
            return f"{m.group(1)}{self._token('SERIAL', m.group(2))}"

        out = SERIAL_INLINE_RE.sub(_sub_serial, out)

        # 3. Emails, MACs, UUIDs, IPv4, IPv6
        out = EMAIL_RE.sub(lambda m: self._token("EMAIL", m.group(0)), out)
        out = MAC_RE.sub(lambda m: self._token("MAC", m.group(0)), out)
        out = UUID_RE.sub(lambda m: self._token("UUID", m.group(0)), out)
        out = IPV4_RE.sub(lambda m: self._token("IP", m.group(0)), out)

        def _sub_ipv6(m: re.Match[str]) -> str:
            cand = m.group(0)
            addr_part = cand.split("%", 1)[0]
            try:
                ipaddress.IPv6Address(addr_part)
            except ValueError:
                return cand
            return self._token("IPV6", cand)

        out = IPV6_CANDIDATE_RE.sub(_sub_ipv6, out)
        return out


def _sanitize_recursive(obj: Any, state: SanitizerState) -> Any:
    if isinstance(obj, str):
        return state.redact_text(obj)
    if isinstance(obj, list):
        return [_sanitize_recursive(x, state) for x in obj]
    if isinstance(obj, dict):
        return {k: _sanitize_recursive(v, state) for k, v in obj.items()}
    return obj


def _compact_inventory(result: AhsAnalysisResult) -> dict[str, Any]:
    hw = result.inventory.hardware
    total_ram_mb = sum(int(d.get("size_mb") or 0) for d in hw.memory)
    inv: dict[str, Any] = {
        "cpu_count": len(hw.cpus),
        "cpu_models": sorted({str(c.get("model")) for c in hw.cpus if c.get("model")})[:4],
        "dimm_count": len(hw.memory),
        "total_ram_gb": round(total_ram_mb / 1024, 1) if total_ram_mb else 0,
        "storage_count": len(hw.storage),
        "storage_summary": [
            {k: v for k, v in s.items() if k in ("name", "model", "media_type", "status") and v}
            for s in hw.storage[:10]
        ],
        "power_thermal_count": len(hw.power_thermal),
        "power_thermal_summary": [
            {k: v for k, v in p.items() if k in ("type", "bay", "model", "part_number") and v}
            for p in hw.power_thermal[:6]
        ],
        "nic_count": len(hw.nics),
        "firmware_key": [
            {"name": fw.name, "version": fw.version}
            for fw in result.inventory.firmware[:15]
        ],
    }
    if result.inventory.ilo_status:
        inv["ilo_status"] = {
            k: v
            for k, v in result.inventory.ilo_status.items()
            if k != "ahs_counters" and v not in (None, {}, [])
        }
    return inv


def _collect_fault_entries(result: AhsAnalysisResult, max_events: int) -> list[dict[str, Any]]:
    """Use deduplicated active Critical/Caution faults, falling back to raw events if needed."""
    items: list[dict[str, Any]] = []
    if result.summary.top_faults:
        for fg in result.summary.top_faults[:max_events]:
            items.append(
                {
                    "severity": fg.severity,
                    "source": fg.source,
                    "event_class": fg.event_class,
                    "count": fg.count,
                    "first_seen": fg.first_seen,
                    "last_seen": fg.last_seen,
                    "message": fg.message,
                }
            )
    else:
        for ev in result.events:
            if ev.severity in ("Critical", "Caution") and not ev.repaired:
                items.append(
                    {
                        "severity": ev.severity,
                        "source": ev.source,
                        "event_class": ev.event_class,
                        "count": ev.repeat_count,
                        "first_seen": ev.timestamp,
                        "last_seen": ev.timestamp,
                        "message": ev.message,
                    }
                )
            if len(items) >= max_events:
                break
    return items


def build_ai_context_payload(
    result: AhsAnalysisResult,
    anonymize: bool = True,
    max_events: int = 40,
    max_chars: int = 12000,
) -> dict[str, Any]:
    """Build a compact, optionally anonymized LLM payload excluding CUST_INFO.DAT and raw artifacts."""
    m = result.metadata
    s = result.summary

    state = SanitizerState()
    if m.serial_number:
        state.known_secrets.append((m.serial_number, "SERIAL"))
    if m.hostname:
        state.known_secrets.append((m.hostname, "HOSTNAME"))
    for k, v in m.customer_info.items():
        cat = "EMAIL" if "email" in k else "PHONE" if "phone" in k else "CUSTOMER"
        if v:
            state.known_secrets.append((v, cat))
    # Sort longest-first so partial matches do not shadow full values
    state.known_secrets.sort(key=lambda pair: -len(pair[0]))

    faults = _collect_fault_entries(result, max_events=max(1, max_events))

    payload: dict[str, Any] = {
        "server": {
            "manufacturer": m.manufacturer,
            "model": m.server_model,
            "product_id": m.product_id,
            "ilo_generation": m.ilo_generation,
            "ilo_firmware_version": m.ilo_firmware_version,
            "bios_version": m.bios_version,
            "log_start": m.log_start,
            "log_end": m.log_end,
            "serial_number": "[REDACTED_SERIAL]" if (anonymize and m.serial_number) else m.serial_number,
            "hostname": "[REDACTED_HOSTNAME]" if (anonymize and m.hostname) else m.hostname,
        },
        "summary_kpis": {
            "critical_active": s.critical,
            "caution_active": s.caution,
            "repaired": s.repaired,
            "informational": s.informational,
            "total_events": s.total_events,
        },
        "inventory": _compact_inventory(result),
        "deduplicated_faults": faults,
    }
    if result.snmp_enrichment and result.snmp_enrichment.applied_entries:
        payload["snmp_live_verification"] = {
            "checked_at": result.snmp_enrichment.checked_at,
            "fail_to_ok": result.snmp_enrichment.fail_to_ok,
            "ok_to_fail": result.snmp_enrichment.ok_to_fail,
            "new_events": result.snmp_enrichment.new_events,
            "changes": [
                {
                    "section": e.section,
                    "label": e.label,
                    "status": e.status,
                    "transition": e.transition,
                }
                for e in result.snmp_enrichment.applied_entries[:20]
            ],
        }

    if anonymize:
        payload = _sanitize_recursive(payload, state)
        if m.serial_number:
            state.counts["SERIAL"] = max(state.counts.get("SERIAL", 0), 1)
        if m.hostname:
            state.counts["HOSTNAME"] = max(state.counts.get("HOSTNAME", 0), 1)

    # Enforce max_chars budget by trimming trailing faults if needed
    truncated = False
    serialized = json.dumps(payload, indent=2)
    while len(serialized) > max_chars and len(payload["deduplicated_faults"]) > 1:
        payload["deduplicated_faults"].pop()
        truncated = True
        serialized = json.dumps(payload, indent=2)

    if len(serialized) > max_chars:
        # Final fallback trim on firmware/storage lists
        payload["inventory"]["storage_summary"] = payload["inventory"]["storage_summary"][:3]
        payload["inventory"]["firmware_key"] = payload["inventory"]["firmware_key"][:5]
        truncated = True
        serialized = json.dumps(payload, indent=2)

    return {
        "payload": payload,
        "serialized_chars": len(serialized),
        "truncated": truncated,
        "anonymized": anonymize,
        "redaction_stats": state.counts if anonymize else {},
    }
