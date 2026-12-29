"""Tests for AHS vs SNMP diff engine including fail->ok and ok->fail transitions."""

from __future__ import annotations

from app.models.ahs import (
    AhsAnalysisResult,
    AhsEvent,
    AhsInventory,
    AhsMetadata,
    AhsSummary,
    FirmwareEntry,
    HardwareInventory,
)
from app.models.snmp import SnmpImlEvent, SnmpSnapshot
from app.snmp.diff import compare_ahs_with_snmp


def _sample_ahs() -> AhsAnalysisResult:
    return AhsAnalysisResult(
        metadata=AhsMetadata(
            filename="ilo4.ahs",
            file_size_bytes=1024,
            ilo_generation="iLO 4",
            ilo_firmware_version=None,
            server_model="ProLiant DL380p Gen8",
            serial_number="SNTEST1234",
            hostname="srv-old",
            log_end="2026-11-20",
        ),
        summary=AhsSummary(critical=1, total_events=2),
        events=[
            AhsEvent(
                id="iml-1",
                source="IML",
                timestamp="2026-11-19T10:00:00Z",
                severity="Critical",
                event_class="Power",
                message="System Power Supply: General Failure (Power Supply 1)",
                repaired=False,
                raw_ref={"event_id": 100},
            ),
            AhsEvent(
                id="iml-2",
                source="IML",
                timestamp="2026-11-18T10:00:00Z",
                severity="Informational",
                event_class="System",
                message="Server reset",
                repaired=False,
                raw_ref={"event_id": 99},
            ),
        ],
        inventory=AhsInventory(
            ilo_status={"health_status": "Critical", "health_panel": {"psu": "Critical", "fan": "OK"}},
            hardware=HardwareInventory(
                power_thermal=[{"type": "Power Supply", "bay": 1, "model": "503296-B21"}],
                storage=[],
                nics=[],
            ),
            firmware=[FirmwareEntry(name="System ROM", version="P70 05/24/2019", source="SMBIOS")],
        ),
    )


def test_diff_detects_missing_changed_transitions_and_new_iml() -> None:
    ahs = _sample_ahs()
    snap = SnmpSnapshot(
        checked_at="2026-12-29T08:00:00Z",
        version_used="2c",
        metadata={
            "ilo_generation": "iLO 4",
            "ilo_firmware_version": "2.82",
            "server_model": "ProLiant DL380p Gen8",
            "serial_number": "SNTEST1234",
            "hostname": "srv-new",
        },
        ilo_status={
            "health_status": "OK",
            "health_panel": {"psu": "OK", "fan": "Degraded"},
        },
        hardware={
            "storage": [{"kind": "Drive", "name": "Port 1I Box 2 Bay 1", "model": "EH000600", "status": "OK"}],
            "nics": [{"name": "HP 331FLR", "mac_address": "AA:BB:CC:DD:EE:FF", "status": "OK"}],
            "power_thermal": [{"type": "Power Supply", "bay": 1, "status": "OK", "condition": "OK", "power_used_w": 57}],
        },
        firmware=[
            {"name": "iLO", "version": "2.82 Feb 06 2023", "source": "SNMP CPQHOST"},
            {"name": "System ROM", "version": "P70 05/24/2019", "source": "SNMP CPQHOST"},
        ],
        iml_events=[
            SnmpImlEvent(
                event_number=100,
                severity="Repaired",
                event_class="Power",
                last_seen="2026-11-25T12:00:00Z",
                message="System Power Supply: General Failure (Power Supply 1)",
            ),
            SnmpImlEvent(
                event_number=101,
                severity="Critical",
                event_class="Thermal",
                last_seen="2026-12-28T15:00:00Z",
                message="Fan 2 failure",
            ),
        ],
    )

    res = compare_ahs_with_snmp(ahs, snap)
    by_id = {e.id: e for e in res.entries}

    assert by_id["meta:ilo_firmware_version"].status == "missing_in_ahs"
    assert by_id["meta:hostname"].status == "changed"
    assert by_id["health:global"].transition == "fail_to_ok"
    assert by_id["health_panel:psu"].transition == "fail_to_ok"
    assert by_id["health_panel:fan"].transition == "ok_to_fail"
    assert by_id["psu:1"].transition == "fail_to_ok"
    assert by_id["iml:100"].transition == "fail_to_ok"
    assert by_id["iml:101"].status == "new_event"
    assert by_id["iml:101"].transition == "ok_to_fail"
    assert any(e.section == "storage" and e.status == "missing_in_ahs" for e in res.entries)
    assert any(e.section == "nics" and e.status == "missing_in_ahs" for e in res.entries)
    assert res.counts.fail_to_ok >= 3
    assert res.counts.ok_to_fail >= 2
    assert res.counts.new_events == 1
