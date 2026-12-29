"""API tests for /api/snmp/* feature gating, security, and markdown export."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.config import get_settings
from app.main import app
from app.models.snmp import SnmpImlEvent, SnmpProbeStatus, SnmpSnapshot, SnmpTestResponse

client = TestClient(app)


def _minimal_ahs_payload() -> dict:
    return {
        "schema_version": "1.0.0",
        "metadata": {
            "filename": "test.ahs",
            "file_size_bytes": 100,
            "ilo_generation": "iLO 4",
            "server_model": "ProLiant DL380p Gen8",
            "log_end": "2026-11-20",
        },
        "summary": {
            "critical": 0,
            "caution": 0,
            "repaired": 0,
            "informational": 0,
            "total_events": 0,
            "top_faults": [],
        },
        "events": [],
        "inventory": {"ilo_status": {"health_status": "OK"}, "hardware": {}, "firmware": []},
        "artifacts": [],
        "parser_warnings": [],
    }


def test_snmp_disabled_by_default(monkeypatch) -> None:
    monkeypatch.setenv("ENABLE_SNMP_CHECK", "false")
    get_settings.cache_clear()
    try:
        health = client.get("/api/health").json()
        assert health["snmp_enabled"] is False
        resp = client.post("/api/snmp/test", json={"target": "192.168.1.10"})
        assert resp.status_code == 403
    finally:
        monkeypatch.delenv("ENABLE_SNMP_CHECK", raising=False)
        get_settings.cache_clear()


def test_snmp_test_and_compare_mocked(monkeypatch) -> None:
    monkeypatch.setenv("ENABLE_SNMP_CHECK", "true")
    get_settings.cache_clear()

    async def fake_test(target_ip, port, credentials, timeout=3.0, retries=1):
        return SnmpTestResponse(
            reachable=True,
            latency_ms=12,
            version_used=credentials.version,
            ilo_generation="iLO 4",
            ilo_firmware_version="2.82",
            server_model="ProLiant DL380p Gen8",
        )

    async def fake_collect(target_ip, port, credentials, scope, timeout=3.0, retries=1, max_walk_rows=250):
        return SnmpSnapshot(
            checked_at="2026-12-29T08:00:00Z",
            version_used=credentials.version,
            metadata={"ilo_generation": "iLO 4", "ilo_firmware_version": "2.82"},
            ilo_status={"health_status": "Degraded"},
            iml_events=[
                SnmpImlEvent(
                    event_number=55,
                    severity="Caution",
                    event_class="Thermal",
                    last_seen="2026-12-28T10:00:00Z",
                    message="High temp warning",
                )
            ],
            probes=[SnmpProbeStatus(group="system_ilo", status="ok", items_found=2)],
        )

    monkeypatch.setattr("app.api.snmp_routes.test_snmp_connection", fake_test)
    monkeypatch.setattr("app.api.snmp_routes.collect_snmp_snapshot", fake_collect)

    try:
        t_resp = client.post(
            "/api/snmp/test",
            json={"target": "10.0.0.5", "credentials": {"version": "1", "community": "public"}},
        )
        assert t_resp.status_code == 200
        assert t_resp.json()["ilo_firmware_version"] == "2.82"

        # Blocked public IP
        blocked = client.post("/api/snmp/test", json={"target": "8.8.8.8"})
        assert blocked.status_code == 403

        c_resp = client.post(
            "/api/snmp/compare",
            json={
                "target": "10.0.0.5",
                "credentials": {"version": "2c", "community": "public"},
                "analysis": _minimal_ahs_payload(),
            },
        )
        assert c_resp.status_code == 200
        body = c_resp.json()
        assert body["counts"]["missing_in_ahs"] >= 1
        assert body["counts"]["ok_to_fail"] >= 1
        assert body["counts"]["new_events"] == 1

        # Markdown export with snmp_enrichment
        enriched = _minimal_ahs_payload()
        enriched["snmp_enrichment"] = {
            "checked_at": "2026-12-29T08:00:00Z",
            "version_used": "2c",
            "applied_count": 1,
            "fail_to_ok": 0,
            "ok_to_fail": 1,
            "new_events": 1,
            "applied_entries": [
                {
                    "id": "health:global",
                    "section": "health",
                    "label": "Overall Health Status",
                    "status": "changed",
                    "transition": "ok_to_fail",
                    "ahs_value": "OK",
                    "snmp_value": "Degraded",
                }
            ],
        }
        md_it = client.post("/api/export/markdown?lang=it", json=enriched)
        assert md_it.status_code == 200
        assert "Verifica Live SNMP e Riconciliazione" in md_it.text
    finally:
        monkeypatch.delenv("ENABLE_SNMP_CHECK", raising=False)
        get_settings.cache_clear()
