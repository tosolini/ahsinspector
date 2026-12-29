"""Tests for optional Tauri desktop standalone mode and X-AHS-Token auth."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.config import get_settings, reset_desktop_overrides
from app.main import app
from app.models.snmp import SnmpTestResponse

client = TestClient(app)


def _minimal_ahs_payload() -> dict:
    return {
        "schema_version": "1.0.0",
        "metadata": {
            "filename": "desktop_test.ahs",
            "file_size_bytes": 128,
            "ilo_generation": "iLO 5",
            "server_model": "ProLiant DL380 Gen10",
            "log_end": "2026-12-01",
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


def test_health_includes_desktop_mode_false_by_default(monkeypatch) -> None:
    monkeypatch.delenv("AHS_DESKTOP_MODE", raising=False)
    monkeypatch.delenv("AHS_SESSION_TOKEN", raising=False)
    reset_desktop_overrides()
    get_settings.cache_clear()
    try:
        resp = client.get("/api/health")
        assert resp.status_code == 200
        body = resp.json()
        assert body["desktop_mode"] is False
    finally:
        get_settings.cache_clear()


def test_desktop_settings_returns_403_when_not_desktop_mode(monkeypatch) -> None:
    monkeypatch.setenv("AHS_DESKTOP_MODE", "false")
    reset_desktop_overrides()
    get_settings.cache_clear()
    try:
        resp = client.post(
            "/api/desktop/settings",
            json={"ai_enabled": True, "snmp_enabled": True},
        )
        assert resp.status_code == 403
    finally:
        monkeypatch.delenv("AHS_DESKTOP_MODE", raising=False)
        reset_desktop_overrides()
        get_settings.cache_clear()


def test_desktop_settings_toggles_ai_and_snmp_runtime(monkeypatch) -> None:
    monkeypatch.setenv("AHS_DESKTOP_MODE", "true")
    monkeypatch.setenv("ENABLE_AI_DIAGNOSTICS", "false")
    monkeypatch.setenv("ENABLE_SNMP_CHECK", "false")
    reset_desktop_overrides()
    get_settings.cache_clear()

    async def fake_snmp_test(target_ip, port, credentials, timeout=3.0, retries=1):
        return SnmpTestResponse(
            reachable=True,
            latency_ms=5,
            version_used=credentials.version,
            ilo_generation="iLO 5",
        )

    monkeypatch.setattr("app.api.snmp_routes.test_snmp_connection", fake_snmp_test)

    try:
        health = client.get("/api/health").json()
        assert health["desktop_mode"] is True
        assert health["ai_enabled"] is False
        assert health["snmp_enabled"] is False

        # Initially locked (403)
        assert (
            client.post("/api/ai/preview-payload", json={"analysis": _minimal_ahs_payload()}).status_code
            == 403
        )
        assert client.post("/api/snmp/test", json={"target": "10.0.0.5"}).status_code == 403

        # Unlock both via /api/desktop/settings
        upd = client.post("/api/desktop/settings", json={"ai_enabled": True, "snmp_enabled": True})
        assert upd.status_code == 200
        assert upd.json() == {"ai_enabled": True, "snmp_enabled": True}

        health_on = client.get("/api/health").json()
        assert health_on["ai_enabled"] is True
        assert health_on["snmp_enabled"] is True

        ai_resp = client.post("/api/ai/preview-payload", json={"analysis": _minimal_ahs_payload()})
        assert ai_resp.status_code == 200

        snmp_resp = client.post("/api/snmp/test", json={"target": "10.0.0.5"})
        assert snmp_resp.status_code == 200

        # Lock only AI back to False; SNMP remains True
        upd_partial = client.post("/api/desktop/settings", json={"ai_enabled": False})
        assert upd_partial.status_code == 200
        assert upd_partial.json() == {"ai_enabled": False, "snmp_enabled": True}

        assert (
            client.post("/api/ai/preview-payload", json={"analysis": _minimal_ahs_payload()}).status_code
            == 403
        )
        assert client.post("/api/snmp/test", json={"target": "10.0.0.5"}).status_code == 200

        # Lock SNMP back to False
        upd_off = client.post("/api/desktop/settings", json={"snmp_enabled": False})
        assert upd_off.status_code == 200
        assert upd_off.json() == {"ai_enabled": False, "snmp_enabled": False}
        assert client.post("/api/snmp/test", json={"target": "10.0.0.5"}).status_code == 403
    finally:
        monkeypatch.delenv("AHS_DESKTOP_MODE", raising=False)
        monkeypatch.delenv("ENABLE_AI_DIAGNOSTICS", raising=False)
        monkeypatch.delenv("ENABLE_SNMP_CHECK", raising=False)
        reset_desktop_overrides()
        get_settings.cache_clear()


def test_session_token_middleware(monkeypatch) -> None:
    import importlib
    import app.main as main_module

    monkeypatch.setenv("AHS_SESSION_TOKEN", "secret-desktop-token-123")
    get_settings.cache_clear()
    try:
        # Missing token -> 401
        r_missing = client.get("/api/health")
        assert r_missing.status_code == 401
        assert "detail" in r_missing.json()

        # Wrong token -> 401
        r_wrong = client.get("/api/health", headers={"X-AHS-Token": "wrong-token"})
        assert r_wrong.status_code == 401

        # Valid token -> 200
        r_ok = client.get("/api/health", headers={"X-AHS-Token": "secret-desktop-token-123"})
        assert r_ok.status_code == 200

        # OPTIONS preflight allowed without token (default Docker headers)
        r_opt_docker = client.options(
            "/api/health",
            headers={
                "Origin": "http://localhost:3000",
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "Content-Type",
            },
        )
        assert r_opt_docker.status_code in (200, 204)

        # In desktop mode, CORS also allows tauri://localhost and X-AHS-Token
        monkeypatch.setenv("AHS_DESKTOP_MODE", "true")
        get_settings.cache_clear()
        reloaded = importlib.reload(main_module)
        desktop_client = TestClient(reloaded.app)
        r_opt_desktop = desktop_client.options(
            "/api/health",
            headers={
                "Origin": "tauri://localhost",
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "X-AHS-Token",
            },
        )
        assert r_opt_desktop.status_code in (200, 204)
        assert r_opt_desktop.headers.get("access-control-allow-origin") == "tauri://localhost"
    finally:
        monkeypatch.delenv("AHS_SESSION_TOKEN", raising=False)
        monkeypatch.delenv("AHS_DESKTOP_MODE", raising=False)
        get_settings.cache_clear()
        importlib.reload(main_module)
