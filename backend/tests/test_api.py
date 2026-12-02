"""API integration tests for FastAPI endpoints and localized Markdown export."""

from __future__ import annotations

import struct
from pathlib import Path

from fastapi.testclient import TestClient

from app.config import get_settings
from app.main import app

client = TestClient(app)


def _build_synthetic_ahs() -> bytes:
    name_bytes = b"file.pkg".ljust(32, b"\x00")
    payload = b"Server Model: ProLiant DL380 Gen10\n"
    header = (
        b"ABJR"
        + struct.pack("<III", 0x00020300, len(payload), 0)
        + bytes([0x02, 0x00, 0x00, 0x80])
        + name_bytes
        + struct.pack("<HBB", 2026, 1, 1)
        + struct.pack("<HBB", 2026, 1, 2)
        + struct.pack("<I", 0)
        + (b"\x00" * 48)
        + struct.pack("<I", 0)
    )
    return header + payload


def test_health_endpoint() -> None:
    resp = client.get("/api/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert "en" in body["supported_locales"]
    assert "it" in body["supported_locales"]
    assert isinstance(body["ai_enabled"], bool)


def test_analyze_valid_and_export_markdown_en_it() -> None:
    data = _build_synthetic_ahs()
    resp = client.post(
        "/api/analyze",
        files={"file": ("synthetic.ahs", data, "application/octet-stream")},
    )
    assert resp.status_code == 200
    parsed = resp.json()
    assert parsed["metadata"]["filename"] == "synthetic.ahs"
    assert parsed["metadata"]["server_model"] == "ProLiant DL380 Gen10"

    md_en = client.post("/api/export/markdown?lang=en", json=parsed)
    assert md_en.status_code == 200
    assert "attachment;" in md_en.headers["content-disposition"]
    assert "HPE Active Health System Analysis Report" in md_en.text

    md_it = client.post("/api/export/markdown?lang=it", json=parsed)
    assert md_it.status_code == 200
    assert "Report Analisi HPE Active Health System" in md_it.text


def test_analyze_invalid_and_empty_files() -> None:
    empty_resp = client.post(
        "/api/analyze",
        files={"file": ("empty.ahs", b"", "application/octet-stream")},
    )
    assert empty_resp.status_code == 400

    bad_resp = client.post(
        "/api/analyze",
        files={"file": ("bad.ahs", b"NOT_ABJR_CONTENT", "application/octet-stream")},
    )
    assert bad_resp.status_code == 422


def test_analyze_rejects_oversized_upload(monkeypatch) -> None:
    monkeypatch.setenv("MAX_UPLOAD_MB", "1")
    get_settings.cache_clear()
    try:
        oversized = b"ABJR" + (b"\x00" * (1024 * 1024 + 64))
        resp = client.post(
            "/api/analyze",
            files={"file": ("big.ahs", oversized, "application/octet-stream")},
        )
        assert resp.status_code == 413
    finally:
        monkeypatch.delenv("MAX_UPLOAD_MB", raising=False)
        get_settings.cache_clear()
