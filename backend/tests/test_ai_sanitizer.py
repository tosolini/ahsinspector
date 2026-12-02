"""Unit and API tests for the Phase 3 AI sanitizer, context builder, and server toggle."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from app.ai.client import _openai_chat_url, resolve_base_url, sanitize_ai_base_url
from app.ai.sanitizer import build_ai_context_payload
from app.config import get_settings
from app.main import app
from app.models.ahs import (
    AhsAnalysisResult,
    AhsArtifact,
    AhsEvent,
    AhsInventory,
    AhsMetadata,
    AhsSummary,
    FaultGroup,
    FirmwareEntry,
    HardwareInventory,
)

client = TestClient(app)


def _synthetic_result() -> AhsAnalysisResult:
    return AhsAnalysisResult(
        metadata=AhsMetadata(
            filename="synthetic_test.ahs",
            file_size_bytes=123456,
            ilo_generation="iLO 5",
            ilo_firmware_version="2.95",
            server_model="ProLiant DL380 Gen10",
            manufacturer="HPE",
            serial_number="CZJ99900XX",
            hostname="prod-esxi-01.internal.corp",
            bios_version="U30 (01/01/2025)",
            log_start="2026-11-01",
            log_end="2026-11-30",
            customer_info={
                "hp_support_case_number": "CASE-887766",
                "contact_name": "Mario Rossi",
                "phone_number": "+39 02 1234567",
                "email": "mario.rossi@example.org",
                "company_name": "Acme Corp Srl",
            },
        ),
        summary=AhsSummary(
            critical=2,
            caution=1,
            repaired=1,
            informational=1,
            total_events=5,
            top_faults=[
                FaultGroup(
                    fingerprint="abc123",
                    source="IML",
                    severity="Critical",
                    event_class="Memory",
                    message=(
                        "Uncorrectable Memory Error on DIMM 1 for host prod-esxi-01.internal.corp "
                        "S/N: CZJ99900XX at 12:34:56 reported to 10.20.30.40 and 2001:db8::1 "
                        "NIC aa:bb:cc:dd:ee:ff contact mario.rossi@example.org"
                    ),
                    count=2,
                    first_seen="2026-11-10T12:34:56Z",
                    last_seen="2026-11-11T12:34:56Z",
                    sample_event_id="iml-1",
                ),
                FaultGroup(
                    fingerprint="def456",
                    source="IEL",
                    severity="Caution",
                    event_class="Network",
                    message="Link down on 10.20.30.40 and peer 10.20.30.41 MAC AA:BB:CC:DD:EE:FF",
                    count=1,
                    first_seen="2026-11-12T08:00:00Z",
                    last_seen="2026-11-12T08:00:00Z",
                    sample_event_id="iel-2",
                ),
            ],
        ),
        events=[
            AhsEvent(
                id="iml-1",
                source="IML",
                timestamp="2026-11-11T12:34:56Z",
                severity="Critical",
                event_class="Memory",
                message="Uncorrectable Memory Error on DIMM 1",
                repaired=False,
                raw_ref={"secret_internal": "CZJ99900XX"},
            ),
            AhsEvent(
                id="info-1",
                source="IEL",
                timestamp="2026-11-12T09:00:00Z",
                severity="Informational",
                event_class="Configuration",
                message="Routine info event that should not enter AI payload",
                repaired=False,
            ),
        ],
        inventory=AhsInventory(
            hardware=HardwareInventory(
                cpus=[{"socket": "Proc 1", "model": "Xeon Gold"}],
                memory=[{"locator": "DIMM 1", "size_mb": 32768}],
                storage=[{"name": "Smart Array P408i", "status": "OK"}],
                power_thermal=[{"type": "Power Supply", "bay": 1, "model": "800W"}],
            ),
            firmware=[FirmwareEntry(name="System ROM", version="U30", source="SMBIOS")],
        ),
        artifacts=[
            AhsArtifact(
                name="CUST_INFO.DAT",
                entry_type=2,
                role="ordinary",
                file_no=0,
                size_bytes=823,
                preview="Mario Rossi mario.rossi@example.org",
            )
        ],
    )


def test_sanitizer_redacts_all_sensitive_data_deterministically() -> None:
    res = _synthetic_result()
    built = build_ai_context_payload(res, anonymize=True)
    serialized = json.dumps(built["payload"])

    # CUST_INFO.DAT, raw_ref, artifacts, and informational events must be absent
    for forbidden in (
        "CZJ99900XX",
        "prod-esxi-01.internal.corp",
        "Mario Rossi",
        "mario.rossi@example.org",
        "+39 02 1234567",
        "Acme Corp Srl",
        "CASE-887766",
        "10.20.30.40",
        "10.20.30.41",
        "2001:db8::1",
        "aa:bb:cc:dd:ee:ff",
        "AA:BB:CC:DD:EE:FF",
        "Routine info event",
        "secret_internal",
    ):
        assert forbidden not in serialized

    # Timestamps like 12:34:56 must NOT be mangled as IPv6
    assert "12:34:56" in serialized

    # Deterministic IP correlation: 10.20.30.40 maps to [REDACTED_IP_1] in both faults
    faults = built["payload"]["deduplicated_faults"]
    assert "[REDACTED_IP_1]" in faults[0]["message"]
    assert "[REDACTED_IP_1]" in faults[1]["message"]
    assert "[REDACTED_IP_2]" in faults[1]["message"]
    assert built["redaction_stats"]["IP"] == 2


def test_sanitizer_enforces_max_events_and_max_chars() -> None:
    res = _synthetic_result()
    built = build_ai_context_payload(res, anonymize=True, max_events=1, max_chars=900)
    assert len(built["payload"]["deduplicated_faults"]) == 1
    assert built["serialized_chars"] <= 1600


def test_ai_endpoints_disabled_when_flag_false(monkeypatch) -> None:
    monkeypatch.setenv("ENABLE_AI_DIAGNOSTICS", "false")
    get_settings.cache_clear()
    try:
        res = _synthetic_result().model_dump()
        r1 = client.post("/api/ai/preview-payload", json={"analysis": res, "anonymize": True})
        assert r1.status_code == 403
        r2 = client.post("/api/ai/analyze", json={"analysis": res, "anonymize": True})
        assert r2.status_code == 403
    finally:
        monkeypatch.delenv("ENABLE_AI_DIAGNOSTICS", raising=False)
        get_settings.cache_clear()


def test_ai_endpoints_when_enabled(monkeypatch) -> None:
    monkeypatch.setenv("ENABLE_AI_DIAGNOSTICS", "true")
    get_settings.cache_clear()

    async def fake_diagnosis(**kwargs):
        assert "CZJ99900XX" not in json.dumps(kwargs["payload"])
        return "## Executive Summary\nAll synthetic checks verified."

    monkeypatch.setattr("app.api.ai_routes.request_ai_diagnosis", fake_diagnosis)
    try:
        res = _synthetic_result().model_dump()
        prev = client.post("/api/ai/preview-payload", json={"analysis": res, "anonymize": True})
        assert prev.status_code == 200
        assert "CZJ99900XX" not in json.dumps(prev.json()["payload"])

        ana = client.post(
            "/api/ai/analyze",
            json={
                "analysis": res,
                "anonymize": True,
                "lang": "en",
                "provider": "ollama",
                "base_url": "http://host.docker.internal:11434",
                "model": "llama3.1",
            },
        )
        assert ana.status_code == 200
        assert "Executive Summary" in ana.json()["diagnosis_markdown"]
    finally:
        monkeypatch.delenv("ENABLE_AI_DIAGNOSTICS", raising=False)
        get_settings.cache_clear()


def test_docker_loopback_and_openai_v1_url_resolution() -> None:
    assert (
        resolve_base_url("http://127.0.0.1:11434/v1/", in_docker=True)
        == "http://host.docker.internal:11434/v1"
    )
    assert (
        resolve_base_url("http://localhost:11434", in_docker=True)
        == "http://host.docker.internal:11434"
    )
    assert (
        resolve_base_url("http://127.0.0.1:11434/v1", in_docker=False)
        == "http://127.0.0.1:11434/v1"
    )
    assert (
        _openai_chat_url("http://host.docker.internal:11434/v1")
        == "http://host.docker.internal:11434/v1/chat/completions"
    )
    assert (
        _openai_chat_url("http://host.docker.internal:11434")
        == "http://host.docker.internal:11434/v1/chat/completions"
    )


def test_ai_ssrf_allowlist_blocks_arbitrary_hosts_and_allows_trusted(monkeypatch) -> None:
    # Trusted hosts succeed and return reconstructed canonical URLs
    assert (
        sanitize_ai_base_url("http://127.0.0.1:11434/", in_docker=True)
        == "http://host.docker.internal:11434"
    )
    assert (
        sanitize_ai_base_url("https://api.openai.com/v1/", in_docker=True)
        == "https://api.openai.com/v1"
    )
    assert (
        sanitize_ai_base_url(
            "https://llm.internal.example:8443/v1",
            allowed_hosts={"llm.internal.example"},
            in_docker=True,
        )
        == "https://llm.internal.example:8443/v1"
    )

    # Arbitrary/metadata/non-http/credential/query URLs must be rejected
    for bad_url in (
        "http://169.254.169.254/latest/meta-data/",
        "http://evil.example.com/v1",
        "file:///etc/passwd",
        "http://api.openai.com/v1",  # api.openai.com requires https
        "https://user:pass@api.openai.com/v1",
        "https://api.openai.com/v1?x=1",
        "https://api.openai.com/v1/../admin",
    ):
        with pytest.raises(ValueError):
            sanitize_ai_base_url(bad_url, in_docker=True)

    # End-to-end API rejection returns HTTP 400
    monkeypatch.setenv("ENABLE_AI_DIAGNOSTICS", "true")
    get_settings.cache_clear()
    try:
        res = _synthetic_result().model_dump()
        resp = client.post(
            "/api/ai/analyze",
            json={
                "analysis": res,
                "anonymize": True,
                "lang": "en",
                "provider": "openai-compatible",
                "base_url": "http://169.254.169.254/latest/meta-data/",
                "model": "gpt-4o-mini",
            },
        )
        assert resp.status_code == 400
    finally:
        monkeypatch.delenv("ENABLE_AI_DIAGNOSTICS", raising=False)
        get_settings.cache_clear()
