"""Pytest suite for Phase 1 AHS parser validation (real samples + synthetic resilience)."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from app.models.ahs import AhsAnalysisResult
from app.parser.service import parse_ahs_file

SAMPLES_DIR = Path("/samples")
SAMPLE_FILES = sorted(SAMPLES_DIR.glob("*.ahs")) if SAMPLES_DIR.exists() else []


@pytest.mark.skipif(not SAMPLE_FILES, reason="No .ahs sample files mounted in /samples")
@pytest.mark.parametrize("sample_path", SAMPLE_FILES, ids=lambda p: p.name)
def test_parse_real_sample_ahs(sample_path: Path) -> None:
    """Validate that every real .ahs file in /samples parses into a valid AhsAnalysisResult."""
    result = parse_ahs_file(sample_path)
    assert isinstance(result, AhsAnalysisResult)
    assert result.metadata.filename == sample_path.name
    assert result.metadata.file_size_bytes > 0
    assert len(result.artifacts) > 0

    # Mutually exclusive KPI invariant
    s = result.summary
    assert s.critical + s.caution + s.repaired + s.informational == s.total_events
    assert s.total_events == len(result.events)
    assert s.total_events > 0
    assert result.metadata.server_model is not None
    assert "ProLiant" in result.metadata.server_model
    assert result.metadata.ilo_generation in ("iLO 4", "iLO 5", "iLO 6", "iLO 7")
    assert result.metadata.ilo_firmware_version is not None
    assert any("ilo" in fw.name.lower() for fw in result.inventory.firmware)
    assert result.inventory.ilo_status.get("firmware_version") == result.metadata.ilo_firmware_version

    zbb_artifacts = [a for a in result.artifacts if a.name.lower().endswith(".zbb")]
    assert len(zbb_artifacts) > 0
    assert all(a.preview and len(a.preview) > 0 for a in zbb_artifacts)


def test_invalid_magic_raises_value_error(tmp_path: Path) -> None:
    """Non-AHS binary payloads should fail cleanly with ValueError."""
    bad = tmp_path / "invalid.ahs"
    bad.write_bytes(b"NOT_AN_AHS_FILE_1234567890")
    with pytest.raises(ValueError, match="ABJR"):
        parse_ahs_file(bad)


def test_truncated_abjr_is_best_effort(tmp_path: Path) -> None:
    """A truncated ABJR record after a valid entry should emit warnings without crashing."""
    # Valid 116-byte ABJR header for file.pkg followed by truncated ABJR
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
    assert len(header) == 116
    truncated_tail = b"ABJR\x00\x03\x02\x00\x10\x00\x00\x00"
    sample = tmp_path / "truncated.ahs"
    sample.write_bytes(header + payload + truncated_tail)

    result = parse_ahs_file(sample)
    assert result.metadata.server_model == "ProLiant DL380 Gen10"
    assert len(result.artifacts) == 1
    assert len(result.parser_warnings) >= 1
