"""AHS container extraction using Kaitai-compiled `ahs` parser with best-effort recovery."""

from __future__ import annotations

import gzip
import io
import struct
import zlib
from dataclasses import dataclass
from datetime import date
from pathlib import Path

from ahs_kaitai.ahs import Ahs
from kaitaistruct import KaitaiStream, KaitaiStructError

from app.models.ahs import ParserWarning

ABJR_MAGIC = b"ABJR"
ABJR_HEADER_SIZE = 116  # 4 magic + 4 ver + 4 len + 4 pad2 + 1 type + 2 res + 1 role + 32 name + 4 start + 4 end + 4 file_no + 48 reserved + 4 checksum


@dataclass
class ExtractedEntry:
    """Single file extracted from the ABJR container."""

    name: str
    version: int
    entry_type: int
    role: str
    file_no: int
    range_start: str | None
    range_end: str | None
    compressed: bool
    raw_bytes: bytes
    decompressed_bytes: bytes


def _format_date(d: Ahs.Date | None) -> str | None:
    if d is None or d.year == 0 or d.month == 0 or d.day == 0:
        return None
    try:
        return date(d.year, d.month, d.day).isoformat()
    except ValueError:
        return None


def _role_name(role_val: object) -> str:
    if hasattr(role_val, "name"):
        return str(role_val.name)
    return str(role_val)


def _decompress_payload(
    name: str, payload: bytes, warnings: list[ParserWarning]
) -> tuple[bool, bytes]:
    lower = name.lower()
    expects_gzip = lower == "bcert.pkg" or lower.endswith(".zbb")
    if not expects_gzip and not payload.startswith(b"\x1f\x8b"):
        return False, payload

    # Try gzip first (standard for *.zbb and bcert.pkg)
    if payload.startswith(b"\x1f\x8b"):
        try:
            return True, gzip.decompress(payload)
        except Exception as exc:
            # Some truncated or trailing-garbage gzip streams can still decompress via zlib wbits=31
            try:
                decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
                out = decomp.decompress(payload) + decomp.flush()
                warnings.append(
                    ParserWarning(
                        stage="decompress",
                        artifact=name,
                        message="Gzip stream required lenient decompression",
                        detail=str(exc),
                    )
                )
                return True, out
            except Exception as inner_exc:
                warnings.append(
                    ParserWarning(
                        stage="decompress",
                        artifact=name,
                        message="Failed to gunzip compressed payload; keeping raw bytes",
                        detail=str(inner_exc),
                    )
                )
                return True, payload

    # Fallback: raw zlib stream
    if expects_gzip:
        try:
            return True, zlib.decompress(payload)
        except Exception as exc:
            warnings.append(
                ParserWarning(
                    stage="decompress",
                    artifact=name,
                    message="Expected compressed payload did not match gzip/zlib; treating as raw",
                    detail=str(exc),
                )
            )
            return False, payload

    return False, payload


def _extract_raw_body_bytes(entry: Ahs.File) -> bytes:
    """Recover the exact raw payload bytes from a Kaitai Ahs.File entry."""
    body = entry.data.body
    if isinstance(body, Ahs.RawBlob):
        return bytes(body.data)
    if isinstance(body, Ahs.TextBlob):
        return body.text.encode("utf-8", errors="replace")
    # For structured Kaitai bodies (clist, cust_info, counters, bb), re-read from entry._io or raw slice
    if hasattr(entry.data, "_raw_body"):
        return bytes(entry.data._raw_body)
    return b""


def _manual_scan_abjr(
    data: bytes, start_offset: int, warnings: list[ParserWarning]
) -> list[ExtractedEntry]:
    """Best-effort scanner if strict Kaitai Ahs.File fails on an unusual ABJR header."""
    entries: list[ExtractedEntry] = []
    pos = start_offset
    total = len(data)
    while pos < total:
        idx = data.find(ABJR_MAGIC, pos)
        if idx == -1 or idx + ABJR_HEADER_SIZE > total:
            if idx != -1:
                warnings.append(
                    ParserWarning(
                        stage="container",
                        message="Truncated ABJR header at end of file",
                        detail=f"offset={idx}",
                    )
                )
            break
        hdr = data[idx : idx + ABJR_HEADER_SIZE]
        version, len_data, _pad2 = struct.unpack_from("<III", hdr, 4)
        entry_type = hdr[16]
        role_byte = hdr[19]
        raw_name = hdr[20:52].split(b"\x00", 1)[0]
        name = raw_name.decode("ascii", errors="replace")
        s_y, s_m, s_d = struct.unpack_from("<HBB", hdr, 52)
        e_y, e_m, e_d = struct.unpack_from("<HBB", hdr, 56)
        file_no = struct.unpack_from("<I", hdr, 60)[0]
        payload_start = idx + ABJR_HEADER_SIZE
        payload_end = payload_start + len_data
        if payload_end > total:
            warnings.append(
                ParserWarning(
                    stage="container",
                    artifact=name or None,
                    message="Truncated ABJR entry payload",
                    detail=f"offset={idx}, expected={len_data}, available={total - payload_start}",
                )
            )
            payload = data[payload_start:total]
            pos = total
        else:
            payload = data[payload_start:payload_end]
            pos = payload_end

        role_map = {0x80: "ordinary", 0x81: "ilo_dictionary", 0x82: "sys_dictionary"}
        role = role_map.get(role_byte, f"0x{role_byte:02x}")
        try:
            r_start = date(s_y, s_m, s_d).isoformat() if s_y and s_m and s_d else None
        except ValueError:
            r_start = None
        try:
            r_end = date(e_y, e_m, e_d).isoformat() if e_y and e_m and e_d else None
        except ValueError:
            r_end = None

        compressed, decompressed = _decompress_payload(name, payload, warnings)
        entries.append(
            ExtractedEntry(
                name=name,
                version=version,
                entry_type=entry_type,
                role=role,
                file_no=file_no,
                range_start=r_start,
                range_end=r_end,
                compressed=compressed,
                raw_bytes=payload,
                decompressed_bytes=decompressed,
            )
        )
    return entries


def extract_container(path: Path) -> tuple[list[ExtractedEntry], list[ParserWarning]]:
    """Extract all entries from an `.ahs` ABJR container with resilient fallback."""
    warnings: list[ParserWarning] = []
    data = path.read_bytes()
    if len(data) < 16 or not data.startswith(ABJR_MAGIC):
        raise ValueError(
            f"Not a valid HPE AHS file (missing ABJR magic header): {path.name}"
        )

    entries: list[ExtractedEntry] = []
    stream = KaitaiStream(io.BytesIO(data))
    root_stub = Ahs(KaitaiStream(io.BytesIO(b"")))

    while not stream.is_eof():
        offset = stream.pos()
        try:
            entry = Ahs.File(stream, root_stub, root_stub)
        except (KaitaiStructError, EOFError, Exception) as exc:
            warnings.append(
                ParserWarning(
                    stage="container",
                    message="Kaitai ABJR record parsing stopped; switching to best-effort scanner",
                    detail=f"offset={offset}: {exc}",
                )
            )
            entries.extend(_manual_scan_abjr(data, offset, warnings))
            break

        # Extract raw slice directly from the source buffer for consistent downstream parsing
        payload_len = entry.len_data
        payload_end = stream.pos()
        payload_start = payload_end - payload_len
        raw_payload = data[payload_start:payload_end]
        if not raw_payload:
            raw_payload = _extract_raw_body_bytes(entry)

        compressed, decompressed = _decompress_payload(entry.name, raw_payload, warnings)
        entries.append(
            ExtractedEntry(
                name=entry.name,
                version=entry.version,
                entry_type=entry.entry_type,
                role=_role_name(entry.role),
                file_no=entry.file_no,
                range_start=_format_date(entry.range_start),
                range_end=_format_date(entry.range_end),
                compressed=compressed,
                raw_bytes=raw_payload,
                decompressed_bytes=decompressed,
            )
        )

    return entries, warnings
