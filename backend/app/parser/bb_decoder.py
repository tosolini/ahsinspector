"""Black-box (.bb / .zbb) dictionary and record decoder using Kaitai `ahsbb`."""

from __future__ import annotations

import io
import json
import zlib
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from ahs_kaitai.ahsbb import Ahsbb
from kaitaistruct import KaitaiStream, KaitaiStructError

from app.models.ahs import ParserWarning


@dataclass
class FieldDef:
    """Dictionary field descriptor."""

    index: int
    field_type: int
    size: int
    name: str


@dataclass
class BbDictionary:
    """Lookup tables built from `ilo_boot_support` and `sys_boot_support`."""

    class_names: dict[int, str] = field(default_factory=dict)
    code_names: dict[tuple[int, int], str] = field(default_factory=dict)
    fields: dict[tuple[int, int, int], FieldDef] = field(default_factory=dict)

    def ingest(
        self, bb_bytes: bytes, source_name: str, warnings: list[ParserWarning]
    ) -> str:
        """Parse dictionary records (`def96`, `def44`) and return a readable schema preview."""
        lines: list[str] = [f"# Decompressed Dictionary: {source_name} ({len(bb_bytes):,} bytes)", ""]
        local_classes: list[str] = []
        local_structs: list[str] = []
        stream = KaitaiStream(io.BytesIO(bb_bytes))
        root_stub = Ahsbb(KaitaiStream(io.BytesIO(b"")))
        while not stream.is_eof():
            offset = stream.pos()
            try:
                rec = Ahsbb.Record(stream, root_stub, root_stub)
            except (KaitaiStructError, EOFError, Exception) as exc:
                warnings.append(
                    ParserWarning(
                        stage="bb_dictionary",
                        artifact=source_name,
                        message="Stopped reading dictionary stream early; continuing with parsed definitions",
                        detail=f"offset={offset}: {exc}",
                    )
                )
                break

            body = rec.body
            if isinstance(body, Ahsbb.Def96):
                name = bytes(body.name).decode("utf-8", errors="replace").strip("\x00 ")
                if body.kind == 0x88:
                    self.class_names[body.class_id] = name
                    local_classes.append(f"  class 0x{body.class_id:02x}: {name}")
                elif body.kind == 0x84:
                    self.code_names[(body.class_id, body.code)] = name
                    if len(local_structs) < 300:
                        local_structs.append(f"  0x{body.class_id:02x}/0x{body.code:02x}: {name}")
                elif body.kind == 0x8C:
                    self.fields[(body.class_id, body.code, body.index)] = FieldDef(
                        index=body.index,
                        field_type=body.field_type,
                        size=body.size,
                        name=name,
                    )
            elif isinstance(body, Ahsbb.Def44):
                name = bytes(body.name).decode("utf-8", errors="replace").strip("\x00 ")
                if body.kind == 0x86:
                    self.code_names[(body.class_id, body.code)] = name
                    if len(local_structs) < 300:
                        local_structs.append(f"  0x{body.class_id:02x}/0x{body.code:02x}: {name}")
                elif body.kind in (0x8E, 0x92, 0xA2):
                    self.fields[(body.class_id, body.code, body.l1f)] = FieldDef(
                        index=body.l1f,
                        field_type=body.field_type,
                        size=body.size,
                        name=name,
                    )

        if local_classes:
            lines.append(f"## Classes ({len(local_classes)})")
            lines.extend(local_classes)
            lines.append("")
        if local_structs:
            lines.append(f"## Struct Definitions (showing {len(local_structs)})")
            lines.extend(local_structs)
        if not local_classes and not local_structs:
            lines.append("(No def96/def44 dictionary records found; showing raw hex head)")
            lines.append(bb_bytes[:512].hex(" "))
        return "\n".join(lines)


@dataclass
class DecodedBbArtifacts:
    """Structured payloads decoded across all numbered BB files."""

    ilo_events: list[dict[str, Any]] = field(default_factory=list)
    raw_iml_events: list[dict[str, Any]] = field(default_factory=list)
    smbios_records: list[dict[str, Any]] = field(default_factory=list)
    ipmi_frus: list[dict[str, Any]] = field(default_factory=list)
    redfish_docs: list[dict[str, Any]] = field(default_factory=list)
    text_records: list[dict[str, Any]] = field(default_factory=list)
    ilo_versions: list[dict[str, Any]] = field(default_factory=list)
    health_panels: list[dict[str, Any]] = field(default_factory=list)
    health_leds: list[dict[str, Any]] = field(default_factory=list)
    total_records: int = 0
    decoded_records: int = 0
    unknown_records: int = 0
    class_counts: dict[str, int] = field(default_factory=dict)


def _decode_bytes_text(raw: bytes | str) -> str:
    if isinstance(raw, str):
        return raw.split("\x00", 1)[0].strip()
    return bytes(raw).split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()


def _parse_smbios(payload: Ahsbb.SmbiosStructure) -> dict[str, Any]:
    strings = [str(s) for s in payload.strings if s != ""]
    return {
        "structure_type": payload.structure_type,
        "handle": payload.handle,
        "formatted": bytes(payload.formatted),
        "strings": strings,
    }


def _parse_ipmi_fru(payload: Ahsbb.IpmiFru) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if getattr(payload, "board", None) and getattr(payload.board, "fields", None):
        vals = [
            f.data.strip()
            for f in payload.board.fields
            if getattr(f, "type_len", 0xC1) != 0xC1 and getattr(f, "data", None) is not None
        ]
        keys = ["board_manufacturer", "board_product", "board_serial", "board_part", "board_fru_id"]
        for key, val in zip(keys, vals):
            if val:
                out[key] = val
    if getattr(payload, "product", None) and getattr(payload.product, "fields", None):
        vals = [
            f.data.strip()
            for f in payload.product.fields
            if getattr(f, "type_len", 0xC1) != 0xC1 and getattr(f, "data", None) is not None
        ]
        keys = ["manufacturer", "product_name", "part_number", "version", "serial_number", "asset_tag"]
        for key, val in zip(keys, vals):
            if val:
                out[key] = val
    return out


def _fmt_ts(ts: int | None) -> str:
    if not ts:
        return "-"
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return str(ts)


def _ascii_snippet(raw: bytes, limit: int = 48) -> str:
    chunk = raw[:limit]
    return "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)


def decode_bb_stream(
    bb_bytes: bytes,
    source_name: str,
    dictionary: BbDictionary,
    acc: DecodedBbArtifacts,
    warnings: list[ParserWarning],
    file_no: int = 0,
    range_end: str | None = None,
) -> str:
    """Iteratively decode records from one decompressed `.bb` stream and return a preview."""
    if not bb_bytes:
        return "(empty decompressed .bb stream)"

    local_counts: Counter[tuple[int, int]] = Counter()
    local_total = 0
    readable_samples: list[str] = []
    raw_samples: list[str] = []
    max_readable = 60
    max_raw = 20

    stream = KaitaiStream(io.BytesIO(bb_bytes))
    root_stub = Ahsbb(KaitaiStream(io.BytesIO(b"")))

    while not stream.is_eof():
        offset = stream.pos()
        try:
            rec = Ahsbb.Record(stream, root_stub, root_stub)
        except (KaitaiStructError, EOFError, Exception) as exc:
            warnings.append(
                ParserWarning(
                    stage="bb_decode",
                    artifact=source_name,
                    message="Stopped decoding BB stream on unexpected record boundary",
                    detail=f"offset={offset}: {exc}",
                )
            )
            break

        acc.total_records += 1
        local_total += 1
        body = rec.body
        if not isinstance(body, Ahsbb.DataRecord):
            acc.decoded_records += 1
            continue

        class_id = body.class_id
        code = body.code
        pkey = (class_id << 8) | code
        local_counts[(class_id, code)] += 1
        class_label = dictionary.class_names.get(class_id) or (
            body.class_.name if hasattr(body.class_, "name") else f"class_0x{class_id:02x}"
        )
        acc.class_counts[class_label] = acc.class_counts.get(class_label, 0) + 1

        payload = body.payload
        ts = body.timestamp if (body.kind & 0x20) != 0 else None
        xflags = body.xflags if (body.kind & 0x02) != 0 else 0

        if isinstance(payload, (Ahsbb.IloEvent, Ahsbb.Ilo4Event)):
            acc.decoded_records += 1
            sev_name = (
                payload.severity.name
                if hasattr(payload.severity, "name")
                else str(payload.severity)
            )
            msg = payload.message.split("\x00", 1)[0].strip()
            acc.ilo_events.append(
                {
                    "artifact": source_name,
                    "payload_key": pkey,
                    "record_ts": ts,
                    "version": payload.version,
                    "severity": sev_name,
                    "event_class_id": payload.event_class,
                    "event_code": code,
                    "event_id": payload.event_id,
                    "category_mask": getattr(payload, "category_mask", 0),
                    "date_text": payload.date_text.strip(),
                    "message": msg,
                }
            )
            if len(readable_samples) < max_readable:
                readable_samples.append(
                    f"[0x{pkey:04x} EVENT {sev_name.upper()}] {payload.date_text.strip() or _fmt_ts(ts)} | {msg[:180]}"
                )
        elif isinstance(payload, Ahsbb.RawImlEvent):
            acc.decoded_records += 1
            sev_name = (
                payload.severity.name
                if hasattr(payload.severity, "name")
                else str(payload.severity)
            )
            acc.raw_iml_events.append(
                {
                    "artifact": source_name,
                    "event_id": payload.event_id,
                    "severity": sev_name,
                    "event_class_id": payload.event_class,
                    "event_code": payload.event_code,
                    "first_time": payload.first_time,
                    "last_time": payload.last_time,
                    "repeat_count": payload.repeat_count,
                }
            )
            if len(readable_samples) < max_readable:
                readable_samples.append(
                    f"[0x{pkey:04x} RAW_IML {sev_name.upper()}] id={payload.event_id} count={payload.repeat_count} last={_fmt_ts(payload.last_time)}"
                )
        elif isinstance(payload, Ahsbb.SmbiosStructure):
            acc.decoded_records += 1
            parsed = _parse_smbios(payload)
            parsed["artifact"] = source_name
            acc.smbios_records.append(parsed)
            if len(readable_samples) < max_readable:
                preview_strs = " | ".join(parsed["strings"][:4])
                readable_samples.append(
                    f"[SMBIOS Type {parsed['structure_type']}] {preview_strs[:160]}"
                )
        elif isinstance(payload, Ahsbb.IpmiFru):
            acc.decoded_records += 1
            try:
                fru = _parse_ipmi_fru(payload)
                fru["artifact"] = source_name
                fru["instance"] = body.instance if (body.kind & 0x40) != 0 else None
                acc.ipmi_frus.append(fru)
                if len(readable_samples) < max_readable:
                    readable_samples.append(f"[IPMI_FRU bay={fru['instance']}] {fru}")
            except Exception as exc:
                warnings.append(
                    ParserWarning(
                        stage="bb_decode",
                        artifact=source_name,
                        message="Failed to parse IPMI FRU record",
                        detail=str(exc),
                    )
                )
        elif isinstance(payload, Ahsbb.RedfishJson):
            acc.decoded_records += 1
            raw_bytes = bytes(payload.text)
            if (xflags & 0x0200) != 0 or raw_bytes[:2] in (b"\x78\x9c", b"\x78\x01", b"\x78\xda"):
                try:
                    raw_bytes = zlib.decompress(raw_bytes)
                except Exception:
                    pass
            text = raw_bytes.split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()
            if text.startswith("{") or text.startswith("["):
                try:
                    doc = json.loads(text)
                    acc.redfish_docs.append(doc)
                    if len(readable_samples) < max_readable:
                        odata = doc.get("@odata.type") or doc.get("@odata.id") or "JSON"
                        readable_samples.append(f"[REDFISH {odata}] {text[:200]}")
                except json.JSONDecodeError:
                    acc.text_records.append(
                        {"artifact": source_name, "key": hex(pkey), "text": text[:2000]}
                    )
        elif isinstance(payload, (Ahsbb.RestText, Ahsbb.RdeText, Ahsbb.TextPayload)):
            acc.decoded_records += 1
            text = _decode_bytes_text(payload.text)
            if text:
                acc.text_records.append(
                    {"artifact": source_name, "key": hex(pkey), "text": text[:2000]}
                )
                if len(readable_samples) < max_readable:
                    readable_samples.append(f"[0x{pkey:04x} TEXT] {_fmt_ts(ts)} | {text[:180]}")
        elif isinstance(payload, Ahsbb.DictPlatdefHealthPanel):
            acc.decoded_records += 1
            acc.health_panels.append(
                {
                    "artifact": source_name,
                    "file_no": file_no,
                    "range_end": range_end or "",
                    "ts": ts or 0,
                    "fan": payload.fan_status,
                    "psu": payload.psu_status,
                    "storage": payload.storage_status,
                    "network": payload.network_status,
                    "cpu": payload.cpu_status,
                    "memory": payload.memory_status,
                }
            )
        elif isinstance(payload, Ahsbb.RawPayload):
            raw_data = bytes(payload.data)
            if class_id == 0x01 and code == 0x06 and raw_data:
                ver_text = _decode_bytes_text(raw_data)
                if ver_text:
                    acc.ilo_versions.append(
                        {
                            "artifact": source_name,
                            "file_no": file_no,
                            "range_end": range_end or "",
                            "ts": ts or 0,
                            "version_text": ver_text,
                        }
                    )
                    acc.decoded_records += 1
                    if len(readable_samples) < max_readable:
                        readable_samples.append(f"[0x0106 iLO_VERSION] {_fmt_ts(ts)} | {ver_text}")
                    continue
            if class_id == 0x0C and code == 0x32 and raw_data:
                acc.health_leds.append(
                    {
                        "artifact": source_name,
                        "file_no": file_no,
                        "range_end": range_end or "",
                        "ts": ts or 0,
                        "led_code": raw_data[0],
                    }
                )
                acc.decoded_records += 1
                continue
            if (xflags & 0x0200) != 0 and len(raw_data) > 2:
                try:
                    decompressed = zlib.decompress(raw_data)
                    text = decompressed.split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()
                    if text.startswith("{"):
                        doc = json.loads(text)
                        acc.redfish_docs.append(doc)
                        acc.decoded_records += 1
                        if len(readable_samples) < max_readable:
                            readable_samples.append(f"[REDFISH_ZLIB] {text[:200]}")
                        continue
                except Exception:
                    pass
            acc.unknown_records += 1
            if len(raw_samples) < max_raw:
                sname = dictionary.code_names.get((class_id, code), "")
                label = f"{class_label}/{sname}" if sname else class_label
                raw_samples.append(
                    f"[0x{pkey:04x} {label}] ts={_fmt_ts(ts)} len={len(raw_data)} hex={raw_data[:24].hex()} | {_ascii_snippet(raw_data, 36)}"
                )
        else:
            acc.decoded_records += 1
            if len(raw_samples) < max_raw:
                sname = dictionary.code_names.get((class_id, code), type(payload).__name__)
                raw_samples.append(
                    f"[0x{pkey:04x} {class_label}/{sname}] ts={_fmt_ts(ts)} len={body.len_payload}"
                )

    lines = [
        f"# Decompressed Black-Box Stream: {source_name}",
        f"# Unpacked size: {len(bb_bytes):,} bytes | Total BB records: {local_total:,}",
        "",
        "## Record Breakdown by Class / Code (top 30)",
    ]
    for (cid, code), cnt in local_counts.most_common(30):
        cname = dictionary.class_names.get(cid) or f"class_0x{cid:02x}"
        sname = dictionary.code_names.get((cid, code), f"0x{code:02x}")
        lines.append(f"  0x{cid:02x}/0x{code:02x} ({cname} -> {sname}): {cnt:,}")

    if readable_samples:
        lines.extend(["", f"## Decoded Sample Records (first {len(readable_samples)})"])
        lines.extend(readable_samples)
    if raw_samples:
        lines.extend(["", f"## Struct / Binary Sample Records (first {len(raw_samples)})"])
        lines.extend(raw_samples)

    return "\n".join(lines)
