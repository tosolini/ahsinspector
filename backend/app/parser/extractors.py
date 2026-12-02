"""Extractors and normalizers for AHS metadata, inventory, events, and artifacts."""

from __future__ import annotations

import hashlib
import re
import struct
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any

from app.models.ahs import (
    AhsArtifact,
    AhsEvent,
    AhsInventory,
    AhsMetadata,
    AhsSummary,
    FaultGroup,
    FirmwareEntry,
    HardwareInventory,
    ParserWarning,
)
from app.parser.bb_decoder import DecodedBbArtifacts
from app.parser.container import ExtractedEntry

MAX_PREVIEW_CHARS = 65536


def _clean_str(val: str | None) -> str | None:
    if not val:
        return None
    cleaned = val.strip().strip("\x00").strip()
    return cleaned or None


def _smbios_str(strings: list[str], formatted: bytes, fmt_offset: int) -> str | None:
    if fmt_offset < 0 or fmt_offset >= len(formatted):
        return None
    idx = formatted[fmt_offset]
    if idx == 0 or idx > len(strings):
        return None
    return _clean_str(strings[idx - 1])


def extract_cust_info(raw_bytes: bytes) -> dict[str, str]:
    """Parse CUST_INFO.DAT fixed 823-byte structure."""
    fields = [
        ("hp_support_case_number", 15),
        ("contact_name", 256),
        ("phone_number", 40),
        ("email", 256),
        ("company_name", 256),
    ]
    out: dict[str, str] = {}
    pos = 0
    for key, length in fields:
        chunk = raw_bytes[pos : pos + length]
        pos += length
        if not chunk:
            break
        val = chunk.split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()
        if val:
            out[key] = val
    return out


def extract_clist_names(raw_bytes: bytes) -> list[str]:
    """Parse clist.pkg 52-byte records for internal file index."""
    names: list[str] = []
    stride = 52
    for offset in range(0, len(raw_bytes) - stride + 1, stride):
        rec = raw_bytes[offset : offset + stride]
        if rec[:4] == b"\x01\x34\x00\x00":
            name = rec[20:52].split(b"\x00", 1)[0].decode("ascii", errors="replace").strip()
            if name:
                names.append(name)
    return names


def extract_counters(raw_bytes: bytes) -> list[dict[str, Any]]:
    """Parse counters.pkg counter records."""
    if len(raw_bytes) < 32 or raw_bytes[:4] != b"\x05\x00\x00\x00":
        return []
    items: list[dict[str, Any]] = []
    pos = 32
    stride = 84
    while pos + stride <= len(raw_bytes):
        rec = raw_bytes[pos : pos + stride]
        pos += stride
        cid, unknown = struct.unpack_from("<HH", rec, 0)
        value = struct.unpack_from("<I", rec, 12)[0]
        name = rec[20:84].split(b"\x00", 1)[0].decode("ascii", errors="replace").strip()
        if name:
            items.append({"id": cid, "unknown": unknown, "value": value, "name": name})
    return items


def extract_bcert_xml(
    xml_bytes: bytes,
    metadata: AhsMetadata,
    inventory: AhsInventory,
    warnings: list[ParserWarning],
) -> str | None:
    """Parse decompressed bcert.pkg factory Birth Certificate XML (preview only)."""
    text = xml_bytes.split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()
    if not text:
        return None

    try:
        ET.fromstring(text)
    except ET.ParseError:
        try:
            ET.fromstring(f"<root>{text}</root>")
        except ET.ParseError as exc:
            warnings.append(
                ParserWarning(
                    stage="bcert_xml",
                    artifact="bcert.pkg",
                    message="Could not parse bcert.pkg as XML; keeping raw preview",
                    detail=str(exc),
                )
            )
    return text


def extract_file_pkg_text(
    raw_bytes: bytes, metadata: AhsMetadata, inventory: AhsInventory
) -> str:
    """Extract readable text from file.pkg and harvest obvious metadata lines if present."""
    text = raw_bytes.split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, _, val = line.partition(":")
        k = key.strip().lower()
        v = val.strip()
        if not v:
            continue
        if k in ("server name", "hostname") and not metadata.hostname:
            metadata.hostname = v
        elif k in ("product name", "server model", "model") and not metadata.server_model:
            metadata.server_model = v
        elif k in ("serial number", "system serial number") and not metadata.serial_number:
            metadata.serial_number = v
        elif k in ("ilo firmware", "ilo version") and not metadata.ilo_firmware_version:
            metadata.ilo_firmware_version = v
    return text


def apply_smbios_inventory(
    smbios_records: list[dict[str, Any]],
    metadata: AhsMetadata,
    inventory: AhsInventory,
) -> None:
    """Populate hardware & firmware inventory from SMBIOS structures."""
    seen_cpus: set[tuple[str | None, str | None]] = set()
    seen_dimms: set[tuple[str | None, str | None]] = set()
    seen_fw: set[tuple[str, str]] = set()
    seen_slots: set[str] = set()

    for rec in smbios_records:
        stype = rec["structure_type"]
        fmt = rec["formatted"]
        strings = rec["strings"]

        if stype == 0:
            vendor = _smbios_str(strings, fmt, 0)
            version = _smbios_str(strings, fmt, 1)
            rom_date = _smbios_str(strings, fmt, 4)
            if version:
                fw_ver = f"{version} ({rom_date})" if rom_date else version
                if not metadata.bios_version:
                    metadata.bios_version = fw_ver
                key = ("System BIOS", fw_ver)
                if key not in seen_fw:
                    seen_fw.add(key)
                    inventory.firmware.append(
                        FirmwareEntry(
                            name="System BIOS",
                            version=fw_ver,
                            component=vendor,
                            source="SMBIOS Type 0",
                        )
                    )

        elif stype == 1:
            mfg = _smbios_str(strings, fmt, 0)
            product = _smbios_str(strings, fmt, 1)
            serial = _smbios_str(strings, fmt, 3)
            sku = _smbios_str(strings, fmt, 21)
            if mfg and not metadata.manufacturer:
                metadata.manufacturer = mfg
            if product and not metadata.server_model:
                metadata.server_model = product
            if serial and not metadata.serial_number:
                metadata.serial_number = serial
            if sku and not metadata.product_id:
                metadata.product_id = sku
            if product or mfg:
                inventory.hardware.system.update(
                    {k: v for k, v in {"manufacturer": mfg, "model": product, "sku": sku}.items() if v}
                )

        elif stype == 4:
            # Byte 0x18 relative to structure start (= fmt[20]) is Status; bit 6 (0x40) = Socket Populated
            if len(fmt) > 20 and (fmt[20] & 0x40) == 0:
                continue
            socket = _smbios_str(strings, fmt, 0)
            mfg = _smbios_str(strings, fmt, 3)
            version = _smbios_str(strings, fmt, 12)
            max_speed = struct.unpack_from("<H", fmt, 18)[0] if len(fmt) >= 20 else None
            part = _smbios_str(strings, fmt, 30)
            core_count = fmt[31] if len(fmt) > 31 else None
            if not version and not socket:
                continue
            dedup = (socket, version)
            if dedup in seen_cpus:
                continue
            seen_cpus.add(dedup)
            inventory.hardware.cpus.append(
                {
                    "socket": socket,
                    "manufacturer": mfg,
                    "model": version,
                    "max_speed_mhz": max_speed or None,
                    "cores": core_count or None,
                    "part_number": part,
                }
            )

        elif stype == 9:
            designation = _smbios_str(strings, fmt, 0)
            usage = fmt[3] if len(fmt) > 3 else None
            if designation and designation not in seen_slots:
                seen_slots.add(designation)
                usage_map = {3: "Available", 4: "In Use"}
                inventory.hardware.slots.append(
                    {"designation": designation, "status": usage_map.get(usage, f"Code {usage}")}
                )

        elif stype == 17:
            size_raw = struct.unpack_from("<H", fmt, 8)[0] if len(fmt) >= 10 else 0
            if size_raw == 0:
                continue
            if size_raw == 0x7FFF and len(fmt) >= 28:
                ext_mb = struct.unpack_from("<I", fmt, 24)[0] & 0x7FFFFFFF
                size_mb = ext_mb
            elif size_raw & 0x8000:
                size_mb = max(1, (size_raw & 0x7FFF) // 1024)
            else:
                size_mb = size_raw
            locator = _smbios_str(strings, fmt, 12)
            bank = _smbios_str(strings, fmt, 13)
            speed = struct.unpack_from("<H", fmt, 17)[0] if len(fmt) >= 19 else None
            mfg = _smbios_str(strings, fmt, 19)
            part = _smbios_str(strings, fmt, 22)
            dedup = (locator, part)
            if dedup in seen_dimms:
                continue
            seen_dimms.add(dedup)
            inventory.hardware.memory.append(
                {
                    "locator": locator,
                    "bank": bank,
                    "size_mb": size_mb,
                    "speed_mts": speed or None,
                    "manufacturer": mfg,
                    "part_number": part,
                }
            )

        elif stype == 216:
            fw_name = _smbios_str(strings, fmt, 2)
            fw_ver = _smbios_str(strings, fmt, 3)
            if fw_name and fw_ver:
                key = (fw_name, fw_ver)
                if key not in seen_fw:
                    seen_fw.add(key)
                    inventory.firmware.append(
                        FirmwareEntry(name=fw_name, version=fw_ver, source="SMBIOS Type 216")
                    )


def apply_ipmi_fru_inventory(
    frus: list[dict[str, Any]], inventory: AhsInventory
) -> None:
    """Populate power supply / FRU inventory from class 6 code 3 records."""
    seen: set[tuple[Any, Any, Any]] = set()
    for fru in frus:
        name = fru.get("product_name") or fru.get("board_product")
        part = fru.get("part_number") or fru.get("board_part")
        serial = fru.get("serial_number") or fru.get("board_serial")
        bay = fru.get("instance")
        key = (bay, name, part)
        if not name and not part:
            continue
        if key in seen:
            continue
        seen.add(key)
        inventory.hardware.power_thermal.append(
            {
                "type": "Power Supply",
                "bay": bay,
                "manufacturer": fru.get("manufacturer") or fru.get("board_manufacturer"),
                "model": name,
                "part_number": part,
                "version": fru.get("version"),
                "serial_number": serial,
            }
        )


def apply_redfish_inventory(
    docs: list[dict[str, Any]],
    metadata: AhsMetadata,
    inventory: AhsInventory,
) -> None:
    """Harvest Redfish JSON snapshots embedded in BB records (common on iLO 5/6)."""
    seen_fw = {(f.name, f.version) for f in inventory.firmware}
    seen_nics: set[str] = set()
    seen_storage: set[str] = set()

    for doc in docs:
        odata_type = str(doc.get("@odata.type", ""))
        if "ComputerSystem" in odata_type:
            if doc.get("HostName") and not metadata.hostname:
                metadata.hostname = str(doc["HostName"]).strip()
            if doc.get("Model") and not metadata.server_model:
                metadata.server_model = str(doc["Model"]).strip()
            if doc.get("SerialNumber") and not metadata.serial_number:
                metadata.serial_number = str(doc["SerialNumber"]).strip()
            if doc.get("BiosVersion") and not metadata.bios_version:
                metadata.bios_version = str(doc["BiosVersion"]).strip()
        elif "Manager" in odata_type:
            fw = doc.get("FirmwareVersion")
            if fw:
                fw_str = str(fw).strip()
                if not metadata.ilo_firmware_version:
                    metadata.ilo_firmware_version = fw_str
                if ("iLO Firmware", fw_str) not in seen_fw:
                    seen_fw.add(("iLO Firmware", fw_str))
                    inventory.firmware.append(
                        FirmwareEntry(name="iLO Firmware", version=fw_str, source="Redfish Manager")
                    )
        elif "SoftwareInventory" in odata_type:
            name = _clean_str(doc.get("Name"))
            version = _clean_str(doc.get("Version"))
            if name and version and (name, version) not in seen_fw:
                seen_fw.add((name, version))
                inventory.firmware.append(
                    FirmwareEntry(name=name, version=version, source="Redfish FirmwareInventory")
                )
        elif "EthernetInterface" in odata_type or "NetworkAdapter" in odata_type:
            ident = str(doc.get("Id") or doc.get("Name") or doc.get("MACAddress") or "")
            if ident and ident not in seen_nics:
                seen_nics.add(ident)
                inventory.hardware.nics.append(
                    {
                        "id": doc.get("Id"),
                        "name": doc.get("Name"),
                        "mac_address": doc.get("MACAddress"),
                        "speed_mbps": doc.get("SpeedMbps"),
                        "status": (doc.get("Status") or {}).get("Health"),
                    }
                )
        elif "Storage" in odata_type or "Drive" in odata_type:
            ident = str(doc.get("Id") or doc.get("Name") or doc.get("Model") or "")
            if ident and ident not in seen_storage:
                seen_storage.add(ident)
                inventory.hardware.storage.append(
                    {
                        "id": doc.get("Id"),
                        "name": doc.get("Name"),
                        "model": doc.get("Model"),
                        "manufacturer": doc.get("Manufacturer"),
                        "capacity_bytes": doc.get("CapacityBytes"),
                        "media_type": doc.get("MediaType"),
                        "protocol": doc.get("Protocol"),
                        "status": (doc.get("Status") or {}).get("Health"),
                    }
                )


def infer_ilo_generation(
    metadata: AhsMetadata, entries: list[ExtractedEntry], inventory: AhsInventory
) -> str:
    """Infer HPE iLO generation from firmware strings, container version, or SMBIOS/Redfish."""
    candidates = [metadata.ilo_firmware_version or ""]
    candidates.extend(f"{f.name} {f.version}" for f in inventory.firmware if "ilo" in f.name.lower())
    text = " ".join(candidates)
    m = re.search(r"\biLO\s*([4567])\b", text, re.IGNORECASE)
    if m:
        return f"iLO {m.group(1)}"

    # Check container version + firmware version heuristics
    fw = metadata.ilo_firmware_version or ""
    if fw.startswith("2.") and any(e.version == 0x00020200 for e in entries):
        return "iLO 4"
    # iLO 4 ABJR container version observed at 0x00020200 (00 02 02 00 LE)
    versions = {e.version for e in entries}
    if 0x00020200 in versions:
        return "iLO 4"

    # Check Gen10 / Gen11 / Gen12 model string or ROM family
    model_rom = f"{metadata.server_model or ''} {metadata.bios_version or ''}"
    if "Gen8" in model_rom or "Gen9" in model_rom:
        return "iLO 4"
    if "Gen10 Plus" in model_rom or "Gen10" in model_rom:
        return "iLO 5"
    if "Gen11" in model_rom:
        return "iLO 6"
    if "Gen12" in model_rom:
        return "iLO 7"

    if 0x00020300 in versions:
        return "iLO 5 / 6"
    return "Unknown"


def _parse_ilo_date(date_text: str) -> str | None:
    if not date_text or date_text.startswith("01/01/1970"):
        return None
    for fmt in ("%m/%d/%Y %H:%M:%S", "%Y-%m-%d %H:%M:%S", "%m/%d/%Y %H:%M"):
        try:
            dt = datetime.strptime(date_text.strip(), fmt).replace(tzinfo=timezone.utc)
            return dt.isoformat().replace("+00:00", "Z")
        except ValueError:
            continue
    return None


def _classify_event_class(class_id: int, category_mask: int, message: str) -> str:
    msg_l = message.lower()
    if any(k in msg_l for k in ("dimm", "memory", "ecc", "dram")):
        return "Memory"
    if any(k in msg_l for k in ("drive", "disk", "nvme", "smart array", "sas", "sata", "storage", "raid")):
        return "Storage"
    if any(k in msg_l for k in ("power supply", "psu", "voltage", "power loss", "watt", "vr ")):
        return "Power"
    if any(k in msg_l for k in ("fan", "thermal", "temperature", "overheat", "ambient")):
        return "Thermal"
    if any(k in msg_l for k in ("nic", "network", "ethernet", "link down", "link up", "ip address")):
        return "Network"
    if any(k in msg_l for k in ("login", "password", "ssh", "certificate", "security", "auth")):
        return "Security"
    if any(k in msg_l for k in ("post", "uefi", "bios", "boot", "pcie", "processor", "cpu")):
        return "POST"
    if any(k in msg_l for k in ("ilo", "firmware", "flash", "reset")):
        return "iLO"
    if category_mask & 0x08 or class_id == 33:
        return "Maintenance"
    if category_mask & 0x20:
        return "Power"
    if category_mask & 0x02:
        return "Hardware"
    if category_mask & 0x01:
        return "Configuration"
    if category_mask & 0x10:
        return "Administration"
    return "System"


def build_events_and_summary(
    decoded: DecodedBbArtifacts,
) -> tuple[list[AhsEvent], AhsSummary]:
    """Normalize IML/IEL/Raw-IML events, deduplicate mirror copies, and compute summary KPIs."""
    # Map repeat_count/timestamps from raw_iml_event by event_id when available
    raw_iml_by_id: dict[int, dict[str, Any]] = {}
    for raw in decoded.raw_iml_events:
        eid = raw.get("event_id")
        if eid is not None:
            raw_iml_by_id[eid] = raw

    events: list[AhsEvent] = []
    seen_dedup: set[tuple[str, int, str, str]] = set()

    sev_map = {
        "critical": "Critical",
        "caution": "Caution",
        "repaired": "Repaired",
        "informational": "Informational",
    }

    for idx, ev in enumerate(decoded.ilo_events):
        pkey = ev["payload_key"]
        if pkey in (0x0D08, 0x0D0B, 0x0D1A):
            source = "IML"
            log_type = "IML"
        elif pkey in (0x0D09, 0x0D0C, 0x0D1B):
            source = "IEL"
            log_type = "IEL"
        else:
            source = "IEL"
            log_type = "Security"

        event_id = int(ev.get("event_id", idx))
        date_text = str(ev.get("date_text", ""))
        message = str(ev.get("message", "")) or f"Event class {ev.get('event_class_id')} code {ev.get('event_code')}"
        dedup_key = (source, event_id, date_text, message)
        if dedup_key in seen_dedup:
            continue
        seen_dedup.add(dedup_key)

        raw_sev = str(ev.get("severity", "informational")).lower()
        severity = sev_map.get(raw_sev, "Informational")
        repaired = severity == "Repaired" or "[repaired]" in message.lower()
        if repaired and severity in ("Critical", "Caution"):
            severity = "Repaired"

        ts_iso = _parse_ilo_date(date_text)
        if ts_iso is None and ev.get("record_ts"):
            try:
                ts_iso = (
                    datetime.fromtimestamp(int(ev["record_ts"]), tz=timezone.utc)
                    .isoformat()
                    .replace("+00:00", "Z")
                )
            except Exception:
                pass

        repeat_count = 1
        if source == "IML" and event_id in raw_iml_by_id:
            repeat_count = max(1, int(raw_iml_by_id[event_id].get("repeat_count") or 1))

        event_class = _classify_event_class(
            int(ev.get("event_class_id", 0)),
            int(ev.get("category_mask", 0)),
            message,
        )
        if log_type == "Security" and event_class == "System":
            event_class = "Security"

        events.append(
            AhsEvent(
                id=f"{source.lower()}-{event_id}-{idx}",
                source=source,
                timestamp=ts_iso,
                timestamp_raw=date_text or None,
                severity=severity,  # type: ignore[arg-type]
                event_class=event_class,
                message=message,
                repaired=repaired,
                repeat_count=repeat_count,
                raw_ref={
                    "log_type": log_type,
                    "artifact": ev.get("artifact"),
                    "event_id": event_id,
                    "event_class_id": ev.get("event_class_id"),
                    "event_code": ev.get("event_code"),
                    "category_mask": ev.get("category_mask"),
                },
            )
        )

    # Sort newest first when timestamp exists
    events.sort(key=lambda e: e.timestamp or "", reverse=True)

    # Mutually exclusive KPI summary + top_faults grouping
    summary = AhsSummary(total_events=len(events))
    fault_groups: dict[str, FaultGroup] = {}

    for ev in events:
        if ev.repaired or ev.severity == "Repaired":
            summary.repaired += 1
        elif ev.severity == "Critical":
            summary.critical += 1
        elif ev.severity == "Caution":
            summary.caution += 1
        else:
            summary.informational += 1

        if ev.severity in ("Critical", "Caution") and not ev.repaired:
            norm_msg = re.sub(r"\s+", " ", ev.message.strip())
            fp_src = f"{ev.source}|{ev.severity}|{ev.event_class}|{norm_msg}"
            fp = hashlib.sha1(fp_src.encode("utf-8")).hexdigest()[:12]
            grp = fault_groups.get(fp)
            if grp is None:
                fault_groups[fp] = FaultGroup(
                    fingerprint=fp,
                    source=ev.source,
                    severity=ev.severity,
                    event_class=ev.event_class,
                    message=norm_msg,
                    count=ev.repeat_count,
                    first_seen=ev.timestamp,
                    last_seen=ev.timestamp,
                    sample_event_id=ev.id,
                )
            else:
                grp.count += ev.repeat_count
                if ev.timestamp:
                    if not grp.first_seen or ev.timestamp < grp.first_seen:
                        grp.first_seen = ev.timestamp
                    if not grp.last_seen or ev.timestamp > grp.last_seen:
                        grp.last_seen = ev.timestamp

    # Prioritize Critical over Caution, then higher count, then most recent
    top_faults = sorted(
        fault_groups.values(),
        key=lambda g: (0 if g.severity == "Critical" else 1, -g.count, g.last_seen or ""),
    )
    summary.top_faults = top_faults[:25]
    return events, summary


_PANEL_STATUS_MAP = {
    0: "Unknown",
    1: "OK",
    2: "Degraded",
    3: "Critical",
}

_LED_STATUS_MAP = {
    0: "OK",
    1: "Degraded",
    2: "Critical",
}


def apply_ilo_status_and_firmware(
    decoded: DecodedBbArtifacts,
    metadata: AhsMetadata,
    inventory: AhsInventory,
    events: list[AhsEvent],
    ahs_counters: list[dict[str, Any]] | None = None,
) -> None:
    """Populate iLO firmware version, firmware history, and health status from BB records."""
    # 1. Resolve active iLO firmware from 0x01/0x06 (prioritize daily numbered .zbb files)
    if decoded.ilo_versions:
        def _ver_sort_key(item: dict[str, Any]) -> tuple[int, int, str, int]:
            art = str(item.get("artifact", ""))
            is_numbered = 1 if re.match(r"^\d+-", art) else 0
            return (
                is_numbered,
                int(item.get("file_no") or 0),
                str(item.get("range_end") or ""),
                int(item.get("ts") or 0),
            )

        ordered = sorted(decoded.ilo_versions, key=_ver_sort_key)
        latest = ordered[-1]
        active_ver = str(latest["version_text"]).strip()
        metadata.ilo_firmware_version = active_ver

        distinct_versions: list[str] = []
        for item in ordered:
            vt = str(item["version_text"]).strip()
            if vt and vt not in distinct_versions:
                distinct_versions.append(vt)

        # Ensure iLO Firmware appears in inventory.firmware table
        if not any(fw.name.lower() == "ilo firmware" for fw in inventory.firmware):
            inventory.firmware.insert(
                0,
                FirmwareEntry(
                    name=f"{metadata.ilo_generation} Firmware"
                    if metadata.ilo_generation != "Unknown"
                    else "iLO Firmware",
                    version=active_ver,
                    component="Integrated Lights-Out (BMC)",
                    source="AHS Data 0x01/0x06",
                ),
            )
    else:
        distinct_versions = []

    # 2. Extract latest PlatDef Health Panel (0x0c/0x3c) and Health LED (0x0c/0x32)
    health_panel: dict[str, str] = {}
    if decoded.health_panels:
        latest_panel = max(
            decoded.health_panels,
            key=lambda p: (int(p.get("file_no") or 0), str(p.get("range_end") or ""), int(p.get("ts") or 0)),
        )
        for sub in ("fan", "psu", "storage", "network", "cpu", "memory"):
            code = int(latest_panel.get(sub, 0))
            health_panel[sub] = _PANEL_STATUS_MAP.get(code, f"Code {code}")

    health_led: str | None = None
    if decoded.health_leds:
        latest_led = max(
            decoded.health_leds,
            key=lambda l: (int(l.get("file_no") or 0), str(l.get("range_end") or ""), int(l.get("ts") or 0)),
        )
        lcode = int(latest_led.get("led_code", 0))
        health_led = _LED_STATUS_MAP.get(lcode, f"Code {lcode}")

    # 3. Evaluate iLO / subsystem active faults from IEL & iLO events
    iel_total = sum(1 for e in events if e.source == "IEL")
    ilo_crit = sum(
        1 for e in events if e.severity == "Critical" and not e.repaired and (e.source == "IEL" or e.event_class == "iLO")
    )
    ilo_caut = sum(
        1 for e in events if e.severity == "Caution" and not e.repaired and (e.source == "IEL" or e.event_class == "iLO")
    )

    if ilo_crit > 0 or health_led == "Critical" or any(v == "Critical" for v in health_panel.values()):
        overall_health = "Critical"
    elif ilo_caut > 0 or health_led == "Degraded" or any(v == "Degraded" for v in health_panel.values()):
        overall_health = "Caution"
    else:
        overall_health = "OK"

    ilo_status: dict[str, Any] = {
        "generation": metadata.ilo_generation,
        "firmware_version": metadata.ilo_firmware_version,
        "firmware_history": distinct_versions,
        "health_status": overall_health,
        "health_led": health_led,
        "health_panel": health_panel,
        "iel_events_count": iel_total,
        "ilo_active_critical": ilo_crit,
        "ilo_active_caution": ilo_caut,
    }
    if ahs_counters:
        ilo_status["ahs_counters"] = ahs_counters
    inventory.ilo_status = ilo_status


def build_artifact_record(
    entry: ExtractedEntry, preview_text: str | None = None
) -> AhsArtifact:
    """Create bounded artifact metadata and preview for safe API responses."""
    lower = entry.name.lower()
    if lower.endswith(".xml") or lower == "bcert.pkg":
        ctype = "application/xml"
    elif lower.endswith(".txt") or lower in ("file.pkg", "cust_info.dat"):
        ctype = "text/plain"
    elif lower.endswith(".bb") or lower.endswith(".zbb"):
        ctype = "application/x-hpe-bb"
    else:
        ctype = "application/octet-stream"

    preview: str | None = None
    truncated = False
    if preview_text is not None:
        if len(preview_text) > MAX_PREVIEW_CHARS:
            preview = preview_text[:MAX_PREVIEW_CHARS]
            truncated = True
        else:
            preview = preview_text

    return AhsArtifact(
        name=entry.name,
        entry_type=entry.entry_type,
        role=entry.role,
        file_no=entry.file_no,
        compressed=entry.compressed,
        size_bytes=len(entry.raw_bytes),
        decompressed_size_bytes=len(entry.decompressed_bytes) if entry.compressed else None,
        content_type=ctype,
        preview=preview,
        truncated=truncated,
    )
