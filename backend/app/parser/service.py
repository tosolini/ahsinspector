"""Main orchestrator for parsing `.ahs` files into normalized `AhsAnalysisResult`."""

from __future__ import annotations

import json
from pathlib import Path

from app.models.ahs import (
    AhsAnalysisResult,
    AhsArtifact,
    AhsInventory,
    AhsMetadata,
    ParserWarning,
)
from app.parser.bb_decoder import BbDictionary, DecodedBbArtifacts, decode_bb_stream
from app.parser.container import ExtractedEntry, extract_container
from app.parser.extractors import (
    apply_ilo_status_and_firmware,
    apply_ipmi_fru_inventory,
    apply_redfish_inventory,
    apply_smbios_inventory,
    build_artifact_record,
    build_events_and_summary,
    extract_bcert_xml,
    extract_clist_names,
    extract_counters,
    extract_cust_info,
    extract_file_pkg_text,
    infer_ilo_generation,
)


def parse_ahs_file(path: Path) -> AhsAnalysisResult:
    """Parse an HPE `.ahs` file end-to-end without network calls or disk persistence."""
    entries, warnings = extract_container(path)

    metadata = AhsMetadata(
        filename=path.name,
        file_size_bytes=path.stat().st_size,
        container_versions=sorted({f"0x{e.version:08x}" for e in entries}),
    )
    inventory = AhsInventory()
    artifacts: list[AhsArtifact] = []

    dates_start = [e.range_start for e in entries if e.range_start]
    dates_end = [e.range_end for e in entries if e.range_end]
    if dates_start:
        metadata.log_start = min(dates_start)
    if dates_end:
        metadata.log_end = max(dates_end)

    # First pass: load dictionaries (`ilo_boot_support*`, `sys_boot_support*`) and metadata files
    dictionary = BbDictionary()
    bb_entries: list[tuple[int, ExtractedEntry]] = []
    ahs_counters: list[dict[str, object]] = []

    for entry in entries:
        lname = entry.name.lower()
        preview_text: str | None = None

        if entry.role in ("ilo_dictionary", "sys_dictionary") or "boot_support" in lname:
            preview_text = dictionary.ingest(entry.decompressed_bytes, entry.name, warnings)
        elif lname == "cust_info.dat":
            cust = extract_cust_info(entry.decompressed_bytes)
            metadata.customer_info = cust
            preview_text = (
                "\n".join(f"{k}: {v}" for k, v in cust.items())
                if cust
                else "(empty CUST_INFO.DAT)"
            )
        elif lname in ("bcert.pkg", "bcert.pkg.xml"):
            preview_text = extract_bcert_xml(
                entry.decompressed_bytes, metadata, inventory, warnings
            )
        elif lname in ("file.pkg", "file.pkg.txt"):
            preview_text = extract_file_pkg_text(
                entry.decompressed_bytes, metadata, inventory
            )
        elif lname == "clist.pkg":
            clist_names = extract_clist_names(entry.decompressed_bytes)
            preview_text = "\n".join(clist_names) if clist_names else None
        elif lname == "counters.pkg":
            counters = extract_counters(entry.decompressed_bytes)
            ahs_counters = counters
            preview_text = json.dumps(counters, indent=2) if counters else None
        elif lname.endswith(".bb") or lname.endswith(".zbb"):
            bb_entries.append((len(artifacts), entry))
        else:
            # Try UTF-8 text preview if printable
            sample = entry.decompressed_bytes[:4096]
            if sample and all(b in (9, 10, 13) or 32 <= b <= 126 for b in sample[:256]):
                preview_text = entry.decompressed_bytes.decode("utf-8", errors="replace")

        artifacts.append(build_artifact_record(entry, preview_text))

    # Second pass: decode numbered black-box streams and attach decompressed previews
    decoded = DecodedBbArtifacts()
    for art_idx, entry in bb_entries:
        bb_preview = decode_bb_stream(
            entry.decompressed_bytes,
            entry.name,
            dictionary,
            decoded,
            warnings,
            file_no=entry.file_no,
            range_end=entry.range_end,
        )
        artifacts[art_idx] = build_artifact_record(entry, bb_preview)

    # Fold decoded BB hardware/firmware/metadata
    apply_smbios_inventory(decoded.smbios_records, metadata, inventory)
    apply_ipmi_fru_inventory(decoded.ipmi_frus, inventory)
    apply_redfish_inventory(decoded.redfish_docs, metadata, inventory)

    events, summary = build_events_and_summary(decoded)

    metadata.ilo_generation = infer_ilo_generation(metadata, entries, inventory)
    apply_ilo_status_and_firmware(decoded, metadata, inventory, events, ahs_counters=ahs_counters)

    if not metadata.ilo_firmware_version:
        import re
        for ev in events:
            m = re.search(r"\biLO\s*[4567]\s+v?(\d+\.\d+(?:\.\d+)?)\b", ev.message, re.IGNORECASE)
            if m:
                metadata.ilo_firmware_version = m.group(1)
                break

    # Record a diagnostic summary warning only if BB records had undecoded items (informational stats)
    if decoded.total_records > 0 and decoded.unknown_records > 0:
        warnings.append(
            ParserWarning(
                stage="bb_decode_stats",
                message=(
                    f"Decoded {decoded.decoded_records}/{decoded.total_records} BB records "
                    f"({decoded.unknown_records} opaque/unmapped structs preserved as raw)"
                ),
            )
        )

    return AhsAnalysisResult(
        metadata=metadata,
        summary=summary,
        events=events,
        inventory=inventory,
        artifacts=artifacts,
        parser_warnings=warnings,
    )
