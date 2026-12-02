"""CLI entrypoint for Phase 1 AHS parsing and JSON output."""

from __future__ import annotations

import argparse
from pathlib import Path

from app.i18n import t
from app.parser.service import parse_ahs_file


def main() -> int:
    parser = argparse.ArgumentParser(description="AHS Inspector CLI Parser")
    parser.add_argument("ahs_file", type=Path, help="Path to .ahs file")
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Optional output path for normalized JSON",
    )
    parser.add_argument(
        "--lang",
        choices=["en", "it"],
        default=None,
        help="Output summary language (en or it)",
    )
    args = parser.parse_args()

    result = parse_ahs_file(args.ahs_file)
    lang = args.lang

    print(f"=== {t('cli_title', lang)} ===")
    print(f"{t('file', lang)}: {result.metadata.filename} ({result.metadata.file_size_bytes} bytes)")
    print(f"{t('ilo_gen', lang)}: {result.metadata.ilo_generation} (FW: {result.metadata.ilo_firmware_version or 'N/A'})")
    print(f"{t('server_model', lang)}: {result.metadata.server_model or 'N/A'}")
    print(f"{t('serial', lang)}: {result.metadata.serial_number or 'N/A'}")
    print(f"{t('hostname', lang)}: {result.metadata.hostname or 'N/A'}")
    print(f"{t('bios', lang)}: {result.metadata.bios_version or 'N/A'}")
    print(f"{t('log_range', lang)}: {result.metadata.log_start or '?'} -> {result.metadata.log_end or '?'}")
    print()
    print(f"--- {t('severity_summary', lang)} ---")
    print(
        f"  {t('critical', lang)}: {result.summary.critical} | "
        f"{t('caution', lang)}: {result.summary.caution} | "
        f"{t('repaired', lang)}: {result.summary.repaired} | "
        f"{t('informational', lang)}: {result.summary.informational} | "
        f"{t('total_events', lang)}: {result.summary.total_events}"
    )
    print()
    print(f"--- {t('top_faults', lang)} ({len(result.summary.top_faults)}) ---")
    if not result.summary.top_faults:
        print(f"  {t('no_faults', lang)}")
    else:
        for grp in result.summary.top_faults[:10]:
            print(
                f"  [{grp.severity}] ({grp.source}/{grp.event_class}) x{grp.count}: "
                f"{grp.message[:120]}"
            )
    print()
    print(
        f"--- {t('inventory', lang)} ---\n"
        f"  CPUs: {len(result.inventory.hardware.cpus)}, "
        f"DIMMs: {len(result.inventory.hardware.memory)}, "
        f"Storage: {len(result.inventory.hardware.storage)}, "
        f"Power/Thermal: {len(result.inventory.hardware.power_thermal)}, "
        f"NICs: {len(result.inventory.hardware.nics)}, "
        f"Firmware: {len(result.inventory.firmware)}"
    )
    print(f"--- {t('artifacts', lang)}: {len(result.artifacts)} | {t('warnings', lang)}: {len(result.parser_warnings)} ---")

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(result.model_dump_json(indent=2), encoding="utf-8")
        print(f"{t('saved_json', lang)}: {args.output}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
