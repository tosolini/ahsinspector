"""Localized Markdown report generator for AHS analysis results."""

from __future__ import annotations

from app.i18n import resolve_locale
from app.models.ahs import AhsAnalysisResult

LABELS: dict[str, dict[str, str]] = {
    "en": {
        "title": "HPE Active Health System Analysis Report",
        "overview": "System Overview",
        "field": "Field",
        "value": "Value",
        "file": "File",
        "size": "File Size",
        "ilo_gen": "iLO Generation",
        "ilo_fw": "iLO Firmware",
        "model": "Server Model",
        "serial": "Serial Number",
        "product_id": "Product ID / SKU",
        "hostname": "Hostname",
        "bios": "BIOS / System ROM",
        "log_range": "Log Date Range",
        "kpi_title": "Health & Severity Summary",
        "critical": "Critical (Active)",
        "caution": "Caution (Active)",
        "repaired": "Repaired",
        "informational": "Informational",
        "total": "Total Events",
        "top_faults": "Priority Fault Detection (Unrepaired Critical & Caution)",
        "no_faults": "No active Critical or Caution faults were detected.",
        "count": "Count",
        "source": "Source",
        "severity": "Severity",
        "class": "Class",
        "message": "Message",
        "window": "First / Last Seen",
        "events_title": "Recent IML / IEL Events",
        "timestamp": "Timestamp (UTC)",
        "inventory_title": "Hardware & Firmware Inventory",
        "cpus": "Processors",
        "memory": "Memory (DIMMs)",
        "storage": "Storage",
        "power": "Power & Thermal",
        "nics": "Network Interfaces",
        "firmware": "Firmware Versions",
        "warnings_title": "Parser Warnings",
        "no_warnings": "No parser warnings.",
        "truncated_note": "Showing first {shown} of {total} events.",
        "snmp_title": "SNMP Live Verification & Reconciliation",
        "snmp_checked_at": "Checked At (UTC)",
        "snmp_version": "SNMP Version",
        "snmp_applied": "Applied Updates",
        "snmp_transition": "Transition",
    },
    "it": {
        "title": "Report Analisi HPE Active Health System",
        "overview": "Panoramica Sistema",
        "field": "Campo",
        "value": "Valore",
        "file": "File",
        "size": "Dimensione",
        "ilo_gen": "Generazione iLO",
        "ilo_fw": "Firmware iLO",
        "model": "Modello Server",
        "serial": "Numero Seriale",
        "product_id": "Product ID / SKU",
        "hostname": "Hostname",
        "bios": "BIOS / System ROM",
        "log_range": "Intervallo Date Log",
        "kpi_title": "Riepilogo Salute e Severità",
        "critical": "Critical (Attivi)",
        "caution": "Caution (Attivi)",
        "repaired": "Riparati (Repaired)",
        "informational": "Informational",
        "total": "Totale Eventi",
        "top_faults": "Problemi Rilevati Prioritari (Critical & Caution non riparati)",
        "no_faults": "Nessun guasto Critical o Caution attivo rilevato.",
        "count": "Occorrenze",
        "source": "Sorgente",
        "severity": "Severità",
        "class": "Classe",
        "message": "Messaggio",
        "window": "Prima / Ultima Rilevazione",
        "events_title": "Eventi Recenti IML / IEL",
        "timestamp": "Timestamp (UTC)",
        "inventory_title": "Inventario Hardware e Firmware",
        "cpus": "Processori",
        "memory": "Memoria (DIMM)",
        "storage": "Storage",
        "power": "Alimentazione e Raffreddamento",
        "nics": "Interfacce di Rete",
        "firmware": "Versioni Firmware",
        "warnings_title": "Avvisi del Parser",
        "no_warnings": "Nessun avviso del parser.",
        "truncated_note": "Mostrati i primi {shown} di {total} eventi.",
        "snmp_title": "Verifica Live SNMP e Riconciliazione",
        "snmp_checked_at": "Verificato il (UTC)",
        "snmp_version": "Versione SNMP",
        "snmp_applied": "Aggiornamenti Applicati",
        "snmp_transition": "Transizione",
    },
}


def _esc(val: object) -> str:
    return str(val if val is not None else "N/A").replace("|", "\\|").replace("\n", " ")


def render_markdown_report(result: AhsAnalysisResult, lang: str | None = None) -> str:
    """Render an AhsAnalysisResult into a ticket-ready Markdown report."""
    loc = resolve_locale(lang)
    L = LABELS[loc]
    m = result.metadata
    s = result.summary

    lines: list[str] = [
        f"# {L['title']}",
        "",
        f"## {L['overview']}",
        "",
        f"| {L['field']} | {L['value']} |",
        "| --- | --- |",
        f"| {L['file']} | `{_esc(m.filename)}` |",
        f"| {L['size']} | {m.file_size_bytes:,} bytes |",
        f"| {L['ilo_gen']} | {_esc(m.ilo_generation)} |",
        f"| {L['ilo_fw']} | {_esc(m.ilo_firmware_version)} |",
        f"| {L['model']} | {_esc(m.server_model)} |",
        f"| {L['product_id']} | {_esc(m.product_id)} |",
        f"| {L['serial']} | {_esc(m.serial_number)} |",
        f"| {L['hostname']} | {_esc(m.hostname)} |",
        f"| {L['bios']} | {_esc(m.bios_version)} |",
        f"| {L['log_range']} | {_esc(m.log_start)} → {_esc(m.log_end)} |",
        "",
        f"## {L['kpi_title']}",
        "",
        f"- **{L['critical']}**: {s.critical}",
        f"- **{L['caution']}**: {s.caution}",
        f"- **{L['repaired']}**: {s.repaired}",
        f"- **{L['informational']}**: {s.informational}",
        f"- **{L['total']}**: {s.total_events}",
        "",
        f"## {L['top_faults']}",
        "",
    ]

    if not s.top_faults:
        lines.append(L["no_faults"])
    else:
        lines.extend(
            [
                f"| {L['severity']} | {L['source']} | {L['class']} | {L['count']} | {L['window']} | {L['message']} |",
                "| --- | --- | --- | ---: | --- | --- |",
            ]
        )
        for fg in s.top_faults:
            win = f"{fg.first_seen or '?'} → {fg.last_seen or '?'}"
            lines.append(
                f"| {fg.severity} | {fg.source} | {_esc(fg.event_class)} | {fg.count} | {win} | {_esc(fg.message)} |"
            )

    lines.extend(["", f"## {L['events_title']}", ""])
    max_events = 100
    if result.events:
        if len(result.events) > max_events:
            lines.append(
                f"*{L['truncated_note'].format(shown=max_events, total=len(result.events))}*"
            )
            lines.append("")
        lines.extend(
            [
                f"| {L['timestamp']} | {L['source']} | {L['severity']} | {L['class']} | {L['message']} |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for ev in result.events[:max_events]:
            ts = ev.timestamp or ev.timestamp_raw or "N/A"
            lines.append(
                f"| {_esc(ts)} | {ev.source} | {ev.severity} | {_esc(ev.event_class)} | {_esc(ev.message)} |"
            )

    hw = result.inventory.hardware
    lines.extend(
        [
            "",
            f"## {L['inventory_title']}",
            "",
            f"- **{L['cpus']}**: {len(hw.cpus)}",
            f"- **{L['memory']}**: {len(hw.memory)}",
            f"- **{L['storage']}**: {len(hw.storage)}",
            f"- **{L['power']}**: {len(hw.power_thermal)}",
            f"- **{L['nics']}**: {len(hw.nics)}",
            "",
            f"### {L['firmware']}",
            "",
        ]
    )
    if result.inventory.firmware:
        lines.extend(["| Component | Version | Source |", "| --- | --- | --- |"])
        for fw in result.inventory.firmware:
            lines.append(f"| {_esc(fw.name)} | {_esc(fw.version)} | {_esc(fw.source)} |")

    if result.snmp_enrichment and result.snmp_enrichment.applied_entries:
        se = result.snmp_enrichment
        lines.extend(
            [
                "",
                f"## {L['snmp_title']}",
                "",
                f"- **{L['snmp_checked_at']}**: `{_esc(se.checked_at)}`",
                f"- **{L['snmp_version']}**: `{_esc(se.version_used)}`",
                f"- **{L['snmp_applied']}**: {se.applied_count} (Fail→OK: {se.fail_to_ok}, OK→Fail: {se.ok_to_fail}, New IML: {se.new_events})",
                "",
                f"| Section | Item | Status | {L['snmp_transition']} | AHS (Static) | SNMP (Live) |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for item in se.applied_entries:
            lines.append(
                f"| {_esc(item.section)} | {_esc(item.label)} | {_esc(item.status)} | {_esc(item.transition or '—')} | {_esc(item.ahs_value)} | {_esc(item.snmp_value)} |"
            )

    lines.extend(["", f"## {L['warnings_title']}", ""])
    if not result.parser_warnings:
        lines.append(L["no_warnings"])
    else:
        for w in result.parser_warnings:
            art = f" (`{w.artifact}`)" if w.artifact else ""
            lines.append(f"- **{w.stage}**{art}: {_esc(w.message)}")

    lines.append("")
    return "\n".join(lines)
