"""Lightweight i18n catalog for CLI, API messages, and exports (en / it)."""

from __future__ import annotations

import os
from typing import Literal

Locale = Literal["en", "it"]

MESSAGES: dict[Locale, dict[str, str]] = {
    "en": {
        "cli_title": "AHS Inspector - CLI Parser Summary",
        "file": "File",
        "size": "Size",
        "ilo_gen": "iLO Generation",
        "server_model": "Server Model",
        "serial": "Serial Number",
        "hostname": "Hostname",
        "bios": "BIOS / System ROM",
        "log_range": "Log Range",
        "severity_summary": "Severity Summary (mutually exclusive)",
        "critical": "Critical (active)",
        "caution": "Caution (active)",
        "repaired": "Repaired",
        "informational": "Informational",
        "total_events": "Total Events",
        "top_faults": "Top Active Faults",
        "artifacts": "Extracted Artifacts",
        "warnings": "Parser Warnings",
        "inventory": "Inventory Summary",
        "saved_json": "Saved normalized JSON to",
        "no_faults": "No active Critical or Caution faults detected.",
    },
    "it": {
        "cli_title": "AHS Inspector - Riepilogo Parser CLI",
        "file": "File",
        "size": "Dimensione",
        "ilo_gen": "Generazione iLO",
        "server_model": "Modello Server",
        "serial": "Numero Seriale",
        "hostname": "Hostname",
        "bios": "BIOS / System ROM",
        "log_range": "Intervallo Log",
        "severity_summary": "Riepilogo Severità (mutualmente esclusivo)",
        "critical": "Critical (attivi)",
        "caution": "Caution (attivi)",
        "repaired": "Repaired (riparati)",
        "informational": "Informational",
        "total_events": "Totale Eventi",
        "top_faults": "Principali Anomalie Attive",
        "artifacts": "Artifact Estratti",
        "warnings": "Avvisi del Parser",
        "inventory": "Riepilogo Inventario",
        "saved_json": "JSON normalizzato salvato in",
        "no_faults": "Nessun guasto Critical o Caution attivo rilevato.",
    },
}


def resolve_locale(lang: str | None = None) -> Locale:
    """Resolve requested or configured locale, defaulting to English."""
    candidate = (lang or os.getenv("DEFAULT_LOCALE", "en")).strip().lower()
    if candidate.startswith("it"):
        return "it"
    return "en"


def t(key: str, lang: str | None = None) -> str:
    """Translate a catalog key into the resolved locale."""
    locale = resolve_locale(lang)
    return MESSAGES[locale].get(key, MESSAGES["en"].get(key, key))
