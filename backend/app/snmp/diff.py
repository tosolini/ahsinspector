"""Diff engine comparing static AHS analysis results with live SNMP snapshots."""

from __future__ import annotations

import re
from typing import Any

from app.models.ahs import AhsAnalysisResult
from app.models.snmp import (
    DiffTransition,
    SnmpComparisonCounts,
    SnmpComparisonResult,
    SnmpDiffEntry,
    SnmpSnapshot,
)


def _norm_text(val: Any) -> str:
    if val is None:
        return ""
    return re.sub(r"\s+", " ", str(val).strip()).lower()


def _norm_version(val: Any) -> str:
    s = _norm_text(val)
    # Strip parenthesized release dates like "P70 (05/24/2019)" in O(n) without regex backtracking
    out: list[str] = []
    depth = 0
    for ch in s:
        if ch == "(":
            depth += 1
        elif ch == ")" and depth > 0:
            depth -= 1
            out.append(" ")
        elif depth == 0:
            out.append(ch)
    return " ".join("".join(out).split())


def _health_rank(val: Any) -> int | None:
    """Return numeric severity rank: 0=OK/Repaired, 1=Caution/Degraded, 2=Critical/Failed."""
    s = _norm_text(val)
    if not s or s in ("unknown", "n/a", "other"):
        return None
    if any(k in s for k in ("ok", "good", "healthy", "repaired", "normal", "noerror")):
        return 0
    if any(k in s for k in ("caution", "degraded", "warning", "minor")):
        return 1
    if any(k in s for k in ("critical", "failed", "failure", "error", "bad")):
        return 2
    return None


def _classify_transition(ahs_val: Any, snmp_val: Any) -> DiffTransition:
    r_ahs = _health_rank(ahs_val)
    r_snmp = _health_rank(snmp_val)
    if r_ahs is not None and r_snmp is not None:
        if r_ahs > 0 and r_snmp == 0:
            return "fail_to_ok"
        if r_ahs == 0 and r_snmp > 0:
            return "ok_to_fail"
        if r_ahs > r_snmp:
            return "fail_to_ok"
        if r_ahs < r_snmp:
            return "ok_to_fail"
    return "changed"


def _norm_fw_name(name: str) -> str:
    n = _norm_text(name)
    n = re.sub(r"\bilo\s*[4567]?\s*firmware\b", "ilo", n)
    n = re.sub(r"\bsystem\s+bios\b", "system rom", n)
    n = re.sub(r"\s+", " ", n)
    return n.strip()


def _bump(counts: SnmpComparisonCounts, entry: SnmpDiffEntry) -> None:
    if entry.status == "missing_in_ahs":
        counts.missing_in_ahs += 1
    elif entry.status == "changed":
        counts.changed += 1
    elif entry.status == "unchanged":
        counts.unchanged += 1
    elif entry.status == "only_in_ahs":
        counts.only_in_ahs += 1
    elif entry.status == "unavailable":
        counts.unavailable += 1
    elif entry.status == "new_event":
        counts.new_events += 1

    if entry.transition == "fail_to_ok":
        counts.fail_to_ok += 1
    elif entry.transition == "ok_to_fail":
        counts.ok_to_fail += 1


def _add(entries: list[SnmpDiffEntry], counts: SnmpComparisonCounts, entry: SnmpDiffEntry) -> None:
    entries.append(entry)
    _bump(counts, entry)


def compare_ahs_with_snmp(
    analysis: AhsAnalysisResult,
    snapshot: SnmpSnapshot,
) -> SnmpComparisonResult:
    """Compare static AHS output against a live SNMP snapshot and flag transitions."""
    entries: list[SnmpDiffEntry] = []
    counts = SnmpComparisonCounts()

    m = analysis.metadata
    sm = snapshot.metadata

    # 1. Metadata fields
    meta_fields: list[tuple[str, str, Any, Any]] = [
        ("ilo_generation", "iLO Generation", m.ilo_generation, sm.get("ilo_generation")),
        ("ilo_firmware_version", "iLO Firmware", m.ilo_firmware_version, sm.get("ilo_firmware_version")),
        ("server_model", "Server Model", m.server_model, sm.get("server_model")),
        ("serial_number", "Serial Number", m.serial_number, sm.get("serial_number")),
        ("product_id", "Product ID", m.product_id, sm.get("product_id")),
        ("hostname", "Hostname", m.hostname, sm.get("hostname")),
    ]
    for key, label, ahs_val, snmp_val in meta_fields:
        ahs_clean = None if (ahs_val in (None, "", "Unknown")) else ahs_val
        snmp_clean = None if (snmp_val in (None, "", "Unknown")) else snmp_val
        if ahs_clean is None and snmp_clean is None:
            continue
        if ahs_clean is None and snmp_clean is not None:
            _add(
                entries,
                counts,
                SnmpDiffEntry(
                    id=f"meta:{key}",
                    section="metadata",
                    key=key,
                    label=label,
                    status="missing_in_ahs",
                    ahs_value=None,
                    snmp_value=snmp_clean,
                ),
            )
        elif ahs_clean is not None and snmp_clean is None:
            _add(
                entries,
                counts,
                SnmpDiffEntry(
                    id=f"meta:{key}",
                    section="metadata",
                    key=key,
                    label=label,
                    status="only_in_ahs",
                    ahs_value=ahs_clean,
                    snmp_value=None,
                    apply_supported=False,
                ),
            )
        else:
            same = (
                _norm_version(ahs_clean) == _norm_version(snmp_clean)
                if key == "ilo_firmware_version"
                else _norm_text(ahs_clean) == _norm_text(snmp_clean)
            )
            _add(
                entries,
                counts,
                SnmpDiffEntry(
                    id=f"meta:{key}",
                    section="metadata",
                    key=key,
                    label=label,
                    status="unchanged" if same else "changed",
                    transition=None if same else "changed",
                    ahs_value=ahs_clean,
                    snmp_value=snmp_clean,
                ),
            )

    # 2. Global & Subsystem Health Status (with fail->ok / ok->fail detection!)
    ahs_ilo = analysis.inventory.ilo_status or {}
    snmp_ilo = snapshot.ilo_status or {}
    ahs_global = ahs_ilo.get("health_status")
    snmp_global = snmp_ilo.get("health_status")
    if ahs_global or snmp_global:
        if not ahs_global and snmp_global:
            _add(
                entries,
                counts,
                SnmpDiffEntry(
                    id="health:global",
                    section="health",
                    key="health_status",
                    label="Overall Health Status",
                    status="missing_in_ahs",
                    ahs_value=None,
                    snmp_value=snmp_global,
                ),
            )
        elif ahs_global and snmp_global:
            r_a = _health_rank(ahs_global)
            r_s = _health_rank(snmp_global)
            same = (r_a == r_s) if (r_a is not None and r_s is not None) else (_norm_text(ahs_global) == _norm_text(snmp_global))
            _add(
                entries,
                counts,
                SnmpDiffEntry(
                    id="health:global",
                    section="health",
                    key="health_status",
                    label="Overall Health Status",
                    status="unchanged" if same else "changed",
                    transition=None if same else _classify_transition(ahs_global, snmp_global),
                    ahs_value=ahs_global,
                    snmp_value=snmp_global,
                ),
            )

    ahs_panel = ahs_ilo.get("health_panel") or {}
    snmp_panel = snmp_ilo.get("health_panel") or {}
    for sub in sorted(set(ahs_panel.keys()) | set(snmp_panel.keys())):
        a_v = ahs_panel.get(sub)
        s_v = snmp_panel.get(sub)
        if a_v == "Unknown":
            a_v = None
        if s_v == "Unknown":
            s_v = None
        if a_v is None and s_v is None:
            continue
        if a_v is None and s_v is not None:
            _add(
                entries,
                counts,
                SnmpDiffEntry(
                    id=f"health_panel:{sub}",
                    section="health",
                    key=sub,
                    label=f"Health Panel: {sub.upper()}",
                    status="missing_in_ahs",
                    ahs_value=None,
                    snmp_value=s_v,
                ),
            )
        elif a_v is not None and s_v is None:
            _add(
                entries,
                counts,
                SnmpDiffEntry(
                    id=f"health_panel:{sub}",
                    section="health",
                    key=sub,
                    label=f"Health Panel: {sub.upper()}",
                    status="only_in_ahs",
                    ahs_value=a_v,
                    snmp_value=None,
                    apply_supported=False,
                ),
            )
        else:
            r_a, r_s = _health_rank(a_v), _health_rank(s_v)
            same = (r_a == r_s) if (r_a is not None and r_s is not None) else (_norm_text(a_v) == _norm_text(s_v))
            _add(
                entries,
                counts,
                SnmpDiffEntry(
                    id=f"health_panel:{sub}",
                    section="health",
                    key=sub,
                    label=f"Health Panel: {sub.upper()}",
                    status="unchanged" if same else "changed",
                    transition=None if same else _classify_transition(a_v, s_v),
                    ahs_value=a_v,
                    snmp_value=s_v,
                ),
            )

    # 3. Hardware subsystems (collection-level + item-level)
    hw_ahs = analysis.inventory.hardware
    hw_snmp = snapshot.hardware

    # Storage (often completely missing on iLO 4 AHS!)
    snmp_storage = hw_snmp.get("storage") or []
    if snmp_storage:
        ahs_storage_by_key = {
            _norm_text(s.get("serial_number") or s.get("name") or s.get("model")): s
            for s in hw_ahs.storage
        }
        for idx, drv in enumerate(snmp_storage):
            key = _norm_text(drv.get("serial_number") or drv.get("name") or drv.get("model")) or f"storage-{idx}"
            label = f"{drv.get('kind', 'Storage')}: {drv.get('name') or drv.get('model') or key}"
            if not hw_ahs.storage or key not in ahs_storage_by_key:
                _add(
                    entries,
                    counts,
                    SnmpDiffEntry(
                        id=f"storage:{key}",
                        section="storage",
                        key=key,
                        label=label,
                        status="missing_in_ahs",
                        ahs_value=None,
                        snmp_value=drv,
                    ),
                )
            else:
                a_item = ahs_storage_by_key[key]
                a_stat = a_item.get("status")
                s_stat = drv.get("status")
                if s_stat and a_stat and _health_rank(a_stat) != _health_rank(s_stat):
                    _add(
                        entries,
                        counts,
                        SnmpDiffEntry(
                            id=f"storage:{key}",
                            section="storage",
                            key=key,
                            label=f"{label} (Status)",
                            status="changed",
                            transition=_classify_transition(a_stat, s_stat),
                            ahs_value=a_stat,
                            snmp_value=s_stat,
                        ),
                    )
                else:
                    _add(
                        entries,
                        counts,
                        SnmpDiffEntry(
                            id=f"storage:{key}",
                            section="storage",
                            key=key,
                            label=label,
                            status="unchanged",
                            ahs_value=a_stat or a_item.get("model"),
                            snmp_value=s_stat or drv.get("model"),
                        ),
                    )

    # NICs (often completely missing on iLO 4 AHS!)
    snmp_nics = hw_snmp.get("nics") or []
    if snmp_nics:
        ahs_nics_by_key = {
            _norm_text(n.get("mac_address") or n.get("name")): n for n in hw_ahs.nics
        }
        for idx, nic in enumerate(snmp_nics):
            key = _norm_text(nic.get("mac_address") or nic.get("name")) or f"nic-{idx}"
            label = f"NIC: {nic.get('name') or nic.get('mac_address') or key}"
            if not hw_ahs.nics or key not in ahs_nics_by_key:
                _add(
                    entries,
                    counts,
                    SnmpDiffEntry(
                        id=f"nics:{key}",
                        section="nics",
                        key=key,
                        label=label,
                        status="missing_in_ahs",
                        ahs_value=None,
                        snmp_value=nic,
                    ),
                )
            else:
                a_item = ahs_nics_by_key[key]
                a_stat = a_item.get("status")
                s_stat = nic.get("status")
                if s_stat and a_stat and _health_rank(a_stat) != _health_rank(s_stat):
                    _add(
                        entries,
                        counts,
                        SnmpDiffEntry(
                            id=f"nics:{key}",
                            section="nics",
                            key=key,
                            label=f"{label} (Status)",
                            status="changed",
                            transition=_classify_transition(a_stat, s_stat),
                            ahs_value=a_stat,
                            snmp_value=s_stat,
                        ),
                    )
                else:
                    _add(
                        entries,
                        counts,
                        SnmpDiffEntry(
                            id=f"nics:{key}",
                            section="nics",
                            key=key,
                            label=label,
                            status="unchanged",
                            ahs_value=a_item.get("mac_address") or a_item.get("name"),
                            snmp_value=nic.get("mac_address") or nic.get("name"),
                        ),
                    )

    # Power Supplies (match by bay)
    snmp_psus = hw_snmp.get("power_thermal") or []
    if snmp_psus:
        ahs_psu_by_bay = {str(p.get("bay")): p for p in hw_ahs.power_thermal if p.get("bay") is not None}
        for idx, psu in enumerate(snmp_psus):
            bay = str(psu.get("bay", idx))
            label = f"Power Supply Bay {bay}"
            a_psu = ahs_psu_by_bay.get(bay)
            if not a_psu:
                _add(
                    entries,
                    counts,
                    SnmpDiffEntry(
                        id=f"psu:{bay}",
                        section="power_thermal",
                        key=bay,
                        label=label,
                        status="missing_in_ahs",
                        ahs_value=None,
                        snmp_value=psu,
                    ),
                )
            else:
                s_status = psu.get("status") or psu.get("condition")
                a_status = a_psu.get("status") or a_psu.get("condition")
                # Check if AHS has an active unrepaired PSU fault for this bay
                if not a_status:
                    bay_fault = any(
                        ev.event_class == "Power"
                        and ev.severity in ("Critical", "Caution")
                        and not ev.repaired
                        and f"power supply {bay}" in ev.message.lower()
                        for ev in analysis.events
                    )
                    if bay_fault:
                        a_status = "Critical"
                if a_status and s_status and _health_rank(a_status) != _health_rank(s_status):
                    _add(
                        entries,
                        counts,
                        SnmpDiffEntry(
                            id=f"psu:{bay}",
                            section="power_thermal",
                            key=bay,
                            label=f"{label} (Live Status)",
                            status="changed",
                            transition=_classify_transition(a_status, s_status),
                            ahs_value=a_status,
                            snmp_value=psu,
                        ),
                    )
                else:
                    # Still surface live telemetry (wattage/status) as enrichment if missing in AHS
                    _add(
                        entries,
                        counts,
                        SnmpDiffEntry(
                            id=f"psu:{bay}",
                            section="power_thermal",
                            key=bay,
                            label=f"{label} (Live Telemetry)",
                            status="missing_in_ahs" if a_psu.get("power_used_w") is None and psu.get("power_used_w") is not None else "unchanged",
                            ahs_value=a_psu.get("model") or a_psu.get("part_number"),
                            snmp_value=psu,
                        ),
                    )

    # DIMM count / status summary
    snmp_dimms = hw_snmp.get("memory") or []
    if snmp_dimms:
        ahs_dimm_by_loc = {_norm_text(d.get("locator")): d for d in hw_ahs.memory if d.get("locator")}
        for idx, dimm in enumerate(snmp_dimms):
            loc_key = _norm_text(dimm.get("locator")) or f"dimm-{idx}"
            label = f"DIMM: {dimm.get('locator') or loc_key}"
            a_dimm = ahs_dimm_by_loc.get(loc_key)
            if not a_dimm:
                _add(
                    entries,
                    counts,
                    SnmpDiffEntry(
                        id=f"memory:{loc_key}",
                        section="memory",
                        key=loc_key,
                        label=label,
                        status="missing_in_ahs",
                        ahs_value=None,
                        snmp_value=dimm,
                    ),
                )
            else:
                s_cond = dimm.get("condition")
                same_size = int(a_dimm.get("size_mb") or 0) == int(dimm.get("size_mb") or 0)
                if s_cond in ("Degraded", "Critical"):
                    _add(
                        entries,
                        counts,
                        SnmpDiffEntry(
                            id=f"memory:{loc_key}",
                            section="memory",
                            key=loc_key,
                            label=f"{label} (Condition)",
                            status="changed",
                            transition="ok_to_fail",
                            ahs_value=f"{a_dimm.get('size_mb')} MB",
                            snmp_value=dimm,
                        ),
                    )
                elif not same_size:
                    _add(
                        entries,
                        counts,
                        SnmpDiffEntry(
                            id=f"memory:{loc_key}",
                            section="memory",
                            key=loc_key,
                            label=f"{label} (Size)",
                            status="changed",
                            transition="changed",
                            ahs_value=f"{a_dimm.get('size_mb')} MB",
                            snmp_value=f"{dimm.get('size_mb')} MB",
                        ),
                    )

    # CPUs count check
    snmp_cpus = hw_snmp.get("cpus") or []
    if snmp_cpus and len(snmp_cpus) != len(hw_ahs.cpus):
        _add(
            entries,
            counts,
            SnmpDiffEntry(
                id="cpus:count",
                section="cpus",
                key="count",
                label="CPU Count",
                status="changed",
                transition="changed",
                ahs_value=len(hw_ahs.cpus),
                snmp_value=len(snmp_cpus),
                apply_supported=False,
            ),
        )

    # 4. Firmware comparison
    ahs_fw_by_norm = {_norm_fw_name(f.name): f for f in analysis.inventory.firmware}
    for fw in snapshot.firmware:
        fname = str(fw.get("name") or "")
        fver = str(fw.get("version") or "")
        nkey = _norm_fw_name(fname)
        a_fw = ahs_fw_by_norm.get(nkey)
        if not a_fw:
            _add(
                entries,
                counts,
                SnmpDiffEntry(
                    id=f"fw:{nkey}",
                    section="firmware",
                    key=fname,
                    label=f"Firmware: {fname}",
                    status="missing_in_ahs",
                    ahs_value=None,
                    snmp_value=fw,
                ),
            )
        else:
            same = _norm_version(a_fw.version) == _norm_version(fver)
            # Also match prefix version (e.g. "2.82" vs "2.82 Feb 06 2023")
            if not same:
                a_tok = _norm_version(a_fw.version).split(" ")[0]
                s_tok = _norm_version(fver).split(" ")[0]
                if a_tok and a_tok == s_tok:
                    same = True
            _add(
                entries,
                counts,
                SnmpDiffEntry(
                    id=f"fw:{nkey}",
                    section="firmware",
                    key=fname,
                    label=f"Firmware: {fname}",
                    status="unchanged" if same else "changed",
                    transition=None if same else "changed",
                    ahs_value=a_fw.version,
                    snmp_value=fw,
                ),
            )

    # 5. IML Events: newer than AHS log_end + status transitions vs AHS IML events!
    ahs_log_end = analysis.metadata.log_end or ""
    ahs_iml_by_id: dict[int, Any] = {}
    ahs_iml_by_msg: dict[str, Any] = {}
    for ev in analysis.events:
        if ev.source != "IML":
            continue
        eid = ev.raw_ref.get("event_id")
        if eid is not None:
            try:
                ahs_iml_by_id[int(eid)] = ev
            except (TypeError, ValueError):
                pass
        ahs_iml_by_msg[_norm_text(ev.message)] = ev

    for sev in snapshot.iml_events:
        ev_date = (sev.last_seen or sev.first_seen or "")[:10]
        is_newer = bool(ahs_log_end and ev_date and ev_date > ahs_log_end[:10])
        matched = ahs_iml_by_id.get(sev.event_number) or ahs_iml_by_msg.get(_norm_text(sev.message))

        if matched is not None:
            a_state = "Repaired" if matched.repaired else matched.severity
            s_state = sev.severity
            r_a, r_s = _health_rank(a_state), _health_rank(s_state)
            if r_a is not None and r_s is not None and r_a != r_s:
                trans = _classify_transition(a_state, s_state)
                _add(
                    entries,
                    counts,
                    SnmpDiffEntry(
                        id=f"iml:{sev.event_number}",
                        section="iml",
                        key=str(sev.event_number),
                        label=f"IML #{sev.event_number} ({sev.event_class})",
                        status="changed",
                        transition=trans,
                        ahs_value=f"{a_state}: {matched.message}",
                        snmp_value=sev.model_dump(),
                        detail=sev.last_seen or sev.first_seen,
                    ),
                )
        elif is_newer:
            trans = "ok_to_fail" if sev.severity in ("Critical", "Caution") else "new"
            _add(
                entries,
                counts,
                SnmpDiffEntry(
                    id=f"iml:{sev.event_number}",
                    section="iml",
                    key=str(sev.event_number),
                    label=f"New IML #{sev.event_number} ({sev.severity})",
                    status="new_event",
                    transition=trans,
                    ahs_value=None,
                    snmp_value=sev.model_dump(),
                    detail=sev.last_seen or sev.first_seen,
                ),
            )

    return SnmpComparisonResult(
        ahs_log_end=analysis.metadata.log_end,
        snmp_checked_at=snapshot.checked_at,
        version_used=snapshot.version_used,
        counts=counts,
        entries=entries,
        probes=snapshot.probes,
        snapshot=snapshot,
    )
