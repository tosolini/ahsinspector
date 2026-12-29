import type {
  AhsAnalysisResult,
  AhsEvent,
  FaultGroup,
  FirmwareEntry,
  SnmpComparisonResult,
  SnmpDiffEntry,
  SnmpEnrichmentEntry,
} from "../types/ahs";

export function detectAhsGaps(data: AhsAnalysisResult): string[] {
  const gaps: string[] = [];
  if (!data.metadata.ilo_firmware_version) gaps.push("iLO Firmware");
  if (!data.metadata.hostname) gaps.push("Hostname");
  if (!data.inventory.hardware.storage.length) gaps.push("Storage");
  if (!data.inventory.hardware.nics.length) gaps.push("NICs");
  if (!data.inventory.hardware.power_thermal.length) gaps.push("Power");
  return gaps;
}

export function formatDiffValue(val: unknown): string {
  if (val === null || val === undefined || val === "") return "—";
  if (typeof val === "string" || typeof val === "number" || typeof val === "boolean") {
    return String(val);
  }
  if (typeof val === "object") {
    const obj = val as Record<string, unknown>;
    const parts: string[] = [];
    for (const key of [
      "name",
      "model",
      "version",
      "status",
      "condition",
      "severity",
      "message",
      "mac_address",
      "size_gb",
      "size_mb",
      "power_used_w",
      "power_capacity_w",
      "temperature_c",
      "firmware",
    ]) {
      const v = obj[key];
      if (v !== undefined && v !== null && v !== "") {
        parts.push(`${key}: ${String(v)}`);
      }
    }
    if (parts.length > 0) return parts.join(" · ");
    return JSON.stringify(val);
  }
  return String(val);
}

function summarizeValueForExport(val: unknown): unknown {
  if (val === null || val === undefined) return null;
  if (typeof val === "object") return formatDiffValue(val);
  return val;
}

function cloneResult(data: AhsAnalysisResult): AhsAnalysisResult {
  return JSON.parse(JSON.stringify(data)) as AhsAnalysisResult;
}

function normMsg(val: string): string {
  return val.trim().replace(/\s+/g, " ").toLowerCase();
}

function inferHardwareSeverity(entry: SnmpDiffEntry): "Critical" | "Caution" {
  const txt = formatDiffValue(entry.snmp_value).toLowerCase();
  if (txt.includes("critical") || txt.includes("failed") || txt.includes("failure")) {
    return "Critical";
  }
  return "Caution";
}

function rebuildSummaryFromEvents(
  events: AhsEvent[],
  hwAnomalies: SnmpDiffEntry[],
  checkedAt: string
): AhsAnalysisResult["summary"] {
  let critical = 0;
  let caution = 0;
  let repaired = 0;
  let informational = 0;
  const groups = new Map<string, FaultGroup & { hasSnmp?: boolean }>();

  for (const ev of events) {
    if (ev.repaired || ev.severity === "Repaired") {
      repaired += 1;
      continue;
    }
    if (ev.severity === "Critical") critical += 1;
    else if (ev.severity === "Caution") caution += 1;
    else {
      informational += 1;
      continue;
    }

    const cleanMsg = ev.message.trim().replace(/\s+/g, " ");
    const key = `${ev.source}|${ev.severity}|${ev.event_class}|${cleanMsg.toLowerCase()}`;
    const isSnmp = ev.raw_ref?.source_mode === "SNMP Live";
    const existing = groups.get(key);
    if (!existing) {
      let hash = 0;
      for (let i = 0; i < key.length; i++) {
        hash = (hash * 31 + key.charCodeAt(i)) >>> 0;
      }
      const baseFp = hash.toString(16).padStart(8, "0");
      groups.set(key, {
        fingerprint: isSnmp ? `snmp-${baseFp}` : baseFp,
        source: ev.source,
        severity: ev.severity,
        event_class: ev.event_class,
        message: cleanMsg,
        count: Math.max(1, ev.repeat_count || 1),
        first_seen: ev.timestamp,
        last_seen: ev.timestamp,
        sample_event_id: ev.id,
        hasSnmp: isSnmp,
      });
    } else {
      existing.count += Math.max(1, ev.repeat_count || 1);
      if (isSnmp && !existing.hasSnmp) {
        existing.hasSnmp = true;
        existing.fingerprint = existing.fingerprint.startsWith("snmp-")
          ? existing.fingerprint
          : `snmp-${existing.fingerprint}`;
      }
      if (ev.timestamp) {
        if (!existing.first_seen || ev.timestamp < existing.first_seen) {
          existing.first_seen = ev.timestamp;
        }
        if (!existing.last_seen || ev.timestamp > existing.last_seen) {
          existing.last_seen = ev.timestamp;
        }
      }
    }
  }

  const allFaults: FaultGroup[] = Array.from(groups.values()).map(({ hasSnmp: _, ...fg }) => fg);

  // Surface hardware/health OK->Fail transitions detected by live SNMP directly in Priority Faults
  for (const entry of hwAnomalies) {
    const sev = inferHardwareSeverity(entry);
    const msg = `${entry.label}: ${formatDiffValue(entry.ahs_value)} → ${formatDiffValue(entry.snmp_value)}`;
    const fp = `snmp-hw-${entry.id}`;
    if (!allFaults.some((f) => f.fingerprint === fp)) {
      allFaults.push({
        fingerprint: fp,
        source: "BB",
        severity: sev,
        event_class: entry.section.charAt(0).toUpperCase() + entry.section.slice(1).replace("_", " "),
        message: msg,
        count: 1,
        first_seen: checkedAt,
        last_seen: checkedAt,
        sample_event_id: fp,
      });
    }
  }

  allFaults.sort((a, b) => {
    const sevDiff = (a.severity === "Critical" ? 0 : 1) - (b.severity === "Critical" ? 0 : 1);
    if (sevDiff !== 0) return sevDiff;
    const snmpDiff = (a.fingerprint.startsWith("snmp-") ? 0 : 1) - (b.fingerprint.startsWith("snmp-") ? 0 : 1);
    if (snmpDiff !== 0) return snmpDiff;
    if (b.count !== a.count) return b.count - a.count;
    return (b.last_seen || "").localeCompare(a.last_seen || "");
  });

  return {
    critical,
    caution,
    repaired,
    informational,
    total_events: events.length,
    top_faults: allFaults.slice(0, 25),
  };
}

export function applySnmpOverlay(
  original: AhsAnalysisResult,
  comparison: SnmpComparisonResult,
  selectedIds: Set<string>
): AhsAnalysisResult {
  const next = cloneResult(original);
  const applied: SnmpEnrichmentEntry[] = [];
  const hwOkToFail: SnmpDiffEntry[] = [];
  let failToOk = 0;
  let okToFail = 0;
  let newEvents = 0;

  const selectedEntries: SnmpDiffEntry[] = comparison.entries.filter(
    (e) => selectedIds.has(e.id) && e.apply_supported
  );

  for (const entry of selectedEntries) {
    if (entry.transition === "fail_to_ok") failToOk += 1;
    if (entry.transition === "ok_to_fail") {
      okToFail += 1;
      if (entry.section !== "iml") {
        hwOkToFail.push(entry);
      }
    }
    if (entry.status === "new_event") newEvents += 1;

    if (entry.section === "metadata") {
      const val = entry.snmp_value ? String(entry.snmp_value) : null;
      if (val) {
        if (entry.key === "ilo_generation") next.metadata.ilo_generation = val;
        if (entry.key === "ilo_firmware_version") {
          next.metadata.ilo_firmware_version = val;
          next.inventory.ilo_status = {
            ...(next.inventory.ilo_status || {}),
            firmware_version: val,
          };
        }
        if (entry.key === "server_model") next.metadata.server_model = val;
        if (entry.key === "serial_number") next.metadata.serial_number = val;
        if (entry.key === "product_id") next.metadata.product_id = val;
        if (entry.key === "hostname") next.metadata.hostname = val;
      }
    } else if (entry.section === "health") {
      const ilo = { ...(next.inventory.ilo_status || {}) };
      if (entry.key === "health_status" && entry.snmp_value) {
        ilo.health_status = String(entry.snmp_value);
      } else if (entry.id.startsWith("health_panel:") && entry.snmp_value) {
        ilo.health_panel = {
          ...(ilo.health_panel || {}),
          [entry.key]: String(entry.snmp_value),
        };
      }
      next.inventory.ilo_status = ilo;
    } else if (entry.section === "storage" && entry.snmp_value && typeof entry.snmp_value === "object") {
      const item: Record<string, unknown> = {
        ...(entry.snmp_value as Record<string, unknown>),
        source: "SNMP Live",
      };
      const idx = next.inventory.hardware.storage.findIndex(
        (s) =>
          (item.serial_number && s.serial_number === item.serial_number) ||
          (item.name && s.name === item.name)
      );
      if (idx >= 0) {
        next.inventory.hardware.storage[idx] = { ...next.inventory.hardware.storage[idx], ...item };
      } else {
        next.inventory.hardware.storage.push(item);
      }
    } else if (entry.section === "nics" && entry.snmp_value && typeof entry.snmp_value === "object") {
      const item: Record<string, unknown> = {
        ...(entry.snmp_value as Record<string, unknown>),
        source: "SNMP Live",
      };
      const idx = next.inventory.hardware.nics.findIndex(
        (n) =>
          (item.mac_address && n.mac_address === item.mac_address) ||
          (item.name && n.name === item.name)
      );
      if (idx >= 0) {
        next.inventory.hardware.nics[idx] = { ...next.inventory.hardware.nics[idx], ...item };
      } else {
        next.inventory.hardware.nics.push(item);
      }
    } else if (
      entry.section === "power_thermal" &&
      entry.snmp_value &&
      typeof entry.snmp_value === "object"
    ) {
      const item: Record<string, unknown> = {
        ...(entry.snmp_value as Record<string, unknown>),
        source: "SNMP Live",
      };
      const idx = next.inventory.hardware.power_thermal.findIndex(
        (p) => String(p.bay ?? "") === String(item.bay ?? "")
      );
      if (idx >= 0) {
        next.inventory.hardware.power_thermal[idx] = {
          ...next.inventory.hardware.power_thermal[idx],
          ...item,
        };
      } else {
        next.inventory.hardware.power_thermal.push(item);
      }
    } else if (entry.section === "memory" && entry.snmp_value && typeof entry.snmp_value === "object") {
      const item: Record<string, unknown> = {
        ...(entry.snmp_value as Record<string, unknown>),
        source: "SNMP Live",
      };
      const loc = String(item.locator || "").trim().toLowerCase();
      const idx = next.inventory.hardware.memory.findIndex(
        (d) => String(d.locator || "").trim().toLowerCase() === loc
      );
      if (idx >= 0) {
        next.inventory.hardware.memory[idx] = { ...next.inventory.hardware.memory[idx], ...item };
      } else {
        next.inventory.hardware.memory.push(item);
      }
    } else if (entry.section === "firmware" && entry.snmp_value && typeof entry.snmp_value === "object") {
      const fw = entry.snmp_value as Record<string, unknown>;
      const newEntry: FirmwareEntry = {
        name: String(fw.name || entry.key),
        version: String(fw.version || ""),
        component: fw.component ? String(fw.component) : null,
        source: "SNMP Live (CPQHOST)",
      };
      const idx = next.inventory.firmware.findIndex(
        (f) => f.name.trim().toLowerCase() === newEntry.name.trim().toLowerCase()
      );
      if (idx >= 0) {
        next.inventory.firmware[idx] = newEntry;
      } else {
        next.inventory.firmware.push(newEntry);
      }
    } else if (entry.section === "iml" && entry.snmp_value && typeof entry.snmp_value === "object") {
      const sev = entry.snmp_value as Record<string, unknown>;
      const severity = (["Critical", "Caution", "Repaired", "Informational"].includes(
        String(sev.severity)
      )
        ? String(sev.severity)
        : "Informational") as AhsEvent["severity"];
      const snmpEventId = sev.event_number;
      const snmpMsgNorm = normMsg(String(sev.message || ""));
      const matchIdx = next.events.findIndex(
        (ev) =>
          ev.source === "IML" &&
          ((snmpEventId !== undefined &&
            snmpEventId !== null &&
            String(ev.raw_ref?.event_id ?? "") === String(snmpEventId)) ||
            (snmpMsgNorm.length > 0 && normMsg(ev.message) === snmpMsgNorm))
      );

      if (matchIdx >= 0 && (entry.transition === "fail_to_ok" || entry.transition === "ok_to_fail")) {
        const current = next.events[matchIdx];
        next.events[matchIdx] = {
          ...current,
          severity,
          repaired: severity === "Repaired",
          timestamp: (sev.last_seen || current.timestamp) as string | null,
          raw_ref: {
            ...current.raw_ref,
            source_mode: "SNMP Live",
            snmp_transition: entry.transition,
            checked_at: comparison.snmp_checked_at,
          },
        };
      } else {
        const evId = `snmp-iml-${String(snmpEventId ?? entry.key)}`;
        if (!next.events.some((ev) => ev.id === evId)) {
          const added: AhsEvent = {
            id: evId,
            source: "IML",
            timestamp: (sev.last_seen || sev.first_seen || null) as string | null,
            timestamp_raw: (sev.last_seen || sev.first_seen || null) as string | null,
            severity,
            event_class: String(sev.event_class || "System"),
            message: String(sev.message || entry.label),
            repaired: severity === "Repaired",
            repeat_count: Number(sev.count) || 1,
            raw_ref: {
              source_mode: "SNMP Live",
              event_id: snmpEventId,
              transition: entry.transition,
              checked_at: comparison.snmp_checked_at,
            },
          };
          next.events.unshift(added);
        }
      }
    }

    applied.push({
      id: entry.id,
      section: entry.section,
      label: entry.label,
      status: entry.status,
      transition: entry.transition,
      ahs_value: summarizeValueForExport(entry.ahs_value),
      snmp_value: summarizeValueForExport(entry.snmp_value),
    });
  }

  next.events.sort((a, b) => (b.timestamp || "").localeCompare(a.timestamp || ""));
  next.summary = rebuildSummaryFromEvents(next.events, hwOkToFail, comparison.snmp_checked_at);

  next.snmp_enrichment = {
    checked_at: comparison.snmp_checked_at,
    version_used: comparison.version_used,
    applied_count: applied.length,
    fail_to_ok: failToOk,
    ok_to_fail: okToFail,
    new_events: newEvents,
    applied_entries: applied,
  };

  return next;
}
