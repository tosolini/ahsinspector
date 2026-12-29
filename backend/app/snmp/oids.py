"""HPE iLO / Compaq Insight Manager SNMP OID catalog and enum decoders."""

from __future__ import annotations

import re
from datetime import datetime, timezone

# Standard MIB-II System scalars
OID_SYS_DESCR = "1.3.6.1.2.1.1.1.0"
OID_SYS_OBJECT_ID = "1.3.6.1.2.1.1.2.0"
OID_SYS_UPTIME = "1.3.6.1.2.1.1.3.0"
OID_SYS_NAME = "1.3.6.1.2.1.1.5.0"

# CPQSINFO-MIB scalars (1.3.6.1.4.1.232.2.2.*)
OID_SYS_SERIAL = "1.3.6.1.4.1.232.2.2.2.1.0"
OID_SYS_PRODUCT_ID = "1.3.6.1.4.1.232.2.2.2.6.0"
OID_SYS_MODEL = "1.3.6.1.4.1.232.2.2.4.2.0"

# CPQSM2-MIB iLO controller scalars (1.3.6.1.4.1.232.9.2.2.*)
OID_ILO_ROM_DATE = "1.3.6.1.4.1.232.9.2.2.1.0"
OID_ILO_ROM_VER = "1.3.6.1.4.1.232.9.2.2.2.0"
OID_ILO_SELF_TEST = "1.3.6.1.4.1.232.9.2.2.6.0"
OID_ILO_SERIAL = "1.3.6.1.4.1.232.9.2.2.15.0"
OID_ILO_MODEL = "1.3.6.1.4.1.232.9.2.2.21.0"

# CPQHLTH-MIB global & subsystem conditions
OID_HEALTH_GLOBAL = "1.3.6.1.4.1.232.6.1.3.0"
OID_HEALTH_THERMAL = "1.3.6.1.4.1.232.6.2.6.1.0"
OID_HEALTH_TEMP_STATUS = "1.3.6.1.4.1.232.6.2.6.3.0"
OID_HEALTH_FAN_STATUS = "1.3.6.1.4.1.232.6.2.6.4.0"
OID_HEALTH_PSU_COND = "1.3.6.1.4.1.232.6.2.9.1.0"

# Table base OIDs (verified against real iLO 4 2.82 ProLiant DL380p Gen8)
OID_CPU_TABLE = "1.3.6.1.4.1.232.1.2.2.1.1"
OID_SA_CTRL_TABLE = "1.3.6.1.4.1.232.3.2.2.1.1"
OID_SA_PHY_DRV_TABLE = "1.3.6.1.4.1.232.3.2.5.1.1"
OID_PSU_TABLE = "1.3.6.1.4.1.232.6.2.9.3.1"
OID_IML_TABLE = "1.3.6.1.4.1.232.6.2.11.3.1"
OID_DIMM_TABLE = "1.3.6.1.4.1.232.6.2.14.13.1"
OID_FW_TABLE = "1.3.6.1.4.1.232.11.2.14.1.1"
OID_NIC_TABLE = "1.3.6.1.4.1.232.18.2.3.1.1"

# Columns we actually need per table (avoids walking unnecessary counters)
CPU_COLS: tuple[int, ...] = (1, 3, 4, 6, 15, 25)
SA_CTRL_COLS: tuple[int, ...] = (1, 2, 3, 6, 15, 20)
SA_PHY_DRV_COLS: tuple[int, ...] = (1, 2, 3, 4, 6, 37, 45, 51, 64, 70)
PSU_COLS: tuple[int, ...] = (2, 3, 4, 5, 6, 7, 8, 10, 11, 14, 16)
DIMM_COLS: tuple[int, ...] = (1, 6, 9, 10, 13, 14, 19, 20)
FW_COLS: tuple[int, ...] = (1, 4, 5, 6, 8)
NIC_COLS: tuple[int, ...] = (1, 4, 10, 11, 12, 13, 14, 32, 39, 41, 43)
IML_COLS: tuple[int, ...] = (1, 2, 3, 4, 5, 6, 7, 8)

CONDITION_MAP: dict[int, str] = {
    1: "Unknown",
    2: "OK",
    3: "Degraded",
    4: "Critical",
}

IML_SEVERITY_MAP: dict[int, str] = {
    2: "Informational",
    6: "Repaired",
    9: "Caution",
    15: "Critical",
}

IML_CLASS_MAP: dict[int, str] = {
    1: "System",
    2: "System",
    3: "System",
    4: "System",
    5: "Network",
    6: "Thermal",
    7: "Thermal",
    8: "Thermal",
    9: "Power",
    10: "Power",
    11: "Power",
    12: "Power",
    13: "POST",
    14: "Storage",
    15: "Memory",
    16: "POST",
    17: "POST",
    18: "Maintenance",
    19: "POST",
    20: "Configuration",
    21: "iLO",
}

DIMM_STATUS_MAP: dict[int, str] = {
    1: "Other",
    2: "Not Present",
    3: "Present",
    4: "Good (In Use)",
    5: "Good (Spare)",
    6: "Good (Partially In Use)",
    7: "Good (Disabled)",
    8: "Failed",
    9: "Training Failure",
    10: "Invalid",
    11: "Uncorrectable Error",
}

PSU_STATUS_MAP: dict[int, str] = {
    1: "OK",
    2: "General Failure",
    3: "BIST Failure",
    4: "Fan Failure",
    5: "Temperature Failure",
    6: "Interlock Open",
    7: "EPROM Failed",
    8: "Vref Failed",
    9: "DAC Failed",
    10: "RAM Test Failed",
    11: "Voltage Channel Failed",
    12: "ORring Diode Failed",
    13: "Brownout",
    14: "Giveup on Startup",
    15: "NVRAM Invalid",
    16: "Calibration Table Invalid",
    17: "No Power Input",
}

SA_CTRL_MODEL_MAP: dict[int, str] = {
    38: "Smart Array P410",
    39: "Smart Array P410i",
    48: "Smart Array P420",
    49: "Smart Array P420i",
    50: "Smart Array P421",
    51: "Smart Array P220i",
    52: "Smart Array P222",
    53: "Smart Array B320i",
    54: "Smart Array P822",
    55: "Smart Array P721m",
    56: "Smart Array B120i",
    61: "Smart Array P430",
    62: "Smart Array P431",
    63: "Smart Array P830",
    64: "Smart Array P830i",
    67: "Smart Array P440",
    68: "Smart Array P440ar",
    69: "Smart Array P441",
    70: "Smart Array P840",
    71: "Smart Array P840ar",
    72: "Smart Array P841",
    73: "Smart HBA H240",
    74: "Smart HBA H240ar",
    75: "Smart HBA H240nr",
    76: "Smart HBA H241",
    77: "Smart HBA H244br",
    98: "Smart Array P408i-a SR Gen10",
    120: "HPE MR408i-o Gen11",
}

ILO_MODEL_MAP: dict[int, str] = {
    6: "iLO",
    7: "iLO 2",
    8: "iLO 2",
    9: "iLO 3",
    10: "iLO 4",
    11: "iLO 5",
    12: "iLO 6",
    13: "iLO 7",
}


def decode_condition(code: int | None) -> str:
    if code is None:
        return "Unknown"
    return CONDITION_MAP.get(int(code), f"Code {code}")


def infer_ilo_generation_from_snmp(
    sys_descr: str | None,
    sys_object_id: str | None,
    ilo_model_code: int | None = None,
) -> str:
    if ilo_model_code in ILO_MODEL_MAP:
        return ILO_MODEL_MAP[ilo_model_code]
    if sys_descr:
        m = re.search(r"Integrated Lights-Out\s*(\d+)|\biLO\s*(\d+)\b", sys_descr, re.IGNORECASE)
        if m:
            num = m.group(1) or m.group(2)
            return f"iLO {num}"
    if sys_object_id:
        clean_oid = sys_object_id.strip(".")
        if clean_oid.endswith(".232.9.4.10"):
            return "iLO 4"
        if clean_oid.endswith(".232.9.4.11"):
            return "iLO 5"
        if clean_oid.endswith(".232.9.4.12"):
            return "iLO 6"
    return "Unknown"


def format_timeticks(ticks: int | None) -> str | None:
    if ticks is None:
        return None
    total_seconds = max(0, int(ticks) // 100)
    days, rem = divmod(total_seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, seconds = divmod(rem, 60)
    if days > 0:
        return f"{days}d {hours:02d}:{minutes:02d}:{seconds:02d}"
    return f"{hours:02d}:{minutes:02d}:{seconds:02d}"


def decode_hpe_event_time(raw: bytes | None) -> str | None:
    """Decode HPE 6-byte Event Log timestamp (YYYY BE, MM, DD, HH, MM[, SS])."""
    if not raw or len(raw) < 5:
        return None
    year = (raw[0] << 8) | raw[1]
    month, day, hour, minute = raw[2], raw[3], raw[4], raw[5] if len(raw) >= 6 else 0
    if year < 1990 or year > 2100 or not (1 <= month <= 12) or not (1 <= day <= 31):
        return None
    try:
        dt = datetime(year, month, day, min(hour, 23), min(minute, 59), tzinfo=timezone.utc)
        return dt.isoformat().replace("+00:00", "Z")
    except ValueError:
        return None


def decode_mac_bytes(raw: bytes | None) -> str | None:
    if not raw or len(raw) != 6 or raw == b"\x00" * 6:
        return None
    return ":".join(f"{b:02X}" for b in raw)
