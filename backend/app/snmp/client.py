"""Async pure-Python SNMP client (v1 / v2c / v3) for HPE iLO 4, 5, and 6."""

from __future__ import annotations

import time
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from pysnmp.hlapi.v3arch.asyncio import (
    CommunityData,
    ContextData,
    ObjectIdentity,
    ObjectType,
    SnmpEngine,
    UdpTransportTarget,
    UsmUserData,
    bulk_cmd,
    get_cmd,
    next_cmd,
    usm3DESEDEPrivProtocol,
    usmAesCfb128Protocol,
    usmAesCfb192Protocol,
    usmAesCfb256Protocol,
    usmDESPrivProtocol,
    usmHMAC128SHA224AuthProtocol,
    usmHMAC192SHA256AuthProtocol,
    usmHMAC256SHA384AuthProtocol,
    usmHMAC384SHA512AuthProtocol,
    usmHMACMD5AuthProtocol,
    usmHMACSHAAuthProtocol,
    usmNoAuthProtocol,
    usmNoPrivProtocol,
)
from pysnmp.proto.rfc1905 import EndOfMibView, NoSuchInstance, NoSuchObject

from app.models.snmp import (
    SnmpCredentials,
    SnmpImlEvent,
    SnmpProbeStatus,
    SnmpScope,
    SnmpSnapshot,
    SnmpTestResponse,
    SnmpVersion,
)
from app.snmp.oids import (
    CPU_COLS,
    DIMM_COLS,
    DIMM_STATUS_MAP,
    FW_COLS,
    IML_CLASS_MAP,
    IML_COLS,
    IML_SEVERITY_MAP,
    NIC_COLS,
    OID_CPU_TABLE,
    OID_DIMM_TABLE,
    OID_FW_TABLE,
    OID_HEALTH_FAN_STATUS,
    OID_HEALTH_GLOBAL,
    OID_HEALTH_PSU_COND,
    OID_HEALTH_TEMP_STATUS,
    OID_HEALTH_THERMAL,
    OID_ILO_MODEL,
    OID_ILO_ROM_DATE,
    OID_ILO_ROM_VER,
    OID_ILO_SELF_TEST,
    OID_ILO_SERIAL,
    OID_IML_TABLE,
    OID_NIC_TABLE,
    OID_PSU_TABLE,
    OID_SA_CTRL_TABLE,
    OID_SA_PHY_DRV_TABLE,
    OID_SYS_DESCR,
    OID_SYS_MODEL,
    OID_SYS_NAME,
    OID_SYS_OBJECT_ID,
    OID_SYS_PRODUCT_ID,
    OID_SYS_SERIAL,
    OID_SYS_UPTIME,
    PSU_COLS,
    PSU_STATUS_MAP,
    SA_CTRL_COLS,
    SA_CTRL_MODEL_MAP,
    SA_PHY_DRV_COLS,
    decode_condition,
    decode_hpe_event_time,
    decode_mac_bytes,
    format_timeticks,
    infer_ilo_generation_from_snmp,
)

_AUTH_PROTOS = {
    "none": usmNoAuthProtocol,
    "md5": usmHMACMD5AuthProtocol,
    "sha": usmHMACSHAAuthProtocol,
    "sha224": usmHMAC128SHA224AuthProtocol,
    "sha256": usmHMAC192SHA256AuthProtocol,
    "sha384": usmHMAC256SHA384AuthProtocol,
    "sha512": usmHMAC384SHA512AuthProtocol,
}

_PRIV_PROTOS = {
    "none": usmNoPrivProtocol,
    "des": usmDESPrivProtocol,
    "aes": usmAesCfb128Protocol,
    "aes192": usmAesCfb192Protocol,
    "aes256": usmAesCfb256Protocol,
}

_UNSET_SENTINELS = (NoSuchObject, NoSuchInstance, EndOfMibView)


def _build_auth_data(creds: SnmpCredentials) -> CommunityData | UsmUserData:
    if creds.version == "1":
        return CommunityData(creds.community or "public", mpModel=0)
    if creds.version == "2c":
        return CommunityData(creds.community or "public", mpModel=1)
    # SNMPv3 USM
    if not creds.username.strip():
        raise ValueError("SNMPv3 requires a username.")
    auth_proto = _AUTH_PROTOS.get(creds.auth_protocol, usmNoAuthProtocol)
    priv_proto = _PRIV_PROTOS.get(creds.priv_protocol, usmNoPrivProtocol)
    if creds.auth_protocol != "none" and not creds.auth_key:
        raise ValueError("SNMPv3 auth_key is required when auth_protocol is enabled.")
    if creds.priv_protocol != "none":
        if creds.auth_protocol == "none":
            raise ValueError("SNMPv3 privacy requires authentication to be enabled.")
        if not creds.priv_key:
            raise ValueError("SNMPv3 priv_key is required when priv_protocol is enabled.")
    return UsmUserData(
        userName=creds.username.strip(),
        authKey=creds.auth_key or None,
        privKey=creds.priv_key or None,
        authProtocol=auth_proto,
        privProtocol=priv_proto,
    )


def _classify_error(err_ind: Any) -> tuple[str, str]:
    msg = str(err_ind)
    low = msg.lower()
    if "timeout" in low or "no snmp response" in low:
        return "timeout", "No SNMP response received before timeout (check UDP/161, firewall, or community string)."
    if any(k in low for k in ("wrong digest", "decryption", "unknown user", "authorization", "authentication", "notintimewindow")):
        return "auth_error", "SNMP authentication or privacy verification failed."
    if "unsupported" in low:
        return "unsupported", "SNMP version or security mode is not supported by the target."
    return "error", "SNMP request failed."


def _val_to_str(val: Any) -> str | None:
    if val is None or isinstance(val, _UNSET_SENTINELS):
        return None
    if hasattr(val, "asOctets"):
        raw = bytes(val.asOctets())
        text = raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()
        return text or None
    text = str(val).strip()
    return text or None


def _val_to_bytes(val: Any) -> bytes | None:
    if val is None or isinstance(val, _UNSET_SENTINELS):
        return None
    if hasattr(val, "asOctets"):
        return bytes(val.asOctets())
    return None


def _val_to_int(val: Any) -> int | None:
    if val is None or isinstance(val, _UNSET_SENTINELS):
        return None
    try:
        return int(val)
    except Exception:
        return None


def _val_to_oid_str(val: Any) -> str | None:
    if val is None or isinstance(val, _UNSET_SENTINELS):
        return None
    return str(val).strip(".") or None


async def _snmp_get(
    engine: SnmpEngine,
    auth: CommunityData | UsmUserData,
    target: UdpTransportTarget,
    oids: list[str],
) -> tuple[dict[str, Any], str | None, str | None]:
    if not oids:
        return {}, None, None
    err_ind, err_stat, _err_idx, var_binds = await get_cmd(
        engine,
        auth,
        target,
        ContextData(),
        *[ObjectType(ObjectIdentity(oid)) for oid in oids],
    )
    if err_ind:
        kind, msg = _classify_error(err_ind)
        return {}, kind, msg
    if err_stat:
        # On SNMPv1, one missing scalar causes noSuchName for the batch; caller may fall back
        return {}, "unsupported", str(err_stat.prettyPrint())
    out: dict[str, Any] = {}
    for oid_obj, val in var_binds:
        if isinstance(val, _UNSET_SENTINELS):
            continue
        out[str(oid_obj).strip(".")] = val
    return out, None, None


async def _snmp_get_lenient(
    engine: SnmpEngine,
    auth: CommunityData | UsmUserData,
    target: UdpTransportTarget,
    oids: list[str],
) -> tuple[dict[str, Any], str | None, str | None]:
    """Batch GET with per-OID fallback when SNMPv1 returns noSuchName."""
    data, kind, msg = await _snmp_get(engine, auth, target, oids)
    if kind != "unsupported" or len(oids) <= 1:
        return data, kind, msg
    merged: dict[str, Any] = {}
    for oid in oids:
        single, s_kind, s_msg = await _snmp_get(engine, auth, target, [oid])
        if s_kind in ("timeout", "auth_error"):
            return {}, s_kind, s_msg
        merged.update(single)
    return merged, None, None


async def _walk_column(
    engine: SnmpEngine,
    auth: CommunityData | UsmUserData,
    target: UdpTransportTarget,
    base_oid: str,
    version: SnmpVersion,
    max_rows: int,
) -> tuple[dict[str, Any], str | None, str | None]:
    """Walk a single SNMP column OID and return `{instance_suffix: value}`."""
    prefix = base_oid.strip(".") + "."
    out: dict[str, Any] = {}
    current_oid = base_oid.strip(".")
    ctx = ContextData()
    use_bulk = version in ("2c", "3")

    while len(out) < max_rows:
        if use_bulk:
            err_ind, err_stat, _err_idx, var_binds = await bulk_cmd(
                engine,
                auth,
                target,
                ctx,
                0,
                min(25, max_rows - len(out)),
                ObjectType(ObjectIdentity(current_oid)),
            )
            if err_ind:
                kind, msg = _classify_error(err_ind)
                return out, kind, msg
            if err_stat:
                use_bulk = False
                continue
        else:
            err_ind, err_stat, _err_idx, var_binds = await next_cmd(
                engine,
                auth,
                target,
                ctx,
                ObjectType(ObjectIdentity(current_oid)),
            )
            if err_ind:
                kind, msg = _classify_error(err_ind)
                return out, kind, msg
            if err_stat:
                return out, None, None

        if not var_binds:
            break

        advanced = False
        for oid_obj, val in var_binds:
            oid_str = str(oid_obj).strip(".")
            if isinstance(val, EndOfMibView) or not oid_str.startswith(prefix):
                return out, None, None
            suffix = oid_str[len(prefix) :]
            if oid_str == current_oid:
                return out, None, None
            current_oid = oid_str
            advanced = True
            if not isinstance(val, _UNSET_SENTINELS):
                out[suffix] = val
            if len(out) >= max_rows:
                break

        if not advanced:
            break

    return out, None, None


async def _walk_table(
    engine: SnmpEngine,
    auth: CommunityData | UsmUserData,
    target: UdpTransportTarget,
    base_oid: str,
    columns: tuple[int, ...],
    version: SnmpVersion,
    max_rows: int,
) -> tuple[dict[str, dict[int, Any]], str | None, str | None]:
    """Fetch selected columns of an SNMP table grouped by instance suffix."""
    rows: dict[str, dict[int, Any]] = defaultdict(dict)
    for col in columns:
        col_oid = f"{base_oid}.{col}"
        col_vals, err_kind, err_msg = await _walk_column(
            engine, auth, target, col_oid, version, max_rows=max_rows
        )
        if err_kind in ("timeout", "auth_error"):
            return {}, err_kind, err_msg
        for suffix, val in col_vals.items():
            rows[suffix][col] = val
    return dict(rows), None, None


async def test_snmp_connection(
    target_ip: str,
    port: int,
    credentials: SnmpCredentials,
    timeout: float = 3.0,
    retries: int = 1,
) -> SnmpTestResponse:
    """Perform a lightweight identity GET probe against an HPE iLO target."""
    t0 = time.monotonic()
    engine = SnmpEngine()
    try:
        auth = _build_auth_data(credentials)
        transport = await UdpTransportTarget.create((target_ip, port), timeout=timeout, retries=retries)
        oids = [
            OID_SYS_DESCR,
            OID_SYS_OBJECT_ID,
            OID_SYS_UPTIME,
            OID_SYS_NAME,
            OID_ILO_ROM_VER,
            OID_ILO_MODEL,
            OID_SYS_MODEL,
        ]
        vals, err_kind, err_msg = await _snmp_get_lenient(engine, auth, transport, oids)
        latency_ms = int((time.monotonic() - t0) * 1000)

        if err_kind:
            return SnmpTestResponse(
                reachable=False,
                latency_ms=latency_ms,
                error_kind=err_kind,  # type: ignore[arg-type]
                error_message=err_msg,
            )

        sys_descr = _val_to_str(vals.get(OID_SYS_DESCR))
        sys_oid = _val_to_oid_str(vals.get(OID_SYS_OBJECT_ID))
        sys_name_raw = _val_to_str(vals.get(OID_SYS_NAME))
        sys_name = sys_name_raw.rstrip(".") if sys_name_raw else None
        sys_uptime = format_timeticks(_val_to_int(vals.get(OID_SYS_UPTIME)))
        ilo_fw = _val_to_str(vals.get(OID_ILO_ROM_VER))
        ilo_model_code = _val_to_int(vals.get(OID_ILO_MODEL))
        server_model = _val_to_str(vals.get(OID_SYS_MODEL))
        ilo_gen = infer_ilo_generation_from_snmp(sys_descr, sys_oid, ilo_model_code)

        return SnmpTestResponse(
            reachable=bool(vals),
            latency_ms=latency_ms,
            version_used=credentials.version,
            sys_descr=sys_descr,
            sys_name=sys_name,
            sys_object_id=sys_oid,
            sys_uptime=sys_uptime,
            ilo_generation=ilo_gen,
            ilo_firmware_version=ilo_fw,
            server_model=server_model,
            error_kind=None if vals else "unsupported",
            error_message=None if vals else "SNMP target responded but returned no standard MIB-II OIDs.",
        )
    except ValueError as exc:
        return SnmpTestResponse(reachable=False, error_kind="error", error_message=str(exc))
    except Exception:
        return SnmpTestResponse(
            reachable=False,
            error_kind="network",
            error_message="SNMP transport error while communicating with target.",
        )
    finally:
        engine.close_dispatcher()


async def collect_snmp_snapshot(
    target_ip: str,
    port: int,
    credentials: SnmpCredentials,
    scope: SnmpScope,
    timeout: float = 3.0,
    retries: int = 1,
    max_walk_rows: int = 250,
) -> SnmpSnapshot:
    """Collect a normalized live HPE iLO snapshot over SNMP."""
    checked_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    metadata: dict[str, Any] = {}
    ilo_status: dict[str, Any] = {}
    hardware: dict[str, list[dict[str, Any]]] = {
        "cpus": [],
        "memory": [],
        "storage": [],
        "power_thermal": [],
        "nics": [],
    }
    firmware: list[dict[str, Any]] = []
    iml_events: list[SnmpImlEvent] = []
    probes: list[SnmpProbeStatus] = []
    warnings: list[str] = []

    engine = SnmpEngine()
    try:
        auth = _build_auth_data(credentials)
        transport = await UdpTransportTarget.create((target_ip, port), timeout=timeout, retries=retries)

        # 1. System / iLO Metadata
        if scope.system_ilo:
            oids = [
                OID_SYS_DESCR,
                OID_SYS_OBJECT_ID,
                OID_SYS_UPTIME,
                OID_SYS_NAME,
                OID_SYS_SERIAL,
                OID_SYS_PRODUCT_ID,
                OID_SYS_MODEL,
                OID_ILO_ROM_DATE,
                OID_ILO_ROM_VER,
                OID_ILO_SELF_TEST,
                OID_ILO_SERIAL,
                OID_ILO_MODEL,
            ]
            vals, err_kind, err_msg = await _snmp_get_lenient(engine, auth, transport, oids)
            if err_kind:
                probes.append(SnmpProbeStatus(group="system_ilo", status=err_kind, note=err_msg))  # type: ignore[arg-type]
                if err_kind in ("timeout", "auth_error"):
                    raise ConnectionError(err_msg or err_kind)
            else:
                sys_descr = _val_to_str(vals.get(OID_SYS_DESCR))
                sys_oid = _val_to_oid_str(vals.get(OID_SYS_OBJECT_ID))
                hostname = _val_to_str(vals.get(OID_SYS_NAME))
                ilo_fw = _val_to_str(vals.get(OID_ILO_ROM_VER))
                ilo_fw_date = _val_to_str(vals.get(OID_ILO_ROM_DATE))
                ilo_model_code = _val_to_int(vals.get(OID_ILO_MODEL))
                ilo_gen = infer_ilo_generation_from_snmp(sys_descr, sys_oid, ilo_model_code)
                metadata = {
                    "hostname": hostname.rstrip(".") if hostname else None,
                    "server_model": _val_to_str(vals.get(OID_SYS_MODEL)),
                    "serial_number": _val_to_str(vals.get(OID_SYS_SERIAL)),
                    "product_id": _val_to_str(vals.get(OID_SYS_PRODUCT_ID)),
                    "ilo_generation": ilo_gen,
                    "ilo_firmware_version": ilo_fw,
                    "ilo_firmware_date": ilo_fw_date,
                    "sys_descr": sys_descr,
                    "uptime": format_timeticks(_val_to_int(vals.get(OID_SYS_UPTIME))),
                }
                ilo_status["generation"] = ilo_gen
                ilo_status["firmware_version"] = ilo_fw
                self_test = _val_to_int(vals.get(OID_ILO_SELF_TEST))
                if self_test is not None:
                    ilo_status["self_test_errors"] = self_test
                probes.append(
                    SnmpProbeStatus(
                        group="system_ilo",
                        status="ok" if vals else "empty",
                        items_found=len(vals),
                    )
                )

        # 2. Global & Subsystem Health
        if scope.health:
            health_oids = [
                OID_HEALTH_GLOBAL,
                OID_HEALTH_THERMAL,
                OID_HEALTH_TEMP_STATUS,
                OID_HEALTH_FAN_STATUS,
                OID_HEALTH_PSU_COND,
            ]
            vals, err_kind, err_msg = await _snmp_get_lenient(engine, auth, transport, health_oids)
            if err_kind:
                probes.append(SnmpProbeStatus(group="health", status=err_kind, note=err_msg))  # type: ignore[arg-type]
            else:
                panel: dict[str, str] = {}
                global_cond = decode_condition(_val_to_int(vals.get(OID_HEALTH_GLOBAL)))
                if OID_HEALTH_FAN_STATUS in vals:
                    panel["fan"] = decode_condition(_val_to_int(vals.get(OID_HEALTH_FAN_STATUS)))
                if OID_HEALTH_PSU_COND in vals:
                    panel["psu"] = decode_condition(_val_to_int(vals.get(OID_HEALTH_PSU_COND)))
                if OID_HEALTH_TEMP_STATUS in vals:
                    panel["thermal"] = decode_condition(_val_to_int(vals.get(OID_HEALTH_TEMP_STATUS)))
                elif OID_HEALTH_THERMAL in vals:
                    panel["thermal"] = decode_condition(_val_to_int(vals.get(OID_HEALTH_THERMAL)))
                ilo_status["health_status"] = global_cond
                ilo_status["health_panel"] = panel
                probes.append(
                    SnmpProbeStatus(
                        group="health",
                        status="ok" if vals else "empty",
                        items_found=len(vals),
                    )
                )

        # 3. CPUs & Memory DIMMs
        if scope.cpus_memory:
            cpu_rows, c_err, c_msg = await _walk_table(
                engine, auth, transport, OID_CPU_TABLE, CPU_COLS, credentials.version, max_walk_rows
            )
            for idx, cols in sorted(cpu_rows.items()):
                name = _val_to_str(cols.get(3))
                if not name:
                    continue
                status_code = _val_to_int(cols.get(6))
                hardware["cpus"].append(
                    {
                        "socket": f"Proc {int(idx) + 1}" if idx.isdigit() else idx,
                        "model": name,
                        "max_speed_mhz": _val_to_int(cols.get(4)),
                        "cores": _val_to_int(cols.get(15)),
                        "threads": _val_to_int(cols.get(25)),
                        "status": decode_condition(status_code),
                    }
                )

            dimm_rows, d_err, d_msg = await _walk_table(
                engine, auth, transport, OID_DIMM_TABLE, DIMM_COLS, credentials.version, max_walk_rows
            )
            for _idx, cols in sorted(dimm_rows.items()):
                size_kb = _val_to_int(cols.get(6)) or 0
                if size_kb <= 0:
                    continue
                locator = _val_to_str(cols.get(13))
                status_code = _val_to_int(cols.get(19))
                cond_code = _val_to_int(cols.get(20))
                hardware["memory"].append(
                    {
                        "locator": " ".join(locator.split()) if locator else None,
                        "size_mb": size_kb // 1024,
                        "speed_mts": _val_to_int(cols.get(14)),
                        "manufacturer": _val_to_str(cols.get(9)),
                        "part_number": _val_to_str(cols.get(10)),
                        "status": DIMM_STATUS_MAP.get(status_code or 0, f"Code {status_code}"),
                        "condition": decode_condition(cond_code),
                    }
                )

            cm_count = len(hardware["cpus"]) + len(hardware["memory"])
            cm_err = c_err or d_err
            probes.append(
                SnmpProbeStatus(
                    group="cpus_memory",
                    status=cm_err if (cm_err and cm_count == 0) else ("ok" if cm_count else "empty"),  # type: ignore[arg-type]
                    items_found=cm_count,
                    note=c_msg or d_msg,
                )
            )

        # 4. Storage (Smart Array Controllers & Physical Drives)
        if scope.storage:
            ctrl_rows, sc_err, sc_msg = await _walk_table(
                engine, auth, transport, OID_SA_CTRL_TABLE, SA_CTRL_COLS, credentials.version, max_walk_rows
            )
            for idx, cols in sorted(ctrl_rows.items()):
                model_code = _val_to_int(cols.get(2))
                fw = _val_to_str(cols.get(3))
                serial = _val_to_str(cols.get(15))
                location = _val_to_str(cols.get(20))
                if (model_code is None or model_code == 0) and not fw and not serial and not location:
                    continue
                ctrl_name = SA_CTRL_MODEL_MAP.get(model_code or -1, f"Smart Array (Code {model_code})")
                hardware["storage"].append(
                    {
                        "kind": "Controller",
                        "id": f"ctrl-{idx}",
                        "name": location or f"Controller {idx}",
                        "model": ctrl_name,
                        "firmware": fw,
                        "serial_number": serial,
                        "status": decode_condition(_val_to_int(cols.get(6))),
                    }
                )

            drv_rows, sd_err, sd_msg = await _walk_table(
                engine, auth, transport, OID_SA_PHY_DRV_TABLE, SA_PHY_DRV_COLS, credentials.version, max_walk_rows
            )
            for idx, cols in sorted(drv_rows.items()):
                model = _val_to_str(cols.get(3))
                location = _val_to_str(cols.get(64))
                if not model and not location:
                    continue
                size_mb = _val_to_int(cols.get(45))
                temp_c = _val_to_int(cols.get(70))
                cond = decode_condition(_val_to_int(cols.get(37)))
                hardware["storage"].append(
                    {
                        "kind": "Drive",
                        "id": f"drv-{idx}",
                        "name": location or f"Drive {idx}",
                        "model": model,
                        "firmware": _val_to_str(cols.get(4)),
                        "serial_number": _val_to_str(cols.get(51)),
                        "size_gb": round(size_mb / 1024, 1) if size_mb else None,
                        "temperature_c": temp_c if temp_c and temp_c > 0 else None,
                        "status": cond,
                    }
                )

            s_count = len(hardware["storage"])
            s_err = sc_err or sd_err
            note = sc_msg or sd_msg
            if s_count == 0 and not s_err:
                note = "No Smart Array rows returned (may require HPE AMS or Smart Array out-of-band telemetry)."
            probes.append(
                SnmpProbeStatus(
                    group="storage",
                    status=s_err if (s_err and s_count == 0) else ("ok" if s_count else "empty"),  # type: ignore[arg-type]
                    items_found=s_count,
                    note=note,
                )
            )
            if hardware["storage"]:
                worst = "OK"
                for item in hardware["storage"]:
                    if item.get("status") == "Critical":
                        worst = "Critical"
                        break
                    if item.get("status") == "Degraded":
                        worst = "Degraded"
                ilo_status.setdefault("health_panel", {})["storage"] = worst

        # 5. Power Supplies
        if scope.power_thermal:
            psu_rows, p_err, p_msg = await _walk_table(
                engine, auth, transport, OID_PSU_TABLE, PSU_COLS, credentials.version, max_walk_rows
            )
            for idx, cols in sorted(psu_rows.items()):
                present = _val_to_int(cols.get(3))
                if present == 2:  # notPresent
                    continue
                bay = _val_to_int(cols.get(2))
                cond = decode_condition(_val_to_int(cols.get(4)))
                status_code = _val_to_int(cols.get(5))
                hardware["power_thermal"].append(
                    {
                        "type": "Power Supply",
                        "bay": bay if bay is not None else idx,
                        "model": _val_to_str(cols.get(10)),
                        "part_number": _val_to_str(cols.get(16)) or _val_to_str(cols.get(10)),
                        "serial_number": _val_to_str(cols.get(11)),
                        "version": _val_to_str(cols.get(14)),
                        "power_used_w": _val_to_int(cols.get(6)),
                        "power_capacity_w": _val_to_int(cols.get(8)),
                        "condition": cond,
                        "status": PSU_STATUS_MAP.get(status_code or 0, cond),
                    }
                )
            p_count = len(hardware["power_thermal"])
            probes.append(
                SnmpProbeStatus(
                    group="power_thermal",
                    status=p_err if (p_err and p_count == 0) else ("ok" if p_count else "empty"),  # type: ignore[arg-type]
                    items_found=p_count,
                    note=p_msg,
                )
            )

        # 6. Network Interfaces
        if scope.nics:
            nic_rows, n_err, n_msg = await _walk_table(
                engine, auth, transport, OID_NIC_TABLE, NIC_COLS, credentials.version, max_walk_rows
            )
            for idx, cols in sorted(nic_rows.items()):
                mac = decode_mac_bytes(_val_to_bytes(cols.get(4)))
                name = _val_to_str(cols.get(39))
                if not name and not mac:
                    continue
                cond_code = _val_to_int(cols.get(14))
                hardware["nics"].append(
                    {
                        "id": idx,
                        "name": name or f"NIC {idx}",
                        "mac_address": mac,
                        "part_number": _val_to_str(cols.get(32)),
                        "firmware": _val_to_str(cols.get(41)),
                        "pci_location": _val_to_str(cols.get(43)),
                        "status": decode_condition(cond_code),
                    }
                )
            n_count = len(hardware["nics"])
            note = n_msg
            if n_count == 0 and not n_err:
                note = "No NIC rows returned (on some iLO 5/6 servers without AMS this table may be empty)."
            probes.append(
                SnmpProbeStatus(
                    group="nics",
                    status=n_err if (n_err and n_count == 0) else ("ok" if n_count else "empty"),  # type: ignore[arg-type]
                    items_found=n_count,
                    note=note,
                )
            )

        # 7. Firmware Table
        if scope.firmware:
            fw_rows, f_err, f_msg = await _walk_table(
                engine, auth, transport, OID_FW_TABLE, FW_COLS, credentials.version, max_walk_rows
            )
            for _idx, cols in sorted(fw_rows.items()):
                name = _val_to_str(cols.get(4))
                version = _val_to_str(cols.get(5))
                if name and version:
                    firmware.append(
                        {
                            "name": name,
                            "version": version,
                            "component": _val_to_str(cols.get(6)) or _val_to_str(cols.get(8)),
                            "source": "SNMP CPQHOST",
                        }
                    )
            f_count = len(firmware)
            probes.append(
                SnmpProbeStatus(
                    group="firmware",
                    status=f_err if (f_err and f_count == 0) else ("ok" if f_count else "empty"),  # type: ignore[arg-type]
                    items_found=f_count,
                    note=f_msg,
                )
            )

        # 8. Recent IML Events (always walk index col first so we fetch the NEWEST rows!)
        if scope.iml_recent:
            idx_vals, i_err, i_msg = await _walk_column(
                engine, auth, transport, f"{OID_IML_TABLE}.1", credentials.version, max_rows=5000
            )
            if i_err in ("timeout", "auth_error"):
                probes.append(
                    SnmpProbeStatus(group="iml_recent", status=i_err, items_found=0, note=i_msg)  # type: ignore[arg-type]
                )
            else:
                sorted_ids = sorted(
                    (int(k) for k in idx_vals.keys() if k.isdigit()),
                    reverse=True,
                )
                target_ids = sorted_ids[: max(1, max_walk_rows)]
                for ev_no in target_ids:
                    row_oids = [f"{OID_IML_TABLE}.{c}.{ev_no}" for c in IML_COLS if c != 1]
                    cols_map, r_err, r_msg = await _snmp_get_lenient(
                        engine, auth, transport, row_oids
                    )
                    if r_err in ("timeout", "auth_error"):
                        i_err, i_msg = r_err, r_msg
                        break
                    msg = _val_to_str(cols_map.get(f"{OID_IML_TABLE}.8.{ev_no}"))
                    if not msg:
                        continue
                    sev_code = _val_to_int(cols_map.get(f"{OID_IML_TABLE}.2.{ev_no}")) or 2
                    cls_code = _val_to_int(cols_map.get(f"{OID_IML_TABLE}.3.{ev_no}")) or 1
                    count = max(1, _val_to_int(cols_map.get(f"{OID_IML_TABLE}.5.{ev_no}")) or 1)
                    first_seen = decode_hpe_event_time(
                        _val_to_bytes(cols_map.get(f"{OID_IML_TABLE}.6.{ev_no}"))
                    )
                    last_seen = decode_hpe_event_time(
                        _val_to_bytes(cols_map.get(f"{OID_IML_TABLE}.7.{ev_no}"))
                    )
                    severity = IML_SEVERITY_MAP.get(sev_code, "Informational")
                    if "[repaired]" in msg.lower():
                        severity = "Repaired"
                    iml_events.append(
                        SnmpImlEvent(
                            event_number=ev_no,
                            severity=severity,  # type: ignore[arg-type]
                            event_class=IML_CLASS_MAP.get(cls_code, "System"),
                            count=count,
                            first_seen=first_seen,
                            last_seen=last_seen,
                            message=msg,
                        )
                    )
                iml_events.sort(key=lambda e: (e.last_seen or "", e.event_number), reverse=True)
                i_count = len(iml_events)
                note = i_msg
                if not note and len(sorted_ids) > len(target_ids):
                    note = f"Fetched newest {len(target_ids)} of {len(sorted_ids)} total IML entries."
                probes.append(
                    SnmpProbeStatus(
                        group="iml_recent",
                        status=i_err if (i_err and i_count == 0) else ("ok" if i_count else "empty"),  # type: ignore[arg-type]
                        items_found=i_count,
                        note=note,
                    )
                )
    finally:
        engine.close_dispatcher()

    return SnmpSnapshot(
        checked_at=checked_at,
        version_used=credentials.version,
        metadata=metadata,
        ilo_status=ilo_status,
        hardware=hardware,
        firmware=firmware,
        iml_events=iml_events,
        probes=probes,
        warnings=warnings,
    )
