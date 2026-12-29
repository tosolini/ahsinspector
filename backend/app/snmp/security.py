"""Target validation and CIDR/host access controls for live SNMP checks."""

from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Iterable

IpAddr = ipaddress.IPv4Address | ipaddress.IPv6Address
IpNet = ipaddress.IPv4Network | ipaddress.IPv6Network

DEFAULT_PRIVATE_CIDRS: tuple[IpNet, ...] = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
)


def _parse_csv(raw: str) -> list[str]:
    return [item.strip() for item in raw.split(",") if item.strip()]


def _parse_cidrs(items: Iterable[str], label: str) -> list[IpNet]:
    nets: list[IpNet] = []
    for item in items:
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError as exc:
            raise ValueError(f"Invalid CIDR entry in {label}: '{item}'") from exc
    return nets


def _normalize_ip(ip: IpAddr) -> IpAddr:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _matches_any_cidr(ip: IpAddr, nets: Iterable[IpNet]) -> bool:
    norm = _normalize_ip(ip)
    return any(norm in net for net in nets)


def _is_special_disallowed(ip: IpAddr) -> bool:
    norm = _normalize_ip(ip)
    return bool(
        norm.is_loopback
        or norm.is_link_local
        or norm.is_multicast
        or norm.is_unspecified
        or norm.is_reserved
    )


def validate_snmp_target(
    target: str,
    *,
    allowed_cidrs_raw: str = "",
    allowed_hosts_raw: str = "",
    blocked_cidrs_raw: str = "",
    resolve_dns: bool = True,
) -> str:
    """Validate an SNMP target IP or hostname against safety and policy controls.

    Policy:
    - If `blocked_cidrs_raw` contains `ALL`, every target is rejected.
    - Hostnames must be valid RFC-style DNS labels; IPs are parsed via `ipaddress`.
    - Explicit `blocked_cidrs_raw` entries always win and reject matching IPs.
    - Special addresses (loopback, link-local, multicast, unspecified, reserved)
      are rejected unless explicitly listed in `allowed_hosts_raw` or matched by
      an explicit `allowed_cidrs_raw` rule.
    - When `allowed_cidrs_raw` is empty, any RFC1918 private IP (10/8, 172.16/12,
      192.168/16) is allowed (plus anything explicitly in `allowed_hosts_raw`).
    - When `allowed_cidrs_raw` is non-empty, only IPs matching those CIDRs (or
      explicit `allowed_hosts_raw`) are allowed.

    Returns the resolved IP string suitable for SNMP UDP transport.
    """
    clean_target = target.strip()
    if not clean_target:
        raise ValueError("SNMP target host is required.")

    blocked_tokens = _parse_csv(blocked_cidrs_raw)
    if any(tok.upper() == "ALL" for tok in blocked_tokens):
        raise PermissionError("All SNMP targets are blocked by server policy (SNMP_BLOCKED_CIDRS=ALL).")

    allowed_hosts = {h.lower() for h in _parse_csv(allowed_hosts_raw)}
    blocked_nets = _parse_cidrs(blocked_tokens, "SNMP_BLOCKED_CIDRS")

    allowed_tokens = _parse_csv(allowed_cidrs_raw)
    if any(tok.upper() == "ALL" for tok in allowed_tokens):
        explicit_allow_all = True
        allowed_nets: list[IpNet] = []
    else:
        explicit_allow_all = False
        allowed_nets = _parse_cidrs(allowed_tokens, "SNMP_ALLOWED_CIDRS")

    # Determine literal IP vs DNS hostname
    literal_ip: IpAddr | None = None
    try:
        literal_ip = ipaddress.ip_address(clean_target)
    except ValueError:
        if not _HOSTNAME_RE.match(clean_target):
            raise ValueError(f"Invalid SNMP target host: '{clean_target}'")

    is_explicit_host = clean_target.lower() in allowed_hosts

    if literal_ip is not None:
        resolved_ips: list[IpAddr] = [literal_ip]
    elif resolve_dns:
        try:
            infos = socket.getaddrinfo(clean_target, None, type=socket.SOCK_DGRAM)
        except socket.gaierror as exc:
            raise ValueError(f"Could not resolve SNMP target hostname '{clean_target}'.") from exc
        resolved_ips = []
        seen: set[str] = set()
        for info in infos:
            addr_str = info[4][0]
            if addr_str in seen:
                continue
            seen.add(addr_str)
            try:
                resolved_ips.append(ipaddress.ip_address(addr_str))
            except ValueError:
                continue
        if not resolved_ips:
            raise ValueError(f"No IP addresses resolved for '{clean_target}'.")
    else:
        if is_explicit_host:
            return clean_target
        raise PermissionError(f"Hostname '{clean_target}' could not be validated without DNS resolution.")

    for ip in resolved_ips:
        if _matches_any_cidr(ip, blocked_nets):
            raise PermissionError(f"Target IP {ip} is blocked by SNMP_BLOCKED_CIDRS.")

        in_explicit_allow = (
            is_explicit_host
            or str(ip).lower() in allowed_hosts
            or (allowed_nets and _matches_any_cidr(ip, allowed_nets))
        )

        if _is_special_disallowed(ip) and not in_explicit_allow:
            raise PermissionError(
                f"Target IP {ip} is a reserved/loopback/link-local address and is not allowed."
            )

        if explicit_allow_all:
            continue

        if allowed_nets:
            if not in_explicit_allow:
                raise PermissionError(
                    f"Target IP {ip} is outside SNMP_ALLOWED_CIDRS and not in SNMP_ALLOWED_HOSTS."
                )
        else:
            # Empty SNMP_ALLOWED_CIDRS -> default allows RFC1918 private subnets + explicit hosts
            if not in_explicit_allow and not _matches_any_cidr(ip, DEFAULT_PRIVATE_CIDRS):
                raise PermissionError(
                    f"Target IP {ip} is not in a private RFC1918 subnet "
                    "(add it to SNMP_ALLOWED_CIDRS or SNMP_ALLOWED_HOSTS to allow)."
                )

    return str(resolved_ips[0])
