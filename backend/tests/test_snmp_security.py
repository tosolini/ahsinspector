"""Tests for SNMP target validation, RFC1918 defaults, and BLOCK_ALL policy."""

from __future__ import annotations

import pytest

from app.snmp.security import validate_snmp_target


def test_default_allows_rfc1918_private_ips() -> None:
    assert validate_snmp_target("10.1.2.3", resolve_dns=False) == "10.1.2.3"
    assert validate_snmp_target("172.16.10.5", resolve_dns=False) == "172.16.10.5"
    assert validate_snmp_target("192.168.100.42", resolve_dns=False) == "192.168.100.42"


def test_default_rejects_public_and_loopback_ips() -> None:
    with pytest.raises(PermissionError):
        validate_snmp_target("8.8.8.8", resolve_dns=False)
    with pytest.raises(PermissionError):
        validate_snmp_target("127.0.0.1", resolve_dns=False)
    with pytest.raises(PermissionError):
        validate_snmp_target("169.254.10.1", resolve_dns=False)


def test_blocked_cidrs_all_blocks_everything() -> None:
    with pytest.raises(PermissionError, match="ALL"):
        validate_snmp_target(
            "192.168.1.10",
            blocked_cidrs_raw="ALL",
            resolve_dns=False,
        )


def test_explicit_allowed_cidrs_and_hosts() -> None:
    assert (
        validate_snmp_target(
            "10.20.30.40",
            allowed_cidrs_raw="10.20.0.0/16",
            resolve_dns=False,
        )
        == "10.20.30.40"
    )
    with pytest.raises(PermissionError):
        validate_snmp_target(
            "192.168.1.5",
            allowed_cidrs_raw="10.20.0.0/16",
            resolve_dns=False,
        )
    assert (
        validate_snmp_target(
            "127.0.0.1",
            allowed_hosts_raw="127.0.0.1",
            resolve_dns=False,
        )
        == "127.0.0.1"
    )


def test_invalid_target_rejected() -> None:
    with pytest.raises(ValueError):
        validate_snmp_target("bad host;rm -rf /", resolve_dns=False)


def test_ipv4_mapped_ipv6_respects_blocked_and_special_rules() -> None:
    with pytest.raises(PermissionError):
        validate_snmp_target("::ffff:127.0.0.1", resolve_dns=False)
    with pytest.raises(PermissionError):
        validate_snmp_target("::ffff:169.254.169.254", resolve_dns=False)
    with pytest.raises(PermissionError):
        validate_snmp_target(
            "::ffff:10.0.0.5",
            blocked_cidrs_raw="10.0.0.0/8",
            resolve_dns=False,
        )
