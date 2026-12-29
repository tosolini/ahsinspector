"""FastAPI routes for optional live SNMP verification and AHS reconciliation."""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from app.config import Settings, get_effective_snmp_enabled, get_settings
from app.models.ahs import AhsAnalysisResult
from app.models.snmp import (
    SnmpComparisonResult,
    SnmpCredentials,
    SnmpScope,
    SnmpTestRequest,
    SnmpTestResponse,
)
from app.snmp.client import collect_snmp_snapshot, test_snmp_connection
from app.snmp.diff import compare_ahs_with_snmp
from app.snmp.security import validate_snmp_target

router = APIRouter(prefix="/api/snmp", tags=["snmp"])
logger = logging.getLogger(__name__)


class SnmpCompareRequest(BaseModel):
    """Request payload for polling an HPE iLO via SNMP and diffing against AHS."""

    target: str = Field(min_length=1, max_length=255)
    port: int = Field(default=161, ge=1, le=65535)
    timeout: float = Field(default=3.0, ge=0.5, le=15.0)
    retries: int = Field(default=1, ge=0, le=3)
    credentials: SnmpCredentials = Field(default_factory=SnmpCredentials)
    scope: SnmpScope = Field(default_factory=SnmpScope)
    analysis: AhsAnalysisResult


def _require_snmp_enabled() -> Settings:
    settings = get_settings()
    if not get_effective_snmp_enabled(settings):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "SNMP Check is disabled on the server (ENABLE_SNMP_CHECK=false). "
                "Set ENABLE_SNMP_CHECK=true in .env to enable it."
            ),
        )
    return settings


def _resolve_safe_target(target: str, settings: Settings) -> str:
    try:
        return validate_snmp_target(
            target,
            allowed_cidrs_raw=settings.snmp_allowed_cidrs,
            allowed_hosts_raw=settings.snmp_allowed_hosts,
            blocked_cidrs_raw=settings.snmp_blocked_cidrs,
            resolve_dns=True,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


def _resolve_credentials(creds: SnmpCredentials, settings: Settings) -> SnmpCredentials:
    if creds.version in ("1", "2c") and not creds.community.strip():
        return creds.model_copy(update={"community": settings.snmp_community or "public"})
    return creds


@router.post("/test", response_model=SnmpTestResponse)
async def snmp_test(
    req: SnmpTestRequest,
    settings: Settings = Depends(_require_snmp_enabled),
) -> SnmpTestResponse:
    """Test UDP/161 SNMP connectivity and read HPE iLO identity scalars."""
    target_ip = _resolve_safe_target(req.target, settings)
    timeout = min(req.timeout, max(0.5, settings.snmp_timeout_seconds * 3))
    retries = min(req.retries, max(0, settings.snmp_max_retries + 2))
    return await test_snmp_connection(
        target_ip=target_ip,
        port=req.port,
        credentials=_resolve_credentials(req.credentials, settings),
        timeout=timeout,
        retries=retries,
    )


@router.post("/compare", response_model=SnmpComparisonResult)
async def snmp_compare(
    req: SnmpCompareRequest,
    settings: Settings = Depends(_require_snmp_enabled),
) -> SnmpComparisonResult:
    """Collect a live SNMP snapshot and compare it against an AhsAnalysisResult."""
    target_ip = _resolve_safe_target(req.target, settings)
    timeout = min(req.timeout, max(0.5, settings.snmp_timeout_seconds * 3))
    retries = min(req.retries, max(0, settings.snmp_max_retries + 2))

    try:
        snapshot = await collect_snmp_snapshot(
            target_ip=target_ip,
            port=req.port,
            credentials=_resolve_credentials(req.credentials, settings),
            scope=req.scope,
            timeout=timeout,
            retries=retries,
            max_walk_rows=max(10, min(settings.snmp_max_walk_rows, 1000)),
        )
    except ConnectionError as exc:
        msg = str(exc)
        code = (
            status.HTTP_504_GATEWAY_TIMEOUT
            if "timeout" in msg.lower() or "no snmp response" in msg.lower()
            else status.HTTP_502_BAD_GATEWAY
        )
        raise HTTPException(status_code=code, detail=msg) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Unexpected SNMP query failure against validated target")
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="SNMP query failed due to an unexpected transport or agent error.",
        ) from exc

    return compare_ahs_with_snmp(req.analysis, snapshot)
