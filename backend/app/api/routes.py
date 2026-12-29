"""FastAPI routes for offline AHS inspection and Markdown export."""

from __future__ import annotations

import logging
import shutil
import tempfile
from pathlib import Path

from anyio import to_thread
from fastapi import APIRouter, File, HTTPException, Query, UploadFile, status
from fastapi.responses import Response
from pydantic import BaseModel

from app.config import (
    get_effective_ai_enabled,
    get_effective_snmp_enabled,
    get_settings,
    set_desktop_overrides,
)
from app.i18n import resolve_locale
from app.models.ahs import AhsAnalysisResult
from app.parser.service import parse_ahs_file
from app.services.markdown_export import render_markdown_report

router = APIRouter(prefix="/api", tags=["ahs"])
logger = logging.getLogger(__name__)

CHUNK_SIZE = 1024 * 1024  # 1 MiB streaming chunks


class DesktopSettingsUpdate(BaseModel):
    """Runtime-only feature toggles for Tauri desktop mode."""

    ai_enabled: bool | None = None
    snmp_enabled: bool | None = None


@router.get("/health")
def health() -> dict[str, object]:
    """Return service readiness, locale defaults, upload limit, and AI toggle state."""
    settings = get_settings()
    return {
        "status": "ok",
        "desktop_mode": settings.desktop_mode,
        "default_locale": resolve_locale(settings.default_locale),
        "supported_locales": settings.locales_list,
        "max_upload_mb": settings.max_upload_mb,
        "ai_enabled": get_effective_ai_enabled(settings),
        "ai_defaults": {
            "provider": settings.ai_provider,
            "base_url": settings.ai_base_url,
            "model": settings.ai_model,
            "max_events": settings.ai_max_events,
            "max_chars": settings.ai_max_chars,
        },
        "snmp_enabled": get_effective_snmp_enabled(settings),
        "snmp_defaults": {
            "port": settings.snmp_default_port,
            "timeout": settings.snmp_timeout_seconds,
            "retries": settings.snmp_max_retries,
        },
    }


@router.post("/desktop/settings")
def update_desktop_settings(payload: DesktopSettingsUpdate) -> dict[str, bool]:
    """Toggle AI Diagnostics and SNMP Check at runtime in desktop mode only."""
    settings = get_settings()
    if not settings.desktop_mode:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Desktop settings are only available when AHS_DESKTOP_MODE=true.",
        )
    return set_desktop_overrides(
        ai_enabled=payload.ai_enabled,
        snmp_enabled=payload.snmp_enabled,
    )


@router.post("/analyze", response_model=AhsAnalysisResult)
async def analyze_ahs(
    file: UploadFile = File(...),
) -> AhsAnalysisResult:
    """Stream an uploaded `.ahs` file to an ephemeral temp directory, parse it, and clean up immediately."""
    settings = get_settings()
    filename = Path(file.filename or "upload.ahs").name

    with tempfile.TemporaryDirectory(prefix="ahs_upload_") as tmpdir:
        dest = Path(tmpdir) / filename
        total_written = 0
        try:
            with dest.open("wb") as out_f:
                while True:
                    chunk = await file.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    total_written += len(chunk)
                    if total_written > settings.max_upload_bytes:
                        raise HTTPException(
                            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                            detail=f"File exceeds maximum allowed size of {settings.max_upload_mb} MB",
                        )
                    out_f.write(chunk)
        finally:
            await file.close()

        if total_written == 0:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Uploaded file is empty",
            )

        try:
            result = await to_thread.run_sync(parse_ahs_file, dest)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=str(exc),
            ) from exc
        except Exception as exc:
            logger.exception("Unexpected parser failure for %s", filename)
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Unexpected parser failure while processing the uploaded file.",
            ) from exc
        finally:
            # Explicit immediate cleanup inside temp context
            shutil.rmtree(tmpdir, ignore_errors=True)

        return result


@router.post("/export/markdown")
def export_markdown(
    result: AhsAnalysisResult,
    lang: str | None = Query(default=None, description="Report language: en or it"),
) -> Response:
    """Generate a downloadable Markdown report from an AhsAnalysisResult payload."""
    markdown = render_markdown_report(result, lang=lang)
    stem = Path(result.metadata.filename or "ahs_report").stem
    safe_stem = "".join(c if c.isalnum() or c in ("-", "_") else "_" for c in stem)
    return Response(
        content=markdown,
        media_type="text/markdown; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{safe_stem}_report.md"',
        },
    )
