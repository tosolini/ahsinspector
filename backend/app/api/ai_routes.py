"""FastAPI routes for optional privacy-first AI Diagnostics (Phase 3)."""

from __future__ import annotations

from typing import Any, Literal

import httpx
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from app.ai.client import request_ai_diagnosis, sanitize_ai_base_url
from app.ai.sanitizer import build_ai_context_payload
from app.config import Settings, get_effective_ai_enabled, get_settings
from app.models.ahs import AhsAnalysisResult

router = APIRouter(prefix="/api/ai", tags=["ai"])


class AiPreviewRequest(BaseModel):
    analysis: AhsAnalysisResult
    anonymize: bool = True
    max_events: int | None = Field(default=None, ge=1, le=200)
    max_chars: int | None = Field(default=None, ge=500, le=100000)


class AiAnalyzeRequest(AiPreviewRequest):
    lang: Literal["en", "it"] = "en"
    provider: Literal["ollama", "openai", "openai-compatible"] | None = None
    base_url: str | None = None
    model: str | None = None
    api_key: str | None = None


def _require_ai_enabled() -> Settings:
    settings = get_settings()
    if not get_effective_ai_enabled(settings):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "AI Diagnostics is disabled on the server (ENABLE_AI_DIAGNOSTICS=false). "
                "Set ENABLE_AI_DIAGNOSTICS=true in .env to enable it."
            ),
        )
    return settings


@router.post("/preview-payload")
def preview_ai_payload(
    req: AiPreviewRequest,
    settings: Settings = Depends(_require_ai_enabled),
) -> dict[str, Any]:
    """Return the exact filtered and sanitized JSON payload that would be sent to an LLM."""
    return build_ai_context_payload(
        req.analysis,
        anonymize=req.anonymize,
        max_events=req.max_events or settings.ai_max_events,
        max_chars=req.max_chars or settings.ai_max_chars,
    )


@router.post("/analyze")
async def run_ai_analysis(
    req: AiAnalyzeRequest,
    settings: Settings = Depends(_require_ai_enabled),
) -> dict[str, Any]:
    """Send the sanitized diagnostic payload to the configured Ollama or OpenAI-compatible LLM."""

    built = build_ai_context_payload(
        req.analysis,
        anonymize=req.anonymize,
        max_events=req.max_events or settings.ai_max_events,
        max_chars=req.max_chars or settings.ai_max_chars,
    )
    provider = (req.provider or settings.ai_provider or "ollama").strip()
    base_url = (req.base_url or settings.ai_base_url or "").strip()
    model = (req.model or settings.ai_model or "").strip()
    api_key = req.api_key if req.api_key is not None and req.api_key != "" else settings.ai_api_key

    if not base_url or not model:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Both base_url and model are required for AI Diagnostics.",
        )

    try:
        safe_base_url = sanitize_ai_base_url(
            base_url,
            allowed_hosts=settings.ai_allowed_hosts_set,
        )
        diagnosis = await request_ai_diagnosis(
            payload=built["payload"],
            provider=provider,
            base_url=safe_base_url,
            model=model,
            api_key=api_key or None,
            lang=req.lang,
            allowed_hosts=settings.ai_allowed_hosts_set,
        )
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 401:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=(
                    "LLM server returned 401 Unauthorized (API key required). "
                    "Please enter your API Key in the AI Diagnostics panel or set AI_API_KEY in .env."
                ),
            ) from exc
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"LLM provider returned HTTP {exc.response.status_code}.",
        ) from exc
    except httpx.RequestError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Failed to reach the configured LLM provider.",
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    return {
        "diagnosis_markdown": diagnosis,
        "provider": provider,
        "model": model,
        "anonymized": built["anonymized"],
        "payload_chars": built["serialized_chars"],
        "truncated": built["truncated"],
        "redaction_stats": built["redaction_stats"],
    }
