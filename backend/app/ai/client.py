"""HTTP client for Ollama and OpenAI-compatible LLM diagnostics providers."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlunparse

import httpx

from app.i18n import resolve_locale

SYSTEM_PROMPTS: dict[str, str] = {
    "en": (
        "You are a senior HPE ProLiant & iLO hardware/firmware support engineer. "
        "Analyze the provided sanitized Active Health System (AHS) diagnostic JSON payload. "
        "Respond strictly in English using clean Markdown with these exact 4 sections:\n"
        "1. ## Executive Summary\n"
        "2. ## Probable Root Cause (explicitly distinguish confirmed evidence vs hypotheses)\n"
        "3. ## Event Correlation (link related power, thermal, memory, storage, or reboot events)\n"
        "4. ## Prioritized Remediation Plan (immediate hardware actions, verification checks, suggested firmware updates)\n"
        "Do not invent facts not present in the payload."
    ),
    "it": (
        "Sei un ingegnere senior di supporto hardware/firmware HPE ProLiant e iLO. "
        "Analizza il payload JSON diagnostico di Active Health System (AHS) fornito. "
        "Rispondi esclusivamente in italiano usando Markdown pulito con esattamente queste 4 sezioni:\n"
        "1. ## Sintesi Esecutiva\n"
        "2. ## Root Cause Probabile (distinguendo chiaramente tra cause certe e ipotesi)\n"
        "3. ## Correlazione Eventi (collega eventuali anomalie di alimentazione/temperatura/memoria/storage/reboot)\n"
        "4. ## Piano di Remediation Prioritizzato (interventi hardware immediati, verifiche consigliate, aggiornamenti firmware suggeriti)\n"
        "Non inventare dati o dettagli non presenti nel payload."
    ),
}


def is_running_in_docker() -> bool:
    """Detect container runtime to rewrite host loopback URLs cleanly."""
    return Path("/.dockerenv").exists()


def resolve_base_url(base_url: str, in_docker: bool | None = None) -> str:
    """Rewrite 127.0.0.1 / localhost to host.docker.internal when running inside Docker."""
    clean = base_url.strip().rstrip("/")
    docker = is_running_in_docker() if in_docker is None else in_docker
    if not docker:
        return clean
    parsed = urlparse(clean)
    if parsed.hostname in ("127.0.0.1", "localhost", "0.0.0.0"):
        netloc = f"host.docker.internal:{parsed.port}" if parsed.port else "host.docker.internal"
        return urlunparse(parsed._replace(netloc=netloc))
    return clean


def _openai_chat_url(base_url: str) -> str:
    clean = base_url.rstrip("/")
    if clean.endswith("/chat/completions"):
        return clean
    if clean.endswith("/v1"):
        return f"{clean}/chat/completions"
    return f"{clean}/v1/chat/completions"


async def _call_openai_compatible(
    client: httpx.AsyncClient,
    url: str,
    model: str,
    system_prompt: str,
    user_content: str,
    api_key: str | None = None,
) -> str:
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    resp = await client.post(
        url,
        headers=headers,
        json={
            "model": model,
            "temperature": 0.2,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_content},
            ],
        },
    )
    resp.raise_for_status()
    data = resp.json()
    choices = data.get("choices") or []
    if not choices:
        raise ValueError("Empty choices returned from OpenAI-compatible API")
    msg = (choices[0].get("message") or {}).get("content")
    if not msg:
        raise ValueError("Empty message content returned from OpenAI-compatible API")
    return str(msg).strip()


async def request_ai_diagnosis(
    payload: dict[str, Any],
    provider: str,
    base_url: str,
    model: str,
    api_key: str | None = None,
    lang: str | None = None,
) -> str:
    """Send the prepared AHS diagnostic payload to Ollama or an OpenAI-compatible API."""
    locale = resolve_locale(lang)
    system_prompt = SYSTEM_PROMPTS[locale]
    user_content = json.dumps(payload, indent=2)

    prov = provider.strip().lower()
    resolved_base = resolve_base_url(base_url)

    async with httpx.AsyncClient(timeout=120.0) as client:
        # If user supplied a /v1 URL even with provider=ollama, use OpenAI-compatible /chat/completions directly
        if prov in ("openai", "openai-compatible") or resolved_base.endswith(("/v1", "/chat/completions")):
            return await _call_openai_compatible(
                client=client,
                url=_openai_chat_url(resolved_base),
                model=model,
                system_prompt=system_prompt,
                user_content=user_content,
                api_key=api_key,
            )

        if prov == "ollama":
            url = f"{resolved_base}/api/chat"
            headers = {"Content-Type": "application/json"}
            if api_key:
                headers["Authorization"] = f"Bearer {api_key}"
            resp = await client.post(
                url,
                headers=headers,
                json={
                    "model": model,
                    "stream": False,
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_content},
                    ],
                },
            )
            # If /api/chat returns 404, server may be an OpenAI-compatible runtime on the same port
            if resp.status_code == 404:
                return await _call_openai_compatible(
                    client=client,
                    url=_openai_chat_url(resolved_base),
                    model=model,
                    system_prompt=system_prompt,
                    user_content=user_content,
                    api_key=api_key,
                )
            resp.raise_for_status()
            data = resp.json()
            msg = (data.get("message") or {}).get("content")
            if not msg:
                raise ValueError("Empty response from Ollama /api/chat")
            return str(msg).strip()

        raise ValueError(f"Unsupported AI provider: {provider}")
