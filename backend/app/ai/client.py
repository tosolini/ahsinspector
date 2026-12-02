"""HTTP client for Ollama and OpenAI-compatible LLM diagnostics providers."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlunparse

import httpx

from app.i18n import resolve_locale

DEFAULT_ALLOWED_AI_HOSTS: tuple[str, ...] = (
    "host.docker.internal",
    "localhost",
    "127.0.0.1",
    "api.openai.com",
)
_SAFE_PATH_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]+$")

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


def sanitize_ai_base_url(
    base_url: str,
    allowed_hosts: Iterable[str] | None = None,
    in_docker: bool | None = None,
) -> str:
    """Validate and reconstruct an AI endpoint base URL against an explicit host allowlist."""
    resolved = resolve_base_url(base_url, in_docker=in_docker)
    parsed = urlparse(resolved)

    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError("AI base_url must use http or https.")
    safe_scheme = "https" if scheme == "https" else "http"

    if parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.params:
        raise ValueError("AI base_url must not contain credentials, query parameters, or fragments.")

    host_lookup: dict[str, str] = {h.lower(): h.lower() for h in DEFAULT_ALLOWED_AI_HOSTS}
    if allowed_hosts is not None:
        for h in allowed_hosts:
            clean_h = h.strip().lower()
            if clean_h:
                host_lookup[clean_h] = clean_h

    raw_host = (parsed.hostname or "").strip().lower()
    safe_host = host_lookup.get(raw_host)
    if not safe_host:
        raise ValueError(
            f"AI host '{raw_host or 'empty'}' is not in the server allowlist "
            "(configure AI_BASE_URL or AI_ALLOWED_HOSTS in .env)."
        )

    if safe_host == "api.openai.com" and safe_scheme != "https":
        raise ValueError("api.openai.com requires https.")

    port_suffix = ""
    if parsed.port is not None:
        if not (1 <= parsed.port <= 65535):
            raise ValueError("Invalid port in AI base_url.")
        port_suffix = f":{int(parsed.port)}"

    safe_segments: list[str] = []
    for seg in parsed.path.split("/"):
        if not seg:
            continue
        if seg in (".", "..") or not _SAFE_PATH_SEGMENT_RE.match(seg):
            raise ValueError("AI base_url contains an invalid path segment.")
        safe_segments.append(seg)

    safe_path = f"/{'/'.join(safe_segments)}" if safe_segments else ""
    return f"{safe_scheme}://{safe_host}{port_suffix}{safe_path}"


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
    allowed_hosts: Iterable[str] | None = None,
) -> str:
    """Send the prepared AHS diagnostic payload to Ollama or an OpenAI-compatible API."""
    locale = resolve_locale(lang)
    system_prompt = SYSTEM_PROMPTS[locale]
    user_content = json.dumps(payload, indent=2)

    prov = provider.strip().lower()
    safe_base = sanitize_ai_base_url(base_url, allowed_hosts=allowed_hosts)

    async with httpx.AsyncClient(timeout=120.0, follow_redirects=False) as client:
        # If user supplied a /v1 URL even with provider=ollama, use OpenAI-compatible /chat/completions directly
        if prov in ("openai", "openai-compatible") or safe_base.endswith(("/v1", "/chat/completions")):
            return await _call_openai_compatible(
                client=client,
                url=_openai_chat_url(safe_base),
                model=model,
                system_prompt=system_prompt,
                user_content=user_content,
                api_key=api_key,
            )

        if prov == "ollama":
            url = f"{safe_base}/api/chat"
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
                    url=_openai_chat_url(safe_base),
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
