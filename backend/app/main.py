"""FastAPI application entrypoint for AHS Inspector."""

from __future__ import annotations

import hmac

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.ai_routes import router as ai_router
from app.api.routes import router as api_router
from app.api.snmp_routes import router as snmp_router
from app.config import get_settings

app = FastAPI(
    title="AHS Inspector API",
    version="0.2.0",
    description="Offline-first HPE Active Health System (.ahs) diagnostic analyzer",
)


@app.middleware("http")
async def session_token_middleware(request: Request, call_next):
    """Enforce X-AHS-Token when AHS_SESSION_TOKEN is configured (inactive in Docker)."""
    expected_token = get_settings().session_token
    if not expected_token or request.method == "OPTIONS":
        return await call_next(request)

    provided_token = request.headers.get("X-AHS-Token", "")
    if not provided_token or not hmac.compare_digest(provided_token, expected_token):
        return JSONResponse(
            status_code=401,
            content={"detail": "Invalid or missing session token."},
        )
    return await call_next(request)


_settings = get_settings()
_allow_origins = ["http://localhost:3000", "http://127.0.0.1:3000"]
_allow_headers = ["Content-Type"]
if _settings.desktop_mode:
    _allow_origins.extend(
        [
            "tauri://localhost",
            "http://tauri.localhost",
            "https://tauri.localhost",
        ]
    )
    _allow_headers.append("X-AHS-Token")

app.add_middleware(
    CORSMiddleware,
    allow_origins=_allow_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=_allow_headers,
)

app.include_router(api_router)
app.include_router(ai_router)
app.include_router(snmp_router)
