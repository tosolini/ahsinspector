"""FastAPI application entrypoint for AHS Inspector."""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.ai_routes import router as ai_router
from app.api.routes import router as api_router
from app.api.snmp_routes import router as snmp_router

app = FastAPI(
    title="AHS Inspector API",
    version="0.1.1",
    description="Offline-first HPE Active Health System (.ahs) diagnostic analyzer",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)

app.include_router(api_router)
app.include_router(ai_router)
app.include_router(snmp_router)
