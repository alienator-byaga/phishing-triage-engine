"""FastAPI application entrypoint."""
from fastapi import FastAPI

from app.api import routes_ingestion, routes_triage
from app.config import get_settings
from app.core.logging import configure_logging

settings = get_settings()
configure_logging(settings.environment)

app = FastAPI(
    title="Phishing Triage & Automated Containment Engine",
    version="1.0.0",
)

app.include_router(routes_ingestion.router, prefix=settings.api_v1_prefix)
app.include_router(routes_triage.router, prefix=settings.api_v1_prefix)


@app.get("/healthz")
async def healthz() -> dict:
    return {"status": "ok"}
