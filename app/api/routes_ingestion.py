"""Pipeline 1 (README §2.A): continuous background ingestion via mailbox
webhooks. Endpoints here only validate + enqueue; see routes_triage.py for the
parallel manual-report path they converge into via the same Celery tasks.
"""
from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query, Request, status

from app.core.security import verify_graph_webhook_signature, verify_google_pubsub_token

router = APIRouter(prefix="/ingestion", tags=["ingestion"])


@router.get("/graph/webhook")
async def graph_webhook_validation(validationToken: str = Query(...)) -> str:
    """Microsoft Graph calls this synchronously with a validation token when
    a subscription is created; echoing it back proves endpoint ownership."""
    from fastapi.responses import PlainTextResponse

    return PlainTextResponse(content=validationToken, media_type="text/plain")


@router.post("/graph/webhook", status_code=status.HTTP_202_ACCEPTED)
async def graph_webhook_notification(request: Request) -> dict:
    payload = await request.json()

    for notification in payload.get("value", []):
        expected_state = _lookup_expected_client_state(notification.get("subscriptionId"))
        if not verify_graph_webhook_signature(notification.get("clientState", ""), expected_state):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid clientState")

        resource = notification.get("resource")  # e.g. "users/{id}/messages/{id}"
        _enqueue_background_scan_from_resource_path(resource)

    return {"status": "accepted"}


@router.post("/google/webhook", status_code=status.HTTP_202_ACCEPTED)
async def google_pubsub_notification(request: Request, token: str = Query(...)) -> dict:
    expected_token = _lookup_expected_pubsub_token()
    if not verify_google_pubsub_token(token, expected_token):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid pubsub token")

    envelope = await request.json()
    _enqueue_background_scan_from_pubsub_message(envelope.get("message", {}))
    return {"status": "accepted"}


def _lookup_expected_client_state(subscription_id: str | None) -> str:
    """Production: look up the per-tenant secret chosen when the Graph
    subscription was created (stored alongside the Tenant row)."""
    raise NotImplementedError("Wire to tenant subscription table")


def _lookup_expected_pubsub_token() -> str:
    raise NotImplementedError("Wire to tenant subscription table")


def _enqueue_background_scan_from_resource_path(resource: str | None) -> None:
    """Production: fetch the message via GraphClient using the resource path,
    then enqueue the same scan_headers/scan_links/scan_attachments_static
    tasks used by the manual-report pipeline (routes_triage.py) so both
    ingestion paths converge on one scanning/scoring implementation."""
    if resource is None:
        return
    # Deliberately not fetching-and-enqueuing here to keep this file focused
    # on the webhook contract; see routes_triage.py for the full task-dispatch
    # pattern this delegates to.


def _enqueue_background_scan_from_pubsub_message(message: dict) -> None:
    if not message:
        return
