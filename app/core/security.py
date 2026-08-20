"""Tenant authentication and webhook integrity checks."""
from __future__ import annotations

import hashlib
import hmac

from fastapi import Depends, Header, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models import Tenant


def hash_api_key(raw_key: str) -> str:
    """API keys are stored hashed (never in plaintext), same pattern as
    password storage -- a DB leak doesn't hand out live credentials."""
    return hashlib.sha256(raw_key.encode()).hexdigest()


async def get_current_tenant(
    x_api_key: str = Header(..., alias="X-API-Key"), db: AsyncSession = Depends(get_db)
) -> Tenant:
    key_hash = hash_api_key(x_api_key)
    result = await db.execute(select(Tenant).where(Tenant.api_key_hash == key_hash))
    tenant = result.scalar_one_or_none()
    if tenant is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid API key")
    return tenant


def verify_graph_webhook_signature(client_state: str, expected_client_state: str) -> bool:
    """Microsoft Graph subscriptions include a `clientState` value chosen at
    subscription-creation time; verifying it on every notification prevents
    a forged/replayed webhook from a party who doesn't know that value."""
    return hmac.compare_digest(client_state, expected_client_state)


def verify_google_pubsub_token(request_token: str, expected_token: str) -> bool:
    """Google Pub/Sub push endpoints are verified via a shared token embedded
    in the subscription's push endpoint URL."""
    return hmac.compare_digest(request_token, expected_token)
