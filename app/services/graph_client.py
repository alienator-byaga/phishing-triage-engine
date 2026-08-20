"""Microsoft Graph API client wrapper.

Uses MSAL client-credentials flow. In production each Tenant row's
`graph_app_registration_id` maps to its OWN app registration and its own
vault-stored secret (README §3.1.5) -- this module accepts credentials as
parameters rather than reading a single global secret, precisely so the
caller can supply per-tenant credentials.
"""
from __future__ import annotations

import asyncio
import logging

import httpx
import msal

logger = logging.getLogger(__name__)

GRAPH_BASE_URL = "https://graph.microsoft.com/v1.0"
GRAPH_SCOPE = ["https://graph.microsoft.com/.default"]

MAX_RETRIES = 5


class GraphAuthError(Exception):
    pass


class GraphClient:
    """Thin async wrapper around Microsoft Graph with throttling-aware retry."""

    def __init__(self, *, tenant_id: str, client_id: str, client_secret: str):
        self._tenant_id = tenant_id
        self._app = msal.ConfidentialClientApplication(
            client_id=client_id,
            client_credential=client_secret,
            authority=f"https://login.microsoftonline.com/{tenant_id}",
        )
        self._http = httpx.AsyncClient(base_url=GRAPH_BASE_URL, timeout=15.0)

    async def _get_token(self) -> str:
        result = self._app.acquire_token_silent(GRAPH_SCOPE, account=None)
        if not result:
            result = self._app.acquire_token_for_client(scopes=GRAPH_SCOPE)
        if "access_token" not in result:
            raise GraphAuthError(result.get("error_description", "unknown_auth_error"))
        return result["access_token"]

    async def _request(self, method: str, path: str, **kwargs) -> httpx.Response:
        """Issue a Graph API request, honoring Retry-After on 429 throttling
        responses (Graph throttles aggressively under bulk mailbox operations,
        which this pipeline does a lot of during tenant-wide purges)."""
        for attempt in range(MAX_RETRIES):
            token = await self._get_token()
            headers = kwargs.pop("headers", {})
            headers["Authorization"] = f"Bearer {token}"

            response = await self._http.request(method, path, headers=headers, **kwargs)

            if response.status_code == 429:
                retry_after = float(response.headers.get("Retry-After", 2 ** attempt))
                logger.warning("Graph API throttled, retrying in %.1fs (attempt %d)", retry_after, attempt)
                await asyncio.sleep(retry_after)
                continue

            return response

        raise GraphAuthError("Exceeded max retries against Graph API due to throttling")

    async def search_mailbox_for_message(
        self, user_id: str, internet_message_id: str
    ) -> list[dict]:
        """Find copies of a message (by RFC Internet-Message-Id, which is
        stable across mailboxes/folders) in a single user's mailbox."""
        response = await self._request(
            "GET",
            f"/users/{user_id}/messages",
            params={
                "$filter": f"internetMessageId eq '{internet_message_id}'",
                "$select": "id,subject,internetMessageId,parentFolderId",
            },
        )
        response.raise_for_status()
        return response.json().get("value", [])

    async def move_message(self, user_id: str, message_id: str, destination_folder: str) -> None:
        """destination_folder: a well-known folder name ('junkemail',
        'deleteditems') or a folder id."""
        response = await self._request(
            "POST",
            f"/users/{user_id}/messages/{message_id}/move",
            json={"destinationId": destination_folder},
        )
        response.raise_for_status()

    async def delete_message(self, user_id: str, message_id: str) -> None:
        response = await self._request("DELETE", f"/users/{user_id}/messages/{message_id}")
        response.raise_for_status()

    async def list_tenant_users(self) -> list[dict]:
        """Paginate through every mailbox-enabled user in the tenant."""
        users: list[dict] = []
        next_link: str | None = "/users?$select=id,mail,userPrincipalName&$top=999"

        while next_link:
            path = next_link if next_link.startswith("/users") else next_link.replace(GRAPH_BASE_URL, "")
            response = await self._request("GET", path)
            response.raise_for_status()
            payload = response.json()
            users.extend(payload.get("value", []))
            next_link = payload.get("@odata.nextLink")

        return users

    async def send_reply(self, user_id: str, message_id: str, comment: str) -> None:
        response = await self._request(
            "POST",
            f"/users/{user_id}/messages/{message_id}/reply",
            json={"comment": comment},
        )
        response.raise_for_status()

    async def aclose(self) -> None:
        await self._http.aclose()
