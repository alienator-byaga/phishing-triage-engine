"""Threshold-based remediation and tenant-wide active containment.

Implements README §2.D (tiering) and §2.E (search & destroy):

  0-39   SAFE        -> leave in inbox, reply "Verified Safe" to manual reports
  40-74  SUSPICIOUS   -> move to the recipient's Junk/Spam folder
  75-100 HIGH_RISK    -> quarantine (or delete, per tenant policy) + tenant-wide purge

The LLM's `recommended_action` is treated as advisory input, not the final
word -- `determine_final_action()` applies deterministic overrides on top of
it (README §3.1.3) before anything actually touches a mailbox.
"""
from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone

from app.models import AuditLog, EmailAnalysis, RecommendedAction, Tenant, Verdict
from app.services.graph_client import GraphClient

logger = logging.getLogger(__name__)

QUARANTINE_FOLDER_NAME = "PhishingTriageQuarantine"  # created per-mailbox on first use
JUNK_FOLDER_NAME = "junkemail"  # Graph well-known folder name


@dataclass
class RemediationResult:
    action_taken: RecommendedAction
    mailboxes_affected: int = 0
    purge_details: list[dict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def determine_final_action(
    *,
    llm_score: int,
    llm_recommended_action: RecommendedAction,
    deterministic_malicious_hit: bool,
    tenant: Tenant,
) -> RecommendedAction:
    """Deterministic override layer sitting on top of the LLM's advisory
    recommendation. A confirmed vendor-verified malicious URL/hash ALWAYS
    forces at least quarantine, regardless of how the LLM scored the prose --
    this is the guardrail against prompt-injection talking the model down."""
    if deterministic_malicious_hit:
        return RecommendedAction.QUARANTINE_AND_PURGE

    if llm_score >= tenant.threshold_malicious:
        return RecommendedAction.QUARANTINE_AND_PURGE
    if llm_score >= tenant.threshold_suspicious:
        return RecommendedAction.MOVE_TO_JUNK
    return RecommendedAction.NONE


async def apply_action_to_reporting_mailbox(
    *, graph_client: GraphClient, user_id: str, message_id: str, action: RecommendedAction, tenant: Tenant
) -> None:
    """Act on the single copy of the message we already know about (the one
    that was auto-scanned or manually reported)."""
    if action == RecommendedAction.NONE:
        return
    if action == RecommendedAction.MOVE_TO_JUNK:
        await graph_client.move_message(user_id, message_id, JUNK_FOLDER_NAME)
        return
    if action == RecommendedAction.QUARANTINE_AND_PURGE:
        if tenant.quarantine_only_mode:
            await graph_client.move_message(user_id, message_id, QUARANTINE_FOLDER_NAME)
        else:
            await graph_client.delete_message(user_id, message_id)


async def tenant_wide_search_and_destroy(
    *,
    graph_client: GraphClient,
    tenant: Tenant,
    internet_message_id: str,
) -> RemediationResult:
    """README §2.E: search every mailbox in the tenant for copies of a
    confirmed-malicious message and purge/quarantine them before other
    employees can open them.

    Runs mailbox lookups concurrently but bounded, since a tenant can have
    thousands of mailboxes and Graph API throttles aggressively (handled
    inside GraphClient._request).
    """
    result = RemediationResult(action_taken=RecommendedAction.QUARANTINE_AND_PURGE)

    users = await graph_client.list_tenant_users()
    semaphore = asyncio.Semaphore(10)  # bound concurrent mailbox searches

    async def _purge_from_mailbox(user: dict) -> None:
        user_id = user["id"]
        async with semaphore:
            try:
                matches = await graph_client.search_mailbox_for_message(user_id, internet_message_id)
            except Exception as exc:
                result.errors.append(f"search_failed user={user_id}: {exc}")
                return

            for match in matches:
                try:
                    if tenant.quarantine_only_mode:
                        await graph_client.move_message(user_id, match["id"], QUARANTINE_FOLDER_NAME)
                    else:
                        await graph_client.delete_message(user_id, match["id"])
                    result.mailboxes_affected += 1
                    result.purge_details.append(
                        {
                            "user_id": user_id,
                            "mail": user.get("mail"),
                            "message_id": match["id"],
                            "purged_at": datetime.now(timezone.utc).isoformat(),
                        }
                    )
                except Exception as exc:
                    result.errors.append(f"purge_failed user={user_id} message={match['id']}: {exc}")

    await asyncio.gather(*(_purge_from_mailbox(u) for u in users))
    return result


async def notify_reporting_employee(
    *, graph_client: GraphClient, user_id: str, message_id: str, verdict: Verdict
) -> None:
    """Closes the feedback loop for a manually reported email (README §2.E.4)."""
    responses = {
        Verdict.SAFE: "Verified Safe. No threats detected. No action was needed.",
        Verdict.SUSPICIOUS: (
            "This message looked suspicious and has been moved to your Junk folder. "
            "If you believe this is a mistake, contact IT to recover it."
        ),
        Verdict.HIGH_RISK_PHISHING: (
            "This was confirmed as a phishing attempt. It has been removed from your "
            "mailbox and from every other mailbox in the organization that received it."
        ),
    }
    await graph_client.send_reply(user_id, message_id, responses[verdict])


async def execute_remediation(
    *,
    graph_client: GraphClient,
    tenant: Tenant,
    analysis: EmailAnalysis,
    final_action: RecommendedAction,
    reporting_user_id: str | None,
    reporting_message_id: str | None,
) -> RemediationResult:
    """Top-level entry point called by the Celery task once a verdict + final
    action have been determined. Applies the action to the known copy, and if
    warranted, fans out to a tenant-wide purge, then logs an AuditLog row and
    closes the loop with the reporting employee if applicable."""

    if reporting_user_id and reporting_message_id:
        await apply_action_to_reporting_mailbox(
            graph_client=graph_client,
            user_id=reporting_user_id,
            message_id=reporting_message_id,
            action=final_action,
            tenant=tenant,
        )
        if analysis.verdict:
            await notify_reporting_employee(
                graph_client=graph_client,
                user_id=reporting_user_id,
                message_id=reporting_message_id,
                verdict=analysis.verdict,
            )

    if final_action != RecommendedAction.QUARANTINE_AND_PURGE:
        return RemediationResult(action_taken=final_action)

    result = await tenant_wide_search_and_destroy(
        graph_client=graph_client,
        tenant=tenant,
        internet_message_id=analysis.internet_message_id,
    )

    if result.errors:
        logger.error(
            "Tenant-wide purge for tenant=%s message=%s completed with %d errors",
            tenant.id,
            analysis.internet_message_id,
            len(result.errors),
        )

    return result


def build_audit_log_entry(
    *, tenant: Tenant, analysis: EmailAnalysis, result: RemediationResult, actor: str
) -> AuditLog:
    return AuditLog(
        tenant_id=tenant.id,
        email_analysis_id=analysis.id,
        event_type="purge_executed" if result.mailboxes_affected else "action_taken",
        actor=actor,
        detail={
            "action": result.action_taken.value,
            "purge_details": result.purge_details,
            "errors": result.errors,
        },
        mailboxes_affected=result.mailboxes_affected,
        success=len(result.errors) == 0,
        error_message="; ".join(result.errors) if result.errors else None,
    )
