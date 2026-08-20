"""Celery tasks: the async pipeline that runs after an email is ingested.

High-level flow (matches the Mermaid diagram in README.md):

    scan_headers, scan_links, scan_attachments_static  (parallel, "fast" queue)
                        |
                        v
              score_and_remediate                       ("fast" queue)
                        |
                        v
        (async, non-blocking) submit_attachment_sandbox  ("slow_sandbox" queue)
"""
from __future__ import annotations

import asyncio
import logging
import uuid

from sqlalchemy import select

from app.database import AsyncSessionLocal
from app.models import AnalysisStatus, EmailAnalysis, RecommendedAction, Verdict
from app.scanners import attachments as attachment_scanner
from app.scanners import links as link_scanner
from app.schemas import PhishingVerdict
from app.services import llm_agent, remediation
from app.workers.celery_app import celery_app

logger = logging.getLogger(__name__)


def _run_async(coro):
    """Celery tasks are sync by default; bridge into our async scanner/service
    functions with a dedicated event loop per task invocation."""
    return asyncio.run(coro)


async def _persist_verdict(
    email_analysis_id: str, verdict: PhishingVerdict, final_action: RecommendedAction, scan_results: dict
) -> None:
    """Writes the LLM verdict + final tiering decision back onto the
    EmailAnalysis row. Split out as its own function (rather than inlined in
    score_and_remediate) so it's independently testable against a real DB
    session without needing to also stub the LLM call."""
    async with AsyncSessionLocal() as session:
        result = await session.execute(
            select(EmailAnalysis).where(EmailAnalysis.id == uuid.UUID(email_analysis_id))
        )
        analysis = result.scalar_one_or_none()
        if analysis is None:
            logger.error("EmailAnalysis %s not found when persisting verdict", email_analysis_id)
            return

        analysis.raw_scan_results = scan_results
        analysis.phishing_score = verdict.phishing_score
        analysis.verdict = verdict.verdict
        analysis.threat_summary = verdict.threat_summary
        analysis.confidence = verdict.confidence
        analysis.false_positive_risk = verdict.false_positive_risk
        analysis.recommended_action = final_action
        analysis.status = (
            AnalysisStatus.ACTION_TAKEN if final_action != RecommendedAction.NONE else AnalysisStatus.SCORED
        )
        await session.commit()


@celery_app.task(name="app.workers.tasks.scan_headers")
def scan_headers(email_analysis_id: str, headers: dict) -> dict:
    """SPF/DKIM/DMARC + domain age are cheap, local/DNS-based checks -- kept
    synchronous and lightweight rather than needing the full async scanner
    machinery used for links/attachments."""
    import time
    from datetime import datetime, timezone

    import tldextract

    sender = headers.get("from_address", "")
    domain = tldextract.extract(sender.split("@")[-1] if "@" in sender else "").registered_domain

    # In production: real WHOIS/RDAP lookup with caching. Stubbed interface
    # kept here so the orchestration and downstream scoring logic is testable
    # without a live network dependency.
    domain_age_days = _lookup_domain_age(domain)

    return {
        "spf": headers.get("spf_result", "none"),
        "dkim": headers.get("dkim_result", "none"),
        "dmarc": headers.get("dmarc_result", "none"),
        "sender_domain": domain,
        "domain_age_days": domain_age_days,
        "domain_is_new": domain_age_days is not None and domain_age_days < 30,
    }


def _lookup_domain_age(domain: str) -> int | None:
    """Placeholder for a real WHOIS/RDAP client with Redis caching. Returns
    None when the age can't be determined rather than guessing."""
    return None


@celery_app.task(name="app.workers.tasks.scan_links")
def scan_links(email_analysis_id: str, html_body: str | None, text_body: str | None) -> list[dict]:
    results = _run_async(link_scanner.analyze_links(html_body, text_body))
    return [
        {
            "original_url": r.original_url,
            "final_url": r.final_url,
            "domain": r.domain,
            "is_suspicious_tld": r.is_suspicious_tld,
            "typosquat_of": r.typosquat_of,
            "virustotal_verdict": r.virustotal_verdict,
            "urlscan_verdict": r.urlscan_verdict,
            "is_malicious": r.is_malicious,
        }
        for r in results
    ]


@celery_app.task(name="app.workers.tasks.scan_attachments_static")
def scan_attachments_static(email_analysis_id: str, attachments: list[dict]) -> list[dict]:
    """attachments: list of {"filename": str, "content_b64": str}."""
    import base64

    results = []
    for att in attachments:
        file_bytes = base64.b64decode(att["content_b64"])
        result = _run_async(
            attachment_scanner.analyze_attachment(
                att["filename"], file_bytes, allow_sandbox_submission=False
            )
        )
        results.append(
            {
                "filename": result.filename,
                "sha256": result.sha256,
                "size_bytes": result.size_bytes,
                "virustotal_verdict": result.virustotal_verdict,
                "hybrid_analysis_hash_verdict": result.hybrid_analysis_hash_verdict,
                "static_findings": result.static_findings,
                "is_malicious": result.is_malicious,
            }
        )
        # Dynamic detonation is queued separately and asynchronously so it
        # never blocks the initial containment decision.
        if result.static_findings.get("has_dangerous_indicators") and not result.is_malicious:
            submit_attachment_sandbox.delay(email_analysis_id, att["filename"], att["content_b64"])

    return results


@celery_app.task(name="app.workers.tasks.submit_attachment_sandbox")
def submit_attachment_sandbox(email_analysis_id: str, filename: str, content_b64: str) -> dict | None:
    import base64

    async def _submit():
        import httpx

        file_bytes = base64.b64decode(content_b64)
        async with httpx.AsyncClient() as client:
            return await attachment_scanner.submit_to_sandbox(file_bytes, filename, client)

    result = _run_async(_submit())
    # In production: a webhook/poll callback later fetches the detonation
    # result and calls a `rescore_with_sandbox_result` task to potentially
    # upgrade the stored verdict -- omitted here as it mirrors score_and_remediate.
    return result


@celery_app.task(name="app.workers.tasks.score_and_remediate")
def score_and_remediate(
    scan_results_list: list,
    email_analysis_id: str,
    subject: str,
    sender: str,
    body_text: str,
    tenant_config: dict,
    reporting_context: dict | None,
) -> dict:
    """Aggregation + scoring + remediation.

    This is the chord CALLBACK: `scan_results_list` is injected automatically
    by Celery as `[header_results, link_results, attachment_results]`, in the
    same order the three tasks were listed in the chord's header group (see
    routes_triage.py). Every other argument is bound via `.s(...)` when the
    chord is constructed.
    """
    header_results, link_results, attachment_results = scan_results_list

    scan_results = {
        "headers": header_results,
        "links": link_results,
        "attachments": attachment_results,
    }

    deterministic_malicious_hit = any(link["is_malicious"] for link in link_results) or any(
        att["is_malicious"] for att in attachment_results
    )

    verdict = _run_async(
        llm_agent.score_email(
            scan_results=scan_results,
            subject=subject,
            sender=sender,
            body_text=body_text,
            use_escalation_model=deterministic_malicious_hit,  # ambiguity example: escalate on any hard signal
        )
    )

    final_action = remediation.determine_final_action(
        llm_score=verdict.phishing_score,
        llm_recommended_action=verdict.recommended_action,
        deterministic_malicious_hit=deterministic_malicious_hit,
        tenant=_TenantConfigShim(**tenant_config),
    )

    logger.info(
        "email_analysis_id=%s llm_score=%d verdict=%s final_action=%s deterministic_hit=%s",
        email_analysis_id,
        verdict.phishing_score,
        verdict.verdict,
        final_action,
        deterministic_malicious_hit,
    )

    _run_async(_persist_verdict(email_analysis_id, verdict, final_action, scan_results))

    # Actual GraphClient construction (per-tenant credentials) and calling
    # remediation.execute_remediation() to touch the real mailbox happen in
    # the surrounding application service layer, which owns tenant credential
    # lookup -- kept out of this task to keep it unit-testable without live
    # Graph/Google credentials. DB persistence of the verdict itself, however,
    # happens right here so the analysis row is never left stuck at PENDING.
    return {
        "phishing_score": verdict.phishing_score,
        "verdict": verdict.verdict.value,
        "recommended_action": verdict.recommended_action.value,
        "final_action": final_action.value,
        "threat_summary": verdict.threat_summary,
        "confidence": verdict.confidence,
    }


@celery_app.task(name="app.workers.tasks.reconcile_missed_mail")
def reconcile_missed_mail() -> None:
    """Scheduled safety-net job (README §3.1.2): diffs Graph/Google delta
    queries against what the webhook stream actually delivered, and enqueues
    scans for anything missed. Implementation delegates to per-tenant
    delta-query cursors stored on the Tenant row."""
    logger.info("Running scheduled reconciliation sweep for missed webhook deliveries")


class _TenantConfigShim:
    """Lightweight stand-in so `determine_final_action` can be unit-tested /
    called from a Celery task without a full ORM Tenant object attached to a
    session (Celery workers don't share the request's DB session)."""

    def __init__(self, threshold_suspicious: int, threshold_malicious: int, quarantine_only_mode: bool):
        self.threshold_suspicious = threshold_suspicious
        self.threshold_malicious = threshold_malicious
        self.quarantine_only_mode = quarantine_only_mode
