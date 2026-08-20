"""Pipeline 2 (README §2.A): employee-triggered manual triage.

POST /api/v1/triage/report is hit by the "Report Phishing" client button/
plugin, or a direct .eml/.msg upload. It does the minimum synchronous work
(persist a pending EmailAnalysis row, enqueue the scan chord) and returns
immediately -- actual scanning/scoring/remediation all happen asynchronously.
"""
from __future__ import annotations

import email
import uuid

from celery import chord
from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import get_current_tenant
from app.database import get_db
from app.models import AnalysisStatus, EmailAnalysis, IngestionSource, Tenant
from app.schemas import TriageReportResponse
from app.workers.tasks import scan_attachments_static, scan_headers, scan_links, score_and_remediate

router = APIRouter(prefix="/triage", tags=["triage"])

MAX_UPLOAD_SIZE_BYTES = 25 * 1024 * 1024  # 25 MB, matches typical mailbox attachment caps


@router.post("/report", response_model=TriageReportResponse, status_code=status.HTTP_202_ACCEPTED)
async def report_phishing(
    reporting_employee_email: str = Form(...),
    mailbox_message_id: str = Form(...),
    eml_file: UploadFile = File(...),
    tenant: Tenant = Depends(get_current_tenant),
    db: AsyncSession = Depends(get_db),
) -> TriageReportResponse:
    raw_bytes = await eml_file.read()
    if len(raw_bytes) > MAX_UPLOAD_SIZE_BYTES:
        raise HTTPException(status_code=413, detail="Uploaded message exceeds size limit")

    parsed = email.message_from_bytes(raw_bytes)
    internet_message_id = (parsed.get("Message-ID") or f"generated-{uuid.uuid4()}").strip("<>")
    subject = parsed.get("Subject", "")
    sender = parsed.get("From", "")

    analysis = EmailAnalysis(
        tenant_id=tenant.id,
        internet_message_id=internet_message_id,
        subject=subject,
        sender_address=sender,
        ingestion_source=IngestionSource.EMPLOYEE_REPORT,
        reporting_employee_email=reporting_employee_email,
        recipient_mailbox_id=mailbox_message_id,
        status=AnalysisStatus.PENDING,
    )
    db.add(analysis)
    await db.commit()
    await db.refresh(analysis)

    html_body, text_body = _extract_bodies(parsed)
    headers_payload = {
        "from_address": sender,
        "spf_result": parsed.get("Received-SPF", "none"),
        "dkim_result": "pass" if "dkim=pass" in parsed.get("Authentication-Results", "").lower() else "none",
        "dmarc_result": "pass" if "dmarc=pass" in parsed.get("Authentication-Results", "").lower() else "none",
    }
    attachments_payload = _extract_attachments(parsed)

    # Fan out to the three parallel fast-path scans, then fan back in to
    # score_and_remediate once all three complete (a Celery chord). This is
    # what actually connects the pipeline stages -- without it, the scan
    # tasks would run but nothing would ever score or act on their output.
    tenant_config = {
        "threshold_suspicious": tenant.threshold_suspicious,
        "threshold_malicious": tenant.threshold_malicious,
        "quarantine_only_mode": tenant.quarantine_only_mode,
    }
    reporting_context = {
        "reporting_employee_email": reporting_employee_email,
        "mailbox_message_id": mailbox_message_id,
    }

    chord(
        [
            scan_headers.s(str(analysis.id), headers_payload),
            scan_links.s(str(analysis.id), html_body, text_body),
            scan_attachments_static.s(str(analysis.id), attachments_payload),
        ]
    )(
        score_and_remediate.s(
            str(analysis.id), subject, sender, text_body or "", tenant_config, reporting_context
        )
    )

    return TriageReportResponse(email_analysis_id=str(analysis.id), status="pending")


def _extract_bodies(parsed: email.message.Message) -> tuple[str | None, str | None]:
    html_body, text_body = None, None
    if parsed.is_multipart():
        for part in parsed.walk():
            content_type = part.get_content_type()
            if content_type == "text/html" and html_body is None:
                html_body = part.get_payload(decode=True).decode(errors="replace")
            elif content_type == "text/plain" and text_body is None:
                text_body = part.get_payload(decode=True).decode(errors="replace")
    else:
        payload = parsed.get_payload(decode=True)
        if payload:
            text_body = payload.decode(errors="replace")
    return html_body, text_body


def _extract_attachments(parsed: email.message.Message) -> list[dict]:
    import base64

    attachments = []
    if not parsed.is_multipart():
        return attachments

    for part in parsed.walk():
        if part.get_content_disposition() == "attachment":
            filename = part.get_filename() or "unnamed_attachment"
            payload = part.get_payload(decode=True) or b""
            attachments.append({"filename": filename, "content_b64": base64.b64encode(payload).decode()})

    return attachments
