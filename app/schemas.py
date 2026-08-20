"""Pydantic request/response DTOs."""
from __future__ import annotations

from pydantic import BaseModel, Field

from app.models import RecommendedAction, Verdict


class TriageReportRequest(BaseModel):
    """Payload for POST /api/v1/triage/report.

    The raw .eml/.msg bytes are uploaded as multipart form data alongside this
    JSON metadata (see routes_triage.py) rather than embedded here, to avoid
    base64-bloating the request body.
    """

    reporting_employee_email: str = Field(..., max_length=320)
    mailbox_message_id: str = Field(
        ..., description="Provider-native message id of the copy the employee reported."
    )


class TriageReportResponse(BaseModel):
    email_analysis_id: str
    status: str
    message: str = "Report received. Deep analysis in progress."


class ExtractedIndicators(BaseModel):
    malicious_urls: list[str] = Field(default_factory=list)
    malicious_hashes: list[str] = Field(default_factory=list)


class PhishingVerdict(BaseModel):
    """Structured output contract for the LLM threat-scoring agent.

    This mirrors the JSON schema in the product spec and is enforced via
    Anthropic tool-use (forced JSON), not free-text JSON-mode parsing, so a
    malformed or injected response cannot silently produce invalid data.
    """

    phishing_score: int = Field(..., ge=0, le=100)
    verdict: Verdict
    threat_summary: str
    confidence: float = Field(..., ge=0.0, le=1.0)
    false_positive_risk: str
    extracted_indicators: ExtractedIndicators
    recommended_action: RecommendedAction
