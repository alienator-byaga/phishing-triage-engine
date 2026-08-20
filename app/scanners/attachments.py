"""Safe (non-executing) attachment inspection.

Pipeline for each attachment:
    1. compute_sha256()                  -- fingerprint
    2. query_virustotal_hash() /
       query_hybrid_analysis_hash()      -- instant reputation match on the hash,
                                             no file upload required
    3. static_check_office_macros() /
       static_check_pdf() /
       check_html_smuggling()            -- local, sandboxed static parsing
    4. submit_to_sandbox()               -- ASYNC, optional dynamic detonation
                                             for files with no hash match and
                                             suspicious static indicators
    5. analyze_attachment()              -- orchestrates the above

Nothing in this module ever executes attachment content. Office macro
inspection uses `oletools.olevba`, which statically parses the VBA project
without invoking Office or a VBA interpreter. PDF inspection walks the object
tree without rendering. This is intentional and load-bearing for safety.
"""
from __future__ import annotations

import hashlib
import logging
import re
from dataclasses import dataclass, field
from typing import Any

import httpx

from app.config import get_settings

logger = logging.getLogger(__name__)
settings = get_settings()

REQUEST_TIMEOUT_SECONDS = 8.0

# Extensions the spec calls out for extraction/inspection.
INSPECTABLE_EXTENSIONS = {".pdf", ".docx", ".xlsx", ".zip", ".html", ".exe"}
OFFICE_MACRO_EXTENSIONS = {".docx", ".xlsx", ".docm", ".xlsm", ".doc", ".xls"}

# PDF object-tree markers commonly abused for auto-executing payloads.
PDF_DANGEROUS_MARKERS = [b"/JavaScript", b"/JS", b"/Launch", b"/OpenAction", b"/AA", b"/EmbeddedFile"]

# HTML-smuggling markers: attackers hide an encoded payload in a data blob and
# reassemble/download it client-side to dodge network-layer scanning.
# Paired (human-readable label, pattern) so findings are reportable/loggable
# without leaking raw regex syntax into the results payload.
HTML_SMUGGLING_MARKERS: list[tuple[str, re.Pattern]] = [
    ("new Blob(", re.compile(rb"new Blob\(", re.IGNORECASE)),
    ("atob(", re.compile(rb"atob\(", re.IGNORECASE)),
    ("download attribute", re.compile(rb'download\s*=\s*["\']', re.IGNORECASE)),
    ("msSaveOrOpenBlob", re.compile(rb"msSaveOrOpenBlob", re.IGNORECASE)),
]


@dataclass
class AttachmentAnalysisResult:
    filename: str
    sha256: str
    size_bytes: int
    virustotal_verdict: dict | None = None
    hybrid_analysis_hash_verdict: dict | None = None
    static_findings: dict[str, Any] = field(default_factory=dict)
    sandbox_submission: dict | None = None

    @property
    def is_malicious(self) -> bool:
        vt_hit = bool(self.virustotal_verdict and self.virustotal_verdict.get("malicious_engines", 0) > 0)
        ha_hit = bool(
            self.hybrid_analysis_hash_verdict and self.hybrid_analysis_hash_verdict.get("malicious")
        )
        static_hit = bool(self.static_findings.get("has_dangerous_indicators"))
        return vt_hit or ha_hit or static_hit


def compute_sha256(file_bytes: bytes) -> str:
    return hashlib.sha256(file_bytes).hexdigest()


async def query_virustotal_hash(sha256: str, client: httpx.AsyncClient) -> dict | None:
    """Instant reputation lookup by hash -- no file upload, no rate-limit-heavy
    scan submission required."""
    if not settings.virustotal_api_key:
        logger.warning("VirusTotal API key not configured; skipping hash lookup")
        return None

    headers = {"x-apikey": settings.virustotal_api_key}
    try:
        response = await client.get(
            f"https://www.virustotal.com/api/v3/files/{sha256}",
            headers=headers,
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
        if response.status_code == 404:
            return {"status": "unknown_hash", "malicious_engines": 0}

        response.raise_for_status()
        stats = response.json()["data"]["attributes"]["last_analysis_stats"]
        return {
            "malicious_engines": stats.get("malicious", 0),
            "suspicious_engines": stats.get("suspicious", 0),
            "raw_stats": stats,
        }
    except httpx.HTTPError as exc:
        logger.error("VirusTotal hash lookup failed for sha256=%s: %s", sha256, exc)
        return {"error": str(exc)}


async def query_hybrid_analysis_hash(sha256: str, client: httpx.AsyncClient) -> dict | None:
    if not settings.hybrid_analysis_api_key:
        logger.warning("Hybrid Analysis API key not configured; skipping hash lookup")
        return None

    headers = {"api-key": settings.hybrid_analysis_api_key, "User-Agent": "Falcon Sandbox"}
    try:
        response = await client.post(
            "https://www.hybrid-analysis.com/api/v2/search/hash",
            headers=headers,
            data={"hash": sha256},
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
        response.raise_for_status()
        results = response.json()
        if not results:
            return {"status": "unknown_hash", "malicious": False}

        top = results[0]
        return {
            "malicious": top.get("verdict") == "malicious",
            "threat_score": top.get("threat_score"),
            "verdict": top.get("verdict"),
        }
    except httpx.HTTPError as exc:
        logger.error("Hybrid Analysis hash lookup failed for sha256=%s: %s", sha256, exc)
        return {"error": str(exc)}


def static_check_office_macros(file_bytes: bytes, filename: str) -> dict:
    """Statically parse an Office document's VBA project with oletools --
    never opens the file in an Office application."""
    try:
        from oletools.olevba import VBA_Parser
    except ImportError:
        return {"error": "oletools_not_installed"}

    findings: dict[str, Any] = {"has_macros": False, "suspicious_keywords": [], "auto_exec_triggers": []}

    try:
        import io

        parser = VBA_Parser(filename, data=file_bytes)
        if not parser.detect_vba_macros():
            return findings

        findings["has_macros"] = True
        for _, _, _, vba_code in parser.extract_macros():
            analysis = parser.analyze_macros() if hasattr(parser, "analyze_macros") else []
            for kw_type, keyword, description in parser.analyze_macros():
                if kw_type in ("AutoExec", "Suspicious"):
                    entry = {"type": kw_type, "keyword": keyword, "description": description}
                    if kw_type == "AutoExec":
                        findings["auto_exec_triggers"].append(entry)
                    else:
                        findings["suspicious_keywords"].append(entry)
        parser.close()
    except Exception as exc:  # oletools raises broad exceptions on malformed OLE structures
        logger.error("Macro static analysis failed for %s: %s", filename, exc)
        findings["error"] = str(exc)

    return findings


def static_check_pdf(file_bytes: bytes) -> dict:
    """Walk a PDF's raw object stream for auto-execution / embedded-file
    markers without rendering or opening the document."""
    findings: dict[str, Any] = {"dangerous_markers_found": []}

    for marker in PDF_DANGEROUS_MARKERS:
        if marker in file_bytes:
            findings["dangerous_markers_found"].append(marker.decode())

    # Supplement the raw byte scan with pypdf's object tree where possible,
    # since some markers are compressed/obfuscated in the raw byte stream.
    try:
        from io import BytesIO

        from pypdf import PdfReader

        reader = PdfReader(BytesIO(file_bytes), strict=False)
        catalog = reader.trailer.get("/Root", {})
        if "/OpenAction" in catalog and "/OpenAction" not in findings["dangerous_markers_found"]:
            findings["dangerous_markers_found"].append("/OpenAction")
        if "/AcroForm" in catalog:
            findings["has_form_fields"] = True
    except Exception as exc:
        findings["parser_note"] = f"pypdf_could_not_fully_parse: {exc}"

    return findings


def check_html_smuggling(file_bytes: bytes) -> dict:
    """Flag classic HTML-smuggling patterns used to reassemble a malicious
    payload client-side, evading network-layer content scanning."""
    matches = [label for label, pattern in HTML_SMUGGLING_MARKERS if pattern.search(file_bytes)]
    return {"smuggling_markers_found": matches}


async def submit_to_sandbox(file_bytes: bytes, filename: str, client: httpx.AsyncClient) -> dict | None:
    """Submit an unknown file for dynamic detonation (e.g. Hybrid Analysis
    Falcon Sandbox). This is intentionally async/best-effort: the fast triage
    path does NOT wait on this, it enriches the verdict after the fact via a
    Celery callback task once the sandbox job completes."""
    if not settings.hybrid_analysis_api_key:
        logger.warning("Hybrid Analysis API key not configured; skipping sandbox submission")
        return None

    headers = {"api-key": settings.hybrid_analysis_api_key, "User-Agent": "Falcon Sandbox"}
    try:
        response = await client.post(
            "https://www.hybrid-analysis.com/api/v2/submit/file",
            headers=headers,
            files={"file": (filename, file_bytes)},
            data={"environment_id": "160"},  # Windows 10 64-bit, static+dynamic
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
        response.raise_for_status()
        data = response.json()
        return {"job_id": data.get("job_id"), "sha256": data.get("sha256"), "status": "submitted"}
    except httpx.HTTPError as exc:
        logger.error("Sandbox submission failed for %s: %s", filename, exc)
        return {"error": str(exc)}


async def analyze_attachment(
    filename: str, file_bytes: bytes, *, allow_sandbox_submission: bool = True
) -> AttachmentAnalysisResult:
    """Full orchestration for a single attachment."""
    import os

    sha256 = compute_sha256(file_bytes)
    ext = os.path.splitext(filename)[1].lower()

    result = AttachmentAnalysisResult(filename=filename, sha256=sha256, size_bytes=len(file_bytes))

    async with httpx.AsyncClient() as client:
        result.virustotal_verdict, result.hybrid_analysis_hash_verdict = await __import__("asyncio").gather(
            query_virustotal_hash(sha256, client),
            query_hybrid_analysis_hash(sha256, client),
        )

        static_findings: dict[str, Any] = {}
        if ext in OFFICE_MACRO_EXTENSIONS:
            static_findings["macros"] = static_check_office_macros(file_bytes, filename)
        elif ext == ".pdf":
            static_findings["pdf"] = static_check_pdf(file_bytes)
        elif ext == ".html":
            static_findings["html_smuggling"] = check_html_smuggling(file_bytes)

        static_findings["has_dangerous_indicators"] = _has_dangerous_static_indicators(static_findings)
        result.static_findings = static_findings

        # Only pay for dynamic detonation when the cheap signals didn't
        # already resolve the verdict and there's no known-hash match.
        already_resolved = bool(
            (result.virustotal_verdict or {}).get("malicious_engines", 0) > 0
            or (result.hybrid_analysis_hash_verdict or {}).get("malicious")
        )
        if allow_sandbox_submission and not already_resolved and static_findings["has_dangerous_indicators"]:
            result.sandbox_submission = await submit_to_sandbox(file_bytes, filename, client)

    return result


def _has_dangerous_static_indicators(static_findings: dict) -> bool:
    macros = static_findings.get("macros", {})
    if macros.get("auto_exec_triggers") or macros.get("suspicious_keywords"):
        return True
    if static_findings.get("pdf", {}).get("dangerous_markers_found"):
        return True
    if static_findings.get("html_smuggling", {}).get("smuggling_markers_found"):
        return True
    return False
