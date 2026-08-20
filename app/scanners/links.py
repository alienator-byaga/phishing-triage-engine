"""Link extraction and dynamic URL analysis.

Pipeline for each email:
    1. extract_urls()               -- pull every URL out of HTML + plaintext bodies
    2. resolve_redirect_chain()     -- follow shorteners/open-redirects to the real landing page
    3. check_typosquatting() /
       flag_suspicious_tld()        -- cheap local heuristics (no API cost)
    4. query_virustotal() /
       query_urlscan()              -- paid vendor lookups, cache-first
    5. analyze_links()              -- orchestrates the above and returns one
                                        LinkAnalysisResult per URL
"""
from __future__ import annotations

import asyncio
import base64
import logging
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

import httpx
import Levenshtein
import tldextract
from bs4 import BeautifulSoup

from app.config import get_settings

logger = logging.getLogger(__name__)
settings = get_settings()

URL_REGEX = re.compile(r"https?://[^\s\"'<>\)\]]+", re.IGNORECASE)

# Brands most commonly impersonated in credential-harvesting campaigns; used
# for cheap local typosquatting detection before any paid API call.
WATCHED_BRANDS = [
    "microsoft", "office365", "outlook", "google", "gmail", "apple", "amazon",
    "paypal", "docusign", "dropbox", "adobe", "netflix", "bankofamerica", "wellsfargo",
]

SUSPICIOUS_TLDS = {".top", ".xyz", ".zip", ".mov", ".click", ".gq", ".tk", ".cf", ".ml", ".work"}

MAX_REDIRECT_HOPS = 8
REQUEST_TIMEOUT_SECONDS = 6.0


@dataclass
class LinkAnalysisResult:
    original_url: str
    final_url: str
    redirect_chain: list[str] = field(default_factory=list)
    domain: str = ""
    is_suspicious_tld: bool = False
    typosquat_of: str | None = None
    typosquat_distance: int | None = None
    virustotal_verdict: dict | None = None
    urlscan_verdict: dict | None = None
    resolution_error: str | None = None

    @property
    def is_malicious(self) -> bool:
        vt_malicious = bool(self.virustotal_verdict and self.virustotal_verdict.get("malicious_engines", 0) > 0)
        urlscan_malicious = bool(self.urlscan_verdict and self.urlscan_verdict.get("malicious"))
        return vt_malicious or urlscan_malicious


def extract_urls(html_body: str | None, text_body: str | None) -> list[str]:
    """Pull every unique URL out of an email's HTML and plaintext bodies."""
    urls: set[str] = set()

    if html_body:
        soup = BeautifulSoup(html_body, "html.parser")
        for anchor in soup.find_all("a", href=True):
            href = anchor["href"].strip()
            if href.lower().startswith(("http://", "https://")):
                urls.add(href)
        # Some phishing kits hide the real link in plaintext-looking body text
        # even inside an HTML part, so also regex the raw HTML.
        urls.update(URL_REGEX.findall(html_body))

    if text_body:
        urls.update(URL_REGEX.findall(text_body))

    return sorted(urls)


async def resolve_redirect_chain(
    url: str, client: httpx.AsyncClient, max_hops: int = MAX_REDIRECT_HOPS
) -> tuple[str, list[str], str | None]:
    """Follow a URL's redirect chain to its true final destination.

    Uses HEAD first (cheap) and falls back to GET for servers that don't
    implement HEAD correctly (common on phishing infrastructure). Returns
    (final_url, chain, error_message).
    """
    chain: list[str] = [url]
    current = url

    for _ in range(max_hops):
        try:
            response = await client.head(
                current, follow_redirects=False, timeout=REQUEST_TIMEOUT_SECONDS
            )
            if response.status_code == 405:  # HEAD not allowed -> retry with GET
                response = await client.get(
                    current, follow_redirects=False, timeout=REQUEST_TIMEOUT_SECONDS
                )
        except httpx.RequestError as exc:
            return current, chain, f"request_error: {exc}"

        if response.is_redirect:
            location = response.headers.get("location")
            if not location:
                return current, chain, "redirect_missing_location"
            next_url = httpx.URL(current).join(location).human_repr()
            if next_url in chain:  # redirect loop
                return current, chain, "redirect_loop_detected"
            chain.append(next_url)
            current = next_url
            continue

        return current, chain, None

    return current, chain, "max_redirect_hops_exceeded"


def check_typosquatting(domain: str) -> tuple[str | None, int | None]:
    """Cheap local Levenshtein-distance check against a watched-brands list.

    Returns (impersonated_brand, edit_distance) if the domain is suspiciously
    close to a known brand without actually being that brand's domain.

    Real-world phishing domains rarely make the *entire* second-level label a
    close match to a brand -- they embed a homoglyph'd or exact brand token
    inside a longer label instead (e.g. "login-micros0ft-update.top",
    "microsoft-security-alert.top"). So this checks both the full label AND
    each hyphen/underscore-delimited token within it, not just the whole
    label as a single unit.

    This is a cheap local pre-filter, not a final verdict -- it's one signal
    fed into the LLM's holistic scoring (README §2.C), so an occasional false
    positive on a short, brand-adjacent word is an acceptable tradeoff.
    """
    extracted = tldextract.extract(domain)
    registrable = extracted.domain.lower()

    if registrable in WATCHED_BRANDS:
        return None, None  # legitimate exact match, not a typosquat

    tokens = [t for t in re.split(r"[-_.]", registrable) if len(t) >= 4]
    candidates = set(tokens) | {registrable}

    best_brand, best_distance = None, None
    for candidate in candidates:
        for brand in WATCHED_BRANDS:
            distance = Levenshtein.distance(candidate, brand)
            # 0 here means the exact brand name is embedded as a token inside
            # a domain that isn't the brand's own registrable domain -- still
            # a strong impersonation signal, not something to discard.
            if distance <= 2 and (best_distance is None or distance < best_distance):
                best_brand, best_distance = brand, distance

    return best_brand, best_distance


def flag_suspicious_tld(domain: str) -> bool:
    return any(domain.lower().endswith(tld) for tld in SUSPICIOUS_TLDS)


async def query_virustotal(url: str, client: httpx.AsyncClient) -> dict | None:
    """VirusTotal v3 URL analysis. URL identifiers are the URL-safe base64 of
    the URL itself, per VT API v3 spec."""
    if not settings.virustotal_api_key:
        logger.warning("VirusTotal API key not configured; skipping lookup")
        return None

    url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    headers = {"x-apikey": settings.virustotal_api_key}

    try:
        response = await client.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers=headers,
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
        if response.status_code == 404:
            # Not previously seen by VT -- submit for analysis (fire-and-forget;
            # a follow-up enrichment pass picks up the result later).
            await client.post(
                "https://www.virustotal.com/api/v3/urls",
                headers=headers,
                data={"url": url},
                timeout=REQUEST_TIMEOUT_SECONDS,
            )
            return {"status": "submitted_for_analysis", "malicious_engines": 0}

        response.raise_for_status()
        stats = response.json()["data"]["attributes"]["last_analysis_stats"]
        return {
            "malicious_engines": stats.get("malicious", 0),
            "suspicious_engines": stats.get("suspicious", 0),
            "harmless_engines": stats.get("harmless", 0),
            "raw_stats": stats,
        }
    except httpx.HTTPError as exc:
        logger.error("VirusTotal lookup failed for url=%s: %s", url, exc)
        return {"error": str(exc)}


async def query_urlscan(url: str, client: httpx.AsyncClient) -> dict | None:
    """Submit to URLScan.io and poll briefly for a completed result.

    URLScan submissions are async by nature (a real browser renders the page);
    if the result isn't ready within the short poll window, this returns a
    'pending' marker and the async enrichment task picks it up later rather
    than blocking the fast triage path.
    """
    if not settings.urlscan_api_key:
        logger.warning("URLScan API key not configured; skipping lookup")
        return None

    headers = {"API-Key": settings.urlscan_api_key, "Content-Type": "application/json"}

    try:
        submit_response = await client.post(
            "https://urlscan.io/api/v1/scan/",
            headers=headers,
            json={"url": url, "visibility": "unlisted"},
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
        submit_response.raise_for_status()
        result_url = submit_response.json()["api"]

        for attempt in range(3):
            await asyncio.sleep(2 * (attempt + 1))
            result_response = await client.get(result_url, timeout=REQUEST_TIMEOUT_SECONDS)
            if result_response.status_code == 200:
                data = result_response.json()
                verdicts = data.get("verdicts", {}).get("overall", {})
                return {
                    "malicious": verdicts.get("malicious", False),
                    "score": verdicts.get("score", 0),
                    "brands_detected": data.get("verdicts", {}).get("overall", {}).get("brands", []),
                }

        return {"status": "pending", "result_url": result_url}
    except httpx.HTTPError as exc:
        logger.error("URLScan lookup failed for url=%s: %s", url, exc)
        return {"error": str(exc)}


async def analyze_links(html_body: str | None, text_body: str | None) -> list[LinkAnalysisResult]:
    """Full orchestration: extract, resolve, heuristic-check, and look up every
    URL found in an email. Vendor lookups run concurrently within a bounded
    connection pool."""
    urls = extract_urls(html_body, text_body)
    if not urls:
        return []

    results: list[LinkAnalysisResult] = []
    limits = httpx.Limits(max_connections=10, max_keepalive_connections=5)

    async with httpx.AsyncClient(limits=limits, headers={"User-Agent": "PhishingTriageEngine/1.0"}) as client:

        async def _process(url: str) -> LinkAnalysisResult:
            final_url, chain, error = await resolve_redirect_chain(url, client)
            domain = urlparse(final_url).netloc

            typosquat_brand, distance = check_typosquatting(domain)
            result = LinkAnalysisResult(
                original_url=url,
                final_url=final_url,
                redirect_chain=chain,
                domain=domain,
                is_suspicious_tld=flag_suspicious_tld(domain),
                typosquat_of=typosquat_brand,
                typosquat_distance=distance,
                resolution_error=error,
            )

            # Only spend paid API calls on links that made it through
            # resolution -- a dead/unresolvable link can't harvest credentials.
            if error is None:
                vt_task = query_virustotal(final_url, client)
                urlscan_task = query_urlscan(final_url, client)
                result.virustotal_verdict, result.urlscan_verdict = await asyncio.gather(
                    vt_task, urlscan_task
                )

            return result

        results = await asyncio.gather(*(_process(u) for u in urls))

    return list(results)
