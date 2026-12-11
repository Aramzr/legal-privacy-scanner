"""Technical HTTP, Cookie, Tracker, CMP, and HTML inspection (zero external deps)."""

from __future__ import annotations

import hashlib
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from html.parser import HTMLParser
from typing import Dict, List, Optional, Tuple


TRACKER_SIGNATURES = {
    "Google Tag Manager": r"googletagmanager\.com/gtm\.js",
    "Google Analytics / GA4": r"googletagmanager\.com/gtag/js|google-analytics\.com/analytics\.js|\bgtag\(",
    "Meta / Facebook Pixel": r"connect\.facebook\.net/.*/fbevents\.js|fbq\(",
    "Microsoft Clarity": r"clarity\.ms/tag/",
    "Microsoft Advertising": r"bat\.bing\.com/bat\.js|uetq",
    "Hotjar": r"static\.hotjar\.com",
    "HubSpot": r"js\.hs-scripts\.com|js\.hsforms\.net",
    "LinkedIn Insight": r"snap\.licdn\.com/li\.lms-analytics",
    "TikTok Pixel": r"analytics\.tiktok\.com",
    "WonderPush": r"cdn\.by\.wonderpush\.com|wonderpush",
    "Tawk.to": r"embed\.tawk\.to|Tawk_API",
    "Brevo (Sendinblue)": r"sibautomation\.com|brevo\.com|sendinblue",
}

CMP_SIGNATURES = {
    "Cookiebot": r"consent\.cookiebot\.com|Cookiebot",
    "Complianz": r"complianz-gdpr|cmplz-",
    "CookieYes": r"cdn-cookieyes\.com|cookieyes",
    "OneTrust": r"cdn\.cookielaw\.org|onetrust",
    "Didomi": r"sdk\.privacy-center\.org|Didomi",
    "Moove GDPR": r"moove_gdpr_cookie",
    "Borlabs Cookie": r"borlabs-cookie",
    "Termly": r"app\.termly\.io",
}


class _HTMLInspector(HTMLParser):
    def __init__(self, base_url: str) -> None:
        super().__init__()
        self.base_url = base_url
        self._skip_depth = 0
        self.text_chunks: List[str] = []
        self.script_srcs: List[str] = []
        self.links: List[Tuple[str, str]] = []
        self._current_href: Optional[str] = None
        self._current_link_text: List[str] = []
        self.form_count = 0
        self.checkbox_count = 0

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        t = tag.lower()
        if t in ("script", "style", "noscript", "svg"):
            self._skip_depth += 1
        if t == "script" and attr_map.get("src"):
            self.script_srcs.append(attr_map["src"])
        if t == "a" and attr_map.get("href"):
            self._current_href = urllib.parse.urljoin(self.base_url, attr_map["href"])
            self._current_link_text = []
        if t == "form":
            self.form_count += 1
        if t == "input" and attr_map.get("type", "").lower() == "checkbox":
            self.checkbox_count += 1

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in ("script", "style", "noscript", "svg") and self._skip_depth > 0:
            self._skip_depth -= 1
        if t == "a" and self._current_href is not None:
            label = " ".join(self._current_link_text).strip()
            self.links.append((self._current_href, label))
            self._current_href = None
            self._current_link_text = []

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0:
            stripped = data.strip()
            if stripped:
                self.text_chunks.append(stripped)
                if self._current_href is not None:
                    self._current_link_text.append(stripped)


@dataclass
class TechAuditResult:
    url: str
    final_url: str
    status_code: int
    https: bool
    sha256_16: str
    bytes_length: int
    security_headers: Dict[str, bool]
    pre_consent_cookies: List[str]
    trackers_detected: List[str]
    cmps_detected: List[str]
    form_count: int
    checkbox_count: int
    privacy_links: List[str]
    extracted_text: str
    error: Optional[str] = None
    waf_blocked: bool = False

    def to_dict(self) -> dict:
        d = asdict(self)
        d.pop("extracted_text", None)
        return d


def fetch_and_inspect(url: str, timeout: int = 12) -> TechAuditResult:
    """Fetch a URL and run technical privacy, cookie, header, and tracker checks."""
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Mozilla/5.0 (compatible; LegalPrivacyScanner/0.3; +https://example.local)",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "es-ES,es;q=0.9,en;q=0.8",
        },
    )

    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            raw = resp.read()
            final_url = resp.geturl()
            status_code = resp.status
            headers = resp.headers
    except urllib.error.HTTPError as exc:
        is_waf = exc.code == 403 and (exc.headers.get("cf-mitigated") or "").lower() == "challenge"
        err_msg = (
            "HTTP 403: Desafío antibot Cloudflare activo (respetado sin elusión; usar modo offline --policy)."
            if is_waf
            else str(exc)
        )
        return TechAuditResult(
            url=url,
            final_url=url,
            status_code=exc.code,
            https=url.startswith("https://"),
            sha256_16="",
            bytes_length=0,
            security_headers={},
            pre_consent_cookies=[],
            trackers_detected=[],
            cmps_detected=[],
            form_count=0,
            checkbox_count=0,
            privacy_links=[],
            extracted_text="",
            error=err_msg,
            waf_blocked=is_waf,
        )
    except Exception as exc:
        return TechAuditResult(
            url=url,
            final_url=url,
            status_code=0,
            https=url.startswith("https://"),
            sha256_16="",
            bytes_length=0,
            security_headers={},
            pre_consent_cookies=[],
            trackers_detected=[],
            cmps_detected=[],
            form_count=0,
            checkbox_count=0,
            privacy_links=[],
            extracted_text="",
            error=str(exc),
            waf_blocked=False,
        )

    html = raw.decode("utf-8", errors="replace")
    sha16 = hashlib.sha256(raw).hexdigest()[:16]

    sec_headers = {
        "Strict-Transport-Security": "strict-transport-security" in {k.lower() for k in headers.keys()},
        "Content-Security-Policy": "content-security-policy" in {k.lower() for k in headers.keys()},
        "X-Content-Type-Options": "x-content-type-options" in {k.lower() for k in headers.keys()},
        "X-Frame-Options": "x-frame-options" in {k.lower() for k in headers.keys()},
    }

    set_cookies = headers.get_all("Set-Cookie") or []
    cookie_names = [c.split("=", 1)[0].strip() for c in set_cookies if "=" in c]

    inspector = _HTMLInspector(final_url)
    inspector.feed(html)

    trackers = [name for name, pat in TRACKER_SIGNATURES.items() if re.search(pat, html, re.IGNORECASE)]
    cmps = [name for name, pat in CMP_SIGNATURES.items() if re.search(pat, html, re.IGNORECASE)]

    privacy_links: List[str] = []
    for href, label in inspector.links:
        combined = f"{href} {label}".lower()
        if any(k in combined for k in ("privacidad", "privacy", "cookies", "aviso-legal", "proteccion-de-datos")):
            if href not in privacy_links:
                privacy_links.append(href)

    extracted_text = "\n".join(inspector.text_chunks)

    return TechAuditResult(
        url=url,
        final_url=final_url,
        status_code=status_code,
        https=final_url.startswith("https://"),
        sha256_16=sha16,
        bytes_length=len(raw),
        security_headers=sec_headers,
        pre_consent_cookies=cookie_names,
        trackers_detected=trackers,
        cmps_detected=cmps,
        form_count=inspector.form_count,
        checkbox_count=inspector.checkbox_count,
        privacy_links=privacy_links[:10],
        extracted_text=extracted_text,
    )
