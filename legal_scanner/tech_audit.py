"""Technical HTTP, Cookie, Tracker, CMP, and HTML inspection (zero external deps)."""

from __future__ import annotations

import hashlib
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Tuple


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
    pages_crawled: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        d.pop("extracted_text", None)
        return d


_LEGAL_LINK_KEYWORDS = (
    "privacidad",
    "privacy",
    "proteccion-de-datos",
    "proteccion-datos",
    "protecciondatos",
    "aviso-legal",
    "aviso_legal",
    "avisolegal",
    "informacion-legal",
    "condicioneslegales",
    "condiciones-legales",
    "cookies",
    "rgpd",
    "gdpr",
    "lopd",
)
_FALLBACK_LEGAL_PATHS = (
    "/politica-de-privacidad",
    "/privacidad",
    "/privacy-policy",
    "/aviso-legal",
    "/avisolegal",
    "/politica-de-cookies",
)
_SKIP_EXTENSIONS = (".pdf", ".jpg", ".jpeg", ".png", ".gif", ".svg", ".webp", ".css", ".js", ".zip", ".mp4", ".json", ".woff2")


def _base_host(url: str) -> str:
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    return host


def _same_site(base_url: str, candidate_url: str) -> bool:
    parsed = urllib.parse.urlparse(candidate_url)
    if parsed.scheme not in ("http", "https"):
        return False
    if any(parsed.path.lower().endswith(ext) for ext in _SKIP_EXTENSIONS):
        return False
    b_host = _base_host(base_url)
    c_host = _base_host(candidate_url)
    if not b_host or not c_host:
        return False
    return c_host == b_host or c_host.endswith("." + b_host) or b_host.endswith("." + c_host)


def _link_priority(url: str) -> int:
    low = url.lower()
    if any(k in low for k in ("privacidad", "privacy", "proteccion", "rgpd", "gdpr", "lopd")):
        return 0
    if any(k in low for k in ("aviso", "legal", "condiciones")):
        return 1
    return 2


def _extract_embedded_legal_urls(html: str, base_url: str) -> List[str]:
    """Extract legal/privacy URLs embedded in SSR JSON/JS payloads (e.g. &quot;href&quot;: &quot;...&quot;)."""
    unescaped = (
        html.replace("&quot;", '"')
        .replace("\\/", "/")
        .replace("\\u002f", "/")
        .replace("\\u002F", "/")
    )
    found: List[str] = []
    # Match absolute URLs or root-relative paths inside quotes
    for m in re.finditer(r'["\'](https?://[^"\'\s<>\\]+|/[a-zA-Z0-9_./-]{4,120})["\']', unescaped):
        raw_u = m.group(1)
        full_u = urllib.parse.urldefrag(urllib.parse.urljoin(base_url, raw_u))[0]
        path_low = urllib.parse.urlparse(full_u).path.lower()
        if any(k in path_low for k in _LEGAL_LINK_KEYWORDS) and _same_site(base_url, full_u):
            if full_u not in found:
                found.append(full_u)
    return found


def _single_fetch(url: str, timeout: int, ctx: ssl.SSLContext) -> Tuple[Optional[bytes], str, int, Any, Optional[str], bool]:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Mozilla/5.0 (compatible; LegalPrivacyScanner/0.3; +https://example.local)",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "es-ES,es;q=0.9,en;q=0.8",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            return resp.read(), resp.geturl(), resp.status, resp.headers, None, False
    except urllib.error.HTTPError as exc:
        is_waf = exc.code == 403 and (exc.headers.get("cf-mitigated") or "").lower() == "challenge"
        err_msg = (
            "HTTP 403: Desafío antibot Cloudflare activo (respetado sin elusión; usar modo offline --policy)."
            if is_waf
            else str(exc)
        )
        return None, url, exc.code, None, err_msg, is_waf
    except Exception as exc:
        return None, url, 0, None, str(exc), False


def fetch_and_inspect(
    url: str,
    timeout: int = 12,
    follow_legal_links: bool = True,
    max_pages: int = 6,
) -> TechAuditResult:
    """Fetch a URL and run technical privacy, cookie, header, tracker, and nested legal-page checks."""
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    ctx = ssl.create_default_context()
    raw, final_url, status_code, headers, err_msg, is_waf = _single_fetch(url, timeout, ctx)
    if raw is None or headers is None:
        return TechAuditResult(
            url=url,
            final_url=final_url,
            status_code=status_code,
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
            pages_crawled=[],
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
        clean_href = urllib.parse.urldefrag(href)[0]
        combined = f"{clean_href} {label}".lower()
        if any(k in combined for k in _LEGAL_LINK_KEYWORDS):
            if clean_href not in privacy_links:
                privacy_links.append(clean_href)

    for emb_url in _extract_embedded_legal_urls(html, final_url):
        if emb_url not in privacy_links:
            privacy_links.append(emb_url)

    text_sections = [f"### PAGE: {final_url}\n" + "\n".join(inspector.text_chunks)]
    pages_crawled = [final_url]
    seen_urls = {urllib.parse.urldefrag(final_url)[0]}

    if follow_legal_links and max_pages > 1:
        candidates = [u for u in privacy_links if u not in seen_urls and _same_site(final_url, u)]
        if len(candidates) < 2:
            parsed_base = urllib.parse.urlparse(final_url)
            root_base = f"{parsed_base.scheme}://{parsed_base.netloc}"
            for p in _FALLBACK_LEGAL_PATHS:
                fb = root_base + p
                if fb not in seen_urls and fb not in candidates:
                    candidates.append(fb)
        candidates.sort(key=_link_priority)
        sub_timeout = min(timeout, 8)
        for sub_url in candidates:
            if len(pages_crawled) >= max_pages:
                break
            if sub_url in seen_urls:
                continue
            seen_urls.add(sub_url)
            sub_raw, sub_final, _, sub_headers, _, _ = _single_fetch(sub_url, sub_timeout, ctx)
            if sub_raw is None or sub_headers is None:
                continue
            sub_norm = urllib.parse.urldefrag(sub_final)[0]
            if sub_norm in seen_urls and sub_norm != sub_url:
                continue
            seen_urls.add(sub_norm)
            sub_html = sub_raw.decode("utf-8", errors="replace")
            sub_insp = _HTMLInspector(sub_final)
            sub_insp.feed(sub_html)
            pages_crawled.append(sub_final)
            sub_text = "\n".join(sub_insp.text_chunks).strip()
            if sub_text:
                text_sections.append(f"\n### PAGE: {sub_final}\n" + sub_text)
            for name, pat in TRACKER_SIGNATURES.items():
                if name not in trackers and re.search(pat, sub_html, re.IGNORECASE):
                    trackers.append(name)
            for name, pat in CMP_SIGNATURES.items():
                if name not in cmps and re.search(pat, sub_html, re.IGNORECASE):
                    cmps.append(name)

    extracted_text = "\n".join(text_sections)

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
        privacy_links=privacy_links[:12],
        extracted_text=extracted_text,
        pages_crawled=pages_crawled,
    )
