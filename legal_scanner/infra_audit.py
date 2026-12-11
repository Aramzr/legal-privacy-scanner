"""Nivel 1 Passive Infrastructure, DNS, TLS, RDAP, CT Subdomains & Vendor Fingerprinting.

Strictly passive: inspects public DNS records, standard TLS handshakes, HTTP->HTTPS
redirects, public RDAP registration data, and Certificate Transparency (crt.sh) logs.
Never attempts to bypass WAF or anti-bot challenges (e.g., Cloudflare Turnstile).
"""

from __future__ import annotations

import hashlib
import json
import re
import socket
import ssl
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple


@dataclass
class DetectedVendor:
    name: str
    category: str
    jurisdiction: str
    dpf_status: str
    evidence_sources: List[str] = field(default_factory=list)
    policy_patterns: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        d.pop("policy_patterns", None)
        return d


@dataclass
class InfraFinding:
    severity: str  # "HIGH" | "MEDIUM" | "LOW" | "INFO"
    code: str
    title: str
    detail: str
    recommendation: str


@dataclass
class InfraAuditResult:
    domain: str
    audited_at_utc: str
    mail_suite: str  # "Google Workspace" | "Microsoft 365" | "Zoho Mail" | "Other / Custom" | "None"
    waf_cdn: Optional[str]
    waf_challenge_active: bool
    dns_ns: List[str]
    dns_mx: List[str]
    dns_txt: List[str]
    spf_record: Optional[str]
    spf_policy: Optional[str]  # "-all" | "~all" | "?all" | "+all" | None
    dmarc_record: Optional[str]
    dmarc_policy: Optional[str]  # "reject" | "quarantine" | "none" | None
    caa_records: List[str]
    dnssec_enabled: bool
    http_redirect_https: bool
    http_redirect_status: Optional[int]
    hsts_header: Optional[str]
    hsts_max_age: Optional[int]
    hsts_include_subdomains: bool
    hsts_preload: bool
    tls_default_version: Optional[str]
    tls_cipher: Optional[str]
    tls_13_supported: Optional[bool]
    tls_legacy_supported: Optional[bool]
    cert_issuer: Optional[str]
    cert_subject: Optional[str]
    cert_not_after: Optional[str]
    cert_sans: List[str]
    rdap_created: Optional[str]
    rdap_expires: Optional[str]
    rdap_registrar: Optional[str]
    rdap_transfer_locked: Optional[bool]
    ct_subdomains: List[str]
    sensitive_subdomains: List[str]
    detected_vendors: List[DetectedVendor]
    findings: List[InfraFinding]
    evidence_sha256: str

    def to_dict(self) -> dict:
        d = asdict(self)
        d["detected_vendors"] = [v.to_dict() for v in self.detected_vendors]
        return d


# Known vendor fingerprints from passive DNS (NS, MX, SPF, TXT)
VENDOR_CATALOG: Dict[str, dict] = {
    "Google Workspace": {
        "category": "Correo corporativo y suite cloud",
        "jurisdiction": "US",
        "dpf_status": "EU-US DPF Activo (Google LLC #5780) + SCC recomendadas",
        "policy_patterns": [r"google\s+workspace", r"\bgmail\b", r"google\s+cloud", r"google\s+drive"],
    },
    "Microsoft 365": {
        "category": "Correo corporativo y suite cloud",
        "jurisdiction": "US",
        "dpf_status": "EU-US DPF Activo (Microsoft Corp #6474) + SCC recomendadas",
        "policy_patterns": [r"microsoft\s+365", r"office\s+365", r"sharepoint", r"onedrive", r"outlook"],
    },
    "Cloudflare": {
        "category": "CDN / WAF / DNS perimetral",
        "jurisdiction": "US",
        "dpf_status": "EU-US DPF Activo (Cloudflare, Inc. #5666) + SCC recomendadas",
        "policy_patterns": [r"\bcloudflare\b"],
    },
    "Mailgun": {
        "category": "Correo transaccional (SMTP/API)",
        "jurisdiction": "US (región UE opcional)",
        "dpf_status": "EU-US DPF Activo (Mailgun/Sinch) — verificar región UE (api.eu.mailgun.net)",
        "policy_patterns": [r"\bmailgun\b", r"\bsinch\b"],
    },
    "Tawk.to": {
        "category": "Live chat / atención al cliente",
        "jurisdiction": "US",
        "dpf_status": "EU-US DPF Activo (tawk.to, Inc. #4876) + SCC recomendadas",
        "policy_patterns": [r"\btawk\.?to\b", r"\btawk\b"],
    },
    "Campaign Monitor": {
        "category": "Email marketing",
        "jurisdiction": "US",
        "dpf_status": "SCC 2021 / verificar entidad Marigold en DPF",
        "policy_patterns": [r"campaign\s+monitor", r"\bcreatesend\b", r"\bmarigold\b"],
    },
    "Brevo (Sendinblue)": {
        "category": "Email marketing / CRM transaccional",
        "jurisdiction": "EU (Francia)",
        "dpf_status": "Entidad UE (Sendinblue SAS, París) — auditar subencargados",
        "policy_patterns": [r"\bbrevo\b", r"\bsendinblue\b"],
    },
    "Meta / Facebook": {
        "category": "Publicidad / seguimiento / verificación de dominio",
        "jurisdiction": "US",
        "dpf_status": "EU-US DPF Activo (Meta Platforms, Inc. #4452) + SCC recomendadas",
        "policy_patterns": [r"\bmeta\s+platforms\b", r"\bfacebook\b", r"meta\s+pixel"],
    },
    "Google Analytics / Google": {
        "category": "Analítica web / servicios Google",
        "jurisdiction": "US",
        "dpf_status": "EU-US DPF Activo (Google LLC #5780) + SCC recomendadas",
        "policy_patterns": [r"google\s+analytics", r"\bga4\b", r"google,\s*inc", r"google\s+llc"],
    },
    "Microsoft Clarity / Advertising": {
        "category": "Grabación de sesiones / mapas de calor / publicidad",
        "jurisdiction": "US",
        "dpf_status": "EU-US DPF Activo (Microsoft Corp #6474) — exige Consent API v2 EEE (oct 2025)",
        "policy_patterns": [r"microsoft\s+clarity", r"\bclarity\b", r"microsoft\s+advertising"],
    },
    "WonderPush": {
        "category": "Notificaciones push web",
        "jurisdiction": "EU (Francia)",
        "dpf_status": "Entidad UE (WonderPush SAS, París)",
        "policy_patterns": [r"\bwonderpush\b"],
    },
    "SendGrid": {
        "category": "Correo transaccional (Twilio)",
        "jurisdiction": "US",
        "dpf_status": "EU-US DPF Activo (Twilio) + SCC recomendadas",
        "policy_patterns": [r"\bsendgrid\b", r"\btwilio\b"],
    },
    "Mailchimp": {
        "category": "Email marketing (Intuit)",
        "jurisdiction": "US",
        "dpf_status": "EU-US DPF Activo (Intuit) + SCC recomendadas",
        "policy_patterns": [r"\bmailchimp\b", r"\bintuit\b"],
    },
    "HubSpot": {
        "category": "CRM / automatización de marketing",
        "jurisdiction": "US (región UE opcional)",
        "dpf_status": "EU-US DPF Activo (HubSpot, Inc.) + SCC recomendadas",
        "policy_patterns": [r"\bhubspot\b"],
    },
    "Amazon SES / AWS": {
        "category": "Infraestructura cloud / correo",
        "jurisdiction": "US / EU (según región)",
        "dpf_status": "EU-US DPF Activo (AWS) + verificar región UE",
        "policy_patterns": [r"\bamazon\s+web\s+services\b", r"\baws\b", r"amazon\s+ses"],
    },
    "Zoho": {
        "category": "Correo / CRM",
        "jurisdiction": "US / EU (según región)",
        "dpf_status": "SCC 2021 / verificar datacenter UE",
        "policy_patterns": [r"\bzoho\b"],
    },
    "Stripe": {
        "category": "Pasarela de pagos (PCI-DSS)",
        "jurisdiction": "US / IE",
        "dpf_status": "EU-US DPF Activo (Stripe, Inc.) + entidad Stripe Payments Europe",
        "policy_patterns": [r"\bstripe\b"],
    },
}

SENSITIVE_SUBDOMAIN_TOKENS = (
    "dev",
    "staging",
    "stage",
    "test",
    "qa",
    "sandbox",
    "admin",
    "panel",
    "portal",
    "tramites",
    "pagos",
    "pay",
    "checkout",
    "recargas",
    "api",
    "internal",
    "intranet",
    "vpn",
    "old",
    "legacy",
    "backup",
    "db",
    "crm",
    "erp",
    "mail",
    "webmail",
)


def normalize_domain(target: str) -> str:
    """Extract a clean lowercase domain name from a URL or bare hostname."""
    raw = target.strip()
    if "://" in raw:
        parsed = urllib.parse.urlparse(raw)
        host = parsed.hostname or raw
    else:
        host = raw.split("/", 1)[0].split(":", 1)[0]
    host = host.lower().strip(".")
    if host.startswith("www."):
        host = host[4:]
    return host


def _run_dig(record_type: str, qname: str, timeout: int = 5) -> List[str]:
    """Run passive `dig +short` lookup; returns cleaned lines or [] on failure."""
    try:
        proc = subprocess.run(
            ["dig", "+short", f"+time={timeout}", "+tries=1", record_type, qname],
            capture_output=True,
            text=True,
            timeout=timeout + 2,
            check=False,
        )
        if proc.returncode != 0:
            return []
        lines = []
        for ln in proc.stdout.splitlines():
            s = ln.strip()
            if s and not s.startswith(";"):
                lines.append(s)
        return lines
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return []


def _unquote_txt(record: str) -> str:
    # Join adjacent quoted chunks from DNS TXT responses (e.g. '"part1" "part2"')
    if '"' in record:
        parts = re.findall(r'"([^"]*)"', record)
        if parts:
            return "".join(parts)
    return record.strip('"')


def _register_vendor(vendors: Dict[str, DetectedVendor], name: str, source: str) -> None:
    meta = VENDOR_CATALOG.get(name)
    if not meta:
        return
    if name not in vendors:
        vendors[name] = DetectedVendor(
            name=name,
            category=meta["category"],
            jurisdiction=meta["jurisdiction"],
            dpf_status=meta["dpf_status"],
            evidence_sources=[source],
            policy_patterns=list(meta["policy_patterns"]),
        )
    elif source not in vendors[name].evidence_sources:
        vendors[name].evidence_sources.append(source)


def fingerprint_dns(domain: str, timeout: int = 5) -> dict:
    """Perform strictly passive DNS lookups and vendor/mail-suite fingerprinting."""
    ns = [r.rstrip(".").lower() for r in _run_dig("NS", domain, timeout)]
    mx = [r.rstrip(".").lower() for r in _run_dig("MX", domain, timeout)]
    txt = [_unquote_txt(r) for r in _run_dig("TXT", domain, timeout)]
    dmarc_list = [_unquote_txt(r) for r in _run_dig("TXT", f"_dmarc.{domain}", timeout)]
    caa = _run_dig("CAA", domain, timeout)
    ds = _run_dig("DS", domain, timeout)

    vendors: Dict[str, DetectedVendor] = {}

    # Mail suite detection from MX
    mx_joined = " ".join(mx)
    if any(k in mx_joined for k in ("aspmx.l.google.com", "googlemail.com", "smtp.google.com")):
        mail_suite = "Google Workspace"
        _register_vendor(vendors, "Google Workspace", "DNS MX")
    elif "mail.protection.outlook.com" in mx_joined:
        mail_suite = "Microsoft 365"
        _register_vendor(vendors, "Microsoft 365", "DNS MX")
    elif "zoho." in mx_joined:
        mail_suite = "Zoho Mail"
        _register_vendor(vendors, "Zoho", "DNS MX")
    elif mx:
        mail_suite = "Other / Custom"
    else:
        mail_suite = "None"

    # WAF / CDN detection from NS
    ns_joined = " ".join(ns)
    waf_cdn: Optional[str] = None
    if "ns.cloudflare.com" in ns_joined:
        waf_cdn = "Cloudflare"
        _register_vendor(vendors, "Cloudflare", "DNS NS")
    elif "awsdns-" in ns_joined:
        waf_cdn = "AWS Route53"
        _register_vendor(vendors, "Amazon SES / AWS", "DNS NS")

    # SPF & TXT verification token analysis
    spf_record: Optional[str] = None
    spf_policy: Optional[str] = None
    for rec in txt:
        low = rec.lower()
        if low.startswith("v=spf1"):
            spf_record = rec
            m = re.search(r"([~\-\+\?]all)\b", low)
            spf_policy = m.group(1) if m else None
            if "_spf.google.com" in low:
                _register_vendor(vendors, "Google Workspace", "DNS SPF")
            if "spf.protection.outlook.com" in low:
                _register_vendor(vendors, "Microsoft 365", "DNS SPF")
            if "mailgun.org" in low:
                _register_vendor(vendors, "Mailgun", "DNS SPF")
            if "tawk.email" in low or "tawk.to" in low:
                _register_vendor(vendors, "Tawk.to", "DNS SPF")
            if "createsend.com" in low or "cmail" in low:
                _register_vendor(vendors, "Campaign Monitor", "DNS SPF")
            if "sendinblue.com" in low or "brevo.com" in low:
                _register_vendor(vendors, "Brevo (Sendinblue)", "DNS SPF")
            if "sendgrid.net" in low:
                _register_vendor(vendors, "SendGrid", "DNS SPF")
            if "mcsv.net" in low:
                _register_vendor(vendors, "Mailchimp", "DNS SPF")
            if "hubspotemail.net" in low:
                _register_vendor(vendors, "HubSpot", "DNS SPF")
            if "amazonses.com" in low:
                _register_vendor(vendors, "Amazon SES / AWS", "DNS SPF")
            if "zoho." in low:
                _register_vendor(vendors, "Zoho", "DNS SPF")

        if "brevo-code" in low or "sendinblue-code" in low:
            _register_vendor(vendors, "Brevo (Sendinblue)", "DNS TXT verification")
        if "facebook-domain-verification" in low:
            _register_vendor(vendors, "Meta / Facebook", "DNS TXT verification")
        if "google-site-verification" in low:
            _register_vendor(vendors, "Google Analytics / Google", "DNS TXT verification")
        if "stripe-verification" in low:
            _register_vendor(vendors, "Stripe", "DNS TXT verification")
        if low.startswith("ms=ms"):
            _register_vendor(vendors, "Microsoft 365", "DNS TXT verification")
        if "hubspot" in low:
            _register_vendor(vendors, "HubSpot", "DNS TXT verification")

    dmarc_record = next((r for r in dmarc_list if r.lower().startswith("v=dmarc1")), None)
    dmarc_policy: Optional[str] = None
    if dmarc_record:
        mp = re.search(r"\bp=(none|quarantine|reject)\b", dmarc_record, re.IGNORECASE)
        if mp:
            dmarc_policy = mp.group(1).lower()
        if "cloudflare.net" in dmarc_record.lower():
            _register_vendor(vendors, "Cloudflare", "DNS DMARC rua")

    return {
        "ns": ns,
        "mx": mx,
        "txt": txt,
        "mail_suite": mail_suite,
        "waf_cdn": waf_cdn,
        "spf_record": spf_record,
        "spf_policy": spf_policy,
        "dmarc_record": dmarc_record,
        "dmarc_policy": dmarc_policy,
        "caa": caa,
        "dnssec": bool(ds),
        "vendors": vendors,
    }


def _check_tls_version_openssl(domain: str, flag: str, timeout: int = 5) -> Optional[bool]:
    """Check whether a specific TLS version (-tls1_3, -tls1_1, -tls1) negotiates cleanly."""
    try:
        proc = subprocess.run(
            ["openssl", "s_client", flag, "-servername", domain, "-connect", f"{domain}:443"],
            input="",
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        out = proc.stdout + "\n" + proc.stderr
        if "Cipher is (NONE)" in out or "alert protocol version" in out or "no protocols available" in out:
            return False
        if re.search(r"Protocol\s*:\s*TLSv1", out):
            return True
        return False
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return None


def inspect_tls_and_headers(domain: str, timeout: int = 6) -> dict:
    """Passively inspect TLS certificate, protocol versions, HTTP->HTTPS redirect, and HSTS."""
    res: dict = {
        "http_redirect_https": False,
        "http_redirect_status": None,
        "hsts_header": None,
        "hsts_max_age": None,
        "hsts_include_subdomains": False,
        "hsts_preload": False,
        "waf_cdn": None,
        "waf_challenge_active": False,
        "tls_default_version": None,
        "tls_cipher": None,
        "tls_13_supported": None,
        "tls_legacy_supported": None,
        "cert_issuer": None,
        "cert_subject": None,
        "cert_not_after": None,
        "cert_sans": [],
    }

    # 1. Passive HTTP -> HTTPS redirect check (no redirect-following)
    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    opener = urllib.request.build_opener(_NoRedirect)
    try:
        req = urllib.request.Request(
            f"http://{domain}/",
            method="HEAD",
            headers={"User-Agent": "Mozilla/5.0 (compatible; LegalPrivacyScanner/0.3)"},
        )
        opener.open(req, timeout=timeout)
    except urllib.error.HTTPError as e:
        res["http_redirect_status"] = e.code
        loc = e.headers.get("Location", "")
        if e.code in (301, 302, 307, 308) and loc.lower().startswith("https://"):
            res["http_redirect_https"] = True
        srv = (e.headers.get("Server") or "").lower()
        if "cloudflare" in srv:
            res["waf_cdn"] = "Cloudflare"
    except Exception:
        pass

    # 2. Passive HTTPS HEAD for HSTS + WAF challenge detection (do NOT bypass challenge)
    try:
        req = urllib.request.Request(
            f"https://{domain}/",
            method="HEAD",
            headers={"User-Agent": "Mozilla/5.0 (compatible; LegalPrivacyScanner/0.3)"},
        )
        with opener.open(req, timeout=timeout) as resp:
            hdrs = resp.headers
    except urllib.error.HTTPError as e:
        hdrs = e.headers
    except Exception:
        hdrs = None

    if hdrs is not None:
        hsts = hdrs.get("Strict-Transport-Security")
        if hsts:
            res["hsts_header"] = hsts
            m_age = re.search(r"max-age=(\d+)", hsts, re.IGNORECASE)
            if m_age:
                res["hsts_max_age"] = int(m_age.group(1))
            res["hsts_include_subdomains"] = "includesubdomains" in hsts.lower()
            res["hsts_preload"] = "preload" in hsts.lower()
        srv = (hdrs.get("Server") or "").lower()
        if "cloudflare" in srv:
            res["waf_cdn"] = "Cloudflare"
        if (hdrs.get("cf-mitigated") or "").lower() == "challenge":
            res["waf_challenge_active"] = True

    # 3. Standard TLS handshake for certificate & default negotiated version/cipher
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                res["tls_default_version"] = ssock.version()
                cipher = ssock.cipher()
                res["tls_cipher"] = cipher[0] if cipher else None
                cert = ssock.getpeercert() or {}
                subj = dict(x[0] for x in cert.get("subject", ()))
                iss = dict(x[0] for x in cert.get("issuer", ()))
                res["cert_subject"] = subj.get("commonName")
                issuer_parts = [p for p in (iss.get("organizationName"), iss.get("commonName")) if p]
                res["cert_issuer"] = " / ".join(issuer_parts) if issuer_parts else None
                res["cert_not_after"] = cert.get("notAfter")
                res["cert_sans"] = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
    except Exception:
        pass

    # 4. Passive TLS 1.3 and legacy TLS 1.1 checks
    res["tls_13_supported"] = _check_tls_version_openssl(domain, "-tls1_3", timeout=timeout)
    t11 = _check_tls_version_openssl(domain, "-tls1_1", timeout=timeout)
    t10 = _check_tls_version_openssl(domain, "-tls1", timeout=timeout)
    if t11 is not None or t10 is not None:
        res["tls_legacy_supported"] = bool(t11) or bool(t10)

    return res


def inspect_rdap(domain: str, timeout: int = 6) -> dict:
    """Query public RDAP for domain age, registrar, and transfer-lock status."""
    out = {"created": None, "expires": None, "registrar": None, "transfer_locked": None}
    tld = domain.rsplit(".", 1)[-1]
    if tld in ("com", "net"):
        url = f"https://rdap.verisign.com/{tld}/v1/domain/{domain}"
    else:
        url = f"https://rdap.org/domain/{domain}"
    try:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "LegalPrivacyScanner/0.3", "Accept": "application/rdap+json, application/json"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        statuses = [s.lower() for s in data.get("status", [])]
        out["transfer_locked"] = any("transfer prohibited" in s or "clienttransferprohibited" in s for s in statuses)
        for ev in data.get("events", []):
            action = (ev.get("eventAction") or "").lower()
            if action == "registration":
                out["created"] = ev.get("eventDate")
            elif action == "expiration":
                out["expires"] = ev.get("eventDate")
        for ent in data.get("entities", []):
            if "registrar" in [r.lower() for r in ent.get("roles", [])]:
                vcard = ent.get("vcardArray")
                if isinstance(vcard, list) and len(vcard) >= 2:
                    for item in vcard[1]:
                        if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                            out["registrar"] = str(item[3])
                            break
    except Exception:
        pass
    return out


def inspect_ct_subdomains(domain: str, timeout: int = 8) -> Tuple[List[str], List[str]]:
    """Query public Certificate Transparency logs (crt.sh) for exposed subdomains."""
    url = f"https://crt.sh/?q=%25.{urllib.parse.quote(domain)}&output=json"
    found: set[str] = set()
    try:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "LegalPrivacyScanner/0.3", "Accept": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
        entries = json.loads(raw)
        if isinstance(entries, list):
            for entry in entries[:500]:
                nv = entry.get("name_value", "")
                for line in str(nv).splitlines():
                    h = line.strip().lower().lstrip("*.")
                    if h == domain or h.endswith("." + domain):
                        if h != domain and not h.startswith("www."):
                            found.add(h)
    except Exception:
        pass

    sorted_subs = sorted(found)
    sensitive = [
        s
        for s in sorted_subs
        if any(
            re.search(rf"(^|[.\-]){tok}([.\-]|$)", s.removesuffix("." + domain))
            for tok in SENSITIVE_SUBDOMAIN_TOKENS
        )
    ]
    return sorted_subs, sensitive


def build_infra_findings(result: InfraAuditResult) -> List[InfraFinding]:
    """Derive prioritized security & compliance infrastructure findings."""
    findings: List[InfraFinding] = []

    if not result.http_redirect_https:
        findings.append(
            InfraFinding(
                severity="HIGH",
                code="INFRA_NO_HTTPS_REDIRECT",
                title="Sin redirección permanente HTTP -> HTTPS verificada",
                detail="No se observó una redirección 301/308 hacia HTTPS en el puerto 80.",
                recommendation="Forzar redirección permanente 301 HTTP -> HTTPS en todo el dominio y subdominios.",
            )
        )

    if result.tls_legacy_supported:
        findings.append(
            InfraFinding(
                severity="HIGH",
                code="INFRA_TLS_LEGACY",
                title="Versiones obsoletas de TLS (1.0/1.1) habilitadas",
                detail="El servidor aceptó negociación con TLS 1.0 o TLS 1.1 (prohibidos en PCI-DSS v4.0.1 y Art. 32 RGPD).",
                recommendation="Deshabilitar TLS 1.0 y 1.1 inmediatamente y exigir mínimo TLS 1.2.",
            )
        )

    if result.tls_13_supported is False:
        findings.append(
            InfraFinding(
                severity="MEDIUM",
                code="INFRA_NO_TLS13",
                title="TLS 1.3 deshabilitado",
                detail=f"El dominio negocia solo {result.tls_default_version or 'TLS 1.2'} y rechaza TLS 1.3.",
                recommendation="Activar TLS 1.3 en Cloudflare/servidor web para mejorar cifrado en tránsito (Art. 32 RGPD / PCI-DSS).",
            )
        )

    if result.hsts_header is None:
        findings.append(
            InfraFinding(
                severity="MEDIUM",
                code="INFRA_NO_HSTS",
                title="Sin cabecera HSTS (Strict-Transport-Security)",
                detail="No se detectó cabecera HSTS en la respuesta HTTPS.",
                recommendation="Configurar `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`.",
            )
        )
    elif result.hsts_max_age is not None and result.hsts_max_age < 31536000:
        findings.append(
            InfraFinding(
                severity="LOW",
                code="INFRA_SHORT_HSTS",
                title=f"HSTS con duración corta ({result.hsts_max_age}s < 1 año)",
                detail=f"Cabecera actual: `{result.hsts_header}`.",
                recommendation="Ampliar HSTS `max-age` a al menos 31536000 segundos (1 año) y evaluar `preload`.",
            )
        )

    if not result.dmarc_record:
        findings.append(
            InfraFinding(
                severity="HIGH",
                code="INFRA_NO_DMARC",
                title="Sin registro DMARC configurado",
                detail="El dominio carece de política DMARC, facilitando suplantación de correos (phishing a clientes).",
                recommendation="Publicar registro `_dmarc` y migrar progresivamente a `p=quarantine` -> `p=reject`.",
            )
        )
    elif result.dmarc_policy == "none":
        findings.append(
            InfraFinding(
                severity="MEDIUM",
                code="INFRA_DMARC_NONE",
                title="DMARC en modo solo monitorización (p=none)",
                detail=f"Registro actual: `{result.dmarc_record}`.",
                recommendation="Tras auditar DKIM en todos los emisores legítimos, endurecer DMARC a `p=quarantine` y luego `p=reject`.",
            )
        )
    elif result.dmarc_policy == "quarantine":
        findings.append(
            InfraFinding(
                severity="LOW",
                code="INFRA_DMARC_QUARANTINE",
                title="DMARC en p=quarantine (endurecible a p=reject)",
                detail=f"Registro actual: `{result.dmarc_record}`.",
                recommendation="Auditar alineación DKIM de todos los emisores SPF y migrar DMARC a `p=reject`.",
            )
        )

    if result.spf_record and result.spf_policy in ("~all", "?all", "+all"):
        sev = "HIGH" if result.spf_policy == "+all" else "LOW"
        findings.append(
            InfraFinding(
                severity=sev,
                code="INFRA_SPF_SOFT",
                title=f"SPF permisivo ({result.spf_policy})",
                detail=f"Registro SPF: `{result.spf_record}`.",
                recommendation="Revisar emisores autorizados y endurecer SPF hacia `-all` junto con DKIM + DMARC `p=reject`.",
            )
        )
    elif not result.spf_record:
        findings.append(
            InfraFinding(
                severity="MEDIUM",
                code="INFRA_NO_SPF",
                title="Sin registro SPF configurado",
                detail="No se detectó política SPF en registros TXT.",
                recommendation="Configurar registro SPF autorizando únicamente los emisores legítimos del dominio.",
            )
        )

    if not result.caa_records:
        findings.append(
            InfraFinding(
                severity="LOW",
                code="INFRA_NO_CAA",
                title="Sin registros DNS CAA",
                detail="No existe restricción DNS sobre qué autoridades certificadoras pueden emitir certificados SSL/TLS.",
                recommendation="Publicar registros `CAA` restringiendo emisión únicamente a las CA autorizadas.",
            )
        )

    if not result.dnssec_enabled:
        findings.append(
            InfraFinding(
                severity="LOW",
                code="INFRA_NO_DNSSEC",
                title="DNSSEC no habilitado",
                detail="No se detectó registro `DS` en la zona DNS.",
                recommendation="Activar DNSSEC en Cloudflare/registrador para proteger integridad de resoluciones DNS.",
            )
        )

    if result.sensitive_subdomains:
        findings.append(
            InfraFinding(
                severity="INFO",
                code="INFRA_EXPOSED_SUBDOMAINS",
                title=f"{len(result.sensitive_subdomains)} subdominios sensibles detectados en Certificate Transparency",
                detail=", ".join(result.sensitive_subdomains[:10]),
                recommendation="Confirmar que todos los subdominios activos están cubiertos por la política de privacidad, CMP, TLS 1.3 y controles de acceso.",
            )
        )

    if result.waf_challenge_active:
        findings.append(
            InfraFinding(
                severity="INFO",
                code="INFRA_WAF_CHALLENGE",
                title="Desafío antibot de Cloudflare activo (respetado sin elusión)",
                detail="La respuesta HTTP devolvió `cf-mitigated: challenge`. El escaneo HTML en vivo requiere captura autorizada o texto offline.",
                recommendation="Usar modo `--policy <archivo.txt>` o captura autorizada para completar la auditoría documental y de scripts.",
            )
        )

    return findings


def run_infra_audit(
    target: str,
    timeout: int = 6,
    include_rdap: bool = True,
    include_ct: bool = True,
) -> InfraAuditResult:
    """Execute full Nivel 1 passive infrastructure audit for a domain or URL."""
    domain = normalize_domain(target)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    dns_data = fingerprint_dns(domain, timeout=timeout)
    tls_data = inspect_tls_and_headers(domain, timeout=timeout)
    rdap_data = inspect_rdap(domain, timeout=timeout) if include_rdap else {
        "created": None, "expires": None, "registrar": None, "transfer_locked": None
    }
    ct_subs, sens_subs = inspect_ct_subdomains(domain, timeout=timeout + 2) if include_ct else ([], [])

    vendors: Dict[str, DetectedVendor] = dns_data["vendors"]
    waf_cdn = tls_data["waf_cdn"] or dns_data["waf_cdn"]
    if waf_cdn == "Cloudflare":
        _register_vendor(vendors, "Cloudflare", "HTTP Server Header")

    result = InfraAuditResult(
        domain=domain,
        audited_at_utc=now,
        mail_suite=dns_data["mail_suite"],
        waf_cdn=waf_cdn,
        waf_challenge_active=tls_data["waf_challenge_active"],
        dns_ns=dns_data["ns"],
        dns_mx=dns_data["mx"],
        dns_txt=dns_data["txt"],
        spf_record=dns_data["spf_record"],
        spf_policy=dns_data["spf_policy"],
        dmarc_record=dns_data["dmarc_record"],
        dmarc_policy=dns_data["dmarc_policy"],
        caa_records=dns_data["caa"],
        dnssec_enabled=dns_data["dnssec"],
        http_redirect_https=tls_data["http_redirect_https"],
        http_redirect_status=tls_data["http_redirect_status"],
        hsts_header=tls_data["hsts_header"],
        hsts_max_age=tls_data["hsts_max_age"],
        hsts_include_subdomains=tls_data["hsts_include_subdomains"],
        hsts_preload=tls_data["hsts_preload"],
        tls_default_version=tls_data["tls_default_version"],
        tls_cipher=tls_data["tls_cipher"],
        tls_13_supported=tls_data["tls_13_supported"],
        tls_legacy_supported=tls_data["tls_legacy_supported"],
        cert_issuer=tls_data["cert_issuer"],
        cert_subject=tls_data["cert_subject"],
        cert_not_after=tls_data["cert_not_after"],
        cert_sans=tls_data["cert_sans"],
        rdap_created=rdap_data["created"],
        rdap_expires=rdap_data["expires"],
        rdap_registrar=rdap_data["registrar"],
        rdap_transfer_locked=rdap_data["transfer_locked"],
        ct_subdomains=ct_subs,
        sensitive_subdomains=sens_subs,
        detected_vendors=sorted(vendors.values(), key=lambda v: v.name.lower()),
        findings=[],
        evidence_sha256="",
    )
    result.findings = build_infra_findings(result)

    # Deterministic SHA-256 hash for Art. 5.2 RGPD accountability
    canonical = json.dumps(result.to_dict(), sort_keys=True, ensure_ascii=False).encode("utf-8")
    result.evidence_sha256 = hashlib.sha256(canonical).hexdigest()
    return result
