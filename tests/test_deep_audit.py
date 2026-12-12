"""Unit tests for v0.3 Nivel 1 (infra_audit) + Nivel 3 (rubric fixes & forensic cross-check)."""

import unittest
from pathlib import Path

from legal_scanner.infra_audit import (
    DetectedVendor,
    InfraAuditResult,
    VENDOR_CATALOG,
    build_infra_findings,
    normalize_domain,
)
from legal_scanner.report import format_markdown_report, format_terminal_report
from legal_scanner.rubric import cross_check_policy_vs_infra, evaluate_policy_text


def _make_sample_infra() -> InfraAuditResult:
    vendors = []
    for name, src in [
        ("Google Workspace", "DNS MX"),
        ("Cloudflare", "DNS NS"),
        ("Mailgun", "DNS SPF"),
        ("Tawk.to", "DNS SPF"),
        ("Campaign Monitor", "DNS SPF"),
        ("Brevo (Sendinblue)", "DNS TXT verification"),
        ("Meta / Facebook", "DNS TXT verification"),
        ("Google Analytics / Google", "DNS TXT verification"),
    ]:
        meta = VENDOR_CATALOG[name]
        vendors.append(
            DetectedVendor(
                name=name,
                category=meta["category"],
                jurisdiction=meta["jurisdiction"],
                dpf_status=meta["dpf_status"],
                evidence_sources=[src],
                policy_patterns=list(meta["policy_patterns"]),
            )
        )
    res = InfraAuditResult(
        domain="ejemplo-portal.invalid",
        audited_at_utc="2026-11-24 00:30 UTC",
        mail_suite="Google Workspace",
        waf_cdn="Cloudflare",
        waf_challenge_active=True,
        dns_ns=["ns1.cloudflare.com", "ns2.cloudflare.com"],
        dns_mx=["1 aspmx.l.google.com"],
        dns_txt=[],
        spf_record="v=spf1 +a +mx include:_spf.google.com include:mailgun.org include:portal.p.tawk.email include:_spf.createsend.com ~all",
        spf_policy="~all",
        dmarc_record="v=DMARC1; p=quarantine; rua=mailto:test@dmarc-reports.cloudflare.net",
        dmarc_policy="quarantine",
        caa_records=[],
        dnssec_enabled=False,
        http_redirect_https=True,
        http_redirect_status=301,
        hsts_header="max-age=2592000; includeSubDomains",
        hsts_max_age=2592000,
        hsts_include_subdomains=True,
        hsts_preload=False,
        tls_default_version="TLSv1.2",
        tls_cipher="ECDHE-ECDSA-CHACHA20-POLY1305",
        tls_13_supported=False,
        tls_legacy_supported=False,
        cert_issuer="Google Trust Services / WE1",
        cert_subject="ejemplo-portal.invalid",
        cert_not_after="Feb 16 09:44:33 2027 GMT",
        cert_sans=["ejemplo-portal.invalid", "*.ejemplo-portal.invalid"],
        rdap_created="2016-02-29T17:36:53Z",
        rdap_expires="2027-02-28T17:36:53Z",
        rdap_registrar="Example Registrar SL",
        rdap_transfer_locked=True,
        ct_subdomains=["tramites.ejemplo-portal.invalid", "recargas.ejemplo-portal.invalid"],
        sensitive_subdomains=["tramites.ejemplo-portal.invalid", "recargas.ejemplo-portal.invalid"],
        detected_vendors=vendors,
        findings=[],
        evidence_sha256="deadbeef" * 8,
    )
    res.findings = build_infra_findings(res)
    return res


class TestDeepAuditV03(unittest.TestCase):
    def test_normalize_domain(self) -> None:
        self.assertEqual(normalize_domain("https://www.ejemplo-portal.invalid/politica/"), "ejemplo-portal.invalid")
        self.assertEqual(normalize_domain("tramites.ejemplo-portal.invalid:443/es"), "tramites.ejemplo-portal.invalid")

    def _load_sample_policy(self) -> str:
        root = Path(__file__).resolve().parent.parent
        candidate = root / "samples" / "sample_portal_privacidad.txt"
        if candidate.exists():
            return candidate.read_text(encoding="utf-8")
        self.fail("Sample policy not found in samples/sample_portal_privacidad.txt")

    def test_c8_and_c12_false_positives_fixed_on_sample(self) -> None:
        text = self._load_sample_policy()

        rubric = evaluate_policy_text(text)
        by_code = {c.code: c for c in rubric.criteria}

        # C8 must NOT match '13 años' / '18 años' as valid retention periods
        self.assertEqual(by_code["c8"].score, 0)
        # C12 must NOT score 2/2 when multiple severe red flags exist
        self.assertEqual(by_code["c12"].score, 0)
        # C1 should recognize Washington DC address -> 1/2 partial (missing NIF/EIN & email)
        self.assertEqual(by_code["c1"].score, 1)
        # Overall index should reflect high risk (<25)
        self.assertLess(rubric.index_100, 25.0)
        self.assertGreaterEqual(len(rubric.red_flags), 7)

    def test_nivel3_cross_check_detects_undisclosed_dns_vendors_and_conflicts(self) -> None:
        text = self._load_sample_policy()
        infra = _make_sample_infra()
        rubric = evaluate_policy_text(text)

        xc = cross_check_policy_vs_infra(text, infra=infra)
        undisclosed_names = {u["name"] for u in xc.undisclosed_vendors}
        disclosed_names = {d["name"] for d in xc.disclosed_vendors}

        # Google Analytics is disclosed; hidden DNS vendors are NOT disclosed in the policy
        self.assertIn("Google Analytics / Google", disclosed_names)
        for hidden in ("Mailgun", "Tawk.to", "Campaign Monitor", "Brevo (Sendinblue)", "Cloudflare", "Google Workspace"):
            self.assertIn(hidden, undisclosed_names)

        # EIPD triggers and jurisdictional alerts must fire
        self.assertGreaterEqual(len(xc.eipd_triggers), 3)
        self.assertGreaterEqual(len(xc.jurisdictional_alerts), 4)
        self.assertEqual(len(xc.evidence_bundle_sha256), 64)
        from legal_scanner.dpia_triage import CRITERIA_BY_CODE
        self.assertTrue(all(code in CRITERIA_BY_CODE for code in xc.dpia_suggested_triggers))
        self.assertIn("international_or_exclusion", xc.dpia_suggested_triggers)

        # Stack-aware report must reference Google Workspace, NOT SharePoint/MS365
        md = format_markdown_report("https://tramites.ejemplo-portal.invalid/es/politica-de-privacidad", rubric, infra=infra, cross_check=xc)
        term = format_terminal_report("https://tramites.ejemplo-portal.invalid/es/politica-de-privacidad", rubric, infra=infra, cross_check=xc)
        self.assertIn("Google Workspace", md)
        self.assertNotIn("SharePoint/OneDrive", md)
        self.assertIn("Mailgun", md)
        self.assertIn("OFAC", md)
        self.assertIn("NIVEL 3", term)

    def test_infra_findings_detect_gaps(self) -> None:
        infra = _make_sample_infra()
        codes = {f.code for f in infra.findings}
        self.assertIn("INFRA_NO_TLS13", codes)
        self.assertIn("INFRA_SHORT_HSTS", codes)
        self.assertIn("INFRA_DMARC_QUARANTINE", codes)
        self.assertIn("INFRA_NO_CAA", codes)
        self.assertIn("INFRA_NO_DNSSEC", codes)
        self.assertIn("INFRA_WAF_CHALLENGE", codes)


if __name__ == "__main__":
    unittest.main()
