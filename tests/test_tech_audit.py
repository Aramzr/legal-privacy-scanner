"""Unit tests for multi-page nested legal link crawling in tech_audit.py."""

import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from legal_scanner.rubric import evaluate_policy_text
from legal_scanner.tech_audit import fetch_and_inspect


PAGES = {
    "/": """
    <html><body>
      <h1>Welcome</h1>
      <footer>
        <a href="/aviso-legal">Aviso Legal</a>
        <a href="/privacidad">Política de Privacidad</a>
        <a href="/politica-de-cookies">Política de Cookies</a>
        <a href="https://external-other.example.com/privacy">External</a>
      </footer>
    </body></html>
    """,
    "/aviso-legal": """
    <html><body>
      <h2>Aviso Legal</h2>
      <p>Titular: Operadora Ejemplo S.A., NIF A12345678, Calle Mayor 10, 28001 Madrid, contacto@ejemplo.es.</p>
    </body></html>
    """,
    "/privacidad": """
    <html><body>
      <h2>Política de Privacidad</h2>
      <p>Delegado de Protección de Datos (DPO): dpo@ejemplo.es.</p>
      <p>Finalidades: 1) Atención de consultas; 2) Prestación de servicios y facturación; 3) Comunicaciones comerciales.</p>
      <p>Base jurídica: art. 6.1.a consentimiento, art. 6.1.b ejecución de contrato, art. 6.1.c obligación legal y art. 6.1.f interés legítimo.</p>
      <p>Categorías de datos: identificativos, económicos y categorías especiales del art. 9.</p>
      <p>Destinatarios y encargados del tratamiento conforme al art. 28 RGPD. Transferencias internacionales mediante SCC y Data Privacy Framework (DPF).</p>
      <p>Plazo de conservación: 5 años. Derechos de acceso, rectificación, supresión, oposición, limitación y portabilidad ante la AEPD.</p>
      <p>Medidas técnicas y organizativas de seguridad del art. 32 RGPD y cifrado TLS. Normativa: RGPD (UE) 2016/679 y LOPDGDD 3/2018.</p>
    </body></html>
    """,
    "/politica-de-cookies": """
    <html><body>
      <script src="https://www.googletagmanager.com/gtag/js?id=G-TEST"></script>
      <p>Uso de cookies analíticas.</p>
    </body></html>
    """,
}


class _MockSiteHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_GET(self):
        html = PAGES.get(self.path)
        if html is None:
            self.send_response(404)
            self.end_headers()
            return
        raw = html.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class TestTechAuditNestedCrawl(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _MockSiteHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def test_crawls_nested_same_site_legal_pages(self) -> None:
        base = f"http://127.0.0.1:{self.port}/"
        res_crawl = fetch_and_inspect(base, follow_legal_links=True, max_pages=5)
        self.assertEqual(len(res_crawl.pages_crawled), 4)
        self.assertTrue(all("127.0.0.1" in u for u in res_crawl.pages_crawled))
        self.assertIn("Google Analytics / GA4", res_crawl.trackers_detected)
        rubric_crawl = evaluate_policy_text(res_crawl.extracted_text)
        by_code = {c.code: c for c in rubric_crawl.criteria}
        self.assertEqual(by_code["c1"].score, 2)  # from /aviso-legal
        self.assertEqual(by_code["c2"].score, 2)  # from /privacidad
        self.assertGreaterEqual(rubric_crawl.index_100, 70.0)

        # Without nested crawling, homepage alone produces false-positive low score
        res_single = fetch_and_inspect(base, follow_legal_links=False)
        self.assertEqual(len(res_single.pages_crawled), 1)
        rubric_single = evaluate_policy_text(res_single.extracted_text)
        self.assertLess(rubric_single.index_100, 20.0)

    def test_extracts_embedded_ssr_json_legal_links(self) -> None:
        from legal_scanner.tech_audit import _extract_embedded_legal_urls

        ssr_html = (
            '<script id="state">{&quot;href&quot;:&quot;https://ejemplo.es/politicaprotecciondatos&quot;,'
            '&quot;alt&quot;:&quot;/condicioneslegales&quot;,'
            '&quot;ext&quot;:&quot;https://other.com/privacy&quot;}</script>'
        )
        urls = _extract_embedded_legal_urls(ssr_html, "https://ejemplo.es/")
        self.assertIn("https://ejemplo.es/politicaprotecciondatos", urls)
        self.assertIn("https://ejemplo.es/condicioneslegales", urls)
        self.assertNotIn("https://other.com/privacy", urls)

    def test_analyze_set_cookie_headers_classification_and_flags(self) -> None:
        from legal_scanner.tech_audit import analyze_set_cookie_headers

        headers = [
            "__cf_bm=abc123; Path=/; Secure; HttpOnly; SameSite=None; Max-Age=1800",
            "PHPSESSID=xyz999; Path=/",
            "_ga=GA1.2.123.456; Path=/; Max-Age=94608000; SameSite=Lax",
            "_fbp=fb.1.123; Path=/; SameSite=None",
        ]
        res = analyze_set_cookie_headers(headers, is_https=True)
        by_name = {c.name: c for c in res}

        self.assertEqual(by_name["__cf_bm"].category, "necessary")
        self.assertEqual(by_name["__cf_bm"].issues, [])

        self.assertEqual(by_name["PHPSESSID"].category, "necessary")
        self.assertTrue(any("Secure" in i for i in by_name["PHPSESSID"].issues))
        self.assertTrue(any("HttpOnly" in i for i in by_name["PHPSESSID"].issues))

        self.assertEqual(by_name["_ga"].category, "analytics")
        self.assertTrue(any("LSSI" in i for i in by_name["_ga"].issues))
        self.assertTrue(any("Duración excesiva" in i for i in by_name["_ga"].issues))

        self.assertEqual(by_name["_fbp"].category, "marketing")
        self.assertTrue(any("SameSite=None" in i for i in by_name["_fbp"].issues))

    def test_matomo_vwo_snowplow_and_detailed_recommendations(self) -> None:
        import re
        from legal_scanner.report import format_markdown_report
        from legal_scanner.tech_audit import TRACKER_SIGNATURES, TechAuditResult, analyze_set_cookie_headers

        sample_html = (
            '<script src="https://cdn.example.es/matomo.js"></script>'
            '<script src="https://dev.visualwebsiteoptimizer.com/j.php"></script>'
            '<script src="https://cdn.example.es/sp.js"></script>'
        )
        matched = [name for name, pat in TRACKER_SIGNATURES.items() if re.search(pat, sample_html, re.I)]
        self.assertIn("Matomo", matched)
        self.assertIn("VWO (Visual Website Optimizer)", matched)
        self.assertIn("Snowplow", matched)

        cookies = analyze_set_cookie_headers(
            [
                "_pk_id.1.abcd=123; Path=/; Secure",
                "_vwo_uuid_v2=xyz; Path=/; Secure",
                "_sp_id.1234=999; Path=/; Secure",
            ],
            is_https=True,
        )
        by_vendor = {c.vendor for c in cookies}
        self.assertEqual(by_vendor, {"Matomo", "VWO (Visual Website Optimizer)", "Snowplow"})

        tech = TechAuditResult(
            url="https://ejemplo.es",
            final_url="https://ejemplo.es",
            status_code=200,
            https=True,
            sha256_16="0123456789abcdef",
            bytes_length=1024,
            security_headers={"Content-Security-Policy": False, "Strict-Transport-Security": False},
            pre_consent_cookies=[c.name for c in cookies],
            trackers_detected=matched,
            cmps_detected=[],
            form_count=1,
            checkbox_count=0,
            privacy_links=[],
            extracted_text="",
            cookie_analysis=cookies,
        )
        md_es = format_markdown_report("ejemplo.es", tech=tech, lang="es")
        self.assertIn("## 7. Plan Detallado de Recomendaciones", md_es)
        self.assertIn("Tracker `Matomo`", md_es)
        self.assertIn("Tracker `VWO (Visual Website Optimizer)`", md_es)
        self.assertIn("Tracker `Snowplow`", md_es)
        self.assertIn("Cabecera HTTP ausente `Content-Security-Policy`", md_es)

        md_en = format_markdown_report("example.com", tech=tech, lang="en")
        self.assertIn("## 7. Detailed Remediation Recommendations", md_en)
        self.assertIn("Missing HTTP Header `Strict-Transport-Security`", md_en)


if __name__ == "__main__":
    unittest.main()
