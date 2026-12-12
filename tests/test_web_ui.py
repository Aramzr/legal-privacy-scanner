"""Unit tests for the zero-dependency Web UI and JSON API."""

import json
import threading
import unittest
import urllib.error
import urllib.request

from legal_scanner.web_ui import create_server


class TestWebUI(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = create_server(host="127.0.0.1", port=0)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def _url(self, path: str) -> str:
        return f"http://127.0.0.1:{self.port}{path}"

    def test_index_serves_html(self) -> None:
        with urllib.request.urlopen(self._url("/")) as resp:
            self.assertEqual(resp.status, 200)
            html = resp.read().decode("utf-8")
            self.assertIn("Legal Privacy Scanner", html)
            self.assertIn("DPIA (EIPD) Triage Wizard", html)
            self.assertIn("First-Layer &amp; ROPA Builder", html)
            self.assertIn("4. Help &amp; Guide", html)

    def test_health_endpoint(self) -> None:
        with urllib.request.urlopen(self._url("/health")) as resp:
            self.assertEqual(resp.status, 200)
            data = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(data["status"], "ok")

    def test_evaluate_endpoint_scores_policy(self) -> None:
        payload = json.dumps({
            "text": "Responsable: Ejemplo S.L., NIF B12345678, contacto@ejemplo.es. Derechos ante la AEPD. RGPD y LOPDGDD."
        }).encode("utf-8")
        req = urllib.request.Request(
            self._url("/api/evaluate"),
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.status, 200)
            data = json.loads(resp.read().decode("utf-8"))
            self.assertIn("rubric", data)
            self.assertIn("markdown", data)
            self.assertGreaterEqual(data["rubric"]["total_score"], 4)

    def test_evaluate_empty_text_returns_400(self) -> None:
        payload = json.dumps({"text": ""}).encode("utf-8")
        req = urllib.request.Request(
            self._url("/api/evaluate"),
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req)
        self.assertEqual(ctx.exception.code, 400)

    def test_dpia_endpoint_with_lia(self) -> None:
        payload = json.dumps({
            "activity_name": "Customer Scoring",
            "controller": "Ejemplo S.L.",
            "triggers": ["profiling", "large_scale"],
            "likelihood": "high",
            "severity": "high",
            "controls_strength": "partial",
            "lia": {
                "purpose_clear": True,
                "strictly_necessary": True,
                "reasonable_expectation": True,
                "low_impact_or_mitigated": True,
                "opt_out_available": True,
            },
        }).encode("utf-8")
        req = urllib.request.Request(
            self._url("/api/dpia"),
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.status, 200)
            data = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(data["report"]["verdict"], "MANDATORY")
            self.assertEqual(data["report"]["inherent_risk"], "HIGH")
            self.assertEqual(data["report"]["residual_risk"], "HIGH")
            self.assertEqual(data["report"]["lia"]["verdict"], "PASS")
            self.assertIn("Part 1 — Purpose Test", data["markdown"])

    def test_ropa_endpoint(self) -> None:
        payload = json.dumps({
            "controller": "Ejemplo S.L.",
            "purpose": "Newsletter",
            "legal_basis": "Art. 6.1.a RGPD",
            "rights_contact": "privacidad@ejemplo.invalid",
        }).encode("utf-8")
        req = urllib.request.Request(
            self._url("/api/ropa"),
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.status, 200)
            data = json.loads(resp.read().decode("utf-8"))
            self.assertIn("rgpd-first-layer", data["first_layer_html"])
            self.assertIn("Art. 30 RGPD", data["ropa_markdown"])
            self.assertIn("record_sha256", data["ropa_csv"])

    def test_bilingual_report_generation(self) -> None:
        # English policy diagnostic
        req_en = urllib.request.Request(
            self._url("/api/evaluate"),
            data=json.dumps({"text": "Responsable: Ejemplo S.L., RGPD y LOPDGDD.", "lang": "en"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_en) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            self.assertIn("Deep Technical-Legal Privacy Diagnostic", data["markdown"])

        # Spanish DPIA record
        req_dpia_es = urllib.request.Request(
            self._url("/api/dpia"),
            data=json.dumps({"activity_name": "Portal Web", "triggers": ["profiling", "large_scale"], "lang": "es"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_dpia_es) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            self.assertIn("Registro de Triaje EIPD", data["markdown"])

        # English ROPA entry
        req_ropa_en = urllib.request.Request(
            self._url("/api/ropa"),
            data=json.dumps({"controller": "Acme Ltd", "purpose": "Contact", "lang": "en"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_ropa_en) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            self.assertIn("Record of Processing Activities (ROPA", data["ropa_markdown"])
            self.assertIn("Basic Data Protection Information", data["first_layer_html"])

    def test_clear_cache_and_no_store_headers(self) -> None:
        with urllib.request.urlopen(self._url("/")) as resp:
            self.assertIn("no-store", resp.headers.get("Cache-Control", ""))
            html = resp.read().decode("utf-8")
            self.assertIn("btn-clear-cache", html)

        req = urllib.request.Request(
            self._url("/api/clear-cache"),
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.status, 200)
            self.assertIn("no-store", resp.headers.get("Cache-Control", ""))
            data = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(data["status"], "cleared")

    def test_evaluate_includes_subject_in_markdown(self) -> None:
        payload = json.dumps({
            "text": "Responsable: Despacho Ejemplo S.L., NIF B12345678, privacidad@ejemplo.invalid. RGPD y LOPDGDD.",
            "subject": "Despacho Ejemplo S.L.",
            "lang": "es",
        }).encode("utf-8")
        req = urllib.request.Request(
            self._url("/api/evaluate"),
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.status, 200)
            data = json.loads(resp.read().decode("utf-8"))
            self.assertIn("Despacho Ejemplo S.L.", data["markdown"])


if __name__ == "__main__":
    unittest.main()
