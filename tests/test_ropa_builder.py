"""Unit tests for Art. 13 First-Layer & Art. 30 ROPA builder."""

import unittest

from legal_scanner.ropa_builder import FirstLayerAndRopaInput, build_first_layer_and_ropa


class TestRopaBuilder(unittest.TestCase):
    def test_generates_escaped_html_markdown_and_csv(self) -> None:
        inp = FirstLayerAndRopaInput(
            controller='Ejemplo <Legal> S.L.',
            purpose="Contact form inquiries",
            legal_basis="Art. 6.1.a RGPD — Consentimiento",
            rights_contact="privacidad@ejemplo.invalid",
            dpo_contact="dpo@ejemplo.invalid",
            policy_url="https://ejemplo.invalid/privacidad",
        )
        out = build_first_layer_and_ropa(inp)
        self.assertIn("Ejemplo &lt;Legal&gt; S.L.", out.first_layer_html)
        self.assertIn("dpo@ejemplo.invalid", out.first_layer_html)
        self.assertIn("Registro de Actividades de Tratamiento (Art. 30 RGPD", out.ropa_markdown)
        self.assertIn("record_sha256", out.ropa_csv)
        self.assertEqual(len(out.record_sha256), 64)


if __name__ == "__main__":
    unittest.main()
