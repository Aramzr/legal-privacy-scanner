"""Unit tests for the 12-point RGPD/LOPDGDD rubric and red-flag engine."""

import unittest

from legal_scanner.rubric import evaluate_policy_text


class TestRubric(unittest.TestCase):
    def test_red_flags_detected(self) -> None:
        sample = (
            "Los datos serán tratados por , , , , para [INSERTAR FINALIDAD]. "
            "Según la LOPD 15/1999, el usuario acepta esta política y deberá enviar "
            "fotocopia del DNI para ejercer sus derechos."
        )
        res = evaluate_policy_text(sample)
        self.assertEqual(res.criteria[-1].score, 0)  # c12 coherencia
        self.assertGreaterEqual(len(res.red_flags), 4)
        self.assertLess(res.index_100, 30.0)

    def test_strong_policy_scores_high(self) -> None:
        sample = """
        Responsable: Despacho Ejemplo, S.L.P., NIF B12345678, Calle Mayor 10, 28223 Pozuelo, contacto@ejemplo.es.
        Delegado de Protección de Datos (DPO): dpo@ejemplo.es.
        Finalidades del tratamiento: 1) Atención de consultas y presupuestos; 2) Prestación de servicios jurídicos y facturación;
        3) Selección de personal y currículum; 4) Comunicaciones comerciales.
        Base jurídica: art. 6.1.a) consentimiento para comunicaciones, art. 6.1.b) ejecución de un contrato para clientes,
        art. 6.1.c) obligación legal fiscal y art. 6.1.f) interés legítimo.
        Categorías de datos: datos identificativos, económicos y datos especialmente protegidos del art. 9.
        Destinatarios y encargados del tratamiento: proveedores tecnológicos con contrato del art. 28 RGPD.
        Transferencias internacionales: mediante Cláusulas Contractuales Tipo (SCC) y Data Privacy Framework (DPF).
        Plazo de conservación: 5 años para obligaciones civiles y 4 años fiscales.
        Derechos: acceso, rectificación, supresión, oposición, limitación y portabilidad, así como reclamación ante la AEPD.
        Medidas técnicas y organizativas de seguridad conforme al art. 32 RGPD, cifrado TLS y confidencialidad.
        Normativa aplicable: RGPD (UE) 2016/679 y LOPDGDD 3/2018.
        """ * 3
        res = evaluate_policy_text(sample)
        self.assertGreaterEqual(res.index_100, 85.0)
        self.assertEqual(len(res.red_flags), 0)


if __name__ == "__main__":
    unittest.main()
