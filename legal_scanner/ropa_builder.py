"""Art. 13 RGPD / Art. 11 LOPDGDD First-Layer (Primera Capa) & Art. 30 ROPA Builder.

Zero-dependency module for DPOs and compliance teams to generate AEPD-aligned
First-Layer privacy notices (HTML + plain text) and standardized Art. 30 RGPD /
Art. 31 LOPDGDD Record of Processing Activities (ROPA / RAT) entries.

Author: Aram Zaldivar Rodriguez
License: Apache-2.0
"""

from __future__ import annotations

import csv
import hashlib
import html
import io
import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Dict


@dataclass
class FirstLayerAndRopaInput:
    controller: str
    purpose: str
    legal_basis: str
    recipients: str = "No se cederán datos a terceros, salvo obligación legal."
    rights_contact: str = ""
    retention: str = "Durante el tiempo necesario para cumplir la finalidad y obligaciones legales."
    policy_url: str = "https://example.com/politica-de-privacidad/"
    dpo_contact: str = ""
    data_categories: str = "Datos identificativos y de contacto"
    subject_categories: str = "Clientes, usuarios web y contactos"
    international_transfers: str = "No previstas"
    security_measures: str = "Control de acceso, cifrado en tránsito (TLS) y copias de seguridad (Art. 32 RGPD)."


@dataclass
class FirstLayerAndRopaOutput:
    generated_at_utc: str
    first_layer_html: str
    first_layer_text: str
    ropa_markdown: str
    ropa_csv: str
    record_sha256: str
    input_data: Dict[str, str]

    def to_dict(self) -> dict:
        return asdict(self)


def build_first_layer_and_ropa(inp: FirstLayerAndRopaInput, lang: str = "es") -> FirstLayerAndRopaOutput:
    """Generate AEPD/GDPR-aligned First-Layer notice and Art. 30 ROPA entry in ES or EN."""
    en = (lang or "es").lower().startswith("en")
    ctrl = inp.controller.strip() or ("[Data Controller]" if en else "[Responsable del Tratamiento]")
    purp = inp.purpose.strip() or ("[Processing Purpose]" if en else "[Finalidad del Tratamiento]")
    basis = inp.legal_basis.strip() or ("Art. 6.1.a GDPR — Consent of the data subject" if en else "Art. 6.1.a RGPD — Consentimiento del interesado")
    rec = inp.recipients.strip() or ("No data will be shared with third parties, except under legal obligation." if en else "No se cederán datos a terceros, salvo obligación legal.")
    rights = inp.rights_contact.strip() or ("[privacy@company.com]" if en else "[email@empresa.com]")
    retention = inp.retention.strip() or ("For the time strictly necessary and statutory retention periods." if en else "Durante el tiempo estrictamente necesario y plazos legales.")
    url = inp.policy_url.strip() or "https://example.com/politica-de-privacidad/"
    dpo = inp.dpo_contact.strip()
    data_cat = inp.data_categories.strip() or ("Identifying and contact data" if en else "Datos identificativos y de contacto")
    subj_cat = inp.subject_categories.strip() or ("Clients, website users, and contacts" if en else "Usuarios y clientes")
    transfers = inp.international_transfers.strip() or ("None envisaged" if en else "No previstas")
    sec = inp.security_measures.strip() or ("Technical and organizational measures (Art. 32 GDPR)." if en else "Medidas técnicas y organizativas Art. 32 RGPD.")

    if en:
        dpo_html = f"<br>\n  <strong>Data Protection Officer (DPO):</strong> {html.escape(dpo)}" if dpo else ""
        dpo_txt = f"\nData Protection Officer (DPO): {dpo}" if dpo else ""
        first_layer_html = (
            '<div class="rgpd-first-layer">\n'
            "  <p><strong>Basic Data Protection Information (Art. 13 GDPR):</strong><br>\n"
            f"  <strong>Controller:</strong> {html.escape(ctrl)}{dpo_html}<br>\n"
            f"  <strong>Purpose:</strong> {html.escape(purp)}<br>\n"
            f"  <strong>Legal Basis:</strong> {html.escape(basis)}<br>\n"
            f"  <strong>Recipients:</strong> {html.escape(rec)}<br>\n"
            f"  <strong>Rights:</strong> Access, rectify, and erase your data, as well as other GDPR rights, "
            f"by contacting {html.escape(rights)}.<br>\n"
            f'  <strong>Additional Information:</strong> See our full '
            f'<a href="{html.escape(url)}">Privacy Policy</a>.</p>\n'
            "</div>"
        )
        first_layer_text = (
            "BASIC DATA PROTECTION INFORMATION (ART. 13 GDPR)\n"
            f"Controller: {ctrl}{dpo_txt}\n"
            f"Purpose: {purp}\n"
            f"Legal Basis: {basis}\n"
            f"Recipients: {rec}\n"
            f"Rights: Access, rectify, and erase data, and exercise other GDPR rights via {rights}.\n"
            f"Additional Information: {url}"
        )
    else:
        dpo_html = f"<br>\n  <strong>Delegado de Protección de Datos (DPO):</strong> {html.escape(dpo)}" if dpo else ""
        dpo_txt = f"\nDelegado de Protección de Datos (DPO): {dpo}" if dpo else ""
        first_layer_html = (
            '<div class="rgpd-first-layer">\n'
            "  <p><strong>Información básica sobre protección de datos:</strong><br>\n"
            f"  <strong>Responsable:</strong> {html.escape(ctrl)}{dpo_html}<br>\n"
            f"  <strong>Finalidad:</strong> {html.escape(purp)}<br>\n"
            f"  <strong>Legitimación:</strong> {html.escape(basis)}<br>\n"
            f"  <strong>Destinatarios:</strong> {html.escape(rec)}<br>\n"
            f"  <strong>Derechos:</strong> Acceder, rectificar y suprimir los datos, así como otros derechos, "
            f"escribiendo a {html.escape(rights)}.<br>\n"
            f'  <strong>Información adicional:</strong> Consulte la información detallada en nuestra '
            f'<a href="{html.escape(url)}">Política de Privacidad</a>.</p>\n'
            "</div>"
        )
        first_layer_text = (
            "INFORMACIÓN BÁSICA SOBRE PROTECCIÓN DE DATOS\n"
            f"Responsable: {ctrl}{dpo_txt}\n"
            f"Finalidad: {purp}\n"
            f"Legitimación: {basis}\n"
            f"Destinatarios: {rec}\n"
            f"Derechos: Acceder, rectificar y suprimir los datos, y demás derechos, en {rights}.\n"
            f"Información adicional: {url}"
        )

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    clean_dict = {
        "controller": ctrl,
        "dpo_contact": dpo or "N/A",
        "purpose": purp,
        "legal_basis": basis,
        "data_categories": data_cat,
        "subject_categories": subj_cat,
        "recipients": rec,
        "international_transfers": transfers,
        "retention": retention,
        "rights_contact": rights,
        "security_measures": sec,
        "policy_url": url,
    }
    record_sha256 = hashlib.sha256(
        json.dumps(clean_dict, sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()

    if en:
        ropa_markdown = "\n".join(
            [
                "# Record of Processing Activities (ROPA — Art. 30 GDPR)",
                f"**Generated (UTC):** {now}  ",
                f"**Integrity Hash SHA-256 (Art. 5.2 GDPR):** `{record_sha256}`",
                "",
                "| Art. 30 GDPR Field | Details |",
                "|---|---|",
                f"| **Data Controller** | {ctrl} |",
                f"| **DPO Contact** | {dpo or 'N/A'} |",
                f"| **Processing Purpose** | {purp} |",
                f"| **Legal Basis (Art. 6 / 9)** | {basis} |",
                f"| **Data Subject Categories** | {subj_cat} |",
                f"| **Data Categories** | {data_cat} |",
                f"| **Recipients / Processors** | {rec} |",
                f"| **International Transfers** | {transfers} |",
                f"| **Retention Periods** | {retention} |",
                f"| **Rights Channel** | {rights} |",
                f"| **Security Measures (Art. 32)** | {sec} |",
                f"| **Privacy Policy (2nd Layer)** | {url} |",
                "",
            ]
        )
    else:
        ropa_markdown = "\n".join(
            [
                "# Registro de Actividades de Tratamiento (Art. 30 RGPD / Art. 31 LOPDGDD)",
                f"**Fecha de generación (UTC):** {now}  ",
                f"**Huella SHA-256 (Art. 5.2 RGPD):** `{record_sha256}`",
                "",
                "| Campo Art. 30 RGPD | Detalle |",
                "|---|---|",
                f"| **Responsable del tratamiento** | {ctrl} |",
                f"| **Contacto DPO** | {dpo or 'N/A'} |",
                f"| **Finalidad del tratamiento** | {purp} |",
                f"| **Base jurídica (Art. 6 / 9)** | {basis} |",
                f"| **Categorías de interesados** | {subj_cat} |",
                f"| **Categorías de datos** | {data_cat} |",
                f"| **Destinatarios / Encargados** | {rec} |",
                f"| **Transferencias internacionales** | {transfers} |",
                f"| **Plazos de conservación** | {retention} |",
                f"| **Canal de derechos** | {rights} |",
                f"| **Medidas de seguridad (Art. 32)** | {sec} |",
                f"| **Política de privacidad (2.ª capa)** | {url} |",
                "",
            ]
        )

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(list(clean_dict.keys()) + ["record_sha256", "generated_at_utc"])
    writer.writerow(list(clean_dict.values()) + [record_sha256, now])
    ropa_csv = buf.getvalue().strip()

    return FirstLayerAndRopaOutput(
        generated_at_utc=now,
        first_layer_html=first_layer_html,
        first_layer_text=first_layer_text,
        ropa_markdown=ropa_markdown,
        ropa_csv=ropa_csv,
        record_sha256=record_sha256,
        input_data=clean_dict,
    )
