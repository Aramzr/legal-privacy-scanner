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


def build_first_layer_and_ropa(inp: FirstLayerAndRopaInput) -> FirstLayerAndRopaOutput:
    """Generate AEPD-aligned First-Layer notice and Art. 30 ROPA entry."""
    ctrl = inp.controller.strip() or "[Responsable del Tratamiento]"
    purp = inp.purpose.strip() or "[Finalidad del Tratamiento]"
    basis = inp.legal_basis.strip() or "Art. 6.1.a RGPD — Consentimiento del interesado"
    rec = inp.recipients.strip() or "No se cederán datos a terceros, salvo obligación legal."
    rights = inp.rights_contact.strip() or "[email@empresa.com]"
    retention = inp.retention.strip() or "Durante el tiempo estrictamente necesario y plazos legales."
    url = inp.policy_url.strip() or "https://example.com/politica-de-privacidad/"
    dpo = inp.dpo_contact.strip()
    data_cat = inp.data_categories.strip() or "Datos identificativos y de contacto"
    subj_cat = inp.subject_categories.strip() or "Usuarios y clientes"
    transfers = inp.international_transfers.strip() or "No previstas"
    sec = inp.security_measures.strip() or "Medidas técnicas y organizativas Art. 32 RGPD."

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

    ropa_markdown = "\n".join(
        [
            f"# Registro de Actividades de Tratamiento (Art. 30 RGPD / Art. 31 LOPDGDD)",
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
