"""12-point RGPD / LOPDGDD documentary & red-flag rubric engine."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from typing import TYPE_CHECKING, List, Optional

if TYPE_CHECKING:
    from .infra_audit import InfraAuditResult
    from .tech_audit import TechAuditResult


@dataclass
class CriterionResult:
    code: str
    name: str
    score: int  # 0, 1, or 2
    status: str  # "FAIL" | "PARTIAL" | "PASS"
    evidence: List[str]
    recommendation: str


@dataclass
class RubricReport:
    total_score: int  # 0..24
    index_100: float  # 0..100
    maturity_band: str
    criteria: List[CriterionResult]
    red_flags: List[str]
    sales_hooks: List[str]

    def to_dict(self) -> dict:
        return {
            "total_score": self.total_score,
            "index_100": self.index_100,
            "maturity_band": self.maturity_band,
            "criteria": [asdict(c) for c in self.criteria],
            "red_flags": self.red_flags,
            "sales_hooks": self.sales_hooks,
        }


@dataclass
class CrossCheckResult:
    disclosed_vendors: List[dict] = field(default_factory=list)
    undisclosed_vendors: List[dict] = field(default_factory=list)
    policy_only_vendors: List[str] = field(default_factory=list)
    eipd_triggers: List[str] = field(default_factory=list)
    jurisdictional_alerts: List[str] = field(default_factory=list)
    dpia_suggested_triggers: List[str] = field(default_factory=list)
    evidence_bundle_sha256: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def _find_snippets(text: str, patterns: List[str], max_hits: int = 3) -> List[str]:
    hits: List[str] = []
    for pat in patterns:
        for m in re.finditer(pat, text, flags=re.IGNORECASE):
            start = max(0, m.start() - 45)
            end = min(len(text), m.end() + 65)
            snippet = re.sub(r"\s+", " ", text[start:end]).strip()
            if snippet not in hits:
                hits.append(snippet)
            if len(hits) >= max_hits:
                return hits
    return hits


def _has_any(text: str, patterns: List[str]) -> bool:
    return any(re.search(p, text, flags=re.IGNORECASE) for p in patterns)


def _extract_retention_periods(text: str) -> List[str]:
    """Return numeric year/month periods excluding minors-age clauses (e.g. 'menor de 13 años', '18 años de edad')."""
    age_context_re = re.compile(
        r"(?:menor(?:es)?\s+de|mayor(?:es)?\s+de|al\s+menos|tener|edad\s+m[ií]nima\s+de|menores\s+con)\s*$",
        re.IGNORECASE,
    )
    age_after_re = re.compile(r"^\s*(?:de\s+edad|o\s+m[aá]s)\b", re.IGNORECASE)
    periods: List[str] = []
    for m in re.finditer(r"\b(\d+)\s*(a[ñn]os?|mes(?:es)?)\b", text, re.IGNORECASE):
        before = text[max(0, m.start() - 35):m.start()]
        after = text[m.end():min(len(text), m.end() + 25)]
        if age_context_re.search(before) or age_after_re.search(after):
            continue
        periods.append(m.group(0))
    return periods


_CRITERIA_EN = {
    "c1": ("Controller & Contact", "Include full legal entity, NIF/CIF/EIN, postal address, privacy email, and Art. 27 EU Representative if outside the EEA."),
    "c2": ("Data Protection Officer (DPO)", "Designate a DPO (or document Art. 37 non-designation analysis) and publish a dedicated contact channel."),
    "c3": ("Processing Purposes", "Separate each processing purpose clearly (web inquiries, contracts, billing, HR, marketing)."),
    "c4": ("Legal Basis (Art. 6.1 GDPR)", "Map each purpose to its exact Art. 6.1 GDPR legal basis (a, b, c, f)."),
    "c5": ("Data Categories", "Specify categories of personal data processed (identifying, financial, employment, Art. 9 if applicable)."),
    "c6": ("Recipients & Processors (Art. 28)", "List recipient categories and data processors governed by Art. 28 GDPR contracts."),
    "c7": ("International Transfers (Ch. V)", "Identify non-EEA vendors, destination countries, and legal safeguards (DPF, SCCs, or adequacy decision)."),
    "c8": ("Retention Periods", "Define concrete retention periods per purpose (e.g. 4y tax, 5y civil, 12m leads) + Art. 32 LOPDGDD blocking."),
    "c9": ("Rights & AEPD Complaint", "List all 6 GDPR rights, consent withdrawal, and right to lodge a complaint with the AEPD."),
    "c10": ("Security Measures (Art. 32)", "Describe technical and organizational safeguards proportionate to risk (Art. 32 GDPR)."),
    "c11": ("Current Legal Framework", "Update legal references to GDPR (EU) 2016/679, LOPDGDD 3/2018, and LSSI 34/2002."),
    "c12": ("Documentary Coherence", "Fix empty fields, unreplaced template placeholders, and contradictory clauses."),
}


def evaluate_policy_text(text: str, lang: str = "es") -> RubricReport:
    """Evaluate a privacy policy text against the 12 RGPD/LOPDGDD criteria."""
    en = (lang or "es").lower().startswith("en")
    # Strip capture metadata header lines starting with '#'
    body_lines = [ln for ln in text.splitlines() if not ln.lstrip().startswith("#")]
    clean = re.sub(r"\s+", " ", "\n".join(body_lines)).strip()
    criteria: List[CriterionResult] = []
    red_flags: List[str] = []
    sales_hooks: List[str] = []

    # --- Red flag detectors (also feed c12 coherencia) ---
    if re.search(r"tratados por\s*[,;:\s]{3,}", clean, re.IGNORECASE):
        red_flags.append(
            "Empty or incomplete controller field detected (e.g. 'tratados por , , ,')."
            if en else
            "Campo del responsable vacío o incompleto (ej. 'tratados por , , ,')."
        )
    if re.search(r"\[[^\]]{3,40}\]", clean):
        bracket_hits = re.findall(r"\[[^\]]{3,40}\]", clean)[:3]
        red_flags.append(
            f"Unreplaced template placeholder detected: {', '.join(bracket_hits)}."
            if en else
            f"Plantilla sin sustituir detectada (corchetes): {', '.join(bracket_hits)}."
        )
    if re.search(r"LOPD\s*15/1999|Ley Orgánica\s*15/1999|LORTAD", clean, re.IGNORECASE):
        red_flags.append(
            "Repealed law cited (LOPD 15/1999 instead of LOPDGDD 3/2018)."
            if en else
            "Referencia normativa derogada (LOPD 15/1999)."
        )
    if re.search(r"(?:fotocopia|copia)\s+(?:del?\s+|de\s+su\s+)?(?:DNI|NIF|pasaporte)", clean, re.IGNORECASE):
        red_flags.append(
            "Requests ID/passport photocopy for rights exercise (AEPD data minimization risk)."
            if en else
            "Exige copia/fotocopia del DNI para ejercer derechos (riesgo de minimización AEPD)."
        )
    if re.search(
        r"(?:aceptación|acepta)\s+(?:expresa\s+)?(?:de\s+)?la\s+presente\s+política"
        r"|el\s+usuario\s+acepta\s+esta\s+política"
        r"|al\s+visitar\s+(?:el\s+sitio\s+web|esta\s+web)[^.]{0,60}acepta"
        r"|uso\s+continuado\s+(?:del\s+sitio\s+web|de\s+la\s+web)[^.]{0,80}aceptaci[oó]n",
        clean,
        re.IGNORECASE,
    ):
        red_flags.append(
            "Conflates Art. 13 transparency notice with invalid implied/browsewrap consent."
            if en else
            "Confunde deber de información (art. 13 RGPD) con consentimiento tácito/browsewrap inválido."
        )
    if re.search(
        r"transmitimos\s+el\s+n[uú]mero\s+completo\s+de\s+la\s+tarjeta"
        r"|(?:secure\s+sockets\s+layer|\bSSL\b)(?!.*TLS)",
        clean,
        re.IGNORECASE,
    ):
        red_flags.append(
            "PCI-DSS / obsolete security risk: mentions transmitting full card number or deprecated SSL without TLS."
            if en else
            "Riesgo PCI-DSS / seguridad obsoleta: cita transmisión de número completo de tarjeta o protocolo SSL obsoleto sin TLS."
        )
    if re.search(
        r"informaci[oó]n\s+an[oó]nima\s+que\s+no\s+es\s+personalmente\s+identificable.{0,320}\bIP\b",
        clean,
        re.IGNORECASE,
    ):
        red_flags.append(
            "Incorrect legal classification: labels IP address as anonymous non-personal data (invalid under Art. 4.1 GDPR / CJEU Breyer)."
            if en else
            "Calificación jurídica errónea: declara la dirección IP (o historial de compras) como información anónima no identificable (inválido bajo Art. 4.1 RGPD / STJUE Breyer)."
        )
    if re.search(r"menor(?:es)?\s+de\s+13\s+a[ñn]os", clean, re.IGNORECASE):
        red_flags.append(
            "US age threshold (COPPA 13 years) used in Spanish policy; Spain's Art. 7 LOPDGDD requires 14 years."
            if en else
            "Umbral de edad estadounidense (COPPA 13 años) aplicado a política en español; en España el Art. 7 LOPDGDD exige 14 años."
        )
    if re.search(
        r"se\s+eliminar[aá]n[^.]{0,80}inmediatamente\s+despu[eé]s\s+de\s+que\s+el\s+usuario\s+retire",
        clean,
        re.IGNORECASE,
    ):
        red_flags.append(
            "Promises 'immediate deletion' upon consent withdrawal, contradicting Art. 32 LOPDGDD statutory blocking and retention duties."
            if en else
            "Promesa de 'borrado inmediato' al retirar consentimiento: contradice el deber legal de bloqueo del Art. 32 LOPDGDD y plazos legales de conservación."
        )
    if re.search(r"microsoft\s+clarity|grabaciones\s+de\s+sesi[oó]n", clean, re.IGNORECASE) and re.search(
        r"pasaportes?|inmigraci[oó]n|pago|tarjeta|poderes|certificados|tr[aá]mites", clean, re.IGNORECASE
    ):
        red_flags.append(
            "Session recordings (Microsoft Clarity / session replay) disclosed on a portal handling payments, passports, or sensitive filings (high PII/PCI-DSS risk)."
            if en else
            "Grabaciones de sesión (Microsoft Clarity / session replay) declaradas sobre un portal que procesa pagos, pasaportes o trámites sensibles (alto riesgo de fuga PII y PCI-DSS v4.0.1 Req. 6.4.3)."
        )
    if re.search(
        r"\b(?:Washington,\s*DC|EE\.?\s*UU\.?|United\s+States|Delaware|Florida|California|New\s+York|Texas)\b",
        clean,
        re.IGNORECASE,
    ) and not re.search(r"representante\s+(?:en\s+la\s+UE|en\s+la\s+Uni[oó]n|art(?:[ií]culo|\.)\s*27)", clean, re.IGNORECASE):
        red_flags.append(
            "Controller located outside the EEA without a published EU Representative (Art. 27 GDPR)."
            if en else
            "Responsable ubicado fuera del EEE sin designación publicada de Representante en la UE (Art. 27 RGPD)."
        )
    if re.search(r"administrar\s+notificaciones[^.]{0,120}wonderpush", clean, re.IGNORECASE):
        red_flags.append(
            "Unedited third-party widget UI text pasted into legal notice (WonderPush)."
            if en else
            "Restos de interfaz de widget de terceros pegados sin depurar en el texto legal (WonderPush)."
        )
    if len(clean) < 1200:
        red_flags.append(
            f"Extremely short document ({len(clean)} chars); possibly an empty or incomplete page."
            if en else
            f"Documento extremadamente breve ({len(clean)} caracteres); posible página vacía o incompleta."
        )

    # c1: Titular y contacto (NIF/CIF, domicilio, email)
    has_nif = _has_any(clean, [r"\b[A-HJNP-SUVW]\s*-?\s*\d{7,8}[A-J0-9]?\b", r"\b\d{8}\s*-?\s*[A-Z]\b", r"\bNIF\b|\bCIF\b|\bEIN\b"])
    has_email = _has_any(clean, [r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"])
    has_address = _has_any(
        clean,
        [r"\b28\d{3}\b", r"\b(?:Calle|C/|Avda\.?|Avenida|Plaza|Paseo|Domicilio|St\s+NW|Street|Suite|Apt)\b"],
    )
    c1_pts = sum([has_nif, has_email, has_address])
    c1_score = 2 if c1_pts == 3 else (1 if c1_pts >= 1 else 0)
    criteria.append(
        CriterionResult(
            code="c1",
            name="Titular y contacto",
            score=c1_score,
            status="PASS" if c1_score == 2 else ("PARTIAL" if c1_score == 1 else "FAIL"),
            evidence=_find_snippets(clean, [r"\b(?:NIF|CIF|EIN)\b", r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", r"\b(?:Washington,\s*DC|Calle|Domicilio)\b"]),
            recommendation="Incluir razón social completa, NIF/CIF/EIN, domicilio postal, correo electrónico de privacidad y Representante Art. 27 si opera fuera del EEE.",
        )
    )

    # c2: DPO (Delegado de Protección de Datos) — ignore generic "en su caso, del DPO" boilerplate
    dpo_mentions = _find_snippets(
        clean,
        [r"delegad[oa]\s+de\s+protecci[oó]n\s+de\s+datos", r"\bDPD\b", r"\bDPO\b"],
    )
    only_boilerplate_dpo = bool(dpo_mentions) and _has_any(
        clean, [r"en\s+su\s+caso[,\s]+(?:del\s+)?delegad[oa]", r"si\s+procede[,\s]+(?:del\s+)?delegad[oa]"]
    )
    has_dpo_contact = _has_any(
        clean,
        [r"(?:dpo|dpd|delegad[oa][^.@]{0,60})[a-zA-Z0-9._%+-]*@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", r"dpo@|dpd@"],
    )
    no_dpo_explicit = _has_any(clean, [r"no\s+(?:está\s+obligad|dispone\s+de|cuenta\s+con)\s+delegad[oa]"])
    if dpo_mentions and has_dpo_contact and not no_dpo_explicit:
        c2_score = 2
    elif dpo_mentions and not only_boilerplate_dpo and not no_dpo_explicit:
        c2_score = 1
    else:
        c2_score = 0
    criteria.append(
        CriterionResult(
            code="c2",
            name="Delegado de Protección de Datos (DPO)",
            score=c2_score,
            status="PASS" if c2_score == 2 else ("PARTIAL" if c2_score == 1 else "FAIL"),
            evidence=dpo_mentions,
            recommendation="Designar DPO (o documentar análisis de no obligatoriedad) y publicar canal de contacto específico.",
        )
    )

    # c3: Finalidades
    fin_hits = _find_snippets(clean, [r"\bfinalidad(?:es)?\s+del\s+tratamiento", r"\bcon\s+qu[eé]\s+finalidad", r"trataremos\s+sus\s+datos\s+para"])
    multi_purposes = len(
        set(
            re.findall(
                r"\b(consultas?|presupuestos?|encargos?|facturaci[oó]n|selecci[oó]n\s+de\s+personal|curr[ií]culum|comunicaciones?\s+comerciales?|newsletter)\b",
                clean,
                re.IGNORECASE,
            )
        )
    )
    if fin_hits and multi_purposes >= 3:
        c3_score = 2
    elif fin_hits or multi_purposes >= 2:
        c3_score = 1
    else:
        c3_score = 0
    criteria.append(
        CriterionResult(
            code="c3",
            name="Finalidades del tratamiento",
            score=c3_score,
            status="PASS" if c3_score == 2 else ("PARTIAL" if c3_score == 1 else "FAIL"),
            evidence=fin_hits,
            recommendation="Separar cada finalidad de tratamiento (web/contacto, encargo profesional, facturación, RRHH).",
        )
    )

    # c4: Base jurídica (art. 6.1 con letras concretas)
    art6_letters = set(re.findall(r"(?:art(?:[ií]culo|\.)\s*)?6\.1\.?\s*([a-f])\b", clean, re.IGNORECASE))
    art6_evidence = _find_snippets(clean, [r"6\.1\.?\s*[a-f]\b"])
    base_general = _find_snippets(
        clean,
        [r"base\s+jur[ií]dica", r"legitimaci[oó]n\s+para\s+el\s+tratamiento", r"ejecuci[oó]n\s+de\s+un\s+contrato", r"inter[eé]s\s+leg[ií]timo"],
    )
    if len(art6_letters) >= 2:
        c4_score = 2
    elif art6_letters or base_general:
        c4_score = 1
        sales_hooks.append("Cita legitimación genérica pero omite las letras exactas del art. 6.1 RGPD por finalidad.")
    else:
        c4_score = 0
        sales_hooks.append("No identifica base jurídica conforme al art. 13.1.c RGPD.")
    criteria.append(
        CriterionResult(
            code="c4",
            name="Base jurídica (art. 6.1 RGPD)",
            score=c4_score,
            status="PASS" if c4_score == 2 else ("PARTIAL" if c4_score == 1 else "FAIL"),
            evidence=art6_evidence or base_general,
            recommendation="Vincular cada finalidad con su letra exacta del art. 6.1 RGPD (a, b, c, f).",
        )
    )

    # c5: Categorías de datos
    has_cat_header = _has_any(clean, [r"categor[ií]as?\s+de\s+datos", r"qu[eé]\s+datos\s+tratamos", r"tipolog[ií]a\s+de\s+datos"])
    cat_types = len(
        set(
            re.findall(
                r"\b(identificativos|de\s+contacto|econ[oó]micos|financieros|bancarios|acad[eé]micos|profesionales|laborales|especialmente\s+protegidos)\b",
                clean,
                re.IGNORECASE,
            )
        )
    )
    c5_score = 2 if (has_cat_header and cat_types >= 3) else (1 if (has_cat_header or cat_types >= 2) else 0)
    criteria.append(
        CriterionResult(
            code="c5",
            name="Categorías de datos",
            score=c5_score,
            status="PASS" if c5_score == 2 else ("PARTIAL" if c5_score == 1 else "FAIL"),
            evidence=_find_snippets(clean, [r"categor[ií]as?\s+de\s+datos", r"datos\s+identificativos"]),
            recommendation="Especificar categorías de datos tratados (identificativos, económicos, laborales, art. 9 si aplica).",
        )
    )

    # c6: Destinatarios y encargados
    dest_hits = _find_snippets(
        clean,
        [r"\bdestinatarios\b", r"encargad[oa]s?\s+del?\s+tratamiento", r"cesi[oó]n\s+de\s+datos"],
    )
    has_art28 = _has_any(clean, [r"encargad[oa]s?\s+del?\s+tratamiento", r"art(?:[ií]culo|\.)\s*28"])
    has_providers = _has_any(clean, [r"proveedores?\s+de\s+servicios", r"administraciones?\s+p[uú]blicas?", r"entidades?\s+bancarias?"])
    c6_score = 2 if (dest_hits and has_art28 and has_providers) else (1 if (dest_hits or has_providers) else 0)
    criteria.append(
        CriterionResult(
            code="c6",
            name="Destinatarios y encargados (art. 28)",
            score=c6_score,
            status="PASS" if c6_score == 2 else ("PARTIAL" if c6_score == 1 else "FAIL"),
            evidence=dest_hits,
            recommendation="Listar categorías de destinatarios y proveedores encargados del tratamiento con contrato art. 28.",
        )
    )

    # c7: Transferencias internacionales
    ti_hits = _find_snippets(
        clean,
        [r"transferencias?\s+internacionales?", r"fuera\s+del\s+EEE|Espacio\s+Econ[oó]mico\s+Europeo"],
    )
    ti_guarantees = _has_any(
        clean,
        [r"cl[aá]usulas?\s+contractuales?\s+tipo", r"\bSCC\b", r"Data\s+Privacy\s+Framework", r"\bDPF\b", r"decisi[oó]n\s+de\s+adecuaci[oó]n"],
    )
    if ti_hits and ti_guarantees:
        c7_score = 2
    elif ti_hits:
        c7_score = 1
    else:
        c7_score = 0
        sales_hooks.append("No documenta transferencias internacionales ni garantías (DPF / SCC) para cloud/analítica.")
    criteria.append(
        CriterionResult(
            code="c7",
            name="Transferencias internacionales",
            score=c7_score,
            status="PASS" if c7_score == 2 else ("PARTIAL" if c7_score == 1 else "FAIL"),
            evidence=ti_hits,
            recommendation="Identificar proveedores fuera del EEE, país y garantía jurídica (DPF, SCC o decisión de adecuación).",
        )
    )

    # c8: Plazo de conservación — require multiple concrete retention periods (excluding minors-age clauses)
    plazo_hits = _find_snippets(clean, [r"plazo\s+de\s+conservaci[oó]n", r"durante\s+cu[aá]nto\s+tiempo", r"se\s+conservar[aá]n"])
    concrete_periods = _extract_retention_periods(clean)
    immediate_delete = _has_any(
        clean, [r"se\s+eliminar[aá]n[^.]{0,80}inmediatamente\s+despu[eé]s\s+de\s+que\s+el\s+usuario\s+retire"]
    )
    if plazo_hits and len(concrete_periods) >= 2 and not immediate_delete:
        c8_score = 2
    elif (plazo_hits or concrete_periods) and not immediate_delete:
        c8_score = 1
        sales_hooks.append("Usa fórmulas vagas ('tiempo necesario') sin fijar plazos concretos por tipo de documento.")
    else:
        c8_score = 0
        if immediate_delete:
            sales_hooks.append(
                "Promete borrado inmediato al retirar consentimiento sin bloqueo legal Art. 32 LOPDGDD ni plazos legales."
            )
    criteria.append(
        CriterionResult(
            code="c8",
            name="Plazo de conservación",
            score=c8_score,
            status="PASS" if c8_score == 2 else ("PARTIAL" if c8_score == 1 else "FAIL"),
            evidence=plazo_hits,
            recommendation="Fijar plazos concretos por finalidad (ej. 4 años fiscal, 5 años civil, 12 meses leads) + bloqueo art. 32 LOPDGDD.",
        )
    )

    # c9: Derechos y AEPD
    rights_count = sum(
        1
        for r in [r"\bacceso\b", r"rectificaci[oó]n", r"supresi[oó]n", r"oposici[oó]n", r"limitaci[oó]n", r"portabilidad"]
        if re.search(r, clean, re.IGNORECASE)
    )
    has_aepd = _has_any(clean, [r"\bAEPD\b", r"Agencia\s+Espa[ñn]ola\s+de\s+Protecci[oó]n\s+de\s+Datos"])
    if rights_count >= 5 and has_aepd:
        c9_score = 2
    elif rights_count >= 2 or has_aepd:
        c9_score = 1
    else:
        c9_score = 0
    criteria.append(
        CriterionResult(
            code="c9",
            name="Derechos y reclamación AEPD",
            score=c9_score,
            status="PASS" if c9_score == 2 else ("PARTIAL" if c9_score == 1 else "FAIL"),
            evidence=_find_snippets(clean, [r"rectificaci[oó]n", r"\bAEPD\b"]),
            recommendation="Enumerar los 6 derechos RGPD, retirada del consentimiento y enlace a reclamación ante la AEPD.",
        )
    )

    # c10: Seguridad
    sec_hits = _find_snippets(
        clean,
        [r"medidas\s+(?:de\s+[ií]ndole\s+t[eé]cnica\s+y\s+organizativa|t[eé]cnicas\s+y\s+organizativas|de\s+seguridad)", r"art(?:[ií]culo|\.)\s*32"],
    )
    sec_specifics = _has_any(clean, [r"cifrado|SSL|TLS|control\s+de\s+acceso|copias?\s+de\s+seguridad|confidencialidad"])
    c10_score = 2 if (sec_hits and sec_specifics) else (1 if sec_hits else 0)
    criteria.append(
        CriterionResult(
            code="c10",
            name="Medidas de seguridad",
            score=c10_score,
            status="PASS" if c10_score == 2 else ("PARTIAL" if c10_score == 1 else "FAIL"),
            evidence=sec_hits,
            recommendation="Describir medidas técnicas y organizativas proporcionales al riesgo (art. 32 RGPD).",
        )
    )

    # c11: Vigencia normativa
    has_rgpd = _has_any(clean, [r"\bRGPD\b", r"2016/679"])
    has_lopdgdd = _has_any(clean, [r"\bLOPDGDD\b", r"3/2018"])
    has_obsolete = _has_any(clean, [r"LOPD\s*15/1999", r"Ley\s+Org[aá]nica\s*15/1999"])
    if has_rgpd and has_lopdgdd and not has_obsolete:
        c11_score = 2
    elif (has_rgpd or has_lopdgdd) and not has_obsolete:
        c11_score = 1
    else:
        c11_score = 0
    criteria.append(
        CriterionResult(
            code="c11",
            name="Vigencia normativa",
            score=c11_score,
            status="PASS" if c11_score == 2 else ("PARTIAL" if c11_score == 1 else "FAIL"),
            evidence=_find_snippets(clean, [r"2016/679|\bRGPD\b", r"3/2018|\bLOPDGDD\b"]),
            recommendation="Actualizar referencias a RGPD (UE) 2016/679, LOPDGDD 3/2018 y LSSI 34/2002.",
        )
    )

    # c12: Coherencia documental
    if not red_flags and len(clean) >= 3500:
        c12_score = 2
    elif len(red_flags) <= 1 and len(clean) >= 1800:
        c12_score = 1
    else:
        c12_score = 0
    criteria.append(
        CriterionResult(
            code="c12",
            name="Coherencia documental",
            score=c12_score,
            status="PASS" if c12_score == 2 else ("PARTIAL" if c12_score == 1 else "FAIL"),
            evidence=red_flags[:2],
            recommendation="Corregir campos vacíos, plantillas sin sustituir y cláusulas contradictorias.",
        )
    )

    if en:
        for c in criteria:
            if c.code in _CRITERIA_EN:
                c.name, c.recommendation = _CRITERIA_EN[c.code]

    total = sum(c.score for c in criteria)
    index_100 = round((total / 24.0) * 100.0, 1)

    if index_100 < 25:
        band = "0-25 (Critical Risk / Deficient documentation)" if en else "0-25 (Riesgo crítico / Documentación deficiente)"
    elif index_100 < 50:
        band = "25-50 (Low Maturity / Remediation needed)" if en else "25-50 (Madurez baja / Requiere adecuación)"
    elif index_100 < 75:
        band = "50-75 (Medium Maturity / Adjustments recommended)" if en else "50-75 (Madurez media / Ajustes recomendados)"
    else:
        band = "75-100 (High Maturity / Solid compliance)" if en else "75-100 (Alta madurez / Cumplimiento sólido)"

    return RubricReport(
        total_score=total,
        index_100=index_100,
        maturity_band=band,
        criteria=criteria,
        red_flags=red_flags,
        sales_hooks=sales_hooks,
    )


def cross_check_policy_vs_infra(
    policy_text: str,
    infra: Optional["InfraAuditResult"] = None,
    tech: Optional["TechAuditResult"] = None,
) -> CrossCheckResult:
    """Nivel 3 forensic cross-check: compare live/passive infrastructure against policy disclosures."""
    body_lines = [ln for ln in policy_text.splitlines() if not ln.lstrip().startswith("#")]
    clean = re.sub(r"\s+", " ", "\n".join(body_lines)).strip()

    disclosed: List[dict] = []
    undisclosed: List[dict] = []

    if infra is not None:
        for v in infra.detected_vendors:
            matched = _has_any(clean, v.policy_patterns) if v.policy_patterns else (v.name.lower() in clean.lower())
            item = {
                "name": v.name,
                "category": v.category,
                "jurisdiction": v.jurisdiction,
                "dpf_status": v.dpf_status,
                "evidence_sources": v.evidence_sources,
            }
            if matched:
                disclosed.append(item)
            else:
                undisclosed.append(item)

    if tech is not None and not tech.error:
        already = {d["name"] for d in disclosed} | {u["name"] for u in undisclosed}
        for tr in tech.trackers_detected:
            if tr in already:
                continue
            token = tr.split("/")[0].strip().lower()
            item = {
                "name": tr,
                "category": "Tracker detectado en HTML",
                "jurisdiction": "US / Tercero",
                "dpf_status": "Verificar DPF / SCC 2021 + bloqueo pre-consentimiento",
                "evidence_sources": ["HTML live"],
            }
            if token in clean.lower():
                disclosed.append(item)
            else:
                undisclosed.append(item)

    # Identify third-party vendors mentioned in policy text itself (even if not in DNS)
    policy_vendor_checks = [
        ("Microsoft Clarity / Advertising", [r"microsoft\s+clarity", r"microsoft\s+advertising"]),
        ("Google Analytics", [r"google\s+analytics"]),
        ("WonderPush", [r"\bwonderpush\b"]),
        ("USPS", [r"\busps\b"]),
        ("WhatsApp (Meta)", [r"\bwhatsapp\b"]),
    ]
    infra_names = {d["name"] for d in disclosed} | {u["name"] for u in undisclosed}
    policy_only: List[str] = []
    for label, pats in policy_vendor_checks:
        if _has_any(clean, pats) and label not in infra_names:
            policy_only.append(label)

    # AEPD Art. 35.4 Mandatory EIPD trigger checks
    eipd_triggers: List[str] = []
    if _has_any(clean, [r"pasaportes?", r"inmigraci[oó]n", r"antecedentes\s+penales", r"permisos?\s+de\s+entrada", r"poderes"]):
        eipd_triggers.append(
            "Criterio AEPD #4/#9 (Datos sensibles / documentos oficiales de identidad / migrantes): tramitación de pasaportes, permisos o documentos migratorios."
        )
    if _has_any(clean, [r"enlazar\s+o\s+combinar\s+su\s+informaci[oó]n\s+con\s+otra\s+informaci[oó]n\s+que\s+obtengamos\s+de\s+terceros", r"combinar\s+(?:sus\s+)?datos\s+con\s+terceros"]):
        eipd_triggers.append(
            "Criterio AEPD #8 (Combinación o enriquecimiento de conjuntos de datos con terceros): la política declara explícitamente combinar datos del usuario con información de terceros."
        )
    if _has_any(clean, [r"microsoft\s+clarity", r"grabaciones\s+de\s+sesi[oó]n", r"mapas\s+de\s+calor"]):
        eipd_triggers.append(
            "Criterio AEPD #10 (Tecnologías intrusivas / observación sistemática): grabaciones de sesión y mapas de calor (Microsoft Clarity) sobre un portal transaccional."
        )
    if _has_any(clean, [r"menor(?:es)?\s+de\s+(?:13|14|18)\s+a[ñn]os", r"menores\s+de\s+edad"]):
        eipd_triggers.append(
            "Criterio AEPD #9 (Colectivos vulnerables / menores): evaluar si se tramitan pasaportes o actas de menores y verificar prueba de patria potestad (Art. 7 LOPDGDD)."
        )

    # Multi-jurisdictional & regulatory conflict alerts
    jurisdictional_alerts: List[str] = []
    is_us_controller = _has_any(clean, [r"Washington,\s*DC", r"\bEE\.?\s*UU\.?\b", r"\bUnited\s+States\b", r"\bInc\.\b"])
    has_art27 = _has_any(clean, [r"representante\s+(?:en\s+la\s+UE|art(?:[ií]culo|\.)\s*27)"])
    if is_us_controller and not has_art27:
        jurisdictional_alerts.append(
            "Art. 27 RGPD (Extraterritorialidad): entidad estadounidense sin Representante en la UE publicado (EDPB 3/2018; precedente sancionador Locatefamily.com: 525.000 €)."
        )

    has_cuba_or_consular = _has_any(clean, [r"\bCuba\b", r"pasaportes?", r"pr[oó]rrogas?\s+de\s+estancia", r"permisos?\s+de\s+entrada"])
    if is_us_controller and has_cuba_or_consular:
        jurisdictional_alerts.append(
            "Colisión OFAC 10 años vs. RGPD/LOPDGDD: la regla OFAC CACR (31 CFR § 501.601 / § 515.572, en vigor desde 12/03/2025) exige 10 años de conservación a operadores EE. UU. vinculados a Cuba, chocando con el 'borrado inmediato' declarado, el Art. 32 LOPDGDD, las Directrices EDPB 02/2024 (Art. 48 RGPD) y el Estatuto de Bloqueo UE (Reg. 2271/96)."
        )
        jurisdictional_alerts.append(
            "Transferencias a Cuba sin adecuación UE (Cap. V RGPD): Cuba (Ley 149/2022) carece de decisión de adecuación y autoridad independiente; los envíos consulares deben restringirse caso por caso bajo Art. 49.1(b)/(c) (EDPB 2/2018)."
        )

    if _has_any(clean, [r"transmitimos\s+el\s+n[uú]mero\s+completo\s+de\s+la\s+tarjeta", r"tarjeta\s+de\s+cr[eé]dito", r"microsoft\s+clarity"]):
        jurisdictional_alerts.append(
            "PCI-DSS v4.0.1 (Req. 6.4.3 y 11.6.1, obligatorios desde 31/03/2025) + SAQ-A Rev 1: la afirmación de transmitir el PAN completo por SSL y la presencia de scripts de terceros (Clarity/Analytics/Chat) exponen a reclasificación SAQ-D o bloqueo de pasarela."
        )

    us_vendors = [v["name"] for v in (disclosed + undisclosed) if "US" in v.get("jurisdiction", "")]
    if us_vendors and not _has_any(clean, [r"Data\s+Privacy\s+Framework", r"\bDPF\b", r"Cl[aá]usulas?\s+Contractuales?\s+Tipo", r"\bSCC\b"]):
        jurisdictional_alerts.append(
            f"Transferencias a EE. UU. sin garantías Cap. V RGPD documentadas ({', '.join(us_vendors[:6])}): exigir DPF activo + respaldo SCC 2021 + TIA ante el recurso pendiente en TJUE (C-703/25 P)."
        )

    dpia_suggested: List[str] = []
    joined_triggers = " ".join(eipd_triggers + jurisdictional_alerts).lower()
    if (tech and tech.trackers_detected) or any(k in joined_triggers for k in ("perfil", "seguimiento", "clarity", "pixel", "analytics")):
        dpia_suggested.append("profiling")
    if any(k in joined_triggers for k in ("art. 9", "especialmente protegidos", "salud", "pasaporte", "biométric")):
        dpia_suggested.append("sensitive_data")
    if "gran escala" in joined_triggers:
        dpia_suggested.append("large_scale")
    if any(k in joined_triggers for k in ("combinación", "cruce", "datasets")):
        dpia_suggested.append("dataset_matching")
    if us_vendors or any(k in joined_triggers for k in ("transferencia", "cap. v", "cuba", "ofac", "ee. uu.")):
        dpia_suggested.append("international_or_exclusion")

    result = CrossCheckResult(
        disclosed_vendors=disclosed,
        undisclosed_vendors=undisclosed,
        policy_only_vendors=policy_only,
        eipd_triggers=eipd_triggers,
        jurisdictional_alerts=jurisdictional_alerts,
        dpia_suggested_triggers=dpia_suggested,
        evidence_bundle_sha256="",
    )
    bundle_payload = {
        "policy_sha256": hashlib.sha256(clean.encode("utf-8")).hexdigest(),
        "infra_sha256": infra.evidence_sha256 if infra else None,
        "cross_check": result.to_dict(),
    }
    result.evidence_bundle_sha256 = hashlib.sha256(
        json.dumps(bundle_payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    return result

