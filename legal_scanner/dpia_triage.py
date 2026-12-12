"""AEPD / Art. 35 RGPD DPIA (EIPD) & Art. 6.1.f Legitimate Interest (LIA) Triage Engine.

Zero-dependency module for DPOs and compliance teams to evaluate whether a processing
activity requires a Data Protection Impact Assessment (EIPD) under RGPD Art. 35 and
AEPD Art. 35.4 criteria, and to document a 3-part Legitimate Interest Assessment (LIA).

Author: Aram Zaldivar Rodriguez
License: Apache-2.0
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional


@dataclass(frozen=True)
class DpiaCriterion:
    code: str
    title: str
    legal_ref: str
    description: str
    safeguard_hint: str
    title_es: str = ""
    description_es: str = ""
    safeguard_hint_es: str = ""


DPIA_CRITERIA: List[DpiaCriterion] = [
    DpiaCriterion(
        code="profiling",
        title="Evaluation, scoring, or profiling",
        legal_ref="Art. 35.3.a RGPD / EDPB WP248 #1",
        description="Systematic and extensive evaluation of personal aspects, profiling, or predictive scoring.",
        safeguard_hint="Document scoring logic, enable human-in-the-loop review, and provide opt-out/explanation.",
        title_es="Evaluación, puntuación o elaboración de perfiles",
        description_es="Evaluación sistemática y exhaustiva de aspectos personales, perfilado o puntuación predictiva.",
        safeguard_hint_es="Documentar la lógica de puntuación, habilitar revisión humana y ofrecer oposición/explicación.",
    ),
    DpiaCriterion(
        code="automated_decisions",
        title="Automated decisions with legal/significant effect",
        legal_ref="Art. 22 & 35.3.a RGPD / EDPB WP248 #2",
        description="Automated decision-making producing legal effects or similarly significant impact on individuals.",
        safeguard_hint="Implement meaningful human intervention (Art. 22.3) and contestation channel.",
        title_es="Decisiones automatizadas con efectos jurídicos/significativos",
        description_es="Toma de decisiones automatizadas con efectos jurídicos o impacto significativo sobre las personas.",
        safeguard_hint_es="Implementar intervención humana significativa (Art. 22.3) y canal de impugnación.",
    ),
    DpiaCriterion(
        code="systematic_monitoring",
        title="Systematic monitoring / CCTV / employee tracking",
        legal_ref="Art. 35.3.c RGPD / AEPD Art. 35.4",
        description="Systematic monitoring of publicly accessible areas, geolocation, or workplace/employee monitoring.",
        safeguard_hint="Define strict purpose limitation, visible signage/notices, and short retention windows.",
        title_es="Observación sistemática / videovigilancia / control laboral",
        description_es="Observación sistemática de zonas públicas, geolocalización o control/monitorización laboral.",
        safeguard_hint_es="Definir limitación estricta de finalidad, cartelería/avisos visibles y plazos breves de conservación.",
    ),
    DpiaCriterion(
        code="sensitive_data",
        title="Special categories (Art. 9) or criminal data (Art. 10)",
        legal_ref="Art. 35.3.b RGPD / LOPDGDD Art. 9",
        description="Processing health, biometric, genetic, union, religious, or criminal offense data.",
        safeguard_hint="Apply strict RBAC, encryption at rest/in transit, and explicit Art. 9.2 legal exception.",
        title_es="Categorías especiales (Art. 9) o datos penales (Art. 10)",
        description_es="Tratamiento de datos de salud, biométricos, genéticos, sindicales, religiosos o penales.",
        safeguard_hint_es="Aplicar control de acceso RBAC estricto, cifrado en reposo/tránsito y excepción explícita del Art. 9.2.",
    ),
    DpiaCriterion(
        code="large_scale",
        title="Large-scale data processing",
        legal_ref="Art. 35.3.b RGPD / AEPD Art. 35.4",
        description="High volume of data subjects, wide geographical scope, or long-duration continuous processing.",
        safeguard_hint="Enforce data minimization, periodic purge schedules, and DPO oversight.",
        title_es="Tratamiento de datos a gran escala",
        description_es="Alto volumen de interesados, amplio alcance geográfico o tratamiento continuo de larga duración.",
        safeguard_hint_es="Aplicar minimización de datos, calendarios periódicos de supresión y supervisión del DPD.",
    ),
    DpiaCriterion(
        code="dataset_matching",
        title="Matching or combining datasets",
        legal_ref="EDPB WP248 #6 / AEPD Art. 35.4",
        description="Combining datasets from different sources or purposes beyond the subject's original expectation.",
        safeguard_hint="Separate identifiers where possible and verify purpose compatibility (Art. 6.4 RGPD).",
        title_es="Combinación o cruce de conjuntos de datos",
        description_es="Cruce o combinación de bases de datos de distintas fuentes o fines fuera de la expectativa original.",
        safeguard_hint_es="Separar identificadores cuando sea posible y verificar la compatibilidad de fines (Art. 6.4 RGPD).",
    ),
    DpiaCriterion(
        code="vulnerable_subjects",
        title="Vulnerable data subjects",
        legal_ref="EDPB WP248 #7 / LOPDGDD Art. 7 (minors <14)",
        description="Processing data of minors, patients, elderly, employees, or individuals with power imbalance.",
        safeguard_hint="Use age-verification/parental consent (<14 in Spain) and clear plain-language notices.",
        title_es="Sujetos vulnerables",
        description_es="Tratamiento de datos de menores (<14 años), pacientes, personas mayores o empleados.",
        safeguard_hint_es="Verificar edad/consentimiento parental (<14 en España) y redactar avisos en lenguaje claro.",
    ),
    DpiaCriterion(
        code="innovative_tech",
        title="Innovative technology or AI / biometric systems",
        legal_ref="Art. 35.1 RGPD / EDPB WP248 #8 / AEPD Art. 35.4",
        description="Use of new technologies, AI/LLM workflows, IoT, or biometrics with uncertain privacy impact.",
        safeguard_hint="Run pre-deployment privacy-by-design review, disable vendor model training, and test accuracy.",
        title_es="Tecnología innovadora, IA o sistemas biométricos",
        description_es="Uso de tecnologías nuevas, IA/LLM, IoT o biometría con impacto incierto sobre la privacidad.",
        safeguard_hint_es="Realizar privacidad desde el diseño, desactivar entrenamiento de modelos del proveedor y validar precisión.",
    ),
    DpiaCriterion(
        code="international_or_exclusion",
        title="Non-adequate transfers or exclusion from rights/services",
        legal_ref="Cap. V RGPD / EDPB WP248 #9",
        description="Transfers outside EEA without adequacy decision, or processing that blocks access to a service/right.",
        safeguard_hint="Execute SCCs + Transfer Impact Assessment (TIA) and supplementary encryption measures.",
        title_es="Transferencias sin adecuación o exclusión de derechos/servicios",
        description_es="Transferencias fuera del EEE sin decisión de adecuación o tratamientos que impiden acceder a un servicio/derecho.",
        safeguard_hint_es="Firmar Cláusulas Contractuales Tipo (SCC) + evaluación TIA y aplicar cifrado suplementario.",
    ),
]

CRITERIA_BY_CODE: Dict[str, DpiaCriterion] = {c.code: c for c in DPIA_CRITERIA}


@dataclass
class LiaAssessment:
    purpose_clear: bool
    strictly_necessary: bool
    reasonable_expectation: bool
    low_impact_or_mitigated: bool
    opt_out_available: bool
    justification_note: str = ""
    verdict: str = ""
    score: int = 0
    recommendations: List[str] = field(default_factory=list)


@dataclass
class DpiaTriageReport:
    activity_name: str
    controller: str
    evaluated_at_utc: str
    triggered_codes: List[str]
    triggered_criteria: List[dict]
    verdict: str  # "MANDATORY" | "RECOMMENDED" | "NOT_REQUIRED"
    verdict_summary: str
    legal_citations: List[str]
    safeguards: List[str]
    art36_consultation_note: str
    likelihood: str = "medium"
    severity: str = "medium"
    controls_strength: str = "partial"
    inherent_risk: str = "MEDIUM"
    residual_risk: str = "LOW"
    lia: Optional[LiaAssessment] = None
    evidence_sha256: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        return d


def evaluate_lia(
    purpose_clear: bool,
    strictly_necessary: bool,
    reasonable_expectation: bool,
    low_impact_or_mitigated: bool,
    opt_out_available: bool,
    justification_note: str = "",
    lang: str = "en",
) -> LiaAssessment:
    """Evaluate 3-part Legitimate Interest Assessment (Art. 6.1.f RGPD)."""
    es = (lang or "en").lower().startswith("es")
    score = sum(
        [
            purpose_clear,
            strictly_necessary,
            reasonable_expectation,
            low_impact_or_mitigated,
            opt_out_available,
        ]
    )
    recs: List[str] = []
    if not purpose_clear:
        recs.append(
            "Definir un interés legítimo específico, real y lícito antes de iniciar el tratamiento."
            if es else
            "Define a specific, real, and lawful legitimate interest before starting processing."
        )
    if not strictly_necessary:
        recs.append(
            "Si existe una alternativa menos intrusiva para lograr el mismo fin, no puede aplicarse el Art. 6.1.f."
            if es else
            "If a less intrusive alternative achieves the same goal, Art. 6.1.f cannot be relied upon."
        )
    if not reasonable_expectation:
        recs.append(
            "Reforzar la transparencia Art. 13; el interesado no esperaría razonablemente este tratamiento."
            if es else
            "Improve Art. 13 transparency notices; subjects would not reasonably expect this processing."
        )
    if not low_impact_or_mitigated:
        recs.append(
            "Añadir salvaguardas técnicas/organizativas (seudonimización, plazos breves) para reducir el impacto."
            if es else
            "Add technical/organizational safeguards (pseudonymization, short retention) to reduce impact."
        )
    if not opt_out_available:
        recs.append(
            "Habilitar un mecanismo fácil e incondicional de oposición conforme al Art. 21 RGPD."
            if es else
            "Provide an unconditional, easy Art. 21 right-to-object mechanism."
        )

    if not purpose_clear or not strictly_necessary:
        verdict = "FAIL"
    elif score >= 4 and low_impact_or_mitigated:
        verdict = "PASS"
    else:
        verdict = "CONDITIONAL"

    return LiaAssessment(
        purpose_clear=purpose_clear,
        strictly_necessary=strictly_necessary,
        reasonable_expectation=reasonable_expectation,
        low_impact_or_mitigated=low_impact_or_mitigated,
        opt_out_available=opt_out_available,
        justification_note=justification_note.strip(),
        verdict=verdict,
        score=score,
        recommendations=recs,
    )


_RISK_LEVELS = {"low": 1, "medium": 2, "high": 3}
_CONTROL_REDUCTION = {"none": 0, "partial": 2, "strong": 4}
_RISK_ES = {"LOW": "BAJO", "MEDIUM": "MEDIO", "HIGH": "ALTO"}


def _score_to_band(score: int) -> str:
    if score >= 6:
        return "HIGH"
    if score >= 3:
        return "MEDIUM"
    return "LOW"


def evaluate_dpia_triage(
    activity_name: str,
    triggered_codes: List[str],
    controller: str = "",
    lia: Optional[LiaAssessment] = None,
    likelihood: str = "medium",
    severity: str = "medium",
    controls_strength: str = "partial",
    lang: str = "en",
) -> DpiaTriageReport:
    """Evaluate whether an EIPD/DPIA is mandatory under RGPD Art. 35 & AEPD Art. 35.4."""
    es = (lang or "en").lower().startswith("es")
    clean_codes = []
    for code in triggered_codes:
        c = code.strip()
        if c in CRITERIA_BY_CODE and c not in clean_codes:
            clean_codes.append(c)

    triggered = [CRITERIA_BY_CODE[c] for c in clean_codes]
    count = len(triggered)

    # Explicit Art. 35.3 triggers (large_scale + sensitive_data, or profiling + automated_decisions)
    explicit_art35_3 = (
        ("sensitive_data" in clean_codes and "large_scale" in clean_codes)
        or ("profiling" in clean_codes and "automated_decisions" in clean_codes)
    )

    if count >= 2 or explicit_art35_3:
        verdict = "MANDATORY"
        verdict_summary = (
            f"EIPD / DPIA OBLIGATORIA: {count} criterios de riesgo activados (umbral: >= 2 según AEPD Art. 35.4 / CEPD WP248). "
            "Consulta con tu DPD (Art. 35.2 RGPD) y documenta la EIPD completa antes de iniciar el tratamiento."
            if es else
            f"DPIA / EIPD MANDATORY: {count} risk criteria met (threshold: >= 2 under AEPD Art. 35.4 / EDPB WP248). "
            "Consult your DPO (Art. 35.2 RGPD) and document the full EIPD before processing begins."
        )
    elif count == 1:
        verdict = "RECOMMENDED"
        verdict_summary = (
            "EIPD / DPIA RECOMENDADA (Caso límite): 1 criterio de riesgo activado. "
            "Documenta proporcionalidad, necesidad y salvaguardas; escala a EIPD completa si se amplía el alcance."
            if es else
            "DPIA / EIPD RECOMMENDED (Borderline): 1 risk criterion met. "
            "Document proportionality, necessity, and safeguards; escalate to full EIPD if scope expands."
        )
    else:
        verdict = "NOT_REQUIRED"
        verdict_summary = (
            "EIPD / DPIA NO EXIGIDA INICIALMENTE: 0 criterios de alto riesgo activados. "
            "Mantén la actividad documentada en tu RAT (Art. 30) y revisa si cambian finalidades o tecnología."
            if es else
            "DPIA / EIPD LIKELY NOT REQUIRED: 0 high-risk triggers met. "
            "Maintain the processing activity in your Art. 30 ROPA and review if purposes or technology change."
        )

    lik = likelihood.lower().strip() if likelihood.lower().strip() in _RISK_LEVELS else "medium"
    sev = severity.lower().strip() if severity.lower().strip() in _RISK_LEVELS else "medium"
    ctrl = controls_strength.lower().strip() if controls_strength.lower().strip() in _CONTROL_REDUCTION else "partial"

    inherent_score = _RISK_LEVELS[lik] * _RISK_LEVELS[sev]
    residual_score = max(1, inherent_score - _CONTROL_REDUCTION[ctrl])
    inherent_risk = _score_to_band(inherent_score)
    residual_risk = _score_to_band(residual_score)

    citations = sorted({c.legal_ref for c in triggered})
    if not citations:
        citations = ["Art. 35.1 RGPD", "Art. 30 RGPD (RAT)" if es else "Art. 30 RGPD (ROPA)"]

    safeguards = [c.safeguard_hint_es if (es and c.safeguard_hint_es) else c.safeguard_hint for c in triggered]
    if not safeguards:
        safeguards = [
            "Mantener aviso de transparencia Art. 13, minimización y medidas de seguridad estándar Art. 32."
            if es else
            "Maintain Art. 13 transparency notice, minimization, and standard Art. 32 security measures."
        ]

    res_label = _RISK_ES[residual_risk] if es else residual_risk
    if residual_risk == "HIGH":
        art36_note = (
            "ALERTA — Consulta Previa AEPD (Art. 36 RGPD) OBLIGATORIA: el riesgo residual sigue siendo ALTO pese a los controles. "
            "Consulta a la AEPD antes de iniciar el tratamiento."
            if es else
            "ALERT — Art. 36 RGPD Prior Consultation REQUIRED: Residual risk remains HIGH despite controls. "
            "Consult the AEPD before starting processing."
        )
    elif verdict == "MANDATORY":
        art36_note = (
            f"Riesgo residual mitigado a {res_label}; no procede consulta previa Art. 36 AEPD siempre que se apliquen las salvaguardas documentadas."
            if es else
            f"Residual risk mitigated to {residual_risk}; Art. 36 AEPD prior consultation not triggered "
            "provided documented safeguards are enforced."
        )
    else:
        art36_note = (
            f"Consulta previa Art. 36 no activada (riesgo residual: {res_label})."
            if es else
            f"Art. 36 prior consultation not triggered (residual risk: {residual_risk})."
        )

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    payload_for_hash = {
        "activity_name": activity_name.strip() or ("Actividad sin nombre" if es else "Unnamed Activity"),
        "controller": controller.strip(),
        "triggered_codes": clean_codes,
        "verdict": verdict,
        "likelihood": lik,
        "severity": sev,
        "controls_strength": ctrl,
        "inherent_risk": inherent_risk,
        "residual_risk": residual_risk,
        "lia": asdict(lia) if lia else None,
    }
    evidence_sha256 = hashlib.sha256(
        json.dumps(payload_for_hash, sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()

    triggered_dicts = [
        {
            "code": c.code,
            "title": c.title_es if (es and c.title_es) else c.title,
            "legal_ref": c.legal_ref,
            "description": c.description_es if (es and c.description_es) else c.description,
            "safeguard_hint": c.safeguard_hint_es if (es and c.safeguard_hint_es) else c.safeguard_hint,
        }
        for c in triggered
    ]

    return DpiaTriageReport(
        activity_name=activity_name.strip() or ("Actividad sin nombre" if es else "Unnamed Processing Activity"),
        controller=controller.strip() or ("No especificado" if es else "Not specified"),
        evaluated_at_utc=now,
        triggered_codes=clean_codes,
        triggered_criteria=triggered_dicts,
        verdict=verdict,
        verdict_summary=verdict_summary,
        legal_citations=citations,
        safeguards=safeguards,
        art36_consultation_note=art36_note,
        likelihood=lik,
        severity=sev,
        controls_strength=ctrl,
        inherent_risk=inherent_risk,
        residual_risk=residual_risk,
        lia=lia,
        evidence_sha256=evidence_sha256,
    )


def format_dpia_markdown(report: DpiaTriageReport, lang: str = "en") -> str:
    es = (lang or "en").lower().startswith("es")
    yes_txt, no_txt = ("Sí", "No") if es else ("Yes", "No")
    lines = [
        f"# {'Registro de Triaje EIPD (DPIA) y LIA' if es else 'DPIA (EIPD) & LIA Triage Record'}: {report.activity_name}",
        f"**{'Responsable' if es else 'Controller'}:** {report.controller}  ",
        f"**{'Fecha (UTC)' if es else 'Date (UTC)'}:** {report.evaluated_at_utc}  ",
        f"**{'Dictamen' if es else 'Verdict'}:** **{report.verdict}**  ",
        f"**{'Matriz de Riesgo' if es else 'Risk Matrix'}:** {'Probabilidad' if es else 'Likelihood'}=`{report.likelihood.upper()}` × {'Gravedad' if es else 'Severity'}=`{report.severity.upper()}` "
        f"→ {'Inherente' if es else 'Inherent'}: **{report.inherent_risk}** | {'Controles' if es else 'Controls'}: `{report.controls_strength.upper()}` "
        f"→ {'Residual' if es else 'Residual'}: **{report.residual_risk}**  ",
        f"**{'Huella de Evidencia SHA-256 (Art. 5.2 RGPD)' if es else 'Evidence SHA-256 (Art. 5.2 RGPD)'}:** `{report.evidence_sha256}`",
        "",
        "## 1. Evaluación EIPD (Art. 35 RGPD / AEPD Art. 35.4)" if es else "## 1. DPIA (Art. 35 RGPD / AEPD Art. 35.4) Assessment",
        report.verdict_summary,
        "",
        f"### {'Criterios de Riesgo Activados' if es else 'Triggered Risk Criteria'} ({len(report.triggered_criteria)})",
    ]
    if report.triggered_criteria:
        for c in report.triggered_criteria:
            lines.append(f"- **{c['title']}** (`{c['legal_ref']}`): {c['description']}")
    else:
        lines.append("- Ninguno" if es else "- None")

    lines.extend(["", "### Salvaguardas Recomendadas" if es else "### Recommended Safeguards"])
    for s in report.safeguards:
        lines.append(f"- {s}")

    lines.extend([
        "",
        "### Consulta Previa (Art. 36 RGPD)" if es else "### Prior Consultation (Art. 36 RGPD)",
        f"- {report.art36_consultation_note}",
    ])

    if report.lia is not None:
        lines.extend(
            [
                "",
                "## 2. Evaluación de Interés Legítimo (LIA — Art. 6.1.f RGPD)" if es else "## 2. Legitimate Interest Assessment (LIA — Art. 6.1.f RGPD)",
                f"**{'Dictamen Global' if es else 'Overall Verdict'}:** **{report.lia.verdict}** ({'Puntuación' if es else 'Score'}: {report.lia.score}/5)",
                "",
                "### Parte 1 — Juicio de Finalidad Legítima" if es else "### Part 1 — Purpose Test (Finalidad legítima)",
                f"- **{'Interés legítimo claro y lícito' if es else 'Clear & Lawful Legitimate Interest'}:** {yes_txt if report.lia.purpose_clear else no_txt}",
                "",
                "### Parte 2 — Juicio de Necesidad" if es else "### Part 2 — Necessity Test (Necesidad)",
                f"- **{'Estrictamente necesario (sin alternativa menos intrusiva)' if es else 'Strictly Necessary (No Less Intrusive Alternative)'}:** {yes_txt if report.lia.strictly_necessary else no_txt}",
                "",
                "### Parte 3 — Juicio de Ponderación" if es else "### Part 3 — Balancing Test (Juicio de Ponderación)",
                f"- **{'Expectativa razonable del interesado' if es else 'Reasonable Expectation of Data Subject'}:** {yes_txt if report.lia.reasonable_expectation else no_txt}",
                f"- **{'Bajo impacto / salvaguardas aplicadas' if es else 'Low Impact / Safeguards Applied'}:** {yes_txt if report.lia.low_impact_or_mitigated else no_txt}",
                f"- **{'Derecho de oposición fácil (Art. 21 RGPD)' if es else 'Easy Opt-Out (Art. 21 RGPD)'}:** {yes_txt if report.lia.opt_out_available else no_txt}",
            ]
        )
        if report.lia.justification_note:
            lines.append(f"- **{'Nota justificativa' if es else 'Justification Note'}:** {report.lia.justification_note}")
        if report.lia.recommendations:
            lines.extend(["", "### Acciones Requeridas de LIA" if es else "### Required LIA Actions"])
            for r in report.lia.recommendations:
                lines.append(f"- {r}")

    lines.append("")
    return "\n".join(lines)
