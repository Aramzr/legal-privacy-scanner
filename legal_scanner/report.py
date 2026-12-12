"""Terminal and Markdown diagnostic report generators (v0.3 — Nivel 1 + Nivel 3)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from .infra_audit import InfraAuditResult
from .rubric import CrossCheckResult, RubricReport
from .tech_audit import TechAuditResult


def _stack_roadmap_lines(infra: Optional[InfraAuditResult]) -> tuple[str, str]:
    """Return stack-aware technical & regulatory remediation roadmap."""
    suite = infra.mail_suite if infra is not None else None
    if suite == "Google Workspace":
        return (
            "HOJA DE RUTA DE REMEDIACIÓN TÉCNICA Y RGPD (GOOGLE WORKSPACE + INFRAESTRUCTURA)",
            "Gobernanza técnica sobre **Google Workspace** (SPF/DMARC estricto, políticas DLP y compartición externa), "
            "regularización de transferencias internacionales (DPF + SCC) y registro de evidencias SHA-256 (Art. 5.2 RGPD).",
        )
    if suite == "Microsoft 365":
        return (
            "HOJA DE RUTA DE REMEDIACIÓN TÉCNICA Y RGPD (MICROSOFT 365 + INFRAESTRUCTURA)",
            "Gobernanza técnica sobre **Microsoft 365** (SPF/DMARC estricto, políticas DLP y control de acceso), "
            "regularización de transferencias internacionales (DPF + SCC) y registro de evidencias SHA-256 (Art. 5.2 RGPD).",
        )
    return (
        "HOJA DE RUTA DE REMEDIACIÓN TÉCNICA Y RGPD (WEB, DNS/TLS Y CUMPLIMIENTO)",
        "Endurecimiento de transporte y DNS (TLS 1.3, HSTS, DMARC, CAA/DNSSEC), regularización de subencargados "
        "y transferencias internacionales (Art. 28 / Cap. V RGPD) y registro de evidencias SHA-256 (Art. 5.2 RGPD).",
    )


def format_terminal_report(
    target: str,
    rubric: Optional[RubricReport] = None,
    tech: Optional[TechAuditResult] = None,
    infra: Optional[InfraAuditResult] = None,
    cross_check: Optional[CrossCheckResult] = None,
) -> str:
    lines = []
    lines.append("=" * 78)
    lines.append(f"LEGAL ENGINEERING DIAGNOSTIC v0.3: {target}")
    if rubric is not None:
        lines.append(f"Score: {rubric.total_score}/24  |  Index: {rubric.index_100}/100  |  {rubric.maturity_band}")
    else:
        lines.append("Mode: Nivel 1 Passive Infrastructure Audit (no policy text provided)")
    lines.append("=" * 78)

    if infra is not None:
        lines.append("NIVEL 1 — INFRAESTRUCTURA PASIVA (DNS / TLS / RDAP / SUBDOMINIOS CT):")
        lines.append(
            f"  Domain: {infra.domain} | Mail Suite: {infra.mail_suite} | WAF/CDN: {infra.waf_cdn or 'None'}"
            + (" (Anti-bot challenge activo)" if infra.waf_challenge_active else "")
        )
        tls13 = "YES" if infra.tls_13_supported else ("NO" if infra.tls_13_supported is False else "N/A")
        legacy = "YES (ALERT)" if infra.tls_legacy_supported else ("NO" if infra.tls_legacy_supported is False else "N/A")
        lines.append(
            f"  HTTPS 301: {'YES' if infra.http_redirect_https else 'NO'} | TLS: {infra.tls_default_version or 'N/A'} "
            f"(TLS 1.3: {tls13}, TLS 1.0/1.1: {legacy}) | HSTS max-age: {infra.hsts_max_age or 'None'}"
        )
        lines.append(
            f"  Email Security: SPF={infra.spf_policy or 'None'} | DMARC={infra.dmarc_policy or 'None'} | "
            f"DNSSEC={'YES' if infra.dnssec_enabled else 'NO'} | CAA={'YES' if infra.caa_records else 'NO'}"
        )
        if infra.rdap_created:
            lines.append(
                f"  RDAP: Created={infra.rdap_created[:10]} | Registrar={infra.rdap_registrar or 'N/A'} | "
                f"TransferLock={'YES' if infra.rdap_transfer_locked else 'NO'}"
            )
        if infra.ct_subdomains:
            lines.append(
                f"  CT Subdomains: {len(infra.ct_subdomains)} total | Sensitive ({len(infra.sensitive_subdomains)}): "
                f"{', '.join(infra.sensitive_subdomains[:8]) or 'None'}"
            )
        vendor_names = [f"{v.name} ({'/'.join(v.evidence_sources)})" for v in infra.detected_vendors]
        lines.append(f"  Vendors detected via DNS/Edge ({len(vendor_names)}): {', '.join(vendor_names) or 'None'}")
        lines.append(f"  Infra Evidence SHA-256: {infra.evidence_sha256[:24]}...")
        if infra.findings:
            lines.append("  Infra Findings:")
            for f in infra.findings:
                lines.append(f"    [{f.severity}] {f.title}")
        lines.append("-" * 78)

    if tech is not None:
        if tech.error:
            lines.append(f"[TECH INFO/ERROR] {tech.error}")
        else:
            lines.append(f"Final URL: {tech.final_url} (HTTP {tech.status_code}, SHA256: {tech.sha256_16})")
            missing_sec = [k for k, v in tech.security_headers.items() if not v]
            lines.append(f"HTTPS: {'YES' if tech.https else 'NO'} | Missing Security Headers: {', '.join(missing_sec) or 'None'}")
            lines.append(f"Pre-consent Cookies: {', '.join(tech.pre_consent_cookies) or 'None'}")
            lines.append(f"Trackers in HTML: {', '.join(tech.trackers_detected) or 'None detected'}")
            lines.append(f"CMP Detected: {', '.join(tech.cmps_detected) or 'None detected'}")
            lines.append(f"Forms: {tech.form_count} | Checkboxes: {tech.checkbox_count}")
            if tech.pages_crawled:
                lines.append(f"Pages Crawled ({len(tech.pages_crawled)}): {', '.join(tech.pages_crawled)}")
            if tech.cookie_analysis:
                lines.append(f"Set-Cookie Analysis ({len(tech.cookie_analysis)}):")
                for ck in tech.cookie_analysis:
                    flags = f"Secure={'Y' if ck.secure else 'N'}, HttpOnly={'Y' if ck.httponly else 'N'}, SameSite={ck.samesite or 'None'}"
                    life = f", {int(ck.max_age_days)}d" if ck.max_age_days is not None else ", session"
                    lines.append(f"  - {ck.name} [{ck.category.upper()} / {ck.vendor}] ({flags}{life})")
                    for iss in ck.issues:
                        lines.append(f"      ! {iss}")
        lines.append("-" * 78)

    if rubric is not None:
        lines.append("12-POINT RGPD / LOPDGDD RUBRIC:")
        icon_map = {2: "[PASS 2/2]", 1: "[PART 1/2]", 0: "[FAIL 0/2]"}
        for c in rubric.criteria:
            lines.append(f"  {icon_map[c.score]} {c.code.upper()} - {c.name}")
            if c.score < 2:
                lines.append(f"      -> Action: {c.recommendation}")

        if rubric.red_flags:
            lines.append("-" * 78)
            lines.append(f"RED FLAGS ({len(rubric.red_flags)}):")
            for rf in rubric.red_flags:
                lines.append(f"  ! {rf}")

    if cross_check is not None:
        lines.append("-" * 78)
        lines.append("NIVEL 3 — CRUCE FORENSE (INFRAESTRUCTURA REAL vs. POLÍTICA DECLARADA):")
        if cross_check.undisclosed_vendors:
            lines.append(f"  [!] PROVEEDORES DETECTADOS EN DNS/RED NO DECLARADOS EN LA POLÍTICA ({len(cross_check.undisclosed_vendors)}):")
            for uv in cross_check.undisclosed_vendors:
                lines.append(
                    f"      - {uv['name']} [{uv['jurisdiction']}] ({', '.join(uv['evidence_sources'])}) -> {uv['dpf_status']}"
                )
        else:
            lines.append("  [OK] Todos los proveedores detectados en DNS/red figuran en la política.")
        if cross_check.disclosed_vendors:
            lines.append(f"  [OK] Proveedores detectados y declarados: {', '.join(v['name'] for v in cross_check.disclosed_vendors)}")
        if cross_check.eipd_triggers:
            lines.append(f"  [!] CRITERIOS AEPD DE EIPD OBLIGATORIA (Art. 35.4) ACTIVADOS ({len(cross_check.eipd_triggers)}):")
            for t in cross_check.eipd_triggers:
                lines.append(f"      * {t}")
        if cross_check.jurisdictional_alerts:
            lines.append(f"  [!] ALERTAS JURISDICCIONALES Y DE CUMPLIMIENTO ({len(cross_check.jurisdictional_alerts)}):")
            for a in cross_check.jurisdictional_alerts:
                lines.append(f"      * {a}")
        lines.append(f"  Art. 5.2 Evidence Bundle SHA-256: {cross_check.evidence_bundle_sha256[:24]}...")

    if rubric is not None and rubric.sales_hooks:
        lines.append("-" * 78)
        lines.append("PRIORITY REMEDIATION OBSERVATIONS:")
        for hook in rubric.sales_hooks:
            lines.append(f"  * {hook}")

    roadmap_title, roadmap_step2 = _stack_roadmap_lines(infra)
    lines.append("-" * 78)
    lines.append(f"5. {roadmap_title}:")
    lines.append("  -> Fase 1 (Quick-Win): Subsanación RGPD/LOPDGDD + Consent Engineering + Cierre de proveedores ocultos.")
    lines.append("  -> Fase 2 (Contratos y Cap. V): Regularización de encargados Art. 28 RGPD / DPF+SCC / EIPD Art. 35.")
    lines.append(f"  -> Fase 3 (Gobernanza): {roadmap_step2.replace('**', '')}")
    lines.append("=" * 78)
    return "\n".join(lines)


def format_markdown_report(
    target: str,
    rubric: Optional[RubricReport] = None,
    tech: Optional[TechAuditResult] = None,
    infra: Optional[InfraAuditResult] = None,
    cross_check: Optional[CrossCheckResult] = None,
    lang: str = "es",
) -> str:
    en = (lang or "es").lower().startswith("en")
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    md = [
        f"# {'Deep Technical-Legal Privacy Diagnostic' if en else 'Diagnóstico Técnico-Jurídico Profundo'} (v0.3): {target}",
        f"**{'Date' if en else 'Fecha'}:** {now}  ",
    ]
    if rubric is not None:
        md.append(
            f"**{'Documentary Maturity Index' if en else 'Índice de madurez documental'}:** "
            f"**{rubric.index_100}/100** ({rubric.total_score}/24 {'points' if en else 'puntos'}) — *{rubric.maturity_band}*"
        )
    if infra is not None:
        md.append(
            f"**{'Detected Ecosystem (DNS)' if en else 'Ecosistema detectado (DNS)'}:** `{infra.mail_suite}` | "
            f"**WAF/CDN:** `{infra.waf_cdn or ('None' if en else 'Ninguno')}` | "
            f"**{'Level 1 Evidence Hash' if en else 'Huella Evidencia Nivel 1'}:** `{infra.evidence_sha256[:16]}`"
        )
    if cross_check is not None:
        md.append(
            f"**{'Art. 5.2 Forensic Bundle Hash (SHA-256)' if en else 'Huella Paquete Forense Art. 5.2 (SHA-256)'}:** "
            f"`{cross_check.evidence_bundle_sha256}`"
        )
    md.append("")

    yes_txt, no_txt = ("Yes", "No") if en else ("Sí", "No")
    na_txt = "N/A" if en else "N/D"

    if infra is not None:
        tls13_txt = yes_txt if infra.tls_13_supported else (("No (TLS 1.2 only)" if en else "No (solo TLS 1.2)") if infra.tls_13_supported is False else na_txt)
        legacy_txt = (("Yes (CRITICAL)" if en else "Sí (CRÍTICO)") if infra.tls_legacy_supported else (("No (ok)" if en else "No (correcto)") if infra.tls_legacy_supported is False else na_txt))
        md.extend(
            [
                "## 1. Level 1 Technical Evidence (Passive Inspection: DNS, TLS, RDAP & Subdomains)" if en else "## 1. Evidencia Técnica Nivel 1 (Inspección Pasiva: DNS, TLS, RDAP y Subdominios)",
                f"- **{'Analyzed Domain' if en else 'Dominio analizado'}:** `{infra.domain}`",
                f"- **{'Corporate Mail Suite (MX)' if en else 'Suite corporativa de correo (MX)'}:** **{infra.mail_suite}** (`{', '.join(infra.dns_mx[:3]) or na_txt}`)",
                f"- **WAF / CDN:** {infra.waf_cdn or ('Not detected' if en else 'No detectado')}"
                + ((" — *Active anti-bot challenge (respected without bypass)*" if en else " — *Desafío antibot activo (respetado sin elusión)*") if infra.waf_challenge_active else ""),
                f"- **{'HTTPS/TLS Transport' if en else 'Transporte HTTPS/TLS'}:** {'301 Redirect' if en else 'Redirección 301'} `{yes_txt if infra.http_redirect_https else no_txt}` | "
                f"{'Negotiated' if en else 'Negociado'} `{infra.tls_default_version or na_txt}` (`{infra.tls_cipher or na_txt}`) | "
                f"TLS 1.3: **{tls13_txt}** | TLS 1.0/1.1: **{legacy_txt}**",
                f"- **{'Certificate' if en else 'Certificado'}:** {'Issuer' if en else 'Emisor'} `{infra.cert_issuer or na_txt}` | {'Expires' if en else 'Vence'} `{infra.cert_not_after or na_txt}` | SANs: `{', '.join(infra.cert_sans) or na_txt}`",
                f"- **HSTS:** `{infra.hsts_header or ('Missing' if en else 'Ausente')}`",
                f"- **{'Email & DNS' if en else 'Correo y DNS'}:** SPF `{infra.spf_policy or ('Missing' if en else 'Ausente')}` | DMARC `{infra.dmarc_policy or ('Missing' if en else 'Ausente')}` | "
                f"DNSSEC `{yes_txt if infra.dnssec_enabled else no_txt}` | CAA `{yes_txt if infra.caa_records else no_txt}`",
            ]
        )
        if infra.rdap_created:
            md.append(
                f"- **{'RDAP Registration' if en else 'Registro RDAP'}:** {'Created' if en else 'Creado'} `{infra.rdap_created[:10]}` | {'Expires' if en else 'Expira'} `{(infra.rdap_expires or '')[:10]}` | "
                f"{'Registrar' if en else 'Registrador'} `{infra.rdap_registrar or na_txt}` | Transfer Lock `{yes_txt if infra.rdap_transfer_locked else no_txt}`"
            )
        if infra.ct_subdomains:
            md.append(
                f"- **{'Public Subdomains (Certificate Transparency)' if en else 'Subdominios públicos (Certificate Transparency)'}:** {len(infra.ct_subdomains)} {'detected' if en else 'detectados'}; "
                f"{'sensitive' if en else 'sensibles'} ({len(infra.sensitive_subdomains)}): `{', '.join(infra.sensitive_subdomains[:12]) or ('None' if en else 'Ninguno')}`"
            )
        if infra.findings:
            md.extend([
                "",
                "### Infrastructure Findings (Level 1)" if en else "### Hallazgos de Infraestructura (Nivel 1)",
                "",
                "| Severity | Finding | Recommendation |" if en else "| Severidad | Hallazgo | Recomendación |",
                "|---|---|---|",
            ])
            for f in infra.findings:
                md.append(f"| **{f.severity}** | {f.title} | {f.recommendation} |")
        md.append("")

    if tech is not None and not tech.error:
        md.extend(
            [
                "### Live HTTP/HTML Evidence" if en else "### Evidencia HTTP/HTML en Vivo",
                f"- **{'Final URL' if en else 'URL final'}:** {tech.final_url} (`HTTP {tech.status_code}`, SHA-256: `{tech.sha256_16}`)",
                f"- **{'Pre-consent Cookies' if en else 'Cookies previas al consentimiento'}:** {', '.join(tech.pre_consent_cookies) or ('None in initial header' if en else 'Ninguna en cabecera inicial')}",
                f"- **{'Trackers Detected in HTML' if en else 'Trackers detectados en HTML'}:** {', '.join(tech.trackers_detected) or ('None detected' if en else 'Ninguno detectado')}",
                f"- **{'CMP (Consent Manager)' if en else 'CMP (Gestor de consentimiento)'}:** {', '.join(tech.cmps_detected) or ('Not detected' if en else 'No detectado')}",
                f"- **{'Forms / Checkboxes' if en else 'Formularios / Checkboxes'}:** {tech.form_count} / {tech.checkbox_count}",
                f"- **{'Legal Pages Inspected' if en else 'Páginas legales inspeccionadas'} ({len(tech.pages_crawled) or 1}):** {', '.join(tech.pages_crawled) or tech.final_url}",
                "",
            ]
        )
        if tech.cookie_analysis:
            md.extend(
                [
                    "#### Pre-Consent `Set-Cookie` Header Analysis" if en else "#### Análisis de Cabeceras `Set-Cookie` Previas al Consentimiento",
                    "",
                    "| Cookie | Category | Vendor | Secure | HttpOnly | SameSite | Lifetime | Alerts (LSSI / Art. 32) |" if en else "| Cookie | Categoría | Proveedor | Secure | HttpOnly | SameSite | Duración | Alertas (LSSI / Art. 32) |",
                    "|---|---|---|---|---|---|---:|---|",
                ]
            )
            for ck in tech.cookie_analysis:
                life = f"{int(ck.max_age_days)}d" if ck.max_age_days is not None else ("Session" if en else "Sesión")
                alerts = "; ".join(ck.issues) if ck.issues else "OK"
                md.append(
                    f"| `{ck.name}` | **{ck.category}** | {ck.vendor} | "
                    f"{yes_txt if ck.secure else no_txt} | {yes_txt if ck.httponly else no_txt} | "
                    f"{ck.samesite or ('Unset' if en else 'No definido')} | {life} | {alerts} |"
                )
            md.append("")

    if rubric is not None:
        md.extend(
            [
                "## 2. 12-Point Compliance Rubric (Art. 13 GDPR / LOPDGDD)" if en else "## 2. Semáforo de 12 Criterios (Art. 13 RGPD y LOPDGDD)",
                "",
                "| Criterion | Score | Status | Priority Recommendation |" if en else "| Criterio | Puntuación | Estado | Recomendación prioritaria |",
                "|---|---:|---|---|",
            ]
        )
        for c in rubric.criteria:
            md.append(f"| **{c.code.upper()}** · {c.name} | {c.score}/2 | {c.status} | {c.recommendation} |")

        if rubric.red_flags:
            md.extend([
                "",
                f"## 3. {'Critical Documentary Alerts' if en else 'Alertas Críticas Documentales'} ({len(rubric.red_flags)} Red Flags)",
            ])
            for rf in rubric.red_flags:
                md.append(f"- ⚠️ {rf}")

    if cross_check is not None:
        md.extend([
            "",
            "## 4. Level 3 Forensic Cross-Check (Actual Infrastructure vs. Privacy Policy)" if en else "## 4. Cruce Forense Nivel 3 (Infraestructura Real vs. Política de Privacidad)",
        ])
        if cross_check.undisclosed_vendors:
            md.extend(
                [
                    "",
                    f"### 4.1. {'Vendors Detected in DNS/Edge NOT Disclosed in Policy' if en else 'Proveedores Detectados en DNS/Red NO Declarados en la Política'} ({len(cross_check.undisclosed_vendors)})",
                    "",
                    "| Vendor | Category | Jurisdiction | Evidence | DPF / Chapter V Status |" if en else "| Proveedor | Categoría | Jurisdicción | Evidencia | Estado DPF / Garantía Cap. V |",
                    "|---|---|---|---|---|",
                ]
            )
            for uv in cross_check.undisclosed_vendors:
                md.append(
                    f"| **{uv['name']}** | {uv['category']} | {uv['jurisdiction']} | "
                    f"`{', '.join(uv['evidence_sources'])}` | {uv['dpf_status']} |"
                )
        if cross_check.disclosed_vendors:
            md.append(
                f"\n- **{'Detected & Disclosed Vendors' if en else 'Proveedores detectados y sí mencionados'}:** {', '.join(v['name'] for v in cross_check.disclosed_vendors)}"
            )
        if cross_check.policy_only_vendors:
            md.append(
                f"- **{'Third Parties Mentioned in Policy (verify Art. 28 DPAs)' if en else 'Terceros declarados en el texto legal (a verificar en navegador/contratos Art. 28)'}:** {', '.join(cross_check.policy_only_vendors)}"
            )
        if cross_check.eipd_triggers:
            md.extend(["", "### 4.2. Mandatory DPIA Triggers Activated (Art. 35.4 GDPR / AEPD)" if en else "### 4.2. Criterios AEPD de EIPD Obligatoria (Art. 35.4 RGPD) Activados"])
            for t in cross_check.eipd_triggers:
                md.append(f"- 🛑 {t}")
        if cross_check.jurisdictional_alerts:
            md.extend(["", "### 4.3. Multi-Jurisdictional & Regulatory Conflicts" if en else "### 4.3. Conflictos Multi-Jurisdiccionales y Regulatorios"])
            for a in cross_check.jurisdictional_alerts:
                md.append(f"- 🔥 {a}")

    if rubric is not None and rubric.sales_hooks:
        md.extend(["", "## 5. Remediation & Vendor Diligence Priorities" if en else "## 5. Prioridades de Remediación y Diligencia de Proveedores"])
        for hook in rubric.sales_hooks:
            md.append(f"- {hook}")

    roadmap_title, roadmap_step2 = _stack_roadmap_lines(infra)
    if en:
        md.extend(
            [
                "",
                "## 6. Technical & GDPR Remediation Roadmap",
                "- **Step 1 — Legal Quick-Wins, Consent Engineering & Shadow Vendors:** "
                "Remediate policy gaps to 100/100, block non-essential pre-consent trackers/cookies, "
                "close DNS/TLS/HSTS gaps, and regularize all sub-processors detected in DNS (Art. 28 GDPR).",
                "- **Step 2 — Technical Governance & Continuous Evidence:** "
                "Enforce strict SPF/DMARC, DLP and access controls, document Chapter V international transfers (DPF + SCC), "
                "and preserve SHA-256 audit evidence (Art. 5.2 GDPR).",
                "",
            ]
        )
    else:
        md.extend(
            [
                "",
                f"## 6. {roadmap_title}",
                "- **Paso 1 — Quick-Win Documental, Consent Engineering y Proveedores Ocultos:** "
                "Remediación al 100/100 de la suite legal, control de trackers previos al consentimiento, "
                "cierre de brechas de DNS/TLS/HSTS y regularización de todos los subencargados detectados en DNS (Art. 28 RGPD).",
                f"- **Paso 2 — Gobernanza Técnica y Evidencia Continua:** {roadmap_step2}",
                "",
            ]
        )
    return "\n".join(md)
