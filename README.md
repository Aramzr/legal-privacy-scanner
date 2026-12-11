# Legal Privacy Scanner (`legal_scanner`)

**Live Browser Demo (No Install Required):** [aramzr.github.io/legal-privacy-scanner](https://aramzr.github.io/legal-privacy-scanner/)

Zero-dependency Python 3.12 CLI & forensic compliance engine for evaluating **GDPR (RGPD)**, **Spanish LOPDGDD**, HTTP/tracker hygiene, and passive web/DNS/TLS infrastructure.

## What It Does

1. **Live Web & HTML Privacy Inspection (`tech_audit.py`)**
   - Inspects HTTP security headers (`HSTS`, `CSP`, `X-Content-Type-Options`, `X-Frame-Options`), pre-consent `Set-Cookie` headers, HTML forms/checkboxes, Consent Management Platforms (Cookiebot, Complianz, OneTrust, Didomi, etc.), and third-party trackers (GA4, GTM, Meta Pixel, Clarity, HubSpot, Hotjar, etc.).
   - Respects anti-bot challenges (e.g., Cloudflare `cf-mitigated: challenge`) without bypassing them, cleanly falling back to offline policy evaluation.

2. **Passive Infrastructure Audit (`infra_audit.py`)**
   - **DNS & Email Security:** `NS`, `MX`, `TXT`, `SPF`, `DMARC`, `CAA`, and `DNSSEC`.
   - **TLS & Certificates:** HTTP→HTTPS 301 redirect, negotiated TLS version/cipher, TLS 1.3 support, legacy TLS 1.0/1.1 alerts, HSTS `max-age`, and certificate issuer/SANs.
   - **RDAP & Certificate Transparency:** Domain registration/expiry/transfer-lock via RDAP and passive subdomain discovery via `crt.sh`.
   - **Vendor Fingerprinting:** Identifies corporate mail suites (Google Workspace, Microsoft 365, Zoho Mail) and third-party processors from public DNS/TXT/edge records.

3. **12-Point RGPD / LOPDGDD Rubric & Forensic Cross-Check (`rubric.py`, `report.py`)**
   - Scores privacy policies across 12 Art. 13 RGPD / LOPDGDD criteria (`0–24` points, normalized to `0–100`) and detects critical red flags (repealed `LOPD 15/1999`, unreplaced `[placeholder]` templates, DNI photocopy demands, browsewrap acceptance).
   - **Infra-vs-Policy Cross-Check:** Compares vendors detected in DNS/HTML against vendors disclosed in the privacy policy, surfacing undisclosed processors, AEPD Art. 35.4 DPIA triggers, jurisdictional alerts, and an Art. 5.2 SHA-256 evidence hash.

4. **Interactive Web UI & DPO Toolkit (`web_ui.py`)**
   - Launch a local browser-based interface (`python3 -m legal_scanner ui`) with zero external dependencies, combining:
     - **Privacy & Infra Scanner:** Visual 0–100 Maturity Index, 12-point RGPD/LOPDGDD rubric, red flags, undisclosed DNS vendors, and 1-click Markdown/JSON export.
     - **DPIA (EIPD) Triage Wizard:** Guided AEPD Art. 35.4 / RGPD Art. 35 risk assessment generating an exportable triage record.
     - **First-Layer (*Primera Capa*) & ROPA Builder:** Generates copy-paste Art. 13 HTML/text notices and Art. 30 ROPA Markdown entries.

---

## Installation

Requires **Python 3.12+** (zero external runtime dependencies):

```bash
git clone https://github.com/Aramzr/legal-privacy-scanner.git
cd legal-privacy-scanner
pip install -e .
```

Or run directly without installing:

```bash
python3 -m legal_scanner --help
```

---

## Usage

### Launch the Web UI (Recommended for DPOs & Non-Technical Users)

```bash
python3 -m legal_scanner ui --open
```

Then open `http://127.0.0.1:8080` in your browser.

### CLI Usage

```bash
# 1. Deep Forensic Audit (Passive DNS/TLS/RDAP/CT + 12-Point Rubric & Undisclosed-Vendor Cross-Check)
python3 -m legal_scanner deep-audit example.com --policy samples/sample_portal_privacidad.txt --md-out audit_report.md

# 2. Scan a live URL (HTTP/TLS/Cookies/Trackers/CMP + 12-point rubric; add --with-infra for passive DNS/TLS)
python3 -m legal_scanner scan https://example.com/politica-de-privacidad/ --with-infra --md-out report.md

# 3. Evaluate a captured privacy policy text offline (add --domain for passive infra cross-check)
python3 -m legal_scanner file samples/sample_portal_privacidad.txt --url https://example.com/privacidad --json

# 4. Benchmark a directory of captured policies against a manual ground-truth CSV
python3 -m legal_scanner benchmark ./captures --truth ./ground_truth.csv

# 5. Run Art. 35 RGPD / AEPD Art. 35.4 DPIA (EIPD) triage from the CLI
python3 -m legal_scanner dpia "Customer Portal" --controller "Ejemplo S.L." --triggers profiling,innovative_tech --md-out dpia_record.md

# 6. Generate Art. 13 First-Layer notice and Art. 30 ROPA entry
python3 -m legal_scanner ropa --controller "Ejemplo S.L." --purpose "Contact form" --rights "privacidad@ejemplo.invalid" --md-out ropa.md --csv-out ropa.csv
```

---

## Project Structure

```text
legal-privacy-scanner/
├── legal_scanner/
│   ├── __init__.py
│   ├── __main__.py
│   ├── cli.py           # Subcommands: scan, file, deep-audit, benchmark, dpia, ropa, ui
│   ├── tech_audit.py    # Live HTTP, security headers, cookies, trackers & CMP inspector
│   ├── infra_audit.py   # Passive DNS, TLS, RDAP, Certificate Transparency & vendor fingerprinting
│   ├── rubric.py        # 12-point RGPD/LOPDGDD rubric, red-flag detector & infra cross-check
│   ├── dpia_triage.py   # Art. 35 RGPD / AEPD Art. 35.4 DPIA & Art. 6.1.f LIA triage engine
│   ├── ropa_builder.py  # Art. 13 First-Layer (Primera Capa) & Art. 30 ROPA generator
│   ├── report.py        # Terminal and Markdown diagnostic report generator
│   └── web_ui.py        # Zero-dependency Web UI (Scanner + DPIA/LIA Triage + First-Layer Builder)
├── samples/
│   └── sample_portal_privacidad.txt
├── tests/
│   ├── test_rubric.py
│   ├── test_deep_audit.py
│   ├── test_dpia_triage.py
│   ├── test_ropa_builder.py
│   └── test_web_ui.py
├── pyproject.toml
├── LICENSE
└── NOTICE
```

---

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## Author & Contact

Created by **Aram Zaldivar Rodriguez** — Privacy Engineering & RGPD/LOPDGDD Compliance Specialist.  
Need a DPO, formal EIPD/DPIA review, or compliance remediation?
- **LinkedIn:** [linkedin.com/in/aramzaldivarrodriguez](https://www.linkedin.com/in/aramzaldivarrodriguez)
- **Email:** [aramzaldivar@gmail.com](mailto:aramzaldivar@gmail.com)

## License

Licensed under the [Apache License 2.0](LICENSE) — any redistribution or derivative work must retain the copyright notice, license, and [NOTICE](NOTICE) attribution.

## Disclaimer

This tool performs **strictly passive** inspection of publicly available HTTP responses, DNS records, TLS handshakes, RDAP metadata, and Certificate Transparency logs. It is intended for defensive compliance auditing, research, and authorized assessments. It does not constitute legal advice.
