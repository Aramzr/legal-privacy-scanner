"""Zero-dependency Web UI & JSON API for Legal Privacy Scanner + DPO Toolkit.

Author: Aram Zaldivar Rodriguez
License: Apache-2.0
"""

from __future__ import annotations

import json
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict

from .dpia_triage import evaluate_dpia_triage, evaluate_lia, format_dpia_markdown
from .infra_audit import run_infra_audit
from .report import format_markdown_report
from .ropa_builder import FirstLayerAndRopaInput, build_first_layer_and_ropa
from .rubric import cross_check_policy_vs_infra, evaluate_policy_text
from .tech_audit import fetch_and_inspect

HTML_APP = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Legal Privacy Scanner &amp; DPO Toolkit</title>
  <style>
    :root {
      --bg: #0b1120;
      --surface: #111827;
      --surface-2: #1e293b;
      --border: #283548;
      --text: #f1f5f9;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --accent-2: #0ea5e9;
      --pass: #22c55e;
      --warn: #f59e0b;
      --fail: #ef4444;
      --radius: 12px;
      --font: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: var(--font);
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }
    header {
      background: linear-gradient(135deg, #0f172a 0%, #172554 100%);
      border-bottom: 1px solid var(--border);
      padding: 1.25rem 1.5rem;
    }
    .header-inner {
      max-width: 1100px;
      margin: 0 auto;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 0.75rem;
    }
    .brand h1 {
      margin: 0;
      font-size: 1.3rem;
      letter-spacing: -0.01em;
    }
    .brand p {
      margin: 0.2rem 0 0;
      color: var(--muted);
      font-size: 0.88rem;
    }
    .badge {
      display: inline-block;
      padding: 0.25rem 0.65rem;
      border-radius: 999px;
      font-size: 0.78rem;
      font-weight: 600;
      background: rgba(56, 189, 248, 0.14);
      color: var(--accent);
      border: 1px solid rgba(56, 189, 248, 0.35);
    }
    main {
      max-width: 1100px;
      margin: 1.5rem auto 3rem;
      padding: 0 1rem;
    }
    .tabs {
      display: flex;
      flex-wrap: wrap;
      gap: 0.5rem;
      margin-bottom: 1.25rem;
    }
    .tab-btn {
      background: var(--surface);
      color: var(--muted);
      border: 1px solid var(--border);
      padding: 0.65rem 1rem;
      border-radius: var(--radius);
      cursor: pointer;
      font-weight: 600;
      font-size: 0.92rem;
      transition: all 0.15s ease;
    }
    .tab-btn:hover { color: var(--text); border-color: var(--accent); }
    .tab-btn.active {
      background: rgba(56, 189, 248, 0.14);
      color: var(--accent);
      border-color: var(--accent);
    }
    .panel { display: none; }
    .panel.active { display: block; }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 1.25rem;
      margin-bottom: 1rem;
    }
    .card h2 {
      margin: 0 0 0.75rem;
      font-size: 1.08rem;
    }
    .grid-2 {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
      gap: 1rem;
    }
    label {
      display: block;
      font-size: 0.85rem;
      font-weight: 600;
      color: var(--muted);
      margin-bottom: 0.35rem;
    }
    input[type="text"], input[type="url"], select, textarea {
      width: 100%;
      background: var(--surface-2);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 0.65rem 0.8rem;
      font-family: inherit;
      font-size: 0.92rem;
    }
    textarea { min-height: 150px; resize: vertical; }
    input:focus, textarea:focus, select:focus {
      outline: none;
      border-color: var(--accent);
    }
    .row {
      display: flex;
      flex-wrap: wrap;
      gap: 0.75rem;
      align-items: center;
      margin-top: 0.85rem;
    }
    .checkbox-inline {
      display: inline-flex;
      align-items: center;
      gap: 0.45rem;
      color: var(--text);
      font-size: 0.9rem;
      cursor: pointer;
    }
    .btn {
      background: var(--accent-2);
      color: #fff;
      border: none;
      border-radius: 8px;
      padding: 0.65rem 1.15rem;
      font-weight: 600;
      font-size: 0.92rem;
      cursor: pointer;
    }
    .btn:hover { background: var(--accent); color: #0b1120; }
    .btn-secondary {
      background: var(--surface-2);
      color: var(--text);
      border: 1px solid var(--border);
    }
    .btn-secondary:hover { background: #293548; color: #fff; }
    .btn:disabled { opacity: 0.6; cursor: wait; }
    .score-hero {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 1rem;
      padding: 1rem 1.25rem;
      background: var(--surface-2);
      border-radius: 10px;
      border: 1px solid var(--border);
      margin-bottom: 1rem;
    }
    .score-num {
      font-size: 2.2rem;
      font-weight: 800;
      line-height: 1;
    }
    .pill {
      display: inline-block;
      padding: 0.2rem 0.55rem;
      border-radius: 6px;
      font-size: 0.75rem;
      font-weight: 700;
    }
    .pill-pass { background: rgba(34, 197, 94, 0.18); color: var(--pass); }
    .pill-part { background: rgba(245, 158, 11, 0.18); color: var(--warn); }
    .pill-fail { background: rgba(239, 68, 68, 0.18); color: var(--fail); }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.88rem;
    }
    th, td {
      text-align: left;
      padding: 0.6rem 0.5rem;
      border-bottom: 1px solid var(--border);
      vertical-align: top;
    }
    th { color: var(--muted); font-weight: 600; }
    .alert {
      padding: 0.75rem 1rem;
      border-radius: 8px;
      margin-bottom: 0.6rem;
      font-size: 0.9rem;
      border-left: 4px solid var(--warn);
      background: rgba(245, 158, 11, 0.1);
    }
    .alert-fail {
      border-left-color: var(--fail);
      background: rgba(239, 68, 68, 0.1);
    }
    .alert-pass {
      border-left-color: var(--pass);
      background: rgba(34, 197, 94, 0.1);
    }
    pre {
      background: #090d16;
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 0.9rem;
      overflow-x: auto;
      font-size: 0.82rem;
      white-space: pre-wrap;
    }
    .lang-switch {
      display: inline-flex;
      border: 1px solid var(--border);
      border-radius: 999px;
      overflow: hidden;
      background: var(--surface);
    }
    .lang-btn {
      background: transparent;
      color: var(--muted);
      border: none;
      padding: 0.3rem 0.7rem;
      font-size: 0.78rem;
      font-weight: 700;
      cursor: pointer;
    }
    .lang-btn.active {
      background: var(--accent-2);
      color: #fff;
    }
    .header-actions {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.6rem;
    }
    footer {
      text-align: center;
      color: var(--muted);
      font-size: 0.82rem;
      padding: 1.5rem 1rem;
      border-top: 1px solid var(--border);
    }
  </style>
</head>
<body>
  <header>
    <div class="header-inner">
      <div class="brand">
        <h1 data-i18n="title">Legal Privacy Scanner &amp; DPO Toolkit</h1>
        <p data-i18n="subtitle">RGPD / LOPDGDD Privacy Evaluator, Passive Infra Auditor, DPIA Triage &amp; First-Layer Builder</p>
      </div>
      <div class="header-actions">
        <div class="lang-switch" role="group" aria-label="Language">
          <button id="lang-en" class="lang-btn active" onclick="setLang('en')">EN</button>
          <button id="lang-es" class="lang-btn" onclick="setLang('es')">ES</button>
        </div>
        <span class="badge">v0.3.0 · Apache-2.0 · Aram Zaldivar Rodriguez</span>
      </div>
    </div>
  </header>

  <main>
    <div class="tabs">
      <button class="tab-btn active" data-i18n="tab1" onclick="switchTab('scanner', this)">1. Privacy &amp; Infra Scanner</button>
      <button class="tab-btn" data-i18n="tab2" onclick="switchTab('dpia', this)">2. DPIA (EIPD) Triage Wizard</button>
      <button class="tab-btn" data-i18n="tab3" onclick="switchTab('firstlayer', this)">3. First-Layer &amp; ROPA Builder</button>
      <button class="tab-btn" data-i18n="tab4" onclick="switchTab('help', this)">4. Help &amp; Guide</button>
    </div>

    <!-- TAB 1: SCANNER -->
    <section id="tab-scanner" class="panel active">
      <div class="card">
        <h2 data-i18n="t1_heading">Evaluate a Website URL or Privacy Policy Text</h2>
        <div class="grid-2">
          <div>
            <label for="scan-url" data-i18n="t1_url_lbl">Live Website or Privacy Policy URL</label>
            <input id="scan-url" type="url" placeholder="https://example.com/politica-de-privacidad/" />
            <div class="row">
              <label class="checkbox-inline">
                <input id="scan-infra" type="checkbox" checked />
                <span data-i18n="t1_infra_chk">Include Passive DNS / TLS / Vendor Cross-Check</span>
              </label>
            </div>
            <div class="row">
              <button id="btn-scan-url" class="btn" data-i18n="t1_btn_url" onclick="runUrlScan()">Scan Live URL</button>
            </div>
          </div>
          <div>
            <label for="scan-text" data-i18n="t1_text_lbl">Or Paste Privacy Policy Text (Offline Mode)</label>
            <textarea id="scan-text" data-i18n-ph="t1_text_ph" placeholder="Paste privacy policy text here (useful if a site has an anti-bot challenge)..."></textarea>
            <div class="row">
              <input id="scan-domain" type="text" data-i18n-ph="t1_dom_ph" placeholder="Optional domain for DNS cross-check (e.g. example.com)" style="flex: 1;" />
              <button id="btn-scan-text" class="btn" data-i18n="t1_btn_text" onclick="runTextScan()">Evaluate Text</button>
            </div>
          </div>
        </div>
      </div>

      <div id="scan-output" style="display:none;">
        <div class="card">
          <div class="score-hero">
            <div>
              <div style="color:var(--muted);font-size:0.85rem;" data-i18n="t1_index_lbl">RGPD / LOPDGDD Maturity Index</div>
              <div id="res-band" style="font-weight:700;font-size:1.1rem;margin-top:0.2rem;"></div>
            </div>
            <div style="text-align:right;">
              <div id="res-score" class="score-num"></div>
              <div id="res-points" style="color:var(--muted);font-size:0.85rem;"></div>
            </div>
          </div>
          <div class="row" style="margin-top:0;margin-bottom:1rem;">
            <button class="btn btn-secondary" data-i18n="dl_md" onclick="downloadMarkdown()">Download Markdown Report (.md)</button>
            <button class="btn btn-secondary" data-i18n="dl_json" onclick="downloadJson()">Download JSON Evidence (.json)</button>
            <button class="btn" onclick="sendToDpia()">Send Findings &rarr; DPIA Triage</button>
            <button class="btn btn-secondary" onclick="sendToRopa()">Send &rarr; First-Layer / ROPA</button>
          </div>
          <div id="res-redflags"></div>
          <div id="res-infra"></div>
          <h3 style="margin-top:1.25rem;font-size:1rem;" data-i18n="t1_rubric_title">12-Point Art. 13 RGPD / LOPDGDD Rubric</h3>
          <div style="overflow-x:auto;">
            <table>
              <thead>
                <tr>
                  <th data-i18n="th_crit">Criterion</th>
                  <th data-i18n="th_score">Score</th>
                  <th data-i18n="th_status">Status</th>
                  <th data-i18n="th_action">Recommended Action</th>
                </tr>
              </thead>
              <tbody id="res-criteria"></tbody>
            </table>
          </div>
        </div>
      </div>
    </section>

    <!-- TAB 2: DPIA & LIA WIZARD -->
    <section id="tab-dpia" class="panel">
      <div class="card">
        <h2>AEPD / Art. 35 RGPD DPIA (EIPD) &amp; Art. 6.1.f LIA Triage Wizard</h2>
        <p style="color:var(--muted);font-size:0.9rem;margin-top:0;">
          Select all risk criteria that apply. Under AEPD Art. 35.4 / EDPB WP248, meeting <strong>2 or more</strong> triggers requires a formal DPIA.
        </p>
        <div class="grid-2" style="margin-bottom:0.9rem;">
          <div>
            <label for="dpia-name">Processing Activity Name</label>
            <input id="dpia-name" type="text" placeholder="e.g. Customer Portal &amp; Automated Triage" />
          </div>
          <div>
            <label for="dpia-controller">Data Controller (Responsable)</label>
            <input id="dpia-controller" type="text" placeholder="e.g. Acme Legal S.L." />
          </div>
        </div>
        <div class="grid-2" id="dpia-checks">
          <label class="checkbox-inline"><input type="checkbox" value="profiling" /> Evaluation, scoring, or profiling (Art. 35.3.a)</label>
          <label class="checkbox-inline"><input type="checkbox" value="automated_decisions" /> Automated decisions with legal/significant effect (Art. 22)</label>
          <label class="checkbox-inline"><input type="checkbox" value="systematic_monitoring" /> Systematic monitoring / CCTV / employee tracking (Art. 35.3.c)</label>
          <label class="checkbox-inline"><input type="checkbox" value="sensitive_data" /> Special categories (Art. 9) or criminal data (Art. 10)</label>
          <label class="checkbox-inline"><input type="checkbox" value="large_scale" /> Large-scale data processing</label>
          <label class="checkbox-inline"><input type="checkbox" value="dataset_matching" /> Matching or combining datasets across sources</label>
          <label class="checkbox-inline"><input type="checkbox" value="vulnerable_subjects" /> Vulnerable subjects (minors &lt;14, patients, employees)</label>
          <label class="checkbox-inline"><input type="checkbox" value="innovative_tech" /> Innovative technology, AI, or biometrics</label>
          <label class="checkbox-inline"><input type="checkbox" value="international_or_exclusion" /> Non-adequate transfers (Cap. V) or denial of rights/service</label>
        </div>

        <div class="grid-2" style="margin-top:1rem;padding-top:0.9rem;border-top:1px solid var(--border);">
          <div>
            <label for="dpia-likelihood">Risk Likelihood</label>
            <select id="dpia-likelihood">
              <option value="low">Low</option>
              <option value="medium" selected>Medium</option>
              <option value="high">High</option>
            </select>
          </div>
          <div>
            <label for="dpia-severity">Impact Severity</label>
            <select id="dpia-severity">
              <option value="low">Low</option>
              <option value="medium" selected>Medium</option>
              <option value="high">High</option>
            </select>
          </div>
          <div>
            <label for="dpia-controls">Safeguards / Controls Applied</label>
            <select id="dpia-controls">
              <option value="none">None</option>
              <option value="partial" selected>Partial</option>
              <option value="strong">Strong (Encryption + RBAC + Minimization)</option>
            </select>
          </div>
        </div>

        <div style="margin-top:1.1rem;padding-top:1rem;border-top:1px solid var(--border);">
          <label class="checkbox-inline" style="margin-bottom:0.6rem;">
            <input id="lia-enabled" type="checkbox" onchange="toggleLia()" />
            <strong>Include Art. 6.1.f Legitimate Interest Assessment (LIA / Ponderaci&oacute;n)</strong>
          </label>
          <div id="lia-box" style="display:none;">
            <div class="grid-2">
              <label class="checkbox-inline"><input id="lia-purpose" type="checkbox" checked /> Clear, real &amp; lawful legitimate interest</label>
              <label class="checkbox-inline"><input id="lia-necessary" type="checkbox" checked /> Strictly necessary (no less intrusive way)</label>
              <label class="checkbox-inline"><input id="lia-expectation" type="checkbox" /> Subject would reasonably expect this processing</label>
              <label class="checkbox-inline"><input id="lia-mitigated" type="checkbox" /> Low impact or strong safeguards applied</label>
              <label class="checkbox-inline"><input id="lia-optout" type="checkbox" checked /> Easy Art. 21 right-to-object / opt-out available</label>
            </div>
            <div style="margin-top:0.6rem;">
              <label for="lia-note">LIA Justification Note (Optional)</label>
              <input id="lia-note" type="text" placeholder="e.g. B2B existing client communications with 1-click unsubscribe" />
            </div>
          </div>
        </div>

        <div class="row">
          <button id="btn-dpia" class="btn" onclick="evaluateDpia()">Run DPIA &amp; LIA Triage</button>
          <button id="btn-dpia-md" class="btn btn-secondary" style="display:none;" onclick="downloadDpiaMarkdown()">Download Record (.md)</button>
          <button id="btn-dpia-json" class="btn btn-secondary" style="display:none;" onclick="downloadDpiaJson()">Download JSON (.json)</button>
        </div>
        <div id="dpia-result" style="margin-top:1rem;"></div>
      </div>
    </section>

    <!-- TAB 3: FIRST LAYER & ROPA -->
    <section id="tab-firstlayer" class="panel">
      <div class="card">
        <h2>Art. 13 &ldquo;First-Layer&rdquo; (Primera Capa) &amp; Art. 30 ROPA Generator</h2>
        <div class="grid-2">
          <div>
            <label for="fl-controller">Data Controller (Responsable)</label>
            <input id="fl-controller" type="text" placeholder="e.g. Acme Legal S.L. (NIF B12345678)" />
          </div>
          <div>
            <label for="fl-dpo">DPO Contact (Optional)</label>
            <input id="fl-dpo" type="text" placeholder="e.g. dpo@acme.es" />
          </div>
          <div>
            <label for="fl-purpose">Purpose (Finalidad)</label>
            <input id="fl-purpose" type="text" placeholder="e.g. Responding to contact requests and quotes" />
          </div>
          <div>
            <label for="fl-basis">Legal Basis (Base jur&iacute;dica)</label>
            <select id="fl-basis">
              <option value="Art. 6.1.a RGPD — Consentimiento del interesado">Consent (Art. 6.1.a RGPD)</option>
              <option value="Art. 6.1.b RGPD — Ejecución de un contrato o medidas precontractuales">Contract / Pre-contractual (Art. 6.1.b RGPD)</option>
              <option value="Art. 6.1.c RGPD — Obligación legal aplicable">Legal Obligation (Art. 6.1.c RGPD)</option>
              <option value="Art. 6.1.f RGPD — Interés legítimo">Legitimate Interest (Art. 6.1.f RGPD)</option>
            </select>
          </div>
          <div>
            <label for="fl-recipients">Recipients (Destinatarios)</label>
            <input id="fl-recipients" type="text" placeholder="e.g. No data shared except legal obligation / hosting processors" />
          </div>
          <div>
            <label for="fl-transfers">International Transfers (Cap. V)</label>
            <input id="fl-transfers" type="text" placeholder="e.g. None / EU-US DPF + SCC" />
          </div>
          <div>
            <label for="fl-rights">Rights Email / Channel</label>
            <input id="fl-rights" type="text" placeholder="e.g. privacidad@acme.es" />
          </div>
          <div>
            <label for="fl-retention">Retention Period (Conservaci&oacute;n)</label>
            <input id="fl-retention" type="text" placeholder="e.g. 2 years / statutory tax periods" />
          </div>
          <div>
            <label for="fl-datacat">Data Categories (Art. 30)</label>
            <input id="fl-datacat" type="text" placeholder="e.g. Identifying and contact data" />
          </div>
          <div>
            <label for="fl-url">Full Privacy Policy URL (2nd Layer)</label>
            <input id="fl-url" type="url" placeholder="https://acme.es/politica-de-privacidad/" />
          </div>
        </div>
        <div class="row">
          <button id="btn-ropa" class="btn" onclick="generateFirstLayer()">Generate First-Layer &amp; ROPA</button>
          <button id="btn-ropa-html" class="btn btn-secondary" style="display:none;" onclick="downloadRopaHtml()">Download First-Layer (.html)</button>
          <button id="btn-ropa-md" class="btn btn-secondary" style="display:none;" onclick="downloadRopaMarkdown()">Download ROPA (.md)</button>
          <button id="btn-ropa-csv" class="btn btn-secondary" style="display:none;" onclick="downloadRopaCsv()">Download ROPA (.csv)</button>
        </div>
        <div id="fl-output" style="margin-top:1rem;display:none;">
          <h3 style="font-size:0.95rem;">Copy-Paste First-Layer Notice (HTML)</h3>
          <pre id="fl-html"></pre>
          <h3 style="font-size:0.95rem;">Art. 30 ROPA Entry (Markdown)</h3>
          <pre id="fl-ropa"></pre>
        </div>
      </div>
    </section>
    <!-- TAB 4: DETAILED HELP & GUIDE -->
    <section id="tab-help" class="panel">
      <div id="help-en">
        <div class="card">
          <h2>Complete User Guide — Legal Privacy Scanner &amp; DPO Toolkit</h2>
          <p style="color:var(--muted);margin-top:0;">
            This local Web UI runs the full Python 3.12 compliance engine: live URL/cookie/tracker inspection, passive DNS/TLS/RDAP/CT auditing, 12-point RGPD/LOPDGDD rubric, DPIA/LIA triage, and Art. 13/30 First-Layer/ROPA generation.
          </p>
        </div>

        <div class="card">
          <h2>1. Privacy &amp; Infra Scanner (Live URL or Offline Policy)</h2>
          <ul style="padding-left:1.2rem;margin:0.4rem 0 0.8rem;">
            <li><strong>Live URL Mode:</strong> Checks HTTPS, security headers (HSTS, CSP, X-Content-Type-Options, X-Frame-Options), pre-consent cookies, trackers (GA4, GTM, Meta Pixel, Clarity, HubSpot, etc.), and CMPs. Respects Cloudflare anti-bot challenges without bypassing them.</li>
            <li><strong>Passive Infra Cross-Check:</strong> Audits DNS (<code>SPF</code>, <code>DMARC</code>, <code>CAA</code>, <code>DNSSEC</code>), TLS 1.3 / legacy TLS 1.0–1.1, RDAP, and Certificate Transparency (<code>crt.sh</code>), then flags third-party vendors detected in DNS/HTML that are missing from the privacy policy.</li>
            <li><strong>12-Point Rubric (C1–C12):</strong> Scores 0–24 (0–100 index) across Controller, DPO, Purposes, Legal Basis, Data Categories, Recipients/Art. 28, Intl. Transfers, Retention (excluding minor-age clauses), ARSULIPO Rights + AEPD, Art. 32 Security, Current Law (RGPD + LOPDGDD), and Red-Flag Coherence.</li>
          </ul>
        </div>

        <div class="card">
          <h2>2. DPIA (EIPD) &amp; Legitimate Interest (LIA) Triage Wizard</h2>
          <ul style="padding-left:1.2rem;">
            <li><strong>MANDATORY (&ge; 2 criteria or explicit Art. 35.3 trigger):</strong> Formal EIPD/DPIA required under Art. 35 RGPD &amp; AEPD Art. 35.4 before starting processing. Consult your DPO (Art. 35.2) and check Art. 36 prior consultation if residual risk remains high.</li>
            <li><strong>RECOMMENDED (1 criterion):</strong> Document necessity, proportionality, and safeguards.</li>
            <li><strong>NOT REQUIRED (0 criteria):</strong> Keep the processing activity documented in your Art. 30 ROPA.</li>
            <li><strong>Optional LIA (Art. 6.1.f):</strong> Evaluates Purpose, Necessity, Expectation, Safeguards, and Art. 21 Opt-Out (<code>PASS</code> / <code>CONDITIONAL</code> / <code>FAIL</code>) with SHA-256 Markdown/JSON export.</li>
          </ul>
        </div>

        <div class="card">
          <h2>3. Art. 13 First-Layer (Primera Capa) &amp; Art. 30 ROPA Builder</h2>
          <ul style="padding-left:1.2rem;">
            <li><strong>First-Layer HTML:</strong> Copy directly beneath web contact, newsletter, or checkout forms, linking to your 2nd-layer Privacy Policy.</li>
            <li><strong>Art. 30 ROPA / RAT:</strong> Generates standardized Markdown and CSV records with a SHA-256 integrity hash.</li>
          </ul>
        </div>

        <div class="card">
          <h2>4. CLI Reference</h2>
          <pre>python3 -m legal_scanner ui --open
python3 -m legal_scanner scan https://example.com/politica-de-privacidad/ --with-infra --md-out report.md
python3 -m legal_scanner deep-audit example.com --policy policy.txt --md-out audit.md
python3 -m legal_scanner dpia "Customer Portal" --triggers profiling,innovative_tech --md-out dpia.md
python3 -m legal_scanner ropa --controller "Acme S.L." --purpose "Contact form" --csv-out ropa.csv</pre>
        </div>
      </div>

      <div id="help-es" style="display:none;">
        <div class="card">
          <h2>Guía Completa de Uso — Legal Privacy Scanner &amp; Kit para DPD/DPO</h2>
          <p style="color:var(--muted);margin-top:0;">
            Esta interfaz local ejecuta el motor completo en Python 3.12: inspección HTTP/cookies/trackers en vivo, auditoría pasiva DNS/TLS/RDAP/CT, rúbrica RGPD/LOPDGDD de 12 puntos, triaje EIPD/LIA y generador Primera Capa / RAT.
          </p>
        </div>

        <div class="card">
          <h2>1. Escáner de Privacidad e Infraestructura (URL en Vivo o Texto)</h2>
          <ul style="padding-left:1.2rem;margin:0.4rem 0 0.8rem;">
            <li><strong>Modo URL en Vivo:</strong> Revisa HTTPS, cabeceras de seguridad (HSTS, CSP, X-Content-Type-Options, X-Frame-Options), cookies previas al consentimiento, trackers (GA4, GTM, Meta Pixel, Clarity, HubSpot, etc.) y CMPs. Respeta desafíos antibot sin eludirlos.</li>
            <li><strong>Cruce Pasivo de Infraestructura:</strong> Audita DNS (<code>SPF</code>, <code>DMARC</code>, <code>CAA</code>, <code>DNSSEC</code>), TLS 1.3 / TLS 1.0–1.1, RDAP y Certificate Transparency (<code>crt.sh</code>), detectando proveedores en DNS/HTML no declarados en la política.</li>
            <li><strong>Rúbrica de 12 Criterios (C1–C12):</strong> Puntúa 0–24 (índice 0–100) sobre Responsable, DPD, Finalidades, Base Jurídica, Categorías, Destinatarios/Art. 28, Transferencias Cap. V, Conservación (excluyendo edades de menores), Derechos ARSULIPO + AEPD, Seguridad Art. 32, Normativa vigente y Coherencia sin <em>red flags</em>.</li>
          </ul>
        </div>

        <div class="card">
          <h2>2. Asistente de Triaje EIPD (DPIA) e Interés Legítimo (LIA)</h2>
          <ul style="padding-left:1.2rem;">
            <li><strong>OBLIGATORIA (&ge; 2 criterios o supuesto expreso Art. 35.3):</strong> Exige EIPD formal conforme al Art. 35 RGPD y la lista AEPD Art. 35.4 antes de iniciar el tratamiento.</li>
            <li><strong>RECOMENDADA (1 criterio):</strong> Documenta necesidad, proporcionalidad y salvaguardas.</li>
            <li><strong>NO EXIGIDA (0 criterios):</strong> Mantén la actividad documentada en tu RAT (Art. 30).</li>
            <li><strong>LIA Opcional (Art. 6.1.f):</strong> Evalúa Finalidad, Necesidad, Expectativa, Salvaguardas y Oposición Art. 21 (<code>PASS</code> / <code>CONDITIONAL</code> / <code>FAIL</code>) con exportación SHA-256 en Markdown/JSON.</li>
          </ul>
        </div>

        <div class="card">
          <h2>3. Generador de Primera Capa (Art. 13) y Registro RAT (Art. 30)</h2>
          <ul style="padding-left:1.2rem;">
            <li><strong>HTML Primera Capa:</strong> Insértalo debajo de formularios de contacto, newsletter o compra, enlazando a tu Política de Privacidad (2.ª capa).</li>
            <li><strong>RAT Art. 30 / Art. 31 LOPDGDD:</strong> Genera fichas en Markdown y filas CSV con huella SHA-256.</li>
          </ul>
        </div>

        <div class="card">
          <h2>4. Referencia CLI</h2>
          <pre>python3 -m legal_scanner ui --open
python3 -m legal_scanner scan https://ejemplo.es/politica-de-privacidad/ --with-infra --md-out informe.md
python3 -m legal_scanner deep-audit ejemplo.es --policy politica.txt --md-out auditoria.md
python3 -m legal_scanner dpia "Portal Clientes" --triggers profiling,innovative_tech --md-out eipd.md
python3 -m legal_scanner ropa --controller "Despacho S.L." --purpose "Contacto web" --csv-out rat.csv</pre>
        </div>
      </div>
    </section>
  </main>

  <footer>
    <div>
      <strong>Need a DPO, formal EIPD/DPIA review, or RGPD/LOPDGDD remediation?</strong>
      Connect with <strong>Aram Zaldivar Rodriguez</strong> ·
      <a href="https://www.linkedin.com/in/aramzaldivarrodriguez" target="_blank" rel="noopener noreferrer" style="color:var(--accent);">LinkedIn</a>
    </div>
    <div style="margin-top:0.35rem;">
      Legal Privacy Scanner · Apache License 2.0 · Strictly passive defensive compliance auditing.
    </div>
  </footer>

  <script>
    const I18N = {
      en: {
        title: "Legal Privacy Scanner & DPO Toolkit",
        subtitle: "RGPD / LOPDGDD Privacy Evaluator, Passive Infra Auditor, DPIA Triage & First-Layer Builder",
        tab1: "1. Privacy & Infra Scanner",
        tab2: "2. DPIA (EIPD) Triage Wizard",
        tab3: "3. First-Layer & ROPA Builder",
        tab4: "4. Help & Guide",
        t1_heading: "Evaluate a Website URL or Privacy Policy Text",
        t1_url_lbl: "Live Website or Privacy Policy URL",
        t1_infra_chk: "Include Passive DNS / TLS / Vendor Cross-Check",
        t1_btn_url: "Scan Live URL",
        t1_text_lbl: "Or Paste Privacy Policy Text (Offline Mode)",
        t1_text_ph: "Paste privacy policy text here (useful if a site has an anti-bot challenge)...",
        t1_dom_ph: "Optional domain for DNS cross-check (e.g. example.com)",
        t1_btn_text: "Evaluate Text",
        t1_index_lbl: "RGPD / LOPDGDD Maturity Index",
        t1_rubric_title: "12-Point Art. 13 RGPD / LOPDGDD Rubric",
        dl_md: "Download Markdown Report (.md)",
        dl_json: "Download JSON Evidence (.json)",
        th_crit: "Criterion", th_score: "Score", th_status: "Status", th_action: "Recommended Action"
      },
      es: {
        title: "Legal Privacy Scanner & Kit para DPD/DPO",
        subtitle: "Evaluador RGPD / LOPDGDD, Auditoría Pasiva de Infraestructura, Triaje EIPD y Generador Primera Capa / RAT",
        tab1: "1. Escáner de Privacidad e Infra",
        tab2: "2. Asistente Triaje EIPD (DPIA)",
        tab3: "3. Primera Capa y RAT (Art. 30)",
        tab4: "4. Ayuda y Guía",
        t1_heading: "Evaluar una URL Web o Texto de Política de Privacidad",
        t1_url_lbl: "URL de la Web o Política de Privacidad",
        t1_infra_chk: "Incluir Auditoría Pasiva DNS / TLS / Proveedores",
        t1_btn_url: "Escanear URL",
        t1_text_lbl: "O Pega el Texto de la Política (Modo Offline)",
        t1_text_ph: "Pega aquí el texto de la política de privacidad (útil si hay desafío antibot)...",
        t1_dom_ph: "Dominio opcional para cruce DNS (ej. ejemplo.es)",
        t1_btn_text: "Evaluar Texto",
        t1_index_lbl: "Índice de Madurez RGPD / LOPDGDD",
        t1_rubric_title: "Rúbrica de 12 Criterios (Art. 13 RGPD / LOPDGDD)",
        dl_md: "Descargar Informe Markdown (.md)",
        dl_json: "Descargar Evidencia JSON (.json)",
        th_crit: "Criterio", th_score: "Puntuación", th_status: "Estado", th_action: "Acción Recomendada"
      }
    };

    let currentLang = "en";
    function setLang(lang) {
      currentLang = lang === "es" ? "es" : "en";
      localStorage.setItem("lps_lang", currentLang);
      document.documentElement.lang = currentLang;
      document.getElementById("lang-en").classList.toggle("active", currentLang === "en");
      document.getElementById("lang-es").classList.toggle("active", currentLang === "es");
      const hEn = document.getElementById("help-en");
      const hEs = document.getElementById("help-es");
      if (hEn && hEs) {
        hEn.style.display = currentLang === "en" ? "block" : "none";
        hEs.style.display = currentLang === "es" ? "block" : "none";
      }
      const dict = I18N[currentLang];
      document.querySelectorAll("[data-i18n]").forEach(el => {
        const k = el.getAttribute("data-i18n");
        if (dict[k]) el.textContent = dict[k];
      });
      document.querySelectorAll("[data-i18n-ph]").forEach(el => {
        const k = el.getAttribute("data-i18n-ph");
        if (dict[k]) el.setAttribute("placeholder", dict[k]);
      });
    }
    setLang(localStorage.getItem("lps_lang") || "en");

    let lastPayload = null;
    let lastMarkdown = "";
    let lastScanTarget = "";

    function slugifyEntity(raw, fallback) {
      let s = String(raw || "").trim().toLowerCase();
      if (!s) return fallback;
      try {
        if (s.includes("://") || /^[a-z0-9.-]+\.[a-z]{2,}(\/|$)/.test(s)) {
          const u = new URL(s.includes("://") ? s : "https://" + s);
          s = u.hostname.replace(/^www\./, "");
          const parts = s.split(".");
          if (parts.length >= 2) s = parts[0];
        }
      } catch (e) {}
      s = s.normalize("NFD").replace(/[\u0300-\u036f]/g, "");
      s = s.replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 40);
      return s || fallback;
    }

    function switchTab(id, btn) {
      document.querySelectorAll(".panel").forEach(p => p.classList.remove("active"));
      document.querySelectorAll(".tab-btn").forEach(b => b.classList.remove("active"));
      document.getElementById("tab-" + id).classList.add("active");
      btn.classList.add("active");
    }

    async function runUrlScan() {
      const url = document.getElementById("scan-url").value.trim();
      if (!url) return alert(currentLang === "es" ? "Por favor introduce una URL." : "Please enter a URL.");
      const withInfra = document.getElementById("scan-infra").checked;
      const btn = document.getElementById("btn-scan-url");
      btn.disabled = true;
      btn.textContent = currentLang === "es" ? "Escaneando..." : "Scanning...";
      try {
        const res = await fetch("/api/scan", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url, with_infra: withInfra, lang: currentLang })
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "Scan failed");
        lastScanTarget = (data.infra && data.infra.domain) || (data.tech && data.tech.final_url) || url;
        renderScanResult(data);
      } catch (err) {
        alert("Error: " + err.message);
      } finally {
        btn.disabled = false;
        btn.textContent = I18N[currentLang].t1_btn_url;
      }
    }

    async function runTextScan() {
      const text = document.getElementById("scan-text").value.trim();
      if (!text) return alert(currentLang === "es" ? "Por favor pega el texto de la política." : "Please paste privacy policy text.");
      const domain = document.getElementById("scan-domain").value.trim();
      const btn = document.getElementById("btn-scan-text");
      btn.disabled = true;
      btn.textContent = currentLang === "es" ? "Evaluando..." : "Evaluating...";
      try {
        const res = await fetch("/api/evaluate", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ text, domain: domain || null, lang: currentLang })
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "Evaluation failed");
        lastScanTarget = domain || "policy";
        renderScanResult(data);
      } catch (err) {
        alert("Error: " + err.message);
      } finally {
        btn.disabled = false;
        btn.textContent = I18N[currentLang].t1_btn_text;
      }
    }

    function renderScanResult(data) {
      lastPayload = data;
      lastMarkdown = data.markdown || "";
      const out = document.getElementById("scan-output");
      out.style.display = "block";

      const rubric = data.rubric;
      if (rubric) {
        document.getElementById("res-score").textContent = rubric.index_100 + "/100";
        document.getElementById("res-points").textContent = rubric.total_score + "/24 points";
        document.getElementById("res-band").textContent = rubric.maturity_band;
      } else {
        document.getElementById("res-score").textContent = "N/A";
        document.getElementById("res-points").textContent = "Infra-only / WAF blocked";
        document.getElementById("res-band").textContent = data.tech && data.tech.error ? data.tech.error : "Policy unavailable";
      }

      const rfDiv = document.getElementById("res-redflags");
      rfDiv.innerHTML = "";
      if (rubric && rubric.red_flags && rubric.red_flags.length) {
        rubric.red_flags.forEach(rf => {
          const el = document.createElement("div");
          el.className = "alert alert-fail";
          el.textContent = "Red Flag: " + rf;
          rfDiv.appendChild(el);
        });
      }

      const infraDiv = document.getElementById("res-infra");
      infraDiv.innerHTML = "";
      if (data.tech && data.tech.pages_crawled && data.tech.pages_crawled.length > 1) {
        const pEl = document.createElement("div");
        pEl.className = "alert alert-pass";
        pEl.textContent = "Nested legal pages inspected (" + data.tech.pages_crawled.length + "): " + data.tech.pages_crawled.join(", ");
        infraDiv.appendChild(pEl);
      }
      if (data.tech && data.tech.cookie_analysis && data.tech.cookie_analysis.length) {
        const risky = data.tech.cookie_analysis.filter(c => c.issues && c.issues.length);
        const cEl = document.createElement("div");
        cEl.className = risky.length ? "alert alert-fail" : "alert alert-pass";
        cEl.textContent = "Pre-consent Set-Cookie headers (" + data.tech.cookie_analysis.length + "): " +
          data.tech.cookie_analysis.map(c => c.name + " [" + c.category + (c.issues.length ? " ⚠ " + c.issues.length + " issue(s)" : " ✓") + "]").join(", ");
        infraDiv.appendChild(cEl);
      }
      if (data.cross_check && data.cross_check.undisclosed_vendors && data.cross_check.undisclosed_vendors.length) {
        const el = document.createElement("div");
        el.className = "alert";
        el.textContent = "Undisclosed DNS/Edge Vendors (" + data.cross_check.undisclosed_vendors.length + "): " +
          data.cross_check.undisclosed_vendors.map(v => v.name).join(", ");
        infraDiv.appendChild(el);
      }

      const tbody = document.getElementById("res-criteria");
      tbody.innerHTML = "";
      if (rubric && rubric.criteria) {
        rubric.criteria.forEach(c => {
          const tr = document.createElement("tr");
          const pillCls = c.score === 2 ? "pill-pass" : (c.score === 1 ? "pill-part" : "pill-fail");
          tr.innerHTML =
            "<td><strong>" + c.code.toUpperCase() + "</strong> · " + escapeHtml(c.name) + "</td>" +
            "<td>" + c.score + "/2</td>" +
            "<td><span class='pill " + pillCls + "'>" + escapeHtml(c.status) + "</span></td>" +
            "<td>" + escapeHtml(c.recommendation) + "</td>";
          tbody.appendChild(tr);
        });
      }
    }

    function sendToDpia() {
      if (!lastPayload) return;
      const target = (lastPayload.infra && lastPayload.infra.domain) ||
        (lastPayload.tech && lastPayload.tech.final_url) ||
        document.getElementById("scan-url").value.trim() || "Web Processing Activity";
      document.getElementById("dpia-name").value = "Web & Portal: " + target;

      const suggested = new Set(
        (lastPayload.cross_check && lastPayload.cross_check.dpia_suggested_triggers) || []
      );
      if (lastPayload.tech && lastPayload.tech.trackers_detected && lastPayload.tech.trackers_detected.length) {
        suggested.add("profiling");
      }
      document.querySelectorAll("#dpia-checks input").forEach(cb => {
        cb.checked = suggested.has(cb.value);
      });
      if (suggested.size >= 2) {
        document.getElementById("dpia-likelihood").value = "high";
      }
      const tabBtn = document.querySelectorAll(".tab-btn")[1];
      switchTab("dpia", tabBtn);
    }

    function sendToRopa() {
      if (!lastPayload) return;
      const url = (lastPayload.tech && lastPayload.tech.final_url) || document.getElementById("scan-url").value.trim();
      if (url) document.getElementById("fl-url").value = url;

      const vendors = [];
      if (lastPayload.infra && lastPayload.infra.detected_vendors) {
        lastPayload.infra.detected_vendors.forEach(v => vendors.push(v.name));
      }
      if (lastPayload.tech && lastPayload.tech.trackers_detected) {
        lastPayload.tech.trackers_detected.forEach(t => { if (!vendors.includes(t)) vendors.push(t); });
      }
      if (vendors.length) {
        document.getElementById("fl-recipients").value = "Encargados tecnológicos detectados: " + vendors.join(", ");
      }
      const hasUs = lastPayload.infra && lastPayload.infra.detected_vendors &&
        lastPayload.infra.detected_vendors.some(v => (v.jurisdiction || "").includes("US"));
      if (hasUs) {
        document.getElementById("fl-transfers").value = "EE. UU. — EU-US Data Privacy Framework (DPF) + SCC";
      }
      const tabBtn = document.querySelectorAll(".tab-btn")[2];
      switchTab("firstlayer", tabBtn);
    }

    function escapeHtml(s) {
      return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
    }

    function downloadMarkdown() {
      if (!lastMarkdown) return;
      const slug = slugifyEntity(lastScanTarget, "privacy");
      const suffix = currentLang === "es" ? "diagnostico_privacidad.md" : "privacy_diagnostic.md";
      triggerDownload(slug + "_" + suffix, lastMarkdown, "text/markdown");
    }

    function downloadJson() {
      if (!lastPayload) return;
      const slug = slugifyEntity(lastScanTarget, "privacy");
      const suffix = currentLang === "es" ? "diagnostico_privacidad.json" : "privacy_diagnostic.json";
      triggerDownload(slug + "_" + suffix, JSON.stringify(lastPayload, null, 2), "application/json");
    }

    function triggerDownload(filename, content, mime) {
      const blob = new Blob([content], { type: mime });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = filename;
      a.click();
    }

    let lastDpiaPayload = null;
    let lastDpiaMarkdown = "";

    function toggleLia() {
      document.getElementById("lia-box").style.display =
        document.getElementById("lia-enabled").checked ? "block" : "none";
    }

    async function evaluateDpia() {
      const activity_name = document.getElementById("dpia-name").value.trim() || "Unnamed Processing Activity";
      const controller = document.getElementById("dpia-controller").value.trim();
      const likelihood = document.getElementById("dpia-likelihood").value;
      const severity = document.getElementById("dpia-severity").value;
      const controls_strength = document.getElementById("dpia-controls").value;
      const triggers = Array.from(document.querySelectorAll("#dpia-checks input:checked")).map(i => i.value);
      const liaEnabled = document.getElementById("lia-enabled").checked;
      const lia = liaEnabled ? {
        purpose_clear: document.getElementById("lia-purpose").checked,
        strictly_necessary: document.getElementById("lia-necessary").checked,
        reasonable_expectation: document.getElementById("lia-expectation").checked,
        low_impact_or_mitigated: document.getElementById("lia-mitigated").checked,
        opt_out_available: document.getElementById("lia-optout").checked,
        justification_note: document.getElementById("lia-note").value.trim()
      } : null;

      const btn = document.getElementById("btn-dpia");
      btn.disabled = true;
      btn.textContent = currentLang === "es" ? "Evaluando..." : "Evaluating...";
      try {
        const res = await fetch("/api/dpia", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ activity_name, controller, triggers, likelihood, severity, controls_strength, lia, lang: currentLang })
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "DPIA evaluation failed");
        lastDpiaPayload = data;
        lastDpiaMarkdown = data.markdown || "";
        const r = data.report;
        const cls = r.verdict === "MANDATORY" ? "alert alert-fail" : (r.verdict === "RECOMMENDED" ? "alert" : "alert alert-pass");
        const riskCls = r.residual_risk === "HIGH" ? "alert alert-fail" : (r.residual_risk === "MEDIUM" ? "alert" : "alert alert-pass");
        const riskBanner = "<div class='" + riskCls + "'>Risk Matrix: Inherent <strong>" + escapeHtml(r.inherent_risk) +
          "</strong> &rarr; Residual <strong>" + escapeHtml(r.residual_risk) + "</strong> (" + escapeHtml(r.art36_consultation_note) + ")</div>";
        let liaBanner = "";
        if (r.lia) {
          const liaCls = r.lia.verdict === "FAIL" ? "alert alert-fail" : (r.lia.verdict === "CONDITIONAL" ? "alert" : "alert alert-pass");
          liaBanner = "<div class='" + liaCls + "'>LIA (Art. 6.1.f): <strong>" + escapeHtml(r.lia.verdict) + "</strong> (" + r.lia.score + "/5)</div>";
        }
        document.getElementById("dpia-result").innerHTML =
          "<div class='" + cls + "'>" + escapeHtml(r.verdict_summary) + "</div>" +
          riskBanner +
          liaBanner +
          "<pre>" + escapeHtml(lastDpiaMarkdown) + "</pre>";
        document.getElementById("btn-dpia-md").style.display = "inline-block";
        document.getElementById("btn-dpia-json").style.display = "inline-block";
      } catch (err) {
        alert("Error: " + err.message);
      } finally {
        btn.disabled = false;
        btn.textContent = "Run DPIA & LIA Triage";
      }
    }

    function downloadDpiaMarkdown() {
      if (!lastDpiaMarkdown) return;
      const rawName = (lastDpiaPayload && lastDpiaPayload.report && (lastDpiaPayload.report.controller !== "Not specified" ? lastDpiaPayload.report.controller : lastDpiaPayload.report.activity_name)) || "dpia";
      const slug = slugifyEntity(rawName, "dpia");
      const suffix = currentLang === "es" ? "triaje_eipd_lia.md" : "dpia_lia_triage.md";
      triggerDownload(slug + "_" + suffix, lastDpiaMarkdown, "text/markdown");
    }

    function downloadDpiaJson() {
      if (!lastDpiaPayload) return;
      const rawName = (lastDpiaPayload && lastDpiaPayload.report && (lastDpiaPayload.report.controller !== "Not specified" ? lastDpiaPayload.report.controller : lastDpiaPayload.report.activity_name)) || "dpia";
      const slug = slugifyEntity(rawName, "dpia");
      const suffix = currentLang === "es" ? "triaje_eipd_lia.json" : "dpia_lia_triage.json";
      triggerDownload(slug + "_" + suffix, JSON.stringify(lastDpiaPayload, null, 2), "application/json");
    }

    let lastRopaPayload = null;

    async function generateFirstLayer() {
      const payload = {
        controller: document.getElementById("fl-controller").value.trim(),
        dpo_contact: document.getElementById("fl-dpo").value.trim(),
        purpose: document.getElementById("fl-purpose").value.trim(),
        legal_basis: document.getElementById("fl-basis").value,
        recipients: document.getElementById("fl-recipients").value.trim(),
        international_transfers: document.getElementById("fl-transfers").value.trim(),
        rights_contact: document.getElementById("fl-rights").value.trim(),
        retention: document.getElementById("fl-retention").value.trim(),
        data_categories: document.getElementById("fl-datacat").value.trim(),
        policy_url: document.getElementById("fl-url").value.trim(),
        lang: currentLang
      };
      const btn = document.getElementById("btn-ropa");
      btn.disabled = true;
      btn.textContent = currentLang === "es" ? "Generando..." : "Generating...";
      try {
        const res = await fetch("/api/ropa", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload)
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "Generation failed");
        lastRopaPayload = data;
        document.getElementById("fl-output").style.display = "block";
        document.getElementById("fl-html").textContent = data.first_layer_html;
        document.getElementById("fl-ropa").textContent = data.ropa_markdown;
        document.getElementById("btn-ropa-html").style.display = "inline-block";
        document.getElementById("btn-ropa-md").style.display = "inline-block";
        document.getElementById("btn-ropa-csv").style.display = "inline-block";
      } catch (err) {
        alert("Error: " + err.message);
      } finally {
        btn.disabled = false;
        btn.textContent = "Generate First-Layer & ROPA";
      }
    }

    function downloadRopaHtml() {
      if (!lastRopaPayload) return;
      const slug = slugifyEntity((lastRopaPayload.input_data && lastRopaPayload.input_data.controller) || document.getElementById("fl-controller").value, "empresa");
      const suffix = currentLang === "es" ? "primera_capa.html" : "first_layer_notice.html";
      triggerDownload(slug + "_" + suffix, lastRopaPayload.first_layer_html, "text/html");
    }

    function downloadRopaMarkdown() {
      if (!lastRopaPayload) return;
      const slug = slugifyEntity((lastRopaPayload.input_data && lastRopaPayload.input_data.controller) || document.getElementById("fl-controller").value, "empresa");
      const suffix = currentLang === "es" ? "rat_art30.md" : "ropa_art30.md";
      triggerDownload(slug + "_" + suffix, lastRopaPayload.ropa_markdown, "text/markdown");
    }

    function downloadRopaCsv() {
      if (!lastRopaPayload) return;
      const slug = slugifyEntity((lastRopaPayload.input_data && lastRopaPayload.input_data.controller) || document.getElementById("fl-controller").value, "empresa");
      const suffix = currentLang === "es" ? "rat_art30.csv" : "ropa_art30.csv";
      triggerDownload(slug + "_" + suffix, lastRopaPayload.ropa_csv, "text/csv");
    }
  </script>
</body>
</html>
"""


class ScannerRequestHandler(BaseHTTPRequestHandler):
    """HTTP handler serving the Web UI and JSON audit APIs."""

    def log_message(self, format: str, *args: Any) -> None:
        return  # Keep terminal output clean

    def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json_body(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > 2_000_000:
            raise ValueError("Request body empty or too large")
        raw = self.rfile.read(length)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object")
        return data

    def do_GET(self) -> None:
        if self.path in ("/", "/index.html"):
            raw = HTML_APP.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        if self.path == "/health":
            self._send_json(HTTPStatus.OK, {"status": "ok"})
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    def do_POST(self) -> None:
        try:
            body = self._read_json_body()
        except Exception as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        lang = str(body.get("lang") or "es").lower()

        if self.path == "/api/evaluate":
            text = str(body.get("text") or "").strip()
            if not text:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Field 'text' is required"})
                return
            domain = body.get("domain")
            rubric = evaluate_policy_text(text)
            infra = run_infra_audit(str(domain), timeout=6) if domain else None
            xc = cross_check_policy_vs_infra(text, infra=infra) if infra else None
            md = format_markdown_report(str(domain or "Offline Policy"), rubric=rubric, infra=infra, cross_check=xc, lang=lang)
            self._send_json(
                HTTPStatus.OK,
                {
                    "rubric": rubric.to_dict(),
                    "infra": infra.to_dict() if infra else None,
                    "cross_check": xc.to_dict() if xc else None,
                    "markdown": md,
                },
            )
            return

        if self.path == "/api/scan":
            url = str(body.get("url") or "").strip()
            if not url:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Field 'url' is required"})
                return
            with_infra = bool(body.get("with_infra", True))
            tech = fetch_and_inspect(url, timeout=10)
            infra = run_infra_audit(url, timeout=6) if with_infra else None
            rubric = evaluate_policy_text(tech.extracted_text) if not tech.error and tech.extracted_text else None
            xc = (
                cross_check_policy_vs_infra(tech.extracted_text, infra=infra, tech=tech)
                if rubric is not None and infra is not None
                else None
            )
            md = format_markdown_report(url, rubric=rubric, tech=tech, infra=infra, cross_check=xc, lang=lang)
            self._send_json(
                HTTPStatus.OK,
                {
                    "tech": tech.to_dict(),
                    "infra": infra.to_dict() if infra else None,
                    "rubric": rubric.to_dict() if rubric else None,
                    "cross_check": xc.to_dict() if xc else None,
                    "markdown": md,
                },
            )
            return

        if self.path == "/api/dpia":
            dpia_lang = str(body.get("lang") or "en").lower()
            activity_name = str(body.get("activity_name") or "").strip() or "Unnamed Processing Activity"
            controller = str(body.get("controller") or "").strip()
            triggers = body.get("triggers") or []
            if not isinstance(triggers, list):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Field 'triggers' must be a list"})
                return
            lia_raw = body.get("lia")
            lia_obj = None
            if isinstance(lia_raw, dict):
                lia_obj = evaluate_lia(
                    purpose_clear=bool(lia_raw.get("purpose_clear", False)),
                    strictly_necessary=bool(lia_raw.get("strictly_necessary", False)),
                    reasonable_expectation=bool(lia_raw.get("reasonable_expectation", False)),
                    low_impact_or_mitigated=bool(lia_raw.get("low_impact_or_mitigated", False)),
                    opt_out_available=bool(lia_raw.get("opt_out_available", False)),
                    justification_note=str(lia_raw.get("justification_note") or ""),
                )
            report = evaluate_dpia_triage(
                activity_name=activity_name,
                triggered_codes=[str(t) for t in triggers],
                controller=controller,
                lia=lia_obj,
                likelihood=str(body.get("likelihood") or "medium"),
                severity=str(body.get("severity") or "medium"),
                controls_strength=str(body.get("controls_strength") or "partial"),
            )
            self._send_json(
                HTTPStatus.OK,
                {
                    "report": report.to_dict(),
                    "markdown": format_dpia_markdown(report, lang=dpia_lang),
                },
            )
            return

        if self.path == "/api/ropa":
            inp = FirstLayerAndRopaInput(
                controller=str(body.get("controller") or ""),
                purpose=str(body.get("purpose") or ""),
                legal_basis=str(body.get("legal_basis") or ""),
                recipients=str(body.get("recipients") or ""),
                rights_contact=str(body.get("rights_contact") or ""),
                retention=str(body.get("retention") or ""),
                policy_url=str(body.get("policy_url") or ""),
                dpo_contact=str(body.get("dpo_contact") or ""),
                data_categories=str(body.get("data_categories") or ""),
                international_transfers=str(body.get("international_transfers") or ""),
            )
            out = build_first_layer_and_ropa(inp, lang=lang)
            self._send_json(HTTPStatus.OK, out.to_dict())
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Unknown API endpoint"})


def create_server(host: str = "127.0.0.1", port: int = 8080) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), ScannerRequestHandler)


def serve_ui(host: str = "127.0.0.1", port: int = 8080, open_browser: bool = False) -> None:
    server = create_server(host=host, port=port)
    url = f"http://{host}:{server.server_address[1]}"
    print(f"Legal Privacy Scanner Web UI running at {url} (Ctrl+C to stop)")
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down Web UI.")
    finally:
        server.server_close()
