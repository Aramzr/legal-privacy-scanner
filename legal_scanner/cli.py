"""CLI entrypoint for the Legal Privacy & Compliance-as-Code Scanner."""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path
from typing import Dict

from .dpia_triage import DPIA_CRITERIA, evaluate_dpia_triage, format_dpia_markdown
from .infra_audit import run_infra_audit
from .report import format_markdown_report, format_terminal_report
from .ropa_builder import FirstLayerAndRopaInput, build_first_layer_and_ropa
from .rubric import cross_check_policy_vs_infra, evaluate_policy_text
from .tech_audit import fetch_and_inspect
from .web_ui import serve_ui


def _normalize_name(name: str) -> str:
    replacements = {
        "á": "a", "é": "e", "í": "i", "ó": "o", "ú": "u", "ñ": "n",
        "ü": "u", "&": "", " ": "", "-": "", "_": "", ".": "",
    }
    out = name.lower()
    for src, dst in replacements.items():
        out = out.replace(src, dst)
    return out


def _match_truth(stem: str, truth: Dict[str, dict]) -> dict | None:
    """Match a capture filename stem like '05_bufete-ca-edo' against normalized truth keys."""
    import re
    raw_part = stem.split("_", 1)[-1].lower()
    # Treat '-' as wildcard '.' when matching accented letters stripped to '-' in Drive filenames
    pattern = re.sub(r"-+", ".*", re.escape(raw_part).replace(r"\-", "-"))
    norm = _normalize_name(raw_part)
    for k, row in truth.items():
        if norm in k or k in norm:
            return row
        if re.search(pattern.replace("-", ".{0,2}"), k):
            return row
    return None


def cmd_scan(args: argparse.Namespace) -> int:
    tech = fetch_and_inspect(args.url, timeout=args.timeout)
    infra = run_infra_audit(args.url, timeout=min(args.timeout, 8)) if getattr(args, "with_infra", False) else None
    if tech.error and infra is None:
        print(f"Error fetching {args.url}: {tech.error}", file=sys.stderr)
        return 1

    rubric = evaluate_policy_text(tech.extracted_text) if not tech.error else None
    cross_check = (
        cross_check_policy_vs_infra(tech.extracted_text, infra=infra, tech=tech)
        if rubric is not None and infra is not None
        else None
    )

    if args.md_out:
        Path(args.md_out).write_text(
            format_markdown_report(args.url, rubric, tech, infra=infra, cross_check=cross_check),
            encoding="utf-8",
        )

    if args.json:
        payload = {
            "target": args.url,
            "tech": tech.to_dict(),
            "infra": infra.to_dict() if infra else None,
            "rubric": rubric.to_dict() if rubric else None,
            "cross_check": cross_check.to_dict() if cross_check else None,
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(format_terminal_report(args.url, rubric, tech, infra=infra, cross_check=cross_check))
    return 0


def cmd_file(args: argparse.Namespace) -> int:
    path = Path(args.path)
    text = path.read_text(encoding="utf-8", errors="replace")
    rubric = evaluate_policy_text(text)
    target_label = getattr(args, "url", None) or path.name

    infra = None
    cross_check = None
    if getattr(args, "domain", None):
        infra = run_infra_audit(
            args.domain,
            include_rdap=not getattr(args, "no_rdap", False),
            include_ct=not getattr(args, "no_ct", False),
        )
        cross_check = cross_check_policy_vs_infra(text, infra=infra)

    if args.md_out:
        Path(args.md_out).write_text(
            format_markdown_report(target_label, rubric, infra=infra, cross_check=cross_check),
            encoding="utf-8",
        )

    if args.json:
        payload = {
            "target": str(path),
            "url": target_label,
            "infra": infra.to_dict() if infra else None,
            "rubric": rubric.to_dict(),
            "cross_check": cross_check.to_dict() if cross_check else None,
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(format_terminal_report(target_label, rubric, infra=infra, cross_check=cross_check))
    return 0


def cmd_deep_audit(args: argparse.Namespace) -> int:
    """Nivel 1 (Passive DNS/TLS/RDAP/CT) + Nivel 3 (Rubric & Forensic Infra-vs-Policy Cross-Check)."""
    infra = run_infra_audit(
        args.target,
        timeout=args.timeout,
        include_rdap=not args.no_rdap,
        include_ct=not args.no_ct,
    )

    tech = None
    policy_text: str | None = None
    target_label = args.url or args.target

    if args.policy:
        policy_text = Path(args.policy).read_text(encoding="utf-8", errors="replace")
    elif not args.infra_only:
        live_url = args.url or (args.target if "://" in args.target else f"https://{infra.domain}/")
        tech = fetch_and_inspect(live_url, timeout=args.timeout)
        if not tech.error and tech.extracted_text:
            policy_text = tech.extracted_text

    rubric = evaluate_policy_text(policy_text) if policy_text else None
    cross_check = (
        cross_check_policy_vs_infra(policy_text, infra=infra, tech=tech)
        if policy_text
        else None
    )

    if args.md_out:
        Path(args.md_out).write_text(
            format_markdown_report(target_label, rubric=rubric, tech=tech, infra=infra, cross_check=cross_check),
            encoding="utf-8",
        )

    if args.json:
        payload = {
            "target": target_label,
            "infra": infra.to_dict(),
            "tech": tech.to_dict() if tech else None,
            "rubric": rubric.to_dict() if rubric else None,
            "cross_check": cross_check.to_dict() if cross_check else None,
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(format_terminal_report(target_label, rubric=rubric, tech=tech, infra=infra, cross_check=cross_check))
    return 0


def cmd_benchmark(args: argparse.Namespace) -> int:
    capturas_dir = Path(args.capturas_dir)
    truth: Dict[str, dict] = {}
    if args.truth:
        with open(args.truth, newline="", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                truth[_normalize_name(row["entidad"])] = row

    files = sorted(capturas_dir.glob("*.txt"))
    if not files:
        print(f"No .txt files found in {capturas_dir}", file=sys.stderr)
        return 1

    diffs = []
    print(f"{'Archivo':<30} {'Auto':>6} {'Manual':>8} {'Diff':>7}  {'Red Flags'}")
    print("-" * 76)
    for fp in files:
        text = fp.read_text(encoding="utf-8", errors="replace")
        rubric = evaluate_policy_text(text)
        row_match = _match_truth(fp.stem, truth)
        manual_idx = float(row_match["indice"]) if row_match else None
        if manual_idx is not None:
            diff = round(rubric.index_100 - manual_idx, 1)
            diffs.append(abs(diff))
            manual_str = f"{manual_idx:5.1f}"
            diff_str = f"{diff:+6.1f}"
        else:
            manual_str = "   N/A"
            diff_str = "    N/A"
        print(f"{fp.name:<30} {rubric.index_100:6.1f} {manual_str:>8} {diff_str:>7}  {len(rubric.red_flags)}")

    if diffs:
        mae = sum(diffs) / len(diffs)
        print("-" * 76)
        print(f"Compared {len(diffs)} entities | Mean Absolute Error (MAE): {mae:.1f} / 100")
    return 0


def cmd_dpia(args: argparse.Namespace) -> int:
    codes = [c.strip() for c in (args.triggers or "").split(",") if c.strip()]
    report = evaluate_dpia_triage(
        activity_name=args.activity,
        triggered_codes=codes,
        controller=args.controller or "",
        likelihood=args.likelihood,
        severity=args.severity,
        controls_strength=args.controls,
    )
    md = format_dpia_markdown(report)
    if args.md_out:
        Path(args.md_out).write_text(md, encoding="utf-8")
    if args.json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(md)
    return 0


def cmd_ropa(args: argparse.Namespace) -> int:
    inp = FirstLayerAndRopaInput(
        controller=args.controller,
        purpose=args.purpose,
        legal_basis=args.basis,
        recipients=args.recipients,
        rights_contact=args.rights,
        retention=args.retention,
        policy_url=args.url,
        dpo_contact=args.dpo or "",
    )
    out = build_first_layer_and_ropa(inp)
    if args.md_out:
        Path(args.md_out).write_text(out.ropa_markdown, encoding="utf-8")
    if args.csv_out:
        Path(args.csv_out).write_text(out.ropa_csv, encoding="utf-8")
    if args.json:
        print(json.dumps(out.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(out.first_layer_text)
        print("\n" + "=" * 78 + "\n")
        print(out.ropa_markdown)
    return 0


def cmd_ui(args: argparse.Namespace) -> int:
    serve_ui(host=args.host, port=args.port, open_browser=args.open)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="legal-scanner",
        description="Zero-dependency RGPD/LOPDGDD Privacy Policy, HTTP/Tracker & Passive Infrastructure Auditor",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan a live privacy policy or website URL")
    p_scan.add_argument("url", help="Target URL (e.g. https://example.com/politica-de-privacidad/)")
    p_scan.add_argument("--timeout", type=int, default=12, help="HTTP timeout in seconds")
    p_scan.add_argument("--with-infra", action="store_true", help="Include Nivel 1 passive DNS/TLS/RDAP/CT + Nivel 3 cross-check")
    p_scan.add_argument("--json", action="store_true", help="Output JSON")
    p_scan.add_argument("--md-out", help="Write Markdown diagnostic report to path")
    p_scan.set_defaults(func=cmd_scan)

    p_file = sub.add_parser("file", help="Evaluate a captured text file offline (optionally cross-checked with --domain)")
    p_file.add_argument("path", help="Path to captured .txt policy")
    p_file.add_argument("--url", help="Optional target URL or entity label for the report header")
    p_file.add_argument("--domain", help="Optional domain for Nivel 1 passive DNS/TLS audit & Nivel 3 vendor cross-check")
    p_file.add_argument("--no-rdap", action="store_true", help="Skip public RDAP lookup")
    p_file.add_argument("--no-ct", action="store_true", help="Skip crt.sh Certificate Transparency subdomain lookup")
    p_file.add_argument("--json", action="store_true", help="Output JSON")
    p_file.add_argument("--md-out", help="Write Markdown diagnostic report to path")
    p_file.set_defaults(func=cmd_file)

    p_deep = sub.add_parser(
        "deep-audit",
        help="Nivel 1 (DNS/TLS/RDAP/CT passive infra) + Nivel 3 (Rubric & Forensic Infra-vs-Policy Cross-Check)",
    )
    p_deep.add_argument("target", help="Target domain or URL (e.g. example.com)")
    p_deep.add_argument("--policy", help="Optional local .txt/.md privacy policy file (ideal when WAF challenge is active)")
    p_deep.add_argument("--url", help="Optional policy URL label for the report header")
    p_deep.add_argument("--infra-only", action="store_true", help="Run Nivel 1 passive infrastructure audit only")
    p_deep.add_argument("--timeout", type=int, default=8, help="Network timeout in seconds")
    p_deep.add_argument("--no-rdap", action="store_true", help="Skip public RDAP lookup")
    p_deep.add_argument("--no-ct", action="store_true", help="Skip crt.sh Certificate Transparency subdomain lookup")
    p_deep.add_argument("--json", action="store_true", help="Output JSON")
    p_deep.add_argument("--md-out", help="Write Markdown diagnostic report to path")
    p_deep.set_defaults(func=cmd_deep_audit)

    p_bench = sub.add_parser("benchmark", help="Benchmark a directory of captures against a ground-truth CSV")
    p_bench.add_argument("capturas_dir", help="Directory containing *.txt policy captures")
    p_bench.add_argument("--truth", help="Path to ground-truth CSV (columns: entidad, indice)")
    p_bench.set_defaults(func=cmd_benchmark)

    valid_codes = ", ".join(c.code for c in DPIA_CRITERIA)
    p_dpia = sub.add_parser("dpia", help="Run Art. 35 RGPD / AEPD Art. 35.4 DPIA (EIPD) triage")
    p_dpia.add_argument("activity", help="Name of the processing activity")
    p_dpia.add_argument("--controller", help="Data controller name")
    p_dpia.add_argument("--triggers", default="", help=f"Comma-separated criteria codes: {valid_codes}")
    p_dpia.add_argument("--likelihood", choices=["low", "medium", "high"], default="medium", help="Risk likelihood")
    p_dpia.add_argument("--severity", choices=["low", "medium", "high"], default="medium", help="Impact severity")
    p_dpia.add_argument("--controls", choices=["none", "partial", "strong"], default="partial", help="Safeguards strength")
    p_dpia.add_argument("--json", action="store_true", help="Output JSON")
    p_dpia.add_argument("--md-out", help="Write Markdown DPIA triage record to path")
    p_dpia.set_defaults(func=cmd_dpia)

    p_ropa = sub.add_parser("ropa", help="Generate Art. 13 First-Layer notice and Art. 30 ROPA entry")
    p_ropa.add_argument("--controller", required=True, help="Data controller name")
    p_ropa.add_argument("--purpose", required=True, help="Processing purpose")
    p_ropa.add_argument("--basis", default="Art. 6.1.a RGPD — Consentimiento del interesado", help="Legal basis")
    p_ropa.add_argument("--recipients", default="No se cederán datos a terceros, salvo obligación legal.", help="Recipients")
    p_ropa.add_argument("--rights", default="privacidad@example.com", help="Rights contact email/address")
    p_ropa.add_argument("--retention", default="Durante el tiempo necesario y plazos legales.", help="Retention period")
    p_ropa.add_argument("--url", default="https://example.com/politica-de-privacidad/", help="Privacy policy URL")
    p_ropa.add_argument("--dpo", help="Optional DPO contact")
    p_ropa.add_argument("--json", action="store_true", help="Output JSON")
    p_ropa.add_argument("--md-out", help="Write Markdown ROPA entry to path")
    p_ropa.add_argument("--csv-out", help="Write CSV ROPA row to path")
    p_ropa.set_defaults(func=cmd_ropa)

    p_ui = sub.add_parser("ui", help="Launch the interactive Web UI (Scanner + DPIA/LIA Triage + First-Layer/ROPA Builder)")
    p_ui.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    p_ui.add_argument("--port", type=int, default=8080, help="Port to listen on (default: 8080)")
    p_ui.add_argument("--open", action="store_true", help="Open the Web UI in your default browser")
    p_ui.set_defaults(func=cmd_ui)

    args = parser.parse_args(argv)
    return args.func(args)
