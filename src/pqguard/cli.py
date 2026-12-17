import argparse
import json
import sys
from pathlib import Path

from pqguard import __version__
from pqguard.cbom import build_cbom_report
from pqguard.dashboard import (
    build_dashboard_summary,
    serve_dashboard,
    write_html_report,
)
from pqguard.fleet import (
    aggregate_fleet,
    build_pr_bot_payload,
    format_fleet_report,
    post_pr_comment,
    render_pr_comment,
)
from pqguard.kms_audit import (
    audit_meets_fail_threshold,
    format_kms_audit_report,
    run_kms_audit,
)
from pqguard.migrator import build_migration, plan_to_dict
from pqguard.models import ExposureLevel
from pqguard.policy import (
    format_rule_explanation,
    generate_opa_rego_policy,
    meets_fail_threshold,
    probe_meets_fail_threshold,
)
from pqguard.prober import (
    parse_nmap_xml,
    parse_target,
    parse_targets_file,
    probe_mtc,
    probe_pcap,
    probe_ssh,
    probe_starttls,
    probe_targets,
    probe_tls,
)
from pqguard.sarif import build_sarif_report, build_scan_sarif_report, format_probe_results
from pqguard.scanner import scan_path


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pqguard",
        description="Post-Quantum Cryptography static AST scanner, CBOM generator, and TLS prober.",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser("scan", help="Scan a file or directory for quantum-vulnerable cryptography.")
    scan_parser.add_argument("path", help="Target file or directory path to scan.")
    scan_parser.add_argument(
        "--format",
        choices=["cbom", "rego", "sarif"],
        default="cbom",
        help="Output format (default: cbom).",
    )
    scan_parser.add_argument(
        "--cdx-version",
        choices=["1.6", "1.7"],
        default="1.6",
        help="CycloneDX CBOM schema version (default: 1.6).",
    )
    scan_parser.add_argument(
        "-o",
        "--output",
        help="Write CBOM output to file instead of stdout.",
    )
    scan_parser.add_argument(
        "--ignore-file",
        help="Path to a .pqcignore suppression file.",
    )
    scan_parser.add_argument(
        "--no-ignore",
        action="store_true",
        help="Disable automatic .pqcignore suppression.",
    )
    scan_parser.add_argument(
        "--baseline",
        help="Path to a baseline CycloneDX CBOM JSON file to suppress pre-existing findings.",
    )
    scan_parser.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low", "any"],
        help="Exit with code 2 if any finding meets or exceeds the given risk threshold.",
    )
    scan_parser.add_argument(
        "--exposure",
        choices=[level.value for level in ExposureLevel],
        default=ExposureLevel.PUBLIC.value,
        help="Deployment exposure for HNDL risk scoring (default: public).",
    )
    scan_parser.add_argument(
        "--data-lifetime-years",
        type=int,
        default=10,
        help="Required confidentiality lifetime in years for HNDL scoring (default: 10).",
    )

    probe_parser = subparsers.add_parser("probe", help="Probe live TLS, SSH, or STARTTLS endpoints for PQC support.")
    probe_parser.add_argument("targets", nargs="*", help="Target host or host:port (repeatable; default port: 443/22/587/143).")
    probe_parser.add_argument(
        "--targets-file",
        help="Path to a newline-delimited list of target endpoints to probe concurrently.",
    )
    probe_parser.add_argument(
        "--pcap",
        help="Inspect a passive .pcap or .pcapng capture file instead of probing a live endpoint.",
    )
    probe_parser.add_argument(
        "--nmap",
        help="Import open TLS/SSH/STARTTLS targets from an Nmap XML scan file.",
    )
    probe_parser.add_argument(
        "--protocol",
        choices=["tls", "ssh", "starttls"],
        default="tls",
        help="Transport protocol to probe (default: tls).",
    )
    probe_parser.add_argument(
        "--starttls-mode",
        choices=["smtp", "imap"],
        default="smtp",
        help="STARTTLS handshake mode when --protocol starttls is set (default: smtp).",
    )
    probe_parser.add_argument(
        "--format",
        choices=["sarif", "json", "csv", "html"],
        default="sarif",
        help="Output format (default: sarif).",
    )
    probe_parser.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low", "any"],
        help="Exit with code 2 if any probe result meets or exceeds the given severity threshold.",
    )
    probe_parser.add_argument(
        "--workers",
        type=int,
        default=16,
        help="Maximum concurrent probe workers for multi-target/Nmap scans (default: 16).",
    )
    probe_parser.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="Connection timeout in seconds (default: 5.0).",
    )
    probe_parser.add_argument(
        "--cert-sig-alg",
        choices=["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"],
        default="ML-DSA-44",
        help="Target PQC signature algorithm for TLS cert-chain bloat estimation (default: ML-DSA-44).",
    )
    probe_parser.add_argument(
        "--check-mtc",
        action="store_true",
        help="Send TLS trust_anchors (0xCA34) extension to probe Merkle Tree Certificate (PLANTS) readiness.",
    )
    probe_parser.add_argument(
        "--insecure",
        action="store_true",
        help="Disable TLS certificate verification when probing internal or self-signed endpoints.",
    )
    probe_parser.add_argument(
        "--ca-bundle",
        help="Optional CA bundle PEM file for verifying internal TLS endpoints.",
    )
    probe_parser.add_argument(
        "-o",
        "--output",
        help="Write probe output to file instead of stdout.",
    )

    migrate_parser = subparsers.add_parser(
        "migrate",
        help="Generate PQC migration diffs or apply safe remediations.",
    )
    migrate_parser.add_argument("path", help="Target file or directory path to migrate.")
    migrate_parser.add_argument(
        "--apply",
        action="store_true",
        help="Apply generated patches to target files in place.",
    )
    migrate_parser.add_argument(
        "--format",
        choices=["diff", "json"],
        default="diff",
        help="Output format (default: diff).",
    )
    migrate_parser.add_argument(
        "--mode",
        choices=["direct", "crypto-agile"],
        default="direct",
        help="Migration strategy: direct library swap or crypto-agile provider wrapper (default: direct).",
    )
    migrate_parser.add_argument(
        "--verify",
        action="store_true",
        help="Run post-apply syntax, re-scan, secret-redaction, and optional test checks with rollback on failure.",
    )
    migrate_parser.add_argument(
        "--test-cmd",
        default=None,
        help="Optional test command to run during --verify (e.g. 'pytest -q').",
    )
    migrate_parser.add_argument(
        "-o",
        "--output",
        help="Write migration output to file instead of stdout.",
    )

    dashboard_parser = subparsers.add_parser(
        "dashboard",
        help="Start a local web dashboard aggregating CBOM, TLS probe, and migration diffs.",
    )
    dashboard_parser.add_argument("path", help="Target file or directory path to analyze.")
    dashboard_parser.add_argument(
        "--host",
        action="append",
        dest="hosts",
        default=[],
        help="TLS endpoint host or host:port to probe (repeatable).",
    )
    dashboard_parser.add_argument(
        "--port",
        type=int,
        default=8501,
        help="Local HTTP port to serve the dashboard on (default: 8501).",
    )
    dashboard_parser.add_argument(
        "--bind",
        default="127.0.0.1",
        help="Local address to bind the dashboard server to (default: 127.0.0.1).",
    )
    dashboard_parser.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="TLS probe timeout in seconds (default: 5.0).",
    )
    dashboard_parser.add_argument(
        "--service",
        default="default",
        help="Service name tag for telemetry and ownership tracking (default: default).",
    )
    dashboard_parser.add_argument(
        "--owner",
        default="unassigned",
        help="Owner/team tag for telemetry and ownership tracking (default: unassigned).",
    )
    dashboard_parser.add_argument(
        "--history-file",
        default=None,
        help="Optional JSON file path to persist scan/probe history snapshots.",
    )

    report_parser = subparsers.add_parser(
        "report",
        help="Export a standalone self-contained HTML PQC readiness report.",
    )
    report_parser.add_argument("path", help="Target file or directory path to analyze.")
    report_parser.add_argument(
        "--host",
        action="append",
        dest="hosts",
        default=[],
        help="TLS endpoint host or host:port to probe (repeatable).",
    )
    report_parser.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="TLS probe timeout in seconds (default: 5.0).",
    )
    report_parser.add_argument(
        "--service",
        default="default",
        help="Service name tag for report ownership metadata (default: default).",
    )
    report_parser.add_argument(
        "--owner",
        default="unassigned",
        help="Owner/team tag for report ownership metadata (default: unassigned).",
    )
    report_parser.add_argument(
        "-o",
        "--output",
        default="pqguard-report.html",
        help="Output HTML file path (default: pqguard-report.html).",
    )

    explain_parser = subparsers.add_parser(
        "explain",
        help="Explain an algorithm or probe rule ID with PQC migration and byte-size guidance.",
    )
    explain_parser.add_argument("rule_id", help="Algorithm or rule ID (e.g. RSA, PQG-TLS-001).")

    fleet_parser = subparsers.add_parser(
        "fleet",
        help="Aggregate CBOMs, SARIF reports, and live/manifest telemetry across multiple repositories.",
    )
    fleet_parser.add_argument(
        "inputs",
        nargs="*",
        help="CBOM JSON, SARIF files, or directories of reports to aggregate.",
    )
    fleet_parser.add_argument(
        "--manifest",
        help="Path to a fleet.json manifest mapping repos, owners, reports, and endpoints.",
    )
    fleet_parser.add_argument(
        "--format",
        choices=["json", "markdown", "html"],
        default="json",
        help="Output format (default: json).",
    )
    fleet_parser.add_argument(
        "--fail-on-score",
        type=float,
        default=None,
        help="Exit with code 2 if fleet max HNDL risk score meets or exceeds this threshold.",
    )
    fleet_parser.add_argument(
        "-o",
        "--output",
        help="Write fleet report output to file instead of stdout.",
    )

    pr_parser = subparsers.add_parser(
        "pr-comment",
        help="Generate or post an automated PQC PR summary comment with baseline diffing.",
    )
    pr_parser.add_argument("path", help="Target repository path to scan.")
    pr_parser.add_argument(
        "--baseline",
        help="Optional baseline CycloneDX CBOM JSON file for PR delta calculation.",
    )
    pr_parser.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low", "any"],
        help="Exit with code 2 if findings meet or exceed this threshold.",
    )
    pr_parser.add_argument(
        "--format",
        choices=["markdown", "json"],
        default="markdown",
        help="Output format (default: markdown).",
    )
    pr_parser.add_argument(
        "--pr",
        help="GitHub PR number to post the comment to via gh CLI.",
    )
    pr_parser.add_argument(
        "--repo",
        help="Optional owner/repo slug passed to gh pr comment.",
    )
    pr_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print or write comment without invoking gh CLI.",
    )
    pr_parser.add_argument(
        "-o",
        "--output",
        help="Write PR comment output to file instead of stdout.",
    )

    audit_parser = subparsers.add_parser(
        "audit",
        help="Audit cloud KMS/HSM PQC capabilities, firmware roots, and IaC TLS policy drift.",
    )
    audit_parser.add_argument("path", help="Target repository or IaC directory to audit.")
    audit_parser.add_argument(
        "--inventory",
        help="Optional JSON inventory of AWS KMS, GCP KMS, Azure Key Vault, Vault, and PKCS#11 resources.",
    )
    audit_parser.add_argument(
        "--probe-report",
        help="Optional probe SARIF/JSON file to compare against declared IaC TLS policy.",
    )
    audit_parser.add_argument(
        "--host",
        action="append",
        dest="hosts",
        default=[],
        help="Live TLS host[:port] to compare against declared IaC TLS policy (repeatable).",
    )
    audit_parser.add_argument(
        "--format",
        choices=["json", "markdown"],
        default="json",
        help="Output format (default: json).",
    )
    audit_parser.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low", "any"],
        help="Exit with code 2 if any vulnerable KMS resource or IaC drift meets or exceeds this threshold.",
    )
    audit_parser.add_argument(
        "-o",
        "--output",
        help="Write audit output to file instead of stdout.",
    )
    return parser


def _write_output(payload: str, output_path: str | None) -> None:
    if output_path:
        Path(output_path).write_text(payload, encoding="utf-8")
    else:
        print(payload)


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        if args.format == "rego":
            _write_output(generate_opa_rego_policy(), args.output)
            return 0

        target = Path(args.path)
        if not target.exists():
            print(f"Error: path not found: {args.path}", file=sys.stderr)
            return 1

        try:
            findings = scan_path(
                target,
                ignore_file=args.ignore_file,
                use_ignore=not args.no_ignore,
                baseline_file=args.baseline,
                include_pqc=(args.format == "cbom"),
            )
            if args.format == "sarif":
                payload = build_scan_sarif_report(
                    target.as_posix(),
                    findings,
                    exposure=args.exposure,
                    data_lifetime_years=args.data_lifetime_years,
                )
            else:
                payload = build_cbom_report(
                    target.as_posix(),
                    findings,
                    exposure=args.exposure,
                    data_lifetime_years=args.data_lifetime_years,
                    schema_version=args.cdx_version,
                ).bom_json
        except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

        _write_output(json.dumps(payload, indent=2), args.output)
        if meets_fail_threshold(findings, args.fail_on):
            return 2
        return 0

    if args.command == "explain":
        explanation = format_rule_explanation(args.rule_id)
        if explanation is None:
            print(f"Error: unknown rule or algorithm: {args.rule_id}", file=sys.stderr)
            return 1
        print(explanation)
        return 0

    if args.command == "probe":
        if args.workers < 1:
            print("Error: --workers must be at least 1.", file=sys.stderr)
            return 1

        if args.pcap:
            try:
                probe_results = probe_pcap(args.pcap, cert_sig_alg=args.cert_sig_alg)
            except (FileNotFoundError, ValueError, OSError) as exc:
                print(f"Error reading capture {args.pcap}: {exc}", file=sys.stderr)
                return 1
            target_label = args.pcap
        else:
            default_port = 443
            if args.protocol == "ssh":
                default_port = 22
            elif args.protocol == "starttls":
                default_port = 143 if args.starttls_mode == "imap" else 587

            probe_list: list[tuple[str, int, str]] = []
            try:
                if args.nmap:
                    probe_list.extend(parse_nmap_xml(args.nmap))
                if args.targets_file:
                    probe_list.extend(
                        parse_targets_file(
                            args.targets_file,
                            default_port=default_port,
                            protocol=args.protocol,
                        )
                    )
                for raw_target in args.targets:
                    host, port = parse_target(raw_target, default_port=default_port)
                    probe_list.append((host, port, args.protocol))

                if not probe_list:
                    print("Error: target, --targets-file, --pcap, or --nmap is required.", file=sys.stderr)
                    return 1

                tls_fn = probe_mtc if args.check_mtc else probe_tls
                probe_kwargs: dict[str, object] = {
                    "timeout": args.timeout,
                    "cert_sig_alg": args.cert_sig_alg,
                    "starttls_mode": args.starttls_mode,
                    "max_workers": args.workers,
                    "tls_probe_fn": tls_fn,
                    "ssh_probe_fn": probe_ssh,
                    "starttls_probe_fn": probe_starttls,
                }
                if args.insecure:
                    probe_kwargs["insecure"] = True
                if args.ca_bundle is not None:
                    probe_kwargs["ca_bundle"] = args.ca_bundle
                probe_results = probe_targets(probe_list, **probe_kwargs)
            except (FileNotFoundError, ValueError, OSError) as exc:
                print(f"Error probing targets: {exc}", file=sys.stderr)
                return 1

            if args.nmap and not args.targets and not args.targets_file:
                target_label = args.nmap
            elif args.targets_file and not args.targets and not args.nmap:
                target_label = args.targets_file
            elif len(probe_list) == 1:
                target_label = f"{probe_list[0][0]}:{probe_list[0][1]}"
            else:
                target_label = f"{len(probe_list)} targets"

        _write_output(format_probe_results(target_label, probe_results, args.format), args.output)
        if probe_meets_fail_threshold(probe_results, args.fail_on):
            return 2
        return 0

    if args.command == "migrate":
        target = Path(args.path)
        if not target.exists():
            print(f"Error: path not found: {args.path}", file=sys.stderr)
            return 1

        findings = scan_path(target)
        plan, diff_text = build_migration(
            findings,
            apply=args.apply,
            mode=args.mode,
            verify=args.verify,
            test_cmd=args.test_cmd,
        )
        if args.format == "json":
            _write_output(
                json.dumps(plan_to_dict(plan, applied=args.apply), indent=2),
                args.output,
            )
            if plan.verification is not None and not plan.verification.passed:
                return 2
            return 0

        _write_output(diff_text, args.output)
        for patch in plan.patches:
            for warning in patch.warnings:
                print(
                    f"[warning] [{patch.classification.value}] {patch.file_path}:{patch.line_number} "
                    f"({patch.original_primitive} -> {patch.target_pqc_algorithm}): {warning}",
                    file=sys.stderr,
                )
        for wire_warning in plan.wire_warnings:
            print(f"[wire-budget] {wire_warning}", file=sys.stderr)
        if plan.verification is not None and not plan.verification.passed:
            for err in plan.verification.errors:
                print(f"[verify-error] {err}", file=sys.stderr)
            return 2
        return 0

    if args.command in ("dashboard", "report"):
        target = Path(args.path)
        if not target.exists():
            print(f"Error: path not found: {args.path}", file=sys.stderr)
            return 1

        if args.command == "dashboard" and not (0 <= args.port <= 65535):
            print(f"Error: invalid port: {args.port}", file=sys.stderr)
            return 1

        try:
            summary = build_dashboard_summary(
                target,
                hosts=args.hosts,
                timeout=args.timeout,
                service=args.service,
                owner=args.owner,
            )
        except (ValueError, OSError) as exc:
            print(f"Error building dashboard summary: {exc}", file=sys.stderr)
            return 1

        if args.command == "report":
            dest = write_html_report(summary, args.output)
            print(f"Wrote PQGuard report to {dest}")
            return 0

        serve_dashboard(
            summary,
            host=args.bind,
            port=args.port,
            refresh_callback=lambda: build_dashboard_summary(
                target,
                hosts=args.hosts,
                timeout=args.timeout,
                service=args.service,
                owner=args.owner,
            ),
            history_file=args.history_file,
        )
        return 0

    if args.command == "fleet":
        if not args.inputs and not args.manifest:
            print("Error: inputs or --manifest is required.", file=sys.stderr)
            return 1
        try:
            report = aggregate_fleet(args.inputs, manifest_path=args.manifest)
        except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
            print(f"Error aggregating fleet: {exc}", file=sys.stderr)
            return 1
        _write_output(format_fleet_report(report, args.format), args.output)
        if args.fail_on_score is not None and report.max_risk_score >= args.fail_on_score:
            return 2
        return 0

    if args.command == "pr-comment":
        target = Path(args.path)
        if not target.exists():
            print(f"Error: path not found: {args.path}", file=sys.stderr)
            return 1
        try:
            findings = scan_path(target)
            payload = build_pr_bot_payload(
                target.as_posix(),
                findings,
                baseline_file=args.baseline,
                fail_on=args.fail_on,
            )
        except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
            print(f"Error generating PR comment: {exc}", file=sys.stderr)
            return 1

        rendered = (
            json.dumps(payload, indent=2)
            if args.format == "json"
            else render_pr_comment(payload)
        )
        _write_output(rendered, args.output)
        if args.pr and not args.dry_run:
            post_rc = post_pr_comment(args.pr, render_pr_comment(payload), repo=args.repo)
            if post_rc != 0:
                return post_rc
        if not payload["gate_passed"]:
            return 2
        return 0

    if args.command == "audit":
        target = Path(args.path)
        if not target.exists():
            print(f"Error: path not found: {args.path}", file=sys.stderr)
            return 1
        try:
            report = run_kms_audit(
                target,
                inventory_path=args.inventory,
                probe_report_path=args.probe_report,
                hosts=args.hosts or None,
            )
        except (FileNotFoundError, ValueError, json.JSONDecodeError, OSError) as exc:
            print(f"Error running KMS/IaC audit: {exc}", file=sys.stderr)
            return 1
        _write_output(format_kms_audit_report(report, args.format), args.output)
        if audit_meets_fail_threshold(report, args.fail_on):
            return 2
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
