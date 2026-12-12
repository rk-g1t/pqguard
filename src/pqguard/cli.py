import argparse
import json
import sys
from pathlib import Path

from pqguard.cbom import build_cbom_report
from pqguard.prober import parse_target, probe_tls
from pqguard.sarif import build_sarif_report
from pqguard.scanner import scan_path


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pqguard",
        description="Post-Quantum Cryptography static AST scanner, CBOM generator, and TLS prober.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser("scan", help="Scan a file or directory for quantum-vulnerable cryptography.")
    scan_parser.add_argument("path", help="Target file or directory path to scan.")
    scan_parser.add_argument(
        "--format",
        choices=["cbom"],
        default="cbom",
        help="Output format (default: cbom).",
    )
    scan_parser.add_argument(
        "-o",
        "--output",
        help="Write CBOM output to file instead of stdout.",
    )

    probe_parser = subparsers.add_parser("probe", help="Probe a live TLS endpoint for PQC hybrid key exchange support.")
    probe_parser.add_argument("target", help="Target host or host:port (default port: 443).")
    probe_parser.add_argument(
        "--format",
        choices=["sarif"],
        default="sarif",
        help="Output format (default: sarif).",
    )
    probe_parser.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="Connection timeout in seconds (default: 5.0).",
    )
    probe_parser.add_argument(
        "-o",
        "--output",
        help="Write SARIF output to file instead of stdout.",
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
        target = Path(args.path)
        if not target.exists():
            print(f"Error: path not found: {args.path}", file=sys.stderr)
            return 1

        findings = scan_path(target)
        report = build_cbom_report(target.as_posix(), findings)
        _write_output(json.dumps(report.bom_json, indent=2), args.output)
        return 0

    if args.command == "probe":
        try:
            host, port = parse_target(args.target)
            probe_result = probe_tls(host, port=port, timeout=args.timeout)
        except (ValueError, OSError) as exc:
            print(f"Error probing {args.target}: {exc}", file=sys.stderr)
            return 1

        sarif_report = build_sarif_report(f"{host}:{port}", [probe_result])
        _write_output(json.dumps(sarif_report.sarif_json, indent=2), args.output)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
