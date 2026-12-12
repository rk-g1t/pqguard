import argparse
import json
import sys
from pathlib import Path

from pqguard.cbom import build_cbom_report
from pqguard.scanner import scan_path


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pqguard",
        description="Post-Quantum Cryptography static AST scanner and CBOM generator.",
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
    return parser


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
        payload = json.dumps(report.bom_json, indent=2)

        if args.output:
            Path(args.output).write_text(payload, encoding="utf-8")
        else:
            print(payload)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
