from datetime import datetime, timezone
from functools import partial
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, urlparse

from pqguard import __version__
from pqguard.cbom import build_cbom_report
from pqguard.migrator import plan_migrations, plan_to_dict
from pqguard.models import DashboardSummary, QuantumRisk, TLSProbeResult
from pqguard.prober import parse_target, probe_targets, probe_tls
from pqguard.sarif import build_sarif_report
from pqguard.scanner import scan_path


def build_dashboard_summary(
    target_path: str | Path,
    hosts: list[str] | None = None,
    *,
    timeout: float = 5.0,
    service: str = "default",
    owner: str = "unassigned",
) -> DashboardSummary:
    target = Path(target_path)
    findings = scan_path(target)
    cbom_report = build_cbom_report(target.as_posix(), findings)
    migration_plan = plan_migrations(findings, apply=False)

    parsed_hosts = [parse_target(raw_host) for raw_host in (hosts or [])]
    probed_hosts = [f"{host}:{port}" for host, port in parsed_hosts]
    probe_results = probe_targets(
        [(host, port, "tls") for host, port in parsed_hosts],
        timeout=timeout,
        tls_probe_fn=probe_tls,
    )

    sarif_target = ", ".join(probed_hosts) if probed_hosts else "none"
    sarif_report = build_sarif_report(sarif_target, probe_results)

    high_risk_count = sum(
        1
        for finding in findings
        if finding.quantum_risk in (QuantumRisk.CRITICAL, QuantumRisk.HIGH)
    )
    tls_hybrid_count = sum(1 for result in probe_results if result.pqc_hybrid_supported)

    return DashboardSummary(
        target_path=target.as_posix(),
        probed_hosts=probed_hosts,
        quantum_risk_score=cbom_report.quantum_risk_score,
        total_findings=len(findings),
        high_risk_count=high_risk_count,
        tls_hybrid_count=tls_hybrid_count,
        patchable_count=len(migration_plan.patches),
        cbom_report=cbom_report,
        sarif_report=sarif_report,
        migration_plan=migration_plan,
        service=service,
        owner=owner,
    )


def summary_to_dict(summary: DashboardSummary) -> dict[str, Any]:
    findings = summary.cbom_report.findings if summary.cbom_report else []
    tls_results = summary.sarif_report.results if summary.sarif_report else []
    migration = (
        plan_to_dict(summary.migration_plan, applied=False)
        if summary.migration_plan
        else {
            "findings_analyzed": 0,
            "applied": False,
            "patch_count": 0,
            "skipped_count": 0,
            "patches": [],
            "skipped_findings": [],
        }
    )

    return {
        "version": __version__,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target_path": summary.target_path,
        "service": summary.service,
        "owner": summary.owner,
        "probed_hosts": list(summary.probed_hosts),
        "quantum_risk_score": summary.quantum_risk_score,
        "total_findings": summary.total_findings,
        "high_risk_count": summary.high_risk_count,
        "tls_hybrid_count": summary.tls_hybrid_count,
        "patchable_count": summary.patchable_count,
        "findings": [
            {
                "file_path": f.file_path,
                "line_number": f.line_number,
                "language": f.language.value,
                "algorithm": f.algorithm,
                "primitive_type": f.primitive_type.value,
                "quantum_risk": f.quantum_risk.value,
                "symbol": f.symbol,
                "recommendation": f.recommendation,
            }
            for f in findings
        ],
        "tls_results": [
            {
                "host": r.host,
                "port": r.port,
                "protocol": r.protocol,
                "status": r.status.value if r.status else "classical_fallback",
                "tls_version": r.tls_version,
                "negotiated_group": r.negotiated_group,
                "cipher_suite": r.cipher_suite,
                "pqc_hybrid_supported": r.pqc_hybrid_supported,
                "classical_fallback_detected": r.classical_fallback_detected,
                "severity": r.severity.value,
                "client_hello_bytes": r.client_hello_bytes,
                "mtu_exceeded": r.mtu_exceeded,
                "hello_retry_requested": r.hello_retry_requested,
            }
            for r in tls_results
        ],
        "cbom": summary.cbom_report.bom_json if summary.cbom_report else {},
        "sarif": summary.sarif_report.sarif_json if summary.sarif_report else {},
        "migration": migration,
    }


def render_dashboard_html(summary: DashboardSummary, *, live_mode: bool = False) -> str:
    payload = summary_to_dict(summary)
    payload["live_mode"] = live_mode
    # Prevent embedded source snippets containing "</script>" from closing the JSON tag early.
    safe_json = json.dumps(payload).replace("</", "<\\/")
    return _HTML_TEMPLATE.replace("__PQGUARD_DATA__", safe_json)


def write_html_report(summary: DashboardSummary, output_path: str | Path) -> Path:
    dest = Path(output_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(render_dashboard_html(summary, live_mode=False), encoding="utf-8")
    return dest


def _snapshot_from_summary(summary: DashboardSummary, seq_id: int) -> dict[str, Any]:
    return {
        "id": seq_id,
        "recorded_at": datetime.now(timezone.utc).isoformat(),
        "service": summary.service,
        "owner": summary.owner,
        "target_path": summary.target_path,
        "quantum_risk_score": summary.quantum_risk_score,
        "total_findings": summary.total_findings,
        "high_risk_count": summary.high_risk_count,
        "tls_hybrid_count": summary.tls_hybrid_count,
        "patchable_count": summary.patchable_count,
        "probed_hosts": list(summary.probed_hosts),
    }


def _load_history_file(history_path: Path | None) -> list[dict[str, Any]]:
    if history_path is None or not history_path.is_file():
        return []
    raw = json.loads(history_path.read_text(encoding="utf-8"))
    return raw if isinstance(raw, list) else []


def _save_history_file(history_path: Path | None, history: list[dict[str, Any]]) -> None:
    if history_path is None:
        return
    history_path.parent.mkdir(parents=True, exist_ok=True)
    history_path.write_text(json.dumps(history, indent=2), encoding="utf-8")


def compute_burndown(
    history: list[dict[str, Any]], *, service: str | None = None
) -> dict[str, Any]:
    filtered = [
        item for item in history if not service or item.get("service") == service
    ]
    if not filtered:
        return {
            "service": service,
            "snapshot_count": 0,
            "initial_findings": 0,
            "current_findings": 0,
            "findings_delta": 0,
            "initial_risk_score": 0.0,
            "current_risk_score": 0.0,
            "risk_delta": 0.0,
            "percent_reduced": 0.0,
            "series": [],
        }

    first = filtered[0]
    last = filtered[-1]
    initial_findings = int(first.get("total_findings", 0))
    current_findings = int(last.get("total_findings", 0))
    findings_delta = current_findings - initial_findings
    initial_risk = float(first.get("quantum_risk_score", 0.0))
    current_risk = float(last.get("quantum_risk_score", 0.0))
    percent_reduced = (
        round(((initial_findings - current_findings) / initial_findings) * 100.0, 2)
        if initial_findings > 0
        else 0.0
    )

    return {
        "service": service,
        "snapshot_count": len(filtered),
        "initial_findings": initial_findings,
        "current_findings": current_findings,
        "findings_delta": findings_delta,
        "initial_risk_score": initial_risk,
        "current_risk_score": current_risk,
        "risk_delta": round(current_risk - initial_risk, 2),
        "percent_reduced": percent_reduced,
        "series": [
            {
                "id": item.get("id"),
                "recorded_at": item.get("recorded_at"),
                "service": item.get("service"),
                "owner": item.get("owner"),
                "total_findings": item.get("total_findings"),
                "quantum_risk_score": item.get("quantum_risk_score"),
                "tls_hybrid_count": item.get("tls_hybrid_count"),
            }
            for item in filtered
        ],
    }


def _summarize_owners(
    history: list[dict[str, Any]], summary: DashboardSummary
) -> list[dict[str, Any]]:
    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    for snap in history:
        key = (str(snap.get("service", "default")), str(snap.get("owner", "unassigned")))
        grouped[key] = {
            "service": key[0],
            "owner": key[1],
            "total_findings": snap.get("total_findings", 0),
            "quantum_risk_score": snap.get("quantum_risk_score", 0.0),
            "tls_hybrid_count": snap.get("tls_hybrid_count", 0),
            "last_seen": snap.get("recorded_at"),
        }
    current_key = (summary.service, summary.owner)
    if current_key not in grouped:
        grouped[current_key] = {
            "service": summary.service,
            "owner": summary.owner,
            "total_findings": summary.total_findings,
            "quantum_risk_score": summary.quantum_risk_score,
            "tls_hybrid_count": summary.tls_hybrid_count,
            "last_seen": datetime.now(timezone.utc).isoformat(),
        }
    return list(grouped.values())


class _DashboardHandler(BaseHTTPRequestHandler):
    def __init__(
        self,
        *args: Any,
        state: dict[str, Any],
        refresh_callback: Callable[[], DashboardSummary] | None = None,
        quiet: bool = False,
        **kwargs: Any,
    ) -> None:
        self._state = state
        self._refresh_callback = refresh_callback
        self._quiet = quiet
        super().__init__(*args, **kwargs)

    def log_message(self, format: str, *args: Any) -> None:
        if not self._quiet:
            super().log_message(format, *args)

    def _send_bytes(self, status: HTTPStatus, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: HTTPStatus, payload: dict[str, Any]) -> None:
        self._send_bytes(
            status,
            "application/json; charset=utf-8",
            json.dumps(payload, indent=2).encode("utf-8"),
        )

    def _read_json_body(self) -> dict[str, Any] | None:
        raw_len = self.headers.get("Content-Length", "0")
        length = int(raw_len) if raw_len.isdigit() else 0
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None
        return parsed if isinstance(parsed, dict) else None

    def _record_current_snapshot(self) -> dict[str, Any]:
        history: list[dict[str, Any]] = self._state["history"]
        snap = _snapshot_from_summary(self._state["summary"], len(history) + 1)
        history.append(snap)
        _save_history_file(self._state.get("history_path"), history)
        return snap

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)
        if parsed.path == "/":
            html_bytes = render_dashboard_html(
                self._state["summary"], live_mode=True
            ).encode("utf-8")
            self._send_bytes(HTTPStatus.OK, "text/html; charset=utf-8", html_bytes)
            return

        if parsed.path == "/api/summary":
            if query.get("refresh") == ["1"] and self._refresh_callback is not None:
                self._state["summary"] = self._refresh_callback()
                self._record_current_snapshot()
            self._send_json(HTTPStatus.OK, summary_to_dict(self._state["summary"]))
            return

        if parsed.path == "/api/history":
            svc_filter = query.get("service", [None])[0]
            owner_filter = query.get("owner", [None])[0]
            snapshots = [
                snap
                for snap in self._state["history"]
                if (not svc_filter or snap.get("service") == svc_filter)
                and (not owner_filter or snap.get("owner") == owner_filter)
            ]
            self._send_json(
                HTTPStatus.OK, {"count": len(snapshots), "snapshots": snapshots}
            )
            return

        if parsed.path == "/api/burndown":
            svc_filter = query.get("service", [None])[0]
            self._send_json(
                HTTPStatus.OK, compute_burndown(self._state["history"], service=svc_filter)
            )
            return

        if parsed.path == "/api/owners":
            owners = _summarize_owners(self._state["history"], self._state["summary"])
            self._send_json(HTTPStatus.OK, {"owners": owners})
            return

        if parsed.path == "/health":
            self._send_bytes(
                HTTPStatus.OK,
                "application/json; charset=utf-8",
                b'{"status":"ok"}',
            )
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        body = self._read_json_body()
        if body is None:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON body"})
            return

        if parsed.path == "/api/owners":
            summary: DashboardSummary = self._state["summary"]
            if "service" in body and str(body["service"]).strip():
                summary.service = str(body["service"]).strip()
            if "owner" in body and str(body["owner"]).strip():
                summary.owner = str(body["owner"]).strip()
            self._send_json(
                HTTPStatus.OK, {"service": summary.service, "owner": summary.owner}
            )
            return

        if parsed.path == "/api/scans":
            if self._refresh_callback is not None:
                self._state["summary"] = self._refresh_callback()
            summary = self._state["summary"]
            if "service" in body and str(body["service"]).strip():
                summary.service = str(body["service"]).strip()
            if "owner" in body and str(body["owner"]).strip():
                summary.owner = str(body["owner"]).strip()
            snap = self._record_current_snapshot()
            self._send_json(HTTPStatus.CREATED, snap)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})


def create_dashboard_server(
    summary: DashboardSummary,
    *,
    host: str = "127.0.0.1",
    port: int = 8501,
    refresh_callback: Callable[[], DashboardSummary] | None = None,
    history_file: str | Path | None = None,
    quiet: bool = False,
) -> ThreadingHTTPServer:
    history_path = Path(history_file) if history_file is not None else None
    history = _load_history_file(history_path)
    if not history:
        history.append(_snapshot_from_summary(summary, 1))
        _save_history_file(history_path, history)
    state: dict[str, Any] = {
        "summary": summary,
        "history": history,
        "history_path": history_path,
    }
    handler = partial(
        _DashboardHandler,
        state=state,
        refresh_callback=refresh_callback,
        quiet=quiet,
    )
    return ThreadingHTTPServer((host, port), handler)


def serve_dashboard(
    summary: DashboardSummary,
    *,
    host: str = "127.0.0.1",
    port: int = 8501,
    refresh_callback: Callable[[], DashboardSummary] | None = None,
    history_file: str | Path | None = None,
) -> None:
    server = create_dashboard_server(
        summary,
        host=host,
        port=port,
        refresh_callback=refresh_callback,
        history_file=history_file,
    )
    bound_host, bound_port = server.server_address[:2]
    print(f"PQGuard dashboard running at http://{bound_host}:{bound_port} (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>PQGuard — Post-Quantum Readiness Dashboard</title>
  <style>
    :root {
      --bg: #0b0f19;
      --surface: #111827;
      --surface-alt: #162033;
      --border: #243047;
      --text: #e5e7eb;
      --muted: #9ca3af;
      --accent: #38bdf8;
      --critical: #ef4444;
      --high: #f59e0b;
      --medium: #eab308;
      --pass: #10b981;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: var(--bg);
      color: var(--text);
      font-family: var(--sans);
      line-height: 1.5;
    }
    .container {
      max-width: 1280px;
      margin: 0 auto;
      padding: 24px;
    }
    header {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 16px;
      padding-bottom: 20px;
      border-bottom: 1px solid var(--border);
      margin-bottom: 24px;
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 12px;
    }
    .logo {
      width: 38px;
      height: 38px;
      border-radius: 8px;
      background: linear-gradient(135deg, #0ea5e9, #6366f1);
      display: grid;
      place-items: center;
      font-weight: 700;
      font-family: var(--mono);
      color: #fff;
    }
    h1 {
      margin: 0;
      font-size: 1.25rem;
      font-weight: 600;
    }
    .subtitle {
      font-size: 0.85rem;
      color: var(--muted);
      font-family: var(--mono);
    }
    .actions {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      align-items: center;
    }
    button, .pill {
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text);
      padding: 7px 12px;
      border-radius: 6px;
      font-size: 0.82rem;
      cursor: pointer;
      transition: border-color 0.15s, background 0.15s;
    }
    button:hover {
      border-color: var(--accent);
      background: var(--surface-alt);
    }
    button.primary {
      background: #0284c7;
      border-color: #0ea5e9;
      color: #fff;
      font-weight: 500;
    }
    button.primary:hover {
      background: #0369a1;
    }
    .pill {
      cursor: default;
      font-family: var(--mono);
      color: var(--accent);
    }
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 16px;
      margin-bottom: 24px;
    }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 16px 18px;
    }
    .kpi-label {
      font-size: 0.78rem;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--muted);
      margin-bottom: 6px;
    }
    .kpi-value {
      font-size: 1.85rem;
      font-weight: 700;
      font-family: var(--mono);
    }
    .kpi-sub {
      font-size: 0.82rem;
      color: var(--muted);
      margin-top: 6px;
    }
    .meter {
      height: 6px;
      border-radius: 999px;
      background: #1f2937;
      overflow: hidden;
      margin-top: 10px;
    }
    .meter-fill {
      height: 100%;
      border-radius: 999px;
      transition: width 0.25s ease;
    }
    .tabs {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      border-bottom: 1px solid var(--border);
      margin-bottom: 20px;
      padding-bottom: 10px;
    }
    .tab-btn.active {
      background: var(--surface-alt);
      border-color: var(--accent);
      color: var(--accent);
      font-weight: 600;
    }
    .panel { display: none; }
    .panel.active { display: block; }
    .split-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(340px, 1fr));
      gap: 16px;
    }
    .section-title {
      font-size: 0.95rem;
      font-weight: 600;
      margin: 0 0 14px 0;
    }
    .bar-row {
      display: grid;
      grid-template-columns: 90px 1fr 48px;
      align-items: center;
      gap: 10px;
      margin-bottom: 10px;
      font-size: 0.85rem;
    }
    .bar-track {
      height: 10px;
      background: #1f2937;
      border-radius: 999px;
      overflow: hidden;
    }
    .bar-fill {
      height: 100%;
      background: linear-gradient(90deg, #38bdf8, #818cf8);
    }
    .toolbar {
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      margin-bottom: 14px;
    }
    input, select {
      background: var(--surface);
      border: 1px solid var(--border);
      color: var(--text);
      padding: 7px 10px;
      border-radius: 6px;
      font-size: 0.85rem;
    }
    input { min-width: 240px; flex: 1; }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.85rem;
    }
    th, td {
      text-align: left;
      padding: 10px 12px;
      border-bottom: 1px solid var(--border);
      vertical-align: top;
    }
    th {
      color: var(--muted);
      font-weight: 600;
      font-size: 0.78rem;
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }
    tr:hover td { background: rgba(56, 189, 248, 0.04); }
    code, pre { font-family: var(--mono); }
    .badge {
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 0.74rem;
      font-weight: 600;
      font-family: var(--mono);
      text-transform: uppercase;
    }
    .badge-critical { background: rgba(239, 68, 68, 0.16); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.35); }
    .badge-high { background: rgba(245, 158, 11, 0.16); color: #fcd34d; border: 1px solid rgba(245, 158, 11, 0.35); }
    .badge-medium { background: rgba(234, 179, 8, 0.16); color: #fde047; border: 1px solid rgba(234, 179, 8, 0.35); }
    .badge-pass, .badge-none { background: rgba(16, 185, 129, 0.16); color: #6ee7b7; border: 1px solid rgba(16, 185, 129, 0.35); }
    .badge-info { background: rgba(56, 189, 248, 0.16); color: #7dd3fc; border: 1px solid rgba(56, 189, 248, 0.35); }
    .diff-card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      margin-bottom: 14px;
      overflow: hidden;
    }
    .diff-head {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 10px;
      padding: 12px 16px;
      background: var(--surface-alt);
      border-bottom: 1px solid var(--border);
      font-size: 0.85rem;
    }
    .diff-body {
      margin: 0;
      padding: 12px 16px;
      overflow-x: auto;
      font-size: 0.8rem;
      line-height: 1.45;
      background: #090d16;
    }
    .diff-line-add { color: #6ee7b7; display: block; }
    .diff-line-del { color: #fca5a5; display: block; }
    .diff-line-hunk { color: #7dd3fc; display: block; }
    .diff-line-ctx { color: var(--muted); display: block; }
    .warning-list {
      margin: 0;
      padding: 10px 16px 12px 32px;
      font-size: 0.8rem;
      color: #fcd34d;
      background: rgba(245, 158, 11, 0.06);
      border-top: 1px solid var(--border);
    }
    .empty-state {
      padding: 28px;
      text-align: center;
      color: var(--muted);
      border: 1px dashed var(--border);
      border-radius: 10px;
    }
    pre.json-view {
      background: #090d16;
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 14px;
      overflow: auto;
      max-height: 540px;
      font-size: 0.8rem;
    }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div class="brand">
        <div class="logo">PQ</div>
        <div>
          <h1>PQGuard Readiness Dashboard</h1>
          <div class="subtitle" id="header-meta"></div>
        </div>
      </div>
      <div class="actions">
        <span class="pill" id="mode-pill"></span>
        <button class="primary" id="refresh-btn" style="display:none">Refresh Scan</button>
        <button id="download-cbom-btn">Download CBOM JSON</button>
        <button id="download-sarif-btn">Download SARIF JSON</button>
      </div>
    </header>

    <section class="kpi-grid" id="kpi-grid"></section>

    <nav class="tabs" role="tablist">
      <button class="tab-btn active" data-tab="overview">Overview</button>
      <button class="tab-btn" data-tab="cbom">CBOM Findings</button>
      <button class="tab-btn" data-tab="tls">TLS 1.3 Probes</button>
      <button class="tab-btn" data-tab="diffs">Remediation Diffs</button>
      <button class="tab-btn" data-tab="raw">Raw Artifacts</button>
    </nav>

    <section class="panel active" id="panel-overview"></section>
    <section class="panel" id="panel-cbom"></section>
    <section class="panel" id="panel-tls"></section>
    <section class="panel" id="panel-diffs"></section>
    <section class="panel" id="panel-raw"></section>
  </div>

  <script id="pqguard-data" type="application/json">__PQGUARD_DATA__</script>
  <script>
    let data = JSON.parse(document.getElementById("pqguard-data").textContent);

    function esc(value) {
      return String(value ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
    }

    function riskBadge(level) {
      const norm = String(level || "info").toLowerCase();
      return `<span class="badge badge-${esc(norm)}">${esc(norm)}</span>`;
    }

    function classificationBadge(classification) {
      const val = String(classification || "SIGNATURE_MIGRATION");
      let cls = "info";
      if (val === "KEY_REWRAP_ELIGIBLE") cls = "pass";
      else if (val === "FULL_REENCRYPT_REQUIRED") cls = "critical";
      return `<span class="badge badge-${cls}">${esc(val)}</span>`;
    }

    function downloadJson(filename, obj) {
      const blob = new Blob([JSON.stringify(obj, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      a.click();
      URL.revokeObjectURL(url);
    }

    function scoreColor(score) {
      if (score >= 70) return "var(--critical)";
      if (score >= 40) return "var(--high)";
      if (score > 0) return "var(--medium)";
      return "var(--pass)";
    }

    function renderHeader() {
      document.getElementById("header-meta").textContent =
        `${data.target_path} | v${data.version} | ${data.generated_at}`;
      document.getElementById("mode-pill").textContent =
        data.live_mode ? "LIVE SERVER" : "STANDALONE REPORT";
      document.getElementById("refresh-btn").style.display =
        data.live_mode ? "inline-block" : "none";
    }

    function renderKpis() {
      const score = Number(data.quantum_risk_score || 0);
      const probedCount = (data.probed_hosts || []).length;
      const hybridCount = Number(data.tls_hybrid_count || 0);
      const tlsLabel = probedCount ? `${hybridCount}/${probedCount}` : "0 probed";
      const patchTotal = Number(data.total_findings || 0);
      const patchable = Number(data.patchable_count || 0);

      document.getElementById("kpi-grid").innerHTML = `
        <div class="card">
          <div class="kpi-label">Quantum Risk Score</div>
          <div class="kpi-value" style="color:${scoreColor(score)}">${esc(score)}<span style="font-size:0.95rem;color:var(--muted)"> / 100</span></div>
          <div class="meter"><div class="meter-fill" style="width:${Math.min(100, score)}%;background:${scoreColor(score)}"></div></div>
        </div>
        <div class="card">
          <div class="kpi-label">AST Crypto Findings</div>
          <div class="kpi-value">${esc(data.total_findings)}</div>
          <div class="kpi-sub">${esc(data.high_risk_count)} critical/high severity</div>
        </div>
        <div class="card">
          <div class="kpi-label">TLS 1.3 PQC Hybrid</div>
          <div class="kpi-value" style="color:${probedCount && hybridCount === probedCount ? "var(--pass)" : "var(--accent)"}">${esc(tlsLabel)}</div>
          <div class="kpi-sub">${probedCount ? esc(data.probed_hosts.join(", ")) : "Pass --host to probe endpoints"}</div>
        </div>
        <div class="card">
          <div class="kpi-label">Auto-Patchable Diffs</div>
          <div class="kpi-value" style="color:var(--pass)">${esc(patchable)}<span style="font-size:0.95rem;color:var(--muted)"> / ${esc(patchTotal)}</span></div>
          <div class="kpi-sub">${esc((data.migration.skipped_count || 0))} skipped findings</div>
        </div>
      `;
    }

    function renderBars(counts, total) {
      const entries = Object.entries(counts).sort((a, b) => b[1] - a[1]);
      if (!entries.length) {
        return `<div class="kpi-sub">No findings detected.</div>`;
      }
      return entries.map(([label, count]) => {
        const pct = total ? Math.round((count / total) * 100) : 0;
        return `
          <div class="bar-row">
            <code>${esc(label)}</code>
            <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
            <span style="text-align:right;font-family:var(--mono)">${esc(count)}</span>
          </div>
        `;
      }).join("");
    }

    function renderOverview() {
      const findings = data.findings || [];
      const byAlgo = {};
      const byLang = {};
      findings.forEach((f) => {
        byAlgo[f.algorithm] = (byAlgo[f.algorithm] || 0) + 1;
        byLang[f.language] = (byLang[f.language] || 0) + 1;
      });
      const patches = (data.migration && data.migration.patches) || [];
      const targetMap = {};
      patches.forEach((p) => {
        const key = `${p.original_primitive} -> ${p.target_pqc_algorithm}`;
        targetMap[key] = (targetMap[key] || 0) + 1;
      });

      document.getElementById("panel-overview").innerHTML = `
        <div class="split-grid">
          <div class="card">
            <h2 class="section-title">Algorithm Inventory</h2>
            ${renderBars(byAlgo, findings.length)}
          </div>
          <div class="card">
            <h2 class="section-title">Language Breakdown</h2>
            ${renderBars(byLang, findings.length)}
            <h2 class="section-title" style="margin-top:20px">Planned PQC Migrations</h2>
            ${Object.entries(targetMap).map(([pair, count]) => `
              <div style="display:flex;justify-content:space-between;padding:6px 0;border-bottom:1px solid var(--border);font-size:0.84rem">
                <code>${esc(pair)}</code>
                <span class="badge badge-pass">${esc(count)} patches</span>
              </div>
            `).join("") || `<div class="kpi-sub">No patches generated.</div>`}
          </div>
        </div>
      `;
    }

    function renderCbom() {
      const findings = data.findings || [];
      const langs = [...new Set(findings.map((f) => f.language))].sort();
      const risks = [...new Set(findings.map((f) => f.quantum_risk))].sort();
      const panel = document.getElementById("panel-cbom");
      panel.innerHTML = `
        <div class="card">
          <div class="toolbar">
            <input id="cbom-search" type="search" placeholder="Search file, algorithm, symbol, or NIST guidance...">
            <select id="cbom-lang">
              <option value="">All languages</option>
              ${langs.map((l) => `<option value="${esc(l)}">${esc(l)}</option>`).join("")}
            </select>
            <select id="cbom-risk">
              <option value="">All risks</option>
              ${risks.map((r) => `<option value="${esc(r)}">${esc(r)}</option>`).join("")}
            </select>
          </div>
          <div style="overflow-x:auto">
            <table>
              <thead>
                <tr>
                  <th>Location</th>
                  <th>Lang</th>
                  <th>Algorithm</th>
                  <th>Risk</th>
                  <th>Symbol</th>
                  <th>NIST Recommendation</th>
                </tr>
              </thead>
              <tbody id="cbom-rows"></tbody>
            </table>
          </div>
        </div>
      `;

      const updateRows = () => {
        const q = document.getElementById("cbom-search").value.trim().toLowerCase();
        const lang = document.getElementById("cbom-lang").value;
        const risk = document.getElementById("cbom-risk").value;
        const filtered = findings.filter((f) => {
          if (lang && f.language !== lang) return false;
          if (risk && f.quantum_risk !== risk) return false;
          if (!q) return true;
          return `${f.file_path}:${f.line_number} ${f.algorithm} ${f.symbol} ${f.recommendation}`
            .toLowerCase()
            .includes(q);
        });
        document.getElementById("cbom-rows").innerHTML = filtered.map((f) => `
          <tr>
            <td><code>${esc(f.file_path)}:${esc(f.line_number)}</code></td>
            <td><code>${esc(f.language)}</code></td>
            <td><strong>${esc(f.algorithm)}</strong> <span class="kpi-sub">(${esc(f.primitive_type)})</span></td>
            <td>${riskBadge(f.quantum_risk)}</td>
            <td><code>${esc(f.symbol)}</code></td>
            <td>${esc(f.recommendation)}</td>
          </tr>
        `).join("") || `<tr><td colspan="6" class="kpi-sub">No matching findings.</td></tr>`;
      };

      ["cbom-search", "cbom-lang", "cbom-risk"].forEach((id) => {
        document.getElementById(id).addEventListener("input", updateRows);
        document.getElementById(id).addEventListener("change", updateRows);
      });
      updateRows();
    }

    function renderTls() {
      const results = data.tls_results || [];
      const panel = document.getElementById("panel-tls");
      if (!results.length) {
        panel.innerHTML = `
          <div class="empty-state">
            No TLS endpoints probed in this run.<br>
            Run <code>pqguard dashboard ${esc(data.target_path)} --host pq.cloudflareresearch.com --host github.com</code> to inspect live TLS 1.3 PQC hybrid negotiation.
          </div>
        `;
        return;
      }

      panel.innerHTML = `
        <div class="card" style="overflow-x:auto">
          <table>
            <thead>
              <tr>
                <th>Endpoint</th>
                <th>TLS Version</th>
                <th>Negotiated Group</th>
                <th>Cipher Suite</th>
                <th>PQC Hybrid</th>
                <th>Severity</th>
              </tr>
            </thead>
            <tbody>
              ${results.map((r) => `
                <tr>
                  <td><code>${esc(r.host)}:${esc(r.port)}</code></td>
                  <td><code>${esc(r.tls_version)}</code></td>
                  <td><code>${esc(r.negotiated_group)}</code></td>
                  <td><code>${esc(r.cipher_suite)}</code></td>
                  <td>${r.pqc_hybrid_supported ? '<span class="badge badge-pass">Hybrid PQC</span>' : '<span class="badge badge-critical">Classical Fallback</span>'}</td>
                  <td>${riskBadge(r.severity)}</td>
                </tr>
              `).join("")}
            </tbody>
          </table>
        </div>
      `;
    }

    function formatDiff(diffText) {
      return String(diffText || "").split("\\n").map((line) => {
        if (line.startsWith("+++") || line.startsWith("---")) {
          return `<span class="diff-line-ctx">${esc(line)}</span>`;
        }
        if (line.startsWith("+")) return `<span class="diff-line-add">${esc(line)}</span>`;
        if (line.startsWith("-")) return `<span class="diff-line-del">${esc(line)}</span>`;
        if (line.startsWith("@@")) return `<span class="diff-line-hunk">${esc(line)}</span>`;
        return `<span class="diff-line-ctx">${esc(line)}</span>`;
      }).join("");
    }

    function renderDiffs() {
      const patches = (data.migration && data.migration.patches) || [];
      const panel = document.getElementById("panel-diffs");
      if (!patches.length) {
        panel.innerHTML = `<div class="empty-state">No remediation diffs generated.</div>`;
        return;
      }

      panel.innerHTML = `
        <div class="toolbar">
          <input id="diff-search" type="search" placeholder="Filter diffs by file, primitive, classification, or target algorithm...">
          <select id="diff-classification">
            <option value="">All classifications</option>
            <option value="KEY_REWRAP_ELIGIBLE">KEY_REWRAP_ELIGIBLE</option>
            <option value="FULL_REENCRYPT_REQUIRED">FULL_REENCRYPT_REQUIRED</option>
            <option value="ASYMMETRIC_KEY_EXCHANGE">ASYMMETRIC_KEY_EXCHANGE</option>
            <option value="SIGNATURE_MIGRATION">SIGNATURE_MIGRATION</option>
            <option value="HASH_MIGRATION">HASH_MIGRATION</option>
          </select>
          <select id="diff-confidence">
            <option value="">All confidence levels</option>
            <option value="high">high</option>
            <option value="medium">medium</option>
            <option value="low">low</option>
          </select>
        </div>
        <div id="diff-list"></div>
      `;

      const updateDiffs = () => {
        const q = document.getElementById("diff-search").value.trim().toLowerCase();
        const cls = document.getElementById("diff-classification").value;
        const conf = document.getElementById("diff-confidence").value;
        const filtered = patches.filter((p) => {
          if (cls && p.classification !== cls) return false;
          if (conf && p.confidence !== conf) return false;
          if (!q) return true;
          return `${p.file_path} ${p.original_primitive} ${p.target_pqc_algorithm} ${p.classification || ""} ${(p.symmetric_ciphers || []).join(" ")} ${p.unified_diff}`
            .toLowerCase()
            .includes(q);
        });
        document.getElementById("diff-list").innerHTML = filtered.map((p, idx) => `
          <div class="diff-card">
            <div class="diff-head">
              <div>
                <code>${esc(p.file_path)}:${esc(p.line_number)}</code>
                &nbsp;<strong>${esc(p.original_primitive)}</strong> &rarr; <strong>${esc(p.target_pqc_algorithm)}</strong>
              </div>
              <div style="display:flex;gap:8px;align-items:center">
                ${classificationBadge(p.classification)}
                <span class="badge badge-${p.confidence === "high" ? "pass" : "info"}">${esc(p.confidence)}</span>
                <button data-copy-idx="${idx}" class="copy-diff-btn">Copy Diff</button>
              </div>
            </div>
            <pre class="diff-body">${formatDiff(p.unified_diff)}</pre>
            ${(p.warnings && p.warnings.length) ? `
              <ul class="warning-list">
                ${p.warnings.map((w) => `<li>${esc(w)}</li>`).join("")}
              </ul>
            ` : ""}
          </div>
        `).join("") || `<div class="empty-state">No diffs match the active filter.</div>`;

        document.querySelectorAll(".copy-diff-btn").forEach((btn) => {
          btn.addEventListener("click", () => {
            const patch = filtered[Number(btn.dataset.copyIdx)];
            if (navigator.clipboard && patch) {
              navigator.clipboard.writeText(patch.unified_diff);
              btn.textContent = "Copied";
              setTimeout(() => { btn.textContent = "Copy Diff"; }, 1200);
            }
          });
        });
      };

      document.getElementById("diff-search").addEventListener("input", updateDiffs);
      document.getElementById("diff-classification").addEventListener("change", updateDiffs);
      document.getElementById("diff-confidence").addEventListener("change", updateDiffs);
      updateDiffs();
    }

    function renderRaw() {
      const panel = document.getElementById("panel-raw");
      panel.innerHTML = `
        <div class="split-grid">
          <div class="card">
            <h2 class="section-title">CycloneDX 1.6 CBOM JSON</h2>
            <pre class="json-view">${esc(JSON.stringify(data.cbom || {}, null, 2))}</pre>
          </div>
          <div class="card">
            <h2 class="section-title">SARIF v2.1.0 TLS Report</h2>
            <pre class="json-view">${esc(JSON.stringify(data.sarif || {}, null, 2))}</pre>
          </div>
        </div>
      `;
    }

    function renderAll() {
      renderHeader();
      renderKpis();
      renderOverview();
      renderCbom();
      renderTls();
      renderDiffs();
      renderRaw();
    }

    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
        document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
        btn.classList.add("active");
        document.getElementById(`panel-${btn.dataset.tab}`).classList.add("active");
      });
    });

    document.getElementById("download-cbom-btn").addEventListener("click", () => {
      downloadJson("pqguard-cbom.json", data.cbom || {});
    });
    document.getElementById("download-sarif-btn").addEventListener("click", () => {
      downloadJson("pqguard-tls.sarif.json", data.sarif || {});
    });
    document.getElementById("refresh-btn").addEventListener("click", async () => {
      const res = await fetch("/api/summary?refresh=1");
      if (res.ok) {
        data = await res.json();
        data.live_mode = true;
        renderAll();
      }
    });

    renderAll();
  </script>
</body>
</html>
"""
