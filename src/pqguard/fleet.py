from collections import Counter
from dataclasses import asdict
from datetime import datetime, timezone
from html import escape
import json
from pathlib import Path
import subprocess
from typing import Any

from pqguard.cbom import build_cbom_report
from pqguard.models import (
    CryptoFinding,
    FleetReport,
    FleetRepoSummary,
    QuantumRisk,
    TLSProbeResult,
)
from pqguard.policy import (
    filter_baseline_findings,
    meets_fail_threshold,
    probe_meets_fail_threshold,
)
from pqguard.prober import parse_target, probe_targets
from pqguard.rules import ALGORITHM_RULES
from pqguard.scanner import scan_path


def _extract_cbom_metrics(doc: dict[str, Any]) -> tuple[float, int, int, int, dict[str, int]]:
    props = {
        p.get("name"): p.get("value")
        for p in doc.get("metadata", {}).get("properties", [])
        if isinstance(p, dict)
    }
    risk_score = float(props.get("pqguard:quantum_risk_score", 0.0))
    algs: Counter[str] = Counter()
    total = 0
    critical = 0
    high = 0
    for comp in doc.get("components", []):
        name = str(comp.get("name", "unknown"))
        occ_count = len(comp.get("evidence", {}).get("occurrences", [])) or 1
        algs[name] += occ_count
        total += occ_count
        comp_props = {
            p.get("name"): p.get("value")
            for p in comp.get("properties", [])
            if isinstance(p, dict)
        }
        risk = str(comp_props.get("pqguard:quantum_risk", "")).lower()
        if risk == "critical":
            critical += occ_count
        elif risk == "high":
            high += occ_count
    declared_count = props.get("pqguard:finding_count")
    if declared_count is not None:
        total = max(total, int(declared_count))
    return risk_score, total, critical, high, dict(algs)


def _extract_sarif_metrics(
    doc: dict[str, Any],
) -> tuple[float, int, int, int, dict[str, int], int, int, int, int, int]:
    algs: Counter[str] = Counter()
    scan_total = 0
    critical = 0
    high = 0
    risk_score = 0.0
    probe_total = 0
    pqc_ready = 0
    fallback = 0
    inconclusive = 0
    bloat = 0

    for run in doc.get("runs", []):
        run_props = run.get("properties", {})
        if isinstance(run_props, dict) and "quantum_risk_score" in run_props:
            risk_score = max(risk_score, float(run_props["quantum_risk_score"]))
        for item in run.get("results", []):
            rule_id = str(item.get("ruleId", ""))
            props = item.get("properties", {})
            if rule_id == "PQG-TLS-005":
                bloat += 1
                continue
            if rule_id == "PQG-TLS-006":
                continue
            if rule_id.startswith("PQG-SCAN-"):
                alg = str(props.get("algorithm") or rule_id.removeprefix("PQG-SCAN-"))
                algs[alg] += 1
                scan_total += 1
                risk = str(props.get("quantum_risk", "")).lower()
                if risk == "critical":
                    critical += 1
                elif risk == "high":
                    high += 1
            elif rule_id.startswith(("PQG-TLS-", "PQG-SSH-")):
                probe_total += 1
                status = str(props.get("status", ""))
                if status == "inconclusive" or rule_id == "PQG-TLS-004":
                    inconclusive += 1
                elif props.get("pqc_hybrid_supported"):
                    pqc_ready += 1
                else:
                    fallback += 1

    return (
        risk_score,
        scan_total,
        critical,
        high,
        dict(algs),
        probe_total,
        pqc_ready,
        fallback,
        inconclusive,
        bloat,
    )


def _merge_doc_into_metrics(
    doc: dict[str, Any],
    *,
    algs: Counter[str],
    state: dict[str, Any],
) -> None:
    if doc.get("bomFormat") == "CycloneDX":
        score, total, crit, high, comp_algs = _extract_cbom_metrics(doc)
        state["risk_score"] = max(state["risk_score"], score)
        state["total_findings"] += total
        state["critical"] += crit
        state["high"] += high
        algs.update(comp_algs)
    elif doc.get("version") == "2.1.0" and "runs" in doc:
        (
            score,
            total,
            crit,
            high,
            sarif_algs,
            p_tot,
            p_pqc,
            p_fb,
            p_inc,
            p_bloat,
        ) = _extract_sarif_metrics(doc)
        state["risk_score"] = max(state["risk_score"], score)
        state["total_findings"] += total
        state["critical"] += crit
        state["high"] += high
        algs.update(sarif_algs)
        state["probe_total"] += p_tot
        state["pqc_ready"] += p_pqc
        state["fallback"] += p_fb
        state["inconclusive"] += p_inc
        state["bloat"] += p_bloat
    elif isinstance(doc.get("results"), list):
        for row in doc["results"]:
            state["probe_total"] += 1
            if row.get("status") == "inconclusive":
                state["inconclusive"] += 1
            elif row.get("pqc_hybrid_supported"):
                state["pqc_ready"] += 1
            else:
                state["fallback"] += 1
            if row.get("cert_chain_bloat_risk"):
                state["bloat"] += 1


def _summarize_repo_entry(entry: dict[str, Any], base_dir: Path) -> FleetRepoSummary:
    repo_name = str(entry.get("name") or entry.get("service") or entry.get("path") or "unnamed")
    owner = str(entry.get("owner") or "unassigned")
    service = str(entry.get("service") or repo_name)

    algs: Counter[str] = Counter()
    state: dict[str, Any] = {
        "risk_score": 0.0,
        "total_findings": 0,
        "critical": 0,
        "high": 0,
        "probe_total": 0,
        "pqc_ready": 0,
        "fallback": 0,
        "inconclusive": 0,
        "bloat": 0,
    }

    for key in ("cbom", "sarif", "probe_sarif", "probe_json"):
        raw_ref = entry.get(key)
        if not raw_ref:
            continue
        ref_path = Path(raw_ref)
        if not ref_path.is_absolute():
            ref_path = base_dir / ref_path
        doc = json.loads(ref_path.read_text(encoding="utf-8"))
        _merge_doc_into_metrics(doc, algs=algs, state=state)

    if entry.get("path"):
        repo_path = Path(str(entry["path"]))
        if not repo_path.is_absolute():
            repo_path = base_dir / repo_path
        findings = scan_path(repo_path)
        cbom = build_cbom_report(repo_path.as_posix(), findings)
        _merge_doc_into_metrics(cbom.bom_json, algs=algs, state=state)

    if entry.get("hosts"):
        targets = [(h, p, "tls") for h, p in (parse_target(raw) for raw in entry["hosts"])]
        for res in probe_targets(targets):
            state["probe_total"] += 1
            if res.status and res.status.value == "inconclusive":
                state["inconclusive"] += 1
            elif res.pqc_hybrid_supported:
                state["pqc_ready"] += 1
            else:
                state["fallback"] += 1
            if res.cert_chain_bloat_risk:
                state["bloat"] += 1

    return FleetRepoSummary(
        repo=repo_name,
        owner=owner,
        service=service,
        quantum_risk_score=round(float(state["risk_score"]), 2),
        total_findings=state["total_findings"],
        critical_findings=state["critical"],
        high_findings=state["high"],
        algorithms=dict(sorted(algs.items())),
        probe_endpoints=state["probe_total"],
        pqc_hybrid_endpoints=state["pqc_ready"],
        classical_fallback_endpoints=state["fallback"],
        inconclusive_endpoints=state["inconclusive"],
        cert_bloat_endpoints=state["bloat"],
    )


def aggregate_fleet(
    report_paths: list[str | Path] | None = None,
    *,
    manifest_path: str | Path | None = None,
) -> FleetReport:
    summaries: list[FleetRepoSummary] = []

    if manifest_path is not None:
        manifest_file = Path(manifest_path)
        if not manifest_file.is_file():
            raise FileNotFoundError(f"Fleet manifest not found: {manifest_path}")
        manifest_doc = json.loads(manifest_file.read_text(encoding="utf-8"))
        for entry in manifest_doc.get("repos", []):
            summaries.append(_summarize_repo_entry(entry, manifest_file.parent))

    for raw_path in report_paths or []:
        path = Path(raw_path)
        if not path.exists():
            raise FileNotFoundError(f"Fleet input not found: {raw_path}")
        if path.is_dir():
            for child in sorted(path.glob("*.json")) + sorted(path.glob("*.sarif")):
                summaries.append(
                    _summarize_repo_entry(
                        {"name": child.stem, "cbom": str(child)}
                        if child.suffix == ".json"
                        else {"name": child.stem, "sarif": str(child)},
                        Path("."),
                    )
                )
        else:
            key = "sarif" if path.suffix.lower() == ".sarif" else "cbom"
            summaries.append(_summarize_repo_entry({"name": path.stem, key: str(path)}, Path(".")))

    all_algs: Counter[str] = Counter()
    owners: dict[str, dict[str, Any]] = {}
    for item in summaries:
        all_algs.update(item.algorithms)
        owner_bucket = owners.setdefault(
            item.owner,
            {
                "repos": 0,
                "total_findings": 0,
                "max_risk_score": 0.0,
                "classical_fallback_endpoints": 0,
            },
        )
        owner_bucket["repos"] += 1
        owner_bucket["total_findings"] += item.total_findings
        owner_bucket["max_risk_score"] = max(owner_bucket["max_risk_score"], item.quantum_risk_score)
        owner_bucket["classical_fallback_endpoints"] += item.classical_fallback_endpoints

    total_repos = len(summaries)
    avg_risk = (
        round(sum(s.quantum_risk_score for s in summaries) / total_repos, 2) if total_repos else 0.0
    )
    max_risk = max((s.quantum_risk_score for s in summaries), default=0.0)

    return FleetReport(
        generated_at=datetime.now(timezone.utc).isoformat(),
        repos=summaries,
        total_repos=total_repos,
        total_findings=sum(s.total_findings for s in summaries),
        average_risk_score=avg_risk,
        max_risk_score=round(max_risk, 2),
        total_probe_endpoints=sum(s.probe_endpoints for s in summaries),
        pqc_ready_endpoints=sum(s.pqc_hybrid_endpoints for s in summaries),
        classical_fallback_endpoints=sum(s.classical_fallback_endpoints for s in summaries),
        algorithms_by_count=dict(sorted(all_algs.items(), key=lambda kv: (-kv[1], kv[0]))),
        owners=dict(sorted(owners.items())),
    )


def fleet_to_dict(report: FleetReport) -> dict[str, Any]:
    return {
        "generated_at": report.generated_at,
        "total_repos": report.total_repos,
        "total_findings": report.total_findings,
        "average_risk_score": report.average_risk_score,
        "max_risk_score": report.max_risk_score,
        "total_probe_endpoints": report.total_probe_endpoints,
        "pqc_ready_endpoints": report.pqc_ready_endpoints,
        "classical_fallback_endpoints": report.classical_fallback_endpoints,
        "algorithms_by_count": dict(report.algorithms_by_count),
        "owners": dict(report.owners),
        "repos": [asdict(r) for r in report.repos],
    }


def format_fleet_report(report: FleetReport, output_format: str) -> str:
    fmt = output_format.lower()
    data = fleet_to_dict(report)
    if fmt == "json":
        return json.dumps(data, indent=2)

    if fmt == "markdown":
        lines = [
            "# PQGuard Multi-Repo Fleet Report",
            "",
            f"- **Repositories:** {report.total_repos}",
            f"- **Total Findings:** {report.total_findings}",
            f"- **Average / Max HNDL Risk:** {report.average_risk_score} / {report.max_risk_score}",
            f"- **Probe Endpoints (PQC / Classical Fallback):** {report.pqc_ready_endpoints} / {report.classical_fallback_endpoints} (of {report.total_probe_endpoints})",
            "",
            "| Repo | Owner | Risk Score | Findings | Critical | High | PQC Probes | Fallbacks |",
            "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
        for r in report.repos:
            lines.append(
                f"| `{r.repo}` | `{r.owner}` | {r.quantum_risk_score} | {r.total_findings} | "
                f"{r.critical_findings} | {r.high_findings} | {r.pqc_hybrid_endpoints} | {r.classical_fallback_endpoints} |"
            )
        return "\n".join(lines) + "\n"

    if fmt == "html":
        rows = "\n".join(
            "<tr>"
            f"<td>{escape(r.repo)}</td><td>{escape(r.owner)}</td>"
            f"<td>{r.quantum_risk_score}</td><td>{r.total_findings}</td>"
            f"<td>{r.critical_findings}</td><td>{r.pqc_hybrid_endpoints}</td>"
            f"<td>{r.classical_fallback_endpoints}</td>"
            "</tr>"
            for r in report.repos
        )
        return (
            "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
            "<title>PQGuard Fleet Report</title>\n"
            "<style>body{background:#0f172a;color:#e2e8f0;font-family:system-ui,sans-serif;padding:24px}"
            "table{width:100%;border-collapse:collapse;margin-top:16px}"
            "th,td{border:1px solid #334155;padding:8px 10px;text-align:left;font-size:14px}"
            "th{background:#1e293b}</style>\n</head>\n<body>\n"
            "<h1>PQGuard Multi-Repo Fleet Report</h1>\n"
            f"<p>Repositories: {report.total_repos} | Findings: {report.total_findings} | "
            f"Avg Risk: {report.average_risk_score}</p>\n"
            "<table><thead><tr><th>Repo</th><th>Owner</th><th>Risk</th><th>Findings</th>"
            "<th>Critical</th><th>PQC Endpoints</th><th>Fallbacks</th></tr></thead>\n"
            f"<tbody>\n{rows}\n</tbody></table>\n</body>\n</html>\n"
        )

    raise ValueError(f"Unsupported fleet output format: {output_format}")


def build_pr_bot_payload(
    target: str,
    findings: list[CryptoFinding],
    *,
    baseline_file: str | Path | None = None,
    probe_results: list[TLSProbeResult] | None = None,
    fail_on: str | None = None,
) -> dict[str, Any]:
    root = Path(target)
    if baseline_file is not None:
        new_findings = filter_baseline_findings(findings, Path(baseline_file), root)
    else:
        new_findings = list(findings)

    cbom = build_cbom_report(target, findings)
    alg_counts = Counter(f.algorithm for f in findings)
    new_alg_counts = Counter(f.algorithm for f in new_findings)
    probes = list(probe_results or [])

    gate_failed = meets_fail_threshold(new_findings if baseline_file else findings, fail_on)
    if probes and probe_meets_fail_threshold(probes, fail_on):
        gate_failed = True

    recommendations = []
    for alg, count in new_alg_counts.most_common(5) or alg_counts.most_common(5):
        rule = ALGORITHM_RULES.get(alg)
        rec = rule.recommendation if rule else "Migrate to NIST FIPS 203/204/205."
        recommendations.append({"algorithm": alg, "count": count, "recommendation": rec})

    return {
        "target": target,
        "gate_passed": not gate_failed,
        "fail_on": fail_on,
        "quantum_risk_score": cbom.quantum_risk_score,
        "total_findings": len(findings),
        "new_findings": len(new_findings),
        "critical_findings": sum(1 for f in findings if f.quantum_risk == QuantumRisk.CRITICAL),
        "new_algorithms": sorted(new_alg_counts.keys()),
        "algorithms": dict(sorted(alg_counts.items())),
        "probe_endpoints": len(probes),
        "classical_fallbacks": [
            f"{r.host}:{r.port} ({r.negotiated_group})"
            for r in probes
            if r.classical_fallback_detected
        ],
        "cert_bloat_endpoints": [
            f"{r.host}:{r.port} ({r.estimated_pqc_cert_chain_bytes}B)"
            for r in probes
            if r.cert_chain_bloat_risk
        ],
        "recommendations": recommendations,
    }


def render_pr_comment(payload: dict[str, Any]) -> str:
    status_label = "PASS" if payload["gate_passed"] else "BLOCKED"
    lines = [
        "<!-- pqguard-pr-bot -->",
        f"## PQGuard PQC Readiness Check: **{status_label}**",
        "",
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| Target | `{payload['target']}` |",
        f"| HNDL Risk Score | `{payload['quantum_risk_score']}` |",
        f"| Total / New Findings | `{payload['total_findings']}` / `{payload['new_findings']}` |",
        f"| Critical Findings | `{payload['critical_findings']}` |",
    ]
    if payload["new_algorithms"]:
        lines.append(f"| New Algorithms | {', '.join(f'`{a}`' for a in payload['new_algorithms'])} |")
    if payload["classical_fallbacks"]:
        lines.append(f"| Classical TLS/SSH Fallbacks | {', '.join(payload['classical_fallbacks'])} |")
    if payload["cert_bloat_endpoints"]:
        lines.append(f"| >10 KB Cert Bloat Risk | {', '.join(payload['cert_bloat_endpoints'])} |")

    if payload["recommendations"]:
        lines.extend(["", "### Remediation Guidance"])
        for rec in payload["recommendations"]:
            lines.append(f"- **`{rec['algorithm']}`** ({rec['count']}): {rec['recommendation']}")

    return "\n".join(lines) + "\n"


def post_pr_comment(
    pr_number: int | str,
    body: str,
    *,
    repo: str | None = None,
) -> int:
    cmd = ["gh", "pr", "comment", str(pr_number), "--body-file", "-"]
    if repo:
        cmd.extend(["--repo", repo])
    proc = subprocess.run(cmd, input=body, text=True, check=False)
    return proc.returncode
