import json
import threading
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from pqguard.cli import main
from pqguard.dashboard import (
    build_dashboard_summary,
    compute_burndown,
    create_dashboard_server,
)
from pqguard.models import ProbeSeverity, ProbeStatus, TLSProbeResult

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def _mock_probe(host: str, port: int = 443, timeout: float = 5.0) -> TLSProbeResult:
    return TLSProbeResult(
        host=host,
        port=port,
        tls_version="TLSv1.3",
        negotiated_group="X25519MLKEM768",
        cipher_suite="TLS_AES_256_GCM_SHA384",
        pqc_hybrid_supported=True,
        classical_fallback_detected=False,
        severity=ProbeSeverity.NONE,
        status=ProbeStatus.NEGOTIATED,
    )


def test_dashboard_rest_api_history_owners_and_burndown(tmp_path: Path):
    work_file = tmp_path / "app.py"
    work_file.write_text(
        "import hashlib\n"
        "def f(x):\n"
        "    return hashlib.md5(x).hexdigest() + hashlib.sha1(x).hexdigest()\n",
        encoding="utf-8",
    )
    history_path = tmp_path / "history.json"

    with patch("pqguard.dashboard.probe_tls", side_effect=_mock_probe):
        initial = build_dashboard_summary(
            work_file,
            hosts=["api.example.com"],
            service="payments-api",
            owner="sec-team",
        )

    def _refresh() -> object:
        with patch("pqguard.dashboard.probe_tls", side_effect=_mock_probe):
            return build_dashboard_summary(
                work_file,
                hosts=["api.example.com"],
                service=initial.service,
                owner=initial.owner,
            )

    server = create_dashboard_server(
        initial,
        host="127.0.0.1",
        port=0,
        refresh_callback=_refresh,
        history_file=history_path,
        quiet=True,
    )
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        with urlopen(f"http://127.0.0.1:{port}/api/history", timeout=5) as resp:
            assert resp.status == 200
            hist = json.loads(resp.read().decode("utf-8"))
            assert hist["count"] == 1
            assert hist["snapshots"][0]["service"] == "payments-api"
            assert hist["snapshots"][0]["owner"] == "sec-team"
            assert hist["snapshots"][0]["total_findings"] == 2

        work_file.write_text(
            "import hashlib\n"
            "def f(x):\n"
            "    return hashlib.sha256(x).hexdigest() + hashlib.sha1(x).hexdigest()\n",
            encoding="utf-8",
        )

        req_scan = Request(
            f"http://127.0.0.1:{port}/api/scans",
            data=json.dumps({"service": "payments-api", "owner": "crypto-ops"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urlopen(req_scan, timeout=5) as resp:
            assert resp.status == 201
            created = json.loads(resp.read().decode("utf-8"))
            assert created["total_findings"] == 1
            assert created["owner"] == "crypto-ops"

        with urlopen(
            f"http://127.0.0.1:{port}/api/burndown?service=payments-api", timeout=5
        ) as resp:
            assert resp.status == 200
            burndown = json.loads(resp.read().decode("utf-8"))
            assert burndown["snapshot_count"] == 2
            assert burndown["initial_findings"] == 2
            assert burndown["current_findings"] == 1
            assert burndown["findings_delta"] == -1
            assert burndown["percent_reduced"] == 50.0

        req_owner = Request(
            f"http://127.0.0.1:{port}/api/owners",
            data=json.dumps({"service": "payments-v2", "owner": "platform-sec"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urlopen(req_owner, timeout=5) as resp:
            assert resp.status == 200
            updated_owner = json.loads(resp.read().decode("utf-8"))
            assert updated_owner == {"service": "payments-v2", "owner": "platform-sec"}

        with urlopen(f"http://127.0.0.1:{port}/api/owners", timeout=5) as resp:
            assert resp.status == 200
            owners_data = json.loads(resp.read().decode("utf-8"))
            assert len(owners_data["owners"]) >= 1

        bad_req = Request(
            f"http://127.0.0.1:{port}/api/owners",
            data=b"{bad json",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(HTTPError) as exc_info:
            urlopen(bad_req, timeout=5)
        assert exc_info.value.code == 400
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    persisted = json.loads(history_path.read_text(encoding="utf-8"))
    assert len(persisted) == 2


def test_compute_burndown_empty_and_cli_owner_flags(tmp_path: Path):
    empty = compute_burndown([])
    assert empty["snapshot_count"] == 0
    assert empty["percent_reduced"] == 0.0

    with (
        patch("pqguard.dashboard.probe_tls", side_effect=_mock_probe),
        patch("pqguard.cli.serve_dashboard") as mock_serve,
    ):
        rc = main(
            [
                "dashboard",
                str(FIXTURES_DIR),
                "--service",
                "auth-svc",
                "--owner",
                "identity-team",
                "--history-file",
                str(tmp_path / "hist.json"),
            ]
        )

    assert rc == 0
    mock_serve.assert_called_once()
    summary = mock_serve.call_args.args[0]
    assert summary.service == "auth-svc"
    assert summary.owner == "identity-team"
    assert mock_serve.call_args.kwargs["history_file"] == str(tmp_path / "hist.json")
