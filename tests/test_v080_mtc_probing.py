import json
import struct
from pathlib import Path
from unittest.mock import patch

from pqguard.cli import main
from pqguard.models import ProbeSeverity, ProbeStatus, TLSProbeResult
from pqguard.policy import format_rule_explanation
from pqguard.prober import (
    EXT_TRUST_ANCHORS,
    build_tls13_client_hello,
    parse_mtc_server_extensions,
    parse_trust_anchors_extension,
    probe_mtc,
)
from pqguard.sarif import build_sarif_report, format_probe_results


def _encode_trust_anchors_ext(anchor_ids: list[bytes]) -> bytes:
    entries = b"".join(struct.pack("!B", len(aid)) + aid for aid in anchor_ids)
    payload = struct.pack("!H", len(entries)) + entries
    return struct.pack("!HH", EXT_TRUST_ANCHORS, len(payload)) + payload


def test_client_hello_includes_trust_anchors_extension_and_parses_ids():
    assert EXT_TRUST_ANCHORS == 0xCA34

    plain_ch = build_tls13_client_hello("mtc.example.com")
    mtc_ch = build_tls13_client_hello(
        "mtc.example.com",
        include_trust_anchors=True,
        trust_anchor_ids=(b"\x01\x02\x03",),
    )
    assert len(mtc_ch) > len(plain_ch)
    assert struct.pack("!H", EXT_TRUST_ANCHORS) in mtc_ch

    ext_bytes = _encode_trust_anchors_ext([b"\x2b\x06\x01", b"\x55\x04\x03"])
    ext_payload = ext_bytes[4:]
    parsed_ids = parse_trust_anchors_extension(ext_payload)
    assert parsed_ids == ("ta:2b0601", "ta:550403")

    supported, mode, ids = parse_mtc_server_extensions(ext_bytes)
    assert supported is True
    assert mode == "landmark_relative"
    assert ids == ("ta:2b0601", "ta:550403")


def test_probe_mtc_detects_supported_and_clears_cert_bloat_and_emits_sarif(tmp_path: Path, capsys):
    with patch(
        "pqguard.prober._probe_mtc_handshake",
        return_value=(
            "TLSv1.3",
            "X25519MLKEM768",
            "TLS_AES_256_GCM_SHA384",
            False,
            1600,
            True,
            "landmark_relative",
            ("ta:2b0601",),
        ),
    ):
        result = probe_mtc("mtc.cloudflare.example", 443)

    assert result.pqc_hybrid_supported is True
    assert result.mtc_supported is True
    assert result.mtc_mode == "landmark_relative"
    assert result.trust_anchor_ids == ("ta:2b0601",)
    assert result.cert_chain_bloat_risk is False
    assert result.severity == ProbeSeverity.NONE
    assert result.status == ProbeStatus.NEGOTIATED

    sarif = build_sarif_report("mtc.cloudflare.example:443", [result]).sarif_json
    rule_ids = [r["ruleId"] for r in sarif["runs"][0]["results"]]
    assert "PQG-TLS-003" in rule_ids
    assert "PQG-TLS-006" in rule_ids
    mtc_entry = next(r for r in sarif["runs"][0]["results"] if r["ruleId"] == "PQG-TLS-006")
    assert mtc_entry["properties"]["mtc_supported"] is True
    assert mtc_entry["properties"]["mtc_mode"] == "landmark_relative"

    json_export = json.loads(format_probe_results("mtc", [result], "json"))
    assert json_export["results"][0]["mtc_supported"] is True
    assert json_export["results"][0]["trust_anchor_ids"] == ["ta:2b0601"]

    explanation = format_rule_explanation("PQG-TLS-006")
    assert explanation is not None
    assert "Merkle Tree" in explanation

    out_sarif = tmp_path / "mtc.sarif"
    with patch("pqguard.cli.probe_mtc", return_value=result) as mock_mtc:
        rc = main(["probe", "mtc.cloudflare.example:443", "--check-mtc", "-o", str(out_sarif)])
    assert rc == 0
    mock_mtc.assert_called_once()
    capsys.readouterr()
    assert "PQG-TLS-006" in out_sarif.read_text(encoding="utf-8")
