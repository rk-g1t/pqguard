import json
from pathlib import Path

from pqguard.kms_audit import audit_kms_inventory
from pqguard.policy import load_ignore_rules

ROOT = Path(__file__).resolve().parent.parent
AI_PROSE_MARKERS = ("—", "delve", "landscape", "crucial", "seamless")


def test_contributing_guide_and_github_templates_exist():
    contributing = ROOT / "CONTRIBUTING.md"
    assert contributing.is_file()
    contrib_text = contributing.read_text(encoding="utf-8")
    assert 'pip install -e ".[dev]"' in contrib_text
    assert "pytest -v" in contrib_text
    assert "pqguard --version" in contrib_text
    for marker in AI_PROSE_MARKERS:
        assert marker not in contrib_text.lower()

    dependabot = ROOT / ".github" / "dependabot.yml"
    assert dependabot.is_file()
    dep_text = dependabot.read_text(encoding="utf-8")
    assert "package-ecosystem: pip" in dep_text
    assert "package-ecosystem: github-actions" in dep_text

    pr_template = ROOT / ".github" / "PULL_REQUEST_TEMPLATE.md"
    assert pr_template.is_file()
    assert "pytest -v" in pr_template.read_text(encoding="utf-8")

    bug_tpl = ROOT / ".github" / "ISSUE_TEMPLATE" / "bug_report.yml"
    feat_tpl = ROOT / ".github" / "ISSUE_TEMPLATE" / "feature_request.yml"
    assert bug_tpl.is_file()
    assert feat_tpl.is_file()


def test_example_pqcignore_parses_cleanly():
    ignore_path = ROOT / "examples" / ".pqcignore.example"
    assert ignore_path.is_file()
    rules = load_ignore_rules(ignore_path)
    assert len(rules) >= 3
    assert any(rule.algorithm == "MD5" for rule in rules)
    assert any(rule.line_number is not None for rule in rules)


def test_example_fleet_manifest_has_valid_schema():
    manifest_path = ROOT / "examples" / "fleet.json"
    assert manifest_path.is_file()
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert isinstance(data.get("repos"), list)
    assert len(data["repos"]) >= 2
    for entry in data["repos"]:
        assert "name" in entry
        assert "owner" in entry
        assert "service" in entry
        assert any(k in entry for k in ("cbom", "sarif", "probe_sarif"))


def test_example_kms_inventory_parses_via_audit_engine():
    inv_path = ROOT / "examples" / "kms-inventory.json"
    assert inv_path.is_file()
    findings = audit_kms_inventory(inv_path)
    assert len(findings) >= 5
    assert any(f.pqc_ready for f in findings)
    assert any(not f.pqc_ready for f in findings)


def test_example_sarif_workflow_uses_v100_action():
    wf_path = ROOT / "examples" / "github-workflow-sarif.yml"
    assert wf_path.is_file()
    wf_text = wf_path.read_text(encoding="utf-8")
    assert "rk-g1t/pqguard@v1.0.0" in wf_text
    assert "upload-sarif" in wf_text
    assert "format: sarif" in wf_text
