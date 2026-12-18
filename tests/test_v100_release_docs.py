from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
AI_PROSE_MARKERS = ("—", "delve", "landscape", "crucial", "seamless")


def test_changelog_covers_v010_through_v100():
    changelog = ROOT / "CHANGELOG.md"
    assert changelog.is_file()
    text = changelog.read_text(encoding="utf-8")

    for version in (
        "1.0.0",
        "0.9.0",
        "0.8.0",
        "0.7.0",
        "0.6.0",
        "0.5.0",
        "0.4.0",
        "0.3.0",
        "0.2.0",
        "0.1.0",
    ):
        assert f"[{version}]" in text

    assert "pqguard --version" in text
    assert "CycloneDX" in text
    for marker in AI_PROSE_MARKERS:
        assert marker not in text.lower()


def test_security_policy_documents_supported_versions_and_reporting():
    security_md = ROOT / "SECURITY.md"
    assert security_md.is_file()
    text = security_md.read_text(encoding="utf-8")

    assert "Supported Versions" in text
    assert "1.0.x" in text
    assert "Reporting a Vulnerability" in text
    assert "https://github.com/rk-g1t/pqguard/security/advisories" in text
    assert "ryankhatib.rk@gmail.com" in text
    for marker in AI_PROSE_MARKERS:
        assert marker not in text.lower()


def test_architecture_doc_lists_all_test_modules():
    arch_text = (ROOT / "docs" / "architecture.md").read_text(encoding="utf-8")
    test_files = sorted(p.name for p in (ROOT / "tests").glob("test_*.py"))
    assert len(test_files) >= 24
    for filename in test_files:
        assert filename in arch_text, f"Missing {filename} in docs/architecture.md"


def test_readme_includes_ci_license_and_release_badges():
    readme_text = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "actions/workflows/ci.yml/badge.svg" in readme_text
    assert "Apache-2.0" in readme_text or "Apache%202.0" in readme_text
    assert "https://github.com/rk-g1t/pqguard/releases" in readme_text
    for marker in AI_PROSE_MARKERS:
        assert marker not in readme_text.lower()
