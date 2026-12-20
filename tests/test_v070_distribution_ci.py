from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_license_and_pyproject_metadata():
    license_file = ROOT / "LICENSE"
    assert license_file.is_file()
    license_text = license_file.read_text(encoding="utf-8")
    assert "Apache License" in license_text
    assert "Version 2.0" in license_text

    pyproject_text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'version = "1.0.0"' in pyproject_text
    assert '"Development Status :: 5 - Production/Stable"' in pyproject_text
    assert 'license = { file = "LICENSE" }' in pyproject_text
    assert "[project.urls]" in pyproject_text
    assert "https://github.com/rk-g1t/pqguard" in pyproject_text


def test_reusable_github_action_yaml():
    action_file = ROOT / "action.yml"
    assert action_file.is_file()
    text = action_file.read_text(encoding="utf-8")

    assert "name:" in text
    assert "using: \"composite\"" in text or "using: 'composite'" in text or "using: composite" in text
    for required_input in ("command:", "path:", "format:", "output:", "fail-on:"):
        assert required_input in text
    assert "outputs:" in text
    assert "output-file:" in text
    assert "env:" in text
    assert "PQG_COMMAND:" in text
    assert "github.action_path" in text


def test_cross_os_docker_ci_and_pypi_release_workflows():
    ci_file = ROOT / ".github" / "workflows" / "ci.yml"
    assert ci_file.is_file()
    ci_text = ci_file.read_text(encoding="utf-8")

    for os_name in ("ubuntu-latest", "windows-latest", "macos-latest"):
        assert os_name in ci_text
    for py_ver in ('"3.10"', '"3.11"', '"3.12"', '"3.13"'):
        assert py_ver in ci_text
    for smoke_flag in (
        "pqguard --version",
        "pqguard explain RSA",
        "--cdx-version 1.7",
        "--format rego",
        "--format sarif",
        "--mode crypto-agile",
        "pqguard fleet ",
        "pqguard pr-comment ",
        "pqguard audit ",
        "docker build",
    ):
        assert smoke_flag in ci_text

    dockerfile_text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "LICENSE" in dockerfile_text

    release_file = ROOT / ".github" / "workflows" / "release.yml"
    assert release_file.is_file()
    release_text = release_file.read_text(encoding="utf-8")
    assert "v*" in release_text
    assert "id-token: write" in release_text
    assert "environment:" in release_text
    assert "name: pypi" in release_text
    assert "actions/upload-artifact" in release_text
    assert "PYPI_PUBLISH_ENABLED" in release_text
    assert "pypa/gh-action-pypi-publish" in release_text
    assert "python -m build" in release_text
