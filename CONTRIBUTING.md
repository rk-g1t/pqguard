# Contributing to PQGuard

Thank you for helping improve PQGuard. Keep changes small, focused, and covered by tests.

## Development Setup

Requires Python 3.10 or newer.

```bash
git clone https://github.com/rk-g1t/pqguard.git
cd pqguard
pip install -e ".[dev]"
```

Verify the environment:

```bash
pqguard --version
pytest -v
```

## Making Changes

1. Create a short branch off `main` (for example `feat/short-name`, `fix/short-name`, or `docs/short-name`).
2. Write failing tests in `tests/` first, then implement the minimal fix or feature.
3. Keep `v1.0.0` CLI flags, CycloneDX 1.6/1.7 schemas, SARIF v2.1.0 outputs, and Dashboard REST API routes backward compatible. See `tests/test_v100_contract_freeze.py`.
4. If you add a new test file under `tests/`, list it in Section 4 of `docs/architecture.md`.

## Adding Scanner Rules or Languages

- Algorithm risk weights and NIST levels live in `src/pqguard/rules.py`.
- AST and tree-sitter detection logic lives in `src/pqguard/scanner.py`.
- Add fixture samples under `tests/fixtures/` when covering new language patterns and verify zero false positives.

## Pull Request Checklist

- `pytest -v` passes locally with zero failures.
- CLI smoke check passes (`pqguard --version` and the affected subcommand).
- Docs, `README.md`, or `examples/` are updated when user-facing flags or schemas change.
- For security vulnerabilities, do not open a public issue. Follow `SECURITY.md`.
