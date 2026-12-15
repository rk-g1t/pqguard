from collections import Counter
from fnmatch import fnmatch
import json
from pathlib import Path

from pqguard.models import CryptoFinding, IgnoreRule, QuantumRisk
from pqguard.rules import ALGORITHM_RULES

_RISK_RANK: dict[QuantumRisk, int] = {
    QuantumRisk.LOW: 1,
    QuantumRisk.MEDIUM: 2,
    QuantumRisk.HIGH: 3,
    QuantumRisk.CRITICAL: 4,
}

_SIZE_NOTES: dict[str, str] = {
    "RSA": "ML-KEM-768: 1,184B pk / 1,088B ct; ML-DSA-65: 1,952B pk / 3,309B sig (vs. 256B RSA-2048).",
    "ECDSA": "ML-DSA-65: 1,952B pk / 3,309B sig (vs. ~64B ECDSA P-256); check X.509/JWT/CT chain size (<10 KB).",
    "ECDH": "X25519MLKEM768: 1,216B pk / 1,120B ct (vs. 32B X25519); pushes TLS ClientHello past 1,440B MSS.",
    "ECC": "ML-KEM-768 (1,184B pk) or ML-DSA-65 (3,309B sig); verify whether call site performs key exchange or signing.",
    "DSA": "ML-DSA-65: 1,952B pk / 3,309B sig (vs. ~40-72B DSA).",
    "DH": "ML-KEM-768: 1,184B pk / 2,400B sk / 1,088B ct.",
    "MD5": "SHA-256 / SHA3-256 expands digest from 16B (32 hex) to 32B (64 hex).",
    "SHA-1": "SHA-256 / SHA3-256 expands digest from 20B (40 hex) to 32B (64 hex).",
    "SIDH": "Broken in classical poly-time (Castryck-Decru); replace with ML-KEM-768 (FIPS 203).",
    "SIKE": "Broken in classical poly-time (Castryck-Decru); replace with ML-KEM-768 (FIPS 203).",
    "KyberDraft": "Pre-standard Kyber draft parameters are incompatible with finalized FIPS 203 ML-KEM.",
    "HashML-DSA": "Prehashed ML-DSA differs in OIDs/HSM support from pure ML-DSA (FIPS 204).",
    "UNRESOLVED_CRYPTO": "Dynamic expression prevents static PQC verification; inspect runtime inputs or allowlists.",
    "LEGACY_TLS_POLICY": "Pre-TLS 1.3 or classical-only curve policies allow harvest-now, decrypt-later fallback.",
    "CLASSICAL_CRYPTO_DEP": "Classical dependency locks runtime cryptography until upgraded to a PQC-capable library.",
}

_TLS_RULE_DOCS: dict[str, tuple[str, str, str]] = {
    "PQG-TLS-001": (
        "ClassicalKeyExchangeFallback (HIGH)",
        "Endpoint negotiated TLS 1.3 with a classical group (such as X25519 or secp256r1) instead of hybrid PQC.",
        "Enable X25519MLKEM768 (0x11EC) in TLS 1.3 server/proxy config and test HelloRetryRequest + >1,440B ClientHello handling.",
    ),
    "PQG-TLS-002": (
        "LegacyTLSVersionFallback (CRITICAL)",
        "Endpoint negotiated TLS 1.2 or older, which cannot negotiate TLS 1.3 hybrid post-quantum key exchange.",
        "Enforce TLSv1.3 minimum and enable X25519MLKEM768 (0x11EC) across load balancers and origins.",
    ),
    "PQG-TLS-003": (
        "PostQuantumHybridNegotiated (NONE)",
        "Endpoint negotiated TLS 1.3 with a post-quantum hybrid key exchange group (such as X25519MLKEM768).",
        "No action required; keep monitoring for classical fallback or middlebox resets.",
    ),
    "PQG-TLS-005": (
        "CertChainWireBudgetExceeded (MEDIUM)",
        "Estimated post-quantum TLS certificate chain exceeds the 10 KB (10,240B) handshake wire budget.",
        "Reduce intermediate chain depth, evaluate ML-DSA-44 vs ML-DSA-65, or adopt Merkle Tree Certificates (MTC).",
    ),
}


def _normalize_rel(file_path: str, root: Path) -> str:
    resolved_root = root.resolve() if root.is_dir() else root.parent.resolve()
    candidate = Path(file_path)
    if candidate.is_absolute():
        try:
            return candidate.resolve().relative_to(resolved_root).as_posix()
        except ValueError:
            return candidate.as_posix()
    try:
        return (Path.cwd() / candidate).resolve().relative_to(resolved_root).as_posix()
    except ValueError:
        return candidate.as_posix().lstrip("./")


def _parse_ignore_line(raw_line: str) -> IgnoreRule | None:
    stripped = raw_line.strip()
    if not stripped or stripped.startswith("#"):
        return None

    parts = stripped.split(":")
    pattern = parts[0].strip()
    if not pattern:
        return None

    algorithm: str | None = None
    line_number: int | None = None
    for qualifier in parts[1:]:
        token = qualifier.strip()
        if not token:
            continue
        if token.isdigit():
            line_number = int(token)
        else:
            algorithm = token
    return IgnoreRule(pattern=pattern, algorithm=algorithm, line_number=line_number)


def load_ignore_rules(ignore_path: Path) -> list[IgnoreRule]:
    if not ignore_path.is_file():
        return []
    rules: list[IgnoreRule] = []
    for line in ignore_path.read_text(encoding="utf-8", errors="replace").splitlines():
        rule = _parse_ignore_line(line)
        if rule is not None:
            rules.append(rule)
    return rules


def find_ignore_file(target: Path, explicit_ignore: str | Path | None = None) -> Path | None:
    if explicit_ignore is not None:
        explicit = Path(explicit_ignore)
        if not explicit.is_file():
            raise FileNotFoundError(f"Ignore file not found: {explicit_ignore}")
        return explicit

    base = target if target.is_dir() else target.parent
    candidate = base / ".pqcignore"
    return candidate if candidate.is_file() else None


def _matches_pattern(rel_path: str, pattern: str) -> bool:
    rel = rel_path.lstrip("./")
    pat = pattern.replace("\\", "/").lstrip("./").rstrip("/")
    if pat.endswith("/**"):
        prefix = pat[:-3]
        return rel == prefix or rel.startswith(prefix + "/")
    if fnmatch(rel, pat):
        return True
    if "/" not in pat and fnmatch(Path(rel).name, pat):
        return True
    return rel.startswith(pat + "/")


def _rule_matches(finding: CryptoFinding, rule: IgnoreRule, root: Path) -> bool:
    rel = _normalize_rel(finding.file_path, root)
    if not _matches_pattern(rel, rule.pattern):
        return False
    if rule.algorithm is not None and finding.algorithm.lower() != rule.algorithm.lower():
        return False
    if rule.line_number is not None and finding.line_number != rule.line_number:
        return False
    return True


def filter_ignored_findings(
    findings: list[CryptoFinding], rules: list[IgnoreRule], root: Path
) -> list[CryptoFinding]:
    if not rules:
        return findings
    return [f for f in findings if not any(_rule_matches(f, r, root) for r in rules)]


def filter_baseline_findings(
    findings: list[CryptoFinding], baseline_path: Path, root: Path
) -> list[CryptoFinding]:
    if not baseline_path.is_file():
        raise FileNotFoundError(f"Baseline CBOM file not found: {baseline_path}")

    payload = json.loads(baseline_path.read_text(encoding="utf-8"))
    exact_counts: Counter[tuple[str, int, str, str]] = Counter()
    loose_counts: Counter[tuple[str, str, str]] = Counter()

    for component in payload.get("components", []):
        alg = str(component.get("name", ""))
        occurrences = component.get("evidence", {}).get("occurrences", [])
        for occ in occurrences:
            norm_loc = _normalize_rel(str(occ.get("location", "")), root)
            line_num = int(occ.get("line", 0))
            symbol = str(occ.get("symbol", ""))
            exact_counts[(norm_loc, line_num, alg, symbol)] += 1
            loose_counts[(norm_loc, alg, symbol)] += 1

    remaining: list[CryptoFinding] = []
    for finding in findings:
        norm_loc = _normalize_rel(finding.file_path, root)
        exact_key = (norm_loc, finding.line_number, finding.algorithm, finding.symbol)
        loose_key = (norm_loc, finding.algorithm, finding.symbol)
        if exact_counts[exact_key] > 0 and loose_counts[loose_key] > 0:
            exact_counts[exact_key] -= 1
            loose_counts[loose_key] -= 1
            continue
        if loose_counts[loose_key] > 0:
            loose_counts[loose_key] -= 1
            continue
        remaining.append(finding)
    return remaining


def meets_fail_threshold(findings: list[CryptoFinding], fail_on: str | None) -> bool:
    if not fail_on or not findings:
        return False
    normalized = fail_on.lower()
    if normalized == "any":
        return bool(findings)
    threshold_rank = _RISK_RANK[QuantumRisk(normalized)]
    return any(_RISK_RANK[f.quantum_risk] >= threshold_rank for f in findings)


def format_rule_explanation(rule_id: str) -> str | None:
    cleaned = rule_id.strip()
    upper = cleaned.upper()
    if upper in _TLS_RULE_DOCS:
        title, summary, action = _TLS_RULE_DOCS[upper]
        return f"{upper}: {title}\nSummary: {summary}\nRemediation: {action}"

    for key, rule in ALGORITHM_RULES.items():
        if key.upper() == upper:
            size_note = _SIZE_NOTES.get(key, "")
            lines = [
                f"{rule.algorithm} ({rule.primitive_type.value}, risk={rule.quantum_risk.value})",
                f"Recommendation: {rule.recommendation}",
            ]
            if size_note:
                lines.append(f"Wire/Size Note: {size_note}")
            return "\n".join(lines)
    return None
