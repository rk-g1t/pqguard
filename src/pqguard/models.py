from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Language(str, Enum):
    PYTHON = "python"
    C = "c"
    CPP = "cpp"
    RUST = "rust"
    GO = "go"
    JAVASCRIPT = "javascript"
    TYPESCRIPT = "typescript"
    JAVA = "java"
    CONFIG = "config"


class PrimitiveType(str, Enum):
    PKE = "pke"
    SIGNATURE = "signature"
    KEY_AGREE = "key-agree"
    HASH = "hash"
    KEM = "kem"
    UNKNOWN = "unknown"
    OTHER = "other"


class QuantumRisk(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    NONE = "none"


class ExposureLevel(str, Enum):
    PUBLIC = "public"
    INTERNAL = "internal"
    AIRGAPPED = "airgapped"


@dataclass(frozen=True)
class IgnoreRule:
    pattern: str
    algorithm: str | None = None
    line_number: int | None = None


@dataclass(frozen=True)
class EnvelopeContext:
    strong_ciphers: tuple[str, ...] = ()
    weak_ciphers: tuple[str, ...] = ()
    has_asymmetric_encryption: bool = False


@dataclass(frozen=True)
class CryptoFinding:
    file_path: str
    line_number: int
    language: Language
    algorithm: str
    primitive_type: PrimitiveType
    quantum_risk: QuantumRisk
    symbol: str
    recommendation: str
    envelope_context: EnvelopeContext = field(default_factory=EnvelopeContext)


@dataclass
class CBOMReport:
    target_path: str
    findings: list[CryptoFinding] = field(default_factory=list)
    quantum_risk_score: float = 0.0
    bom_json: dict[str, Any] = field(default_factory=dict)
    exposure: ExposureLevel = ExposureLevel.PUBLIC
    data_lifetime_years: int = 10
    schema_version: str = "1.6"


class ProbeSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    NONE = "none"


class ProbeStatus(str, Enum):
    NEGOTIATED = "negotiated"
    SUPPORTED = "supported"
    CLASSICAL_FALLBACK = "classical_fallback"
    INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True)
class CertChainBudget:
    signature_algorithm: str
    chain_certs: int
    classical_bytes: int
    estimated_pqc_bytes: int
    delta_bytes: int
    bloat_risk: bool
    threshold_bytes: int = 10240


@dataclass(frozen=True)
class TLSProbeResult:
    host: str
    port: int
    tls_version: str
    negotiated_group: str
    cipher_suite: str
    pqc_hybrid_supported: bool
    classical_fallback_detected: bool
    severity: ProbeSeverity
    protocol: str = "tls"
    status: ProbeStatus | None = None
    client_hello_bytes: int = 0
    mtu_exceeded: bool = False
    hello_retry_requested: bool = False
    supported_groups: tuple[str, ...] = ()
    error: str | None = None
    classical_cert_chain_bytes: int = 0
    estimated_pqc_cert_chain_bytes: int = 0
    cert_chain_bloat_risk: bool = False
    signature_algorithm: str = "unknown"
    mtc_supported: bool = False
    mtc_mode: str = "none"
    trust_anchor_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.status is None:
            resolved = (
                ProbeStatus.NEGOTIATED
                if self.pqc_hybrid_supported
                else ProbeStatus.CLASSICAL_FALLBACK
            )
            object.__setattr__(self, "status", resolved)


@dataclass
class SARIFReport:
    target: str
    results: list[TLSProbeResult] = field(default_factory=list)
    sarif_json: dict[str, Any] = field(default_factory=dict)


class MigrationConfidence(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class MigrationClassification(str, Enum):
    KEY_REWRAP_ELIGIBLE = "KEY_REWRAP_ELIGIBLE"
    FULL_REENCRYPT_REQUIRED = "FULL_REENCRYPT_REQUIRED"
    ASYMMETRIC_KEY_EXCHANGE = "ASYMMETRIC_KEY_EXCHANGE"
    SIGNATURE_MIGRATION = "SIGNATURE_MIGRATION"
    HASH_MIGRATION = "HASH_MIGRATION"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class VerificationResult:
    passed: bool
    syntax_ok: bool
    rescan_remaining: int
    secrets_redacted: bool
    test_exit_code: int | None = None
    rolled_back: bool = False
    errors: tuple[str, ...] = ()


@dataclass
class MigrationPatch:
    file_path: str
    line_number: int
    original_primitive: str
    target_pqc_algorithm: str
    unified_diff: str
    confidence: MigrationConfidence
    warnings: list[str] = field(default_factory=list)
    classification: MigrationClassification = MigrationClassification.SIGNATURE_MIGRATION
    symmetric_ciphers: list[str] = field(default_factory=list)


@dataclass
class MigrationPlan:
    findings_analyzed: int
    patches: list[MigrationPatch] = field(default_factory=list)
    skipped_findings: list[CryptoFinding] = field(default_factory=list)
    wire_warnings: list[str] = field(default_factory=list)
    abstained_findings: list[CryptoFinding] = field(default_factory=list)
    mode: str = "direct"
    verification: VerificationResult | None = None


@dataclass
class DashboardSummary:
    target_path: str
    probed_hosts: list[str] = field(default_factory=list)
    quantum_risk_score: float = 0.0
    total_findings: int = 0
    high_risk_count: int = 0
    tls_hybrid_count: int = 0
    patchable_count: int = 0
    cbom_report: CBOMReport | None = None
    sarif_report: SARIFReport | None = None
    migration_plan: MigrationPlan | None = None
    service: str = "default"
    owner: str = "unassigned"


@dataclass(frozen=True)
class FleetRepoSummary:
    repo: str
    owner: str
    service: str
    quantum_risk_score: float
    total_findings: int
    critical_findings: int
    high_findings: int
    algorithms: dict[str, int] = field(default_factory=dict)
    probe_endpoints: int = 0
    pqc_hybrid_endpoints: int = 0
    classical_fallback_endpoints: int = 0
    inconclusive_endpoints: int = 0
    cert_bloat_endpoints: int = 0


@dataclass
class FleetReport:
    generated_at: str
    repos: list[FleetRepoSummary] = field(default_factory=list)
    total_repos: int = 0
    total_findings: int = 0
    average_risk_score: float = 0.0
    max_risk_score: float = 0.0
    total_probe_endpoints: int = 0
    pqc_ready_endpoints: int = 0
    classical_fallback_endpoints: int = 0
    algorithms_by_count: dict[str, int] = field(default_factory=dict)
    owners: dict[str, dict[str, Any]] = field(default_factory=dict)


@dataclass(frozen=True)
class KMSFinding:
    provider: str
    resource_id: str
    algorithm: str
    quantum_risk: QuantumRisk
    pqc_ready: bool
    detail: str
    recommendation: str
    source: str


@dataclass(frozen=True)
class IaCDriftFinding:
    resource: str
    expected_policy: str
    actual_policy: str
    drifted: bool
    quantum_risk: QuantumRisk
    detail: str
    recommendation: str


@dataclass
class KMSAuditReport:
    target: str
    kms_findings: list[KMSFinding] = field(default_factory=list)
    drift_findings: list[IaCDriftFinding] = field(default_factory=list)
    total_resources: int = 0
    pqc_ready_count: int = 0
    vulnerable_count: int = 0
    drift_count: int = 0
