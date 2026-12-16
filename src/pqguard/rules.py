from dataclasses import dataclass

from pqguard.models import ExposureLevel, PrimitiveType, QuantumRisk

EXPOSURE_MULTIPLIERS: dict[ExposureLevel, float] = {
    ExposureLevel.PUBLIC: 1.0,
    ExposureLevel.INTERNAL: 0.65,
    ExposureLevel.AIRGAPPED: 0.30,
}

PRIMITIVE_HNDL_MULTIPLIERS: dict[PrimitiveType, float] = {
    PrimitiveType.PKE: 1.25,
    PrimitiveType.KEM: 1.25,
    PrimitiveType.KEY_AGREE: 1.25,
    PrimitiveType.SIGNATURE: 0.85,
    PrimitiveType.HASH: 0.75,
    PrimitiveType.UNKNOWN: 0.65,
    PrimitiveType.OTHER: 0.65,
}


def data_lifetime_multiplier(years: int | float) -> float:
    if years < 0:
        raise ValueError("data_lifetime_years must be non-negative")
    if years <= 10:
        return 0.2 + 0.08 * years
    return min(1.5, 1.0 + 0.025 * (years - 10.0))


@dataclass(frozen=True)
class AlgorithmRule:
    algorithm: str
    primitive_type: PrimitiveType
    quantum_risk: QuantumRisk
    recommendation: str
    risk_weight: float


ALGORITHM_RULES: dict[str, AlgorithmRule] = {
    "RSA": AlgorithmRule(
        algorithm="RSA",
        primitive_type=PrimitiveType.PKE,
        quantum_risk=QuantumRisk.CRITICAL,
        recommendation="Migrate RSA key encapsulation to ML-KEM (FIPS 203) and signatures to ML-DSA (FIPS 204).",
        risk_weight=10.0,
    ),
    "ECDSA": AlgorithmRule(
        algorithm="ECDSA",
        primitive_type=PrimitiveType.SIGNATURE,
        quantum_risk=QuantumRisk.CRITICAL,
        recommendation="Migrate ECDSA signatures to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205).",
        risk_weight=10.0,
    ),
    "ECDH": AlgorithmRule(
        algorithm="ECDH",
        primitive_type=PrimitiveType.KEY_AGREE,
        quantum_risk=QuantumRisk.CRITICAL,
        recommendation="Migrate ECDH key agreement to ML-KEM (FIPS 203) hybrid or pure PQC.",
        risk_weight=10.0,
    ),
    "ECC": AlgorithmRule(
        algorithm="ECC",
        primitive_type=PrimitiveType.SIGNATURE,
        quantum_risk=QuantumRisk.CRITICAL,
        recommendation="Migrate ECC primitives to ML-KEM (FIPS 203) or ML-DSA (FIPS 204).",
        risk_weight=9.5,
    ),
    "DSA": AlgorithmRule(
        algorithm="DSA",
        primitive_type=PrimitiveType.SIGNATURE,
        quantum_risk=QuantumRisk.CRITICAL,
        recommendation="Migrate DSA signatures to ML-DSA (FIPS 204).",
        risk_weight=10.0,
    ),
    "EdDSA": AlgorithmRule(
        algorithm="EdDSA",
        primitive_type=PrimitiveType.SIGNATURE,
        quantum_risk=QuantumRisk.CRITICAL,
        recommendation="Migrate Ed25519/Ed448 (EdDSA) signatures to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205).",
        risk_weight=10.0,
    ),
    "DH": AlgorithmRule(
        algorithm="DH",
        primitive_type=PrimitiveType.KEY_AGREE,
        quantum_risk=QuantumRisk.CRITICAL,
        recommendation="Migrate Diffie-Hellman key exchange to ML-KEM (FIPS 203).",
        risk_weight=10.0,
    ),
    "MD5": AlgorithmRule(
        algorithm="MD5",
        primitive_type=PrimitiveType.HASH,
        quantum_risk=QuantumRisk.HIGH,
        recommendation="Replace MD5 with SHA-256 or SHA-3 (SHA3-256) for collision and preimage resistance.",
        risk_weight=7.5,
    ),
    "SHA-1": AlgorithmRule(
        algorithm="SHA-1",
        primitive_type=PrimitiveType.HASH,
        quantum_risk=QuantumRisk.HIGH,
        recommendation="Replace SHA-1 with SHA-256 or SHA-3 (SHA3-256).",
        risk_weight=7.0,
    ),
    "SIDH": AlgorithmRule(
        algorithm="SIDH",
        primitive_type=PrimitiveType.KEM,
        quantum_risk=QuantumRisk.CRITICAL,
        recommendation="Broken PQC scheme (SIDH); migrate immediately to ML-KEM-768 (FIPS 203).",
        risk_weight=10.0,
    ),
    "SIKE": AlgorithmRule(
        algorithm="SIKE",
        primitive_type=PrimitiveType.KEM,
        quantum_risk=QuantumRisk.CRITICAL,
        recommendation="Broken PQC scheme (SIKE); migrate immediately to ML-KEM-768 (FIPS 203).",
        risk_weight=10.0,
    ),
    "KyberDraft": AlgorithmRule(
        algorithm="KyberDraft",
        primitive_type=PrimitiveType.KEM,
        quantum_risk=QuantumRisk.HIGH,
        recommendation="Draft Kyber pre-standard parameter set; upgrade to finalized NIST FIPS 203 (ML-KEM-768 / X25519MLKEM768).",
        risk_weight=7.0,
    ),
    "HashML-DSA": AlgorithmRule(
        algorithm="HashML-DSA",
        primitive_type=PrimitiveType.SIGNATURE,
        quantum_risk=QuantumRisk.LOW,
        recommendation="Prehashed HashML-DSA variant; verify peer and HSM interoperability and standardize on pure ML-DSA (FIPS 204) where feasible.",
        risk_weight=2.0,
    ),
    "UNRESOLVED_CRYPTO": AlgorithmRule(
        algorithm="UNRESOLVED_CRYPTO",
        primitive_type=PrimitiveType.UNKNOWN,
        quantum_risk=QuantumRisk.MEDIUM,
        recommendation="Manual review required: dynamic or unresolved cryptographic algorithm expression cannot be statically verified for PQC readiness.",
        risk_weight=4.0,
    ),
    "LEGACY_TLS_POLICY": AlgorithmRule(
        algorithm="LEGACY_TLS_POLICY",
        primitive_type=PrimitiveType.KEY_AGREE,
        quantum_risk=QuantumRisk.HIGH,
        recommendation="Configure TLS 1.3 with hybrid PQC key exchange (X25519MLKEM768) and disallow legacy TLS 1.0/1.1/1.2 fallback.",
        risk_weight=7.5,
    ),
    "CLASSICAL_CRYPTO_DEP": AlgorithmRule(
        algorithm="CLASSICAL_CRYPTO_DEP",
        primitive_type=PrimitiveType.OTHER,
        quantum_risk=QuantumRisk.MEDIUM,
        recommendation="Inventory classical cryptography dependency and plan upgrade to PQC-capable libraries (liboqs, oqs, OpenSSL 3.5+).",
        risk_weight=5.0,
    ),
    "ML-KEM-512": AlgorithmRule(
        algorithm="ML-KEM-512",
        primitive_type=PrimitiveType.KEM,
        quantum_risk=QuantumRisk.NONE,
        recommendation="NIST FIPS 203 ML-KEM-512 (Level 1); consider ML-KEM-768 for 192-bit/Level 3 confidentiality targets.",
        risk_weight=0.0,
    ),
    "ML-KEM-768": AlgorithmRule(
        algorithm="ML-KEM-768",
        primitive_type=PrimitiveType.KEM,
        quantum_risk=QuantumRisk.NONE,
        recommendation="NIST FIPS 203 ML-KEM-768 (Level 3) meets PQC confidentiality requirements.",
        risk_weight=0.0,
    ),
    "ML-KEM-1024": AlgorithmRule(
        algorithm="ML-KEM-1024",
        primitive_type=PrimitiveType.KEM,
        quantum_risk=QuantumRisk.NONE,
        recommendation="NIST FIPS 203 ML-KEM-1024 (Level 5) meets high-security PQC confidentiality requirements.",
        risk_weight=0.0,
    ),
    "X25519MLKEM768": AlgorithmRule(
        algorithm="X25519MLKEM768",
        primitive_type=PrimitiveType.KEM,
        quantum_risk=QuantumRisk.NONE,
        recommendation="Hybrid X25519MLKEM768 key exchange meets PQC transition requirements.",
        risk_weight=0.0,
    ),
    "ML-DSA-44": AlgorithmRule(
        algorithm="ML-DSA-44",
        primitive_type=PrimitiveType.SIGNATURE,
        quantum_risk=QuantumRisk.NONE,
        recommendation="NIST FIPS 204 ML-DSA-44 (Level 2/1) meets PQC signature requirements.",
        risk_weight=0.0,
    ),
    "ML-DSA-65": AlgorithmRule(
        algorithm="ML-DSA-65",
        primitive_type=PrimitiveType.SIGNATURE,
        quantum_risk=QuantumRisk.NONE,
        recommendation="NIST FIPS 204 ML-DSA-65 (Level 3) meets PQC signature requirements.",
        risk_weight=0.0,
    ),
    "ML-DSA-87": AlgorithmRule(
        algorithm="ML-DSA-87",
        primitive_type=PrimitiveType.SIGNATURE,
        quantum_risk=QuantumRisk.NONE,
        recommendation="NIST FIPS 204 ML-DSA-87 (Level 5) meets PQC signature requirements.",
        risk_weight=0.0,
    ),
    "SLH-DSA-SHA2-128s": AlgorithmRule(
        algorithm="SLH-DSA-SHA2-128s",
        primitive_type=PrimitiveType.SIGNATURE,
        quantum_risk=QuantumRisk.NONE,
        recommendation="NIST FIPS 205 SLH-DSA stateless hash-based signature meets PQC requirements.",
        risk_weight=0.0,
    ),
}

NIST_QUANTUM_SECURITY_LEVELS: dict[str, int] = {
    "ML-KEM-512": 1,
    "ML-KEM-768": 3,
    "ML-KEM-1024": 5,
    "X25519MLKEM768": 3,
    "SecP256r1MLKEM768": 3,
    "SecP384r1MLKEM1024": 5,
    "ML-DSA-44": 1,
    "ML-DSA-65": 3,
    "ML-DSA-87": 5,
    "HashML-DSA": 1,
    "SLH-DSA-SHA2-128s": 1,
    "SLH-DSA-SHA2-128f": 1,
    "SLH-DSA-SHA2-192s": 3,
    "SLH-DSA-SHA2-256s": 5,
}
