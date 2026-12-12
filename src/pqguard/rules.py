from dataclasses import dataclass

from pqguard.models import PrimitiveType, QuantumRisk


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
}
