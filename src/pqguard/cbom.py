import json
from collections import Counter, defaultdict
from typing import Any

from cyclonedx.model import Property
from cyclonedx.model.bom import Bom, BomMetaData
from cyclonedx.model.component import Component, ComponentType
from cyclonedx.model.component_evidence import ComponentEvidence, Occurrence
from cyclonedx.model.crypto import (
    AlgorithmProperties,
    CertificateProperties,
    CryptoAssetType,
    CryptoPrimitive,
    CryptoProperties,
)
from cyclonedx.model.tool import ToolRepository
from cyclonedx.output.json import JsonV1Dot6, JsonV1Dot7

from pqguard import __version__
from pqguard.models import CBOMReport, CryptoFinding, ExposureLevel, PrimitiveType
from pqguard.rules import (
    ALGORITHM_RULES,
    EXPOSURE_MULTIPLIERS,
    NIST_QUANTUM_SECURITY_LEVELS,
    PRIMITIVE_HNDL_MULTIPLIERS,
    data_lifetime_multiplier,
)

_PRIMITIVE_MAP: dict[PrimitiveType, CryptoPrimitive] = {
    PrimitiveType.PKE: CryptoPrimitive.PKE,
    PrimitiveType.SIGNATURE: CryptoPrimitive.SIGNATURE,
    PrimitiveType.KEY_AGREE: CryptoPrimitive.KEY_AGREE,
    PrimitiveType.HASH: CryptoPrimitive.HASH,
    PrimitiveType.KEM: CryptoPrimitive.KEM,
    PrimitiveType.UNKNOWN: CryptoPrimitive.UNKNOWN,
    PrimitiveType.OTHER: CryptoPrimitive.OTHER,
}


def compute_quantum_risk_score(
    findings: list[CryptoFinding],
    *,
    exposure: ExposureLevel | str = ExposureLevel.PUBLIC,
    data_lifetime_years: int | float = 10,
) -> float:
    resolved_exposure = (
        exposure if isinstance(exposure, ExposureLevel) else ExposureLevel(exposure)
    )
    lifetime_factor = data_lifetime_multiplier(data_lifetime_years)
    if not findings:
        return 0.0

    exposure_factor = EXPOSURE_MULTIPLIERS[resolved_exposure]
    seen_counts: Counter[str] = Counter()
    total = 0.0
    for finding in findings:
        rule = ALGORITHM_RULES.get(finding.algorithm)
        if rule is None:
            continue
        repeat_decay = 1.0 / (1.0 + 0.15 * seen_counts[finding.algorithm])
        seen_counts[finding.algorithm] += 1
        hndl_factor = PRIMITIVE_HNDL_MULTIPLIERS[finding.primitive_type]
        if finding.envelope_context.has_asymmetric_encryption:
            hndl_factor *= 1.1
        total += (
            rule.risk_weight
            * hndl_factor
            * exposure_factor
            * lifetime_factor
            * repeat_decay
        )
    return round(min(100.0, total), 2)


def build_cbom_report(
    target_path: str,
    findings: list[CryptoFinding],
    *,
    exposure: ExposureLevel | str = ExposureLevel.PUBLIC,
    data_lifetime_years: int = 10,
    schema_version: str = "1.6",
) -> CBOMReport:
    if schema_version not in {"1.6", "1.7"}:
        raise ValueError(f"Unsupported CycloneDX schema version: {schema_version}")
    resolved_exposure = (
        exposure if isinstance(exposure, ExposureLevel) else ExposureLevel(exposure)
    )
    risk_score = compute_quantum_risk_score(
        findings,
        exposure=resolved_exposure,
        data_lifetime_years=data_lifetime_years,
    )
    grouped: dict[tuple[str, PrimitiveType], list[CryptoFinding]] = defaultdict(list)
    for finding in findings:
        grouped[(finding.algorithm, finding.primitive_type)].append(finding)

    components: list[Component] = []
    for (algorithm, primitive_type), group in sorted(grouped.items(), key=lambda x: x[0][0]):
        sample = group[0]
        occurrences = [
            Occurrence(
                location=f.file_path,
                line=f.line_number,
                symbol=f.symbol,
            )
            for f in group
        ]
        languages = ",".join(sorted({f.language.value for f in group}))
        nist_level = NIST_QUANTUM_SECURITY_LEVELS.get(algorithm, 0)
        component = Component(
            name=algorithm,
            type=ComponentType.CRYPTOGRAPHIC_ASSET,
            bom_ref=f"crypto-{algorithm.lower()}-{primitive_type.value}",
            crypto_properties=CryptoProperties(
                asset_type=CryptoAssetType.ALGORITHM,
                algorithm_properties=AlgorithmProperties(
                    primitive=_PRIMITIVE_MAP[primitive_type],
                    parameter_set_identifier=algorithm if nist_level > 0 else None,
                    nist_quantum_security_level=nist_level,
                ),
            ),
            evidence=ComponentEvidence(occurrences=occurrences),
            properties=[
                Property(name="pqguard:quantum_risk", value=sample.quantum_risk.value),
                Property(name="pqguard:languages", value=languages),
                Property(name="pqguard:recommendation", value=sample.recommendation),
            ],
        )
        components.append(component)

        cert_occurrences = [
            Occurrence(
                location=f.file_path,
                line=f.line_number,
                symbol=f.symbol,
            )
            for f in group
            if f.symbol.startswith("x509:")
        ]
        if cert_occurrences:
            components.append(
                Component(
                    name=f"{algorithm}-certificate",
                    type=ComponentType.CRYPTOGRAPHIC_ASSET,
                    bom_ref=f"cert-{algorithm.lower()}-{primitive_type.value}",
                    crypto_properties=CryptoProperties(
                        asset_type=CryptoAssetType.CERTIFICATE,
                        certificate_properties=CertificateProperties(
                            certificate_format="X.509",
                        ),
                    ),
                    evidence=ComponentEvidence(occurrences=cert_occurrences),
                    properties=[
                        Property(name="pqguard:quantum_risk", value=sample.quantum_risk.value),
                        Property(name="pqguard:languages", value=languages),
                    ],
                )
            )

    bom = Bom(
        metadata=BomMetaData(
            tools=ToolRepository(
                components=[
                    Component(
                        name="pqguard",
                        version=__version__,
                        type=ComponentType.APPLICATION,
                    )
                ]
            ),
            properties=[
                Property(name="pqguard:target_path", value=target_path),
                Property(name="pqguard:quantum_risk_score", value=str(risk_score)),
                Property(name="pqguard:finding_count", value=str(len(findings))),
                Property(name="pqguard:exposure", value=resolved_exposure.value),
                Property(
                    name="pqguard:data_lifetime_years",
                    value=str(data_lifetime_years),
                ),
            ],
        ),
        components=components,
    )

    formatter_cls = JsonV1Dot7 if schema_version == "1.7" else JsonV1Dot6
    bom_json: dict[str, Any] = json.loads(formatter_cls(bom).output_as_string())
    return CBOMReport(
        target_path=target_path,
        findings=findings,
        quantum_risk_score=risk_score,
        bom_json=bom_json,
        exposure=resolved_exposure,
        data_lifetime_years=data_lifetime_years,
        schema_version=schema_version,
    )
