import json
from collections import defaultdict
from typing import Any

from cyclonedx.model import Property
from cyclonedx.model.bom import Bom, BomMetaData
from cyclonedx.model.component import Component, ComponentType
from cyclonedx.model.component_evidence import ComponentEvidence, Occurrence
from cyclonedx.model.crypto import (
    AlgorithmProperties,
    CryptoAssetType,
    CryptoPrimitive,
    CryptoProperties,
)
from cyclonedx.model.tool import ToolRepository
from cyclonedx.output.json import JsonV1Dot6

from pqguard import __version__
from pqguard.models import CBOMReport, CryptoFinding, PrimitiveType
from pqguard.rules import ALGORITHM_RULES

_PRIMITIVE_MAP: dict[PrimitiveType, CryptoPrimitive] = {
    PrimitiveType.PKE: CryptoPrimitive.PKE,
    PrimitiveType.SIGNATURE: CryptoPrimitive.SIGNATURE,
    PrimitiveType.KEY_AGREE: CryptoPrimitive.KEY_AGREE,
    PrimitiveType.HASH: CryptoPrimitive.HASH,
    PrimitiveType.KEM: CryptoPrimitive.KEM,
    PrimitiveType.UNKNOWN: CryptoPrimitive.UNKNOWN,
    PrimitiveType.OTHER: CryptoPrimitive.OTHER,
}


def compute_quantum_risk_score(findings: list[CryptoFinding]) -> float:
    if not findings:
        return 0.0
    total = sum(
        ALGORITHM_RULES[f.algorithm].risk_weight
        for f in findings
        if f.algorithm in ALGORITHM_RULES
    )
    return round(min(100.0, total), 2)


def build_cbom_report(target_path: str, findings: list[CryptoFinding]) -> CBOMReport:
    risk_score = compute_quantum_risk_score(findings)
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
        component = Component(
            name=algorithm,
            type=ComponentType.CRYPTOGRAPHIC_ASSET,
            bom_ref=f"crypto-{algorithm.lower()}-{primitive_type.value}",
            crypto_properties=CryptoProperties(
                asset_type=CryptoAssetType.ALGORITHM,
                algorithm_properties=AlgorithmProperties(
                    primitive=_PRIMITIVE_MAP[primitive_type],
                    nist_quantum_security_level=0,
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
            ],
        ),
        components=components,
    )

    bom_json: dict[str, Any] = json.loads(JsonV1Dot6(bom).output_as_string())
    return CBOMReport(
        target_path=target_path,
        findings=findings,
        quantum_risk_score=risk_score,
        bom_json=bom_json,
    )
