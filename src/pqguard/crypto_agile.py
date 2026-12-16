from dataclasses import dataclass
import importlib
from typing import Any


@dataclass(frozen=True)
class CryptoAgileHandle:
    algorithm: str
    kind: str
    backend: str
    provider: Any


def create_kem(
    algorithm: str = "ML-KEM-768",
    *,
    prefer: str = "openssl35",
    fallback: str = "liboqs",
) -> CryptoAgileHandle:
    for backend in (prefer, fallback):
        if backend == "liboqs":
            try:
                oqs = importlib.import_module("oqs")
                return CryptoAgileHandle(
                    algorithm=algorithm,
                    kind="kem",
                    backend="liboqs",
                    provider=oqs.KeyEncapsulation(algorithm),
                )
            except ImportError:
                continue
        if backend == "openssl35":
            try:
                ssl = importlib.import_module("ssl")
                if "3.5" in ssl.OPENSSL_VERSION:
                    return CryptoAgileHandle(
                        algorithm=algorithm,
                        kind="kem",
                        backend="openssl35",
                        provider=ssl.OPENSSL_VERSION,
                    )
            except ImportError:
                continue
    raise RuntimeError(
        f"No PQC KEM runtime backend available for {algorithm} (tried {prefer}, {fallback})."
    )


def create_sig(
    algorithm: str = "ML-DSA-65",
    *,
    prefer: str = "openssl35",
    fallback: str = "liboqs",
) -> CryptoAgileHandle:
    for backend in (prefer, fallback):
        if backend == "liboqs":
            try:
                oqs = importlib.import_module("oqs")
                return CryptoAgileHandle(
                    algorithm=algorithm,
                    kind="sig",
                    backend="liboqs",
                    provider=oqs.Signature(algorithm),
                )
            except ImportError:
                continue
        if backend == "openssl35":
            try:
                ssl = importlib.import_module("ssl")
                if "3.5" in ssl.OPENSSL_VERSION:
                    return CryptoAgileHandle(
                        algorithm=algorithm,
                        kind="sig",
                        backend="openssl35",
                        provider=ssl.OPENSSL_VERSION,
                    )
            except ImportError:
                continue
    raise RuntimeError(
        f"No PQC signature runtime backend available for {algorithm} (tried {prefer}, {fallback})."
    )
