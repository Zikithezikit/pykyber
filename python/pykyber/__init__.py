"""Kyber post-quantum key encapsulation."""





from ._error import (
    AlgorithmMismatchError,
    DecapsulationError,
    InvalidDecapsulationKeyError,
    InvalidEncapsulationKeyError,
    InvalidInputError,
    KeyPairMismatchError,
    KyberError,
    MessageLimitReachedError,
    OpenError,
    RandomnessError,
)
from ._deprecation import CurveDeprecationWarning, KyberDeprecationWarning
from ._mlkem import ML_KEM_512, ML_KEM_768, ML_KEM_1024
from ._hybrid import ML_KEM_768_P256, ML_KEM_768_X25519, ML_KEM_1024_P384
from ._tls import TLS_P256_ML_KEM_768, TLS_P384_ML_KEM_1024, TLS_X25519_ML_KEM_768
from ._types import (
    HybridEncapsulationResult,
    HybridKeypair,
    MlKemEncapsulationResult,
    MlKemKeypair,
    TlsEncapsulationResult,
    TlsKeypair,
)
from ._kyber import Kyber768, Kyber512, Kyber1024
from ._validation import _validate_encapsulate, _validate_decapsulate, _validate_keypair

__all__ = [
    "Kyber512",
    "Kyber768",
    "Kyber1024",
    "ML_KEM_512",
    "ML_KEM_768",
    "ML_KEM_1024",
    "ML_KEM_768_X25519",
    "ML_KEM_768_P256",
    "ML_KEM_1024_P384",
    "TLS_X25519_ML_KEM_768",
    "TLS_P256_ML_KEM_768",
    "TLS_P384_ML_KEM_1024",
    "MlKemKeypair",
    "MlKemEncapsulationResult",
    "HybridKeypair",
    "HybridEncapsulationResult",
    "TlsKeypair",
    "TlsEncapsulationResult",
    "KyberError",
    "KyberDeprecationWarning",
    "CurveDeprecationWarning",
    "AlgorithmMismatchError",
    "DecapsulationError",
    "InvalidDecapsulationKeyError",
    "InvalidEncapsulationKeyError",
    "InvalidInputError",
    "KeyPairMismatchError",
    "MessageLimitReachedError",
    "OpenError",
    "RandomnessError",
    "hpke",
]

from . import _pykyber, hpke

# Compiled into the extension, so it is the version of the code that runs.
__version__: str = _pykyber.__version__

_generate_keypair = _validate_keypair(_pykyber._generate_keypair)
_encapsulate = _validate_encapsulate(_pykyber._encapsulate, 1184, "_generate_keypair")
_decapsulate = _validate_decapsulate(_pykyber._decapsulate, 1088, "_generate_keypair")
_keypair_512 = _validate_keypair(_pykyber._keypair_512)
_keypair_768 = _validate_keypair(_pykyber._keypair_768)
_keypair_1024 = _validate_keypair(_pykyber._keypair_1024)
_encapsulate_512 = _validate_encapsulate(_pykyber._encapsulate_512, Kyber512.PUBLIC_KEY_SIZE, "_encapsulate_512")
_encapsulate_768 = _validate_encapsulate(_pykyber._encapsulate_768, Kyber768.PUBLIC_KEY_SIZE, "_encapsulate_768")
_encapsulate_1024 = _validate_encapsulate(_pykyber._encapsulate_1024, Kyber1024.PUBLIC_KEY_SIZE, "_encapsulate_1024")
_decapsulate_512 = _validate_decapsulate(_pykyber._decapsulate_512, Kyber512.CIPHERTEXT_SIZE, "_decapsulate_512")
_decapsulate_768 = _validate_decapsulate(_pykyber._decapsulate_768, Kyber768.CIPHERTEXT_SIZE, "_decapsulate_768")
_decapsulate_1024 = _validate_decapsulate(_pykyber._decapsulate_1024, Kyber1024.CIPHERTEXT_SIZE, "_decapsulate_1024")
