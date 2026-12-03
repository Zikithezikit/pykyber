"""Hybrid key encapsulation: ML-KEM combined with an elliptic curve, so the
shared secret stays safe as long as one of the two holds.

``ML_KEM_768_X25519`` is X-Wing. It follows an Internet-Draft, not a finished
standard: see the class.

As with ML-KEM, secrets cross from Rust into immutable Python ``bytes`` that
cannot be wiped (secret key and shared secret).
"""

from typing import Optional

from . import _pykyber
from ._mlkem import ML_KEM_768, _Key, _MlKem
from ._types import HybridEncapsulationResult, HybridKeypair

_X25519_BYTES = 32  # scalars and u-coordinates (RFC 7748 section 5)
_XWING_SEED_BYTES = 32  # the decapsulation key (draft section 5.1)


class ML_KEM_768_X25519(_MlKem):
    """X-Wing: ML-KEM-768 and X25519 combined into one KEM.

    This is X-Wing as in ``SPEC``, an Internet-Draft that is not an RFC yet.
    If the final document changes, keys and ciphertexts made by this class
    will not work with it.

    It does not interoperate with the TLS group ``X25519MLKEM768``
    (RFC 10024). The key and ciphertext sizes are the same there, but the
    shared secret is derived differently.

    The secret key is a 32-byte seed. Only the finished 32-byte shared secret
    is returned; the ML-KEM and X25519 parts are not available separately.
    """

    ALGORITHM = "X-Wing"
    SPEC = "draft-connolly-cfrg-xwing-kem-11"
    PUBLIC_KEY_SIZE = ML_KEM_768.PUBLIC_KEY_SIZE + _X25519_BYTES  # pk_M || pk_X
    SECRET_KEY_SIZE = _XWING_SEED_BYTES
    CIPHERTEXT_SIZE = ML_KEM_768.CIPHERTEXT_SIZE + _X25519_BYTES  # ct_M || ct_X
    SEED_SIZE = _XWING_SEED_BYTES  # the seed is the secret key

    _keypair_type = HybridKeypair
    _result_type = HybridEncapsulationResult
    _keygen = staticmethod(_pykyber._ml_kem_768_x25519_keygen)
    _encaps = staticmethod(_pykyber._ml_kem_768_x25519_encaps)
    _decaps = staticmethod(_pykyber._ml_kem_768_x25519_decaps)
    _check_keypair = staticmethod(_pykyber._ml_kem_768_x25519_check_keypair)

    def __new__(cls, seed: Optional[bytes] = None) -> HybridKeypair:
        """Generate a new key pair, or rebuild one from its 32-byte secret key.

        ``seed`` is the secret key itself: ``ML_KEM_768_X25519(seed=kp.secret_key)``
        gives the same pair again.
        """
        return super().__new__(cls, seed)

    @classmethod
    def from_keys(cls, public_key: _Key, secret_key: _Key) -> HybridKeypair:
        """Create a Keypair object from existing public and secret keys.

        The public key is derived again from the secret key and compared, so a
        pair that does not belong together raises ``KeyPairMismatchError``.
        There is no way in from separate ML-KEM or X25519 keys.
        """
        return super().from_keys(public_key, secret_key)
