"""Hybrid key encapsulation: ML-KEM combined with an elliptic curve, so an
attacker has to break both. The curve is an extra and no replacement for
ML-KEM: in December 2026 NIST deprecated curves smaller than 384 bits.

``ML_KEM_768_X25519`` is X-Wing. ``ML_KEM_768_P256`` and ``ML_KEM_1024_P384``
use the NIST curves. All three follow Internet-Drafts, not finished standards:
see the classes.

As with ML-KEM, secrets cross from Rust into immutable Python ``bytes`` that
cannot be wiped (secret key and shared secret).
"""

from typing import Optional, Union, cast

from . import _pykyber, _rfc9935
from ._deprecation import _warn_p256_once
from ._mlkem import ML_KEM_768, ML_KEM_1024, _Key, _MlKem
from ._types import HybridEncapsulationResult, HybridKeypair, MlKemEncapsulationResult
from ._validation import _validate_ml_kem_bytes, _validate_ml_kem_seed

_X25519_BYTES = 32  # scalars and u-coordinates (RFC 7748 section 5)
_SEED_BYTES = 32  # the decapsulation key of every hybrid here
_P256_POINT_BYTES = 65  # uncompressed point: 04 || x || y, 32 bytes each
_P384_POINT_BYTES = 97  # the same with 48-byte coordinates
_NIST_CURVES_SPEC = "draft-irtf-cfrg-concrete-hybrid-kems-04"


class _Hybrid(_MlKem):
    """Shared behaviour of the hybrids: the secret key is a 32-byte seed."""

    SPEC: str
    SECRET_KEY_SIZE = _SEED_BYTES
    SEED_SIZE = _SEED_BYTES  # the seed is the secret key

    _keypair_type = HybridKeypair
    _result_type = HybridEncapsulationResult

    def __new__(cls, seed: Optional[bytes] = None) -> HybridKeypair:  # type: ignore[misc]
        """Generate a new key pair, or rebuild one from its 32-byte secret key.

        ``seed`` is the secret key itself: passing ``seed=kp.secret_key`` to
        the class of ``kp`` gives the same pair again.
        """
        seed = _validate_ml_kem_seed(seed, cls.SEED_SIZE, cls.ALGORITHM)
        public_key, secret_key = cls._keygen(seed)
        return cls._keypair_type(cls, public_key, secret_key)

    @classmethod
    def from_keys(cls, public_key: _Key, secret_key: _Key) -> HybridKeypair:
        """Create a Keypair object from existing public and secret keys.

        The public key is derived again from the secret key and compared, so a
        pair that does not belong together raises ``KeyPairMismatchError``.
        There is no way in from separate ML-KEM or curve keys.
        """
        return cast(HybridKeypair, super().from_keys(public_key, secret_key))


class ML_KEM_768_X25519(_Hybrid):
    """X-Wing: ML-KEM-768 and X25519 combined into one KEM.

    This is X-Wing as in ``SPEC``, an Internet-Draft that is not an RFC yet.
    If the final document changes, keys and ciphertexts made by this class
    will not work with it.

    It is not the TLS group ``X25519MLKEM768`` (RFC 10024), which is the
    class ``TLS_X25519_ML_KEM_768``. The key and ciphertext sizes are the same
    there, but the shared secret is derived differently.

    The secret key is a 32-byte seed. Only the finished 32-byte shared secret
    is returned; the ML-KEM and X25519 parts are not available separately.

    Keys can be stored in the PKCS#8 and SubjectPublicKeyInfo files of
    ``SPEC`` section 5.8, which change with the draft like everything else.
    """

    ALGORITHM = "X-Wing"
    SPEC = "draft-connolly-cfrg-xwing-kem-11"
    PUBLIC_KEY_SIZE = ML_KEM_768.PUBLIC_KEY_SIZE + _X25519_BYTES  # pk_M || pk_X
    CIPHERTEXT_SIZE = ML_KEM_768.CIPHERTEXT_SIZE + _X25519_BYTES  # ct_M || ct_X

    _OID = "1.3.6.1.4.1.62253.25722"  # id-XWing (SPEC section 5.8)
    _keygen = staticmethod(_pykyber._ml_kem_768_x25519_keygen)
    _encaps = staticmethod(_pykyber._ml_kem_768_x25519_encaps)
    _decaps = staticmethod(_pykyber._ml_kem_768_x25519_decaps)
    _check_keypair = staticmethod(_pykyber._ml_kem_768_x25519_check_keypair)

    @classmethod
    def to_pkcs8(cls, secret_key: _Key, *, pem: bool = False) -> bytes:
        """The secret key as PKCS#8 (``SPEC`` section 5.8.2): DER, or PEM with ``pem=True``.

        The file holds the 32-byte secret key as it is. The result is as
        secret as the key.
        """
        method = cls.ALGORITHM + ".to_pkcs8"
        secret_key = _validate_ml_kem_bytes(secret_key, "secret_key", cls.ALGORITHM, cls.SECRET_KEY_SIZE, method)
        der = _rfc9935.one_asymmetric_key(cls._OID, secret_key)
        return _rfc9935.pem(_rfc9935.PRIVATE_KEY, der) if pem else der

    @classmethod
    def from_pkcs8(cls, data: _rfc9935.Data) -> HybridKeypair:
        """A key pair from a PKCS#8 private key (``SPEC`` section 5.8.2): DER bytes, or PEM as str or bytes.

        Raises ``InvalidInputError`` for anything that is not such a key with
        the OID of X-Wing.
        """
        method = cls.ALGORITHM + ".from_pkcs8"
        der = _rfc9935.to_der(data, _rfc9935.PRIVATE_KEY, method)
        return cls(_rfc9935.parse_raw_private_key(der, cls._OID, cls.SECRET_KEY_SIZE, method))

    @classmethod
    def to_spki(cls, public_key: _Key, *, pem: bool = False) -> bytes:
        """The public key as a SubjectPublicKeyInfo (``SPEC`` section 5.8.1): DER, or PEM with ``pem=True``."""
        method = cls.ALGORITHM + ".to_spki"
        public_key = _validate_ml_kem_bytes(public_key, "public_key", cls.ALGORITHM, cls.PUBLIC_KEY_SIZE, method)
        der = _rfc9935.public_key_der(cls._OID, public_key)
        return _rfc9935.pem(_rfc9935.PUBLIC_KEY, der) if pem else der

    @classmethod
    def from_spki(cls, data: _rfc9935.Data) -> bytes:
        """The raw public key of a SubjectPublicKeyInfo (``SPEC`` section 5.8.1): DER bytes, or PEM as str or bytes.

        Raises ``InvalidInputError`` for anything that is not such a key with
        the OID of X-Wing.
        """
        method = cls.ALGORITHM + ".from_spki"
        der = _rfc9935.to_der(data, _rfc9935.PUBLIC_KEY, method)
        return _rfc9935.parse_public_key(der, cls._OID, cls.PUBLIC_KEY_SIZE, method)


class _NistCurveHybrid(_Hybrid):
    """Shared behaviour of the two hybrids on NIST curves."""

    SPEC = _NIST_CURVES_SPEC

    @classmethod
    def decapsulate(cls, ciphertext: Union[bytes, MlKemEncapsulationResult], secret_key: _Key) -> bytes:
        """Decapsulate a shared secret using ciphertext and secret key (no keypair needed).

        The last part of the ciphertext is a curve point. If it is not a point
        on the curve, this raises ``DecapsulationError``. Any other ciphertext
        of the right size that was not made for this key does not raise: it
        yields a different, pseudorandom secret.
        """
        return super().decapsulate(ciphertext, secret_key)


class ML_KEM_768_P256(_NistCurveHybrid):
    """ML-KEM-768 and ECDH on P-256 combined into one KEM (``MLKEM768-P256``).

    It follows ``SPEC``, an Internet-Draft that is not an RFC yet and is still
    being revised. If a later version changes the algorithm, keys and
    ciphertexts made by this class will not work with it.

    It is not the TLS group ``SecP256r1MLKEM768`` (RFC 10024), which is the
    class ``TLS_P256_ML_KEM_768`` and derives its shared secret differently.

    Deprecated: the first new key, or the first use of somebody's public key,
    gives a ``CurveDeprecationWarning``. Reading old data gives none.

    Take it only if the other side needs P-256. NIST deprecated that curve on
    2026-12-30 and disallows it for new keys after 2027, except as one part of
    an approved hybrid, which this class is not. For new keys take
    ``ML_KEM_1024``, a finished standard, or ``ML_KEM_1024_P384`` if you need a
    hybrid: NIST accepts its curve for longer. Neither hybrid is a NIST
    standard. The dates are on
    https://csrc.nist.gov/projects/crypto-transitions/timelines

    The secret key is a 32-byte seed. Only the finished 32-byte shared secret
    is returned; the ML-KEM and P-256 parts are not available separately.
    """

    ALGORITHM = "MLKEM768-P256"
    PUBLIC_KEY_SIZE = ML_KEM_768.PUBLIC_KEY_SIZE + _P256_POINT_BYTES  # ek_PQ || ek_T
    CIPHERTEXT_SIZE = ML_KEM_768.CIPHERTEXT_SIZE + _P256_POINT_BYTES  # ct_PQ || ct_T

    _keygen = staticmethod(_pykyber._ml_kem_768_p256_keygen)
    _encaps = staticmethod(_pykyber._ml_kem_768_p256_encaps)
    _decaps = staticmethod(_pykyber._ml_kem_768_p256_decaps)
    _check_keypair = staticmethod(_pykyber._ml_kem_768_p256_check_keypair)

    def __new__(cls, seed: Optional[bytes] = None) -> HybridKeypair:  # type: ignore[misc]
        """Generate a new key pair, or rebuild one from its 32-byte secret key (``seed``)."""
        if seed is None:  # a seed is the secret key of a pair that exists already
            _warn_p256_once()
        return super().__new__(cls, seed)

    @classmethod
    def encapsulate(cls, public_key: _Key) -> MlKemEncapsulationResult:
        """Encapsulate a shared secret using a public key (no keypair needed)."""
        _warn_p256_once()
        return super().encapsulate(public_key)


class ML_KEM_1024_P384(_NistCurveHybrid):
    """ML-KEM-1024 and ECDH on P-384 combined into one KEM (``MLKEM1024-P384``).

    It follows ``SPEC``, an Internet-Draft that is not an RFC yet and is still
    being revised. If a later version changes the algorithm, keys and
    ciphertexts made by this class will not work with it.

    It is not the TLS group ``SecP384r1MLKEM1024`` (RFC 10024), which is the
    class ``TLS_P384_ML_KEM_1024`` and derives its shared secret differently.

    The secret key is a 32-byte seed. Only the finished 32-byte shared secret
    is returned; the ML-KEM and P-384 parts are not available separately.
    """

    ALGORITHM = "MLKEM1024-P384"
    PUBLIC_KEY_SIZE = ML_KEM_1024.PUBLIC_KEY_SIZE + _P384_POINT_BYTES  # ek_PQ || ek_T
    CIPHERTEXT_SIZE = ML_KEM_1024.CIPHERTEXT_SIZE + _P384_POINT_BYTES  # ct_PQ || ct_T

    _keygen = staticmethod(_pykyber._ml_kem_1024_p384_keygen)
    _encaps = staticmethod(_pykyber._ml_kem_1024_p384_encaps)
    _decaps = staticmethod(_pykyber._ml_kem_1024_p384_decaps)
    _check_keypair = staticmethod(_pykyber._ml_kem_1024_p384_check_keypair)
