"""ML-KEM (FIPS 203) key encapsulation: ML_KEM_512, ML_KEM_768 and ML_KEM_1024.

ML-KEM is not round-3 Kyber. The keys have the same sizes, but the algorithms
differ, so the shared secrets, ciphertexts and keys of the two families are
not interchangeable. Raw ``bytes`` cannot be told apart; the Kyber and ML-KEM
objects can, and an ML-KEM method refuses a Kyber object.

Secrets cross from Rust into immutable Python ``bytes`` objects that cannot be
wiped. Rust zeroizes its own copies, but the ``bytes`` you get back (secret
key, shared secret, seed) stay in memory until the interpreter frees them.
"""

import hmac
from typing import Optional, Union

from . import _pykyber, _rfc9935
from ._error import KeyPairMismatchError
from ._types import MlKemEncapsulationResult, MlKemKeypair
from ._validation import _validate_ml_kem_bytes, _validate_ml_kem_seed

# FIPS 203 section 2.4 and Table 2.
_N = 256  # coefficients per polynomial
_BITS_PER_BYTE = 8
_POLY_BITS = 12  # ByteEncode12 of the keys
_SEED_HALF_BYTES = 32  # d, z, m, rho, H(ek)
_POLY_BYTES = _N * _POLY_BITS // _BITS_PER_BYTE


def _sizes(k: int, du: int, dv: int) -> tuple[int, int, int]:
    """(ek, dk, c) sizes in bytes for the parameters of FIPS 203 Table 2."""
    ek = _POLY_BYTES * k + _SEED_HALF_BYTES  # t-hat || rho
    dk = _POLY_BYTES * k + ek + 2 * _SEED_HALF_BYTES  # dk_PKE || ek || H(ek) || z (Algorithm 16)
    ct = _N * (du * k + dv) // _BITS_PER_BYTE  # c1 || c2 (Algorithm 14)
    return ek, dk, ct


_Key = Union[bytes, MlKemKeypair]


class _MlKem:
    """Shared behaviour of the three parameter sets."""

    ALGORITHM: str
    PUBLIC_KEY_SIZE: int
    SECRET_KEY_SIZE: int
    CIPHERTEXT_SIZE: int
    SHARED_SECRET_SIZE = _SEED_HALF_BYTES
    SEED_SIZE = 2 * _SEED_HALF_BYTES  # d || z

    # The objects handed out; the hybrid classes set their own.
    _keypair_type = MlKemKeypair
    _result_type = MlKemEncapsulationResult
    # The private Rust functions, set per parameter set.
    # (seed) -> (ek, dk, seed) for ML-KEM, (seed) -> (pk, sk) for the hybrids, () -> (pk, sk) for TLS
    _keygen: "staticmethod[..., tuple[bytes, ...]]"
    _encaps: "staticmethod[[bytes], tuple[bytes, bytes]]"
    _decaps: "staticmethod[[bytes, bytes], bytes]"
    _check_keypair: "staticmethod[[bytes, bytes], None]"

    def __new__(cls, seed: Optional[bytes] = None) -> MlKemKeypair:  # type: ignore[misc]
        """Generate a new key pair, optionally from a 64-byte seed ``d || z``.

        The seed is secret: it determines the secret key. Without one, a seed
        is drawn from the operating system. Either way the key pair keeps it
        in ``seed``, as RFC 9935 section 7 recommends.
        """
        seed = _validate_ml_kem_seed(seed, cls.SEED_SIZE, cls.ALGORITHM)
        public_key, secret_key, seed = cls._keygen(seed)
        return cls._keypair_type(cls, public_key, secret_key, seed)

    @classmethod
    def encapsulate(cls, public_key: _Key) -> MlKemEncapsulationResult:
        """Encapsulate a shared secret using a public key (no keypair needed)."""
        method = cls.ALGORITHM + ".encapsulate"
        public_key = _validate_ml_kem_bytes(public_key, "public_key", cls.ALGORITHM, cls.PUBLIC_KEY_SIZE, method)
        ciphertext, shared_secret = cls._encaps(public_key)
        return cls._result_type(cls.ALGORITHM, ciphertext, shared_secret)

    @classmethod
    def decapsulate(cls, ciphertext: Union[bytes, MlKemEncapsulationResult], secret_key: _Key) -> bytes:
        """Decapsulate a shared secret using ciphertext and secret key (no keypair needed).

        A well-formed ciphertext that was not made for this key does not raise:
        it yields a different, pseudorandom secret (implicit rejection).
        """
        method = cls.ALGORITHM + ".decapsulate"
        ciphertext = _validate_ml_kem_bytes(ciphertext, "ciphertext", cls.ALGORITHM, cls.CIPHERTEXT_SIZE, method)
        secret_key = _validate_ml_kem_bytes(secret_key, "secret_key", cls.ALGORITHM, cls.SECRET_KEY_SIZE, method)
        return cls._decaps(ciphertext, secret_key)

    @classmethod
    def from_keys(cls, public_key: _Key, secret_key: _Key) -> MlKemKeypair:
        """Create a Keypair object from existing public and secret keys.

        Runs the checks of FIPS 203 section 7.1 for keys from elsewhere: the
        section 7.2 and 7.3 checks, ``public_key`` against the copy inside
        ``secret_key``, and one encapsulation and decapsulation with fresh
        randomness. The last 32 bytes of the secret key (``z``) cannot be
        checked without the seed; they only change the implicit-rejection secret.

        Raises ``InvalidEncapsulationKeyError``, ``InvalidDecapsulationKeyError``,
        ``KeyPairMismatchError`` or ``RandomnessError``.
        """
        method = cls.ALGORITHM + ".from_keys"
        public_key = _validate_ml_kem_bytes(public_key, "public_key", cls.ALGORITHM, cls.PUBLIC_KEY_SIZE, method)
        secret_key = _validate_ml_kem_bytes(secret_key, "secret_key", cls.ALGORITHM, cls.SECRET_KEY_SIZE, method)
        cls._check_keypair(public_key, secret_key)
        return cls._keypair_type(cls, public_key, secret_key)


class _StandardMlKem(_MlKem):
    """The three ML-KEM parameter sets: ``_MlKem`` plus the key formats of
    RFC 9935. The hybrids built on ``_MlKem`` don't inherit them; X-Wing has
    its own (``_hybrid.py``)."""

    _OID: str  # id-alg-ml-kem-512, -768 or -1024 (RFC 9935 section 3)

    @classmethod
    def to_pkcs8(cls, secret_key: _Key, *, pem: bool = False) -> bytes:
        """The private key as PKCS#8 (RFC 9935 section 6): DER, or PEM with ``pem=True``.

        A key pair that has its seed is written in the seed form, which the
        RFC recommends; every key pair this class generates has one. A key
        pair from ``from_keys``, or raw secret key bytes, is written in the
        expandedKey form. The result is as secret as the key.
        """
        method = cls.ALGORITHM + ".to_pkcs8"
        expanded = _validate_ml_kem_bytes(secret_key, "secret_key", cls.ALGORITHM, cls.SECRET_KEY_SIZE, method)
        if isinstance(secret_key, MlKemKeypair) and secret_key.seed is not None:
            der = _rfc9935.private_key_der(cls._OID, secret_key.seed, None)
        else:
            der = _rfc9935.private_key_der(cls._OID, None, expanded)
        return _rfc9935.pem(_rfc9935.PRIVATE_KEY, der) if pem else der

    @classmethod
    def from_pkcs8(cls, data: _rfc9935.Data) -> MlKemKeypair:
        """A key pair from a PKCS#8 private key (RFC 9935 section 6): DER bytes, or PEM as str or bytes.

        All three forms are read. The seed form gives the keys of the seed.
        In the both form the expanded key must be the one the seed gives (the
        check of RFC 9935 section 8), or ``KeyPairMismatchError`` is raised.
        The expandedKey form goes through the checks of ``from_keys``, among
        them the FIPS 203 section 7.3 hash check that section 8 requires; its
        public key is the copy inside the expanded key, and there is no seed.

        Raises ``InvalidInputError`` for anything that is not such a key with
        the OID of this parameter set.
        """
        method = cls.ALGORITHM + ".from_pkcs8"
        der = _rfc9935.to_der(data, _rfc9935.PRIVATE_KEY, method)
        seed, expanded = _rfc9935.parse_private_key(der, cls._OID, cls.SEED_SIZE, cls.SECRET_KEY_SIZE, method)
        if seed is None:
            assert expanded is not None  # parse_private_key returns one of the two at least
            # dk = dk_PKE || ek || H(ek) || z (FIPS 203 Algorithm 16)
            start = cls.SECRET_KEY_SIZE - cls.PUBLIC_KEY_SIZE - 2 * _SEED_HALF_BYTES
            return cls.from_keys(expanded[start:start + cls.PUBLIC_KEY_SIZE], expanded)
        keypair = cls(seed)
        if expanded is not None and not hmac.compare_digest(keypair.secret_key, expanded):
            raise KeyPairMismatchError(
                f"Invalid private key for {method}: the expanded key is not the one its seed gives "
                f"(RFC 9935 section 8)."
            )
        return keypair

    @classmethod
    def to_spki(cls, public_key: _Key, *, pem: bool = False) -> bytes:
        """The public key as a SubjectPublicKeyInfo (RFC 9935 section 4): DER, or PEM with ``pem=True``."""
        method = cls.ALGORITHM + ".to_spki"
        public_key = _validate_ml_kem_bytes(public_key, "public_key", cls.ALGORITHM, cls.PUBLIC_KEY_SIZE, method)
        der = _rfc9935.public_key_der(cls._OID, public_key)
        return _rfc9935.pem(_rfc9935.PUBLIC_KEY, der) if pem else der

    @classmethod
    def from_spki(cls, data: _rfc9935.Data) -> bytes:
        """The raw public key of a SubjectPublicKeyInfo (RFC 9935 section 4): DER bytes, or PEM as str or bytes.

        Like any public key, it is checked (FIPS 203 section 7.2) when
        ``encapsulate`` uses it. Raises ``InvalidInputError`` for anything that
        is not such a key with the OID of this parameter set.
        """
        method = cls.ALGORITHM + ".from_spki"
        der = _rfc9935.to_der(data, _rfc9935.PUBLIC_KEY, method)
        return _rfc9935.parse_public_key(der, cls._OID, cls.PUBLIC_KEY_SIZE, method)


class ML_KEM_512(_StandardMlKem):
    """ML-KEM-512 (FIPS 203, security category 1)."""

    ALGORITHM = "ML-KEM-512"
    _OID = "2.16.840.1.101.3.4.4.1"
    PUBLIC_KEY_SIZE, SECRET_KEY_SIZE, CIPHERTEXT_SIZE = _sizes(k=2, du=10, dv=4)
    _keygen = staticmethod(_pykyber._mlkem_512_keygen)
    _encaps = staticmethod(_pykyber._mlkem_512_encaps)
    _decaps = staticmethod(_pykyber._mlkem_512_decaps)
    _check_keypair = staticmethod(_pykyber._mlkem_512_check_keypair)


class ML_KEM_768(_StandardMlKem):
    """ML-KEM-768 (FIPS 203, security category 3; NIST's recommended default)."""

    ALGORITHM = "ML-KEM-768"
    _OID = "2.16.840.1.101.3.4.4.2"
    PUBLIC_KEY_SIZE, SECRET_KEY_SIZE, CIPHERTEXT_SIZE = _sizes(k=3, du=10, dv=4)
    _keygen = staticmethod(_pykyber._mlkem_768_keygen)
    _encaps = staticmethod(_pykyber._mlkem_768_encaps)
    _decaps = staticmethod(_pykyber._mlkem_768_decaps)
    _check_keypair = staticmethod(_pykyber._mlkem_768_check_keypair)


class ML_KEM_1024(_StandardMlKem):
    """ML-KEM-1024 (FIPS 203, security category 5)."""

    ALGORITHM = "ML-KEM-1024"
    _OID = "2.16.840.1.101.3.4.4.3"
    PUBLIC_KEY_SIZE, SECRET_KEY_SIZE, CIPHERTEXT_SIZE = _sizes(k=4, du=11, dv=5)
    _keygen = staticmethod(_pykyber._mlkem_1024_keygen)
    _encaps = staticmethod(_pykyber._mlkem_1024_encaps)
    _decaps = staticmethod(_pykyber._mlkem_1024_decaps)
    _check_keypair = staticmethod(_pykyber._mlkem_1024_check_keypair)
