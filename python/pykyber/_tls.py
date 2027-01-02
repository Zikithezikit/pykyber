"""The hybrid key agreements of TLS 1.3 (RFC 10024): ``X25519MLKEM768``,
``SecP256r1MLKEM768`` and ``SecP384r1MLKEM1024``.

The classes are ``TLS_X25519_ML_KEM_768``, ``TLS_P256_ML_KEM_768`` and
``TLS_P384_ML_KEM_1024``, named like the other classes of this package. The
name TLS and the IANA registry use is the class attribute ``ALGORITHM``.

These classes are for writing or testing a TLS 1.3 stack. They are not the
hybrid KEMs ``ML_KEM_768_X25519``, ``ML_KEM_768_P256`` and ``ML_KEM_1024_P384``
and do not interoperate with them, although some sizes are the same.

The shared secret is the two component secrets side by side, exactly as RFC
10024 section 4.3 defines it. It is the input of the TLS 1.3 key schedule,
which hashes it together with the handshake transcript. It is not a key for
anything else: the security of these groups relies on that transcript, so
outside TLS use one of the hybrid KEMs instead.

In TLS terms ``public_key`` is the client's ``key_exchange`` value and
``ciphertext`` the server's. The client makes a key pair, the server calls
``encapsulate`` on the client share, and the client calls ``decapsulate`` on
the server share. Make a new key pair for every handshake.

As with ML-KEM, secrets cross from Rust into immutable Python ``bytes`` that
cannot be wiped (secret key and shared secret).
"""

from typing import Union, cast

from . import _pykyber
from ._hybrid import _P256_POINT_BYTES, _P384_POINT_BYTES, _X25519_BYTES
from ._mlkem import ML_KEM_768, ML_KEM_1024, _Key, _MlKem
from ._types import MlKemEncapsulationResult, TlsEncapsulationResult, TlsKeypair

# An uncompressed point is a tag byte and two coordinates; a private scalar
# and the ECDH shared secret (the x-coordinate) have the size of one.
_P256_COORDINATE_BYTES = (_P256_POINT_BYTES - 1) // 2
_P384_COORDINATE_BYTES = (_P384_POINT_BYTES - 1) // 2


class _TlsGroup(_MlKem):
    """Shared behaviour of the three groups."""

    SPEC = "RFC 10024"
    CODE_POINT: int  # the group's value in the IANA "TLS Supported Groups" registry
    SEED_SIZE = 0  # key shares are never made from a seed

    _keypair_type = TlsKeypair
    _result_type = TlsEncapsulationResult

    def __new__(cls) -> TlsKeypair:  # type: ignore[misc]
        """Generate the client's key share and the private state that goes with it."""
        public_key, secret_key = cls._keygen()
        return cls._keypair_type(cls, public_key, secret_key)

    @classmethod
    def encapsulate(cls, public_key: _Key) -> TlsEncapsulationResult:
        """The server's step: the server share and the shared secret for a client share.

        Raises ``InvalidEncapsulationKeyError`` if the ML-KEM part fails the
        check of FIPS 203 section 7.2, if the curve part is not a point on the
        curve, or if the X25519 shared secret is all zero. TLS answers each of
        these with an ``illegal_parameter`` alert.
        """
        return cast(TlsEncapsulationResult, super().encapsulate(public_key))

    @classmethod
    def decapsulate(cls, ciphertext: Union[bytes, MlKemEncapsulationResult], secret_key: _Key) -> bytes:
        """The client's step: the shared secret for a server share.

        Raises ``DecapsulationError`` if the curve part of the server share is
        not a point on the curve, or if the X25519 shared secret is all zero
        (``illegal_parameter`` in TLS). A changed ML-KEM part does not raise:
        it yields a different secret, and the handshake then fails when the
        Finished messages are checked.
        """
        return super().decapsulate(ciphertext, secret_key)

    @classmethod
    def from_keys(cls, public_key: _Key, secret_key: _Key) -> TlsKeypair:
        """Create a Keypair object from an existing client share and its private state.

        Both halves are checked against each other, so a pair that does not
        belong together raises ``KeyPairMismatchError``. The layout of the
        secret key is PyKyber's own: no document defines one.
        """
        return cast(TlsKeypair, super().from_keys(public_key, secret_key))


class TLS_X25519_ML_KEM_768(_TlsGroup):
    """The TLS 1.3 group ``X25519MLKEM768`` (RFC 10024, code point 4588).

    The ML-KEM-768 part comes first and the X25519 part second, in both key
    shares and in the 64-byte shared secret.

    The shared secret is the raw concatenation for the TLS key schedule, not a
    general-purpose key. This is not ``ML_KEM_768_X25519`` (X-Wing): the key
    shares have the same sizes, the shared secret is another value.
    """

    ALGORITHM = "X25519MLKEM768"  # the IANA name
    CODE_POINT = 4588
    PUBLIC_KEY_SIZE = ML_KEM_768.PUBLIC_KEY_SIZE + _X25519_BYTES  # ek || X25519 share
    CIPHERTEXT_SIZE = ML_KEM_768.CIPHERTEXT_SIZE + _X25519_BYTES  # ct || X25519 share
    SECRET_KEY_SIZE = ML_KEM_768.SECRET_KEY_SIZE + _X25519_BYTES  # dk || X25519 private key
    SHARED_SECRET_SIZE = ML_KEM_768.SHARED_SECRET_SIZE + _X25519_BYTES

    _keygen = staticmethod(_pykyber._tls_x25519_mlkem768_keygen)
    _encaps = staticmethod(_pykyber._tls_x25519_mlkem768_encaps)
    _decaps = staticmethod(_pykyber._tls_x25519_mlkem768_decaps)
    _check_keypair = staticmethod(_pykyber._tls_x25519_mlkem768_check_keypair)


class TLS_P256_ML_KEM_768(_TlsGroup):
    """The TLS 1.3 group ``SecP256r1MLKEM768`` (RFC 10024, code point 4587).

    The P-256 part comes first and the ML-KEM-768 part second, in both key
    shares and in the 64-byte shared secret. The P-256 share is an
    uncompressed point.

    The shared secret is the raw concatenation for the TLS key schedule, not a
    general-purpose key. Never cut it to 32 bytes: the first 32 are the secret
    of the curve alone, without ML-KEM. This is not ``ML_KEM_768_P256``.
    """

    ALGORITHM = "SecP256r1MLKEM768"  # the IANA name
    CODE_POINT = 4587
    PUBLIC_KEY_SIZE = _P256_POINT_BYTES + ML_KEM_768.PUBLIC_KEY_SIZE  # point || ek
    CIPHERTEXT_SIZE = _P256_POINT_BYTES + ML_KEM_768.CIPHERTEXT_SIZE  # point || ct
    SECRET_KEY_SIZE = _P256_COORDINATE_BYTES + ML_KEM_768.SECRET_KEY_SIZE  # scalar || dk
    SHARED_SECRET_SIZE = _P256_COORDINATE_BYTES + ML_KEM_768.SHARED_SECRET_SIZE

    _keygen = staticmethod(_pykyber._tls_secp256r1_mlkem768_keygen)
    _encaps = staticmethod(_pykyber._tls_secp256r1_mlkem768_encaps)
    _decaps = staticmethod(_pykyber._tls_secp256r1_mlkem768_decaps)
    _check_keypair = staticmethod(_pykyber._tls_secp256r1_mlkem768_check_keypair)


class TLS_P384_ML_KEM_1024(_TlsGroup):
    """The TLS 1.3 group ``SecP384r1MLKEM1024`` (RFC 10024, code point 4589).

    The P-384 part comes first and the ML-KEM-1024 part second, in both key
    shares and in the 80-byte shared secret. The P-384 share is an
    uncompressed point.

    The shared secret is the raw concatenation for the TLS key schedule, not a
    general-purpose key. Never cut it to 32 bytes: the first 48 are the secret
    of the curve alone, without ML-KEM. This is not ``ML_KEM_1024_P384``.
    """

    ALGORITHM = "SecP384r1MLKEM1024"  # the IANA name
    CODE_POINT = 4589
    PUBLIC_KEY_SIZE = _P384_POINT_BYTES + ML_KEM_1024.PUBLIC_KEY_SIZE  # point || ek
    CIPHERTEXT_SIZE = _P384_POINT_BYTES + ML_KEM_1024.CIPHERTEXT_SIZE  # point || ct
    SECRET_KEY_SIZE = _P384_COORDINATE_BYTES + ML_KEM_1024.SECRET_KEY_SIZE  # scalar || dk
    SHARED_SECRET_SIZE = _P384_COORDINATE_BYTES + ML_KEM_1024.SHARED_SECRET_SIZE

    _keygen = staticmethod(_pykyber._tls_secp384r1_mlkem1024_keygen)
    _encaps = staticmethod(_pykyber._tls_secp384r1_mlkem1024_encaps)
    _decaps = staticmethod(_pykyber._tls_secp384r1_mlkem1024_decaps)
    _check_keypair = staticmethod(_pykyber._tls_secp384r1_mlkem1024_check_keypair)
