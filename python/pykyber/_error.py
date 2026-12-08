"""Kyber error exception."""


class KyberError(Exception):
    """Kyber error exception - raised when invalid input is provided."""
    pass


class _KyberTypeError(KyberError, TypeError):
    """A Kyber class was given an argument that is not bytes.

    Private, and a TypeError as well: that is what these calls raised before
    they raised a KyberError, so code that catches TypeError keeps working.
    """


# The classes below are what the Rust bindings raise for ML-KEM; the Rust side
# looks them up by name in this module (src/pymlkem.rs, `error_class`).


class InvalidInputError(KyberError):
    """An argument has the wrong type or length."""


class InvalidEncapsulationKeyError(KyberError):
    """The encapsulation key failed the modulus check of FIPS 203 section 7.2,
    or the curve point of a hybrid key is not on its curve. For a TLS group
    also: the X25519 part of the client share gives an all-zero secret."""


class InvalidDecapsulationKeyError(KyberError):
    """The decapsulation key failed the hash check of FIPS 203 section 7.3,
    or a hybrid seed yields no private scalar, or the curve part of a TLS
    group's secret key is not a private key of its curve."""


class KeyPairMismatchError(KyberError):
    """The public key and the secret key do not belong to the same key pair."""


class RandomnessError(KyberError):
    """The operating system random generator failed."""


class DecapsulationError(KyberError):
    """Decapsulation failed: the curve point of a hybrid ciphertext is not on
    its curve, or the X25519 part of a TLS server share gives an all-zero
    secret."""


class OpenError(KyberError):
    """HPKE could not open a ciphertext (RFC 9180 section 5.2): it was not
    sealed by the matching context, with this aad, as the next message, or it
    was changed on the way. The context still expects the same message."""


class MessageLimitReachedError(KyberError):
    """An HPKE context has used all of its sequence numbers (RFC 9180
    section 5.2). Set up a new context."""


class AlgorithmMismatchError(KyberError, TypeError):
    """An object of another algorithm or parameter set was passed.

    Kyber and ML-KEM keys, ciphertexts and shared secrets have identical sizes,
    so only the object type can tell them apart.
    """
