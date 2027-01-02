"""HPKE (RFC 9180): encrypting messages to the public key of an ML-KEM or
hybrid key pair.

    from pykyber import ML_KEM_768
    from pykyber.hpke import AEAD, KDF, Suite

    suite = Suite(ML_KEM_768, KDF.HKDF_SHA256, AEAD.AES_128_GCM)
    keypair = ML_KEM_768()
    enc, ciphertext = suite.seal(keypair.public_key, b"message", info=b"app")
    assert suite.open(enc, keypair, ciphertext, info=b"app") == b"message"

The KEMs are ``ML_KEM_512``, ``ML_KEM_768``, ``ML_KEM_1024``,
``ML_KEM_768_P256``, ``ML_KEM_1024_P384`` and ``ML_KEM_768_X25519``, under
the HPKE identifiers of draft-ietf-hpke-pq-05. That document is an
Internet-Draft: the identifiers, and so the ciphertexts, follow it and
change if it changes. Only the base mode of RFC 9180 is here, without a
pre-shared key or sender authentication.

The keys and nonces of a context stay inside the compiled module and are
wiped when the context is freed. The stack that a call has used is wiped too.
Plaintexts and exported secrets come back as ``bytes``, which cannot be wiped.
"""

import enum
import os
import threading
from dataclasses import dataclass

from . import _pykyber
from ._deprecation import _warn_p256_once
from ._error import InvalidInputError, KyberError, MessageLimitReachedError, OpenError
from ._hybrid import ML_KEM_768_P256, ML_KEM_768_X25519, ML_KEM_1024_P384
from ._mlkem import ML_KEM_512, ML_KEM_768, ML_KEM_1024, _Key, _MlKem
from ._validation import _validate_ml_kem_bytes

__all__ = [
    "AEAD",
    "KDF",
    "MessageLimitReachedError",
    "OpenError",
    "RecipientContext",
    "SenderContext",
    "Suite",
]

# The KEM identifiers of draft-ietf-hpke-pq-05 sections 8.1 and 8.2.
_KEM_IDS: tuple[tuple[type[_MlKem], int], ...] = (
    (ML_KEM_512, 0x0040),
    (ML_KEM_768, 0x0041),
    (ML_KEM_1024, 0x0042),
    (ML_KEM_768_P256, 0x0050),
    (ML_KEM_1024_P384, 0x0051),
    (ML_KEM_768_X25519, 0x647A),
)
# Expand gives at most this many blocks of Nh bytes (RFC 5869 section 2.3),
# so an export is at most 255 * Nh bytes (RFC 9180 section 5.3).
_MAX_EXPORT_BLOCKS = 255


class KDF(enum.IntEnum):
    """The KDFs of RFC 9180 table 3; the value is the identifier."""

    HKDF_SHA256 = 0x0001
    HKDF_SHA384 = 0x0002
    HKDF_SHA512 = 0x0003


class AEAD(enum.IntEnum):
    """The AEADs of RFC 9180 table 5; the value is the identifier.

    ``EXPORT_ONLY`` gives contexts that can only export secrets (section 5.3).
    """

    AES_128_GCM = 0x0001
    AES_256_GCM = 0x0002
    CHACHA20_POLY1305 = 0x0003
    EXPORT_ONLY = 0xFFFF


# Nh of RFC 9180 table 3.
_HASH_SIZES = {KDF.HKDF_SHA256: 32, KDF.HKDF_SHA384: 48, KDF.HKDF_SHA512: 64}


def _bytes(value: object, what: str, method: str) -> bytes:
    if not isinstance(value, bytes):
        raise InvalidInputError(f"Invalid {what} for {method}: expected bytes, got {type(value).__name__}.")
    return value


def _identifier(kind: type[enum.IntEnum], value: object, what: str) -> int:
    # A member of the other enum is an int too: AEAD.AES_256_GCM would pass as KDF(2).
    other_enum = isinstance(value, enum.Enum) and not isinstance(value, kind)
    if isinstance(value, bool) or not isinstance(value, int) or other_enum:
        raise InvalidInputError(f"Invalid {what} for Suite: expected a {kind.__name__}, got {type(value).__name__}.")
    try:
        return kind(value)
    except ValueError:
        raise InvalidInputError(f"Unknown HPKE {what} identifier {value:#06x}.") from None


@dataclass(frozen=True, repr=False)
class Suite:
    """An HPKE ciphersuite: one of the six KEM classes, a ``KDF`` and an ``AEAD``.

    Raises ``InvalidInputError`` for a KEM class without an HPKE identifier
    (the Kyber classes and the TLS groups) or an unknown KDF or AEAD.
    """

    kem: type[_MlKem]
    kdf: KDF
    aead: AEAD

    def __post_init__(self) -> None:
        if not any(self.kem is kem for kem, _ in _KEM_IDS):
            raise InvalidInputError(f"HPKE has no KEM identifier for {self.kem!r}: use one of the ML-KEM or hybrid classes.")
        object.__setattr__(self, "kdf", _identifier(KDF, self.kdf, "kdf"))
        object.__setattr__(self, "aead", _identifier(AEAD, self.aead, "aead"))

    def __repr__(self) -> str:
        return f"Suite({self.kem.__name__}, KDF.{self.kdf.name}, AEAD.{self.aead.name})"

    @property
    def _ids(self) -> tuple[int, int, int]:
        kem_id = next(kem_id for kem, kem_id in _KEM_IDS if kem is self.kem)
        return kem_id, int(self.kdf), int(self.aead)

    def sender(self, public_key: _Key, *, info: bytes = b"") -> "tuple[bytes, SenderContext]":
        """SetupBaseS (RFC 9180 section 5.1.1): ``(enc, context)`` for the recipient's public key.

        Send ``enc`` with the ciphertexts; the recipient needs it to set up
        its own context.
        """
        if self.kem is ML_KEM_768_P256:  # this does not go through the encapsulate of the class
            _warn_p256_once()
        method = "Suite.sender"
        algorithm, size = self.kem.ALGORITHM, self.kem.PUBLIC_KEY_SIZE
        public_key = _validate_ml_kem_bytes(public_key, "public_key", algorithm, size, method)
        enc, context = _pykyber._hpke_setup_sender(*self._ids, public_key, _bytes(info, "info", method))
        return enc, SenderContext(self, context)

    def recipient(self, enc: bytes, secret_key: _Key, *, info: bytes = b"") -> "RecipientContext":
        """SetupBaseR (RFC 9180 section 5.1.1): the context that opens what the sender's context seals.

        ``secret_key`` is the KEM's secret key, or a key pair of the KEM's class.
        """
        method = "Suite.recipient"
        enc = _bytes(enc, "enc", method)
        if len(enc) != self.kem.CIPHERTEXT_SIZE:
            raise InvalidInputError(f"Invalid enc for {method}: expected {self.kem.CIPHERTEXT_SIZE} bytes, got {len(enc)}.")
        algorithm, size = self.kem.ALGORITHM, self.kem.SECRET_KEY_SIZE
        secret_key = _validate_ml_kem_bytes(secret_key, "secret_key", algorithm, size, method)
        context = _pykyber._hpke_setup_recipient(*self._ids, enc, secret_key, _bytes(info, "info", method))
        return RecipientContext(self, context)

    def seal(self, public_key: _Key, plaintext: bytes, *, info: bytes = b"", aad: bytes = b"") -> tuple[bytes, bytes]:
        """SealBase (RFC 9180 section 6.1): ``(enc, ciphertext)``, one message to one public key."""
        enc, context = self.sender(public_key, info=info)
        return enc, context.seal(plaintext, aad=aad)

    def open(self, enc: bytes, secret_key: _Key, ciphertext: bytes, *, info: bytes = b"", aad: bytes = b"") -> bytes:
        """OpenBase (RFC 9180 section 6.1): the plaintext, or ``OpenError``."""
        return self.recipient(enc, secret_key, info=info).open(ciphertext, aad=aad)


_forks = 0  # os.fork() calls between the process that imported this module and this one


def _count_fork() -> None:
    global _forks
    _forks += 1


if hasattr(os, "register_at_fork"):  # missing where there is no fork(), such as on Windows
    os.register_at_fork(after_in_child=_count_fork)


def _process() -> tuple[int, int]:
    """Identifies this process. A forked copy has a higher count than the process it was copied from.
    The pid alone is not enough: once a process has exited, the system can give its pid to another one,
    also to a copy of it. The pid part still catches a fork() made by C code, which does not run
    Python's hooks."""
    return os.getpid(), _forks


class _Context:
    """What both sides share: export, and a lock that keeps the sequence
    number in step when threads share a context."""

    __slots__ = ("suite", "_context", "_lock", "_owner")

    def __init__(self, suite: Suite, context: "_pykyber._HpkeSender | _pykyber._HpkeRecipient") -> None:
        self.suite = suite
        self._context = context
        # Re-entrant: a signal handler runs in the thread it interrupts, which may hold the lock.
        self._lock = threading.RLock()
        self._owner = _process()

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self.suite!r})"

    def export(self, exporter_context: bytes, length: int) -> bytes:
        """A secret of ``length`` bytes bound to this context and ``exporter_context`` (RFC 9180 section 5.3).

        Both sides get the same value. ``length`` is at most 255 times the
        hash size of the KDF.

        Somebody who sends ``enc`` a second time makes the recipient export the
        same secret again. So do not make a key and a nonce for a cipher from an
        export alone. Mix in a value that is new every time, such as random
        bytes that the recipient sent (draft-ietf-hpke-hpke-06 section 5.3).
        """
        method = type(self).__name__ + ".export"
        exporter_context = _bytes(exporter_context, "exporter_context", method)
        limit = _MAX_EXPORT_BLOCKS * _HASH_SIZES[self.suite.kdf]
        if isinstance(length, bool) or not isinstance(length, int) or not 0 <= length <= limit:
            raise InvalidInputError(f"Invalid length for {method}: expected an int from 0 to {limit}, got {length!r}.")
        with self._lock:
            return self._context.export(exporter_context, length)


class SenderContext(_Context):
    """The sender's side of an HPKE context (RFC 9180 section 5.2), from ``Suite.sender``.

    Seals messages in order; the recipient must open them in the same order.
    """

    __slots__ = ()
    _context: "_pykyber._HpkeSender"

    def seal(self, plaintext: bytes, *, aad: bytes = b"") -> bytes:
        """Encrypt ``plaintext`` and authenticate it with ``aad``.

        Raises ``MessageLimitReachedError`` once the sequence number is used
        up, ``InvalidInputError`` for the export-only AEAD, and ``KyberError``
        in a process other than the one that set the context up.

        The sequence number is good for 2**64 - 1 messages. One key of AES-GCM
        is not: if a context lives long and encrypts a lot, set up a new one in
        time. draft-irtf-cfrg-aead-limits says how much a key can protect.
        """
        method = "SenderContext.seal"
        plaintext, aad = _bytes(plaintext, "plaintext", method), _bytes(aad, "aad", method)
        # fork() copies the key and the sequence number: sealing in both processes repeats a nonce.
        if _process() != self._owner:
            raise KyberError(
                f"{method}: this context was set up in another process. A context copied by fork() has the "
                "same key and sequence number, so each process needs a context of its own."
            )
        with self._lock:
            return self._context.seal(aad, plaintext)


class RecipientContext(_Context):
    """The recipient's side of an HPKE context (RFC 9180 section 5.2), from ``Suite.recipient``."""

    __slots__ = ()
    _context: "_pykyber._HpkeRecipient"

    def open(self, ciphertext: bytes, *, aad: bytes = b"") -> bytes:
        """Decrypt the next ciphertext.

        Raises ``OpenError`` if it does not authenticate (another key, another
        ``aad``, a changed or reordered ciphertext); the context then still
        expects the same message.
        """
        method = "RecipientContext.open"
        ciphertext, aad = _bytes(ciphertext, "ciphertext", method), _bytes(aad, "aad", method)
        with self._lock:
            return self._context.open(aad, ciphertext)
