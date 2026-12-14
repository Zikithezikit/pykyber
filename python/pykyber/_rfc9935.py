"""The ML-KEM key formats of RFC 9935: private keys in PKCS#8
(OneAsymmetricKey, RFC 5958) and public keys in a SubjectPublicKeyInfo
(RFC 5280), as DER or as PEM (RFC 7468). X-Wing (draft-connolly-cfrg-xwing-kem
section 5.8) uses the same two structures, with its private key stored as it
is in the privateKey field.

Every field of these structures has a fixed size for a given parameter set,
so the encoding of a key is fixed by the key bytes alone. A file is read by
taking the key bytes from their places, encoding them again and comparing the
result with the whole input. Any other encoding (another tag or OID, a longer
length form, a field more or less, trailing bytes) is refused, and there is no
general DER parser to get wrong.
"""

import base64
import binascii
import hmac
import re
from typing import Optional, Union

from ._error import InvalidInputError

# DER tags (X.690 section 8; RFC 9935 section 6 for the seed's [0]).
_SEQUENCE = 0x30
_INTEGER = 0x02
_BIT_STRING = 0x03
_OCTET_STRING = 0x04
_OBJECT_IDENTIFIER = 0x06
_SEED = 0x80  # seed [0] IMPLICIT OCTET STRING, primitive
# A length of 128 or more is this bit plus the number of length bytes that follow (X.690 8.1.3.5).
_LONG_LENGTH = 0x80
_BITS_PER_BYTE = 8
# An OID's first two arcs X.Y share one subidentifier, X * 40 + Y (X.690 8.19.4).
_ARCS_PER_ROOT = 40
# Each subidentifier is written in groups of 7 bits, most significant first; every
# byte but the last has its top bit set (X.690 8.19.2).
_GROUP_BITS = _BITS_PER_BYTE - 1
_GROUP_MASK = (1 << _GROUP_BITS) - 1
_MORE_GROUPS = 1 << _GROUP_BITS
_VERSION = 0  # OneAsymmetricKey v1 (RFC 5958): no attributes, no publicKey
_UNUSED_BITS = 0  # first byte of a BIT STRING that holds whole bytes (X.690 8.6.2.2)

PRIVATE_KEY = "PRIVATE KEY"  # PEM labels (RFC 7468 sections 10 and 13)
PUBLIC_KEY = "PUBLIC KEY"
_PEM_LINE = 64  # base64 characters per line (RFC 7468 section 2)

Data = Union[bytes, str]


def _der(tag: int, content: bytes) -> bytes:
    """One DER element with a definite, minimal length (X.690 8.1.3)."""
    size = len(content)
    if size < _LONG_LENGTH:
        return bytes([tag, size]) + content
    count = (size.bit_length() + _BITS_PER_BYTE - 1) // _BITS_PER_BYTE
    return bytes([tag, _LONG_LENGTH | count]) + size.to_bytes(count, "big") + content


def _oid_der(oid: str) -> bytes:
    """The contents octets of a dotted OID (X.690 8.19)."""
    first, second, *rest = (int(arc) for arc in oid.split("."))
    contents = bytearray()
    for value in (first * _ARCS_PER_ROOT + second, *rest):
        groups = [value & _GROUP_MASK]
        value >>= _GROUP_BITS
        while value:
            groups.append(value & _GROUP_MASK | _MORE_GROUPS)
            value >>= _GROUP_BITS
        contents += bytes(reversed(groups))
    return bytes(contents)


def _algorithm(oid: str) -> bytes:
    """AlgorithmIdentifier with the parameters absent (RFC 9935 section 3)."""
    return _der(_SEQUENCE, _der(_OBJECT_IDENTIFIER, _oid_der(oid)))


def one_asymmetric_key(oid: str, private_key: bytes) -> bytes:
    """OneAsymmetricKey version 0 (RFC 5958) whose privateKey OCTET STRING holds ``private_key``."""
    version = _der(_INTEGER, bytes([_VERSION]))
    return _der(_SEQUENCE, version + _algorithm(oid) + _der(_OCTET_STRING, private_key))


def private_key_der(oid: str, seed: Optional[bytes], expanded: Optional[bytes]) -> bytes:
    """OneAsymmetricKey with the seed, expandedKey or both CHOICE (RFC 9935 section 6)."""
    if seed is not None and expanded is not None:
        choice = _der(_SEQUENCE, _der(_OCTET_STRING, seed) + _der(_OCTET_STRING, expanded))
    elif seed is not None:
        choice = _der(_SEED, seed)
    else:
        assert expanded is not None, "a private key needs the seed, the expanded key or both"
        choice = _der(_OCTET_STRING, expanded)
    return one_asymmetric_key(oid, choice)


def public_key_der(oid: str, public_key: bytes) -> bytes:
    """SubjectPublicKeyInfo holding the raw public key (RFC 9935 section 4; X-Wing draft section 5.8.1)."""
    return _der(_SEQUENCE, _algorithm(oid) + _der(_BIT_STRING, bytes([_UNUSED_BITS]) + public_key))


def parse_private_key(
    der: bytes, oid: str, seed_size: int, expanded_size: int, method: str
) -> tuple[Optional[bytes], Optional[bytes]]:
    """``(seed, expandedKey)`` of a private key in one of the three forms; the one that is absent is None.

    Each form is tried by encoding the bytes at its key positions again. The
    comparison is constant-time, although the bytes it reads are either public
    or the same on both sides.
    """
    expanded_element = len(_der(_OCTET_STRING, bytes(expanded_size)))
    seed_end = len(der) - expanded_element  # where the seed of the both form ends
    candidates = (
        (der[-seed_size:], None),
        (None, der[-expanded_size:]),
        (der[max(seed_end - seed_size, 0):max(seed_end, 0)], der[-expanded_size:]),
    )
    for seed, expanded in candidates:
        if hmac.compare_digest(private_key_der(oid, seed, expanded), der):
            return seed, expanded
    raise InvalidInputError(
        f"Invalid private key for {method}: expected PKCS#8 as in RFC 9935, with the OID {oid} "
        f"and the seed, expandedKey or both form."
    )


def parse_raw_private_key(der: bytes, oid: str, size: int, method: str) -> bytes:
    """The ``size`` key bytes of a ``one_asymmetric_key`` with this OID."""
    private_key = der[-size:]
    if not hmac.compare_digest(one_asymmetric_key(oid, private_key), der):
        raise InvalidInputError(
            f"Invalid private key for {method}: expected PKCS#8 with the OID {oid} and a {size}-byte key."
        )
    return private_key


def parse_public_key(der: bytes, oid: str, size: int, method: str) -> bytes:
    """The ``size`` key bytes of a SubjectPublicKeyInfo with this OID."""
    public_key = der[-size:]
    if public_key_der(oid, public_key) != der:
        raise InvalidInputError(
            f"Invalid public key for {method}: expected a SubjectPublicKeyInfo with the OID {oid} "
            f"and a {size}-byte key."
        )
    return public_key


def pem(label: str, der: bytes) -> bytes:
    """``der`` in the strict PEM form of RFC 7468 section 3, as ASCII bytes."""
    body = base64.b64encode(der).decode("ascii")
    lines = [body[i:i + _PEM_LINE] for i in range(0, len(body), _PEM_LINE)]
    return "\n".join([f"-----BEGIN {label}-----", *lines, f"-----END {label}-----", ""]).encode("ascii")


def to_der(data: Data, label: str, method: str) -> bytes:
    """``data`` as DER: bytes that start with a SEQUENCE tag are DER already,
    anything else must be one PEM block with ``label``, whitespace allowed around it."""
    if isinstance(data, bytes) and data[:1] == bytes([_SEQUENCE]):
        return data
    if isinstance(data, str):
        # "replace": a lone surrogate becomes "?", which no PEM block contains.
        data = data.encode("utf-8", "replace")
    if not isinstance(data, bytes):
        raise InvalidInputError(f"Invalid input for {method}: expected bytes or str, got {type(data).__name__}.")
    boundary = re.escape(label.encode("ascii"))
    block = re.fullmatch(
        rb"\s*-----BEGIN " + boundary + rb"-----([A-Za-z0-9+/=\s]*)-----END " + boundary + rb"-----\s*", data
    )
    if block is None:
        raise InvalidInputError(f"Invalid input for {method}: expected DER, or PEM with the label {label!r}.")
    try:
        return base64.b64decode(b"".join(block.group(1).split()), validate=True)
    except binascii.Error:
        raise InvalidInputError(f"Invalid input for {method}: the PEM block is not valid base64.") from None
