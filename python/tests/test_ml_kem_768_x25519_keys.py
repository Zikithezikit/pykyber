"""The X-Wing key files of draft-connolly-cfrg-xwing-kem-11 section 5.8: PKCS#8
private keys that hold the 32-byte secret key, and SubjectPublicKeyInfo
public keys, as DER and PEM.

The example pair comes from Appendix D of the draft text, which
``scripts/fetch_vectors.py`` fetches into ``tests/vectors/external`` (pinned by
SHA-256, never committed); a missing file fails the run. OpenSSL 3.5 and the
``cryptography`` package have no X-Wing, so there is no interoperability test.
"""

import base64
import re
import textwrap
from pathlib import Path

import pytest

import pykyber
from pykyber import AlgorithmMismatchError, InvalidInputError

DRAFT = (
    Path(__file__).resolve().parents[2]
    / "tests" / "vectors" / "external" / "xwing_draft" / "draft-connolly-cfrg-xwing-kem-11.txt"
)
XWING = pykyber.ML_KEM_768_X25519
EXAMPLE_SECRET_KEY = bytes(range(32))  # Appendix D: 00 01 .. 1f


def _example(label):
    appendix = DRAFT.read_text().split("\nAppendix D.  Example of use in X.509\n")[1].split("\nAppendix E.")[0]
    pattern = r"^ *-----BEGIN {0}-----\n.*?-----END {0}-----".format(label)
    (block,) = re.finditer(pattern, appendix, re.M | re.S)
    return textwrap.dedent(block.group(0)).strip() + "\n"


PRIVATE, PUBLIC = _example("PRIVATE KEY"), _example("PUBLIC KEY")


def _der(pem):
    return base64.b64decode("".join(pem.splitlines()[1:-1]))


def test_the_examples_give_the_key_pair_of_their_secret_key():
    expected = XWING(EXAMPLE_SECRET_KEY)
    for data in (PRIVATE, PRIVATE.encode(), _der(PRIVATE)):
        keypair = XWING.from_pkcs8(data)
        assert (keypair.public_key, keypair.secret_key) == (expected.public_key, expected.secret_key)
    for data in (PUBLIC, PUBLIC.encode(), _der(PUBLIC)):
        assert XWING.from_spki(data) == expected.public_key


def test_export_reproduces_the_examples():
    keypair = XWING(EXAMPLE_SECRET_KEY)
    for secret_key in (keypair, keypair.secret_key):
        assert XWING.to_pkcs8(secret_key, pem=True) == PRIVATE.encode()
        assert XWING.to_pkcs8(secret_key) == _der(PRIVATE)
    for public_key in (keypair, keypair.public_key):
        assert XWING.to_spki(public_key, pem=True) == PUBLIC.encode()
        assert XWING.to_spki(public_key) == _der(PUBLIC)


def test_random_key_pairs_round_trip():
    keypair = XWING()
    loaded = XWING.from_pkcs8(XWING.to_pkcs8(keypair, pem=True).decode())
    assert (loaded.public_key, loaded.secret_key) == (keypair.public_key, keypair.secret_key)
    ciphertext, shared_secret = XWING.encapsulate(XWING.from_spki(XWING.to_spki(keypair, pem=True)))
    assert loaded.decapsulate(ciphertext) == shared_secret


def test_keys_of_other_classes_are_refused():
    keypair = XWING()
    ml_kem = pykyber.ML_KEM_768()
    # The ML-KEM-768 files carry another OID, and other sizes.
    for read, data in (
        (XWING.from_pkcs8, pykyber.ML_KEM_768.to_pkcs8(ml_kem)),
        (XWING.from_spki, pykyber.ML_KEM_768.to_spki(ml_kem)),
        (pykyber.ML_KEM_768.from_pkcs8, XWING.to_pkcs8(keypair)),
        (pykyber.ML_KEM_768.from_spki, XWING.to_spki(keypair)),
    ):
        with pytest.raises(InvalidInputError):
            read(data)
    for foreign in (ml_kem, pykyber.ML_KEM_768_P256(), pykyber.Kyber768()):
        for write in (XWING.to_pkcs8, XWING.to_spki):
            with pytest.raises(AlgorithmMismatchError):
                write(foreign)
    with pytest.raises(AlgorithmMismatchError):
        pykyber.ML_KEM_768.to_pkcs8(keypair)


def test_any_change_to_the_structure_is_refused():
    keypair = XWING()
    for der, read, key_bytes in (
        (XWING.to_pkcs8(keypair), XWING.from_pkcs8, XWING.SECRET_KEY_SIZE),
        (XWING.to_spki(keypair), XWING.from_spki, XWING.PUBLIC_KEY_SIZE),
    ):
        for position in range(len(der) - key_bytes):  # every byte before the key
            changed = bytearray(der)
            changed[position] ^= 1
            with pytest.raises(InvalidInputError):
                read(bytes(changed))
        for wrong in (der[:-1], der + b"\x00", b""):
            with pytest.raises(InvalidInputError):
                read(wrong)
