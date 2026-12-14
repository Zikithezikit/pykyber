"""The ML-KEM key formats of RFC 9935: PKCS#8 private keys and
SubjectPublicKeyInfo public keys, as DER and PEM.

The example keys come from Appendix C of the RFC text, which
``scripts/fetch_vectors.py`` fetches into ``tests/vectors/external`` (pinned by
SHA-256, never committed); a missing file fails the run. Interoperability is
checked with the ``cryptography`` package, which has ML-KEM-768 and
ML-KEM-1024 and writes the seed form only.
"""

import base64
import re
import textwrap
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mlkem

import pykyber
from pykyber import (
    AlgorithmMismatchError,
    InvalidDecapsulationKeyError,
    InvalidInputError,
    KeyPairMismatchError,
)

RFC = Path(__file__).resolve().parents[2] / "tests" / "vectors" / "external" / "rfc9935" / "rfc9935.txt"
CLASSES = (pykyber.ML_KEM_512, pykyber.ML_KEM_768, pykyber.ML_KEM_1024)
FORMS = ("seed", "expandedKey", "both")  # the order of each set's examples in C.1
EXAMPLE_SEED = bytes(range(64))  # Appendix C.1: 00 01 .. 3f
# Appendix C.4: what each bad ML-KEM-512 key gets wrong, and so which check refuses it.
BAD_KEYS = (
    KeyPairMismatchError,  # both form, seed and expanded key do not match
    KeyPairMismatchError,  # expandedKey form, mutated s_0: only the pairwise check sees it
    InvalidDecapsulationKeyError,  # expandedKey form, mutated H(ek): the FIPS 203 section 7.3 hash check
    KeyPairMismatchError,  # both form, only z differs
)


def _pem_blocks(text, label):
    pattern = r"^ *-----BEGIN {0}-----\n.*?-----END {0}-----".format(label)
    return [textwrap.dedent(m.group(0)).strip() + "\n" for m in re.finditer(pattern, text, re.M | re.S)]


def _examples():
    text = RFC.read_text()
    private, rest = text.split("\nC.2.  Example Public Keys\n")
    public, rest = rest.split("\nC.3.  Example Certificates\n")
    bad = rest.split("\nC.4.  Examples of Bad Private Keys\n")[1]
    return _pem_blocks(private, "PRIVATE KEY"), _pem_blocks(public, "PUBLIC KEY"), _pem_blocks(bad, "PRIVATE KEY")


PRIVATE, PUBLIC, BAD = _examples()
assert (len(PRIVATE), len(PUBLIC), len(BAD)) == (len(CLASSES) * len(FORMS), len(CLASSES), len(BAD_KEYS))


def _der(pem):
    return base64.b64decode("".join(pem.splitlines()[1:-1]))


@pytest.fixture(params=range(len(CLASSES)), ids=[c.ALGORITHM for c in CLASSES])
def case(request):
    i = request.param
    examples = dict(zip(FORMS, PRIVATE[i * len(FORMS):(i + 1) * len(FORMS)]))
    return CLASSES[i], examples, PUBLIC[i]


def test_every_example_form_gives_the_key_pair_of_the_seed(case):
    cls, examples, public = case
    expected = cls(EXAMPLE_SEED)
    for form, pem in examples.items():
        for data in (pem, pem.encode(), _der(pem)):
            keypair = cls.from_pkcs8(data)
            assert (keypair.public_key, keypair.secret_key) == (expected.public_key, expected.secret_key), form
            assert keypair.seed == (None if form == "expandedKey" else EXAMPLE_SEED), form
    assert cls.from_spki(public) == cls.from_spki(_der(public)) == expected.public_key


def test_export_reproduces_the_examples(case):
    cls, examples, public = case
    keypair = cls(EXAMPLE_SEED)
    assert cls.to_pkcs8(keypair, pem=True) == examples["seed"].encode()
    assert cls.to_pkcs8(keypair) == _der(examples["seed"])
    # Without the seed: a key pair from from_keys, or the raw secret key.
    for secret_key in (cls.from_keys(keypair.public_key, keypair.secret_key), keypair.secret_key):
        assert cls.to_pkcs8(secret_key, pem=True) == examples["expandedKey"].encode()
    assert cls.to_spki(keypair, pem=True) == cls.to_spki(keypair.public_key, pem=True) == public.encode()
    assert cls.to_spki(keypair) == _der(public)


@pytest.mark.parametrize("index", range(len(BAD_KEYS)))
def test_bad_examples_are_refused(index):
    with pytest.raises(BAD_KEYS[index]):
        pykyber.ML_KEM_512.from_pkcs8(BAD[index])


@pytest.mark.parametrize("cls", CLASSES, ids=[c.ALGORITHM for c in CLASSES])
def test_random_key_pairs_round_trip_with_their_seed(cls):
    keypair = cls()
    loaded = cls.from_pkcs8(cls.to_pkcs8(keypair, pem=True).decode())
    assert (loaded.public_key, loaded.secret_key, loaded.seed) == (keypair.public_key, keypair.secret_key, keypair.seed)
    assert cls.from_spki(cls.to_spki(keypair)) == keypair.public_key


@pytest.mark.parametrize("cls", CLASSES, ids=[c.ALGORITHM for c in CLASSES])
def test_other_parameter_sets_and_algorithms_are_refused(cls):
    for other in CLASSES:
        if other is not cls:
            with pytest.raises(InvalidInputError):
                cls.from_pkcs8(other.to_pkcs8(other()))
            with pytest.raises(InvalidInputError):
                cls.from_spki(other.to_spki(other()))
            with pytest.raises(AlgorithmMismatchError):
                cls.to_pkcs8(other())
    for foreign in (pykyber.Kyber768(), pykyber.ML_KEM_768_X25519()):
        with pytest.raises(AlgorithmMismatchError):
            cls.to_pkcs8(foreign)
    # The NIST-curve hybrids and the TLS groups have no key format (X-Wing's is in test_ml_kem_768_x25519_keys.py).
    for hybrid in (pykyber.ML_KEM_768_P256, pykyber.ML_KEM_1024_P384, pykyber.TLS_X25519_ML_KEM_768):
        assert not hasattr(hybrid, "to_pkcs8") and not hasattr(hybrid, "from_spki")


@pytest.mark.parametrize("cls", CLASSES, ids=[c.ALGORITHM for c in CLASSES])
def test_any_change_to_the_structure_is_refused(cls):
    keypair = cls()
    for der, key_bytes in (
        (cls.to_pkcs8(keypair), cls.SEED_SIZE),
        (cls.to_pkcs8(keypair.secret_key), cls.SECRET_KEY_SIZE),
        (cls.to_spki(keypair), cls.PUBLIC_KEY_SIZE),
    ):
        read = cls.from_spki if key_bytes == cls.PUBLIC_KEY_SIZE else cls.from_pkcs8
        for position in range(len(der) - key_bytes):  # every byte before the key
            changed = bytearray(der)
            changed[position] ^= 1
            with pytest.raises(InvalidInputError):
                read(bytes(changed))
        for wrong in (der[:-1], der + b"\x00", b""):
            with pytest.raises(InvalidInputError):
                read(wrong)


def test_pem_is_checked():
    cls = pykyber.ML_KEM_768
    keypair = cls()
    pem = cls.to_pkcs8(keypair, pem=True).decode()
    assert cls.from_pkcs8("\n  " + pem.replace("\n", "\r\n") + "\n").seed == keypair.seed
    for wrong in (
        pem.replace("PRIVATE KEY", "PUBLIC KEY"),
        pem.replace("PRIVATE KEY", "RSA PRIVATE KEY"),
        pem.replace("M", "*", 1),
        "explanatory text\n" + pem,
        pem + pem,
        "\ud800",
        pem + "\ud800",
    ):
        with pytest.raises(InvalidInputError):
            cls.from_pkcs8(wrong)
    with pytest.raises(InvalidInputError):
        cls.from_spki(cls.to_spki(keypair, pem=True).decode().replace("PUBLIC", "PRIVATE"))
    with pytest.raises(InvalidInputError):
        cls.from_spki("\ud800")
    for not_bytes in (None, 1, bytearray(cls.to_pkcs8(keypair))):
        with pytest.raises(InvalidInputError):
            cls.from_pkcs8(not_bytes)


INTEROP = (
    (pykyber.ML_KEM_768, mlkem.MLKEM768PrivateKey),
    (pykyber.ML_KEM_1024, mlkem.MLKEM1024PrivateKey),
)


@pytest.mark.parametrize("cls, theirs", INTEROP, ids=[c.ALGORITHM for c, _ in INTEROP])
def test_keys_from_cryptography(cls, theirs):
    private_key = theirs.generate()
    pem = private_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    keypair = cls.from_pkcs8(pem)
    spki = private_key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    assert cls.from_spki(spki) == keypair.public_key
    assert cls.to_pkcs8(keypair, pem=True) == pem
    ciphertext, shared_secret = cls.encapsulate(keypair)
    assert private_key.decapsulate(ciphertext) == shared_secret


@pytest.mark.parametrize("cls, theirs", INTEROP, ids=[c.ALGORITHM for c, _ in INTEROP])
def test_keys_to_cryptography(cls, theirs):
    keypair = cls()
    private_key = serialization.load_der_private_key(cls.to_pkcs8(keypair), password=None)
    assert isinstance(private_key, theirs)
    public_key = serialization.load_pem_public_key(cls.to_spki(keypair, pem=True))
    shared_secret, ciphertext = public_key.encapsulate()
    assert keypair.decapsulate(ciphertext) == shared_secret
    assert private_key.decapsulate(ciphertext) == shared_secret
