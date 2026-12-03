"""``ML_KEM_768_X25519`` (X-Wing) through the public API: the draft's vectors,
round trips, validation, and the refusal to mix it with ML-KEM or Kyber.

The vectors are ``spec/test-vectors.json`` of the draft's repository at the
commit tagged draft-connolly-cfrg-xwing-kem-11, fetched by
``scripts/fetch_vectors.py`` and never committed; a missing file fails the
run. The public API draws the encapsulation randomness itself, so the exact
ciphertext for ``eseed`` is checked in Rust (``src/xwing/tests.rs``).
"""

import base64
import json
from pathlib import Path

import pytest

import pykyber
from pykyber import (
    ML_KEM_768,
    ML_KEM_768_X25519,
    AlgorithmMismatchError,
    InvalidEncapsulationKeyError,
    InvalidInputError,
    KeyPairMismatchError,
    Kyber768,
    KyberError,
)

VECTOR_FILE = Path(__file__).resolve().parents[2] / "tests" / "vectors" / "external" / "xwing" / "test-vectors.json"
VECTOR_COUNT = 3  # the draft's Appendix C

# Draft section 5.1, as expected values.
PUBLIC_KEY_BYTES = 1216
SECRET_KEY_BYTES = 32
CIPHERTEXT_BYTES = 1120
SHARED_SECRET_BYTES = 32
ML_KEM_CIPHERTEXT_BYTES = 1088  # ct_M; ct_X is the rest
ML_KEM_PUBLIC_KEY_BYTES = 1184  # pk_M; pk_X is the rest

SEED = bytes(range(SECRET_KEY_BYTES))


def _vectors():
    vectors = json.loads(VECTOR_FILE.read_text())
    assert len(vectors) == VECTOR_COUNT
    return [{name: bytes.fromhex(value) for name, value in vector.items()} for vector in vectors]


@pytest.mark.parametrize("vector", _vectors(), ids=range(VECTOR_COUNT))
def test_draft_vectors(vector):
    keypair = ML_KEM_768_X25519(seed=vector["seed"])
    assert keypair.public_key == vector["pk"]
    assert keypair.secret_key == vector["sk"] == vector["seed"]
    assert ML_KEM_768_X25519.decapsulate(vector["ct"], vector["sk"]) == vector["ss"]
    assert keypair.decapsulate(vector["ct"]) == vector["ss"]
    assert ML_KEM_768_X25519.from_keys(vector["pk"], vector["sk"]).public_key == vector["pk"]


def test_sizes_and_names():
    cls = ML_KEM_768_X25519
    assert (cls.PUBLIC_KEY_SIZE, cls.SECRET_KEY_SIZE, cls.CIPHERTEXT_SIZE) == (
        PUBLIC_KEY_BYTES,
        SECRET_KEY_BYTES,
        CIPHERTEXT_BYTES,
    )
    assert cls.SHARED_SECRET_SIZE == SHARED_SECRET_BYTES
    assert cls.SEED_SIZE == SECRET_KEY_BYTES
    assert cls.ALGORITHM == "X-Wing"
    assert cls.SPEC == "draft-connolly-cfrg-xwing-kem-11"
    assert "ML_KEM_768_X25519" in pykyber.__all__


def test_round_trip_and_object_shape():
    keypair = ML_KEM_768_X25519()
    public_key, secret_key = keypair
    assert (len(public_key), len(secret_key)) == (PUBLIC_KEY_BYTES, SECRET_KEY_BYTES)
    assert keypair.algorithm == "X-Wing"

    result = keypair.encapsulate()
    ciphertext, shared_secret = result
    assert (len(ciphertext), len(shared_secret)) == (CIPHERTEXT_BYTES, SHARED_SECRET_BYTES)
    assert keypair.decapsulate(result) == shared_secret
    assert ML_KEM_768_X25519.decapsulate(ciphertext, secret_key) == shared_secret
    assert ML_KEM_768_X25519.decapsulate(result, keypair) == shared_secret

    other = ML_KEM_768_X25519.encapsulate(keypair)
    assert other.ciphertext != ciphertext and other.shared_secret != shared_secret

    assert bytes.fromhex(keypair.public_key_hex) == base64.b64decode(keypair.public_key_b64) == public_key
    assert bytes.fromhex(result.ciphertext_hex) == base64.b64decode(result.ciphertext_b64) == ciphertext
    assert keypair.to_dict() == {"public_key": public_key.hex(), "secret_key": secret_key.hex()}
    assert result.to_dict() == {"ciphertext": ciphertext.hex(), "shared_secret": shared_secret.hex()}


def test_repr_names_the_type_and_shows_no_secret():
    keypair = ML_KEM_768_X25519()
    result = keypair.encapsulate()
    assert repr(keypair).startswith("HybridKeypair(X-Wing, ")
    assert repr(result).startswith("HybridEncapsulationResult(X-Wing, ")
    assert keypair.secret_key.hex() not in repr(keypair)
    assert result.shared_secret.hex() not in repr(result)


def test_the_secret_key_is_the_seed():
    seeded = ML_KEM_768_X25519(seed=SEED)
    assert seeded.secret_key == seeded.seed == SEED
    assert ML_KEM_768_X25519(seed=SEED).public_key == seeded.public_key

    fresh = ML_KEM_768_X25519()
    assert fresh.seed == fresh.secret_key
    again = ML_KEM_768_X25519(seed=fresh.secret_key)
    assert again.public_key == fresh.public_key
    assert again.decapsulate(fresh.encapsulate()) is not None


@pytest.mark.parametrize(
    "position",
    [0, ML_KEM_CIPHERTEXT_BYTES - 1, ML_KEM_CIPHERTEXT_BYTES, CIPHERTEXT_BYTES - 1],
    ids=["ct_M first", "ct_M last", "ct_X first", "ct_X last"],
)
def test_a_changed_ciphertext_gives_another_secret(position):
    keypair = ML_KEM_768_X25519()
    ciphertext, shared_secret = keypair.encapsulate()
    changed = bytearray(ciphertext)
    changed[position] ^= 1
    rejected = keypair.decapsulate(bytes(changed))
    assert len(rejected) == SHARED_SECRET_BYTES
    assert rejected != shared_secret


def test_another_key_gives_another_secret():
    ciphertext, shared_secret = ML_KEM_768_X25519().encapsulate()
    assert ML_KEM_768_X25519().decapsulate(ciphertext) != shared_secret


@pytest.mark.parametrize("delta", [-1, 1])
def test_wrong_sizes(delta):
    keypair = ML_KEM_768_X25519()
    ciphertext = keypair.encapsulate().ciphertext
    with pytest.raises(InvalidInputError):
        ML_KEM_768_X25519(seed=bytes(SECRET_KEY_BYTES + delta))
    with pytest.raises(InvalidInputError):
        ML_KEM_768_X25519.encapsulate(bytes(PUBLIC_KEY_BYTES + delta))
    with pytest.raises(InvalidInputError):
        keypair.decapsulate(bytes(CIPHERTEXT_BYTES + delta))
    with pytest.raises(InvalidInputError):
        ML_KEM_768_X25519.decapsulate(ciphertext, bytes(SECRET_KEY_BYTES + delta))
    with pytest.raises(InvalidInputError):
        ML_KEM_768_X25519.from_keys(bytes(PUBLIC_KEY_BYTES + delta), keypair.secret_key)
    with pytest.raises(InvalidInputError):
        ML_KEM_768_X25519.from_keys(keypair.public_key, bytes(SECRET_KEY_BYTES + delta))


@pytest.mark.parametrize("value", ["text", bytearray(SECRET_KEY_BYTES), 7, None])
def test_wrong_types(value):
    keypair = ML_KEM_768_X25519()
    if value is not None:  # None as a seed means "generate one"
        with pytest.raises(InvalidInputError):
            ML_KEM_768_X25519(seed=value)
    with pytest.raises(InvalidInputError):
        ML_KEM_768_X25519.encapsulate(value)
    with pytest.raises(InvalidInputError):
        keypair.decapsulate(value)
    assert issubclass(InvalidInputError, KyberError)


def test_an_ml_kem_part_that_fails_the_modulus_check():
    # FIPS 203 section 7.2: all bits set makes every coefficient 4095, above q.
    public_key = b"\xff" * ML_KEM_PUBLIC_KEY_BYTES + ML_KEM_768_X25519().public_key[ML_KEM_PUBLIC_KEY_BYTES:]
    with pytest.raises(InvalidEncapsulationKeyError):
        ML_KEM_768_X25519.encapsulate(public_key)


def test_from_keys_rejects_keys_that_do_not_belong_together():
    a, b = ML_KEM_768_X25519(), ML_KEM_768_X25519()
    rebuilt = ML_KEM_768_X25519.from_keys(a.public_key, a.secret_key)
    assert tuple(rebuilt) == tuple(a)
    assert rebuilt.decapsulate(a.encapsulate()) is not None
    with pytest.raises(KeyPairMismatchError):
        ML_KEM_768_X25519.from_keys(a.public_key, b.secret_key)
    # The X25519 part alone is enough for a mismatch.
    mixed = a.public_key[:ML_KEM_PUBLIC_KEY_BYTES] + b.public_key[ML_KEM_PUBLIC_KEY_BYTES:]
    with pytest.raises(KeyPairMismatchError):
        ML_KEM_768_X25519.from_keys(mixed, a.secret_key)


@pytest.mark.parametrize("other", [ML_KEM_768, Kyber768], ids=["ML-KEM-768", "Kyber768"])
def test_refuses_objects_of_other_families(other):
    hybrid_key = ML_KEM_768_X25519()
    hybrid_result = hybrid_key.encapsulate()
    other_key = other()
    other_result = other_key.encapsulate()

    with pytest.raises(AlgorithmMismatchError):
        ML_KEM_768_X25519.encapsulate(other_key)
    with pytest.raises(AlgorithmMismatchError):
        ML_KEM_768_X25519.decapsulate(other_result, hybrid_key)
    with pytest.raises(AlgorithmMismatchError):
        ML_KEM_768_X25519.decapsulate(hybrid_result, other_key)
    with pytest.raises(AlgorithmMismatchError):
        hybrid_key.decapsulate(other_result)
    with pytest.raises(AlgorithmMismatchError):
        ML_KEM_768_X25519.from_keys(other_key, hybrid_key.secret_key)
    with pytest.raises(AlgorithmMismatchError):
        ML_KEM_768_X25519.from_keys(hybrid_key.public_key, other_key)


def test_ml_kem_refuses_hybrid_objects():
    hybrid_key = ML_KEM_768_X25519()
    hybrid_result = hybrid_key.encapsulate()
    ml_key = ML_KEM_768()
    with pytest.raises(AlgorithmMismatchError, match="X-Wing"):
        ML_KEM_768.encapsulate(hybrid_key)
    with pytest.raises(AlgorithmMismatchError):
        ML_KEM_768.decapsulate(hybrid_result, ml_key)
    with pytest.raises(AlgorithmMismatchError):
        ML_KEM_768.decapsulate(ml_key.encapsulate(), hybrid_key)
    with pytest.raises(AlgorithmMismatchError):
        ml_key.decapsulate(hybrid_result)
    with pytest.raises(AlgorithmMismatchError):
        ML_KEM_768.from_keys(hybrid_key, ml_key.secret_key)


def test_kyber_does_not_accept_hybrid_objects():
    hybrid_key = ML_KEM_768_X25519()
    hybrid_result = hybrid_key.encapsulate()
    kyber_key = Kyber768()
    refusals = (TypeError, KyberError)
    with pytest.raises(refusals):
        Kyber768.encapsulate(hybrid_key)
    with pytest.raises(refusals):
        Kyber768.decapsulate(hybrid_result, kyber_key.secret_key)
    with pytest.raises(refusals):
        Kyber768.decapsulate(kyber_key.encapsulate().ciphertext, hybrid_key)
    with pytest.raises(refusals):
        Kyber768.from_keys(hybrid_key, kyber_key.secret_key)
