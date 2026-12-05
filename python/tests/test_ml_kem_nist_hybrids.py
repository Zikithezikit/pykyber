"""``ML_KEM_768_P256`` and ``ML_KEM_1024_P384`` through the public API: the
draft's vectors, a comparison with OpenSSL, round trips, validation, and the
refusal to mix them with each other, ML-KEM, X-Wing or Kyber.

The vectors are ``test-vectors.json`` of the draft's repository at the commit
tagged draft-irtf-cfrg-concrete-hybrid-kems-04, fetched by
``scripts/fetch_vectors.py`` and never committed; a missing file fails the
run. The public API draws the encapsulation randomness itself, so the exact
ciphertext for ``randomness`` is checked in Rust (``src/hybrid/tests.rs``).
"""

import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from pykyber import (
    ML_KEM_768,
    ML_KEM_768_P256,
    ML_KEM_768_X25519,
    ML_KEM_1024,
    ML_KEM_1024_P384,
    AlgorithmMismatchError,
    DecapsulationError,
    InvalidEncapsulationKeyError,
    InvalidInputError,
    KeyPairMismatchError,
    Kyber768,
    Kyber1024,
    KyberError,
)

VECTOR_FILE = Path(__file__).resolve().parents[2] / "tests" / "vectors" / "external" / "hybrid_kems" / "test-vectors.json"
VECTOR_COUNT = 10  # per KEM
SPEC = "draft-irtf-cfrg-concrete-hybrid-kems-04"

SECRET_KEY_BYTES = 32
SHARED_SECRET_BYTES = 32
ML_KEM_SEED_BYTES = 64  # KEM_PQ.Nseed: d || z
UNCOMPRESSED_TAG = 0x04
OTHER_TAGS = [0x00, 0x02, 0x03, 0x05, 0x06, 0x07]  # identity, compressed, compact, hybrid
RANDOM_KEYS = 20  # keys per KEM in the comparison with OpenSSL
SEED = bytes(range(SECRET_KEY_BYTES))


@dataclass(frozen=True)
class Case:
    """One KEM with the constants of the draft's sections 3.1.1, 4.1 and 4.3 as expected values."""

    kem: type
    vectors: str  # key in the vector file
    algorithm: str  # the label of the combiner
    public_key_bytes: int
    ciphertext_bytes: int
    ml_kem: type
    curve: ec.EllipticCurve
    order: int
    scalar_bytes: int
    curve_seed_bytes: int  # Group_T.Nseed
    others: tuple  # classes whose objects must be refused

    @property
    def ml_kem_public_key_bytes(self):
        return self.ml_kem.PUBLIC_KEY_SIZE

    @property
    def ml_kem_ciphertext_bytes(self):
        return self.ml_kem.CIPHERTEXT_SIZE


P256 = Case(
    kem=ML_KEM_768_P256,
    vectors="mlkem768_p256",
    algorithm="MLKEM768-P256",
    public_key_bytes=1249,
    ciphertext_bytes=1153,
    ml_kem=ML_KEM_768,
    curve=ec.SECP256R1(),
    order=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    scalar_bytes=32,
    curve_seed_bytes=128,
    others=(ML_KEM_768, ML_KEM_768_X25519, ML_KEM_1024_P384, Kyber768),
)
P384 = Case(
    kem=ML_KEM_1024_P384,
    vectors="mlkem1024_p384",
    algorithm="MLKEM1024-P384",
    public_key_bytes=1665,
    ciphertext_bytes=1665,
    ml_kem=ML_KEM_1024,
    curve=ec.SECP384R1(),
    order=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
    scalar_bytes=48,
    curve_seed_bytes=48,
    others=(ML_KEM_1024, ML_KEM_768_X25519, ML_KEM_768_P256, Kyber1024),
)
CASES = [P256, P384]
case_ids = [case.kem.__name__ for case in CASES]

# 32-byte seeds whose first P-256 scalar candidate is at or above the group
# order, so RandomScalar has to take a later one. One seed in 2^32 is like
# this; these were found by a search over SHAKE256 outputs.
P256_SEEDS_WITH_A_REJECTED_CANDIDATE = [
    "00000000000000000000000000000000000000000000000000000001e3659557",
    "00000000000000000000000000000000000000000000000000000002398ca33f",
]


@pytest.fixture(params=CASES, ids=case_ids)
def case(request):
    return request.param


def _vectors():
    file = json.loads(VECTOR_FILE.read_text())
    for case in CASES:
        vectors = file[case.vectors]
        assert len(vectors) == VECTOR_COUNT
        for number, vector in enumerate(vectors):
            fields = {name: bytes.fromhex(value) for name, value in vector.items()}
            yield pytest.param(case, fields, id="%s-%d" % (case.kem.__name__, number))


@pytest.mark.parametrize("case,vector", list(_vectors()))
def test_draft_vectors(case, vector):
    seed, public_key = vector["seed"], vector["encapsulation_key"]
    ciphertext, shared_secret = vector["ciphertext"], vector["shared_secret"]
    keypair = case.kem(seed=seed)
    assert keypair.public_key == public_key
    assert keypair.secret_key == vector["decapsulation_key"] == seed
    assert case.kem.decapsulate(ciphertext, seed) == shared_secret
    assert keypair.decapsulate(ciphertext) == shared_secret
    assert case.kem.from_keys(public_key, seed).public_key == public_key


class Reference:
    """The KEM written again from the two drafts, for comparison.

    OpenSSL (through ``cryptography``) does the curve work and ``hashlib`` the
    hashing, so the curve crates, the scalar sampling, the key layout and the
    combiner are checked against code that shares nothing with the Rust side.
    The ML-KEM half is pykyber's own ``ML_KEM_*`` class, which has its own
    vectors.
    """

    def __init__(self, case, seed):
        self.case = case
        # expandDecapsKeyG (framework 5.1.1) with SHAKE256 as the PRG.
        expanded = hashlib.shake_256(seed).digest(ML_KEM_SEED_BYTES + case.curve_seed_bytes)
        self.ml_kem_key = case.ml_kem(seed=expanded[:ML_KEM_SEED_BYTES])
        curve_seed = expanded[ML_KEM_SEED_BYTES:]
        # RandomScalar (concrete 3.1.1): the first candidate in [1, order - 1].
        candidates = [
            int.from_bytes(curve_seed[start : start + case.scalar_bytes], "big")
            for start in range(0, case.curve_seed_bytes, case.scalar_bytes)
        ]
        self.rejected = next(index for index, k in enumerate(candidates) if 0 < k < case.order)
        self.private_key = ec.derive_private_key(candidates[self.rejected], case.curve)
        self.point = _encode(self.private_key.public_key())
        self.public_key = self.ml_kem_key.public_key + self.point

    def _combine(self, ml_kem_secret, curve_secret, ciphertext_point, key_point):
        # C2PRICombiner (framework 5.1.3) with SHA3-256 as the KDF.
        label = self.case.algorithm.encode()
        return hashlib.sha3_256(ml_kem_secret + curve_secret + ciphertext_point + key_point + label).digest()

    def decapsulate(self, ciphertext):
        split = self.case.ml_kem_ciphertext_bytes
        ml_kem_secret = self.case.ml_kem.decapsulate(ciphertext[:split], self.ml_kem_key.secret_key)
        peer = ec.EllipticCurvePublicKey.from_encoded_point(self.case.curve, ciphertext[split:])
        curve_secret = self.private_key.exchange(ec.ECDH(), peer)
        return self._combine(ml_kem_secret, curve_secret, ciphertext[split:], self.point)

    def encapsulate(self):
        """``(ciphertext, shared_secret)`` to this key, with OpenSSL's ephemeral key."""
        ml_kem_ciphertext, ml_kem_secret = self.case.ml_kem.encapsulate(self.ml_kem_key.public_key)
        ephemeral = ec.generate_private_key(self.case.curve)
        ephemeral_point = _encode(ephemeral.public_key())
        curve_secret = ephemeral.exchange(ec.ECDH(), self.private_key.public_key())
        shared_secret = self._combine(ml_kem_secret, curve_secret, ephemeral_point, self.point)
        return ml_kem_ciphertext + ephemeral_point, shared_secret


def _encode(public_key):
    return public_key.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def _compare_with_reference(case, seed):
    reference = Reference(case, seed)
    keypair = case.kem(seed=seed)
    assert keypair.public_key == reference.public_key
    # Ours to the reference, and the reference to ours.
    ciphertext, shared_secret = keypair.encapsulate()
    assert reference.decapsulate(ciphertext) == shared_secret
    ciphertext, shared_secret = reference.encapsulate()
    assert keypair.decapsulate(ciphertext) == shared_secret
    return reference


def test_agrees_with_openssl_on_random_keys(case):
    for _ in range(RANDOM_KEYS):
        _compare_with_reference(case, os.urandom(SECRET_KEY_BYTES))


def test_agrees_with_openssl_on_the_draft_seeds(case):
    for vector in json.loads(VECTOR_FILE.read_text())[case.vectors]:
        _compare_with_reference(case, bytes.fromhex(vector["seed"]))


@pytest.mark.parametrize("seed", P256_SEEDS_WITH_A_REJECTED_CANDIDATE)
def test_agrees_with_openssl_when_a_scalar_candidate_is_rejected(seed):
    reference = _compare_with_reference(P256, bytes.fromhex(seed))
    assert reference.rejected == 1


def test_sizes_and_names(case):
    kem = case.kem
    assert kem.ALGORITHM == case.algorithm
    assert kem.SPEC == SPEC
    assert kem.PUBLIC_KEY_SIZE == case.public_key_bytes
    assert kem.SECRET_KEY_SIZE == kem.SEED_SIZE == SECRET_KEY_BYTES
    assert kem.CIPHERTEXT_SIZE == case.ciphertext_bytes
    assert kem.SHARED_SECRET_SIZE == SHARED_SECRET_BYTES
    point_bytes = 1 + 2 * case.scalar_bytes
    assert kem.PUBLIC_KEY_SIZE == case.ml_kem_public_key_bytes + point_bytes
    assert kem.CIPHERTEXT_SIZE == case.ml_kem_ciphertext_bytes + point_bytes


def test_round_trip_and_object_shape(case):
    keypair = case.kem()
    public_key, secret_key = keypair
    assert (len(public_key), len(secret_key)) == (case.public_key_bytes, SECRET_KEY_BYTES)
    assert public_key[case.ml_kem_public_key_bytes] == UNCOMPRESSED_TAG

    result = keypair.encapsulate()
    ciphertext, shared_secret = result
    assert (len(ciphertext), len(shared_secret)) == (case.ciphertext_bytes, SHARED_SECRET_BYTES)
    assert ciphertext[case.ml_kem_ciphertext_bytes] == UNCOMPRESSED_TAG
    assert keypair.decapsulate(result) == shared_secret
    assert keypair.decapsulate(ciphertext) == shared_secret
    assert case.kem.decapsulate(ciphertext, secret_key) == shared_secret
    assert case.kem.decapsulate(result, keypair) == shared_secret
    assert case.kem.encapsulate(keypair).ciphertext != ciphertext

    assert (keypair.algorithm, result.algorithm) == (case.algorithm, case.algorithm)
    assert bytes.fromhex(keypair.to_dict()["secret_key"]) == secret_key
    assert bytes.fromhex(result.to_dict()["ciphertext"]) == ciphertext


def test_repr_names_the_type_and_shows_no_secret(case):
    keypair = case.kem()
    result = keypair.encapsulate()
    assert repr(keypair).startswith("HybridKeypair(%s, " % case.algorithm)
    assert repr(result).startswith("HybridEncapsulationResult(%s, " % case.algorithm)
    assert keypair.secret_key.hex() not in repr(keypair)
    assert result.shared_secret.hex() not in repr(result)


def test_the_secret_key_is_the_seed(case):
    seeded = case.kem(seed=SEED)
    assert seeded.secret_key == seeded.seed == SEED
    assert case.kem(seed=SEED).public_key == seeded.public_key

    fresh = case.kem()
    assert fresh.seed == fresh.secret_key
    again = case.kem(seed=fresh.secret_key)
    assert again.public_key == fresh.public_key
    ciphertext, shared_secret = fresh.encapsulate()
    assert again.decapsulate(ciphertext) == shared_secret


@pytest.mark.parametrize("position", ["first", "last"])
def test_a_changed_ml_kem_part_gives_another_secret(case, position):
    keypair = case.kem()
    ciphertext, shared_secret = keypair.encapsulate()
    changed = bytearray(ciphertext)
    changed[0 if position == "first" else case.ml_kem_ciphertext_bytes - 1] ^= 1
    rejected = keypair.decapsulate(bytes(changed))
    assert len(rejected) == SHARED_SECRET_BYTES
    assert rejected != shared_secret


def test_a_ciphertext_whose_point_is_not_on_the_curve_is_refused(case):
    keypair = case.kem()
    ciphertext = keypair.encapsulate().ciphertext
    point_start = case.ml_kem_ciphertext_bytes
    for position in (point_start + 1, case.ciphertext_bytes - 1):
        changed = bytearray(ciphertext)
        changed[position] ^= 1
        with pytest.raises(DecapsulationError, match="not a point on the curve"):
            keypair.decapsulate(bytes(changed))
    for tag in OTHER_TAGS:
        changed = bytearray(ciphertext)
        changed[point_start] = tag
        with pytest.raises(DecapsulationError):
            case.kem.decapsulate(bytes(changed), keypair.secret_key)
    assert issubclass(DecapsulationError, KyberError)


def test_another_valid_point_gives_another_secret(case):
    keypair = case.kem()
    ciphertext, shared_secret = keypair.encapsulate()
    other = keypair.encapsulate().ciphertext
    spliced = ciphertext[: case.ml_kem_ciphertext_bytes] + other[case.ml_kem_ciphertext_bytes :]
    assert keypair.decapsulate(spliced) != shared_secret


def test_another_key_gives_another_secret(case):
    ciphertext, shared_secret = case.kem().encapsulate()
    assert case.kem().decapsulate(ciphertext) != shared_secret


@pytest.mark.parametrize("delta", [-1, 1])
def test_wrong_sizes(case, delta):
    kem = case.kem
    keypair = kem()
    ciphertext = keypair.encapsulate().ciphertext
    with pytest.raises(InvalidInputError):
        kem(seed=bytes(SECRET_KEY_BYTES + delta))
    with pytest.raises(InvalidInputError):
        kem.encapsulate(bytes(case.public_key_bytes + delta))
    with pytest.raises(InvalidInputError):
        keypair.decapsulate(bytes(case.ciphertext_bytes + delta))
    with pytest.raises(InvalidInputError):
        kem.decapsulate(ciphertext, bytes(SECRET_KEY_BYTES + delta))
    with pytest.raises(InvalidInputError):
        kem.from_keys(bytes(case.public_key_bytes + delta), keypair.secret_key)
    with pytest.raises(InvalidInputError):
        kem.from_keys(keypair.public_key, bytes(SECRET_KEY_BYTES + delta))


@pytest.mark.parametrize("value", ["text", bytearray(SECRET_KEY_BYTES), 7, None])
def test_wrong_types(case, value):
    keypair = case.kem()
    if value is not None:  # None as a seed means "generate one"
        with pytest.raises(InvalidInputError):
            case.kem(seed=value)
    with pytest.raises(InvalidInputError):
        case.kem.encapsulate(value)
    with pytest.raises(InvalidInputError):
        keypair.decapsulate(value)


def test_a_public_key_whose_point_is_not_on_the_curve_is_refused(case):
    public_key = case.kem().public_key
    point_start = case.ml_kem_public_key_bytes
    for position in (point_start + 1, case.public_key_bytes - 1):
        changed = bytearray(public_key)
        changed[position] ^= 1
        with pytest.raises(InvalidEncapsulationKeyError, match="not a point on the curve"):
            case.kem.encapsulate(bytes(changed))
    for tag in OTHER_TAGS:
        changed = bytearray(public_key)
        changed[point_start] = tag
        with pytest.raises(InvalidEncapsulationKeyError):
            case.kem.encapsulate(bytes(changed))


def test_an_ml_kem_part_that_fails_the_modulus_check(case):
    # FIPS 203 section 7.2: all bits set makes every coefficient 4095, above q.
    split = case.ml_kem_public_key_bytes
    public_key = b"\xff" * split + case.kem().public_key[split:]
    with pytest.raises(InvalidEncapsulationKeyError, match="modulo q"):
        case.kem.encapsulate(public_key)


def test_from_keys_rejects_keys_that_do_not_belong_together(case):
    kem = case.kem
    a, b = kem(), kem()
    rebuilt = kem.from_keys(a.public_key, a.secret_key)
    assert tuple(rebuilt) == tuple(a)
    ciphertext, shared_secret = a.encapsulate()
    assert rebuilt.decapsulate(ciphertext) == shared_secret
    with pytest.raises(KeyPairMismatchError):
        kem.from_keys(a.public_key, b.secret_key)
    # The curve point alone is enough for a mismatch.
    split = case.ml_kem_public_key_bytes
    with pytest.raises(KeyPairMismatchError):
        kem.from_keys(a.public_key[:split] + b.public_key[split:], a.secret_key)


def _other_families():
    for case in CASES:
        for other in case.others:
            yield pytest.param(case, other, id="%s-%s" % (case.kem.__name__, other.__name__))


@pytest.mark.parametrize("case,other", list(_other_families()))
def test_objects_of_other_families_are_refused_both_ways(case, other):
    kem = case.kem
    hybrid_key = kem()
    hybrid_result = hybrid_key.encapsulate()
    other_key = other()
    other_result = other_key.encapsulate()

    with pytest.raises(AlgorithmMismatchError):
        kem.encapsulate(other_key)
    with pytest.raises(AlgorithmMismatchError):
        kem.decapsulate(other_result, hybrid_key)
    with pytest.raises(AlgorithmMismatchError):
        kem.decapsulate(hybrid_result, other_key)
    with pytest.raises(AlgorithmMismatchError):
        hybrid_key.decapsulate(other_result)
    with pytest.raises(AlgorithmMismatchError):
        kem.from_keys(other_key, hybrid_key.secret_key)
    with pytest.raises(AlgorithmMismatchError):
        kem.from_keys(hybrid_key.public_key, other_key)

    # Kyber raises TypeError or KyberError for a foreign object; the others
    # raise AlgorithmMismatchError, which is both.
    refusals = (TypeError, KyberError)
    with pytest.raises(refusals):
        other.encapsulate(hybrid_key)
    with pytest.raises(refusals):
        other.decapsulate(hybrid_result, other_key.secret_key)
    with pytest.raises(refusals):
        other.decapsulate(other_result.ciphertext, hybrid_key)
    with pytest.raises(refusals):
        other.from_keys(hybrid_key, other_key.secret_key)
