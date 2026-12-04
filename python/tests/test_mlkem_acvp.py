"""NIST ACVP ML-KEM vectors (ACVP-Server, internalProjection files) through the
public Python API.

The files are fetched by ``scripts/fetch_vectors.py`` into
``tests/vectors/external`` and never committed; a missing file fails the run.

- keyGen: the seed ``d || z`` gives exactly the vector's ``ek`` and ``dk``.
- decapsulation: ``dk`` passes the hash check, so the public decapsulate must
  return the vector's ``k``. That holds for the cases that pin the
  implicit-rejection secret too: a modified ciphertext, a ciphertext that
  decrypts but fails the re-encryption check, and a key with too much noise.
- encapsulation: the vector fixes ``m``, which the public API does not allow,
  so the check is that the output decapsulates, with the paired ``dk``, to the
  same secret.
- key checks: the modulus check (section 7.2) and the hash check (section 7.3)
  through ``encapsulate`` and ``decapsulate``.

The ``FIPS203-tr1`` encapDecap revision (a new test revision against the same
standard) adds more cases for the same functions, plus decapsulation groups
whose key is the seed ``d || z`` (``keyFormat`` "seed").

The files are those of ACVP-Server v1.1.0.44, which added the last two kinds
of decapsulation case to the tr1 file.
"""

import json
from collections import Counter
from pathlib import Path

import pytest

import pykyber

ACVP_DIR = Path(__file__).resolve().parents[2] / "tests" / "vectors" / "external" / "acvp"
KEYGEN_FILE = ACVP_DIR / "ML-KEM-keyGen-FIPS203" / "internalProjection.json"
ENCAP_DECAP_FILE = ACVP_DIR / "ML-KEM-encapDecap-FIPS203" / "internalProjection.json"
TR1_FILE = ACVP_DIR / "ML-KEM-encapDecap-FIPS203-tr1" / "internalProjection.json"

CLASSES = {
    "ML-KEM-512": pykyber.ML_KEM_512,
    "ML-KEM-768": pykyber.ML_KEM_768,
    "ML-KEM-1024": pykyber.ML_KEM_1024,
}
SHARED_SECRET_BYTES = 32

# The ``reason`` of a decapsulation case whose ``ek`` and ``dk`` are a pair.
# "decrypt pass decapsulation fail" is a ciphertext that decrypts to a message
# but fails the re-encryption check (FIPS 203 Algorithm 18).
PAIRED_KEY_REASONS = ("valid decapsulation", "modified ciphertext", "decrypt pass decapsulation fail")
# Cases whose ``dk`` was made with too much noise (upstream's
# LargeEta1KeyManipulator), so that an honest ciphertext decrypts to another
# message and must be rejected implicitly, with how many each expanded-key
# group of the tr1 file has. The vector's ``ek`` is the honest key of
# ``d || z``, not the one inside ``dk``. A seed cannot express such a key.
NOISY_KEY_REASONS = {
    "m' mismatch - off by one term": 5,
    "m' mismatch - off by one value in one term": 2,
    "m' mismatch - off by many terms": 5,
}
CASES_PER_PAIRED_REASON = 5  # in every decapsulation group


def _load(path):
    if not path.exists():
        raise FileNotFoundError("%s is missing; run scripts/fetch_vectors.py" % path)
    return json.loads(path.read_text(encoding="ascii"))["testGroups"]


def _cases(path, function=None, key_format=None):
    """(id, class, test) for the groups of ``function`` (None for keyGen) and
    ``key_format`` (None for any)."""
    prefix = "tr1-" if path == TR1_FILE else ""
    cases = []
    for group in _load(path):
        if function is not None and group["function"] != function:
            continue
        if key_format is not None and group["keyFormat"] != key_format:
            continue
        cls = CLASSES[group["parameterSet"]]
        for test in group["tests"]:
            cases.append(
                pytest.param(cls, test, id="%s%s-tc%d" % (prefix, cls.ALGORITHM, test["tcId"]))
            )
    return cases


def _all_revisions(function, tr1_key_format=None):
    """The original encapDecap cases of ``function`` plus the tr1 ones."""
    return _cases(ENCAP_DECAP_FILE, function) + _cases(TR1_FILE, function, tr1_key_format)


def _b(test, field):
    return bytes.fromhex(test[field])


@pytest.mark.parametrize("cls, test", _cases(KEYGEN_FILE))
def test_keygen_from_seed(cls, test):
    key = cls(seed=_b(test, "d") + _b(test, "z"))
    assert key.public_key == _b(test, "ek")
    assert key.secret_key == _b(test, "dk")


@pytest.mark.parametrize("cls, test", _all_revisions("decapsulation", "expanded"))
def test_decapsulation(cls, test):
    assert cls.decapsulate(_b(test, "c"), _b(test, "dk")) == _b(test, "k")
    if test["reason"] in NOISY_KEY_REASONS:
        # ``ek`` is not the key inside ``dk``, so no key pair can be built.
        with pytest.raises(pykyber.KeyPairMismatchError):
            cls.from_keys(_b(test, "ek"), _b(test, "dk"))
    else:
        assert test["reason"] in PAIRED_KEY_REASONS
        assert cls.from_keys(_b(test, "ek"), _b(test, "dk")).decapsulate(_b(test, "c")) == _b(test, "k")


def test_tr1_decapsulation_case_mix():
    """Every kind of case is there, in the numbers the comments above give,
    so a new kind upstream cannot pass without being looked at."""
    counts = Counter(
        (group["parameterSet"], group["keyFormat"], test["reason"])
        for group in _load(TR1_FILE)
        if group["function"] == "decapsulation"
        for test in group["tests"]
    )
    expected = {}
    for parameter_set in CLASSES:
        for reason in PAIRED_KEY_REASONS:
            expected[parameter_set, "seed", reason] = CASES_PER_PAIRED_REASON
            expected[parameter_set, "expanded", reason] = CASES_PER_PAIRED_REASON
        for reason, cases in NOISY_KEY_REASONS.items():
            expected[parameter_set, "expanded", reason] = cases
    assert counts == expected


@pytest.mark.parametrize("cls, test", _cases(TR1_FILE, "decapsulation", "seed"))
def test_decapsulation_from_seed_key(cls, test):
    key = cls(seed=_b(test, "d") + _b(test, "z"))
    assert key.public_key == _b(test, "ek")
    assert key.secret_key == _b(test, "dk")
    assert key.decapsulate(_b(test, "c")) == _b(test, "k")


@pytest.mark.parametrize("cls, test", _all_revisions("encapsulation"))
def test_encapsulation_decapsulates_to_the_same_secret(cls, test):
    result = cls.encapsulate(_b(test, "ek"))
    assert len(result.ciphertext) == len(_b(test, "c"))
    assert len(result.shared_secret) == SHARED_SECRET_BYTES
    assert cls.decapsulate(result.ciphertext, _b(test, "dk")) == result.shared_secret


@pytest.mark.parametrize("cls, test", _all_revisions("encapsulationKeyCheck"))
def test_encapsulation_key_check(cls, test):
    ek = _b(test, "ek")
    if test["testPassed"]:
        assert len(cls.encapsulate(ek).ciphertext) == cls.CIPHERTEXT_SIZE
    else:
        with pytest.raises(pykyber.InvalidEncapsulationKeyError):
            cls.encapsulate(ek)


@pytest.mark.parametrize("cls, test", _all_revisions("decapsulationKeyCheck"))
def test_decapsulation_key_check(cls, test):
    dk = _b(test, "dk")
    ciphertext = bytes(cls.CIPHERTEXT_SIZE)  # any well-formed ciphertext reaches the key check
    if test["testPassed"]:
        assert len(cls.decapsulate(ciphertext, dk)) == SHARED_SECRET_BYTES
    else:
        with pytest.raises(pykyber.InvalidDecapsulationKeyError):
            cls.decapsulate(ciphertext, dk)
