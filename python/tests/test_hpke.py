"""HPKE (RFC 9180) over the ML-KEM and hybrid classes, under the KEM
identifiers of draft-ietf-hpke-pq-05.

The draft's Appendix A vectors come from ``scripts/fetch_vectors.py`` (pinned
in the manifest, never committed); a missing file fails the run. They are
opened here through the public API; the Rust tests also run them in the
sending direction, which needs the vectors' encapsulation randomness.
Interoperability is checked with the HPKE of the ``cryptography`` package
(OpenSSL), which has ML-KEM-768, ML-KEM-1024, MLKEM768-X25519 and
MLKEM1024-P384.
"""

import hashlib
import json
import os
import threading
import warnings
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hpke as theirs
from cryptography.hazmat.primitives.asymmetric import ec, mlkem, x25519

import pykyber
from pykyber import AlgorithmMismatchError, InvalidInputError, KyberError
from pykyber.hpke import AEAD, KDF, MessageLimitReachedError, OpenError, Suite

VECTORS = Path(__file__).resolve().parents[2] / "tests" / "vectors" / "external" / "hpke_pq" / "test-vectors.json"
# draft-ietf-hpke-pq-05 sections 8.1 and 8.2, written out again to check the module's table.
KEM_IDS = {
    0x0040: pykyber.ML_KEM_512,
    0x0041: pykyber.ML_KEM_768,
    0x0042: pykyber.ML_KEM_1024,
    0x0050: pykyber.ML_KEM_768_P256,
    0x0051: pykyber.ML_KEM_1024_P384,
    0x647A: pykyber.ML_KEM_768_X25519,
}
KEMS = tuple(KEM_IDS.values())
HKDF_VECTORS = len(KEM_IDS)  # Appendix A.1 to A.6, one per KEM
SUITE = Suite(pykyber.ML_KEM_768, KDF.HKDF_SHA256, AEAD.AES_128_GCM)
EXPORT_LIMIT = 255 * 32  # 255 * Nh for HKDF-SHA256 (RFC 9180 section 5.3)


def _hkdf_vectors():
    vectors = [v for v in json.loads(VECTORS.read_text()) if v["kdf_id"] in set(KDF)]
    assert len(vectors) == HKDF_VECTORS
    return vectors


@pytest.mark.parametrize("vector", _hkdf_vectors(), ids=lambda v: KEM_IDS[v["kem_id"]].ALGORITHM)
def test_draft_vectors(vector):
    def field(name):
        return bytes.fromhex(vector[name])

    suite = Suite(KEM_IDS[vector["kem_id"]], vector["kdf_id"], vector["aead_id"])
    keypair = suite.kem(field("skRm"))  # the 64-byte ML-KEM seed, or the 32-byte hybrid secret key
    assert keypair.public_key == field("pkRm")
    recipient = suite.recipient(field("enc"), keypair, info=field("info"))
    for encryption in vector["encryptions"]:
        aad, pt, ct = (bytes.fromhex(encryption[name]) for name in ("aad", "pt", "ct"))
        assert recipient.open(ct, aad=aad) == pt
    for export in vector["exports"]:
        context, value = bytes.fromhex(export["exporter_context"]), bytes.fromhex(export["exported_value"])
        assert recipient.export(context, export["L"]) == value


@pytest.mark.parametrize("kem", KEMS, ids=[kem.ALGORITHM for kem in KEMS])
def test_every_suite_round_trips(kem):
    keypair = kem()
    for kdf in KDF:
        for aead in AEAD:
            suite = Suite(kem, kdf, aead)
            enc, sender = suite.sender(keypair.public_key, info=b"app")
            recipient = suite.recipient(enc, keypair, info=b"app")
            assert sender.export(b"label", 32) == recipient.export(b"label", 32)
            if aead is AEAD.EXPORT_ONLY:
                with pytest.raises(InvalidInputError):
                    sender.seal(b"message")
                with pytest.raises(InvalidInputError):
                    recipient.open(b"ciphertext")
                continue
            for message in (b"", b"first", b"second" * 100):
                assert recipient.open(sender.seal(message, aad=b"header"), aad=b"header") == message
            enc, ciphertext = suite.seal(keypair, b"single", info=b"i", aad=b"a")
            assert suite.open(enc, keypair.secret_key, ciphertext, info=b"i", aad=b"a") == b"single"


def test_a_failed_open_leaves_the_context_where_it_was():
    keypair = pykyber.ML_KEM_768()
    enc, sender = SUITE.sender(keypair)
    recipient = SUITE.recipient(enc, keypair)
    first, second = sender.seal(b"first"), sender.seal(b"second")
    changed = bytes([first[0] ^ 1]) + first[1:]
    for wrong, aad in ((second, b""), (changed, b""), (first[:-1], b""), (first, b"other")):
        with pytest.raises(OpenError):
            recipient.open(wrong, aad=aad)
    assert recipient.open(first) == b"first"
    assert recipient.open(second) == b"second"
    # Another info or another key pair is another context.
    enc, ciphertext = SUITE.seal(keypair, b"message", info=b"app")
    for info, secret_key in ((b"other", keypair), (b"app", pykyber.ML_KEM_768())):
        with pytest.raises(OpenError):
            SUITE.open(enc, secret_key, ciphertext, info=info)
    assert issubclass(OpenError, KyberError) and issubclass(MessageLimitReachedError, KyberError)
    assert pykyber.OpenError is OpenError and pykyber.MessageLimitReachedError is MessageLimitReachedError


def test_threads_sharing_a_context_use_each_sequence_number_once():
    keypair = pykyber.ML_KEM_768()
    enc, sender = SUITE.sender(keypair)
    recipient = SUITE.recipient(enc, keypair)
    ciphertexts = []

    def seal_some(thread):
        for number in range(25):
            ciphertexts.append(sender.seal(b"%d-%d" % (thread, number)))

    threads = [threading.Thread(target=seal_some, args=(thread,)) for thread in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    # Open them in the order of their sequence numbers, whatever order they were appended in.
    remaining = set(ciphertexts)
    assert len(remaining) == len(ciphertexts) == 100
    while remaining:
        for ciphertext in remaining:
            try:
                recipient.open(ciphertext)
            except OpenError:
                continue
            remaining.discard(ciphertext)
            break
        else:
            pytest.fail("no ciphertext has the next sequence number")


def test_a_signal_handler_can_use_a_context_that_is_busy():
    """Python runs a signal handler in the main thread, between any two steps of
    what it interrupts. If that is a method of a context, the lock is held by the
    thread the handler runs in, and the handler must not wait for it."""
    keypair = pykyber.ML_KEM_768()
    enc, sender = SUITE.sender(keypair)
    recipient = SUITE.recipient(enc, keypair)
    opened, exported = [], []

    def handler():
        opened.append(recipient.open(sender.seal(b"from the handler")))
        exported.extend(context.export(b"", 32) for context in (sender, recipient))

    def interrupted():
        with sender._lock, recipient._lock:
            handler()

    # In a thread of its own, so that waiting for ever fails the test and does not hang it.
    thread = threading.Thread(target=interrupted, daemon=True)
    thread.start()
    thread.join(timeout=30)
    assert not thread.is_alive()
    assert opened == [b"from the handler"] and exported[0] == exported[1]


@pytest.mark.skipif(not hasattr(os, "fork"), reason="no fork on this platform")
@pytest.mark.parametrize("hidden_by", (None, "pid", "count"))
def test_a_forked_copy_of_a_sender_does_not_seal(hidden_by):
    keypair = pykyber.ML_KEM_768()
    enc, sender = SUITE.sender(keypair)
    setup_pid = os.getpid()
    with warnings.catch_warnings():
        # Python warns about fork() when other threads are alive; the child only seals and exits.
        warnings.simplefilter("ignore", DeprecationWarning)
        child = os.fork()
    if child == 0:
        status = 1
        try:
            if hidden_by == "pid":
                # Once a process has exited, the system can give its pid to a copy of it.
                os.getpid = lambda: setup_pid
            elif hidden_by == "count":
                # A fork() made by C code does not run the hook that counts.
                pykyber.hpke._forks -= 1
            sender.seal(b"same key, same sequence number")
        except KyberError:
            status = 0
        finally:
            os._exit(status)  # whatever happened, pytest must not go on in the child
    assert os.waitpid(child, 0)[1] == 0
    assert SUITE.recipient(enc, keypair).open(sender.seal(b"message")) == b"message"


def test_suites_without_an_identifier_are_refused():
    for kem in (pykyber.Kyber768, pykyber.TLS_X25519_ML_KEM_768, object, "ML-KEM-768"):
        with pytest.raises(InvalidInputError):
            Suite(kem, KDF.HKDF_SHA256, AEAD.AES_128_GCM)
    swapped = (AEAD.AES_256_GCM, KDF.HKDF_SHA512)
    for kdf, aead in ((0x0010, AEAD.AES_128_GCM), (KDF.HKDF_SHA256, 0x0004), (True, 1), ("1", 1), (1, 1.0), swapped):
        with pytest.raises(InvalidInputError):
            Suite(pykyber.ML_KEM_768, kdf, aead)
    suite = Suite(pykyber.ML_KEM_768, 1, 3)
    assert (suite.kdf, suite.aead) == (KDF.HKDF_SHA256, AEAD.CHACHA20_POLY1305)
    assert suite == Suite(pykyber.ML_KEM_768, KDF.HKDF_SHA256, AEAD.CHACHA20_POLY1305)
    assert repr(SUITE) == "Suite(ML_KEM_768, KDF.HKDF_SHA256, AEAD.AES_128_GCM)"


def test_keys_of_other_classes_are_refused():
    ciphertext_size = pykyber.ML_KEM_768.CIPHERTEXT_SIZE
    for foreign in (pykyber.Kyber768(), pykyber.ML_KEM_1024(), pykyber.ML_KEM_768_X25519(), pykyber.ML_KEM_512()):
        with pytest.raises(AlgorithmMismatchError):
            SUITE.sender(foreign)
        with pytest.raises(AlgorithmMismatchError):
            SUITE.recipient(bytes(ciphertext_size), foreign)


@pytest.mark.parametrize("value", [None, "text", bytearray(b"x"), memoryview(b"x"), 1])
def test_wrong_types_are_refused(value):
    keypair = pykyber.ML_KEM_768()
    enc, sender = SUITE.sender(keypair)
    recipient = SUITE.recipient(enc, keypair)
    calls = (
        lambda: SUITE.sender(keypair, info=value),
        lambda: SUITE.sender(value),
        lambda: SUITE.recipient(value, keypair),
        lambda: SUITE.recipient(enc, keypair, info=value),
        lambda: sender.seal(value),
        lambda: sender.seal(b"", aad=value),
        lambda: recipient.open(value),
        lambda: recipient.open(b"", aad=value),
        lambda: sender.export(value, 32),
    )
    for call in calls:
        with pytest.raises(InvalidInputError):
            call()


def test_wrong_sizes_and_export_lengths_are_refused():
    keypair = pykyber.ML_KEM_768()
    enc, sender = SUITE.sender(keypair)
    for wrong in (enc[:-1], enc + b"\0", b""):
        with pytest.raises(InvalidInputError):
            SUITE.recipient(wrong, keypair)
    with pytest.raises(InvalidInputError):
        SUITE.sender(keypair.public_key[:-1])
    with pytest.raises(InvalidInputError):
        SUITE.recipient(enc, keypair.secret_key[:-1])
    assert len(sender.export(b"", EXPORT_LIMIT)) == EXPORT_LIMIT
    assert sender.export(b"", 0) == b""
    for length in (-1, EXPORT_LIMIT + 1, 2**64, 1.0, True, None):
        with pytest.raises(InvalidInputError):
            sender.export(b"", length)


def test_kem_errors_come_through():
    public_key = bytearray(pykyber.ML_KEM_768().public_key)
    public_key[0] = public_key[1] = 0xFF  # the first coefficient is 4095, not below q (FIPS 203 section 7.2)
    with pytest.raises(pykyber.InvalidEncapsulationKeyError):
        SUITE.seal(bytes(public_key), b"message")
    suite = Suite(pykyber.ML_KEM_768_P256, KDF.HKDF_SHA256, AEAD.AES_128_GCM)
    keypair = pykyber.ML_KEM_768_P256()
    enc, _ = suite.seal(keypair, b"message")
    off_the_curve = enc[:-1] + bytes([enc[-1] ^ 1])  # y changed: not a point of P-256
    with pytest.raises(pykyber.DecapsulationError):
        suite.recipient(off_the_curve, keypair)


def test_repr_shows_no_secret():
    keypair = pykyber.ML_KEM_768()
    enc, sender = SUITE.sender(keypair)
    recipient = SUITE.recipient(enc, keypair)
    assert repr(sender) == "SenderContext(Suite(ML_KEM_768, KDF.HKDF_SHA256, AEAD.AES_128_GCM))"
    assert repr(recipient) == "RecipientContext(Suite(ML_KEM_768, KDF.HKDF_SHA256, AEAD.AES_128_GCM))"
    assert not hasattr(sender, "open") and not hasattr(recipient, "seal")


def _x_wing_key(keypair):
    # expandDecapsulationKey (draft-connolly-cfrg-xwing-kem-11 section 5.2): SHAKE256(sk, 96).
    expanded = hashlib.shake_256(keypair.secret_key).digest(96)
    ml_kem_key = mlkem.MLKEM768PrivateKey.from_seed_bytes(expanded[:64])
    return theirs.MLKEM768X25519PrivateKey(ml_kem_key, x25519.X25519PrivateKey.from_private_bytes(expanded[64:]))


P384_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973
P384_SCALAR_BYTES = 48


def _p384_key(keypair):
    # expandDecapsKeyG (draft-irtf-cfrg-hybrid-kems-12 section 5.1.1): SHAKE256 to the ML-KEM seed
    # and the curve seed, and RandomScalar (concrete-hybrid-kems-04 section 3.1.1), whose one
    # candidate is out of range with probability below 2^-190.
    expanded = hashlib.shake_256(keypair.secret_key).digest(64 + P384_SCALAR_BYTES)
    scalar = int.from_bytes(expanded[64:], "big")
    assert 0 < scalar < P384_ORDER
    ml_kem_key = mlkem.MLKEM1024PrivateKey.from_seed_bytes(expanded[:64])
    return theirs.MLKEM1024P384PrivateKey(ml_kem_key, ec.derive_private_key(scalar, ec.SECP384R1()))


INTEROP = (
    (pykyber.ML_KEM_768, theirs.KEM.MLKEM768, lambda kp: mlkem.MLKEM768PrivateKey.from_seed_bytes(kp.seed)),
    (pykyber.ML_KEM_1024, theirs.KEM.MLKEM1024, lambda kp: mlkem.MLKEM1024PrivateKey.from_seed_bytes(kp.seed)),
    (pykyber.ML_KEM_768_X25519, theirs.KEM.MLKEM768_X25519, _x_wing_key),
    (pykyber.ML_KEM_1024_P384, theirs.KEM.MLKEM1024_P384, _p384_key),
)
THEIR_KDFS = {KDF.HKDF_SHA256: theirs.KDF.HKDF_SHA256, KDF.HKDF_SHA384: theirs.KDF.HKDF_SHA384, KDF.HKDF_SHA512: theirs.KDF.HKDF_SHA512}
THEIR_AEADS = {
    AEAD.AES_128_GCM: theirs.AEAD.AES_128_GCM,
    AEAD.AES_256_GCM: theirs.AEAD.AES_256_GCM,
    AEAD.CHACHA20_POLY1305: theirs.AEAD.CHACHA20_POLY1305,
}


@pytest.mark.parametrize("kem, their_kem, their_key", INTEROP, ids=[kem.ALGORITHM for kem, _, _ in INTEROP])
def test_messages_to_and_from_cryptography(kem, their_kem, their_key):
    keypair = kem()
    private_key = their_key(keypair)
    for kdf, their_kdf in THEIR_KDFS.items():
        for aead, their_aead in THEIR_AEADS.items():
            ours, other = Suite(kem, kdf, aead), theirs.Suite(their_kem, their_kdf, their_aead)
            # Their single-shot API takes and gives enc || ciphertext.
            enc, ciphertext = ours.seal(keypair, b"to cryptography", info=b"interop")
            assert other.decrypt(enc + ciphertext, private_key, info=b"interop") == b"to cryptography"
            sealed = other.encrypt(b"from cryptography", private_key.public_key(), info=b"interop")
            enc, ciphertext = sealed[: kem.CIPHERTEXT_SIZE], sealed[kem.CIPHERTEXT_SIZE :]
            assert ours.open(enc, keypair, ciphertext, info=b"interop") == b"from cryptography"
