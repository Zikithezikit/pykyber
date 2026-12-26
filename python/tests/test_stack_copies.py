"""A call leaves no copy of its secrets on the stack.

An array that a Rust function returns is copied every time it moves, and
`Zeroizing` wipes only the last copy. Each step below calls one function, reads
the stack of this process right after it and looks for the secret. Python keeps
`bytes` on the heap, so a hit is a copy that Rust left behind.

The curve, AEAD and HMAC crates leave copies of their own (Security status in the wiki), so
private scalars, the curve half of a TLS secret, the round keys of AES and the
HMAC states of HPKE are not looked for."""

import hmac
import os
import struct
import threading

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from pykyber import _pykyber

MEMORY = "/proc/self/mem"
SECRET_BYTES = 32  # d, z, m, the secret key of a hybrid and an ML-KEM shared secret
# A copy may be partly overwritten. Keccak leaves pieces of its state
# (SECURITY.md item 15), at most 16 bytes long where this was measured. This is
# one 8-byte lane more.
PIECE_BYTES = 24
# Reading the stack reuses the first few kilobytes under the test. The calls
# are made this many C frames further down, where the read does not reach.
C_FRAMES = 8
# Only the last round of a measurement counts. Before it, the stack grows to its
# final size and every library function is called once: on a first call the
# dynamic linker saves the vector registers on the stack, and those can still
# hold the bytes that were copied last.
ROUNDS = 3

pytestmark = pytest.mark.skipif(
    not os.path.exists(MEMORY), reason="reads its own memory through /proc"
)


def _stack_range():
    with open("/proc/self/maps") as maps:
        line = next(line for line in maps if line.rstrip().endswith("[stack]"))
    start, end = (int(address, 16) for address in line.split()[0].split("-"))
    return start, end - start


def _further_down(frames, function, args):
    if frames == 0:
        return function(*args)
    # map() calls back from C, so every level has a C frame of its own.
    return next(map(lambda _: _further_down(frames - 1, function, args), (None,)))


def _call(function, *args):
    """The result of `function(*args)` and the stack right after it."""
    if threading.current_thread() is not threading.main_thread():
        pytest.skip("reads the stack of the main thread")
    memory = os.open(MEMORY, os.O_RDONLY)
    try:
        for _ in range(ROUNDS):
            start, size = _stack_range()
            result = _further_down(C_FRAMES, function, args)
            # Nothing may come before this read: it would reuse the stack.
            stack = os.pread(memory, size, start)
    finally:
        os.close(memory)
    assert len(stack) == size
    return result, stack


def _pieces(stack, secret):
    """How many of the pieces of `secret` are on the stack."""
    starts = range(len(secret) - PIECE_BYTES + 1)
    return sum(secret[i : i + PIECE_BYTES] in stack for i in starts)


def _functions(name):
    return (getattr(_pykyber, name + end) for end in ("_keygen", "_encaps", "_decaps"))


def _ciphertext_of(message, size, dv):
    """A ciphertext that K-PKE.Decrypt (FIPS 203 Algorithm 15) turns into
    `message` under every key: c1 is zero, so w = v', and c2 holds the
    compressed q/2 or 0 for each bit of the message."""
    bits = int.from_bytes(message, "little")
    half = 1 << (dv - 1)
    c2 = sum((bits >> i & 1) * half << (dv * i) for i in range(8 * SECRET_BYTES))
    return c2.to_bytes(SECRET_BYTES * dv, "little").rjust(size, b"\0")


# dv is the one of FIPS 203 table 2.
@pytest.mark.parametrize("name, dv", [("_mlkem_512", 4), ("_mlkem_768", 4), ("_mlkem_1024", 5)])
def test_ml_kem_leaves_no_copy(name, dv):
    keygen, encaps, decaps = _functions(name)
    (ek, dk, seed), stack = _call(keygen)
    d, z = seed[:SECRET_BYTES], seed[SECRET_BYTES:]
    assert (_pieces(stack, d), _pieces(stack, z)) == (0, 0)
    (ciphertext, shared_secret), stack = _call(encaps, ek)
    assert _pieces(stack, shared_secret) == 0
    shared_secret, stack = _call(decaps, ciphertext, dk)
    assert _pieces(stack, shared_secret) == 0
    message = os.urandom(SECRET_BYTES)
    _, stack = _call(decaps, _ciphertext_of(message, len(ciphertext), dv), dk)
    assert _pieces(stack, message) == 0


@pytest.mark.parametrize(
    "name", ["_ml_kem_768_x25519", "_ml_kem_768_p256", "_ml_kem_1024_p384"]
)
def test_a_hybrid_leaves_no_copy(name):
    keygen, encaps, decaps = _functions(name)
    (pk, sk), stack = _call(keygen)
    assert _pieces(stack, sk) == 0
    (ciphertext, shared_secret), stack = _call(encaps, pk)
    assert _pieces(stack, shared_secret) == 0
    shared_secret, stack = _call(decaps, ciphertext, sk)
    assert (_pieces(stack, shared_secret), _pieces(stack, sk)) == (0, 0)


@pytest.mark.parametrize(
    "name, ml_kem_half",
    [
        ("_tls_x25519_mlkem768", slice(SECRET_BYTES)),
        ("_tls_secp256r1_mlkem768", slice(-SECRET_BYTES, None)),
        ("_tls_secp384r1_mlkem1024", slice(-SECRET_BYTES, None)),
    ],
)
def test_a_tls_group_leaves_no_copy(name, ml_kem_half):
    keygen, encaps, decaps = _functions(name)
    pk, sk = keygen()
    (ciphertext, shared_secret), stack = _call(encaps, pk)
    assert _pieces(stack, shared_secret[ml_kem_half]) == 0
    shared_secret, stack = _call(decaps, ciphertext, sk)
    assert _pieces(stack, shared_secret[ml_kem_half]) == 0


@pytest.mark.parametrize("level", [512, 768, 1024])
def test_kyber_leaves_no_copy(level):
    keypair, encapsulate, decapsulate = (
        getattr(_pykyber, "%s_%d" % (name, level))
        for name in ("_keypair", "_encapsulate", "_decapsulate")
    )
    for seed in (os.urandom(2 * SECRET_BYTES), None):
        (pk, sk), stack = _call(keypair, seed)
        # Its start is enough: the end of a copy of the whole key may be overwritten.
        assert _pieces(stack, sk[:SECRET_BYTES]) == 0
    (ciphertext, shared_secret), stack = _call(encapsulate, pk)
    assert _pieces(stack, shared_secret) == 0
    shared_secret, stack = _call(decapsulate, ciphertext, sk)
    assert _pieces(stack, shared_secret) == 0


def _key_and_nonce(suite_ids, shared_secret):
    """The AES-128-GCM key and the base nonce of a context with an empty info
    (RFC 9180 sections 4 and 5.1, mode_base with HKDF-SHA256)."""
    suite = b"HPKE-v1HPKE" + struct.pack(">3H", *suite_ids)

    def extract(salt, label):
        return hmac.digest(salt, suite + label, "sha256")

    def expand(label, size):
        info = struct.pack(">H", size) + suite + label + context + b"\x01"
        return hmac.digest(secret, info, "sha256")[:size]

    secret = extract(shared_secret, b"secret")
    context = b"\x00" + extract(b"", b"psk_id_hash") + extract(b"", b"info_hash")
    return expand(b"key", 16), expand(b"base_nonce", 12)  # Nk and Nn, RFC 9180 table 5


def test_hpke_leaves_no_copy_of_the_aead_key():
    keygen, _, decaps = _functions("_mlkem_768")
    ek, dk, _ = keygen()
    suite_ids = (0x0041, 0x0001, 0x0001)  # ML-KEM-768, HKDF-SHA256, AES-128-GCM
    enc, sender = _pykyber._hpke_setup_sender(*suite_ids, ek, b"")
    recipient = _pykyber._hpke_setup_recipient(*suite_ids, enc, dk, b"")
    sealed = []
    _, after_seal = _call(lambda: sealed.append(sender.seal(b"", b"message")))
    unopened = iter(sealed)
    _, after_open = _call(lambda: recipient.open(b"", next(unopened)))
    # Computed only now, so that this code leaves nothing for the reads above.
    key, nonce = _key_and_nonce(suite_ids, decaps(enc, dk))
    assert AESGCM(key).decrypt(nonce, sealed[0], b"") == b"message"
    assert (after_seal.count(key), after_open.count(key)) == (0, 0)
