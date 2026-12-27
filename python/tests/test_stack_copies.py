"""A call leaves no copy of its secrets on the stack.

An array that a Rust function returns is copied every time it moves, and
`Zeroizing` wipes only the last copy. Each step below calls one function, reads
the stack of this process right after it and looks for the secret. Python keeps
`bytes` on the heap, so a hit is a copy that Rust left behind.

`src/stack.rs` wipes the stack that a call has used. The last test checks that for
every function, whatever the call has left there."""

import hashlib
import hmac
import os
import struct
import threading

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from pykyber import _pykyber

MEMORY = "/proc/self/mem"
SECRET_BYTES = 32  # d, z, m, the secret key of a hybrid and an ML-KEM shared secret
# A copy may be partly overwritten, so one register full of it counts.
PIECE_BYTES = 8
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


def _pieces(stack, *secrets):
    """How many of the pieces of `secrets` are on the stack."""
    starts = [(secret, i) for secret in secrets for i in range(len(secret) - PIECE_BYTES + 1)]
    return sum(secret[i : i + PIECE_BYTES] in stack for secret, i in starts)


def _in_registers(number, order):
    """The big-endian `number` as the curve code keeps it: lowest byte first, plain
    and in Montgomery form, which is multiplied by a power of two modulo the order."""
    bits = 8 * len(number)
    montgomery = (int.from_bytes(number, "big") << bits) % order
    return number[::-1], montgomery.to_bytes(len(number), "little")


def _clamped(scalar):
    """An X25519 scalar as it is used (RFC 7748 section 5), and as it is given."""
    return bytes([scalar[0] & 248]) + scalar[1:31] + bytes([scalar[31] & 127 | 64]), scalar


# The forms in which a private scalar of each curve can turn up. The orders are
# those of SP 800-186 sections 3.2.1.3 and 3.2.1.4.
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P384_ORDER = int("F" * 48 + "C7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973", 16)
SCALAR_FORMS = {
    "x25519": _clamped,
    "p256": lambda scalar: _in_registers(scalar, P256_ORDER),
    "p384": lambda scalar: _in_registers(scalar, P384_ORDER),
}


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
    "name, curve, scalar_bytes",
    [("_ml_kem_768_x25519", "x25519", 32), ("_ml_kem_768_p256", "p256", 32), ("_ml_kem_1024_p384", "p384", 48)],
)
def test_a_hybrid_leaves_no_copy(name, curve, scalar_bytes):
    keygen, encaps, decaps = _functions(name)
    (pk, sk), after_keygen = _call(keygen)
    (ciphertext, shared_secret), stack = _call(encaps, pk)
    assert _pieces(stack, shared_secret) == 0
    shared_secret, stack = _call(decaps, ciphertext, sk)
    assert (_pieces(stack, shared_secret), _pieces(stack, sk)) == (0, 0)
    # The secret key expands to d, z and the private scalar.
    scalar = hashlib.shake_256(sk).digest(2 * SECRET_BYTES + scalar_bytes)[2 * SECRET_BYTES :]
    scalars = SCALAR_FORMS[curve](scalar)
    assert (_pieces(after_keygen, sk), _pieces(after_keygen, *scalars), _pieces(stack, *scalars)) == (0, 0, 0)


@pytest.mark.parametrize(
    "name, curve, scalar_half",
    [
        ("_tls_x25519_mlkem768", "x25519", slice(-32, None)),
        ("_tls_secp256r1_mlkem768", "p256", slice(32)),
        ("_tls_secp384r1_mlkem1024", "p384", slice(48)),
    ],
)
def test_a_tls_group_leaves_no_copy(name, curve, scalar_half):
    keygen, encaps, decaps = _functions(name)
    (pk, sk), after_keygen = _call(keygen)
    (ciphertext, shared_secret), after_encaps = _call(encaps, pk)
    _, after_decaps = _call(decaps, ciphertext, sk)
    scalars = SCALAR_FORMS[curve](sk[scalar_half])
    assert (_pieces(after_keygen, *scalars), _pieces(after_decaps, *scalars)) == (0, 0)
    # The curve code keeps the shared x-coordinate with the lowest byte first.
    secrets = shared_secret, shared_secret[::-1]
    assert (_pieces(after_encaps, *secrets), _pieces(after_decaps, *secrets)) == (0, 0)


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


def _rotate(lane, by):
    return (lane << by | lane >> (64 - by)) & (2**64 - 1)


def _keccak(data, rate, suffix):
    """The 32-byte hash of `data` and every lane of the states on the way to it.
    Written from FIPS 202: theta, rho and pi, chi and iota are its algorithms 1 to 6."""
    lanes, state = set(), [0] * 25  # lane (x, y) is state[x + 5 * y]
    offsets, x, y = [0] * 25, 1, 0
    for t in range(24):
        offsets[x + 5 * y] = (t + 1) * (t + 2) // 2 % 64
        x, y = y, (2 * x + 3 * y) % 5
    data = bytearray(data + bytes([suffix]))
    data += bytes(-len(data) % rate)
    data[-1] |= 0x80
    for block in range(0, len(data), rate):
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(data[block + 8 * i : block + 8 * i + 8], "little")
        register = 1
        for _ in range(24):
            c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20] for x in range(5)]
            d = [c[(x + 4) % 5] ^ _rotate(c[(x + 1) % 5], 1) for x in range(5)]
            a = [lane ^ d[i % 5] for i, lane in enumerate(state)]
            sources = [(x + 3 * y) % 5 + 5 * x for y in range(5) for x in range(5)]
            b = [_rotate(a[source], offsets[source]) for source in sources]
            rows = [b[i // 5 * 5 : i // 5 * 5 + 5] for i in range(25)]
            state = [rows[i][i % 5] ^ (~rows[i][(i + 1) % 5] & rows[i][(i + 2) % 5]) for i in range(25)]
            for j in range(7):
                state[0] ^= (register & 1) << (2**j - 1)
                register = register << 1 ^ (register >> 7) * 0x171
            lanes.update(c, d, a, b, state)
    return b"".join(lane.to_bytes(8, "little") for lane in state[:4]), lanes


def _left(stack, lanes):
    return sum(lane.to_bytes(8, "little") in stack for lane in lanes if lane)


SHA3_256, SHAKE256 = (136, 0x06), (136, 0x1F)  # rate and suffix, FIPS 202 sections 6.1 and 6.2


def _x25519(scalar, point):
    return X25519PrivateKey.from_private_bytes(scalar).exchange(X25519PublicKey.from_public_bytes(point))


def _ecdh(curve):
    def exchange(scalar, point):
        key = ec.derive_private_key(int.from_bytes(scalar, "big"), curve)
        return key.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(curve, point))

    return exchange


# The last hash of a call is the one that nothing overwrites. A hybrid ends with
# the hash of both shared secrets, Kyber with the hash that makes the shared secret.
@pytest.mark.parametrize(
    "name, ml_kem, point_bytes, exchange, scalar_bytes, label",
    [
        ("_ml_kem_768_x25519", "_mlkem_768", 32, _x25519, 32, b"\\.//^\\"),
        ("_ml_kem_768_p256", "_mlkem_768", 65, _ecdh(ec.SECP256R1()), 32, b"MLKEM768-P256"),
        ("_ml_kem_1024_p384", "_mlkem_1024", 97, _ecdh(ec.SECP384R1()), 48, b"MLKEM1024-P384"),
    ],
)
def test_the_last_hash_of_a_hybrid_leaves_nothing(name, ml_kem, point_bytes, exchange, scalar_bytes, label):
    keygen, encaps, decaps = _functions(name)
    pk, sk = keygen()
    (ciphertext, shared_secret), after_encaps = _call(encaps, pk)
    _, after_decaps = _call(decaps, ciphertext, sk)
    seeds = hashlib.shake_256(sk).digest(2 * SECRET_BYTES + scalar_bytes)
    ml_kem_keygen, _, ml_kem_decaps = _functions(ml_kem)
    _, dk, _ = ml_kem_keygen(seeds[: 2 * SECRET_BYTES])
    peer = ciphertext[-point_bytes:]
    secrets = ml_kem_decaps(ciphertext[:-point_bytes], dk) + exchange(seeds[2 * SECRET_BYTES :], peer)
    digest, lanes = _keccak(secrets + peer + pk[-point_bytes:] + label, *SHA3_256)
    assert digest == shared_secret
    assert (_left(after_encaps, lanes), _left(after_decaps, lanes)) == (0, 0)


@pytest.mark.parametrize("level", [512, 768, 1024])
def test_the_last_hash_of_kyber_leaves_nothing(level):
    keypair, encapsulate, decapsulate = (
        getattr(_pykyber, "%s_%d" % (name, level)) for name in ("_keypair", "_encapsulate", "_decapsulate")
    )
    pk, sk = keypair(None)
    ciphertext = bytes(len(encapsulate(pk)[0]))  # not a valid one, so z, the end of sk, takes the place of K-bar
    shared_secret, stack = _call(decapsulate, ciphertext, sk)
    digest, lanes = _keccak(sk[-SECRET_BYTES:] + hashlib.sha3_256(ciphertext).digest(), *SHAKE256)
    assert digest == shared_secret
    assert _left(stack, lanes) == 0


# What src/stack.rs wipes in a release build. A debug build wipes more.
HPKE_MESSAGE, KEM, KYBER1024 = 8 * 1024, 24 * 1024, 34 * 1024
PATTERN = b"\xa5"
# The writing of the pattern uses the stack too, so it stays this far away from itself.
OUT_OF_REACH = 4 * 1024
# Room for what the wipe's own call of memset leaves below the zeros: a return
# address and a pointer or two.
MEMSET_FRAME_BYTES = 256
# Code that runs after the wipe uses at most this much of the zeros again. It was
# up to 0.9 KiB on x86_64 and aarch64 and 1.1 KiB on s390x.
USED_AGAIN = 2 * 1024
ML_KEMS = ["_mlkem_512", "_mlkem_768", "_mlkem_1024"]
HYBRIDS = ["_ml_kem_768_x25519", "_ml_kem_768_p256", "_ml_kem_1024_p384"]
TLS_GROUPS = ["_tls_x25519_mlkem768", "_tls_secp256r1_mlkem768", "_tls_secp384r1_mlkem1024"]


def _calls_of(name):
    """Every private function of one algorithm: what is wiped after it, and its arguments."""
    if name.startswith("kyber"):
        keygen, encaps, decaps = (
            getattr(_pykyber, "%s_%s" % (step, name[5:])) for step in ("_keypair", "_encapsulate", "_decapsulate")
        )
        pk, sk = keygen(None)
        wiped = KYBER1024 if name == "kyber1024" else KEM
        return [(wiped, keygen, None), (wiped, encaps, pk), (wiped, decaps, encaps(pk)[0], sk)]
    if name.startswith("hpke"):
        # MLKEM1024-P384 and HKDF-SHA512, the largest, with AES-256-GCM or ChaCha20Poly1305.
        suite = (0x0051, 0x0003, 0x0002 if name == "hpke_aes" else 0x0003)
        pk, sk = _pykyber._ml_kem_1024_p384_keygen()
        enc, sender = _pykyber._hpke_setup_sender(*suite, pk, b"")
        recipient = _pykyber._hpke_setup_recipient(*suite, enc, sk, b"")
        sealed = iter([sender.seal(b"", b"message") for _ in range(ROUNDS + 1)])
        return [
            (KEM, _pykyber._hpke_setup_sender, *suite, pk, b""),
            (KEM, _pykyber._hpke_setup_recipient, *suite, enc, sk, b""),
            (HPKE_MESSAGE, sender.seal, b"", b"message"),
            (HPKE_MESSAGE, lambda: recipient.open(b"", next(sealed)),),
            (HPKE_MESSAGE, sender.export, b"", SECRET_BYTES),
            (HPKE_MESSAGE, recipient.export, b"", SECRET_BYTES),
        ]
    keygen, encaps, decaps = _functions(name)
    pk, sk = keygen()[:2]
    check = getattr(_pykyber, name + "_check_keypair")
    # The TLS groups take no seed.
    seeded = [] if name in TLS_GROUPS else [(KEM, keygen, os.urandom(2 * SECRET_BYTES if name in ML_KEMS else SECRET_BYTES))]
    return [*seeded, (KEM, keygen), (KEM, encaps, pk), (KEM, decaps, encaps(pk)[0], sk), (KEM, check, pk, sk)]


def _stack_after(function, args):
    """The stack after a call that found PATTERN on all of it."""
    _call(function, *args)  # The stack has its final size after this.
    memory = os.open(MEMORY, os.O_RDWR)
    syscall = os.open("/proc/self/syscall", os.O_RDONLY)
    try:
        start, size = _stack_range()
        # This names the system call that reads it: number, arguments, stack pointer, program counter.
        stack_pointer = int(os.read(syscall, 1024).split()[-2], 16)
        os.pwrite(memory, PATTERN * (stack_pointer - OUT_OF_REACH - start), start)
        _further_down(C_FRAMES, function, args)
        return os.pread(memory, size, start)
    finally:
        os.close(syscall)
        os.close(memory)


@pytest.mark.parametrize("name", [*ML_KEMS, *HYBRIDS, *TLS_GROUPS, "kyber512", "kyber768", "kyber1024", "hpke_aes", "hpke_chacha"])
def test_the_used_stack_is_wiped(name):
    """The stack grows down. Below the wiped part the pattern is still there, so
    the call did not use more than is wiped, and above it there are zeros. Code
    that runs after the wipe uses only the upper end of them again."""
    for wiped, function, *args in _calls_of(name):
        used = _stack_after(function, args).lstrip(PATTERN)[MEMSET_FRAME_BYTES:]
        zeros = len(used) - len(used.lstrip(b"\0"))
        assert zeros > wiped - USED_AGAIN, function
