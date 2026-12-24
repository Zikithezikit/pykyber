"""A call leaves no copy of its secrets on the stack.

An array that a Rust function returns is copied every time it moves, and
`Zeroizing` wipes only the last copy. Each step below calls one function, reads
the stack of this process right after it and looks for the secret. Python keeps
`bytes` on the heap, so a hit is a copy that Rust left behind."""

import os
import threading

import pytest

from pykyber import _pykyber

MEMORY = "/proc/self/mem"
SECRET_BYTES = 32  # d, z, m and a shared secret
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


def _ciphertext_of(message, size, dv):
    """A ciphertext that K-PKE.Decrypt (FIPS 203 Algorithm 15) turns into
    `message` under every key: c1 is zero, so w = v', and c2 holds the
    compressed q/2 or 0 for each bit of the message."""
    bits = int.from_bytes(message, "little")
    half = 1 << (dv - 1)
    c2 = sum((bits >> i & 1) * half << (dv * i) for i in range(8 * SECRET_BYTES))
    return c2.to_bytes(SECRET_BYTES * dv, "little").rjust(size, b"\0")


# dv is the one of FIPS 203 table 2.
@pytest.mark.parametrize("level, dv", [(512, 4), (768, 4), (1024, 5)])
def test_ml_kem_leaves_no_copy(level, dv):
    keygen, encaps, decaps = (
        getattr(_pykyber, "_mlkem_%d_%s" % (level, name)) for name in ("keygen", "encaps", "decaps")
    )
    (ek, dk), stack = _call(keygen)
    assert _pieces(stack, dk[-SECRET_BYTES:]) == 0  # z; d never leaves Rust
    (ciphertext, shared_secret), stack = _call(encaps, ek)
    assert _pieces(stack, shared_secret) == 0
    shared_secret, stack = _call(decaps, ciphertext, dk)
    assert _pieces(stack, shared_secret) == 0
    message = os.urandom(SECRET_BYTES)
    _, stack = _call(decaps, _ciphertext_of(message, len(ciphertext), dv), dk)
    assert _pieces(stack, message) == 0


@pytest.mark.parametrize("level", [512, 768, 1024])
def test_kyber_leaves_no_copy_of_the_secret_key(level):
    """The shared secret is not looked for. It is the output of SHAKE256, and a
    debug build of the Keccak permutation leaves that on the stack (SECURITY.md
    item 15). A release build does not."""
    keypair = getattr(_pykyber, "_keypair_%d" % level)
    for seed in (os.urandom(2 * SECRET_BYTES), None):
        (_, sk), stack = _call(keypair, seed)
        # Its start is enough: the end of a copy of the whole key may be overwritten.
        assert _pieces(stack, sk[:SECRET_BYTES]) == 0
