"""Throw malformed and edge-case inputs at the four private X-Wing functions.

Every call must return bytes of the documented size or raise a KyberError
subclass (TypeError for an argument that is not bytes). Anything else, above
all pyo3's PanicException, is a failure. Run against a debug build, where
integer overflow and debug assertions panic.
"""
import collections
import random
import sys

import pykyber
from pykyber import _pykyber as ext

PK, SK, CT, SS = 1216, 32, 1120, 32
PK_M, CT_M = 1184, 1088
Q = 3329
P25519 = 2**255 - 19
rng = random.Random(int(sys.argv[1]) if len(sys.argv) > 1 else 61)
outcomes = collections.Counter()
failures = []


def rand(n):
    return rng.randbytes(n)


def le32(value):
    return (value % 2**256).to_bytes(32, "little")


# u-coordinates that X25519 implementations get wrong: 0, 1, the other points
# of small order, p-1, p, p+1 (non-canonical), and all bits set.
LOW_ORDER = [
    0, 1,
    325606250916557431795983626356110631294008115727848805560023387167927233504,
    39382357235489614581723060781553021112529911719440698176882885853963445705823,
    P25519 - 1, P25519, P25519 + 1,
    P25519 + 325606250916557431795983626356110631294008115727848805560023387167927233504,
    2 * P25519 - 1, 2 * P25519, 2 * P25519 + 1, 2**256 - 1,
]
CURVE_EDGES = [le32(u) for u in LOW_ORDER]


def pack12(coefficients):
    out = bytearray()
    for a, b in zip(coefficients[0::2], coefficients[1::2]):
        out += bytes([a & 0xFF, (a >> 8) | ((b & 0xF) << 4), b >> 4])
    return bytes(out)


def ml_kem_part(kind):
    """A 1184-byte pk_M: 3 * 256 coefficients of 12 bits, then rho."""
    n = 3 * 256
    if kind == "zero":
        coefficients = [0] * n
    elif kind == "q-1":
        coefficients = [Q - 1] * n
    elif kind == "q":
        coefficients = [Q] * n
    elif kind == "one-q":
        coefficients = [rng.randrange(Q) for _ in range(n)]
        coefficients[rng.randrange(n)] = rng.choice([Q, Q + 1, 4095])
    else:
        coefficients = [rng.randrange(Q) for _ in range(n)]
    return pack12(coefficients) + rand(32)


def call(name, fn, sizes, *args):
    try:
        result = fn(*args)
    except pykyber.KyberError as e:
        outcomes[name, type(e).__name__] += 1
        return None
    except TypeError:
        outcomes[name, "TypeError"] += 1
        return None
    except BaseException as e:  # PanicException lands here
        failures.append((name, type(e).__name__, str(e)[:200], [len(a) if hasattr(a, "__len__") else a for a in args]))
        return None
    parts = result if isinstance(result, tuple) else (result,)
    if result is not None and [len(p) for p in parts] != sizes:
        failures.append((name, "wrong output size", [len(p) for p in parts]))
    outcomes[name, "ok"] += 1
    return result


def encaps(pk):
    return call("encaps", ext._ml_kem_768_x25519_encaps, [CT, SS], pk)


def decaps(ct, sk):
    return call("decaps", ext._ml_kem_768_x25519_decaps, [SS], ct, sk)


def keygen(seed):
    return call("keygen", ext._ml_kem_768_x25519_keygen, [PK, SK], seed)


def check(pk, sk):
    return call("check_keypair", ext._ml_kem_768_x25519_check_keypair, [], pk, sk)


pk, sk = ext._ml_kem_768_x25519_keygen()
ct, ss = ext._ml_kem_768_x25519_encaps(pk)
assert ext._ml_kem_768_x25519_decaps(ct, sk) == ss

# 1. Every length around the real ones, zeros and random bytes.
for n in list(range(0, 80)) + list(range(1050, 1300)) + [2400, 4096, 65536]:
    for fill in (bytes(n), rand(n)):
        encaps(fill)
        decaps(fill, sk)
        decaps(ct, fill)
        keygen(fill)
        check(fill, sk)
        check(pk, fill)

# 2. Wrong types.
for bad in (None, "text", 7, 1.5, bytearray(32), [1, 2], object()):
    encaps(bad)
    decaps(bad, sk)
    decaps(ct, bad)
    check(bad, sk)
    check(pk, bad)
    if bad is not None:
        keygen(bad)

# 3. Curve edge cases in pk_X and ct_X, with a good ML-KEM half.
for edge in CURVE_EDGES:
    result = encaps(pk[:PK_M] + edge)
    if result is not None:
        decaps(result[0], sk)
    decaps(ct[:CT_M] + edge, sk)
    check(pk[:PK_M] + edge, sk)

# 4. ML-KEM halves at the edge of the modulus check, random curve halves.
for kind in ("zero", "q-1", "q", "one-q", "random"):
    for _ in range(300):
        candidate = ml_kem_part(kind) + rng.choice(CURVE_EDGES + [rand(32)])
        result = encaps(candidate)
        if result is not None:
            decaps(result[0], sk)
        check(candidate, sk)

# 5. Random and structured ciphertexts, seeds and keys of the right size.
for _ in range(3000):
    decaps(rand(CT), sk)
    decaps(rand(CT), rand(SK))
    mutated = bytearray(ct)
    for _ in range(rng.randrange(1, 8)):
        mutated[rng.randrange(CT)] = rng.randrange(256)
    decaps(bytes(mutated), sk)
    encaps(rand(PK))
    seed = rng.choice([rand(SK), bytes(SK), b"\xff" * SK])
    pair = keygen(seed)
    if pair is not None:
        check(pair[0], seed)
        check(pair[0], rand(SK))
for fill in (bytes(CT), b"\xff" * CT):
    decaps(fill, sk)
    decaps(fill, bytes(SK))
    decaps(fill, b"\xff" * SK)
encaps(bytes(PK))
encaps(b"\xff" * PK)

total = sum(outcomes.values())
print("calls:", total)
for (name, outcome), count in sorted(outcomes.items()):
    print("  %-14s %-30s %d" % (name, outcome, count))
print("failures:", len(failures))
for failure in failures[:20]:
    print("  ", failure)
sys.exit(1 if failures else 0)
