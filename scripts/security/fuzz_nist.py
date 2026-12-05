"""Throw malformed and edge-case inputs at the private functions of one
NIST-curve hybrid (argv[1]: p256 or p384, argv[2]: seed).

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

Q = 3329
KEMS = {
    "p256": dict(prefix="_ml_kem_768_p256", k=3, pk_m=1184, ct_m=1088, coordinate=32,
                 p=2**256 - 2**224 + 2**192 + 2**96 - 1,
                 b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
                 gx=0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
                 gy=0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5),
    "p384": dict(prefix="_ml_kem_1024_p384", k=4, pk_m=1568, ct_m=1568, coordinate=48,
                 p=2**384 - 2**128 - 2**96 + 2**32 - 1,
                 b=0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
                 gx=0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
                 gy=0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F),
}
kem = KEMS[sys.argv[1]]
rng = random.Random(int(sys.argv[2]) if len(sys.argv) > 2 else 63)
N, P, B = kem["coordinate"], kem["p"], kem["b"]
POINT = 1 + 2 * N
PK, SK, CT, SS = kem["pk_m"] + POINT, 32, kem["ct_m"] + POINT, 32
PK_M, CT_M = kem["pk_m"], kem["ct_m"]
fn = {name: getattr(ext, kem["prefix"] + "_" + name) for name in ("keygen", "encaps", "decaps", "check_keypair")}
outcomes = collections.Counter()
failures = []


def rand(n):
    return rng.randbytes(n)


def point(x, y, tag=4):
    width = 2 ** (8 * N)
    return bytes([tag]) + (x % width).to_bytes(N, "big") + (y % width).to_bytes(N, "big")


def on_curve(x):
    """(x, y) on the curve, or None. Both primes are 3 mod 4."""
    rhs = (x * x * x - 3 * x + B) % P
    y = pow(rhs, (P + 1) // 4, P)
    return (x, y) if y * y % P == rhs else None


assert on_curve(kem["gx"]) in ((kem["gx"], kem["gy"]), (kem["gx"], P - kem["gy"]))


def random_point():
    while True:
        found = on_curve(rng.randrange(P))
        if found:
            return found


# Encodings a correct implementation must refuse, and a few it must accept.
GX, GY = kem["gx"], kem["gy"]
zero_x = on_curve(0)
EDGES = [
    ("generator", point(GX, GY), True),
    ("negated generator", point(GX, P - GY), True),
    ("random point", point(*random_point()), True),
    ("x = 0", point(*zero_x), True) if zero_x else ("x = 0 has no point", point(0, 0), False),
    ("origin", point(0, 0), False),
    ("y = 0", point(GX, 0), False),
    ("x = p (non-canonical 0)", point(P, zero_x[1] if zero_x else 0), False),
    ("x + p", point(GX + P, GY), False),
    ("y + p", point(GX, GY + P), False),
    ("x = p - 1", point(P - 1, GY), False),
    ("all ones", point(2 ** (8 * N) - 1, 2 ** (8 * N) - 1), False),
    ("y off by one", point(GX, GY + 1), False),
    ("x off by one", point(GX + 1, GY), False),
    ("swapped coordinates", point(GY, GX), False),
] + [("tag %d" % tag, point(GX, GY, tag), False) for tag in (0, 1, 2, 3, 5, 6, 7, 8, 255)]


def pack12(coefficients):
    out = bytearray()
    for a, b in zip(coefficients[0::2], coefficients[1::2]):
        out += bytes([a & 0xFF, (a >> 8) | ((b & 0xF) << 4), b >> 4])
    return bytes(out)


def ml_kem_part(kind):
    """An ML-KEM encapsulation key: k * 256 coefficients of 12 bits, then rho."""
    n = kem["k"] * 256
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


def call(name, sizes, *args):
    try:
        result = fn[name](*args)
    except pykyber.KyberError as e:
        outcomes[name, type(e).__name__] += 1
        return None, type(e).__name__
    except TypeError:
        outcomes[name, "TypeError"] += 1
        return None, "TypeError"
    except BaseException as e:  # PanicException lands here
        failures.append((name, type(e).__name__, str(e)[:200], [len(a) if hasattr(a, "__len__") else a for a in args]))
        return None, "failure"
    parts = result if isinstance(result, tuple) else (result,)
    if result is not None and [len(p) for p in parts] != sizes:
        failures.append((name, "wrong output size", [len(p) for p in parts]))
    outcomes[name, "ok"] += 1
    return result, "ok"


def encaps(pk):
    return call("encaps", [CT, SS], pk)


def decaps(ct, sk):
    return call("decaps", [SS], ct, sk)


def keygen(seed):
    return call("keygen", [PK, SK], seed)


def check(pk, sk):
    return call("check_keypair", [], pk, sk)


pk, sk = fn["keygen"]()
ct, ss = fn["encaps"](pk)
assert fn["decaps"](ct, sk) == ss

# 1. Every length around the real ones, zeros and random bytes.
lengths = list(range(0, 130)) + list(range(PK_M - 20, PK + 40)) + list(range(CT_M - 20, CT + 40)) + [2400, 3168, 4096, 65536]
for n in sorted(set(lengths)):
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

# 3. Point edge cases in the key and the ciphertext, with a good ML-KEM half.
#    The outcome must be the one the encoding calls for.
for name, edge, valid in EDGES:
    result, outcome = encaps(pk[:PK_M] + edge)
    if (outcome == "ok") != valid or (not valid and outcome != "InvalidEncapsulationKeyError"):
        failures.append(("encaps", name, outcome))
    if result is not None:
        decaps(result[0], sk)
    result, outcome = decaps(ct[:CT_M] + edge, sk)
    if (outcome == "ok") != valid or (not valid and outcome != "DecapsulationError"):
        failures.append(("decaps", name, outcome))
    if valid and result == ss:
        failures.append(("decaps", name, "another point gave the same secret"))
    _, outcome = check(pk[:PK_M] + edge, sk)
    if outcome != ("KeyPairMismatchError" if valid else "KeyPairMismatchError"):
        failures.append(("check_keypair", name, outcome))

# 4. ML-KEM halves at the edge of the modulus check, with good and bad points.
for kind in ("zero", "q-1", "q", "one-q", "random"):
    for _ in range(300):
        edge = rng.choice(EDGES)[1] if rng.random() < 0.5 else point(*random_point())
        candidate = ml_kem_part(kind) + edge
        result, _ = encaps(candidate)
        if result is not None:
            decaps(result[0], sk)
        check(candidate, sk)

# 5. Random and structured ciphertexts, seeds and keys of the right size.
for _ in range(3000):
    decaps(rand(CT), sk)
    decaps(rand(CT_M) + point(*random_point()), sk)
    decaps(rand(CT_M) + point(*random_point()), rand(SK))
    mutated = bytearray(ct)
    for _ in range(rng.randrange(1, 8)):
        mutated[rng.randrange(CT)] = rng.randrange(256)
    decaps(bytes(mutated), sk)
    encaps(rand(PK))
    seed = rng.choice([rand(SK), bytes(SK), b"\xff" * SK])
    pair, _ = keygen(seed)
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
print(sys.argv[1], "calls:", total)
for (name, outcome), count in sorted(outcomes.items()):
    print("  %-14s %-30s %d" % (name, outcome, count))
print("failures:", len(failures))
for failure in failures[:20]:
    print("  ", failure)
sys.exit(1 if failures else 0)
