"""Throw malformed and edge-case inputs at the private functions of one TLS
1.3 hybrid group (argv[1]: x25519, p256 or p384; argv[2]: seed).

Every call must return bytes of the documented size or raise a KyberError
subclass (TypeError for an argument that is not bytes). Anything else, above
all pyo3's PanicException, is a failure. Run against a debug build, where
integer overflow and debug assertions panic. Adapted from fuzz_nist.py.
"""
import collections
import random
import sys

import pykyber
from pykyber import _pykyber as ext

Q = 3329
GROUPS = {
    "x25519": dict(prefix="_tls_x25519_mlkem768", k=3, ek=1184, ct=1088, dk=2400, share=32, private=32, secret=32, ml_kem_first=True),
    "p256": dict(prefix="_tls_secp256r1_mlkem768", k=3, ek=1184, ct=1088, dk=2400, share=65, private=32, secret=32, ml_kem_first=False,
                 p=2**256 - 2**224 + 2**192 + 2**96 - 1,
                 n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
                 b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
                 gx=0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
                 gy=0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5),
    "p384": dict(prefix="_tls_secp384r1_mlkem1024", k=4, ek=1568, ct=1568, dk=3168, share=97, private=48, secret=48, ml_kem_first=False,
                 p=2**384 - 2**128 - 2**96 + 2**32 - 1,
                 n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
                 b=0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
                 gx=0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
                 gy=0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F),
}
g = GROUPS[sys.argv[1]]
rng = random.Random(int(sys.argv[2]) if len(sys.argv) > 2 else 96)
NIST = "p" in g
PK, CT, SK, SS = g["ek"] + g["share"], g["ct"] + g["share"], g["dk"] + g["private"], 32 + g["secret"]
fn = {name: getattr(ext, g["prefix"] + "_" + name) for name in ("keygen", "encaps", "decaps", "check_keypair")}
outcomes = collections.Counter()
failures = []
rand = rng.randbytes


def join(ml_kem, ecdhe):
    return ml_kem + ecdhe if g["ml_kem_first"] else ecdhe + ml_kem


def split(joined, ml_kem_len):
    return (joined[:ml_kem_len], joined[ml_kem_len:]) if g["ml_kem_first"] else (joined[-ml_kem_len:], joined[:-ml_kem_len])


if NIST:
    N, P, B, GX, GY = g["private"], g["p"], g["b"], g["gx"], g["gy"]

    def point(x, y, tag=4):
        width = 2 ** (8 * N)
        return bytes([tag]) + (x % width).to_bytes(N, "big") + (y % width).to_bytes(N, "big")

    def on_curve(x):
        """(x, y) on the curve, or None. Both primes are 3 mod 4."""
        rhs = (x * x * x - 3 * x + B) % P
        y = pow(rhs, (P + 1) // 4, P)
        return (x, y) if y * y % P == rhs else None

    def random_share():
        while True:
            found = on_curve(rng.randrange(P))
            if found:
                return point(*found)

    assert on_curve(GX) in ((GX, GY), (GX, P - GY))
    zero_x = on_curve(0)
    # (name, share, must be accepted)
    EDGES = [
        ("generator", point(GX, GY), True),
        ("negated generator", point(GX, P - GY), True),
        ("random point", random_share(), True),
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
    # (name, private key, is a private key of the curve)
    PRIVATE_EDGES = [
        ("zero", bytes(N), False),
        ("one", (1).to_bytes(N, "big"), True),
        ("n - 1", (g["n"] - 1).to_bytes(N, "big"), True),
        ("n", g["n"].to_bytes(N, "big"), False),
        ("n + 1", (g["n"] + 1).to_bytes(N, "big"), False),
        ("all ones", b"\xff" * N, False),
    ]
else:
    P25519 = 2**255 - 19

    def u(value):
        return (value % 2**256).to_bytes(32, "little")

    def random_share():
        return rand(32)

    # The seven points of small order on Curve25519 and its twist (RFC 7748
    # section 6.1 says they give an all-zero output), their non-canonical
    # encodings and the same with the top bit set, which X25519 masks.
    ORDER_8 = [
        0xB8495F16056286FDB1329CEB8D09DA6AC49FF1FAE35616AEB8413B7C7AEBE0,
        0x57119FD0DD4E22D8868E1C58C45C44045BEF839C55B1D0B1248C50A3BC959C5F,
    ]
    LOW = [0, 1, P25519 - 1, P25519, P25519 + 1] + ORDER_8
    EDGES = [("low order %x" % v, u(v), False) for v in LOW]
    EDGES += [("low order %x, top bit" % v, u(v | 1 << 255), False) for v in LOW]
    EDGES += [("base point", u(9), True), ("u = 2", u(2), True), ("all ones", b"\xff" * 32, True), ("random", rand(32), True)]
    PRIVATE_EDGES = [("zero", bytes(32), True), ("all ones", b"\xff" * 32, True), ("one", u(1), True)]


def pack12(coefficients):
    out = bytearray()
    for a, b in zip(coefficients[0::2], coefficients[1::2]):
        out += bytes([a & 0xFF, (a >> 8) | ((b & 0xF) << 4), b >> 4])
    return bytes(out)


def ml_kem_key(kind):
    """An ML-KEM encapsulation key: k * 256 coefficients of 12 bits, then rho."""
    n = g["k"] * 256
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
    return pack12(coefficients) + rand(32), kind in ("zero", "q-1", "random")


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


def check(pk, sk):
    return call("check_keypair", [], pk, sk)


def expect(name, what, outcome, wanted):
    if outcome != wanted:
        failures.append((name, what, outcome, "wanted " + wanted))


pk, sk = fn["keygen"]()
ct, ss = fn["encaps"](pk)
assert fn["decaps"](ct, sk) == ss and [len(pk), len(sk), len(ct), len(ss)] == [PK, SK, CT, SS]
ek, share = split(pk, g["ek"])
dk, private = split(sk, g["dk"])
ct_m, server_share = split(ct, g["ct"])

# 1. Every length around the real ones, zeros and random bytes.
lengths = list(range(0, 130)) + list(range(g["ek"] - 20, PK + 40)) + list(range(g["ct"] - 20, CT + 40))
lengths += list(range(g["dk"] - 20, SK + 40)) + [4096, 65536]
for n in sorted(set(lengths)):
    for fill in (bytes(n), rand(n)):
        encaps(fill)
        decaps(fill, sk)
        decaps(ct, fill)
        check(fill, sk)
        check(pk, fill)

# 2. Wrong types, and key generation, which takes no argument.
for bad in (None, "text", 7, 1.5, bytearray(32), [1, 2], object()):
    encaps(bad)
    decaps(bad, sk)
    decaps(ct, bad)
    check(bad, sk)
    check(pk, bad)
for _ in range(300):
    pair, outcome = call("keygen", [PK, SK])
    expect("keygen", "new pair", outcome, "ok")
    expect("check_keypair", "new pair", check(*pair)[1], "ok")
    expect("check_keypair", "another pair's secret key", check(pair[0], sk)[1], "KeyPairMismatchError")

# 3. Edge cases of the ECDHE share in the client and the server share, with a
#    good ML-KEM half. The outcome must be the one the encoding calls for.
for name, edge, valid in EDGES:
    result, outcome = encaps(join(ek, edge))
    expect("encaps", name, outcome, "ok" if valid else "InvalidEncapsulationKeyError")
    if result is not None:
        decaps(result[0], sk)
    result, outcome = decaps(join(ct_m, edge), sk)
    expect("decaps", name, outcome, "ok" if valid else "DecapsulationError")
    if valid and result == ss:
        failures.append(("decaps", name, "another share gave the same secret"))
    expect("check_keypair", name, check(join(ek, edge), sk)[1], "KeyPairMismatchError")

# 4. Edge cases of the ECDHE private key in the secret key.
for name, edge, valid in PRIVATE_EDGES:
    result, outcome = decaps(ct, join(dk, edge))
    expect("decaps", "private key " + name, outcome, "ok" if valid else "InvalidDecapsulationKeyError")
    if result is not None and result == ss:
        failures.append(("decaps", name, "another private key gave the same secret"))
    _, outcome = check(pk, join(dk, edge))
    expect("check_keypair", "private key " + name, outcome, "KeyPairMismatchError" if valid else "InvalidDecapsulationKeyError")

# 5. ML-KEM halves at the edge of the modulus check, with good and bad shares.
for kind in ("zero", "q-1", "q", "one-q", "random"):
    for _ in range(300):
        name, edge, share_ok = rng.choice(EDGES) if rng.random() < 0.5 else ("random share", random_share(), True)
        key, key_ok = ml_kem_key(kind)
        result, outcome = encaps(join(key, edge))
        if NIST or share_ok:  # a random X25519 share is of small order with negligible probability
            expect("encaps", "%s key, %s" % (kind, name), outcome, "ok" if key_ok and share_ok else "InvalidEncapsulationKeyError")
        if result is not None:
            decaps(result[0], sk)
        check(join(key, edge), sk)

# 6. Random and structured server shares and keys of the right size.
for _ in range(3000):
    decaps(rand(CT), sk)
    _, outcome = decaps(join(rand(g["ct"]), random_share()), sk)
    expect("decaps", "random ML-KEM part, valid share", outcome, "ok")
    decaps(join(rand(g["ct"]), random_share()), rand(SK))
    mutated = bytearray(ct)
    for _ in range(rng.randrange(1, 8)):
        mutated[rng.randrange(CT)] = rng.randrange(256)
    decaps(bytes(mutated), sk)
    mutated = bytearray(sk)
    for _ in range(rng.randrange(1, 8)):
        mutated[rng.randrange(SK)] = rng.randrange(256)
    decaps(ct, bytes(mutated))
    check(pk, bytes(mutated))
    encaps(rand(PK))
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
