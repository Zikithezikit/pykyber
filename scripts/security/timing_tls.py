#!/usr/bin/env python3
"""dudect-style timing test of decapsulation in the three RFC 10024 groups,
through the private extension functions: valid server shares against shares
whose ML-KEM part has one bit flipped or is random bytes. The ECDHE part is
always a valid share from the same pool, so it has the same distribution in
every class. Same statistics as timing_mlkem.py (timing_nist.py). Not a proof."""
import argparse, gc, importlib.util, os, random, time

spec = importlib.util.spec_from_file_location("tn", os.path.join(os.path.dirname(os.path.abspath(__file__)), "timing_nist.py"))
tn = importlib.util.module_from_spec(spec); spec.loader.exec_module(tn)
POOL, WARMUP = tn.POOL_SIZE, tn.WARMUP
# name -> (private function prefix, ML-KEM ciphertext bytes, ML-KEM part first)
GROUPS = {
    "X25519MLKEM768": ("_tls_x25519_mlkem768", 1088, True),
    "SecP256r1MLKEM768": ("_tls_secp256r1_mlkem768", 1088, False),
    "SecP384r1MLKEM1024": ("_tls_secp384r1_mlkem1024", 1568, False),
}


def run(name, count, seed, threshold, inject_ns):
    from pykyber import _pykyber as ext
    prefix, ct_bytes, ml_kem_first = GROUPS[name]
    keygen, encaps, decaps = (getattr(ext, "%s_%s" % (prefix, f)) for f in ("keygen", "encaps", "decaps"))
    rng = random.Random("tls-%s-%d" % (name, seed))
    client_share, sk = keygen()  # the key itself comes from the OS generator
    first = encaps(client_share)
    share_at = 0 if len(first[0]) > len(first[1]) else 1  # the server share is the longer part
    valid = [encaps(client_share)[share_at] for _ in range(POOL)]
    n = len(valid[0])
    start = 0 if ml_kem_first else n - ct_bytes  # offset of the ML-KEM ciphertext
    flip = []
    for _ in range(POOL):
        s = bytearray(valid[rng.randrange(POOL)]); pos = rng.randrange(ct_bytes * 8)
        s[start + pos // 8] ^= 1 << (pos % 8); flip.append(bytes(s))
    rand = []
    for _ in range(POOL):
        s = bytearray(valid[rng.randrange(POOL)])
        s[start:start + ct_bytes] = bytes(rng.getrandbits(8) for _ in range(ct_bytes)); rand.append(bytes(s))
    k0 = first[1 - share_at]
    assert decaps(first[share_at], sk) == k0 and decaps(flip[0], sk) != k0 and len(decaps(rand[0], sk)) == len(k0)
    pools = {"valid": valid, "flip": flip, "random": rand}
    schedule = ["valid", "flip", "random"] * count
    rng.shuffle(schedule)
    picks = [rng.randrange(POOL) for _ in schedule]
    clock = time.perf_counter_ns
    for k in range(WARMUP):
        decaps(valid[k % POOL], sk)
    results = {"valid": [], "flip": [], "random": []}
    gc.collect(); gc.disable()
    try:
        for i, (cls, pick) in enumerate(zip(schedule, picks)):
            share = pools[cls][pick]
            t0 = clock()
            decaps(share, sk)
            if inject_ns and cls != "valid":
                end = clock() + inject_ns
                while clock() < end:
                    pass
            t1 = clock()
            results[cls].append((i, t1 - t0))
    finally:
        gc.enable()
    print("\n== %s: %d measurements per class, server share %d bytes, threshold |t| > %.1f%s"
          % (name, count, n, threshold, ", INJECTED %d ns into the non-valid classes" % inject_ns if inject_ns else ""))
    med = sorted(v for _, v in results["valid"])
    print("  valid-class timing: median %d ns, p5 %d ns, p95 %d ns" % (tn.percentile(med, 50), tn.percentile(med, 5), tn.percentile(med, 95)))
    flagged = False
    for other in ("flip", "random"):
        hit, lines = tn.analyse("valid/" + other, results["valid"], results[other], threshold)
        flagged = flagged or hit
        print("\n".join(lines))
    return flagged


ap = argparse.ArgumentParser()
ap.add_argument("--groups", default=",".join(GROUPS))
ap.add_argument("-n", "--count", type=int, default=100000)
ap.add_argument("--seed", type=int, default=20261204)
ap.add_argument("--threshold", type=float, default=5.0)
ap.add_argument("--cpu", type=int, default=None)
ap.add_argument("--inject-ns", type=int, default=0)
a = ap.parse_args()
if a.cpu is not None:
    os.sched_setaffinity(0, {a.cpu})
print("== environment"); tn.describe_machine()
print("count    : %d per class, seed %d, threshold |t| > %.1f, pool %d, warmup %d" % (a.count, a.seed, a.threshold, POOL, WARMUP))
flag = False
for name in a.groups.split(","):
    flag = run(name, a.count, a.seed, a.threshold, a.inject_ns) or flag
print("\n== result")
if a.inject_ns:
    print("positive control: the injected %d ns difference %s flagged" % (a.inject_ns, "WAS" if flag else "was NOT"))
else:
    print("LEAK? flagged above" if flag else "no timing difference found at the stated power (not a proof of constant time)")
