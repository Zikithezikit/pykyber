#!/usr/bin/env python3
"""dudect-style timing test of ML-KEM decapsulation: valid ciphertexts against
one-bit-flipped and random ones, through the private extension functions.
Reuses the statistics of timing_nist.py (same directory tree). Not a proof."""
import argparse, gc, importlib.util, os, random, sys, time

spec = importlib.util.spec_from_file_location("tn", os.path.join(os.path.dirname(os.path.abspath(__file__)), "timing_nist.py"))
tn = importlib.util.module_from_spec(spec); spec.loader.exec_module(tn)
POOL, WARMUP, SEED_BYTES = tn.POOL_SIZE, tn.WARMUP, 64


def run(level, count, seed, threshold, inject_ns):
    from pykyber import _pykyber as ext
    keygen, encaps, decaps = (getattr(ext, "_mlkem_%s_%s" % (level, f)) for f in ("keygen", "encaps", "decaps"))
    rng = random.Random("mlkem-%s-%d" % (level, seed))
    ek, dk, _ = keygen(bytes(rng.getrandbits(8) for _ in range(SEED_BYTES)))
    valid = [encaps(ek)[0] for _ in range(POOL)]
    n = len(valid[0])
    flip = []
    for _ in range(POOL):
        ct = bytearray(valid[rng.randrange(POOL)]); pos = rng.randrange(n * 8); ct[pos // 8] ^= 1 << (pos % 8); flip.append(bytes(ct))
    rand = [bytes(rng.getrandbits(8) for _ in range(n)) for _ in range(POOL)]
    c0, k0 = encaps(ek)
    assert decaps(c0, dk) == k0 and decaps(flip[0], dk) != k0 and len(decaps(rand[0], dk)) == 32
    pools = {"valid": valid, "flip": flip, "random": rand}
    schedule = ["valid", "flip", "random"] * count
    rng.shuffle(schedule)
    picks = [rng.randrange(POOL) for _ in schedule]
    clock = time.perf_counter_ns
    for k in range(WARMUP):
        decaps(valid[k % POOL], dk)
    results = {"valid": [], "flip": [], "random": []}
    gc.collect(); gc.disable()
    try:
        for i, (cls, pick) in enumerate(zip(schedule, picks)):
            ct = pools[cls][pick]
            t0 = clock()
            decaps(ct, dk)
            if inject_ns and cls != "valid":
                end = clock() + inject_ns
                while clock() < end:
                    pass
            t1 = clock()
            results[cls].append((i, t1 - t0))
    finally:
        gc.enable()
    print("\n== ML-KEM-%s: %d measurements per class, ciphertext %d bytes, threshold |t| > %.1f%s"
          % (level, count, n, threshold, ", INJECTED %d ns into the non-valid classes" % inject_ns if inject_ns else ""))
    med = sorted(v for _, v in results["valid"])
    print("  valid-class timing: median %d ns, p5 %d ns, p95 %d ns" % (tn.percentile(med, 50), tn.percentile(med, 5), tn.percentile(med, 95)))
    flagged = False
    for other in ("flip", "random"):
        hit, lines = tn.analyse("valid/" + other, results["valid"], results[other], threshold)
        flagged = flagged or hit
        print("\n".join(lines))
    return flagged


ap = argparse.ArgumentParser()
ap.add_argument("--sets", default="512,768,1024")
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
for level in a.sets.split(","):
    flag = run(level, a.count, a.seed, a.threshold, a.inject_ns) or flag
print("\n== result")
if a.inject_ns:
    print("positive control: the injected %d ns difference %s flagged" % (a.inject_ns, "WAS" if flag else "was NOT"))
else:
    print("LEAK? flagged above" if flag else "no timing difference found at the stated power (not a proof of constant time)")
