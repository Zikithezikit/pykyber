# Timing and malformed-input scripts

These are the scripts behind the timing measurements and the malformed-input runs reported in `SECURITY.md` and on the wiki page [Security status](https://github.com/Zikithezikit/pykyber/wiki/Security-status). They are here so the runs can be repeated. They are not tests: nothing in `scripts/check.sh` or CI runs them, because a timing run needs a quiet machine and its result depends on it.

They are kept as they were run. Each one was adapted from the one before it for the next release, so they repeat a lot of each other and some carry names from their ancestor (`timing_nist.py` still has constants called `XWING_...`). The only edit made when they were added to the repository is how `timing_mlkem.py` and `timing_tls.py` find `timing_nist.py`: by its place next to them, not by a path on the machine they were written on.

All of them call the private functions of `pykyber._pykyber` directly, so they need the extension built into the active virtualenv.

## Timing

Build in release mode first: `maturin develop --release`.

| Script | What it times | Reported in |
|--------|---------------|-------------|
| `timing_decaps.py` | Decapsulation of ML-KEM and of the legacy Kyber functions. The first of the scripts, written for #16. Its 2.0 results were written up in #40, which was not merged. | - |
| `timing_xwing.py` | `ML_KEM_768_X25519` decapsulation | `SECURITY.md` item 17 |
| `timing_nist.py` | `ML_KEM_768_P256` and `ML_KEM_1024_P384` decapsulation. Also holds the statistics the next two import. | `SECURITY.md` item 19 |
| `timing_mlkem.py` | `ML_KEM_512/768/1024` decapsulation | [Security status](https://github.com/Zikithezikit/pykyber/wiki/Security-status) |
| `timing_tls.py` | Decapsulation in the three TLS 1.3 groups | `SECURITY.md` item 22 |

```bash
python scripts/security/timing_xwing.py -n 100000 --cpu 3                  # the run
python scripts/security/timing_xwing.py -n 100000 --cpu 3 --inject-ns 300  # the positive control
```

`--cpu` pins the process to one core (Linux). `-n` is the number of calls per class of ciphertext; with the default of 100 000 a run takes from about a minute for ML-KEM to more than ten for P-384.

How to read the output. For one fixed key, valid ciphertexts are compared with changed ones (one bit flipped, random bytes, and for the hybrids a changed curve part) by Welch's t, on the raw timings and after cropping the slowest values. A pair is flagged only when |t| is above the threshold on the whole run and on both halves. Each line also prints the smallest difference the run could have shown. "Nothing flagged" means no difference of that size was seen on that machine with that build. It is not a proof of constant time, and it says nothing about other CPUs or about power and electromagnetic leakage. Run the positive control too: it shows what the run can detect on your machine.

## Malformed inputs

Build in debug mode (`maturin develop`), where integer overflow and debug assertions panic.

| Script | What it calls | Arguments |
|--------|---------------|-----------|
| `fuzz_xwing.py` | the four `_ml_kem_768_x25519_*` functions | `[seed]` |
| `fuzz_nist.py` | the functions of one NIST-curve hybrid | `p256` or `p384`, then `[seed]` |
| `fuzz_tls.py` | the functions of one TLS group | `x25519`, `p256` or `p384`, then `[seed]` |

```bash
python scripts/security/fuzz_tls.py p256
```

Each makes about 30 000 calls with wrong lengths, out-of-range coefficients, points off the curve, low-order points, mixed-up keys and random bytes. Every call must return bytes of the documented size or raise a `KyberError` subclass (a `TypeError` for an argument that is not bytes). Anything else is a failure and the exit status is 1. A run takes between 20 seconds and about 5 minutes on a debug build.

This is a seeded random search, not coverage-guided fuzzing. It found no panic; it cannot show there is none.

## Not here

The small Rust program that times the P-256 and P-384 scalar multiplication on its own (`SECURITY.md` item 19) and the scripts that scan the release assembly are not in the repository.
