# Security Policy

pykyber implements cryptographically-sensitive code, and its users run it to
protect secrets. Please treat potential weakness in it accordingly.

## Supported versions

| Version | Python | Support |
|---|---|---|
| 3.x | 3.11 and newer | Supported |
| 2.x | 3.8 and newer | Security fixes only, until 2027-12-04, 12 months after 3.0.0 (branch `2.x`) |
| 1.x and older | | Not supported |

## Reporting a vulnerability

**Do not open a public issue for a security problem.** Use GitHub's private
vulnerability reporting, which is enabled on this repository:

> <https://github.com/Zikithezikit/pykyber/security/advisories/new>

(reachable from the repo's Security tab, "Report a vulnerability").

What helps us triage fastest:

- A clear description of the weakness and your assessment of impact.
- Affected version(s) and/or commit, and which parameter set is involved
  (`Kyber512/768/1024`, from 2.0 on also `ML_KEM_*`).
- A minimal reproduction (script or test patch), passing random keys.
  Please **do not paste real key material, seeds, or shared secrets** into
  the report.
- For timing findings: how you demonstrated or estimated the leak (code
  path, compiler/optimizer version, measurement setting).
- A suggested fix, if you have one.

## Response and disclosure

- This is an independently maintained, unfunded, open-source project: we
  acknowledge reports on a best-effort basis, aiming for a few days.
- We prefer coordinated disclosure. We will keep you informed, credit you in
  the advisory if you wish (including anonymously is fine), and publish the
  advisory once a fix ships.
- We will handle timing-attack claims by the standard in this repo: suspect
  secret-dependent behavior must be backed by generated assembly or a
  dynamic measurement, not just code reading.

## Scope

In scope: the published `pykyber` package and everything under `src/`:
timing side channels, secret zeroization and memory hygiene, input
validation, randomness source and failure handling, panics reachable from
Python, cryptographic correctness against the reference documents (round-3
CRYSTALS-Kyber for the `Kyber*` classes, FIPS 203 for the `ML_KEM_*`
classes), and wrong-key-family/parameter confusion in the Python API.

Out of scope: issues only exploitable by the party that already controls
the key or the machine; availability of the benchmark harness in
`performance-tests/`; breakages of third-party libraries that merely import
pykyber; social engineering.

## Findings log

Audits and hardening work performed on this codebase are logged here so the
history of known issues and their resolutions stays visible to every
contributor. Ongoing 2.0 security work is tracked issue-by-issue.

The log below was migrated on 2026-10-29 from
`.opencode/SECURITY.md`, a maintainer/agent working log that was
gitignored and therefore invisible to other contributors. The item content
is unchanged; each item is fixed in the current release.

# Security Audit Notes (migrated log)

This log tracks identified security concerns, cryptographic vulnerabilities,
and NIST compliance issues within the `pykyber` implementation.

## 1. Timing Side-Channel Vulnerabilities [RESOLVED]

### Non-Constant Time Arithmetic
The implementation used the standard division operator (`/`) on sensitive data in several performance-critical functions. 
- **Affected Functions:** `poly_compress`, `poly_tomsg`, `polyvec_compress`, etc.
- **Resolution:** Replaced all divisions with constant-time modular arithmetic using high-precision reciprocals and bit-shifts.
- **Status:** FIXED.

## 2. Weakened Security (Kyber-512) [RESOLVED]

### Incorrect Noise Distribution
The implementation hardcoded the noise parameter `KYBER_ETA1` to `2` for all security levels. 
- **Affected Constants:** `KYBER_512_K`, `KYBER_ETA1` in `src/kyber/params.rs`.
- **Resolution:** Updated `ETA1` to 3 for Kyber-512 and implemented `cbd3` noise generation.
- **Status:** FIXED.

## 3. NIST Non-Compliance (Kyber-1024) [RESOLVED]

### Incorrect Compression Parameters
The implementation used incorrect compression parameters for Kyber-1024 ($d_u=10, d_v=4$ instead of $11, 5$).
- **Resolution:** Corrected compression parameters and updated byte size constants. Implemented variant-specific compression/decompression logic for Kyber-1024.
- **Status:** FIXED.

## 4. Memory Safety [RESOLVED]

### Secret Material Persistence
Sensitive data could persist in memory due to Python's garbage collection and Rust's default drop behavior.
- **Resolution:** Integrated the `zeroize` crate. Implemented automatic zeroing on drop for `Poly`, `Polyvec`, `Keypair`, and `KeccakState` structs. Manually zeroed temporary local buffers in cryptographic functions.
- **Status:** FIXED.

## 5. Logic Errors in Keccak Implementation [RESOLVED]

### Buffer Overflow in Squeeze
The `keccak_squeeze` function used `store_u64` blindly, which could write past the end of the output buffer if the requested length was not a multiple of 8.
- **Resolution:** Refactored `keccak_squeeze` to handle arbitrary lengths safely while maintaining data-independent timing.
- **Status:** FIXED.

## 6. Integer Overflow Hardening [RESOLVED]

### NTT Butterfly Bounds
The 7-layer Number Theoretic Transform (NTT) used `i16` intermediate values. While mathematically bounded, it was close to the limit.
- **Resolution:** Hardened NTT butterfly logic using explicit `i32` arithmetic and updated `barrett_reduce` to handle a wider input range.
- **Status:** FIXED.

# Legacy Kyber security pass (issue #18, WP-9)

Audit and fixes for the round-3 `Kyber*` code, done on 2026-10-30 on branch
`wp9-legacy-security`. The result is evidence, not a proof, and this was done
by the project's own tooling, not by a third party.

Method and limits. Assembly was read from release builds (`opt-level = 3`,
one codegen unit) of rustc 1.95.0 with `llvm-objdump`, for x86_64 and aarch64
(and i686 and armv7 for the division scan). One compiler version, one flag set
and a disassembly show what that compiler did; they do not show that another
compiler, flag set or CPU will do the same, and nothing in this repo guarantees
constant time. The barriers below (`core::hint::black_box`) are best effort.
There is no dynamic timing test for the legacy code (that is WP-8, not merged).
Memory hygiene is limited to what safe Rust can do: moves and register spills
leave copies that cannot be wiped without `unsafe`, and every secret that
crosses into Python becomes a Python `bytes` object that cannot be wiped.

No finding is High or above.

## 7. `poly_frommsg` mask (SEC-001, Low, hardened)

`poly_frommsg` builds `-(bit)` from a message bit, the pattern behind
CVE-2024-37880 ("Clangover"). In the release builds checked here (rustc 1.95,
x86_64 and aarch64) it was vectorized with no branch on message bits, so the
leak was not observed. The bit and the mask now go through `black_box`.
Disassembly after the change: the only branches are the bounds check and the
loop counter. Output is unchanged. Status: HARDENED.

## 8. `verify` and `cmov` (SEC-002, Info, hardened)

Before the change the compare ended in `setg` and the select was a vector
`and/andn/or`, with no branch on the result. The accumulated difference, the
flag and the mask now go through `black_box`, as `mlkem::ct` does. Disassembly
after the change shows `setne`/`cset` and a vector select; in `crypto_kem_dec`
the flag is stored, reloaded and passed to the select with no branch on it.
Status: HARDENED.

## 9. Randomness source (SEC-003, Low, fixed)

Legacy key generation and encapsulation used `rand::thread_rng()`, and the KEM
functions called `fill_bytes`, which panics when the generator fails. They now
use `OsRng` and `try_fill_bytes`, return `KyberError::RandomBytesGeneration`,
and Python raises `RandomnessError`. No fallback source exists. The half-built
secret key is wiped if the second draw fails. Checked by Rust tests with a
generator that fails, and end to end with `strace -e inject=getrandom:error=EIO`
(all six Python entry points raised `RandomnessError`, no panic). Status: FIXED.

Update for #101 (2026-12-05). With `rand` 0.10 the generator is `SysRng`, which
is `getrandom` 0.4.3. On Linux it calls the C library's `getrandom()`, found
with `dlsym`, where 0.2.17 made the system call itself. On the machine used
here (glibc 2.43, Linux 7.0) that call makes no system call, so the `strace`
injection above no longer reaches pykyber: `strace -c` counted three
`getrandom` calls for twelve key generations, all from Python's start-up. The
check was repeated with an `LD_PRELOAD` library that makes `getrandom()` fail
with EIO once the keys exist. Key generation and encapsulation in all twelve
classes, and `from_keys` in the six that draw randomness, raised
`RandomnessError`. With ENOSYS or EPERM the calls succeeded: `getrandom` then
reads `/dev/urandom` after waiting for `/dev/random` to become readable, as
0.2.17 did. It does the same when the C library has no `getrandom()` (glibc
older than 2.25), where 0.2.17 still made the system call. That is the same
kernel generator, not a weaker source. Not checked: a failure on the
`/dev/urandom` path, and the macOS (`getentropy`) and Windows (`ProcessPrng`)
code, which was read but not run.

## 10. Decapsulation intermediates (SEC-004, Low, fixed)

`m'`, the KDF input and the re-encrypted ciphertext were wiped only on the
normal exit path, the reject flag was never wiped, and the PRF output buffers in
`poly_getnoise_*` (the secret noise: the key in key generation, `r` in
encryption) were never wiped. They are now `Zeroizing`, so they are wiped on
unwinding too. The release disassembly shows the flag and buffer wipes on both
the normal and the cleanup path. There is no runtime test of the wipe (it needs
`unsafe` or an allocator hook); the implicit-rejection output is covered by a
new test. Status: FIXED, with the limits stated above.

## 11. `from_keys` binding (SEC-005, Low, fixed, behavior change)

`Kyber512/768/1024.from_keys` accepted any public key and secret key of the
right sizes, so a pair from two key pairs decapsulated to a different secret
with no error (the class of bug in CVE-2026-115408 for another library). It now
raises `KyberError` when the public key is not the copy in the secret key
(`sk = sk_pke || pk || H(pk) || z`). `H(pk)` and `z` are not checked.
`ML_KEM_*.from_keys` had the same gap (issue #49). It now runs the section 7.2
and 7.3 checks, compares the public key with the copy in the secret key and does
a pairwise consistency test in Rust, which also catches a replaced `dk_PKE`.
`z` cannot be checked without the seed. Status: FIXED.

## 12. Secrets returned to Python (SEC-006, Low, fixed)

The bindings returned secret keys and shared secrets as `Vec<u8>`, freed with
the secret still in the allocation after PyO3 copied it into `bytes`. They are
now wiped after the copy. Status: FIXED. The Python `bytes` objects remain.

## 13. Length checks in the Rust API (SEC-007) and `DummyRng` (SEC-008), Info, fixed

`crypto_kem_keypair*` and `crypto_kem_enc*` indexed caller buffers and seeds
with no length check and panicked on a short one. The Python bindings size
every buffer, so no Python path reached this. They now return `InvalidInput`.
`DummyRng` (the stand-in on the seeded path, never asked for bytes) returned a
panic from `try_fill_bytes`; it now returns an error. `api::public` still
slices its argument and would panic on a short `sk`; no Python path calls it.
Status: FIXED, one Rust-only note left.

## 14. Compress_11 differs from FIPS 203 (SEC-009, Info, not fixed)

`polyvec_compress_1024` (`du = 11`) gives a result one too high at x = 1875 and
3125 compared with exact rounding (found in #28, pinned by
`legacy_compress_11_deviates_from_spec_at_two_residues`). It uses the d = 4/5/10
multiplier 10321345 >> 35, which is not exact for d = 11.

A fix was written and tested on 2026-10-31 and then reverted by the maintainer's
decision, to keep Kyber-1024 output compatible with v1.0.5. The replacement was
`(((x << 11) + 1664) * 645084) >> 31`, which matches exact rounding at every
residue (checked over all of Z_q). Its cost was: golden vector #6 and #7
(Kyber-1024) in `tests/vectors/legacy-kyber-v1.0.5.json` changed one or more
ciphertext bytes, and by estimate about 46% of Kyber-1024 ciphertexts
(1 - (1 - 2/3329)^1024, assuming uniform coefficients; not measured) contain a
coefficient at one of the two residues, so a 1.x ciphertext would decapsulate to
the implicit-rejection secret across the change and the reverse.

What stays correct: ML-KEM-1024 does not use this routine. `kpke` calls
`compress::poly_compress` with d = 11 and the exact multiplier 645084 >> 31,
which is tested against FIPS 203 (4.7) for every residue and negative
representative, by the ACVP and Wycheproof vectors, and by the differential test
against the `ml-kem` crate. Both ends of one legacy version use the same routine,
so Kyber-1024 round trips work; only interoperability with other round-3
implementations (which use exact rounding) is affected at those two residues.
Status: NOT FIXED, by decision. Anyone who needs exact Compress_11 should use
`ML_KEM_1024`.

## 15. Keccak stack spills (SEC-010, Low, fixed later for calls from Python, see item 31)

What the issue is. `keccakf1600_statepermute` runs the 24 rounds with the state
in registers and stack temporaries. Zeroizing the 25-word state array after the
hash (`s.zeroize()` in `fips202.rs`) clears the array, not the temporaries. The
temporaries depend on the hashed input: `m`, `z`, the PRF seed and the
decapsulation intermediates all pass through SHA3 or SHAKE. A reader of freed
stack memory (a core dump, a swapped page, a memory-disclosure bug, cold boot)
could find parts of them after the call returns.

What was measured. Release build of this branch, rustc 1.95.0, `llvm-objdump`
on x86_64 (2026-10-31): one copy of the permutation, six callee-saved pushes, a
`subq $0x78, %rsp` frame and 22 `mov` stores to `(%rsp)`. The #28 figures
(0xf8-byte frame, about 70 spill stores) did not reproduce on this build, so the
size of the leak is not stable; its existence is. aarch64, i686 and armv7 were
not looked at.

Why it is not fixed.
- Safe Rust cannot reach it. The temporaries exist only inside a compiler-chosen
  frame that is dead after `ret`; clearing them needs a volatile write to
  addresses the compiler picked (`unsafe`, forbidden here) or hand-written
  assembly (also `unsafe`).
- The safe workaround, a stack-scrub call that writes a large zeroed local
  through `black_box` after each hash, is a guess about where the old frame was.
  Frame size and layout change with compiler version, target and inlining (the
  0x78 against 0xf8 above is an example), so the scrub would be too small on
  some builds and hide the problem with no way to test it. It also costs a
  memset per hash. I judged a mitigation that cannot be verified worse than a
  documented limit.
- It is not the only copy. Registers spilled by callers, moves of secret arrays,
  and the Python `bytes` objects holding keys and shared secrets all leave
  copies that cannot be wiped either (see "Method and limits" above), so fixing this one would not
  make the process memory clean.
- The permutation is shared with ML-KEM (`src/mlkem/mod.rs`); any change to it
  belongs in its own reviewed change with new assembly evidence, not in a
  security log commit.

What would close it. A permutation written to keep the state in a fixed
`Zeroizing` buffer end to end (no temporaries the compiler can spill, which
cannot be guaranteed in safe Rust), or an `unsafe` stack scrub gated on a
maintainer decision to allow `unsafe` in one audited function.
Status: NOT FIXED, documented limit.

## 16. Dependency advisories (SEC-011, SEC-012, Info)

Queried OSV (which carries RustSec) on 2026-10-30 for the locked runtime
dependencies; `cargo audit` is not installed here, so this is not its output.
`rand` 0.8.5 has RUSTSEC-2026-0097 (needs the `log` feature, which is off):
`Cargo.lock` moved to 0.8.6. `pyo3` 0.27.2 has RUSTSEC-2026-0176 (`nth` on list
and tuple iterators) and RUSTSEC-2026-0177 (`PyCFunction::new_closure`), both
fixed only in 0.29.0; this code uses neither API. `zeroize`, `rand_core`,
`getrandom`, `rand_chacha`: none. `Cargo.lock` moved to `pyo3` 0.29.3 (issue
#50), which fixes both; an OSV query on 2026-12-03 listed nothing for it.

From issue #57 on, `.github/workflows/audit.yml` runs `cargo audit` against
`Cargo.lock` on every PR that changes the dependencies and once a week on
`main`. Vulnerabilities, unsound crates and yanked crates fail the job. The
first run, `cargo audit` 0.23.0 on 2026-12-03 over the 62 locked crates
(runtime and dev), reported nothing.

## Checked, no findings

- Panics reachable from Python: none. About 1000 inputs (random, all-0xFF and
  coefficient-edge public keys, secret keys and ciphertexts, and wrong sizes for
  every argument and seed) went through the `_pykyber` functions in a build with
  overflow checks on; every result was a success or a plain exception.
- Integer overflow: sizes are compile-time constants or `len()` of a checked
  slice; the fuzz above had overflow checks on. Not a proof for adversarial
  coefficients beyond those tried.
- Length checks before secret work: `crypto_kem_dec*` and every binding check
  `ct`, `sk`, `pk` and the seed before touching secrets.
- Ciphertext compare covers the full ciphertext (see CVE-2026-6330 below).
- KyberSlash scan: see the table.

## CVE and paper review

Dates are 2026-10-30. "Primary" means the issuing page or the paper itself.

| Item | Status | Evidence |
|---|---|---|
| KyberSlash 1 (division in `poly_tomsg`) and 2 (`poly_compress`, `polyvec_compress`), <https://eprint.iacr.org/2024/1049> (primary, read) | Not affected | The kyberslash.cr.yp.to page could not be fetched (transport error); the paper and search results agree the bug is a division by q on secret data. The code uses multiply-and-shift (`* 10321345 >> 35`). Whole-library release disassembly has no `div`/`idiv`/`udiv`/`sdiv` and no `__aeabi_*div`/`__udiv*` relocation on x86_64, aarch64, i686 and armv7; a control function with a runtime divisor does show them. This covers all three levels, compress, decompress, `poly_tomsg` and the ML-KEM code. The constant divisions became multiplies; their timing on cores with a data-dependent multiplier was not assessed. |
| CVE-2024-14041 (KyberSlash in Bouncy Castle Java) | Not affected | Other library; found in search (mondoo), not on the primary page. |
| CVE-2024-37880 (Clangover, `poly_frommsg`) | Mitigated | Not observed with rustc 1.95 on x86_64 and aarch64; barrier added (item 7). Record read via mirrors (Debian tracker, OSV, INCIBE); the NVD page itself did not render. The CVE names LLVM Clang through 18; Rust also uses LLVM, so the class applies. |
| CVE-2026-115408 (crypto11 ML-KEM key pair lookup) | Not affected, class addressed | Another library (Go). Read on OpenCVE (NVD status "Received"); not yet on NVD proper. Same class as `from_keys`: fixed for `Kyber*` and `ML_KEM_*` (item 11). |
| CVE-2026-6330 (wolfSSL ML-KEM ARM64 NEON compares half the ciphertext) | Not affected | CVE record read via the MITRE API listing and Debian tracker, not NVD. Our compare covers the whole ciphertext; the rejection test damages the first, middle and last bytes at all three levels. An AVX2 variant that compares 1536 of 1568 bytes appears in one vendor-blog result, unconfirmed. |
| 2026 SEALSQ and LightSec work on ML-KEM key generation and encoding | Unconfirmed, out of scope | Press release only (thequantuminsider, 2026-10-14); the paper was not read. It concerns hardware leakage through profiling plus lattice reduction; power and EM attacks are out of scope for this project. |
| Airtight side-channel testing framework (AFIT, <https://scholar.afit.edu/facpub/3612>) | Not assessed | The AFIT page was not found by search; a paper with that title exists at ECCWS (academic-conferences.org). The framework was not run; dynamic timing tests are WP-8, which is not merged. |
| Reference implementations (Go, BoringSSL, RustCrypto, libcrux) | Not assessed | Comparison only; no code was copied. |

## Benchmark (release wheels, base `8e56f40` vs this branch)

`python/tests/test_kyber.py -k performance`, 100 iterations per op, median of
three alternating runs, one machine, noisy: decapsulation about the same at all
levels (+0.9%, 0.0%, -4.2%); key generation and encapsulation slower by up to
about 0.02 ms (Kyber768 keygen 0.051 to 0.074 ms, Kyber1024 keygen 0.087 to
0.113 ms, encapsulation +7% to +13%), most likely the `getrandom` call that
replaced `thread_rng`. The full key exchange moved -14% to +2%, inside the noise.

# X-Wing checks (issue #61)

Checks of the X-Wing code (`src/xwing.rs`, `src/x25519.rs`, `src/pyxwing.rs`,
`python/pykyber/_hybrid.py`) and of the part of `curve25519-dalek` 5.1.0 it
calls, done on 2026-12-03. Like the pass above, this is evidence from one
compiler and one machine, produced with the project's own tooling. It is not a
proof and not a third-party audit. No code was changed.

No finding is above Low. One new Low item (18) is a documented limit.

## 17. Assembly, timing and malformed inputs (no findings)

Assembly. Release builds (`opt-level = 3`, the profile of the wheels) with
rustc 1.95.0 for `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu`,
disassembled with the `llvm-objdump` of that toolchain (LLVM 22.1.2). In each
function below every conditional branch was read together with the compare in
front of it, and division instructions were counted. The counts are x86_64 /
aarch64.

| Function | Branches | What they test |
|---|---|---|
| `xwing::combiner` | 2 / 2 | The counters of the two wipe loops over the 134-byte input. |
| `xwing::expand` | 3 / 1 | Wipe loop counters and the capacity of a vector being dropped. |
| `xwing::decaps` | 5 / 5 | The lengths of `ct` and `sk`, the length of the expanded `sk_M`, the FIPS 203 section 7.3 hash compare (`H(ek)` against the copy in the key, both public), and whether the ML-KEM call returned an error. |
| `xwing::encaps` | 11 / 11 | The length of `pk`, whether the ML-KEM half returned an error (bad key or failed generator), allocation and capacity checks, drops. |
| `x25519::x25519` | 0 / 0 | |
| `MontgomeryPoint * Scalar` (the ladder loop) | 5 / 5 | The state of the bit iterator: its skip counter, its position against the end, a bounds check and the end-of-iteration marker. None tests the value of a scalar bit; the conditional swap is inlined without a branch. |
| `differential_add_and_double` | 0 / 0 | |
| `FieldElement51` `mul`, `square`, `to_bytes`, `from_bytes`, `invert`, `pow22501` | 0 / 0 | |
| `FieldElement51::pow2k` | 1 / 1 | The loop counter `k`, a constant at each call site. |
| `ProjectivePoint::conditional_select`, `as_affine` | 0 / 0 | |

None of these functions contains a division instruction. No branch depends on
the seed, `sk_X`, the ephemeral scalar, `ss_M`, `ss_X` or the combiner input.
The ML-KEM functions the X-Wing code calls were not read again here.

Limits of the assembly check. One compiler version. The wheels on PyPI are
built in CI with whatever stable toolchain is current, for more targets than
the two looked at; on 32-bit targets the curve crate uses a different field
backend (`u32`), which was not read. The crate's constant-time swap goes
through `subtle`, whose optimization barrier is best effort by its own
documentation. Timing of multiply instructions on CPUs where it depends on the
operands was not assessed.

Timing. Decapsulation was timed through `_pykyber._ml_kem_768_x25519_decaps`
in a release build, with a fixed key and four classes of ciphertext: valid, a
valid one with one bit of `ct_M` flipped (implicit rejection), a valid `ct_M`
with a random `ct_X`, and fully random bytes. 100 000 calls per class in a
seeded random order, on one pinned core of an Intel i7-7700 (Linux, governor
`powersave`, Python 3.14.4). Each class was compared with the valid class by
Welch's t on the raw timings and after cropping the slowest values at the
99th, 95th, 90th and 80th percentile; a pair counts as flagged when |t| is
above 5 on the whole run and on both halves with the same sign.

Result: nothing flagged. The largest |t| over the 15 comparisons was 1.68. A
call takes about 205 microseconds, and the smallest mean difference the run
could have shown at |t| = 5 was about 86 ns (80th percentile crop).
As a positive control, the same run with a 300 ns busy-wait added after every
call of the three other classes (0.15% of a call) was flagged in all three
pairs, with |t| between 24 and 27 at the 80th percentile crop.

This shows no difference between accepted and rejected ciphertexts of the
size stated, on one machine. It says nothing about smaller differences, other
CPUs, or power and electromagnetic leakage. The script is a small adaptation
of the one written for issue #16; both are in `scripts/security/`
(`timing_xwing.py`, `timing_decaps.py`) since #114. Its delay
injection counted from the start of the call, which adds nothing to a call
longer than the delay; the control above was run with that corrected.

Malformed inputs. The four private functions were called from Python against
a debug build, where integer overflow and debug assertions (the curve crate's
too) panic: 28 993 calls per run, three runs with different seeds. Inputs:
every length from 0 to 79 and from 1050 to 1299 for each argument and three
larger ones, wrong types, `pk_X` and `ct_X` set to the seven encodings of small-order points and
to non-canonical values, ML-KEM parts with all coefficients 0, q - 1 or q and
with one coefficient at q, q + 1 or 4095, random and mutated ciphertexts,
random, all-zero and all-ones seeds. Every call returned bytes of the right
size or raised a `KyberError` subclass (`TypeError` for a non-bytes argument).
No panic.

A small-order `pk_X` or `ct_X` is accepted and gives an all-zero X25519
result. That is what the draft specifies: X-Wing has no check for it and the
combiner hashes `ct_X` and `pk_X`, so the secret still depends on the ML-KEM
half. This was not fuzzed with a coverage-guided tool (`cargo-fuzz` needs a
nightly toolchain and a fuzz target; not done).

Other areas, no findings:

- Input checks: `ct`, `sk` and `pk` lengths are checked before the seed is
  expanded; the section 7.2 check on `pk_M` runs before any randomness is
  drawn (tested with a generator that has nothing to give).
- Randomness: the seed, `m` and the X25519 ephemeral come from `OsRng`; a
  failure at any of the three draws is an error and never a fallback (tested
  in Rust with a failing generator). The bindings raise it as
  `RandomnessError`.
- Key confusion in the Python API: `from_keys` derives the public key from the
  seed and compares; `ML_KEM_*` and `Kyber*` objects are refused by algorithm
  tag in both directions (tested). Raw bytes cannot be told apart: an X-Wing
  key or ciphertext has the size of the TLS group `X25519MLKEM768`
  (RFC 10024), which derives its secret differently. The class docstring and
  the changelog say so; the library cannot detect it.
- Advisories for the curve crate: RUSTSEC-2026-0620 (AVX-512 backend) is fixed
  in the pinned 5.1.0 and is not in the code path used; RUSTSEC-2024-0344
  (scalar subtraction timing) is fixed since 4.1.3 and concerns scalar
  arithmetic that X25519 does not use. `cargo audit` on the lockfile reports
  nothing (item 16).

## 18. Copies of X-Wing secrets that cannot be wiped (SEC-013, Low, partly fixed later, see item 31)

Class: memory hygiene. Same kind of limit as item 15, written down for the
new code.

- Keccak stack temporaries (item 15) now also see the X-Wing seed (SHAKE256 in
  `expand`) and both component secrets (SHA3-256 in the combiner).
- `curve25519-dalek` takes the X25519 scalar by value and does not wipe its
  clamped copy, and the two working points of the ladder stay on its stack
  when it returns. It wipes only the last scalar bit. `src/x25519.rs` wipes
  the output point and returns the result in `Zeroizing`.
- The compiler moves secrets between stack slots (in `xwing::encaps` the
  result of the ML-KEM half is copied on its way into the combiner). The
  copies left behind are not wiped.
- The secret key (the seed) and the shared secret become Python `bytes`.

Why it is not fixed: each of these needs `unsafe`, a change inside the curve
crate, or a different Python API (buffers the caller can wipe), and none of
them is reachable without reading the memory of the process.
Status: NOT FIXED, documented limit.

# NIST-curve hybrid checks (issue #63)

Checks of the MLKEM768-P256 and MLKEM1024-P384 code (`src/hybrid.rs`,
`src/nistec.rs`, `src/pyhybrid.rs`, `python/pykyber/_hybrid.py`) and of the
part of the `p256` and `p384` 0.14.0 crates it calls, done on 2026-12-04 by
the method of the X-Wing pass above. This is evidence from one compiler and
one machine, produced with the project's own tooling. It is not a proof and
not a third-party audit.

No finding is above Low. A comment was corrected and a test added (item 21).
Item 20 is a documented limit.

## 19. Assembly, timing and malformed inputs (no findings)

Assembly. Release builds (`opt-level = 3`, the profile of the wheels) with
rustc 1.95.0 for `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu`,
disassembled with the `llvm-objdump` of that toolchain (LLVM 22.1.2). Every
conditional branch of the functions of `src/nistec.rs` and `src/hybrid.rs`
was listed with the compare in front of it, and so was every branch of the
curve-crate functions they reach. That set was taken from the relocations of
the object files: a multiplication reaches 25 to 27 functions per curve and
target, with 21 conditional branches between them. The counts are x86_64 /
aarch64, and the same for both curves unless two are given.

| Function | Branches | What they test |
|---|---|---|
| `nistec::random_scalar` | 5 / 5 (P-256), 2 / 2 (P-384) | The length of the seed, then one accept test per candidate (see below). `nistec::scalar` is inlined here. |
| `nistec::decode_point` | 3 / 3 | Length, the tag byte, and whether the coordinates are a point on the curve. All of it is data from the peer. |
| `nistec::base_mul`, `nistec::diffie_hellman` | 1 / 1 each | Whether the output vector was allocated. |
| `hybrid::expand` | 37 / 20 | Allocation, the result of `random_scalar`, wipe loop counters, capacity checks before a vector is freed. |
| `hybrid::combiner` | 25 / 13 | Overflow and allocation checks on the length of the input, slice bounds, wipe loop counters, drops. |
| `hybrid::encaps_with` | 29 / 26 (P-256), 28 / 25 (P-384) | The length of `pk`, the tag byte and curve check of its point, whether the ML-KEM half or the generator returned an error, the result of `random_scalar`, capacity checks, the wipe of the scalar seed, drops. |
| `hybrid::decaps` | 8 / 8 | The lengths of `ct` and `sk`, the tag byte and curve check of the point in `ct`, whether `expand` returned an error, the length of the expanded ML-KEM key, the FIPS 203 section 7.3 hash compare (both sides public), and whether the ML-KEM call returned an error. |
| `hybrid::public_key` | 15 / 9 | The length of `sk`, the result of `expand`, wipe loops, capacity checks. |
| `hybrid::check_keypair` | 6 / 6 | Lengths, the result of `public_key`, the compare of two public keys. |
| `primeorder::lincomb` (the multiplication loop) | 5 / 5 | An empty-input check and four loop counters. The digits of the scalar go to the table lookup as values, never as an index. |
| `LookupTable::select` | 0 / 0 | Every entry is compared with the digit and selected with a conditional move. |
| `Radix16Decomposition::new` | 1 / 1 | A loop counter. |
| Point addition and doubling, field `multiply`, `square`, `add`, `sub`, `neg`, `conditional_select` | 0 / 0 | |
| P-384 Montgomery `mul` and `square` | 1 / 1 | The limb loop counter. |
| `ct_assign_slice`, `ct_eq_slice` (the `cmov` crate) | 3 / 3 each | Equal lengths, an empty slice, the loop counter. The body is `cmovne` on x86_64 and `csel` on aarch64. |
| Field inversion in `to_affine`: the safegcd loop and two helpers | 3 / 3 each | Step counters and the size of a shift, which is the batch size of the loop (taken from the source). |
| `widening_mul_fixed` (P-256 inversion) | 2 / 2 | The number of limbs of an operand. |
| `Scalar::from_repr`, `AffinePoint::from_coordinates` | 0 / 0 | |

None of these functions contains a division instruction, and none is
reachable from the eight binding functions of `src/pyhybrid.rs`. No function
with `vartime` or `wnaf` in its name is reachable from them either: the
symbols exist in the crates, the library neither defines nor references them,
and the linked x86_64 library has none. Without the `precomputed-tables`
feature, which is off, `mul_by_generator` is the same constant-time
multiplication as any other.

One branch depends on a secret, and it is the one the draft's algorithm
prescribes: the accept test of RandomScalar. Each candidate is checked for
`0 < k < n` without branches, and the single resulting bit, behind the
optimization barrier of the `subtle` crate, decides whether the loop stops.
The callers test the same outcome again when they unpack the result. It
reveals how many candidates were out of range before the accepted one, and
nothing about the accepted scalar, which is uniform in `[1, n - 1]`. A
candidate is out of range once in 2^32 on P-256 and about once in 2^194 on
P-384. `expand` runs on every decapsulation, so for a stored key the same
count shows on every call: an observer who can time it learns whether the
first candidate of that key was out of range.

Backends in these builds: `p256` uses its 64-bit field and scalar code, `p384`
uses the Montgomery arithmetic of `primefield` on `crypto-bigint` (the
fiat-crypto backend is not compiled), and `cmov` uses its assembly backend on
both targets.

Limits of the assembly check. One compiler version and two Linux targets. The
wheels on PyPI are built in CI with whatever stable toolchain is current, for
more targets; the 32-bit backends of `p256` and macOS, Windows and musl builds
were not read. The object code came from a static library build; for x86_64
the branch and division counts were compared with the extension module and
are the same, for aarch64 no extension module was linked. The branches of our
functions that are not plain counters were read with the code around them;
the wipe loop and drop branches were classified by the operands of their
compare. Functions with no branch were counted, and only `Scalar::from_repr`,
`Radix16Decomposition::new`, `lincomb`, `ct_assign_slice` and the start of
`select` were read. That the shift in the inversion is public is taken from
the source. The barriers of `subtle` and `cmov` are best effort by their own
documentation. Timing of multiply instructions on CPUs where it depends on
the operands was not assessed. The ML-KEM and Keccak functions the hybrid
code calls were not read again here.

Timing of decapsulation. `_pykyber._ml_kem_768_p256_decaps` and
`_ml_kem_1024_p384_decaps` were timed in a release build by the method of
item 17, with a fixed key and four classes of ciphertext: valid, a valid one
with one bit of the ML-KEM part flipped, a valid ML-KEM part with another
point of the curve, and a random ML-KEM part with a random point of the
curve. 100 000 calls per class in a seeded random order, on one pinned core
of an Intel i7-7700 (Linux, governor `powersave`, Python 3.14.4). A
ciphertext whose point is not on the curve is refused before the key is
touched, by design, and was not timed.

Result: nothing flagged.

| KEM | Time per call | Largest \|t\| of 15 comparisons | Difference detectable at \|t\| = 5 (80th percentile crop) |
|---|---|---|---|
| MLKEM768-P256 | 537 microseconds | 3.09 | 251 ns |
| MLKEM768-P256, second seed | 544 microseconds | 1.64 | 426 ns |
| MLKEM1024-P384 | 1.59 ms | 1.66 | 718 ns |

In the first P-256 run the valid class was the faster one in all 15
comparisons, by 70 to 400 ns, without reaching the threshold. The second
run, with another seed for the key, the ciphertexts and the order, did not
repeat it: 7 of its 15 differences were negative.

The positive control is the same run with a busy-wait added after every
call of the three other classes. With 500 ns, about 0.1% of a call, P-256
was flagged in all three pairs, with |t| between 8.8 and 10.9 at the 80th
percentile crop. With 1500 ns, also 0.1% of a call, P-384 was not flagged:
|t| reached 5.0 to 5.6 on the whole run and stayed below 5 on its halves.
With 3000 ns all three pairs were flagged, with |t| between 19 and 20 at the
same crop. The P-384 measurement therefore shows a difference of 0.2% of a
call and can miss one of 0.1%.

Timing of the scalar multiplication. The decapsulation test cannot vary the
scalar, so the multiplication was also timed alone, in a small Rust program
built in release mode against the same locked versions of the crates. It
makes the calls of `nistec::diffie_hellman` (`ProjectivePoint * scalar`, then
`to_affine`) with a fixed point and six classes of scalar: random, 1, random
below 512, `n - 1`, a single bit set, and the upper half zero. 100 000 calls
per class, interleaved in a seeded random order on the same pinned core, each
class compared with the random one in the same way.

Result: nothing flagged.

| Curve | Time per call | Largest \|t\| of 25 comparisons | Difference detectable at \|t\| = 5 (80th percentile crop) |
|---|---|---|---|
| P-256 | 206 microseconds | 2.63 | 94 ns |
| P-384 | 699 microseconds | 3.02 | 390 ns |

As a positive control, the same runs with a busy-wait added after every call
of the five other classes (200 ns for P-256, 800 ns for P-384, about 0.1% of
a call) were flagged in all five pairs, with |t| between 21 and 24 for P-256
(80th percentile crop) and between 8.0 and 10.4 for P-384 (95th percentile
crop).

These runs show no difference of the stated size on one machine. They say
nothing about smaller differences, other CPUs, or power and electromagnetic
leakage. The multiplication program is not the library: it uses the same
crate versions and optimization level, and the compiler may still have
generated different code for it. The decapsulation script is
`scripts/security/timing_nist.py` (since #114). The multiplication program is
not in the repository.

Malformed inputs. The eight private functions were called from Python
against a debug build, where integer overflow and debug assertions (the
curve crates' too) panic: about 31 900 calls per run for P-256 and 31 100
for P-384, three runs each with different seeds, 189 183 calls in all.
Inputs: every
length from 0 to 129 and 20 below to 40 above the real key and ciphertext
sizes for each argument, and four larger ones; wrong types; 23 encodings of
the point with the outcome each must have (the generator, its negation, a
random point and a point with x = 0 accepted; the origin, y = 0, coordinates
of p, x + p, y + p and all ones, a coordinate off by one, swapped coordinates
and nine other tag bytes refused); ML-KEM parts with all coefficients 0,
q - 1 or q and with one coefficient at q, q + 1 or 4095, each with good and
bad points; random and mutated ciphertexts; random, all-zero and all-ones
seeds. Every call returned bytes of the right size or raised a `KyberError`
subclass (`TypeError` for a non-bytes argument). No panic, and no encoding
with the wrong outcome. This was not fuzzed with a coverage-guided tool.

Other areas, no findings:

- The drafts: every step of the key expansion, RandomScalar, the layout of
  keys, ciphertexts and encapsulation randomness, and the combiner was read
  against `draft-irtf-cfrg-concrete-hybrid-kems-04` and
  `draft-irtf-cfrg-hybrid-kems-12`. The draft's 10 vectors per KEM pass in
  Rust and in Python, and a second implementation on OpenSSL in the Python
  tests agrees on random keys and on two seeds whose first P-256 candidate is
  rejected.
- Point validation: a peer's point is decoded before it meets a secret
  scalar, in an encapsulation key and in a ciphertext. `decode_point` takes
  only the tag `04`; the crate's `from_coordinates` refuses a coordinate that
  is not below p and a pair that does not satisfy the curve equation. Both
  curves have cofactor 1, so there is no subgroup to check. Tested with the
  Wycheproof point vectors (1 145 cases), with x + p and with the origin.
- Input checks: lengths and the curve check of the ciphertext run before the
  seed is expanded; the curve check and the section 7.2 check of the key run
  before any randomness is drawn (tested with a generator that has nothing
  to give).
- Errors as an oracle: whether decapsulation raises depends only on the
  length of the ciphertext and on whether its point is on the curve, both
  public. The messages are fixed strings.
- Randomness: the seed, `m` and the scalar seed come from `OsRng`, and a
  failure at any draw is an error. In encapsulation a generator stuck on all
  zeros or all ones is refused, because those bytes are the scalar
  candidates (tested).
- Key confusion in the Python API: objects of ML-KEM, Kyber, X-Wing and the
  other NIST hybrid are refused by algorithm tag in both directions (tested),
  and `from_keys` derives the public key from the seed and compares.
- Advisories for the new crates: RUSTSEC-2026-0387 (`crypto-bigint` before
  0.7.6), RUSTSEC-2026-0385 (`ctutils` before 0.4.4), RUSTSEC-2026-0003 and
  GHSA-3rjw-m598-pq24 (`cmov` before 0.5.4) are all fixed in the locked
  versions (0.7.11, 0.4.8, 0.5.4). `Cargo.toml` puts no floor under these
  three, so `Cargo.lock` and the `audit` job are what keep them there; the
  fixed releases need Rust 1.87, which is now the stated minimum. An OSV
  query for the 27 runtime packages on 2026-12-04 listed nothing, and the
  `audit` job passed on the commit that added the crates.

## 20. Copies of NIST-hybrid secrets that cannot be wiped (SEC-015, Low, partly fixed later, see item 31)

Class: memory hygiene. The limit of items 15 and 18, written down for the
new code. What the two modules own is wiped on every path, errors included:
the SHAKE256 output, `d` and `z`, the expanded ML-KEM key, both scalars, the
scalar seed of an encapsulation, both component secrets and the combiner
input. What is left:

- Keccak stack temporaries (item 15) now also see the seed and its
  expansion (SHAKE256 in `expand`) and both component secrets (SHA3-256 in
  the combiner).
- The curve crates take scalars by value and do not wipe their stack. A
  multiplication leaves the signed radix-16 digits of the scalar, the lookup
  table and its working points there, and the range check leaves a copy of
  every candidate it was given.
- The compiler moves the scalar between stack slots on its way out of
  `random_scalar`. The copies left behind are not wiped.
- The secret key (the seed) and the shared secret become Python `bytes`.

Why it is not fixed: the same reasons as item 18.
Status: NOT FIXED, documented limit.

## 21. Review notes (SEC-014, SEC-016, SEC-017)

SEC-014 (Low, rng, fixed). A comment in `hybrid::keygen_with` said that an
unusable seed means the generator is stuck. It does not: the seed goes
through SHAKE256 first, so a generator stuck on one value gives a valid,
constant key, which key generation cannot detect. The comment was corrected;
the code is unchanged. Encapsulation does refuse all zeros and all ones, as
above.

SEC-016 (Info, not changed). `nistec::diffie_hellman` does not test its
result for the point at infinity. The result cannot be that point: the peer
point has passed `decode_point`, both curves have prime order, and the scalar
is in `[1, n - 1]`. A test would add an error path no input can reach.

SEC-017 (Info, documented). The three hybrid classes expand a 32-byte seed
the same way, so one seed used with `ML_KEM_768_X25519` and with
`ML_KEM_768_P256` gives two keys with the same ML-KEM-768 part. The labels
differ, so the shared secrets do not. A raw secret key does not say which
class it belongs to; `docs/api.md` now says to use a seed with one class only.

Not done in this pass: a guard in CI on the feature set of the curve crates.
The constant-time path depends on `precomputed-tables` staying off, which
today only review of `Cargo.toml` ensures.

## 22. TLS 1.3 groups: assembly, timing and malformed inputs (no findings)

`src/tls.rs` (3.2) has no arithmetic of its own. It calls ML-KEM,
`x25519.rs` and `nistec.rs`, which items 17 and 19 cover, and puts the two
results side by side. What is new is the order of the checks, the X25519
zero check, and a private state that holds a curve private key where the
hybrid KEMs hold a seed.

Assembly. Release builds of the commit that added the classes, with rustc
1.95.0 for `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu`
(static library), disassembled with `llvm-objdump` 21. The counts are
x86_64 / aarch64.

| Function | Branches | What they test |
|---|---|---|
| `Group::decaps`, three instances | 18 to 22 / 12 to 16 | Read for the P-384 instance on x86_64 (22): the two lengths, the tag byte of the share, the result of the point decoding, the compare of `H(ek)` with the hash stored in the decapsulation key (FIPS 203 section 7.3, both values public), the results of ML-KEM decapsulation and of the agreement, allocation checks and wipe loops. |
| `X25519::agree` | 3 / 3 | The length of the share, the answer of the zero check, an allocation. |
| `mlkem::ct::equal` (the zero check) | 0 / 0 | It ORs the 32 byte differences and passes the result through `black_box` before the compare. |
| `Group::keygen_with`, `Group::encaps_with`, three instances each | 64 to 67 and 28 to 52 / 40 to 43 and 22 to 33 | Counted, not read. |

No function of `tls.rs` or `pytls.rs` contains a division instruction on
either target.

Timing of decapsulation. The three `_tls_*_decaps` functions were timed in a
release build by the method of item 17: 100 000 calls per class of server
share, on one pinned core of an Intel i7-7700 (Linux, Python 3.14.4).
Nothing was flagged.

| Group | Time per call | Largest \|t\| | Difference detectable at \|t\| = 5 (tightest crop) |
|---|---|---|---|
| X25519MLKEM768 | 115 microseconds | 3.05 | about 24 ns |
| SecP256r1MLKEM768 | 276 microseconds | 1.94 | about 103 ns |
| SecP384r1MLKEM1024 | 796 microseconds | 1.46 | about 323 ns |

The positive control ran on the X25519 group only: a busy-wait of about 55
to 160 ns after every call of the other classes was flagged, with |t| up to
17.1. The two NIST groups had no control of their own, and key generation
and encapsulation were not timed.

Malformed inputs. The twelve private functions were called from Python
against a debug build: 267 542 calls, in three runs per group with different
seeds, about 30 000 calls each. Inputs: every length from 0 to 129
and 20 below to 40 above the real share and key sizes for each argument, and
two larger ones; wrong types; the 23 point encodings of item 19 for the two
NIST groups and, for X25519, the seven encodings of points of small order,
which give the all-zero output of RFC 7748 section 6.1, the same with the
top bit set, and four shares that
must be accepted, each in the client share and in the server share with the
outcome it must have; curve
private keys of 0, 1, n - 1, n, n + 1 and all ones in the private state of
the NIST groups (0, 1 and all ones for X25519, where every string is a
private key);
ML-KEM parts at the edge of the modulus check with good and bad shares;
random and mutated shares and private states. Every call returned bytes of
the right size or raised a `KyberError` subclass (`TypeError` for a
non-bytes argument). No panic, and no input with the wrong outcome. This was
not fuzzed with a coverage-guided tool.

Other areas, no findings:

- RFC 10024: the order of the two parts in the shares and in the secret, the
  sizes, and the checks of sections 4.2 and 4.3 were read against the RFC.
  It has no test vectors, so the evidence is an exchange in both directions
  with OpenSSL's own groups (skipped where no libcrypto 3.5 or later can be
  loaded, as on the Windows runner with Python 3.11) and with a peer built
  from the `cryptography` package.
- Input checks: lengths and the curve check of the peer's share run before
  the private state is read; in encapsulation the curve check and the
  section 7.2 check run before any randomness is drawn. The X25519 zero
  check can only run after the agreement.
- Key confusion: a TLS class and the hybrid KEM of the same size refuse each
  other's objects by algorithm tag (tested). Run by hand for every other
  pair of classes: all refused, with `AlgorithmMismatchError` except in the
  Kyber classes, which raise `TypeError` for a TLS object as they do for an
  ML-KEM one. The shares have the sizes of the hybrid KEMs' keys and
  ciphertexts, so raw bytes do not say which class made them.
- No new dependency. The curve code is the one items 17 and 19 reviewed.

SEC-018 (Info, not changed). In `Group::decaps` of the two NIST groups, the
range check of the stored curve private key runs after ML-KEM
decapsulation. A private state whose scalar is 0 or not below n is refused
either way, the ML-KEM secret is wiped on that path, and the state is the
caller's own, so nothing is disclosed to a peer. Moving the check first
would be tidier.

Memory hygiene is as in items 15, 18 and 20. The private state and the
shared secret become Python `bytes`, and here the private state holds the
expanded ML-KEM decapsulation key and the curve private key themselves, not
a seed.

Not checked: the branches of key generation and encapsulation (counted
only); the aarch64 branches of `decaps` beyond their number; timing on
another CPU; a TLS handshake, or an exchange with BoringSSL, Go or rustls.

# 3.3 checks

## 23. Keccak rewrite, the Python boundary and SampleNTT (no findings)

Keccak (#125). `keccakf1600_statepermute` is now written from the FIPS 202
step mappings instead of the unrolled rounds of the reference C. The output
is unchanged (hashlib comparison, ACVP, CCTV, Wycheproof, legacy golden
vectors). Both versions were built in release mode with rustc 1.100.1 for
x86_64 on 2026-12-06 and counted the same way:

| | Before (`298fd8a`) | After (`1968fca`) |
|---|---|---|
| Instructions | 744 | 379 |
| Conditional jumps | 26: 25 bounds checks and the round loop | 1: the round loop |
| Stack frame | 248 bytes | 424 bytes, 192 of them a copy of the 24 public round constants |
| Register stores to the stack | 71 | 54 |

So the temporaries that item 15 is about are still there, somewhat fewer
than before. The item 15 figures were made with rustc 1.95.0 and do not
match either column, which that item already says about its own numbers.
Its status does not change.

The Python boundary (#132). Every PR now runs
`python/tests/test_wrong_lengths.py`, which calls each of the 48 functions of
the compiled module with every combination of 56 argument lengths around the
declared sizes (70 293 calls) and fails on anything that is not an
`Exception`, which is how a Rust panic would arrive. clippy denies `unwrap`,
`expect`, `panic!` and `unreachable!` in library code, and the crate forbids
`unsafe`. That is a regression guard, not fuzzing: the inputs are lengths,
not contents.

SampleNTT (#126, #133). The rejection loop of FIPS 203 Algorithm 7 has no
iteration limit, as Appendix B recommends ("Implementations should not
bound this loop, if at all possible"). `rho` comes from the encapsulation
key, so the peer chooses it, but it cannot steer the SHAKE128 output: more
than 280 iterations has probability 2^-261 (Table 4). Not a finding;
recorded so the unbounded loop is not reported as one.

Threads (#111). The ML-KEM, hybrid and TLS calls release the GIL. The
arguments are immutable `bytes` borrowed for the call, and the secret
buffers and their wipes are unchanged. The timing runs of items 17, 19 and
22 were made with the GIL held and were not repeated.

Not checked: aarch64 and the other wheel targets for the Keccak counts; the
timing of anything in this release.

# 3.4 checks

## 24. RFC 9935 key files and the kept seed (no findings)

Key files (#139). `python/pykyber/_rfc9935.py` reads and writes the PKCS#8
and SubjectPublicKeyInfo formats of RFC 9935 without a DER parser. Every
field has a fixed size per parameter set, so the reader takes the key bytes
from their places, encodes them again and compares the result with the whole
input using `hmac.compare_digest`. A file that differs anywhere (OID, tag,
length form, version, extra fields, trailing bytes) is refused before any key
is generated or checked. The tests flip every byte in front of the key in
the seed and expandedKey files and the SubjectPublicKeyInfo of each
parameter set, and run the 16 keys of the RFC's Appendix C, among them the
four bad keys of C.4. Each bad key is refused by the check
the RFC names for it:

| C.4 key | What is wrong | Refused by |
|---|---|---|
| 1 | both form, seed and expanded key from different keys | the seed consistency check (section 8) |
| 2 | expandedKey form, `s_0` changed, `H(ek)` still right | the pairwise check of `from_keys` |
| 3 | expandedKey form, `H(ek)` changed | the hash check of FIPS 203 section 7.3 |
| 4 | both form, only `z` differs | the seed consistency check |

An expandedKey file goes through `from_keys`. `z` cannot be checked without
the seed, so an expanded key with another `z` is accepted, as it is by
`from_keys`; it only changes the implicit-rejection secret. The reader is
Python and branches only on the public structure; it was not timed.

The kept seed (#139). A random ML-KEM key pair now keeps its seed `d || z`,
as RFC 9935 section 7 recommends. `kem::keygen` still draws `d` and `z`
separately from the OS generator and copies them into a `Zeroizing` array;
from there the seed reaches Python as `bytes` that cannot be wiped, like the
expanded secret key next to it (items 12, 18 and 20). The seed form also has
the stronger binding that RFC 9935 section 9 describes (MAL-BIND-K-CT).

FIPS 203 (checked 2026-12-07): the page carries a planning note of
2025-11-17, and its potential-updates sheet lists two editorial fixes, to
the text of Appendix A and to a comment in Algorithm 15. Neither touches key
generation or the section 7 checks.

Not checked: key files from producers other than OpenSSL 3.5.5 and the
`cryptography` package (BouncyCastle, Go, BoringSSL); fuzzing of the reader
beyond the byte flips; the timing of anything in this release.

# 3.5 checks

## 25. X-Wing key files (no findings)

Key files (#145). `ML_KEM_768_X25519` reads and writes the PKCS#8 and
SubjectPublicKeyInfo files of section 5.8 of
`draft-connolly-cfrg-xwing-kem-11`, through the encoder of item 24, which
now takes the dotted OID (1.3.6.1.4.1.62253.25722 for X-Wing). The private
key file holds the 32-byte seed as it is, so there is one form and nothing to
check for consistency: the key pair is rebuilt from the seed, as
`ML_KEM_768_X25519(seed)` does. The reader encodes the key bytes it found
again and compares the result with the whole input (`hmac.compare_digest`)
before the seed is used. The tests run the example pair of the draft's
Appendix D both ways and flip every byte in front of the key. ML-KEM and
X-Wing files carry different OIDs and sizes and are refused by each other's
methods, and `to_pkcs8` and `to_spki` refuse objects of other classes with
`AlgorithmMismatchError`, as before.

The OID is under a private enterprise arc (62253); the draft asks IANA only
for an identifier of its ASN.1 module. If the final RFC assigns another OID
or changes the format, files written by 3.5 will need converting.

Interoperability, checked by hand on 2026-12-08 and not in the suite, with
BouncyCastle 1.87 (`bcprov-jdk18on` from Maven Central, SHA-1 as published)
on Java 25, through its `X-WING` KeyFactory and KEM. It reads the PKCS#8 and
SubjectPublicKeyInfo files of pykyber 3.5.0, writes them back byte for byte
and decapsulates pykyber's ciphertext to the same secret. pykyber reads
BouncyCastle's own key files, writes them back byte for byte and decapsulates
its ciphertexts, for its own key pair and for pykyber's. OpenSSL 3.5.5 and
`cryptography` 51.0.1 have no X-Wing.

Not checked: other X-Wing implementations; fuzzing of the reader beyond the
byte flips; the timing of anything in this release.

# 3.5.1 checks

## 26. HPKE (no findings)

HPKE (#150). `src/hpke.rs` is the base mode of RFC 9180 over the six KEMs,
under the KEM identifiers of draft-ietf-hpke-pq-05, and `src/symmetric.rs`
holds HKDF, written from RFC 5869 over the `hmac` crate, and the AEADs. The
key schedule and the contexts copy, join and XOR secret bytes at public
lengths and branch only on lengths, the suite and the sequence number. The
shared secret, the outputs of the key schedule and the keys of a context are
`Zeroizing`. A failed Open drops its buffer, so no unauthenticated plaintext
leaves the module, whatever the AEAD crate leaves in it (the class of
RUSTSEC-2023-0096 in aes-gcm 0.10.0 to 0.10.2). The sequence number is a
`u64` checked before the AEAD runs, so no nonce is used twice and running
out of it is MessageLimitReachedError; a failed Open does not move it. A
sender cannot open and a recipient cannot seal (section 5.2).

Dependencies: `hmac` 0.13.0, `sha2` 0.11.0, `aes-gcm` 0.11.1 and
`chacha20poly1305` 0.11.0, pinned exactly, with 10 crates under them.
`Cargo.lock` holds `aes` at 0.9.2: 0.9.3 and later need Rust 1.89, and what
they add is speed (VAES) and smaller round keys, not security fixes. Read in
their sources: aes-gcm compares the tag with the `CtEq` of `ctutils`, and
chacha20poly1305 with the constant-time `verify` of `universal-hash`. `aes`
falls back to a constant-time fixsliced implementation without the AES
instructions. The portable GHASH (`polyval`) and Poly1305 code is
constant-time only where multiplication is, as their READMEs say. The RustSec
database of 2026-12-08 (`cargo audit`) has three old advisories for these
crates, RUSTSEC-2023-0096 (aes-gcm), RUSTSEC-2021-0100 (sha2) and
RUSTSEC-2019-0029 (chacha20), all fixed long before the versions pinned, and
none for the versions in use.

Python: `pykyber.hpke` keeps each context in Rust, so Python holds no key or
nonce, and a lock per context keeps the sequence number in step between
threads. Plaintexts and exports come back as `bytes`, which cannot be wiped
(items 12, 18 and 20). `test_wrong_lengths.py` calls both setup functions
with every KEM, KDF and AEAD identifier, an unknown one, and keys and
encapsulations of every length the classes declare, plus and minus one:
about 450 000 calls, each an ordinary exception or a context.

CodeQL flags the two empty salts of the key schedule (LabeledExtract for
psk_id_hash and info_hash) as hard-coded cryptographic values. RFC 9180
section 5.1 specifies them, and psk_id and info are public, so these are
false positives; they are left for the maintainer to dismiss.

Tests: the RFC 9180 vectors (the key schedule, contexts and exports of 32
base-mode suites, and the AEADs over the encryptions of 96 vectors), the six
HKDF suites of the draft in both directions, with its ikmE replayed as the
encapsulation randomness, and messages both ways with `cryptography` 51.0.1
for ML-KEM-768, ML-KEM-1024, X-Wing and MLKEM1024-P384.

Not checked: the timing and assembly of the HPKE code and of the new crates
in our build; interoperability for ML-KEM-512 and MLKEM768-P256, which
`cryptography` does not have; the PSK mode, DeriveKeyPair and the SHAKE KDFs
of the draft, which are not implemented.

## 27. Review of 3.5.1 (SEC-019 to SEC-026)

A review of the whole repository at `83826de` (3.5.1) on 2026-12-14, with
rustc 1.100.1 on x86_64. Nothing above Low. The fixes are in the commits
after 3.5.1.

SEC-019 (Low, supply-chain, fixed). `serde`, `serde_core` and `serde_derive`
1.0.229 in `Cargo.lock` were yanked, so `cargo audit --deny yanked` failed.
They are dev-dependencies and not in the wheels. Moved to 1.0.230.

SEC-020 (Low, api-misuse, fixed, behavior change). `hpke.Suite` took a `KDF`
and an `AEAD` in each other's place. Both are IntEnums, so each was read as
the member of the other with the same number: `Suite(kem, AEAD.AES_256_GCM,
KDF.HKDF_SHA256)` was HKDF-SHA384 with AES-128-GCM. It raises
InvalidInputError now.

SEC-021 (Low, api-misuse, fixed, behavior change). After `os.fork()` the
parent and the child held the same HPKE context, and a `seal` in each used
one key and one nonce for two messages. Shown with AES-128-GCM: the XOR of
the two ciphertexts was the XOR of the two plaintexts. `SenderContext.seal`
now raises a KyberError in a process other than the one that set the context
up. `open` and `export` still work in a copy, where no nonce is made.

SEC-022 (Info, input-validation, fixed). `from_pkcs8` and `from_spki` raised
UnicodeEncodeError for text with a lone surrogate. InvalidInputError now.

SEC-023 (Info, memory-hygiene, fixed). In `mlkem::ct::reject_on_mismatch` the
barrier took the compare result and the reject bit by value. The copies it
forced into memory were at -0x6 and -0x5(%rsp), and the four zeroizing stores
went to -0x4, -0x2, -0x3 and -0x7(%rsp), so only the mask was wiped and the
other two bytes stayed below the stack pointer after the return. The barriers
now take references. In the new build the three bytes are at -0xb, -0xa and
-0x9(%rsp) and each gets a zero store before `ret`. The function has 9
conditional jumps, all on lengths and loop counters, and the select is `xor`,
`and`, `xor` on one byte at a time. On aarch64, where it is inlined in
`decaps_internal`, the three bytes are wiped the same way and the select is
`bic`, `and`, `orr`. The decapsulation timing run of
`scripts/security/timing_mlkem.py` (100 000 calls per class, core pinned) had
a largest |t| of 1.44 and could have shown about 7 to 22 ns in the tightest
crop; the control with 120 ns added was flagged, with |t| up to 90.3.

SEC-024 (Info, supply-chain, fixed). The note at the end of item 21: nothing
in CI kept the table features of the curve crates off.
`scripts/check_features.sh` now fails if a dependency of the wheel turns on
`precomputed-tables` or `basepoint-table` for any target, and it runs in
`scripts/check.sh` and in the test job. It was tried with the feature turned
on in `Cargo.toml`. The wheel jobs now pass `--locked` to maturin; before,
only the test job held a build to `Cargo.lock`.

SEC-025 (Info, record). The tables above say the library has no division
instruction in our code. Since HPKE there is one: `symmetric::Kdf::expand`
rounds the output length up to the hash size with `next_multiple_of`, which
compiles to a `div`. Both operands are public. The other 13 `div` and `idiv`
of the x86_64 build are in the backtrace code of the standard library.

SEC-026 (Info, memory-hygiene, fixed). `poly1305` was built without its
`zeroize` feature, which `chacha20poly1305` 0.11.0 does not turn on. That
crate wipes its key and the bytes of the one-time key, but the Poly1305 state
made from them (the clamped r, s and the accumulator) stayed on the stack
after a ChaCha20Poly1305 message. `Cargo.toml` now names `poly1305` 0.9.1,
the version already in `Cargo.lock`, with the feature; no crate is added. In
the release build the zero stores in `encrypt_inout_detached` went from 81 to
161. The GHASH key of AES-GCM was wiped already (`ghash` and `polyval` get
the feature from `aes-gcm`).

Checked, no findings. The other functions read in the same build: `ct::equal`
(`cmpb`, `sete`), `poly_from_msg` inlined in `kpke::encrypt` for ML-KEM-768
(`bt`, `sbb`, `and`), the legacy `poly_frommsg` and `verify::cmov`. None has
a jump on a secret. All 50 private functions of the extension were called
253 235 times in a debug build with random lengths and changed valid keys
and ciphertexts: no panic. The source of `src/` and `python/pykyber/` was read
in full, without the tests.

Not changed. The `Keypair` of the deprecated Kyber classes compares with the
`==` of a dataclass, secret key included. Those classes are frozen, nothing
in the Python layer is constant-time, and `docs/security.md` says to compare
secrets with `hmac.compare_digest`.

Not checked: timing of anything but ML-KEM decapsulation; the assembly on
targets other than x86_64, and on aarch64 only the rejection select; the
RFCs and drafts were not fetched again for this review.

# 3.5.2 checks

## 28. Review of 3.5.2 (SEC-028 to SEC-030)

A review of the repository and of the published wheels at `a35cd9c` (3.5.2)
on 2026-12-22 and 2026-12-23, with rustc 1.100.1. Nothing above Low. This
item has the findings that are fixed in 3.5.3. The other three are in item 29.

SEC-028 (Low, api-misuse, fixed, GHSA-mv8q-fr38-g6f8). The fork check of
SEC-021 compared process ids only. The system gives an id out again once its
process has exited, so a descendant of a forked copy could run under the id
of the process that set the context up, pass the check and seal with a nonce
that was already used. A context now records the id together with the number
of `os.fork()` calls behind the process. A copy made by a `fork()` in C code,
which does not run Python's hooks, still gets past the check if it also runs
under the old id, and no check can see a process or a virtual machine that
was restored from a snapshot. `docs/api.md` names both.

SEC-029 (Low, memory-hygiene, fixed in our code, a limit stays,
GHSA-59gp-8jhv-w3xr). PyKyber's own code left complete copies of secrets on
the stack after a call, in three places. The ML-KEM seeds, the shared
secrets and the secret keys of the hybrids went from function to function as
`Zeroizing` arrays. Every move copies such an array, and only the last copy
is wiped. The Kyber768 bindings went through functions that return arrays and
did not wipe their own. HPKE moved each cipher after setting it up. In the
3.5.2 wheel for x86_64, one call left up to two copies of the secret keys of
Kyber768 and the hybrids, up to three of the ML-KEM-768 shared secret, and
three of an AES-128 key; the Linux wheels for aarch64, armv7, ppc64le and
s390x left copies too.

These secrets are on the heap now and wiped there (`mlkem::Secret`), and the
ciphers are built in place. The same measurement finds none of the copies on
x86_64 and, under emulation, on aarch64. It was not repeated on armv7,
ppc64le and s390x. `python/tests/test_stack_copies.py` looks for them after
key generation, encapsulation, decapsulation, `seal` and `open`, and fails on
3.5.2. The 2.x line left the copies of the Kyber768 secrets and of the
ML-KEM shared secrets as well; 2.1.1 fixes that.

What stays. Keccak leaves pieces of its state (item 15). After a call of a
hybrid or of Kyber, 16 of the 32 bytes of the shared secret can be found,
which probably come from there. The curve crates leave private scalars and
raw ECDH secrets (items 18 and 20), and with less of our own stack over them
some can be found that 3.5.2 had overwritten. `curve25519-dalek` takes the
X25519 private key by value; whether that copy can be found after a call
depends on how a build lays out the stack, so the test does not look for it.
`hmac`, `sha2` and `aes` leave HMAC states and parts of an expanded key, from
which the keys of an HPKE context can be derived. A function that overwrites
part of the stack after each of those calls was tried and not adopted, for
the reasons of item 15: it helped on x86_64, but the results on aarch64 were
not consistent. `docs/security.md` lists these limits.

This revises "Method and limits" and items 15, 18 and 20, which list the
copies made by moves as a limit. They cannot be wiped without `unsafe`, but a
secret that is returned on the heap is not copied by a move, so they can be
avoided. Register spills, the private scalars that `src/nistec.rs` returns by
value and the copies made inside the crates are still limits.

SEC-030 (Low, supply-chain, fixed). The Android jobs of a release took the
NDK out of the GitHub Actions cache, whose content nobody verifies. A release
was built with whatever a run on `main` had stored there, even if it did not
come from Google. The archive is now downloaded from Google and checked
against a pinned SHA-256. The `release` job attests the wheels of a `v*` tag
only; it had also attested those of runs started by hand on a branch. The
`wheel` tool that rewrites the Android wheels is pinned by hash.
`python/tests/test_release_workflow.py` fails if a cache is on for a tag or
if anything but a `v*` tag is attested. The workflow of the 2.x line has
these changes from 2.1.1 on.

No published wheel is known to be affected. The 3.5.2 wheels for Python 3.13
were rebuilt with the verified NDK for all three Android targets. They have
the same instructions as the published ones, apart from addresses that differ
because file paths in panic messages have other lengths. The 12 Android
wheels for the other Python versions were not compared.

Correction to SEC-026. Item 27 says that the Poly1305 state of a message is
wiped. The `zeroize` feature wipes the `Poly1305` struct, but the AVX2 code
of `poly1305` and a move inside `chacha20poly1305` still leave copies of the
clamped `r` on the stack, as five 26-bit limbs: 7 and 6 in two measurements
on 3.5.2, against 9 and 7 on 3.5.1. `s` was not found. The entry and the
notes for 3.5.2 hold for the struct only.

Checked, no findings. Decapsulation of ML-KEM and Kyber at all levels in the
published x86_64 wheels of 2.1.0, 3.1.0 and 3.5.2, under valgrind with the
secret parts of the key marked as undefined: no conditional jump and no
memory address depended on them, and a leaky control was reported. The
published x86_64 wheel of 3.5.2 against a rebuild from source: 1283 functions
identical, the rest C runtime code and padding. HPKE in all 54 suites that
encrypt, against a second implementation written for the review. The Python
tests on the published aarch64, armv7, ppc64le and s390x wheels, which CI
does not run, under emulation, and an exchange of keys and ciphertexts
between them and the x86_64 wheel; that shows that the values are right and
nothing more.

For the fixes: 792 cases of keys, ciphertexts, secrets and HPKE contexts
exchanged with the 3.5.2 wheel in both directions. Every class and HPKE under
valgrind on a release build of 3.5.3 for x86_64, on 2026-12-24: no memory
address depended on a secret, and the conditional jumps it reported are in the
same functions as in the 3.5.2 wheel. They are the sampling of the public
matrix, the range check of the P-256 and P-384 scalars (item 19), the check of
the public key's hash when a hybrid decapsulates, the zero check of X25519,
the answers of `check_keypair` and the answer of the AEAD tag check. The
decapsulation timing scripts for every class on the same build: no difference
found, the largest |t| was 2.58 against a threshold of 5 (`docs/security.md`).

Not checked: macOS and Windows for SEC-029, and armv7, ppc64le and s390x
after its fix; x86_64 processors with SHA extensions, where `sha2` runs other
code; the changed workflow before its first run on GitHub; real aarch64,
armv7, ppc64le and s390x hardware.

## 29. The other findings of the review of 3.5.2 (SEC-027, SEC-031, SEC-032)

Item 28 left out three findings that had no fix yet. All are Low. SEC-027 and
SEC-032 are fixed in 3.5.4. SEC-031 concerned the 2.x line and is fixed in
2.1.1.

SEC-027 (Low, timing, fixed, GHSA-mfv7-7vh7-7cp5). In the s390x wheels of
3.1.0 to 3.5.3, a branch in every P-256 and P-384 key operation depended on
the secret scalar. rustc compiles this target for the z10 by default. The z10
has no load-on-condition instruction, so a select in the modular inversion of
`crypto-bigint` (`safegcd`, `lincomb_int`) became a jump over two
instructions. Somebody who can observe branches of the process on the same
machine learns some bits about each operation. Recovering a key from them was
not tried, and the ML-KEM half of a hybrid is not concerned. `from_bytes` in
`src/mlkem/polyvec.rs` had such jumps too, which always go the same way for a
valid key.

`.cargo/config.toml` now asks for the z196, the first machine with that
instruction, in builds from source too. The supported distributions that can
install these wheels need one as well: RHEL 7, Debian 12 and 13 and SLES 12
and 15 ask for a z196 or a later machine. `scripts/check_s390x.py` reads the
finished wheels in CI and fails if one of these functions has a short
conditional jump or cannot be read. The documentation of `crypto-bigint` calls
s390x and ppc64le unsupported for constant time, so this is something we check
about our build, not something the crate promises. The 3.5.2 wheels for the
other processors had no such jump, and those for ppc64le, armv7 and aarch64
took the same path for four different secrets under emulation. CI checks s390x
only.

SEC-031 (Low, supply-chain, fixed in 2.1.1). The release job of the `2.x`
branch still published the way 3.x did before #103. It read a stored PyPI
token, in a job that the `pypi` environment did not cover, and used actions
named by tags that can be moved. Whoever moved one of those tags to malicious
code could have taken the token during a 2.x release. The branch now has the
jobs of 3.x. No release is known to be affected. No branch reads the
`PYPI_API_TOKEN` secret any more, and it was deleted on 2026-12-25. The
workflows of the tags up to v3.3.0 still name it, but get an empty value.

Nobody watched that branch for advisories either. `cargo audit` reported
three for `serde_json` and the yanked `serde` crates there, all used by tests
only. They are updated, the branch has an audit job, and the weekly audit on
`main` checks it too.

SEC-032 (Low, panic-dos, fixed, GHSA-94m2-9frh-3f4g). In 3.5.1 to 3.5.3, on
aarch64 Linux and Android, `cpufeatures` 0.3.1 took one of the two kernel
flags AES and PMULL for both. On a processor that has AES and no PMULL, the
first AES-GCM context of HPKE would have executed an instruction that is not
there, and the process would have been killed. No such processor is known.
`Cargo.lock` now has `cpufeatures` 0.3.2, which asks for both, and
`scripts/check_features.sh` fails if the lock file goes back to an older
version.

The same finding had two corrections to the documentation. One seed gives the
three hybrid classes more in common than SEC-017 (item 21) says: `d` and `z`
are the same in all three, and their curve keys come from the same bytes.
`docs/api.md` says so now. `docs/migration.md` said that a random ML-KEM key
pair has no seed, which has not been so since 3.4.

2.1.1 also has the fixes of SEC-023, SEC-029 and SEC-030, as far as they
concern 2.x. 2.1.0 left the whole Kyber768 secret key, most of a Kyber768
shared secret and up to two copies of an ML-KEM shared secret on the stack.

Checked for SEC-027. A build of this code for s390x with rustc 1.100.1, under
qemu 10.2.1, with every executed block of the extension recorded.
Decapsulation of ML-KEM and Kyber at all three levels and of the three TLS
groups takes the same path for four different secrets. HPKE `seal` and `open`
take the same path for four encapsulations and messages, over ML-KEM-768 with
each AEAD and over the three hybrids with AES-128-GCM and ChaCha20Poly1305. In
a build for the z10, everything over P-256 and P-384 takes different paths (24
and 37 blocks differ in the TLS groups), always after a jump in `lincomb_int`,
and nothing else does. 792 cases of keys, ciphertexts, secrets and HPKE
messages were exchanged with the x86_64 wheel of 3.5.3 in both directions. The
check script fails on both s390x wheels of 3.5.3.

Checked for SEC-032. An aarch64 build under qemu, with a kernel flag word
without PMULL: 3.5.3 still executes PMULL in an HPKE `seal` and `open`, this
build does not and gives the right result. With both flags the two builds
execute the same AES and PMULL instructions. For x86 the answers of the two
versions of the crate were compared over every combination of the CPUID bits
that the crates here ask for. The new one never selects code that the old one
did not.

Not checked: a real s390x machine, so there is no timing measurement; which
memory addresses the s390x build reads; the new release job of `2.x` before
its first tag.

## 30. Standards and advisories, checked 2026-12-27 (no findings)

Read before 3.5.5, on the pages of NIST, the IETF, OSV, RustSec and NVD. No
change to the code follows from it.

| Source | Result |
|---|---|
| FIPS 203, <https://csrc.nist.gov/pubs/fips/203/final> | Final, no revision. The planning note of 2025-11-17 and its two editorial fixes are the ones of item 24. |
| SP 800-227, <https://csrc.nist.gov/pubs/sp/800/227/final> | Final since 2025-09-18, no errata listed. |
| NIST IR 8547, <https://csrc.nist.gov/pubs/ir/8547/final> | Final since 2026-10-27. It recommends ML-KEM-768 as the default, as our documentation does. Its dates were replaced on 2026-12-30, see item 32. |
| A quantum algorithm for lattice problems, published in November 2026 | The CRYSTALS team wrote on the pqc-forum list that it is "far less efficient than the best-known classical attacks against ML-KEM and ML-DSA". NIST "remains confident in the security of our post-quantum cryptography standards" (2026-12-03, <https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security>). It announced a faster timeline for giving up the classical algorithms. |
| draft-ietf-hpke-hpke-06, approved 2026-11-02 to replace RFC 9180 | It forbids a key and nonce made from an exported secret alone (section 5.3). The docstring of `export` says so now. |
| draft-irtf-cfrg-aead-limits-13 | One AES-GCM key is safe for far fewer messages than the 2^64 - 1 that the counter of an HPKE context allows. The docstring of `seal` says so now. |
| OSV, all 91 crates of `Cargo.lock` | No advisory for a locked version. |
| RUSTSEC-2026-0426 and RUSTSEC-2026-0705 (`orion`) | The compiler made branches out of a conditional subtraction in ML-KEM and out of a conditional select in X25519. The same class as SEC-027 (item 29). The same places were read in the machine code of our Linux wheels, and no branch there depends on a secret. The macOS, Windows and Android wheels were not read. |
| CVE-2026-122046 (wolfSSL) | Concerns ARMv7-M processors, for which there is no wheel. |

Not checked: the paper about the lattice algorithm itself, and three ePrint
papers of 2026 about dual attacks (2026/2117, 2026/2166 and 2026/2186).
## 31. The stack is wiped after a call from Python (SEC-010, SEC-013, SEC-015)

2026-12-27, rustc 1.100.1. Items 15, 18, 20 and 28 list what a call left on the
stack as a limit: parts of the Keccak state, the private scalars and working
points of the curves, and the key states of AES and HMAC. A reader of the
memory of the process could find them until other calls wrote over them. After
a decapsulation with the 3.5.4 wheel for x86_64, for example, 25 pieces of 8
bytes of the P-256 private key and 41 of the P-384 one were there.

The functions that Python calls now fill the stack that their work has used with
zeros afterwards, also after a panic (`src/stack.rs`). This needs no `unsafe`:
a function that is called from the same place gets the same memory, and has an
array that is large enough. The cryptographic code is unchanged, and so is
every output.

Item 15 rejected this because the size would be a guess that cannot be tested,
and item 28 because results on aarch64 were not consistent. The size is tested
now. `python/tests/test_stack_copies.py` fills the free stack with a pattern
before each call. Afterwards there have to be zeros where the call was and the
pattern everywhere below, so a call that goes further down than the wipe is
found, whatever it leaves there. CI runs this on a debug and on a release
build. The test fails with the wipe removed, with a wipe that is too short, and
with one that is long enough for all calls but those of Kyber1024.

The first version wiped 48 KiB after every call, and that was a new problem.
Python lets a program recurse until little of the stack is left. A call at the
bottom of a deeply nested JSON document then ran out of stack and the process
was killed, in a range of depths where 3.5.4 worked. So the size depends on the
call and is close to what the call uses itself: 8 KiB for the messages and
exports of HPKE, 34 KiB for Kyber1024 and 24 KiB for the rest. With these, nine
kinds of calls ended the same way as in 3.5.4 at each of 31 depths around the
limit (CPython 3.14, x86_64, a thread with 1 MiB), and the smallest thread stack
that works is the same too. A small HPKE `seal` takes 0.1 to 0.2 microseconds
longer. For the KEMs no difference was measurable.

Checked on x86_64, and under emulation with the wheels for aarch64 and s390x:
the pattern test for every private function, and a search for the seeds,
private scalars, shared secrets, raw ECDH secrets and all states of the last
hash. Nothing was found.

What stays:

- Registers are not wiped.
- Secrets that Python holds as `bytes` cannot be wiped.
- Rust code that uses this crate without the Python module gets no wipe.
- Not checked: armv7, i686, ppc64le, musl, Android, macOS and Windows. The wipe
  is in those wheels too, but whether its size is enough there was not measured.

## 32. The notices of the NSA and NIST, checked 2027-01-02 (no findings in the code)

On 2026-12-30, three days after item 30, NIST published new dates for the
classical algorithms, and five US agencies, among them the NSA, NIST and CISA,
asked for a faster move away from some of them. No change to the algorithms here
follows from it.

| Source | Result |
|---|---|
| Joint statement of 2026-12-02, <https://www.whitehouse.gov/wp-content/uploads/2026/12/Encryption-Statement.pdf> | Item 30 missed it. It says that new mathematical results "impact the security of some cryptography currently in use" and are not "an immediate and widespread threat". It names no algorithm. |
| Joint statement of 2026-12-30, <https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography> | Names DSA, old Diffie-Hellman groups, pairings, and prime-field curves other than P-384 and P-521, such as P-256 and Ed25519. PyKyber has none of the first three. It has such curves only as one half of a hybrid with ML-KEM. |
| NIST timelines, <https://csrc.nist.gov/projects/crypto-transitions/timelines> | P-256 is deprecated now and disallowed for new keys after 2027. P-384 is deprecated after 2028 and disallowed after 2032. A disallowed curve can still be one input of an approved hybrid. All three sets of ML-KEM are acceptable without an end date. These dates replace those of NIST IR 8547 (item 30). |
| NIST on the pqc-forum list, 2026-12-31, <https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/3IPQjVAp6QY> | "A disallowed algorithm may continue to be used as a component of an approved hybrid construction." It calls an SSH hybrid of ML-KEM-768 and X25519 acceptable. |
| FIPS 140-3 Implementation Guidance, D.S | Says that the three TLS groups of RFC 10024 may meet its requirements, together with the key derivation of TLS 1.3 in a validated module. PyKyber's classes return the two secrets without that derivation. X-Wing, which is `ML_KEM_768_X25519`, "cannot yet meet" its requirements, because of how it expands the seed with SHAKE. So none of the three hybrid KEMs should be called approved. |
| CERT/CC VU#234332, 2026-12-16, <https://kb.cert.org/vuls/id/234332> | Rowhammer: a program on the same machine, even without privileges, flips a bit in memory while a key is generated, and can then compute the secret key. CERT/CC says that any implementation that follows FIPS 203 strictly is likely susceptible. That includes PyKyber. It was not tested here, and there is no countermeasure. ECC memory, or generating keys on a machine that runs nobody else's code, helps. |
| ePrint 2026/2117, 2026/2166 and 2026/2186 (open in item 30) | The abstracts claim no break of ML-KEM. The proofs were not checked. |
| RUSTSEC-2026-0585 (`pqcrypto-mlkem`) | That crate skips the input checks of FIPS 203. PyKyber does not use it, and refused an unreduced public key and a damaged secret key for all three sizes. |
| `cargo audit` | No advisory for the 92 crates of `Cargo.lock`. |
| The four drafts behind the hybrids and HPKE | No new version since item 30. The next one of draft-irtf-cfrg-concrete-hybrid-kems will refuse an all-zero X25519 result, see #188. |

What a broken curve would mean was checked in the code and by computing the
secrets again outside PyKyber. In `ML_KEM_768_X25519`, `ML_KEM_768_P256` and
`ML_KEM_1024_P384` the shared secret is a SHA3-256 hash over the ML-KEM secret
and the curve's, so it stays as strong as ML-KEM alone. The same goes for HPKE
over them. The TLS groups put the two secrets side by side, as RFC 10024 says,
and the key schedule of TLS hashes them. The first bytes of the secrets of
`TLS_P256_ML_KEM_768` and `TLS_P384_ML_KEM_1024` are the curve's secret alone, and
the docstrings now say not to cut them.

`ML_KEM_768_P256` gives a `CurveDeprecationWarning`, because P-256 is named in the
statement and `ML_KEM_1024` or `ML_KEM_1024_P384` can replace it. The others give none:

- X25519 is not named in either source, but the wording of the statement covers
  its curve. `ML_KEM_768_X25519` stays without a warning because it loses nothing
  against ML-KEM alone, and there is no hybrid of its kind with a larger curve.
- The TLS groups are fixed by RFC 10024, and a TLS stack has to offer what its
  peers support.

Not checked: the advisory of the NSA itself (PP-26-4956), because its server
refused the download, and what the attack on the curves is, because the agencies
did not publish it.
