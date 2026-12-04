# Security status

PyKyber has not been independently audited, and it is not FIPS 140-3 (CMVP) validated. This page says what the code is written to do about timing, what was checked and what was not. The detailed findings log is in [SECURITY.md](../SECURITY.md).

## What is written to be constant-time

Constant-time means that the instructions executed and the memory addresses read do not depend on a secret. The Rust code is written to that rule for everything derived from a secret key, a seed, the encapsulation randomness or a decrypted message:

- ML-KEM key generation, encapsulation and decapsulation (`src/mlkem/`). No branch, division or array index depends on a secret. Decapsulation compares the re-encrypted ciphertext over its whole length and picks the real secret or the rejection secret with a byte mask (`src/mlkem/ct.rs`). The mask and the message bits pass through `std::hint::black_box`, so that the compiler does not turn the selection back into a branch (the bug class of CVE-2024-37880).
- The hybrids. The X25519, P-256 and P-384 scalar multiplications come from `curve25519-dalek`, `p256` and `p384`, which are constant-time by their own documentation.
- The deprecated `Kyber*` classes, which use the same kind of compare and select.

Some things are variable-time on purpose, because their inputs are public: length checks, the encapsulation-key and decapsulation-key checks of FIPS 203 sections 7.2 and 7.3, curve point validation, and the rejection sampling of the public matrix.

Nothing in the Python layer is constant-time. Turning a key into hex or Base64 and comparing two secrets with `==` are ordinary Python operations. Compare secrets with `hmac.compare_digest`.

## What was checked

These checks were made on 2026-12-04 on one machine (Intel Core i7-7700, Linux, x86_64) with a release build made by rustc 1.95.0. They are evidence for that build, not proof, and not a guarantee for other compilers or targets.

- Division instructions. The built extension module was disassembled (1027 functions). It contains 18 `div` or `idiv` instructions, all of them in the backtrace code of the Rust standard library. None is in PyKyber's code or in the curve crates.
- The rejection select. `mlkem::ct::reject_on_mismatch` has 8 conditional jumps in that build. Each one tests a slice length or a loop counter. The select itself is done with `pand`, `pandn` and `por`, with no jump on the result of the comparison.
- Decapsulation timing. `ML_KEM_512`, `ML_KEM_768` and `ML_KEM_1024` decapsulation was timed from Python for three kinds of ciphertext: valid, valid with one bit flipped, and random bytes, 100 000 calls of each. Welch's t-test compared the valid class with each of the other two, on all measurements and on the measurements below the 99th, 95th, 90th and 80th percentile. The largest |t| was 2.92, against the usual threshold of 5. In the tightest crop the run could have shown a mean difference of about 7 to 22 ns, depending on the parameter set. A control run that added a busy-wait of about 110 to 130 ns to the two invalid classes was flagged, with |t| up to 37.6.

Earlier checks of X-Wing, the P-256 and P-384 hybrids and the legacy Kyber code (assembly on x86_64 and aarch64, timing, malformed inputs) are recorded in [SECURITY.md](../SECURITY.md), items 7 to 21. They were not repeated for this page.

## What is not checked

- CI does not check timing or assembly. The wheels on PyPI are built in CI with the current stable Rust for many targets, and the checks above cover one compiler on one target. The same source can compile differently elsewhere.
- The timing of ML-KEM key generation and encapsulation was not measured for this page.
- The timing test runs through the Python interpreter on a desktop machine, so it cannot see differences of a few nanoseconds. The script is not in the repository.
- No power, electromagnetic, cache or fault analysis has been done, and nothing is formally verified.
- Two limits are known and open: the Keccak permutation leaves copies of its state on the stack (SECURITY.md item 15), and secrets are returned to Python as `bytes`, which cannot be wiped (items 12, 18 and 20).

If you find a problem, report it as described in [SECURITY.md](../SECURITY.md).
