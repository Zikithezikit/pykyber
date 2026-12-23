# Security status

PyKyber has not been independently audited, and it is not FIPS 140-3 (CMVP) validated. This page says what the code is written to do about timing, what was checked and what was not. The detailed findings log is in [SECURITY.md](../SECURITY.md).

## What is written to be constant-time

Constant-time means that the instructions executed and the memory addresses read do not depend on a secret. The Rust code is written to that rule for everything derived from a secret key, a seed, the encapsulation randomness or a decrypted message:

- ML-KEM key generation, encapsulation and decapsulation (`src/mlkem/`). No branch, division or array index depends on a secret. Decapsulation compares the re-encrypted ciphertext over its whole length and picks the real secret or the rejection secret with a byte mask (`src/mlkem/ct.rs`). The mask and the message bits pass through `std::hint::black_box`, so that the compiler does not turn the selection back into a branch (the bug class of CVE-2024-37880).
- The hybrids and the TLS 1.3 groups. The X25519, P-256 and P-384 scalar multiplications come from `curve25519-dalek`, `p256` and `p384`, which are constant-time by their own documentation. The TLS groups compare the X25519 shared secret with zero over all 32 bytes and branch only on the answer, which TLS reveals anyway by aborting the handshake.
- The deprecated `Kyber*` classes, which use the same kind of compare and select.
- HPKE (from 3.5.1). The key schedule and the contexts in `src/hpke.rs` copy, join and XOR secrets at public lengths, and branch only on lengths, the suite and the sequence number. HMAC-SHA-2 comes from `hmac` and `sha2`, and the AEADs from `aes-gcm` and `chacha20poly1305`, which check the authentication tag in constant time. `aes` uses the processor's AES instructions where it has them and a constant-time fixsliced implementation where it does not. The portable GHASH and Poly1305 code of those crates is constant-time only where the processor multiplies in constant time, which their documentation says some 32-bit PowerPC processors and microcontrollers do not.

Some things are variable-time on purpose, because their inputs are public: length checks, the encapsulation-key and decapsulation-key checks of FIPS 203 sections 7.2 and 7.3, curve point validation, and the rejection sampling of the public matrix.

Nothing in the Python layer is constant-time. Turning a key into hex or Base64 and comparing two secrets with `==` are ordinary Python operations. Compare secrets with `hmac.compare_digest`.

## What was checked

These checks were made on 2026-12-04 on one machine (Intel Core i7-7700, Linux, x86_64) with a release build made by rustc 1.95.0. They are evidence for that build, not proof, and not a guarantee for other compilers or targets.

- Division instructions. The built extension module was disassembled (1027 functions). It contains 18 `div` or `idiv` instructions, all of them in the backtrace code of the Rust standard library. None is in PyKyber's code or in the curve crates.
- The rejection select. `mlkem::ct::reject_on_mismatch` has 8 conditional jumps in that build. Each one tests a slice length or a loop counter. The select itself is done with `pand`, `pandn` and `por`, with no jump on the result of the comparison.
- Decapsulation timing. `ML_KEM_512`, `ML_KEM_768` and `ML_KEM_1024` decapsulation was timed from Python for three kinds of ciphertext: valid, valid with one bit flipped, and random bytes, 100 000 calls of each. Welch's t-test compared the valid class with each of the other two, on all measurements and on the measurements below the 99th, 95th, 90th and 80th percentile. The largest |t| was 2.92, against the usual threshold of 5. In the tightest crop the run could have shown a mean difference of about 7 to 22 ns, depending on the parameter set. A control run that added a busy-wait of about 110 to 130 ns to the two invalid classes was flagged, with |t| up to 37.6.
- Decapsulation timing of the TLS groups. `TLS_X25519_ML_KEM_768`, `TLS_P256_ML_KEM_768` and `TLS_P384_ML_KEM_1024` decapsulation was timed the same way, with three kinds of server share: valid, valid with one bit of the ML-KEM part flipped, and a random ML-KEM part, 100 000 calls of each. The curve part was a valid share in all three. The largest |t| was 3.05. In the tightest crop the run could have shown a mean difference of about 24 ns for the X25519 group, 103 ns for the P-256 group and 323 ns for the P-384 group. A control run on the X25519 group that added a busy-wait of about 55 to 160 ns to the two changed classes was flagged, with |t| up to 17.1.
- The rejection select again, on 2026-12-14 with rustc 1.100.1. `reject_on_mismatch` now hands its flag to the barrier by reference, so that the copies the barrier leaves in memory are the ones that get wiped, and selects one byte at a time. In that build it has 9 conditional jumps on x86_64, each on a slice length or a loop counter, and the three stack bytes that held the comparison, the flag and the mask are zeroed before it returns; the same was read on aarch64. The ML-KEM timing run was repeated: the largest |t| was 1.44, and in the tightest crop it could have shown about 7 to 22 ns. A control with 120 ns added was flagged, with |t| up to 90.3.
- Division instructions again, in the same build. One `div` is now in PyKyber's code: HKDF (`Kdf::expand`, from 3.5.1) rounds the output length up to the hash size, and both numbers are public. The other 13 are in the backtrace code of the standard library.

Earlier checks of X-Wing, the P-256 and P-384 hybrids and the legacy Kyber code (assembly on x86_64 and aarch64, timing, malformed inputs) are recorded in [SECURITY.md](../SECURITY.md), items 7 to 21. They were not repeated for this page.

## What is not checked

- CI does not check timing or assembly. The wheels on PyPI are built in CI with the current stable Rust for many targets, and the checks above cover one compiler on one target. The same source can compile differently elsewhere.
- The timing of key generation and encapsulation was not measured for this page, for ML-KEM or for the TLS groups. For the TLS groups only the jumps of the X25519 zero check were read in the assembly, and only on x86_64.
- The timing test runs through the Python interpreter on a desktop machine, so it cannot see differences of a few nanoseconds. The scripts are in `scripts/security/`, with a note on how to run them.
- The key file methods (`from_pkcs8` and the others, on the ML-KEM classes from 3.4 and on `ML_KEM_768_X25519` from 3.5) are Python and were not timed. They branch only on the structure of the file, which is public, and compare secret bytes with `hmac.compare_digest`.
- HPKE (3.5.1) was not timed and its assembly was not read. What the item above says about the RustCrypto crates comes from their documentation and source, not from a measurement.
- No power, electromagnetic, cache or fault analysis has been done, and nothing is formally verified.
- Known limits:
  - The Keccak permutation leaves copies of its state on the stack (SECURITY.md item 15).
  - The curve, AEAD and HMAC crates do not wipe everything they put on the stack. After a call it can hold a private scalar or a raw curve secret (items 18 and 20). After an HPKE call it can hold AES round keys or HMAC states, and the keys of the context can be computed from those. They stay until other calls overwrite them.
  - Secrets are returned to Python as `bytes`, which cannot be wiped (items 12, 18 and 20).

If you find a problem, report it as described in [SECURITY.md](../SECURITY.md).
