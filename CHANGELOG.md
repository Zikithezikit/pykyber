# Changelog

## Unreleased

## v3.6.0

Released 2027-01-02. `ML_KEM_768_P256` is deprecated, because the NSA, NIST and CISA asked for a faster move away from curves like P-256. It keeps working and gives one warning that explains why. ML-KEM is not affected. The old Kyber classes no longer take a lock that could hang a forked child process. The output of every class is unchanged, and there is no new dependency. See "Upgrading to 3.6" in the wiki, <https://github.com/Zikithezikit/pykyber/wiki/Upgrading>.

- Deprecated: `ML_KEM_768_P256`, because of its P-256 half. The first new key, or the first time something is encrypted to one (also through `pykyber.hpke`), gives one `CurveDeprecationWarning` per process, which says why, links the statement of the NSA, NIST and CISA, and names the replacement: `ML_KEM_1024`, or `ML_KEM_1024_P384` for a hybrid. Decrypting and loading existing keys give no warning. The class stays, and its keys and output are unchanged. Python hides the warning in libraries by default. A hidden warning still counts as the one for the process, so later uses say nothing. To find them all, run Python with `-W error:ML_KEM_768_P256`: every use raises then. If threads use the class at the same moment, only one of them may raise. If your tests turn warnings into errors, `ignore:ML_KEM_768_P256` turns this one off, for `python -W` and for pytest. Like any warning, it can run your log handlers (with `logging.captureWarnings`) or your `warnings.showwarning`. If they need a lock that you hold while you make the first key, make that key before you take the lock, or ignore the warning.
- Docs: the README and the docstrings say what the notices of December 2026 mean for the hybrids. The NSA, NIST and CISA asked for a faster move away from curves like P-256, and NIST disallows new P-256 keys after 2027, except as one part of an approved hybrid. `ML_KEM_768_X25519`, `ML_KEM_768_P256` and `ML_KEM_1024_P384` are not approved hybrids. In the hybrids here, a broken curve leaves the full strength of ML-KEM. `ML_KEM_768_P256` is for systems where the other side needs P-256.
- Docs: the docstrings of `TLS_P256_ML_KEM_768` and `TLS_P384_ML_KEM_1024` warn against cutting the shared secret to 32 bytes. Its first bytes are the secret of the curve alone.
- Fixed: `Kyber512`, `Kyber768` and `Kyber1024` no longer take a lock on every use. A child process that was forked while another thread held it could hang at its first use of these classes.
- Changed: a child process that was forked while the program had more than one thread gives no deprecation warning, also not as an error. To give a warning Python takes locks, such as that of `sys.stderr`. If another thread held one at the fork, the child would hang, and from Python 3.14 any use of `warnings.catch_warnings()` in another thread is enough for that. To see the warning, use the class once before the fork.
- Fixed: the warning of the Kyber classes no longer raises an error when `sys.stderr` is closed or cannot be written to.

## v3.5.5

Released 2026-12-27. A fix release: a call from Python wipes the part of the stack that it has used, an HPKE context no longer hangs when a signal handler uses it, the warning of the old Kyber classes keeps raising when it is an error, and all wheels come from the same pinned compiler, with new ones for free-threaded Python 3.15. The output of every class is unchanged. See "Upgrading to 3.5.5" in the wiki, <https://github.com/Zikithezikit/pykyber/wiki/Upgrading>.

- Docs: the README is short now, and the docs moved to the wiki, <https://github.com/Zikithezikit/pykyber/wiki>, where they are up to date and have pictures. The files in `docs/` only lead there. New in the repository are a chart of the key exchanges per second (`performance-tests/speed.svg`) and a logo for dark mode.
- Added: wheels for free-threaded Python 3.15, for every platform that has one for 3.14. Until now pip built PyKyber from source there, which needs Rust.
- Changed: `KyberDeprecationWarning` names the migration page in the wiki.
- Docs: the docstrings of `pykyber.hpke` say two more things. A key and a nonce must not be made from an export alone, because a replayed `enc` gives the same export again; the approved successor of RFC 9180 (draft-ietf-hpke-hpke-06) forbids it. And the 2^64 - 1 messages that a context can seal are the limit of its counter, not what one AES-GCM key can safely protect.
- Fixed: an HPKE context no longer hangs when a signal handler uses it while the main thread is inside one of its methods. The handler waited for a lock that its own thread was holding.
- Fixed: when a warning filter turns `KyberDeprecationWarning` into an exception, such as `python -W error` or `filterwarnings = error` of pytest, the uses of `Kyber512`, `Kyber768` and `Kyber1024` keep raising it. Only the first use in a process did, and the ones after it went through without a word. As before, a use that was only warned about or ignored is the last one that says anything in that process, so a test with `pytest.warns` still hides the uses after it.
- Security, packaging: every wheel is built with the same fixed versions of Rust and maturin, and the Linux wheels in images that are named by their digest. The images used to bring their own compiler, which can decide whether constant-time code stays constant-time. In 3.5.4 it was Rust 1.101.0, released on the same day, for the ppc64le wheels and the musllinux wheels for aarch64, armv7 and i686, and 1.100.1 for all others. Their code was compared with that of 3.5.3, and no new jump that depends on a secret was found.
- Security: a call wipes the part of the stack that it has used. Until now parts of private keys, shared secrets and HPKE keys could stay there until other calls wrote over them, which was a documented limit: only somebody who can read the memory of the process could use it. `SECURITY.md` item 31 has the details and what is still not wiped. No output changes.

## v3.5.4

Released 2026-12-24. A fix release with the last findings of the review of 3.5.2: the s390x wheels no longer have a branch that depends on a secret in the P-256 and P-384 key operations, and HPKE checks the processor correctly before it uses the ARM64 AES-GCM instructions. The output of every class is unchanged. See "Upgrading to 3.5.4" in `docs/migration.md`.

- Security: the three findings of the December review that 3.5.3 left open are fixed. All are Low. Two are fixed here and one, in the release job of the 2.x line, in 2.1.1. `SECURITY.md` item 29 has them, with what was checked.
- Security, s390x wheels only: a branch in the P-256 and P-384 key operations no longer depends on the secret. rustc compiled these wheels for the z10, which has no conditional load instruction, so a constant-time selection in the inversion became a jump. An attacker on the same IBM Z machine could have learned some bits about each operation; recovering a key from them was not tried. Affected are `ML_KEM_768_P256`, `ML_KEM_1024_P384`, `TLS_P256_ML_KEM_768`, `TLS_P384_ML_KEM_1024` and HPKE over the first two, from 3.1.0 on. The s390x wheels now need a z196 or newer, and so do the supported Linux distributions that can install them. No output changes, and no other platform is known to be affected.
- Security: HPKE with AES-GCM no longer uses the carry-less multiplication of an ARM64 processor that has AES instructions but not that one. `cpufeatures` 0.3.1, which asks the processor what it can do, took one of the two for both, so in 3.5.1 to 3.5.3 the process would have been killed there on Linux and Android. No such processor is known. `Cargo.lock` now has `cpufeatures` 0.3.2, which asks for both. No crate is added. No output changes.

## v3.5.3

Released 2026-12-24. A fix release after a review of 3.5.2: PyKyber's own code no longer leaves complete copies of secrets on the stack (`docs/security.md` says what can still be found there), `SenderContext.seal` refuses one more kind of forked copy, and the Android wheels are built with an NDK that is checked against a pinned hash. The output of every class is unchanged. See "Upgrading to 3.5.3" in `docs/migration.md`.

- Security: a review of 3.5.2 found nothing above Low. `SECURITY.md` item 28 has the findings that are fixed here, the checks and what stays as it is, and it corrects what item 27 and the notes for 3.5.2 say about Poly1305.
- Security: `SenderContext.seal` also raises an error in a process made by `os.fork()` that got the process id of the process that set up the context. The system reuses an id once its process has exited, and 3.5.2 compared only the id, so such a process could seal with a key and nonce that were already used. Nothing changes for a context that is used in the process that made it.
- Security: ML-KEM and the hybrids left copies of secrets on the stack of the process: the seed of an ML-KEM key pair, the secret key of a hybrid and the shared secrets of both. The Rust code passed them around by value, which left copies that were never wiped. They are on the heap now, and wiped there. Only someone who could read the memory of the process could reach the copies. The curve crates still leave copies of their own, and with less of PyKyber's stack over them some can now be found after a call where 3.5.2 had overwritten them (`SECURITY.md` items 18, 20 and 28). No output changes.
- Security: the deprecated `Kyber768` had the same problem. It left its whole secret key on the stack, and 31 of the 32 bytes of a shared secret. `Kyber512` and `Kyber1024` did not have it. The 2.x line has these copies and those of the ML-KEM shared secrets too, and this release does not change it. No output changes.
- Security: `seal` and `open` of an HPKE context no longer leave copies of the AEAD key on the stack from PyKyber's own code. This does not hide the key from somebody who can read the memory of the process: the AEAD and HMAC crates leave values there from which it can be computed. `docs/security.md` names that as a known limit now. No output changes.
- Security: the Android wheels of a release are built with an NDK that is downloaded from Google and checked against a pinned SHA-256. Until now it came out of the GitHub Actions cache, whose content nobody checks. The `wheel` tool that rewrites these wheels before the upload is pinned by hash too. No published wheel is known to be affected.
- Changed: the release workflow attests only the wheels of a release tag. Wheels built by runs started by hand on a branch could get an attestation too, so check a downloaded wheel with `gh attestation verify <wheel> --repo Zikithezikit/pykyber --source-ref refs/tags/v<version>` (`docs/enterprise.md`). The attestations on PyPI were made for tags only.

## v3.5.2

Released 2026-12-14. A fix release after a review of 3.5.1: two ways of misusing `pykyber.hpke` now raise an error, and more secret bytes are wiped. The output of every class is unchanged. See "Upgrading to 3.5.2" in `docs/migration.md`.

- Security: a review of 3.5.1 found nothing above Low. `SECURITY.md` item 27 has the findings, the checks and what was left as it is. Besides the entries below: the rejection select of ML-KEM decapsulation now wipes the two stack bytes that held its flag (the output is unchanged), CI fails if a table feature of the curve crates is turned on, and the wheels are built with `--locked`.
- Security: the Poly1305 state of a ChaCha20Poly1305 message, which holds the one-time authentication key, is wiped when the message is done. `chacha20poly1305` 0.11.0 does not turn on the `zeroize` feature of `poly1305`, so `Cargo.toml` now names `poly1305` 0.9.1, pinned exactly, to turn it on. The crate was in the wheel already and no crate is added. No output changes.
- Security: `SenderContext.seal` raises a `KyberError` in a process other than the one that set the context up. After `os.fork()` both processes held the same key and sequence number, and sealing in both encrypted two messages under one nonce, which breaks AES-GCM and ChaCha20Poly1305. Nothing changes for a context that is used in the process that made it. `open` and `export` are unchanged.
- Fixed: `pykyber.hpke.Suite` took a `KDF` and an `AEAD` in each other's place and read each as the other kind with the same number, so `Suite(kem, AEAD.AES_256_GCM, KDF.HKDF_SHA256)` was a suite with HKDF-SHA384 and AES-128-GCM. It raises `InvalidInputError` now. Suites written in the right order, or with plain integers, are unchanged.
- Fixed: `from_pkcs8` and `from_spki` raised a `UnicodeEncodeError` for text with a lone surrogate (`"\ud800"`). They raise `InvalidInputError` now, like every other refusal.

## v3.5.1

Released 2026-12-08. The new module `pykyber.hpke` encrypts messages to an ML-KEM or hybrid public key with HPKE (RFC 9180). The output of every class is unchanged, and no existing API changes. See "Upgrading to 3.5.1" in `docs/migration.md`.

- Added (#150): HPKE (RFC 9180) in `pykyber.hpke`, for encrypting messages to an ML-KEM or hybrid public key: `Suite(kem, kdf, aead)` with single-shot `seal` and `open`, sender and recipient contexts for several messages, and `export`. The six KEM classes go under the HPKE identifiers of draft-ietf-hpke-pq-05, with HKDF-SHA256, HKDF-SHA384 or HKDF-SHA512 and AES-128-GCM, AES-256-GCM, ChaCha20Poly1305 or export-only. Base mode only. Tested with the vectors of RFC 9180 and of the draft, and against the HPKE of the `cryptography` package. New exceptions `OpenError` and `MessageLimitReachedError`.
- Dependency (issue #150): `hmac` 0.13.0, `sha2` 0.11.0, `aes-gcm` 0.11.1 and `chacha20poly1305` 0.11.0, pinned to those exact versions, are now compiled into the wheel for HPKE. HKDF is written in this repository over their HMAC; the AEADs are theirs. Only `src/symmetric.rs` uses them. They pull in 10 more crates, among them `aes`, which `Cargo.lock` holds at 0.9.2 because later releases need Rust 1.89 (the minimum stays 1.87).

## v3.5.0

Released 2026-12-08. `ML_KEM_768_X25519` reads and writes X-Wing keys in the key files of its draft, as the ML-KEM classes do for RFC 9935 since 3.4. The output of every class is unchanged. See "Upgrading to 3.5" in `docs/migration.md`.

- Added (#145): `ML_KEM_768_X25519` reads and writes X-Wing keys in the key files of draft-connolly-cfrg-xwing-kem-11 section 5.8: `to_pkcs8` and `from_pkcs8` for the private key, a PKCS#8 file that holds the 32-byte secret key, and `to_spki` and `from_spki` for the public key, as DER or PEM, under the OID 1.3.6.1.4.1.62253.25722. Tested with the example keys of the draft's Appendix D. Like the class, the format follows the draft and changes if the final RFC changes it. The other two hybrids and the TLS groups still have no key format. No new dependency.

## v3.4.0

Released 2026-12-07. The three ML-KEM classes read and write keys in the PKCS#8 and SubjectPublicKeyInfo formats of RFC 9935, the ones OpenSSL 3.5 and the `cryptography` package use, and a randomly generated ML-KEM key pair now keeps its seed in `keypair.seed`. The output of every class is unchanged. See "Upgrading to 3.4" in `docs/migration.md`.

- Added (#139): `ML_KEM_512`, `ML_KEM_768` and `ML_KEM_1024` read and write keys in the formats of RFC 9935, which OpenSSL 3.5 and the `cryptography` package use. `to_pkcs8` and `from_pkcs8` handle private keys in PKCS#8, and `to_spki` and `from_spki` public keys in a SubjectPublicKeyInfo, as DER or PEM. Private keys are written in the seed form when the key pair has its seed, and in the expandedKey form otherwise; all three forms are read. A key in the both form whose expanded key is not the one its seed gives is refused, and an expanded key goes through the checks of `from_keys`. Tested with the example keys of the RFC and against the `cryptography` package. The hybrids and the TLS groups have no standard key format yet. No new dependency.
- Changed (#139): a key pair from `ML_KEM_512()`, `ML_KEM_768()` or `ML_KEM_1024()` without a seed now keeps the seed it was made from in `keypair.seed`, which was `None`. The seed is drawn from the operating system as before; RFC 9935 section 7 recommends keeping it, because the expanded key cannot be turned back into it. `seed` is now `None` only for a key pair from `from_keys`. Treat it like the secret key. No output changes.
- Packaging (#141): the author address in the package metadata is the one the commits use. No code changes.
- Dependency (tests only): `serde_json` moves from 1.0.154 to 1.0.157 in `Cargo.lock` for RUSTSEC-2026-0649 and RUSTSEC-2026-0650. It reads the JSON vector files in the Rust tests and is not in the wheels.

## v3.3.1

Released 2026-12-06. The code is that of 3.3.0. What changes is how the files reach PyPI: through Trusted Publishing, with a PEP 740 attestation for every file, so PyPI shows where each one was built.

- Packaging (#103): releases are published to PyPI through Trusted Publishing instead of a stored API token, from a job in a `pypi` environment that only `v*` tags can use. Every file on PyPI now carries a PEP 740 attestation (provenance), which PyPI shows and verifies. The GitHub build-provenance attestations are made as before. The package itself is unchanged.

## v3.3.0

Released 2026-12-06. The ML-KEM, hybrid and TLS classes release the GIL, so calls in different threads run in parallel; free-threaded Python 3.14 gets its own wheels; and `pykyber.__version__` and the key pair and result types are public. The output of every class is unchanged, and no existing API changes. See "Upgrading to 3.3" in `docs/migration.md`.

- Docs (#115): the performance table in the README has all nine classes, the three TLS groups included, and every number in it comes from one run of `performance-tests/benchmark.py` on 3.2.0. The script now times the hybrid and TLS classes too.
- Changed (#111): the ML-KEM, hybrid and TLS classes release the GIL while a key generation, encapsulation or decapsulation runs, so calls in different threads run in parallel. On a four-core machine, ML-KEM-768 decapsulation went from about 14 000 calls per second on any number of threads to about 51 000 on four threads. One thread is as fast as before, and no output changes. The deprecated Kyber classes are unchanged.
- Fixed (#109): `Kyber512`, `Kyber768` and `Kyber1024` raised a bare `TypeError` for an argument that has no length (`None`, a number), and `from_keys` did for text of the right length. They now raise a `KyberError`, like every other refusal. The error is still a `TypeError` as well, so code that catches that keeps working. No output changes.
- Added (#108): `pykyber.__version__`, the version of the package as a string. It is compiled into the extension, so it is the version of the code that runs.
- Added (#112): wheels for free-threaded Python 3.14 (`cp314t`) on Linux (glibc and musl), macOS and Windows, beside the abi3 wheels. `pip install pykyber` on `python3.14t` built from the sdist before. The extension does not switch the GIL back on, and the test suite runs on 3.14t in CI. There is no wheel for 3.13t: PyO3 0.30 does not support it.
- Added (#102): `MlKemKeypair`, `MlKemEncapsulationResult`, `HybridKeypair`, `HybridEncapsulationResult`, `TlsKeypair` and `TlsEncapsulationResult` can be imported from `pykyber`, for annotations and `isinstance` checks. They were only in the private module `pykyber._types`. The classes are the same; the two types of the deprecated Kyber classes stay where they are.
- Fixed (#102): under mypy, unpacking a key pair or a result (`public_key, secret_key = keypair`) and the size constants (`PUBLIC_KEY_SIZE` and the others) were `Any`. They are `bytes` and `int` now. Nothing changes at run time.
- Dependency (#101): `rand` 0.10.4 and `rand_core` 0.10.1 replace 0.8.6 and 0.6.4. The operating system generator is now `SysRng` from `getrandom` 0.4.3; it was `OsRng` on `getrandom` 0.2.17. The wheel is built with one `rand_core` instead of two, and without `rand_chacha`, `ppv-lite86` and `zerocopy`. On Linux and Android `getrandom` 0.4 calls the C library's `getrandom()` where 0.2 made the system call itself, and on Windows it calls `ProcessPrng` where 0.2 called `BCryptGenRandom`. Keys and secrets are drawn as before, and a failing generator still raises `RandomnessError`.
- Packaging: the sdist no longer contains `.github/`, `AGENTS.md` and `CLAUDE.md`, files that are about working in the repository and not about building the package. Everything else in it is unchanged, and the wheels are not affected.
- Dependency: `zeroize`, the crate that wipes secrets from memory, moves from 1.8.2 to 1.9.2 in `Cargo.lock`, so the wheels are built with it. The requirement in `Cargo.toml` (`1.7`) is unchanged. The wipes pykyber relies on were read in the new source and checked in release assembly (x86_64, aarch64).

## v3.2.0

Released 2026-12-04. Adds the key exchange of the three TLS 1.3 hybrid groups of RFC 10024 as `TLS_X25519_ML_KEM_768`, `TLS_P256_ML_KEM_768` and `TLS_P384_ML_KEM_1024`. The output of every existing class is unchanged, and no existing API changes. See "Upgrading to 3.2" in `docs/migration.md`.

- Added (#96): `TLS_X25519_ML_KEM_768`, `TLS_P256_ML_KEM_768` and `TLS_P384_ML_KEM_1024`, the TLS 1.3 hybrid key agreements `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` of RFC 10024 (the IANA name is the class attribute `ALGORITHM`), with the shape of the other classes: an instance is the client's key share, `encapsulate` is the server's step and `decapsulate` the client's. The shared secret is the raw concatenation of the two component secrets (64, 64 and 80 bytes), meant for the TLS key schedule and nothing else. They do not work with `ML_KEM_768_X25519`, `ML_KEM_768_P256` and `ML_KEM_1024_P384`, whose output is unchanged. `encapsulate` and `decapsulate` refuse an encapsulation key that fails the FIPS 203 section 7.2 check, a P-256 or P-384 share that is not a point on the curve, and an X25519 share that gives an all-zero secret. No new dependency.
- Security (#96): the TLS code was checked in release assembly (x86_64, aarch64), with a timing measurement of decapsulation and about 267 000 malformed inputs. No finding above Info; the results and the limits are in `SECURITY.md` (item 22) and `docs/security.md`.
- Added (#93): the wheel ships a type stub for the compiled module (`_pykyber.pyi`) beside the `py.typed` marker, and the package has the `Typing :: Typed` classifier. A type checker now sees the real signatures of `Kyber512`, `Kyber768` and `Kyber1024`; they were `Any` before. Nothing changes at run time.
- Changed (#93): the PyPI description and the first sentence of the README name both ML-KEM and Kyber, and the keywords add `ml-kem`, `mlkem`, `fips-203`, `x-wing`, `hybrid-kem` and `post-quantum-cryptography`.
- Docs (#94): the README has a "Testing and validation" section that lists the test vectors that run, with their counts, and `docs/security.md` says what is written to be constant-time, what was checked and what was not.
- Docs (#95): the README compares the ML-KEM timings with liboqs-python and kyber-py, measured by `performance-tests/benchmark.py` in one process.
- Tests (#97): the ACVP vectors are now those of ACVP-Server v1.1.0.44. Its encapDecap `FIPS203-tr1` file has 66 more decapsulation cases: ciphertexts that decrypt but fail the re-encryption check, and decapsulation keys made with too much noise. The 501 cases of the three files pass, and the library is unchanged.

## v3.1.0

Released 2026-12-04. Adds two hybrid KEMs on NIST curves, `ML_KEM_768_P256` and `ML_KEM_1024_P384`. The output of every existing class is unchanged, and no existing API changes. See "Upgrading to 3.1" in `docs/migration.md`.

- Security (issue #63): the code of the two NIST-curve hybrids and the part of `p256` and `p384` it calls were reviewed and checked in release assembly (x86_64, aarch64), with timing measurements of decapsulation and of the scalar multiplication and about 189 000 malformed inputs. No finding above Low; the results and the limits are in `SECURITY.md` (items 19 to 21).
- Added (issue #63): `ML_KEM_768_P256` and `ML_KEM_1024_P384`, hybrid KEMs of ML-KEM-768 with P-256 and ML-KEM-1024 with P-384, with the same shape as `ML_KEM_768_X25519`. The secret key is a 32-byte seed; public keys are 1249 and 1665 bytes, ciphertexts 1153 and 1665 bytes. They follow `draft-irtf-cfrg-concrete-hybrid-kems-04` (the class attribute `SPEC`), an Internet-Draft that is still being revised, and they do not interoperate with the TLS groups `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`. Unlike ML-KEM and X-Wing, `decapsulate` can raise: `DecapsulationError` when the curve point in the ciphertext is not on the curve.
- Dependency (issue #63): `p256` 0.14.0 and `p384` 0.14.0, pinned to those exact versions, are now compiled into the wheel for the P-256 and P-384 hybrids. Only scalar multiplication and point validation are used (`src/nistec.rs`). They pull in 20 more crates. Building from source now needs Rust 1.87 (`rust-version`), because the releases of `crypto-bigint` and `ctutils` that fix RUSTSEC-2026-0387 and RUSTSEC-2026-0385 need it.

## v3.0.0

Released 2026-12-04. Adds the X-Wing hybrid KEM as `ML_KEM_768_X25519` and raises the Python floor to 3.11. Kyber and ML-KEM output is unchanged, and no existing API changes. See "Upgrading to 3.0" in `docs/migration.md`.

- Added (issues #59, #60): `ML_KEM_768_X25519`, the X-Wing hybrid KEM of ML-KEM-768 and X25519, with the same shape as `ML_KEM_768`. The secret key is a 32-byte seed, the public key is 1216 bytes and the ciphertext 1120 bytes. It follows `draft-connolly-cfrg-xwing-kem-11` (`ML_KEM_768_X25519.SPEC`), an Internet-Draft that is not an RFC yet, and it does not interoperate with the TLS group `X25519MLKEM768`. Nothing changes for the existing classes.
- Fixed, Android wheels (issue #54): each Android wheel is now built and tagged for one Python version (`cp311` to `cp315`, three architectures each) and linked against that version's `libpython3.X.so`. Before, three wheels tagged `cp38-abi3` claimed every Python but needed `libpython3.9.so`. CI checks what each wheel links against and imports the x86_64 wheels for 3.14 and 3.15 in an emulator. A Python newer than 3.15 gets no Android wheel until one is added.
- Security (issue #61): the X-Wing code and the part of `curve25519-dalek` it calls were checked in release assembly (x86_64, aarch64), with a timing measurement of decapsulation and about 87 000 malformed inputs. No finding above Low; the results and the limits are in `SECURITY.md` (items 17 and 18).
- Breaking (issue #52): Python 3.11 is the new floor (`requires-python = ">=3.11"`, wheels are tagged `cp311-abi3`). Python 3.8, 3.9 and 3.10 are end of life; pip keeps them on the 2.x line, which gets security fixes only for 12 months after 3.0.0 (branch `2.x`, see `SECURITY.md`). No API change comes with the new floor.
- Dependency (issue #58): `curve25519-dalek` 5.1.0, pinned to that exact version, is now compiled into the wheel for X25519. It is the first third-party cryptography at runtime; ML-KEM, Kyber and Keccak stay in this repository. Only its Montgomery ladder is used (`src/x25519.rs`), by `ML_KEM_768_X25519`.
- Dependency (issue #52): PyO3 0.30.1. Building from source needs Rust 1.85 (`rust-version`).

## v2.1.0

Released 2026-12-03. `ML_KEM_*.from_keys` now rejects keys that do not belong together, and PyO3 is upgraded to clear two advisories. Kyber and ML-KEM output is unchanged.

- Dependency (issue #50): PyO3 0.29.3, which fixes RUSTSEC-2026-0176 and RUSTSEC-2026-0177 (pykyber used neither affected API). The crate now needs Rust 1.83, declared as `rust-version`; building the sdist needs 1.85 or newer, because Cargo also reads the dev-dependencies (this was already so before the upgrade). From PyO3 itself: free-threaded Python 3.13t is no longer supported, and importing a source build on free-threaded Python no longer turns the GIL back on.
- Behavior change, `ML_KEM_*.from_keys` (issue #49): it now runs the FIPS 203 section 7.2 and 7.3 checks, requires the public key to be the copy stored inside the secret key, and does one encapsulation and decapsulation to check that the pair works. Before, only the sizes were checked and a mismatched pair silently decapsulated to a different secret. New error `KeyPairMismatchError` (a `KyberError`).
- Docs: added the PyKyber logo (`docs/assets/logo.png`, plus a mono variant) and show it at the top of the README. The README images use full URLs, so they also show on PyPI.
- Packaging: macOS wheels (Intel and Apple silicon) are now published. CI built them before but never uploaded them.
- Docs and CI (issue #51): the changelog and contributor docs record that 2.0.0 was released and describe the `dev` branch workflow. CI runs on pushes to `dev` instead of `dev-v2`, and the Linux Python 3.8 test runs on Ubuntu 24.04.

## v2.0.0

Released 2026-10-31. Adds ML-KEM (FIPS 203) beside the legacy Kyber classes, which are deprecated. Kyber output is unchanged from 1.0.5. Kyber (round 3) and ML-KEM are not interoperable, so both sides of a connection must switch; see `docs/migration.md`.

- License: PyKyber is now licensed under MIT OR Apache-2.0, at the user's option (`LICENSE-MIT`, `LICENSE-APACHE`; `license = "MIT OR Apache-2.0"` in `Cargo.toml` and `pyproject.toml`). Version 1.0.5 was released under the Unlicense, and it still is. The `LICENSE` file and the "License :: Public Domain" classifier are gone.

- CI: removed the `every commit passes` job. The `test` job still runs on every PR and push.
- Housekeeping: removed `PLAN-2.0.md` (the work packages are the sub-issues of #3; the primary-source list moved to `AGENTS.md`), `opencode.json` and the comment-only `requirements.txt`.

- Docs: the README is now only install, quick start, sizes, performance and the Kyber deprecation note; the rest moved to `docs/`, and the new `docs/enterprise.md` covers licensing, dependencies, supply chain, security status and support for companies. Earlier: the README is shorter and rewritten in plain prose. The benchmark (`performance-tests/benchmark.py`) now times `ML_KEM_*` as well as the Kyber classes on a release build, writes `results.json`, and draws two charts (`latency.png`, `ml_kem_vs_kyber.png`) that replace the four old ones. The old README figures were for the Kyber classes only. `make benchmark` builds the release extension first, and the chart dependency is in `performance-tests/requirements.txt`.

- Security pass over the legacy Kyber code (issue #18): the random bytes for `Kyber*` key generation and encapsulation now come from the operating system generator (`OsRng`) instead of `thread_rng()`, and a failure of that generator is raised as `RandomnessError` (a `KyberError`) instead of panicking or being retried with a weaker source. Seeded paths and all Kyber output are unchanged.
- Security pass over the legacy Kyber code (issue #18), continued: optimization barriers in `poly_frommsg`, `verify` and `cmov`; decapsulation and the PRF noise buffers are wiped on every exit; secrets returned to Python are wiped on the Rust side; the Rust keypair and encapsulation functions check buffer lengths; `rand` is 0.8.6 in `Cargo.lock`. The findings, the CVE and paper table and the two decisions not to fix (Compress_11, Keccak stack spills) are in `SECURITY.md`. Kyber output is unchanged.
- Behavior change, `Kyber512/768/1024.from_keys` (issue #18): it now raises `KyberError` when the public key is not the copy stored inside the secret key (a round-3 Kyber secret key is `sk_pke || pk || H(pk) || z`). Before, any public key and secret key of the right sizes were accepted, so `Kyber768.from_keys(a.public_key, b.secret_key)` built a keypair whose `decapsulate` silently returned a different secret than `encapsulate` had produced. A key pair that matches is accepted as before, and a wrong-size key keeps its existing size error. `ML_KEM_*.from_keys` is not changed.

- 2.0 development: repo setup (issue #4), including CI on pushes to `dev-v2`, new `CONTRIBUTING.md`, root `SECURITY.md` (vulnerability-reporting policy + migrated security findings log), PR and issue templates, `CODEOWNERS` routing `src/` and `SECURITY.md` to the maintainer for review, and PR-description rules for agents in AGENTS.md (plain prose, ASCII-checked post text, REST fallback).
- Legacy freeze (issue #6): golden vectors capture the byte output of pykyber v1.0.5 (append-only `tests/vectors/legacy-kyber-v1.0.5.json`, with the generator); Rust and Python tests fail on any change to seeded keygen, seeded encapsulation, or decapsulation output.
- CI (issue #7): a `test` job on Linux, macOS and Windows (oldest and newest Python) runs `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --locked`, `maturin develop` and `pytest`. (A per-commit `every commit passes` job was added here and later removed; `scripts/check.sh` can still be run per commit with `git rebase --exec`.) `requirements-dev.txt` declares maturin and pytest; wheel release now waits for `test`.
- ML-KEM (issue #13): new classes `ML_KEM_512`, `ML_KEM_768` and `ML_KEM_1024` (FIPS 203) with the same shape as `Kyber*` (an instance is a keypair; static `encapsulate`, `decapsulate`, `from_keys`; hex/b64/dict; tuple unpacking). A 64-byte seed `d || z` gives deterministic keys and is exposed as `.seed` only for such keypairs. ML-KEM methods refuse `Kyber*` objects by type (`AlgorithmMismatchError`); raw bytes cannot be told apart. New `KyberError` subclasses: `InvalidInputError`, `InvalidEncapsulationKeyError`, `InvalidDecapsulationKeyError`, `RandomnessError`, `DecapsulationError`, `AlgorithmMismatchError`. The Kyber classes are unchanged.
- Kyber deprecation (issue #14): the first use of any `Kyber512/768/1024` entry point (constructor, `from_keys`, static `encapsulate` or `decapsulate`) emits one `KyberDeprecationWarning` (a `DeprecationWarning` subclass, exported from `pykyber`) per process. Importing does not warn, `ML_KEM_*` never warns, and Kyber output is unchanged. Python shows `DeprecationWarning` by default only when it is attributed to `__main__`; run with `-W default::DeprecationWarning` or call `warnings.simplefilter` to see it elsewhere.
- Docs (issue #15): the README quick start, `docs/api.md` and `docs/index.md` use `ML_KEM_768` (NIST's default parameter set, FIPS 203 section 8), the Kyber classes are documented as deprecated, and the new `docs/migration.md` explains the move from Kyber to ML-KEM. The version is 2.0.0 in `Cargo.toml` and `pyproject.toml`.

## v1.0.5

- CI: add Android wheel builds (aarch64-linux-android, armv7-linux-androideabi, x86_64-linux-android × Python 3.8–3.14) — proper Termux support via PEP 738 android platform tags
- CI: remove redundant termux job (built manylinux aarch64/armv7, already covered by linux job; not Termux-compatible)

## v1.0.3

- CI: add PyPy 3.11 setup step to restore PyPy wheel builds

## v1.0.2

- chore: bump version to v1.0.2

## v1.0.1

Fix PyPI classifier for Unlicense (use `License :: Public Domain`).

## v1.0.0

First stable release. Public domain (Unlicense).

### Features
- Kyber-512, Kyber-768, Kyber-1024 post-quantum KEM
- Object-oriented Python API (`Kyber512`, `Kyber768`, `Kyber1024` classes)
- Static methods for encapsulate/decapsulate without a keypair instance
- Deterministic key generation from 64-byte seed
- Serialization: hex, base64, dict for both `Keypair` and `EncapsulationResult`
- Tuple unpacking for `Keypair` → `(pk, sk)` and `EncapsulationResult` → `(ct, ss)`
- Input validation with clear `KyberError` messages

### Security
- Constant-time arithmetic to mitigate timing side-channels
- Corrected Kyber-512 noise distribution (ETA1=3)
- NIST FIPS-203 compliant Kyber-1024 compression parameters (du=11, dv=5)
- Secret material zeroed on drop via `zeroize` crate
- Safe Keccak squeeze (no buffer overruns)
- Hardened NTT butterfly bounds

### Performance
| Variant | Keypair | Encapsulate | Decapsulate |
|---------|---------|-------------|-------------|
| Kyber-512 | 0.44 ms | 0.58 ms | 0.71 ms |
| Kyber-768 | 0.76 ms | 0.90 ms | 1.08 ms |
| Kyber-1024 | 1.08 ms | 1.35 ms | 1.55 ms |

## v0.2.0

- Merge security hardening and deterministic key feature branch
- Memory zeroing and cryptographic primitive hardening
- Deterministic key generation and serialization utilities

## v0.1.7

- Version bump (pre-security-hardening)

## v0.1.6

- New decapsulate feature
- Stress tests and performance graphs

## v0.1.5

- Error handling section in README

## v0.1.4

- Better Python file structure
- More verbose error messages
- Additional panic tests and error handling

## v0.1.3

- LSP syntax support (`.pyi` stubs)

## v0.1.2

- Python 3.8+ support via `abi3`
- Termux (aarch64, armv7) wheel builds

## v0.1.1

- Python 3.8+ support with `abi3`

## v0.1.0

- Initial release to PyPI
- Basic Kyber-768 support
