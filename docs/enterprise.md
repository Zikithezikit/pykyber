# Using PyKyber in a company

What a security, legal or platform team usually asks before approving a dependency, with the facts as they stand. If a statement here is not true of the release you run, the release is wrong, so tell us.

## License

MIT OR Apache-2.0, at your option ([LICENSE-MIT](../LICENSE-MIT), [LICENSE-APACHE](../LICENSE-APACHE)). Both are permissive and allow commercial and closed-source use. Apache-2.0 includes an explicit patent grant for contributions. Version 1.0.5 was released under the Unlicense, and it still is.

## What it depends on

- Python: no runtime dependencies. The wheel is a single compiled extension plus a small pure-Python wrapper.
- Rust, compiled into the wheel: `pyo3`, `zeroize`, `rand`, `rand_core`, `curve25519-dalek`, `p256`, `p384`, `hmac`, `sha2`, `aes-gcm` and `chacha20poly1305`, with what they pull in. `cargo tree -e normal` lists all of it. Keccak/SHAKE, the NTT, ML-KEM and Kyber are implemented in this repository. The exceptions are the curve arithmetic of the hybrids and the symmetric primitives under HPKE. X25519 comes from `curve25519-dalek` (5.1.0), used only through its Montgomery ladder (`src/x25519.rs`). P-256 and P-384 come from the RustCrypto `p256` and `p384` crates (0.14.0), used only for scalar multiplication and point validation (`src/nistec.rs`); they bring 20 more crates, the largest being `elliptic-curve`, `primeorder` and `crypto-bigint`. HPKE (from 3.5.1) uses HMAC with SHA-256, SHA-384 or SHA-512 from the RustCrypto `hmac` (0.13.0) and `sha2` (0.11.0) crates, with HKDF written in this repository over it, and AES-GCM and ChaCha20Poly1305 from the RustCrypto `aes-gcm` (0.11.1) and `chacha20poly1305` (0.11.0) crates, all only through `src/symmetric.rs`; they bring 10 more crates, among them `aes` (0.9.2). The seven crates are pinned to exact versions, and `Cargo.lock` fixes the rest. From 3.5.2 `poly1305` (0.9.1), one of those 10, is pinned as well, only to turn on the feature that wipes its state.
- Dev-only crates (test vectors, a reference ML-KEM for differential tests) are never linked into the wheel.
- `Cargo.lock` is committed and CI runs the Rust tests with `--locked`, so a given commit resolves to the same dependency versions.

## Platforms

Python 3.11 or newer (one abi3 wheel per platform; on Android one wheel per Python version, 3.11 to 3.15). Free-threaded Python cannot load abi3 wheels, so 3.14t has a wheel of its own on Linux, macOS and Windows, and the test suite runs on it in CI. There is none for 3.13t, which PyO3 no longer supports. CI builds wheels for Linux (glibc and musl; x86_64, x86, aarch64, armv7, s390x, ppc64le), macOS (Intel and Apple silicon), Windows (x64, x86, arm64) and Android, plus an sdist. Tests run on Linux, macOS and Windows. On Android an extension module has to be linked against the `libpython` of one Python version, so from 3.0 each Android wheel is tagged for that version and CI checks the link; the x86_64 wheels for 3.14 and 3.15 are also imported in an emulator. The Android wheels of 2.0.0 and 2.1.0 claim every Python from 3.8 but need `libpython3.9.so` ([#54](https://github.com/Zikithezikit/pykyber/issues/54)); from 2.1.1 they are tagged in the same way.

## Supply chain

- Release wheels are built in GitHub Actions and carry a build-provenance attestation (`actions/attest-build-provenance`). From 3.3 the workflow names every action it uses by commit, not by a tag that can move. The actions themselves fetch the newest `maturin` 1.x and, for the Linux builds and the upload to PyPI, container images that are named by tag. Verify a downloaded file with `gh attestation verify <wheel> --repo Zikithezikit/pykyber --source-ref refs/tags/v<version>`. Always give `--source-ref`: a wheel built by a run started by hand can also carry an attestation of this repository, and without the option the command does not check which branch or tag the wheel was built from.
- From 3.3.1, releases reach PyPI through Trusted Publishing, from a job that only `v*` tags can run, and every file on PyPI has a PEP 740 attestation that names this repository and workflow. PyPI shows it on the file's page and serves it from its integrity API.
- Pin the version and, if you can, the hash: `pip install --require-hashes -r requirements.txt` with `pykyber==<version> --hash=sha256:...`.
- Building from the sdist needs a stable Rust toolchain (1.87 or newer) and `maturin`.

## Security status, stated plainly

- Tested against the official NIST ACVP vectors, the C2SP CCTV vectors and the Wycheproof vectors, and against an independent implementation in a development-only differential test. CI runs these on every commit.
- Not independently audited. Not FIPS 140-3 (CMVP) validated, so it cannot by itself satisfy a requirement for a validated module.
- No constant-time claim. Secret-dependent branches and divisions were reviewed and removed, but that is evidence, not proof. [SECURITY.md](../SECURITY.md) lists what was checked, what was fixed and what is still open (for example stack copies left by the Keccak permutation). [security.md](security.md) says what is written to be constant-time and what was and was not checked.
- Secrets are returned to Python as immutable `bytes`, which cannot be wiped from memory.
- Key and ciphertext inputs are length- and format-checked (including the FIPS 203 section 7.2 and 7.3 checks) before any secret-dependent work, and errors are typed (`KyberError` and subclasses). Keys come from the operating system random generator, and a failure is raised, never retried with a weaker source.

If a standard or contract requires an audited or validated module, treat PyKyber as an input to your own assessment, not a replacement for one.

## Reporting and response

Report vulnerabilities privately as described in [SECURITY.md](../SECURITY.md). PyKyber is independently maintained and unfunded, so there is no support contract or response-time guarantee: reports are acknowledged on a best-effort basis, aiming for a few days, and disclosure is coordinated. Fixes are logged in [CHANGELOG.md](../CHANGELOG.md) and in the findings log.

## Versioning and deprecation

- Version numbers follow semantic versioning, and breaking changes are listed in the changelog.
- The legacy `Kyber*` classes are frozen: their output is checked byte for byte against 1.0.5 in CI, and they warn on first use. They are not interoperable with ML-KEM; see the [migration guide](migration.md).
- From 3.0, `ML_KEM_768_X25519` provides a hybrid: X-Wing, ML-KEM-768 combined with X25519. It follows the Internet-Draft `draft-connolly-cfrg-xwing-kem-11`, so stored keys and ciphertexts are tied to that draft, and it is not the TLS group `X25519MLKEM768`.
- From 3.1, `ML_KEM_768_P256` and `ML_KEM_1024_P384` are hybrids with ECDH on P-256 and P-384, for systems where the classical part has to be a NIST curve. They follow `draft-irtf-cfrg-concrete-hybrid-kems-04`, which is still being revised, and they are not the TLS groups `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`.
- From 3.2, `TLS_X25519_ML_KEM_768`, `TLS_P256_ML_KEM_768` and `TLS_P384_ML_KEM_1024` are the TLS 1.3 groups `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` of RFC 10024, for building or testing a TLS stack. Their shared secret is the raw input of the TLS key schedule, not a key for other uses.
- 2.x gets security fixes only, until 2027-12-04, from the `2.x` branch.
