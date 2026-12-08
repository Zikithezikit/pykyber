# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

@AGENTS.md

## What this is

PyKyber: a Python package (`pykyber`) exposing round-3 CRYSTALS-Kyber, implemented from scratch in Rust (its own Keccak/FIPS 202, NTT, etc.; the external crypto crates are `curve25519-dalek` from 3.0, for X25519 in `src/x25519.rs`, `p256` and `p384` from 3.1, for P-256 and P-384 in `src/nistec.rs`, and `hmac`, `sha2`, `aes-gcm` and `chacha20poly1305` from 3.5.1, for HPKE in `src/symmetric.rs`, all pinned exactly) and bound with PyO3 + maturin (abi3, Python ≥3.11 from 3.0; the 2.x line supports 3.8). MIT OR Apache-2.0 from 2.0 (version 1.0.5 was released under the Unlicense). Current version 3.5.0; the version lives in both `Cargo.toml` and `pyproject.toml`, so keep them in sync.

2.0.0 (issue #3), which added ML-KEM (FIPS 203) beside the legacy Kyber classes, was released on 2026-10-31.

## Commands

```bash
maturin develop                 # build the Rust extension into .venv; required before Python tests
make dev-build                  # clean + maturin develop
make benchmark                  # .venv/bin/python performance-tests/benchmark.py

cargo test --no-fail-fast       # Rust tests (src unit tests + tests/*.rs)
cargo test --test api_kem       # one Rust integration test file
cargo test <name>               # single Rust test by name
cargo clippy --all-targets -- -D warnings   # clean since #25; keep it that way

pytest python/tests             # Python tests; `pip install -r requirements-dev.txt` for pytest + maturin
scripts/check.sh                # the full gate: fmt, clippy -D warnings, cargo test, mypy, maturin develop, pytest
pytest python/tests/test_kyber.py::test_kyber768_new_api
```

`make clean` deletes `target/` and the built `.so`; rebuild afterwards. `python/pykyber/_pykyber.pyi` is the hand-written stub of the compiled module and ships in the wheel with `py.typed`; `python/tests/test_stub.py` fails when a function is added in Rust without it.

Known baseline (2026-10-30, after WP-4 / #12 and WP-5 / #13 merged): `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` and `pytest python/tests` all pass on `dev`, and the legacy golden vectors (#6) are in. CI (`.github/workflows/CI.yml`) has a `test` job (Linux/macOS/Windows, Python 3.11 and newest); making it a required check on `dev` is a branch-protection setting only the maintainer can change (#7). The clippy lints `needless_range_loop`, `identity_op` and `explicit_counter_loop` are allowed per module in `src/kyber/` because the legacy loops mirror the reference C code; don't add new code that needs them. CI installs the latest stable toolchain, which can be newer than the one on your machine and bring new clippy lints (rustc 1.99 added `chunks_exact_to_as_chunks`, which failed PR #28 although 1.95 was clean), so run clippy with a recent stable before pushing: `rustup toolchain install stable` and `cargo +stable clippy --all-targets -- -D warnings`.

## Architecture

Three layers (the legacy Kyber path; ML-KEM sits beside it, see below):

1. **Rust core `src/kyber/`**: round-3 Kyber (`kem.rs` pre-hashes `m` and puts `H(c)` into the KDF, so it is not ML-KEM). `params.rs` holds constants per level. `kem.rs`/`indcpa.rs`/`polyvec.rs` are copied per level as `_512`, unsuffixed (= 768, `KYBER_K = 3`), and `_1024` functions. `api.rs` is a safe Rust API for 768 only. `verify.rs` has the constant-time compare/`cmov`; `error.rs` has `KyberError`; secrets use `zeroize`.
2. **PyO3 boundary `src/lib.rs`**: private `#[pyfunction]`s (`_keypair_{512,768,1024}`, `_encapsulate_*`, `_decapsulate_*`, plus unsuffixed 768 aliases) in module `pykyber._pykyber` (`module-name` in `pyproject.toml`; the Python source root is `python/`). Errors are raised as a generic `PyException`. Key generation and encapsulation use the OS generator (`rand::rngs::SysRng`, which is `getrandom`'s).
3. **Python wrapper `python/pykyber/`**:
   - `_kyber.py` has the `Kyber512/768/1024` classes (an instance is a keypair; static `encapsulate`/`decapsulate`/`from_keys`).
   - `_types.py` has `Keypair`/`EncapsulationResult` (tuple-unpackable, hex/b64/dict).
   - `_validation.py` has decorators that size-check inputs before calling Rust.
   - `__init__.py` wraps the `_pykyber` functions with those validators and sets `__all__`.

ML-KEM (WP-3 to WP-5, merged): `src/mlkem/` is the FIPS 203 core, generic over `K` (`params.rs`, `kpke.rs`, `kem.rs`, `check.rs` for the section 7.2/7.3 checks, `ct.rs` for the constant-time reject select); it shares only audited primitives with `src/kyber/` (the list is in the module docs of `src/mlkem/mod.rs`). `src/pymlkem.rs` holds the private PyO3 functions `_mlkem_{512,768,1024}_{keygen,encaps,decaps}`; it calls only the public functions of `mlkem::kem`, never `kem::acvp` or the `acvp` feature, and raises the `KyberError` subclasses defined in `python/pykyber/_error.py` (looked up by name at raise time). `python/pykyber/_mlkem.py` has `ML_KEM_512/768/1024` (one base class, three thin subclasses); `MlKemKeypair` and `MlKemEncapsulationResult` in `_types.py` are deliberately not subclasses of the Kyber types, and `_validation.py` refuses Kyber objects in ML-KEM methods by type. Key files (3.4, #139): `python/pykyber/_rfc9935.py` encodes and reads the PKCS#8 and SubjectPublicKeyInfo formats of RFC 9935 in pure Python, without a DER parser: every field has a fixed size, so a file is read by encoding the key bytes again and comparing the result with the whole input. The methods `to_pkcs8`/`from_pkcs8`/`to_spki`/`from_spki` sit on `_StandardMlKem`, the base of the three ML-KEM classes only, so the hybrids don't inherit them. `_mlkem_*_keygen` returns `(ek, dk, seed)` so that random key pairs keep their seed. Tests: `python/tests/test_mlkem*.py`; the ACVP files and the RFC 9935 text come from `scripts/fetch_vectors.py` and a missing file fails the run.

X-Wing (3.0, #59): `src/xwing.rs` is the hybrid of ML-KEM-768 and X25519 from draft-connolly-cfrg-xwing-kem-11, written from the draft text. The secret key is a 32-byte seed, expanded on every use; the expanded keys never leave the module. It calls `mlkem::kem` (`keygen_from_seed`, `encaps_with`, `decaps`) and `src/x25519.rs`, the only file that touches `curve25519-dalek`. Tests are in `src/xwing/tests.rs`: the draft's vectors (manifest section `xwing`) and a differential test against the dev-only `x-wing` 0.1.1 crate, which uses the same curve crate, so it is independent for the ML-KEM half and the combiner only. The Python side (#60): `src/pyxwing.rs` has `_ml_kem_768_x25519_{keygen,encaps,decaps,check_keypair}`, and `python/pykyber/_hybrid.py` has `ML_KEM_768_X25519` on the `_MlKem` base, handing out `HybridKeypair` / `HybridEncapsulationResult` (subclasses of the ML-KEM types; the algorithm tag `X-Wing` keeps them out of the `ML_KEM_*` methods). Tests: `python/tests/test_ml_kem_768_x25519.py`. Key files (3.5, #145): `ML_KEM_768_X25519` alone of the hybrids has `to_pkcs8`/`from_pkcs8`/`to_spki`/`from_spki`, in the format of the draft's section 5.8 (OID 1.3.6.1.4.1.62253.25722; the PKCS#8 privateKey holds the 32-byte seed as it is). They go through `_rfc9935.py`, which takes any dotted OID; `python/tests/test_ml_kem_768_x25519_keys.py` checks them against Appendix D of the draft text (manifest section `xwing_draft`).

NIST-curve hybrids (3.1, #63): `src/hybrid.rs` is one implementation, generic over the ML-KEM parameter set and the curve, of MLKEM768-P256 and MLKEM1024-P384 from draft-irtf-cfrg-concrete-hybrid-kems-04, built with the CG framework of draft-irtf-cfrg-hybrid-kems-12. The secret key is a 32-byte seed, as in X-Wing. Unlike X-Wing, a key or ciphertext whose curve part is not a point on the curve is an error; those cases are `HybridError`, not new `KyberError` variants. `src/nistec.rs` is the only file that touches the `p256` and `p384` crates (scalar range check, point validation, constant-time multiplication). `src/pyhybrid.rs` has `_ml_kem_768_p256_*` and `_ml_kem_1024_p384_*`, and `python/pykyber/_hybrid.py` has `ML_KEM_768_P256` and `ML_KEM_1024_P384` beside `ML_KEM_768_X25519` on a shared `_Hybrid` base. Tests: `src/hybrid/tests.rs` (the draft's vectors, manifest section `hybrid_kems`), `python/tests/test_ml_kem_nist_hybrids.py` (the vectors again and a comparison with OpenSSL through the dev-only `cryptography` package).

TLS 1.3 groups (3.2, #96, RFC 10024): `src/tls.rs` is one implementation, generic over the ML-KEM parameter set and the ECDHE half (`X25519`, or a `NistCurve` through `src/nistec.rs`), of X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024. There is no combiner: shares and shared secret are the two parts side by side, ML-KEM first for the X25519 group and the curve first for the other two, and the secret is only for the TLS key schedule. The private state is `dk` and the ECDHE private key in the group's order (our own layout). `src/pytls.rs` has `_tls_{x25519_mlkem768,secp256r1_mlkem768,secp384r1_mlkem1024}_*`, and `python/pykyber/_tls.py` has `TLS_X25519_ML_KEM_768`, `TLS_P256_ML_KEM_768` and `TLS_P384_ML_KEM_1024` (`TlsKeypair` / `TlsEncapsulationResult`); the class names follow the hybrid KEM classes and `ALGORITHM` holds the IANA name. Tests: `src/tls/tests.rs` and `python/tests/test_tls_hybrid_groups.py`, which exchanges keys with the `cryptography` package and, where a libcrypto 3.5 or later can be loaded, with OpenSSL's own groups.

HPKE (3.5.1, #150): `src/hpke.rs` is the base mode of RFC 9180 for the six KEMs, under the KEM identifiers of draft-ietf-hpke-pq-05 (0x0040 to 0x0042 for ML-KEM, 0x0050 MLKEM768-P256, 0x0051 MLKEM1024-P384, 0x647a X-Wing). The KDFs (HKDF-SHA256/384/512, written from RFC 5869) and AEADs (AES-128-GCM, AES-256-GCM, ChaCha20Poly1305, export-only) are in `src/symmetric.rs`, the only file that touches `hmac`, `sha2`, `aes-gcm` and `chacha20poly1305`. The recipient passes the KEM's own secret key (the expanded `dk` for ML-KEM, the 32-byte seed for the hybrids). `SenderContext` only seals and `RecipientContext` only opens; the sequence number is a `u64`, and running out of it is `MessageLimitReached`. Not implemented: the PSK and authenticated modes, DeriveKeyPair, the SHAKE KDFs. Tests: `src/symmetric/tests.rs` (RFC 5869, the RFC 9180 encryptions), `src/hpke/tests.rs` (the mode_base vectors of RFC 9180 from their `shared_secret`, manifest section `hpke`; the draft's HKDF vectors in both directions, with `ikmE` replayed as the encapsulation randomness, section `hpke_pq`).

Official vectors (WP-4, merged): the manifest pins ACVP, C2SP CCTV and Wycheproof files by commit and SHA-256 (`tests/vectors/manifest.json`); the Rust side is `src/mlkem/{acvp,cctv,wycheproof,differential}_tests.rs` and the Python side `python/tests/test_mlkem_{acvp,cctv,wycheproof}.py`. Two things to know. The CCTV `unluckysample` files and accumulated hashes were made with the pre-final `G(d)` (no `k` byte), so `cctv_tests.rs` builds those keys with `kpke::keygen_expanded` and the old derivation; the final one is covered by ACVP, and the CCTV tests are not evidence about `G(d || k)`. The differential test compares against the dev-only `ml-kem` 0.3.3 crate (needs rustc 1.87+); `flate2` is a dev-dependency for the gzip modulus files. `cargo test` takes about a minute because the 10 000-run CCTV hashes run in the dev profile; `PYKYBER_CCTV_RUNS=1000000 cargo test --release --lib accumulated` runs the million-run hashes (about 8 minutes).

Other locations: docs are in `docs/` (`api.md`, `index.md`), the benchmark is in `performance-tests/`, and `CHANGELOG.md` is maintained by hand.

`.opencode/` (another agent tool's notes, including a `SECURITY.md` log of past fixes: constant-time division removal, Kyber-512 η1=3) is **gitignored**, so other contributors don't have it. That log was migrated to the root `SECURITY.md`.

## Repo state

- GitHub `Zikithezikit/pykyber`. The default branch is `main`. **Work happens on `dev`**: branch from it as `<type>/<issue>-<short-name>` and open PRs against it, never `main`.
- Issues #4–#18 were the 2.0 work packages, all sub-issues of #3 in milestone `2.0.0`, with "blocked by" links set.
- `2.x` (cut at `v2.1.0`) is the maintenance branch for the 2.x line: security fixes only, until 2027-12-04 (12 months after 3.0.0).
- 3.0 is tracked in #56 (milestone `3.0.0`): work packages #52, #54 and #57-#62, sub-issues of #56 with "blocked by" links set. It adds X-Wing (draft-connolly-cfrg-xwing-kem-11) as `ML_KEM_768_X25519` (design in #47) and raises the Python floor to 3.11. 3.1 (milestone `3.1.0`, issue #63) added the P-256 and P-384 hybrids. 3.2 (PRs #93 to #97) added the TLS 1.3 groups, the type stub and the testing and security notes. 3.3 (issues #101 to #128) released the GIL, added the free-threaded wheels, `__version__` and the public result types, and the lints in `src/lib.rs`. 3.3.1 (#103) publishes through PyPI Trusted Publishing, with attestations, from the `publish` job in the `pypi` environment; the `PYPI_API_TOKEN` secret is unused but kept, at the maintainer's request. 3.4 (#139) added the RFC 9935 key files (`to_pkcs8`, `from_pkcs8`, `to_spki`, `from_spki`) to the three ML-KEM classes, and random ML-KEM key pairs keep their seed. 3.5 (#145) added the same four methods to `ML_KEM_768_X25519`, for the X-Wing key files of its draft.
- Tags are `v0.1.0`…`v0.2.0`, `v1.0.5`, `v2.0.0`, `v2.1.0`, `v3.0.0`, `v3.1.0`, `v3.2.0`, `v3.3.0`, `v3.3.1`, `v3.4.0` and `v3.5.0`. The legacy golden vectors should come from `v1.0.5` / the PyPI 1.0.5 wheel.
- Commit style is Conventional Commits (`fix:`, `feat:`, `security:`).
