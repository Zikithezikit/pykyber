# Changelog

## Unreleased

## v2.1.1

Released 2026-12-24. A security release for the 2.x line, with the fixes from the December reviews of 3.x that concern it. Nothing above Low was found, and no key, ciphertext or shared secret changes. `SECURITY.md` item 17 has the findings, the checks and what was not checked. One entry is not a security fix: the Android wheels of 2.1.0 load with Python 3.9 only, so without it this release would not reach the other versions.

- Security: ML-KEM decapsulation wipes the two bytes that held the result of the ciphertext comparison. 2.1.0 wiped other places on the stack than the ones the compiler had used for them (SEC-023, fixed in 3.5.2). No output changes.
- Security: ML-KEM encapsulation and decapsulation left up to two copies of the shared secret on the stack of the process. The Rust code passed it around by value, which left copies that were never wiped. It is on the heap now, and wiped there, and so are the seeds. Only someone who could read the memory of the process could reach the copies (SEC-029). No output changes.
- Security: the deprecated `Kyber768` had the same problem. It left its whole secret key on the stack, and most of a shared secret. `Kyber512` and `Kyber1024` did not have it. No output changes.
- Fixed: the Android wheels are built and named for one Python version each (3.8 to 3.14), as in 3.0 (issue #54). Before, the wheels of one architecture all had the same name, only one of them was published, and that one loads in an app with Python 3.9 alone.
- Security: the Android wheels of a release are built with an NDK that is downloaded from Google and checked against a pinned SHA-256. Until now it came out of the GitHub Actions cache, whose content nobody checks (SEC-030). No published wheel is known to be affected.
- Security: releases of this line now reach PyPI the way 3.x releases do: through Trusted Publishing, from a job that only `v*` tags can run, with a PEP 740 attestation for every file. Before, the job read a stored PyPI token and used actions that were not pinned, so a hijacked action could have taken the token (SEC-031). The workflow now names every action by commit, builds the wheels with `--locked` and attests only the wheels of a release tag. No release is known to be affected.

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
