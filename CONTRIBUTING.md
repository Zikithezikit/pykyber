# Contributing to PyKyber

PyKyber is a post-quantum KEM library: ML-KEM (FIPS 203), hybrids of ML-KEM
with X25519, P-256 and P-384, the TLS 1.3 hybrid groups and the legacy round-3
Kyber classes, implemented from scratch in Rust and exposed to Python through
PyO3. The only third-party crypto at runtime is the curve arithmetic of the
hybrids and the HMAC and AEADs under HPKE, from seven pinned crates. This file covers how to work on the repo;
`AGENTS.md` is the binding rulebook for humans *and* AI agents.

## Development setup

Requirements: a Rust toolchain (stable), Python >= 3.11, and `maturin`.

```bash
git clone https://github.com/Zikithezikit/pykyber
cd pykyber
python -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
maturin develop          # builds the Rust extension into .venv
pip install -e .
```

## Build & test commands

```bash
maturin develop                 # rebuild the .so after any Rust change
pytest python/tests             # Python tests (needs the built .so)
cargo fmt --check               # formatting
cargo clippy --all-targets -- -D warnings   # lints
cargo test --no-fail-fast       # Rust unit + integration tests
make dev-build                  # clean + rebuild
make benchmark                  # performance-tests/benchmark.py
```

These commands are the gate for every PR:

```bash
scripts/check.sh   # fmt, clippy -D warnings, cargo test, mypy, maturin develop, pytest
```

CI runs the same checks on Linux, macOS and Windows.

## Branching and PRs

Development happens on **`dev`**; `main` is the default and the stable release
branch.

- Branch from `dev` as `<type>/<issue>-<short-name>` (e.g.
  `fix/49-from-keys-mismatch`), where `<type>` is the Conventional Commits type.
- Open every PR **against `dev`**. Never target `main`.
- One issue (or less) per PR. Crypto PRs should stay under ~400 changed lines
  excluding vector files.
- PRs are **rebase-merged** into `dev`, so the reviewed commits land
  unchanged. That is why every commit in a PR must build and pass the checks
  on its own, not just the tip.

## Commits

- **Conventional Commits**: `feat:`, `fix:`, `test:`, `ci:`, `docs:`,
  `security:`, `refactor:`.
- **Never** push directly to `main` or `dev`; never force-push
  shared branches. Force-pushing is only ever done to your own
  topic branch (`git push --force-with-lease`).
- Keep refactors separate from behavior changes.
- **Fix code in the commit that introduced it.** When review or CI finds a
  problem, don't add a "fix review comments" commit. Make a fixup commit and
  fold it in:

  ```bash
  git commit --fixup=<sha-of-commit-being-fixed>
  GIT_SEQUENCE_EDITOR=: git rebase -i --autosquash dev
  git push --force-with-lease
  ```

- Rebase your branch onto the latest `dev` instead of merging `dev`
  into your branch (same recipe, without the fixups).
- To prove the *whole* branch passes, not only the tip:

  ```bash
  git rebase --exec scripts/check.sh dev
  ```

## Build tools of the wheels

`.github/workflows/CI.yml` names the versions of Rust and maturin that every
wheel is built with, at the top, and the image of each Linux job by its digest.
Nothing moves them by itself, and Dependabot does not see them. To raise them:

1. Take a Rust version that has been out for some weeks, and for the images the
   digests that `docker pull` prints for `quay.io/pypa/manylinux2014_<arch>`,
   `ghcr.io/rust-cross/manylinux2014-cross:<arch>` and
   `ghcr.io/rust-cross/rust-musl-cross:<arch>-musl`.
2. Open a PR with nothing else in it, and let CI build all wheels.
3. Compare the compiled code with that of the last release, with
   `llvm-objdump -d --demangle`: no function that handles a secret may have a
   new conditional jump that depends on it. `SECURITY.md` item 29 has an example
   of what a compiler can do here.

## Code rules (the short list)

The full rules are in `AGENTS.md`; the ones most often violated:

- **Legacy Kyber output never changes.** `Kyber512/768/1024` must produce
  byte-identical results to v1.0.5. The golden vectors in
  `tests/vectors/legacy-kyber-v1.0.5.json` (added in WP-1) are append-only:
  never regenerate or edit them to make a test pass.
- **Follow the spec, not memory.** ML-KEM code implements FIPS 203 (final).
  Cite the algorithm number in comments (`// FIPS 203 Alg 18, step 9`).
  Round-3 Kyber and ML-KEM differ in details that look like typos; don't
  "fix" one into the other.
- **Never weaken a test to make it pass.** No loosened assertions, no
  regenerating expected values from the code under test, no `#[ignore]`/skip.
- **No new runtime dependencies.** Dev-only test crates are fine.
- **Constant-time and secret-handling rules** apply to anything derived from
  key material, seeds, randomness, or decryption results: no secret-dependent
  branches, no `/`/`%` on secrets, no secret-indexed lookups, no `==` on
  secret slices. Zeroize secret intermediates on every exit path. Validate
  inputs before any secret-dependent work.
- No `unsafe`. No `unwrap`/`expect`/panics on attacker-controlled input
  outside tests. Panics must not cross the PyO3 boundary.
- Python-side inputs are validated in `python/pykyber/_validation.py` before
  calling Rust; errors are `KyberError` (or a subclass), never bare
  `Exception`.

## Test vectors

- Golden vectors generated by this project live in `tests/vectors/` and are
  append-only once introduced.
- External vectors (NIST ACVP, C2SP CCTV, Wycheproof) are **never committed**.
  They are fetched at test time from a pinned commit and verified against
  SHA-256 hashes in `tests/vectors/manifest.json`.
- Reference implementations (Go `crypto/mlkem`, RustCrypto, libcrux, ...) are
  for reading and output comparison in dev-only tests. Their code is never
  copied into this repo.

## Licensing

PyKyber is licensed under MIT OR Apache-2.0, at the user's option. Unless you
say otherwise, a contribution you submit is licensed the same way, without extra
terms. Do not paste in code under another license, and never copy code from the
other implementations listed above.

## Reporting security issues

Do not open a public issue for security problems. Use GitHub's private
vulnerability reporting (Security tab, "Report a vulnerability"); the
details are in [SECURITY.md](SECURITY.md).

AI agents get the same review as human PRs and follow the same rules; agents
never merge.
