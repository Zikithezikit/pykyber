# Migration

## Upgrading to 3.5.4

A fix release with the last findings of the review of 3.5.2. The API is unchanged, every class gives the same output as before, and messages sealed by either version open on the other.

- Linux on IBM Z (s390x): upgrade if you use `ML_KEM_768_P256`, `ML_KEM_1024_P384`, `TLS_P256_ML_KEM_768`, `TLS_P384_ML_KEM_1024` or HPKE over the first two. In the wheels of 3.1.0 to 3.5.3 a branch in their key operations depended on the secret. No other platform is known to be affected.
- The s390x wheels now need a z196 (from 2010) or newer. The supported Linux distributions that can install them need one too, so there is nothing to do. If you build for s390x yourself, note that a `RUSTFLAGS` variable replaces the setting in `.cargo/config.toml`; add `-C target-cpu=z196` to it.
- Linux and Android on ARM64: HPKE with AES-GCM now asks the processor for both AES and PMULL. 3.5.1 to 3.5.3 would have crashed on one that has AES and no PMULL; none is known. There is nothing to change in your code.
- No new dependency. The floors are unchanged: Python 3.11, and Rust 1.87 to build from source.

## Upgrading to 3.5.3

A fix release, after a review of 3.5.2. Code that uses a sender's context only in the process that set it up runs on 3.5.3 unchanged. Every class gives the same output as before, and messages sealed by either version open on the other.

- `SenderContext.seal` also raises a `KyberError` in a process made by `os.fork()` that got the process id of the one that set up the context. 3.5.2 compared only process ids, which the system reuses. Don't snapshot a process or a virtual machine that holds a sender's context: `seal` cannot notice such a copy.
- PyKyber's own code no longer leaves complete copies of these on the stack of the process: ML-KEM seeds, shared secrets, the secret keys of the hybrids and of `Kyber768`, and the AEAD key of an HPKE context. There is nothing to change in your code. The Keccak code and the curve, AEAD and HMAC crates still leave some secret values there, see [security.md](security.md).
- The 2.x line left copies of the `Kyber768` secrets and of the ML-KEM shared secrets as well, up to 2.1.0. 2.1.1 fixes that (`SECURITY.md` item 28).
- If you check downloaded wheels with `gh attestation verify`, add `--source-ref refs/tags/v<version>`. Without it the command does not check which branch or tag a wheel was built from.
- No new dependency. The floors are unchanged: Python 3.11, and Rust 1.87 to build from source.

## Upgrading to 3.5.2

A fix release, after a review of 3.5.1. Every class gives the same output as before, and messages sealed by 3.5.1 open on 3.5.2. Two calls in `pykyber.hpke` that went wrong quietly now raise an error:

- `Suite(kem, kdf, aead)` with a `KDF` member where the `AEAD` goes, or an `AEAD` member where the `KDF` goes, raises `InvalidInputError`. 3.5.1 read each as the member of the other enum with the same number, so `Suite(kem, AEAD.AES_256_GCM, KDF.HKDF_SHA256)` was a suite with HKDF-SHA384 and AES-128-GCM. If your code has the two swapped, put them in order and check which algorithms you meant; to open messages that 3.5.1 sealed that way, name the suite it really used, here `Suite(kem, KDF.HKDF_SHA384, AEAD.AES_128_GCM)`.
- `SenderContext.seal` raises a `KyberError` in a process other than the one that set the context up. After `os.fork()` both processes had the same key and sequence number, and sealing in both used one nonce twice. Set up a context in each process. `open`, `export` and the single-shot `suite.seal` are unchanged.
- `from_pkcs8` and `from_spki` raise `InvalidInputError` for text with a lone surrogate, where 3.5.1 let a `UnicodeEncodeError` through.
- No new dependency. `Cargo.toml` now names `poly1305` 0.9.1, which was in the wheel already, to turn on the feature that wipes its state. The floors are unchanged: Python 3.11, and Rust 1.87 to build from source.

## Upgrading to 3.5.1

Nothing breaks. Code that runs on 3.5 runs on 3.5.1 unchanged, and every class gives the same output as before.

- New: the module `pykyber.hpke`, HPKE (RFC 9180) in base mode over `ML_KEM_512`, `ML_KEM_768`, `ML_KEM_1024`, `ML_KEM_768_P256`, `ML_KEM_1024_P384` and `ML_KEM_768_X25519`, under the KEM identifiers of `draft-ietf-hpke-pq-05`, with HKDF-SHA256, HKDF-SHA384 or HKDF-SHA512 and AES-128-GCM, AES-256-GCM, ChaCha20Poly1305 or export-only. Two errors come with it, `OpenError` and `MessageLimitReachedError`, both subclasses of `KyberError`. The identifiers follow the draft, so messages may not open in implementations of the final RFC. See the [API reference](api.md#hpke-pykyberhpke).
- New dependencies, compiled into the wheel: the RustCrypto crates `hmac` 0.13.0, `sha2` 0.11.0, `aes-gcm` 0.11.1 and `chacha20poly1305` 0.11.0, pinned exactly, and the 10 crates they pull in. [enterprise.md](enterprise.md) lists them. There is still no Python dependency.
- The floors are unchanged: Python 3.11, and Rust 1.87 to build from source. For that, `Cargo.lock` holds the `aes` crate at 0.9.2, because its later releases need Rust 1.89.

## Upgrading to 3.5

Nothing breaks. Code that runs on 3.4 runs on 3.5 unchanged, and every class gives the same output as before.

- New: `to_pkcs8` and `from_pkcs8` for the private key and `to_spki` and `from_spki` for the public key, on `ML_KEM_768_X25519`. They read and write the X-Wing key files of section 5.8 of `draft-connolly-cfrg-xwing-kem-11`, DER or PEM, under the OID 1.3.6.1.4.1.62253.25722; the private key file holds the 32-byte secret key. The format follows the draft, like the class, so files may not load in implementations of the final RFC. See the [API reference](api.md#hybrid-ml_kem_768_x25519-x-wing).
- `ML_KEM_768_P256`, `ML_KEM_1024_P384` and the TLS groups still have no key files: their documents define no format.
- No new dependency. The floors are unchanged: Python 3.11, and Rust 1.87 to build from source.

## Upgrading to 3.4

Code that runs on 3.3 runs on 3.4, and every class gives the same output as before. One value changes:

- A key pair from `ML_KEM_512()`, `ML_KEM_768()` or `ML_KEM_1024()` without a seed now has its seed in `keypair.seed`; it was `None`. The seed still comes from the operating system. Code that used `seed is None` to tell a random key pair from a seeded one can't do that any more; `seed` is `None` only for a key pair from `from_keys`. The seed is as sensitive as the secret key, so treat it the same way if you store it.
- New: `to_pkcs8` and `from_pkcs8` for private keys and `to_spki` and `from_spki` for public keys, on the three ML-KEM classes. They read and write the formats of RFC 9935, DER or PEM, as OpenSSL 3.5 and the `cryptography` package do, so keys made by `openssl genpkey -algorithm ML-KEM-768` can be used directly. Export uses the seed form when the key pair has its seed. See the [API reference](api.md).

## Upgrading to 3.3

Nothing breaks. Code that runs on 3.2 runs on 3.3 unchanged, and every class gives the same output as before.

- The ML-KEM, hybrid and TLS classes release the GIL while they work, so calls from several threads now run in parallel. A key pair can be shared between threads; the tests do that from eight threads. The deprecated Kyber classes still hold the GIL.
- `Kyber512`, `Kyber768` and `Kyber1024` raise `KyberError` for an argument that has no length (`None`, a number), and `from_keys` does for text of the right length. It was a bare `TypeError`. The new error is still a `TypeError`, so `except TypeError` keeps working.
- For type checkers: `MlKemKeypair`, `MlKemEncapsulationResult`, `HybridKeypair`, `HybridEncapsulationResult`, `TlsKeypair` and `TlsEncapsulationResult` can be imported from `pykyber`, and unpacking a key pair or reading a size constant gives `bytes` and `int` instead of `Any`. A type checker may report code it let through before. Nothing changes at run time.
- New: `pykyber.__version__`, and wheels for free-threaded Python 3.14 (`python3.14t`) on Linux, macOS and Windows. pip used to build pykyber from the sdist there, which needed Rust.
- The operating system generator is now reached through `getrandom` 0.4 (with `rand` 0.10) instead of 0.2. It is the same kernel source, with no fallback to a weaker one; on Linux the call now goes through the C library's `getrandom()`. The floors are unchanged: Python 3.11, and Rust 1.87 to build from source.

## Upgrading to 3.2

Nothing breaks. Code that runs on 3.1 runs on 3.2 unchanged, and every existing class gives the same output as before.

- New and opt-in: `TLS_X25519_ML_KEM_768`, `TLS_P256_ML_KEM_768` and `TLS_P384_ML_KEM_1024`, the key exchange of the TLS 1.3 groups `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` of RFC 10024. They are for building or testing a TLS stack. The shared secret is the two component secrets side by side (64, 64 and 80 bytes) and belongs in the TLS key schedule only; see the [API reference](api.md#tls-13-hybrid-groups-tls_x25519_ml_kem_768-tls_p256_ml_kem_768-tls_p384_ml_kem_1024).
- They are not the hybrid KEMs. `ML_KEM_768_X25519`, `ML_KEM_768_P256` and `ML_KEM_1024_P384` have the same key and ciphertext sizes and give another secret, and each family refuses the other's objects.
- The wheel now ships a type stub for the compiled module. A type checker sees the real signatures of `Kyber512`, `Kyber768` and `Kyber1024`, which were `Any` before, so it may report calls it used to let through. Nothing changes at run time.
- No new dependency. The floors are unchanged: Python 3.11, and Rust 1.87 to build from source.

## Upgrading to 3.1

Nothing breaks. Code that runs on 3.0 runs on 3.1 unchanged, and every existing class gives the same output as before.

- New and opt-in: `ML_KEM_768_P256` and `ML_KEM_1024_P384`, hybrids of ML-KEM with ECDH on P-256 and P-384. They follow an Internet-Draft that is still being revised; see the [API reference](api.md#hybrids-on-nist-curves-ml_kem_768_p256-ml_kem_1024_p384) before you store keys made with them.
- `decapsulate` of these two classes can raise `DecapsulationError`, when the curve point in the ciphertext is not on the curve. The other classes behave as before. Code that handles several classes alike should catch `KyberError` around decapsulation.
- The wheel now contains two more third-party cryptographic crates, `p256` and `p384`, pinned to exact versions and used for the two new classes only. They bring 20 more crates with them.
- Building from source needs Rust 1.87 or newer (3.0 needed 1.85).

## Upgrading to 3.0

The Python floor is the only breaking change. Code that runs on 2.1 runs on 3.0 unchanged, and Kyber and ML-KEM give the same output as before.

- Python 3.11 or newer is required. On Python 3.8, 3.9 and 3.10, `pip install pykyber` keeps installing 2.1.x, which gets security fixes until 2027-12-04.
- Building from source needs Rust 1.85 or newer.
- New and opt-in: `ML_KEM_768_X25519`, the X-Wing hybrid of ML-KEM-768 and X25519. It follows an Internet-Draft; see the [API reference](api.md#hybrid-ml_kem_768_x25519-x-wing) before you store keys made with it.
- The wheel now contains one third-party cryptographic crate, `curve25519-dalek`, pinned to an exact version and used for X25519 only.
- Android: there is now one wheel per Python version (3.11 to 3.15) and architecture. The Android wheels of 2.0.0 and 2.1.0 are tagged for every Python but linked against 3.9; from 2.1.1 there is one per Python version too.

## Migrating from Kyber to ML-KEM

pykyber 2.0 adds `ML_KEM_512`, `ML_KEM_768` and `ML_KEM_1024`, which implement ML-KEM as standardized in FIPS 203. `Kyber512`, `Kyber768` and `Kyber1024` implement round-3 CRYSTALS-Kyber, the draft that ML-KEM replaced. The Kyber classes still work and still produce exactly the output of pykyber 1.0.5, but they are deprecated. New code should use ML-KEM; NIST recommends ML-KEM-768 as the default parameter set (FIPS 203, section 8).

The two families look alike but cannot be mixed, and a few details are easy to get wrong.

## What changes

### Not interoperable

The two differ in how keys and secrets are derived: ML-KEM key generation hashes the parameter `k` into the seed, encapsulation does not pre-hash the message, and the shared secret does not depend on a hash of the ciphertext. A Kyber public key, secret key or ciphertext is not a valid input to ML-KEM in any meaningful way, and the other way round. Do not try to convert between them.

### Both sides must switch

A connection where one peer encapsulates with ML-KEM and the other decapsulates with Kyber (or the reverse) does not fail with an error. Decapsulation still returns 32 bytes, but they are not the secret the other peer holds, and whatever you derive from it will not match. Move both peers to the same family, and agree on the parameter set. If you cannot switch both at once, negotiate the algorithm in your protocol.

### The shared secret changes

Even for a fixed seed, ML-KEM and Kyber give different keys, ciphertexts and shared secrets. Anything derived from a Kyber shared secret (session keys, stored wrapped keys, signatures over transcripts) has to be redone, and long-lived Kyber keys have to be replaced with newly generated ML-KEM keys.

### Sizes are identical, so bytes cannot tell the two apart

Public key, secret key and ciphertext sizes are the same for each security level (800/1632/768 for 512, 1184/2400/1088 for 768, 1568/3168/1568 for 1024), and the shared secret is 32 bytes. A stored or transmitted key does not say which family it belongs to. Record the algorithm next to the key (a field name, a file name, a version byte in your protocol); do not guess from the length. Because this is easy to get wrong, pykyber tags its objects: an `ML_KEM_*` method given a `Kyber*` keypair or result raises `AlgorithmMismatchError`, and so does an `ML_KEM_768` method given an `ML_KEM_512` object. Raw `bytes` carry no tag, so this check cannot protect you if you pass bytes.

### The seed is 64 bytes, d || z

`ML_KEM_*(seed=...)` takes a 64-byte seed made of two 32-byte halves, `d` and `z` (FIPS 203, Algorithm 16), and the same seed always gives the same keys. A keypair generated from a seed exposes it as `keypair.seed`, and from 3.4 a randomly generated keypair does too. One loaded with `from_keys` has `seed` set to `None`. The seed is as sensitive as the secret key, because it determines it. The Kyber classes also take a 64-byte seed, but a Kyber seed and an ML-KEM seed of the same bytes give unrelated keys.

## Code changes

The classes have the same shape, so most code changes only the class name, plus `keypair.seed` if you use seeds.

```python
import pykyber

# Before (deprecated, round-3 Kyber)
alice = pykyber.Kyber768()
result = pykyber.Kyber768.encapsulate(alice.public_key)
assert alice.decapsulate(result.ciphertext) == result.shared_secret

# After (ML-KEM, FIPS 203)
alice = pykyber.ML_KEM_768()
result = pykyber.ML_KEM_768.encapsulate(alice.public_key)
assert alice.decapsulate(result.ciphertext) == result.shared_secret
```

| Kyber | ML-KEM |
|-------|--------|
| `Kyber512` | `ML_KEM_512` |
| `Kyber768` | `ML_KEM_768` |
| `Kyber1024` | `ML_KEM_1024` |

The constants (`PUBLIC_KEY_SIZE`, `SECRET_KEY_SIZE`, `CIPHERTEXT_SIZE`, `SHARED_SECRET_SIZE`), the static `encapsulate`, `decapsulate` and `from_keys`, the hex, base64 and dict helpers and tuple unpacking all work the same way.

What is different besides the names:

- ML-KEM checks keys when they are used and in `from_keys`: an encapsulation key that fails the modulus check of FIPS 203 section 7.2 raises `InvalidEncapsulationKeyError`, and a decapsulation key that fails the hash check of section 7.3 raises `InvalidDecapsulationKeyError`. Both are subclasses of `KyberError`, so existing `except pykyber.KyberError` blocks still catch them.
- `ML_KEM_*.from_keys` also raises `KeyPairMismatchError` when the two keys do not belong to the same key pair.
- The new errors `InvalidInputError`, `RandomnessError`, `DecapsulationError` and `AlgorithmMismatchError` are also subclasses of `KyberError`.
- Static `decapsulate` takes `(ciphertext, secret_key)` in both families.

Mixing the families gives an error when the objects are tagged and silent garbage when they are raw bytes:

```python
import pykyber

kyber_keys = pykyber.Kyber768()
ml_kem_keys = pykyber.ML_KEM_768()

# The objects are tagged, so mixing them is caught.
try:
    pykyber.ML_KEM_768.encapsulate(kyber_keys)
except pykyber.AlgorithmMismatchError as e:
    print(type(e).__name__)

# Raw bytes are not tagged: this runs without an error and gives a secret
# that the holder of the Kyber secret key does not have.
result = pykyber.ML_KEM_768.encapsulate(kyber_keys.public_key)
print(kyber_keys.decapsulate(result.ciphertext) == result.shared_secret)  # False
```

## Seeing the deprecation warning

The first use of any Kyber entry point (the constructor, `from_keys`, static `encapsulate` or static `decapsulate`) emits one `KyberDeprecationWarning` per process. It is a subclass of `DeprecationWarning`, and Python hides `DeprecationWarning` by default unless the code that triggers it is in `__main__`. A call made from inside a library or from a test runner is therefore silent unless you ask for it:

```bash
python -W default::DeprecationWarning your_script.py
```

or, inside Python, `warnings.simplefilter("default", pykyber.KyberDeprecationWarning)`. To find every remaining use, make it an error with `warnings.simplefilter("error", pykyber.KyberDeprecationWarning)`. Importing pykyber does not warn, and `ML_KEM_*` never warns.

## Checklist

1. Choose the parameter set (`ML_KEM_768` unless you have a reason to differ).
2. Change both peers, or add algorithm negotiation to your protocol.
3. Generate new ML-KEM keys; do not reuse Kyber keys or seeds.
4. Re-derive everything that was derived from a Kyber shared secret.
5. Store the algorithm name next to every key and ciphertext.
6. Treat `keypair.seed` like the secret key.
