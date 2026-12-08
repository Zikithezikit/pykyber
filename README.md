<p align="center">
  <img src="https://raw.githubusercontent.com/Zikithezikit/pykyber/main/docs/assets/logo.png" alt="PyKyber" width="400">
</p>

# PyKyber

Post-quantum key encapsulation for Python: ML-KEM (FIPS 203, the standard that came out of CRYSTALS-Kyber), hybrids of ML-KEM with X25519, P-256 or P-384, HPKE over both, and the older round-3 Kyber, written in Rust with no Python dependencies. ML-KEM, Kyber and Keccak are implemented in this repository; the only third-party cryptography is the elliptic-curve arithmetic, from the pinned `curve25519-dalek`, `p256` and `p384` crates, and the HMAC and AEADs under HPKE, from the pinned `hmac`, `sha2`, `aes-gcm` and `chacha20poly1305` crates. Licensed MIT OR Apache-2.0.

## Install

```bash
pip install pykyber
```

Python 3.11 or newer. Prebuilt wheels cover Linux (glibc and musl), macOS, Windows and Android. Free-threaded Python 3.14 (`python3.14t`) has its own wheels on Linux, macOS and Windows.

## Quick start

```python
import pykyber

alice = pykyber.ML_KEM_768()                               # Alice makes a keypair
bob = pykyber.ML_KEM_768.encapsulate(alice.public_key)     # Bob encapsulates against her public key
secret = alice.decapsulate(bob.ciphertext)                 # Alice recovers the same 32-byte secret
assert secret == bob.shared_secret
```

`ML_KEM_512`, `ML_KEM_768` (NIST's default) and `ML_KEM_1024` work the same way.

Keys can be saved and loaded in the formats of RFC 9935, the ones OpenSSL 3.5 uses: `ML_KEM_768.to_pkcs8(alice, pem=True)` and `ML_KEM_768.from_pkcs8(data)` for the private key, `to_spki` and `from_spki` for the public key.

## Hybrid: ML-KEM-768 with X25519

`ML_KEM_768_X25519` is X-Wing: ML-KEM-768 combined with X25519, so the shared secret holds as long as one of the two does. The interface is the same:

```python
alice = pykyber.ML_KEM_768_X25519()
bob = pykyber.ML_KEM_768_X25519.encapsulate(alice.public_key)
assert alice.decapsulate(bob.ciphertext) == bob.shared_secret
```

It follows `draft-connolly-cfrg-xwing-kem-11`, which is not an RFC yet, so keys and ciphertexts may not work with the final standard. Its keys can be saved and loaded in the key files of that draft, with the same `to_pkcs8`, `from_pkcs8`, `to_spki` and `from_spki` as the ML-KEM classes. It is not the TLS group `X25519MLKEM768`, although the sizes are the same: that one is `TLS_X25519_ML_KEM_768`, below.

`ML_KEM_768_P256` and `ML_KEM_1024_P384` do the same with the NIST curves, for when the classical part has to be P-256 or P-384. They follow `draft-irtf-cfrg-concrete-hybrid-kems-04`, a draft that is still being revised, and they are not the TLS groups `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`, which are `TLS_P256_ML_KEM_768` and `TLS_P384_ML_KEM_1024`, below.

## TLS 1.3 hybrid groups

`TLS_X25519_ML_KEM_768`, `TLS_P256_ML_KEM_768` and `TLS_P384_ML_KEM_1024` are the TLS 1.3 groups `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` of RFC 10024, for writing or testing a TLS 1.3 stack. The client makes a key pair, the server encapsulates to the client's share, and the client decapsulates the server's share:

```python
client = pykyber.TLS_X25519_ML_KEM_768()  # client.public_key is the client's key_exchange value
server = pykyber.TLS_X25519_ML_KEM_768.encapsulate(client.public_key)  # server.ciphertext is the server's
assert client.decapsulate(server.ciphertext) == server.shared_secret
```

The shared secret is the two component secrets side by side, 64 or 80 bytes, as the RFC defines it. It is the input of the TLS 1.3 key schedule and not a key for anything else: outside TLS, use the hybrid classes above. These classes and the ones above do not work with each other.

Key exchanges with OpenSSL 3.5.5's own implementation of the three groups agree in both directions (checked on 2026-12-04; the test is `python/tests/test_tls_hybrid_groups.py`). RFC 10024 has no test vectors.

## HPKE

`pykyber.hpke` encrypts messages to an ML-KEM or hybrid public key with HPKE (RFC 9180): the KEM gives a fresh secret, and HPKE derives the AEAD key and nonces from it.

```python
from pykyber.hpke import AEAD, KDF, Suite

suite = Suite(pykyber.ML_KEM_768, KDF.HKDF_SHA256, AEAD.AES_128_GCM)
alice = pykyber.ML_KEM_768()
enc, ciphertext = suite.seal(alice.public_key, b"hello", info=b"my app")
assert suite.open(enc, alice, ciphertext, info=b"my app") == b"hello"
```

It works with the three ML-KEM classes and the three hybrids, in base mode, under the KEM identifiers of `draft-ietf-hpke-pq-05`, which is not an RFC yet. Messages pass in both directions with the HPKE of the `cryptography` package for the four of these KEMs it has. See the [API reference](docs/api.md#hpke-pykyberhpke).

## Sizes

| Class | Public key | Secret key | Ciphertext | Shared secret |
|-------|------------|------------|------------|---------------|
| `ML_KEM_512` | 800 bytes | 1632 bytes | 768 bytes | 32 bytes |
| `ML_KEM_768` | 1184 bytes | 2400 bytes | 1088 bytes | 32 bytes |
| `ML_KEM_1024` | 1568 bytes | 3168 bytes | 1568 bytes | 32 bytes |
| `ML_KEM_768_X25519` | 1216 bytes | 32 bytes | 1120 bytes | 32 bytes |
| `ML_KEM_768_P256` | 1249 bytes | 32 bytes | 1153 bytes | 32 bytes |
| `ML_KEM_1024_P384` | 1665 bytes | 32 bytes | 1665 bytes | 32 bytes |
| `TLS_X25519_ML_KEM_768` | 1216 bytes | 2432 bytes | 1120 bytes | 64 bytes |
| `TLS_P256_ML_KEM_768` | 1249 bytes | 2432 bytes | 1153 bytes | 64 bytes |
| `TLS_P384_ML_KEM_1024` | 1665 bytes | 3216 bytes | 1665 bytes | 80 bytes |

## Performance

Time per call from Python on an Intel Core i7-7700 (Python 3.14, release build, median of 7 rounds of 500 calls). One machine, one run.

| Class | Key generation | Encapsulation | Decapsulation |
|-------|----------------|---------------|---------------|
| `ML_KEM_512` | 0.030 ms | 0.036 ms | 0.045 ms |
| `ML_KEM_768` | 0.053 ms | 0.061 ms | 0.073 ms |
| `ML_KEM_1024` | 0.082 ms | 0.091 ms | 0.103 ms |
| `ML_KEM_768_X25519` | 0.098 ms | 0.154 ms | 0.212 ms |
| `ML_KEM_768_P256` | 0.268 ms | 0.490 ms | 0.553 ms |
| `ML_KEM_1024_P384` | 0.815 ms | 1.576 ms | 1.657 ms |
| `TLS_X25519_ML_KEM_768` | 0.102 ms | 0.154 ms | 0.118 ms |
| `TLS_P256_ML_KEM_768` | 0.269 ms | 0.501 ms | 0.292 ms |
| `TLS_P384_ML_KEM_1024` | 0.822 ms | 1.576 ms | 0.842 ms |

All nine rows are from the run of 2026-12-05 described below. The chart shows the three ML-KEM classes. In a TLS group the server's step (encapsulation) does two curve multiplications, one for its own key share and one for the shared secret, and the client's step (decapsulation) does one.

![ML-KEM time per operation](https://raw.githubusercontent.com/Zikithezikit/pykyber/main/performance-tests/latency.png)

### Compared with other libraries

The same script times ML-KEM in two other Python libraries, in the same process and with the same loop: [liboqs-python](https://github.com/open-quantum-safe/liboqs-python), which wraps the C library liboqs, and [kyber-py](https://github.com/GiacomoPope/kyber-py), which is pure Python and describes itself as an educational tool.

| Parameter set | Library | Key generation | Encapsulation | Decapsulation |
|---------------|---------|----------------|---------------|---------------|
| ML-KEM-512 | pykyber 3.2.0 | 0.030 ms | 0.036 ms | 0.045 ms |
| ML-KEM-512 | liboqs-python 0.16.0.2 | 0.011 ms | 0.013 ms | 0.012 ms |
| ML-KEM-512 | kyber-py 1.2.0 | 1.781 ms | 2.678 ms | 3.701 ms |
| ML-KEM-768 | pykyber 3.2.0 | 0.053 ms | 0.061 ms | 0.073 ms |
| ML-KEM-768 | liboqs-python 0.16.0.2 | 0.016 ms | 0.017 ms | 0.018 ms |
| ML-KEM-768 | kyber-py 1.2.0 | 2.992 ms | 4.000 ms | 5.407 ms |
| ML-KEM-1024 | pykyber 3.2.0 | 0.082 ms | 0.091 ms | 0.103 ms |
| ML-KEM-1024 | liboqs-python 0.16.0.2 | 0.021 ms | 0.023 ms | 0.024 ms |
| ML-KEM-1024 | kyber-py 1.2.0 | 4.504 ms | 5.682 ms | 7.452 ms |

Measured on 2026-12-05 on an Intel Core i7-7700 (Linux, Python 3.14.4) with pykyber 3.2.0, liboqs-python 0.16.0.2 on liboqs 0.16.0, and kyber-py 1.2.0. liboqs was built from source with the options liboqs-python picks, a release build with its x86_64-optimized ML-KEM code enabled; pykyber has no platform-specific code. One machine, one run. The numbers are in [results.json](performance-tests/results.json), and `performance-tests/benchmark.py` says how to repeat them.

## Testing and validation

CI runs the official test vectors on every pull request and on every push to `main` and `dev`, on Linux, macOS and Windows. The ACVP and Wycheproof ML-KEM vectors run in Rust and again through the Python API.

| Vectors | Cases | What they cover |
|---------|-------|-----------------|
| NIST ACVP ML-KEM: keyGen, encapDecap and the encapDecap `FIPS203-tr1` revision | 501 | Key generation, encapsulation and decapsulation for ML-KEM-512, 768 and 1024. 171 are failure cases: 111 that must give the rejection secret (45 modified ciphertexts, 30 ciphertexts that decrypt but fail the re-encryption check and 36 keys with too much noise), and 60 encapsulation and decapsulation keys that must be refused. |
| Wycheproof ML-KEM | 1725 | The four files for each parameter set: `test`, `encaps_test`, `keygen_seed_test` and `semi_expanded_decaps_test`. 534 cases are marked invalid and must be refused. |
| C2SP CCTV ML-KEM | 2595 keys and more | 2595 encapsulation keys that fail the modulus check, the unlucky-sampling and `strcmp` vectors, and the accumulated hash of 10 000 runs per parameter set. |
| Wycheproof X25519 and ECDH for P-256 and P-384 | 1663 | The curve code behind the hybrids, with points that must be refused. |
| RFC 9935 Appendix C | 16 keys | The example private keys in the seed, expandedKey and both forms and the example public keys for each parameter set, and four bad private keys that must be refused. |
| RFC 9180 test vectors | 32 suites | The key schedule, the 257 encryptions and the exports of every base-mode suite with the KDFs and AEADs above, started from the vector's shared secret, since its KEMs are classical. |
| HPKE PQ draft Appendix A | 6 suites | One HKDF suite per KEM of `draft-ietf-hpke-pq-05`, through the whole stack, the KEM included. |
| X-Wing draft Appendix D | 2 keys | The example private and public key files of `draft-connolly-cfrg-xwing-kem-11`, for the secret key 00 01 .. 1f. |

RFC 10024 has no vectors for the TLS 1.3 groups, so the tests exchange keys with OpenSSL instead. The X-Wing and hybrid-KEM drafts' own vectors run too, as do a comparison with the RustCrypto `ml-kem` crate and 9 vectors that pin the output of the deprecated Kyber classes to version 1.0.5.

The vector files are not in the repository. `scripts/fetch_vectors.py` downloads them from the commits (for the RFC and the X-Wing draft text, the URLs) pinned in `tests/vectors/manifest.json` and refuses a file whose SHA-256 differs. To run them yourself:

```bash
python scripts/fetch_vectors.py
cargo test --lib -- acvp wycheproof cctv
maturin develop && pytest python/tests
```

Passing vectors show that the outputs are right. They say nothing about timing, and the code has not been independently audited: see [docs/security.md](docs/security.md).

## More

Everything else is in [docs/](docs/index.md): the [API reference](docs/api.md), the [guide for teams adopting PyKyber](docs/enterprise.md) (licensing, supply chain, upgrade policy), the [security status](docs/security.md) (what is written to be constant-time and what was checked), and [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

## Deprecated: Kyber

`Kyber512`, `Kyber768` and `Kyber1024` (round-3 CRYSTALS-Kyber) still work and give the same output as 1.0.5, but they are deprecated and emit a `KyberDeprecationWarning`. They are not interoperable with ML-KEM. See the [migration guide](docs/migration.md).
