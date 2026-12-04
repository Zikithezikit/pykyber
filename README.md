<p align="center">
  <img src="https://raw.githubusercontent.com/Zikithezikit/pykyber/main/docs/assets/logo.png" alt="PyKyber" width="400">
</p>

# PyKyber

Post-quantum key encapsulation for Python: ML-KEM (FIPS 203, the standard that came out of CRYSTALS-Kyber), hybrids of ML-KEM with X25519, P-256 or P-384, and the older round-3 Kyber, written in Rust with no Python dependencies. ML-KEM, Kyber and Keccak are implemented in this repository; the only third-party cryptography is the elliptic-curve arithmetic, from the pinned `curve25519-dalek`, `p256` and `p384` crates. Licensed MIT OR Apache-2.0.

## Install

```bash
pip install pykyber
```

Python 3.11 or newer. Prebuilt wheels cover Linux (glibc and musl), macOS, Windows and Android.

## Quick start

```python
import pykyber

alice = pykyber.ML_KEM_768()                               # Alice makes a keypair
bob = pykyber.ML_KEM_768.encapsulate(alice.public_key)     # Bob encapsulates against her public key
secret = alice.decapsulate(bob.ciphertext)                 # Alice recovers the same 32-byte secret
assert secret == bob.shared_secret
```

`ML_KEM_512`, `ML_KEM_768` (NIST's default) and `ML_KEM_1024` work the same way.

## Hybrid: ML-KEM-768 with X25519

`ML_KEM_768_X25519` is X-Wing: ML-KEM-768 combined with X25519, so the shared secret holds as long as one of the two does. The interface is the same:

```python
alice = pykyber.ML_KEM_768_X25519()
bob = pykyber.ML_KEM_768_X25519.encapsulate(alice.public_key)
assert alice.decapsulate(bob.ciphertext) == bob.shared_secret
```

It follows `draft-connolly-cfrg-xwing-kem-11`, which is not an RFC yet, so keys and ciphertexts may not work with the final standard. It does not interoperate with the TLS group `X25519MLKEM768`, although the sizes are the same.

`ML_KEM_768_P256` and `ML_KEM_1024_P384` do the same with the NIST curves, for when the classical part has to be P-256 or P-384. They follow `draft-irtf-cfrg-concrete-hybrid-kems-04`, a draft that is still being revised, and they do not interoperate with the TLS groups `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`.

## Sizes

| Class | Public key | Secret key | Ciphertext | Shared secret |
|-------|------------|------------|------------|---------------|
| `ML_KEM_512` | 800 bytes | 1632 bytes | 768 bytes | 32 bytes |
| `ML_KEM_768` | 1184 bytes | 2400 bytes | 1088 bytes | 32 bytes |
| `ML_KEM_1024` | 1568 bytes | 3168 bytes | 1568 bytes | 32 bytes |
| `ML_KEM_768_X25519` | 1216 bytes | 32 bytes | 1120 bytes | 32 bytes |
| `ML_KEM_768_P256` | 1249 bytes | 32 bytes | 1153 bytes | 32 bytes |
| `ML_KEM_1024_P384` | 1665 bytes | 32 bytes | 1665 bytes | 32 bytes |

## Performance

Time per call from Python on an Intel Core i7-7700 (Python 3.14, release build, median of 7 rounds of 500 calls). One machine, one run.

| Class | Key generation | Encapsulation | Decapsulation |
|-------|----------------|---------------|---------------|
| `ML_KEM_512` | 0.031 ms | 0.037 ms | 0.045 ms |
| `ML_KEM_768` | 0.052 ms | 0.058 ms | 0.071 ms |
| `ML_KEM_1024` | 0.082 ms | 0.089 ms | 0.106 ms |
| `ML_KEM_768_X25519` | 0.100 ms | 0.152 ms | 0.208 ms |
| `ML_KEM_768_P256` | 0.261 ms | 0.479 ms | 0.537 ms |
| `ML_KEM_1024_P384` | 0.788 ms | 1.527 ms | 1.599 ms |

The three hybrid rows were measured the same way, `ML_KEM_768_X25519` on 2026-12-03 and the other two on 2026-12-04, and are not in the chart.

![ML-KEM time per operation](https://raw.githubusercontent.com/Zikithezikit/pykyber/main/performance-tests/latency.png)

## More

Everything else is in [docs/](docs/index.md): the [API reference](docs/api.md), the [guide for teams adopting PyKyber](docs/enterprise.md) (licensing, supply chain, security status, upgrade policy), and [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

## Deprecated: Kyber

`Kyber512`, `Kyber768` and `Kyber1024` (round-3 CRYSTALS-Kyber) still work and give the same output as 1.0.5, but they are deprecated and emit a `KyberDeprecationWarning`. They are not interoperable with ML-KEM. See the [migration guide](docs/migration.md).
