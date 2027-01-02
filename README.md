<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Zikithezikit/pykyber/main/docs/assets/logo-dark.png">
    <img src="https://raw.githubusercontent.com/Zikithezikit/pykyber/main/docs/assets/logo.png" alt="pykyber" width="400">
  </picture>
</p>

Post-quantum key exchange and encryption for Python, written in Rust. It's ML-KEM (FIPS 203), the NIST standard that came out of Kyber.

![Columns that show how many key exchanges per second each class makes](https://raw.githubusercontent.com/Zikithezikit/pykyber/main/performance-tests/speed.svg)

```bash
pip install pykyber
```

It needs nothing but Python 3.11 or newer. There are wheels for Linux, macOS, Windows and Android.

## Agree on a secret

```python
import pykyber

alice = pykyber.ML_KEM_768()
bob = pykyber.ML_KEM_768.encapsulate(alice.public_key)  # Bob only needs her public key
secret = alice.decapsulate(bob.ciphertext)  # the same 32 bytes as bob.shared_secret
```

If somebody changed the ciphertext, `decapsulate` doesn't raise an error. It gives a different secret.

Nothing here proves who Alice is, so Bob has to get her public key from a source he trusts.

## Encrypt a message

```python
import pykyber
from pykyber.hpke import AEAD, KDF, Suite

alice = pykyber.ML_KEM_768()
suite = Suite(pykyber.ML_KEM_768, KDF.HKDF_SHA256, AEAD.AES_128_GCM)
enc, sealed = suite.seal(alice.public_key, b"attack at dawn")  # send both to Alice
message = suite.open(enc, alice, sealed)  # b"attack at dawn"
```

Here a changed message or a wrong key raises an error. This is HPKE (RFC 9180), and its ML-KEM part follows a draft that can still change.

## Pick a class

- `ML_KEM_768` is the usual choice. `ML_KEM_512` is faster, and `ML_KEM_1024` is stronger. For secrets that have to last many years, take `ML_KEM_1024`.
- `ML_KEM_768_X25519` adds X25519, so an attacker has to break both. `ML_KEM_1024_P384` does the same with a NIST curve, and so does `ML_KEM_768_P256`, which is deprecated. All three follow drafts that can still change, so don't use them for data that you store for years.
- Count on the ML-KEM half of a hybrid. In December 2026 [the NSA, NIST and CISA asked for a faster move away](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography) from curves like P-256; the wording covers the curve of X25519 too. NIST [disallows new P-256 keys after 2027](https://csrc.nist.gov/projects/crypto-transitions/timelines), except as one part of an approved hybrid. The three hybrids above are not approved ones.
- `TLS_X25519_ML_KEM_768`, `TLS_P256_ML_KEM_768` and `TLS_P384_ML_KEM_1024` are the hybrid groups of TLS 1.3, only for a TLS stack.
- `Kyber512`, `Kyber768` and `Kyber1024` are the old Kyber. They're deprecated and don't work together with ML-KEM.

## Read more

Everything else is in the [wiki](https://github.com/Zikithezikit/pykyber/wiki):

- [How it works](https://github.com/Zikithezikit/pykyber/wiki/How-it-works) and [what is inside the bytes](https://github.com/Zikithezikit/pykyber/wiki/Inside-the-bytes) of a key or a message, in pictures
- [API reference](https://github.com/Zikithezikit/pykyber/wiki/API-reference): every class, key files and errors
- [Moving from Kyber](https://github.com/Zikithezikit/pykyber/wiki/Migration), and [what to check when you upgrade](https://github.com/Zikithezikit/pykyber/wiki/Upgrading)
- [Performance](https://github.com/Zikithezikit/pykyber/wiki/Performance): all the numbers, next to two other libraries
- [Testing](https://github.com/Zikithezikit/pykyber/wiki/Testing) and [security](https://github.com/Zikithezikit/pykyber/wiki/Security-status): what was checked, and what wasn't
- [Using it in a company](https://github.com/Zikithezikit/pykyber/wiki/Using-PyKyber-in-a-company): licenses, dependencies and releases

pykyber passes the official NIST test vectors, but it hasn't been independently audited. MIT or Apache-2.0 license.
