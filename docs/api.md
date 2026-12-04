# pykyber API Reference

## ML-KEM classes

### `ML_KEM_512`, `ML_KEM_768`, `ML_KEM_1024`

ML-KEM as specified in FIPS 203. Each parameter set has the same interface with its own key sizes. `ML_KEM_768` is the set NIST recommends as the default (FIPS 203, section 8).

#### Class constants

| Constant | ML_KEM_512 | ML_KEM_768 | ML_KEM_1024 |
|----------|------------|------------|-------------|
| `PUBLIC_KEY_SIZE` | 800 | 1184 | 1568 |
| `SECRET_KEY_SIZE` | 1632 | 2400 | 3168 |
| `CIPHERTEXT_SIZE` | 768 | 1088 | 1568 |
| `SHARED_SECRET_SIZE` | 32 | 32 | 32 |
| `SEED_SIZE` | 64 | 64 | 64 |

`ALGORITHM` holds the name (`"ML-KEM-768"`).

#### `__new__(seed: Optional[bytes] = None) -> MlKemKeypair`

Generate a new keypair. Random keys come from the operating system's random generator. If `seed` is provided, it must be exactly 64 bytes, `d || z` in the notation of FIPS 203 (Algorithm 16), and the same seed always gives the same keys. The seed is as sensitive as the secret key.

```python
keypair = pykyber.ML_KEM_768()
keypair = pykyber.ML_KEM_768(seed=bytes(range(64)))
```

#### `encapsulate(public_key: bytes) -> MlKemEncapsulationResult` *(static)*

Encapsulate a shared secret using a public key without creating a keypair instance. The public key must pass the modulus check of FIPS 203 section 7.2.

```python
result = pykyber.ML_KEM_768.encapsulate(public_key)
```

#### `decapsulate(ciphertext: bytes, secret_key: bytes) -> bytes` *(static)*

Decapsulate a shared secret using ciphertext and secret key without a keypair instance. The secret key must pass the hash check of FIPS 203 section 7.3. A well-formed ciphertext that was not made for this key does not raise an error: the result is a different, pseudorandom secret (implicit rejection).

```python
ss = pykyber.ML_KEM_768.decapsulate(ciphertext, secret_key)
```

#### `from_keys(public_key: bytes, secret_key: bytes) -> MlKemKeypair` *(classmethod)*

Create a keypair object from existing key bytes. The keys are checked as FIPS 203 section 7.1 describes for a key pair from elsewhere: the section 7.2 check on `pk`, the section 7.3 check on `sk`, `pk` against the copy stored inside `sk`, and a pairwise consistency test (one encapsulation and one decapsulation with fresh randomness). A failure raises `InvalidEncapsulationKeyError`, `InvalidDecapsulationKeyError`, `KeyPairMismatchError` or `RandomnessError`.

The last 32 bytes of `sk` (`z`) cannot be checked without the seed. A corrupted `z` only changes the secret returned for an invalid ciphertext (implicit rejection).

```python
keypair = pykyber.ML_KEM_768.from_keys(pk, sk)
```

---

### `MlKemKeypair`

Returned by `ML_KEM_*()` instantiation and `from_keys()`.

#### Properties

- `algorithm`: name of the parameter set, for example `"ML-KEM-768"`
- `public_key`: raw public key bytes
- `secret_key`: raw secret key bytes
- `seed`: the 64-byte seed `d || z`, or `None` unless the keypair was generated from a seed (secret)
- `public_key_hex`: hex string
- `secret_key_hex`: hex string
- `public_key_b64`: base64 string
- `secret_key_b64`: base64 string

#### Methods

- `encapsulate() -> MlKemEncapsulationResult`: encapsulate using own public key
- `decapsulate(ciphertext: bytes) -> bytes`: decapsulate using own secret key
- `to_dict() -> dict`: `{"public_key": ..., "secret_key": ...}` (hex; the seed is not included)

#### Tuple unpacking

```python
public_key, secret_key = keypair  # __iter__ yields (pk, sk)
```

---

### `MlKemEncapsulationResult`

Returned by `encapsulate()` and static `ML_KEM_*.encapsulate()`.

#### Properties

- `algorithm`: name of the parameter set
- `ciphertext`: raw ciphertext bytes
- `shared_secret`: raw shared secret bytes (32 bytes)
- `ciphertext_hex`: hex string
- `shared_secret_hex`: hex string
- `ciphertext_b64`: base64 string
- `shared_secret_b64`: base64 string

#### Methods

- `to_dict() -> dict`: `{"ciphertext": ..., "shared_secret": ...}` (hex)

#### Tuple unpacking

```python
ciphertext, shared_secret = result  # __iter__ yields (ct, ss)
```

---

## Hybrid: `ML_KEM_768_X25519` (X-Wing)

X-Wing combines ML-KEM-768 with X25519, and the shared secret holds as long as one of the two does.

- It implements `draft-connolly-cfrg-xwing-kem-11` (the class attribute `SPEC`), an Internet-Draft. If the final RFC changes the derivation, keys and ciphertexts made by this class will not work with it.
- It does not interoperate with the TLS group `X25519MLKEM768` (RFC 10024). The key and ciphertext sizes are the same, so raw bytes cannot tell the two apart, but TLS uses the two secrets side by side and X-Wing hashes them into one.
- Only the finished 32-byte shared secret is returned.

The interface is that of `ML_KEM_768`, except for:

| Constant | ML_KEM_768_X25519 |
|----------|-------------------|
| `PUBLIC_KEY_SIZE` | 1216 (ML-KEM-768 key, then X25519 key) |
| `SECRET_KEY_SIZE` | 32 |
| `CIPHERTEXT_SIZE` | 1120 (ML-KEM-768 ciphertext, then X25519 key) |
| `SEED_SIZE` | 32 |
| `ALGORITHM` | `"X-Wing"` |
| `SPEC` | `"draft-connolly-cfrg-xwing-kem-11"` |

The secret key is a 32-byte seed, and the keys are rebuilt from it on every use, so `seed` and `secret_key` are the same bytes:

```python
keypair = pykyber.ML_KEM_768_X25519()
same = pykyber.ML_KEM_768_X25519(seed=keypair.secret_key)
assert same.public_key == keypair.public_key
```

- `encapsulate(public_key)` checks the ML-KEM part of the key (FIPS 203 section 7.2) and raises `InvalidEncapsulationKeyError` if it fails. The draft asks for no check of the X25519 part, and there is none.
- `decapsulate(ciphertext, secret_key)` never fails for inputs of the right size. A ciphertext that was not made for the key gives a different secret.
- `from_keys(public_key, secret_key)` raises `KeyPairMismatchError` if the secret key does not give that public key.

The objects are `HybridKeypair` and `HybridEncapsulationResult`, with the properties and methods of `MlKemKeypair` and `MlKemEncapsulationResult` below. Passing an `ML_KEM_*` or `Kyber*` object to this class, or a hybrid object to those, raises `AlgorithmMismatchError`.

## Hybrids on NIST curves: `ML_KEM_768_P256`, `ML_KEM_1024_P384`

ML-KEM-768 with ECDH on P-256, and ML-KEM-1024 with ECDH on P-384. They work like `ML_KEM_768_X25519`: the secret key is a 32-byte seed, and only the finished 32-byte shared secret is returned. What differs:

- They implement `draft-irtf-cfrg-concrete-hybrid-kems-04` (`SPEC`), an Internet-Draft that is still being revised. If a later version changes the derivation, keys and ciphertexts made by these classes will not work with it.
- They do not interoperate with the TLS groups `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` (RFC 10024).
- A public key and a ciphertext end in an uncompressed curve point. If it is not a point on the curve, `encapsulate` raises `InvalidEncapsulationKeyError` and `decapsulate` raises `DecapsulationError`. Any other ciphertext of the right size that was not made for the key gives a different secret.

| Constant | ML_KEM_768_P256 | ML_KEM_1024_P384 |
|----------|-----------------|------------------|
| `PUBLIC_KEY_SIZE` | 1249 (ML-KEM-768 key, then a 65-byte point) | 1665 (ML-KEM-1024 key, then a 97-byte point) |
| `SECRET_KEY_SIZE` | 32 | 32 |
| `CIPHERTEXT_SIZE` | 1153 (ML-KEM-768 ciphertext, then a 65-byte point) | 1665 (ML-KEM-1024 ciphertext, then a 97-byte point) |
| `SEED_SIZE` | 32 | 32 |
| `ALGORITHM` | `"MLKEM768-P256"` | `"MLKEM1024-P384"` |
| `SPEC` | `"draft-irtf-cfrg-concrete-hybrid-kems-04"` | the same |

The three hybrid classes do not accept each other's objects either.

A secret key is 32 bytes in all three classes, and the bytes do not say which class they belong to. Use a seed with one class only: `ML_KEM_768_X25519` and `ML_KEM_768_P256` derive the same ML-KEM-768 key from the same seed.

---

## Exceptions

### `KyberError`

Subclass of `Exception`, and the base class of every error pykyber raises on invalid input. The name predates ML-KEM and was kept so that existing `except pykyber.KyberError` blocks keep working.

Subclasses, raised by the `ML_KEM_*` classes and the hybrids:

| Exception | Raised when |
|-----------|-------------|
| `InvalidInputError` | an argument has the wrong type or length (key, ciphertext, seed) |
| `InvalidEncapsulationKeyError` | the encapsulation key fails the modulus check of FIPS 203 section 7.2, or its P-256 or P-384 point is not on the curve |
| `InvalidDecapsulationKeyError` | the decapsulation key fails the hash check of FIPS 203 section 7.3 |
| `KeyPairMismatchError` | `from_keys` is given a public key and a secret key that do not belong together |
| `RandomnessError` | the operating system random generator fails |
| `DecapsulationError` | the P-256 or P-384 point of a hybrid ciphertext is not on the curve |
| `AlgorithmMismatchError` | an object of another algorithm or parameter set is passed (also a `TypeError`) |

```python
try:
    pykyber.ML_KEM_768.encapsulate(b"too_short")
except pykyber.KyberError as e:
    print(e)
```

### `KyberDeprecationWarning`

Subclass of `DeprecationWarning`, emitted once per process on the first use of a deprecated `Kyber*` class. See [Kyber (deprecated)](#kyber-deprecated) below.

---

## Kyber (deprecated)

`Kyber512`, `Kyber768` and `Kyber1024` implement round-3 CRYSTALS-Kyber, not ML-KEM. They are deprecated in favor of `ML_KEM_512`, `ML_KEM_768` and `ML_KEM_1024`, and are kept so that existing code and data keep working: their output is byte-identical to pykyber 1.0.5. Nothing has been removed or renamed.

- The shared secrets, ciphertexts and keys of Kyber and ML-KEM are not interchangeable, even though the sizes are identical. Both sides of a connection must switch together.
- The first use of any Kyber entry point (constructor, `from_keys`, static `encapsulate` or `decapsulate`) emits one `KyberDeprecationWarning` per process. Importing pykyber does not warn, and `ML_KEM_*` never warns. Python hides `DeprecationWarning` unless it is attributed to `__main__`; run with `-W default::DeprecationWarning` to see it.
- The interface is the same as for ML-KEM, with `Keypair` and `EncapsulationResult` in place of `MlKemKeypair` and `MlKemEncapsulationResult`, no `seed` property, and an optional 64-byte `seed` argument for deterministic keys.
- The class constants have the same names and values as the ML-KEM table above, apart from `SEED_SIZE`.
- Low-level functions (private, kept for compatibility): `_generate_keypair`, `_encapsulate` and `_decapsulate` for Kyber-768, and `_keypair_{512,768,1024}`, `_encapsulate_{512,768,1024}` and `_decapsulate_{512,768,1024}`.

See the [migration guide](migration.md) for how to switch.
