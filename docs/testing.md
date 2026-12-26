# Testing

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

RFC 10024 has no vectors for the TLS 1.3 groups, so the tests exchange keys with OpenSSL instead. Key exchanges with OpenSSL 3.5.5's own implementation of the three groups agree in both directions (checked on 2026-12-04; the test is `python/tests/test_tls_hybrid_groups.py`). HPKE messages pass in both directions with the `cryptography` package, for the four of the six KEMs that it has. The X-Wing and hybrid-KEM drafts' own vectors run too, as do a comparison with the RustCrypto `ml-kem` crate and 9 vectors that pin the output of the deprecated Kyber classes to version 1.0.5.

The vector files are not in the repository. `scripts/fetch_vectors.py` downloads them from the commits (for the RFC and the X-Wing draft text, the URLs) pinned in `tests/vectors/manifest.json` and refuses a file whose SHA-256 differs. To run them yourself:

```bash
python scripts/fetch_vectors.py
cargo test --lib -- acvp wycheproof cctv
maturin develop && pytest python/tests
```

Passing vectors show that the outputs are right. They say nothing about timing, and the code has not been independently audited: see [security.md](security.md).
