# Performance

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

All nine rows are from the run of 2026-12-05 described below, with pykyber 3.2.0. The published 3.5.4 was timed the same way on 2026-12-26, on the same machine with free-threaded Python 3.14.7: a key pair, an encapsulation and a decapsulation together took the same time as before in every class, within about 3 percent. The chart shows the three ML-KEM classes. In a TLS group the server's step (encapsulation) does two curve multiplications, one for its own key share and one for the shared secret, and the client's step (decapsulation) does one.

![ML-KEM time per operation](../performance-tests/latency.png)

## Compared with other libraries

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

Measured on 2026-12-05 on an Intel Core i7-7700 (Linux, Python 3.14.4) with pykyber 3.2.0, liboqs-python 0.16.0.2 on liboqs 0.16.0, and kyber-py 1.2.0. liboqs was built from source with the options liboqs-python picks, a release build with its x86_64-optimized ML-KEM code enabled; pykyber has no platform-specific code. One machine, one run. The numbers are in [results.json](../performance-tests/results.json), and `performance-tests/benchmark.py` says how to repeat them.
