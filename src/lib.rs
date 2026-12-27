// No unsafe code anywhere in the crate.
#![forbid(unsafe_code)]
// Outside tests: no panicking shortcuts, no ignored return values, and short
// functions (the limit is in clippy.toml). CI denies warnings, so these fail it.
#![warn(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::dbg_macro,
    clippy::too_many_lines,
    unused_results
)]

mod hpke;
mod hybrid;
pub mod kyber;
pub(crate) mod mlkem;
mod nistec;
mod pyhpke;
mod pyhybrid;
mod pymlkem;
mod pytls;
mod pyxwing;
mod stack;
mod symmetric;
mod tls;
mod x25519;
mod xwing;

use kyber::{
    crypto_kem_dec, crypto_kem_dec_1024, crypto_kem_dec_512, crypto_kem_enc, crypto_kem_enc_1024,
    crypto_kem_enc_512, crypto_kem_keypair, crypto_kem_keypair_1024, crypto_kem_keypair_512,
    error::KyberError, KYBER_1024_CIPHERTEXTBYTES, KYBER_1024_PUBLICKEYBYTES,
    KYBER_1024_SECRETKEYBYTES, KYBER_512_CIPHERTEXTBYTES, KYBER_512_PUBLICKEYBYTES,
    KYBER_512_SECRETKEYBYTES, KYBER_CIPHERTEXTBYTES, KYBER_PUBLICKEYBYTES, KYBER_SECRETKEYBYTES,
    KYBER_SSBYTES, KYBER_SYMBYTES,
};
use pyo3::exceptions::PyException;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use rand::rngs::SysRng;
use stack::{run_and_wipe, KEM, KYBER1024};
use zeroize::Zeroizing;

fn make_kyber_error(msg: &str) -> PyErr {
    PyException::new_err(msg.to_string())
}

/// Secret bytes (a secret key or a shared secret) on their way to Python. The
/// Python `bytes` object is built from a copy, and this Rust buffer is wiped
/// when it is dropped right after, instead of being freed with the secret in it.
/// The Python object itself cannot be wiped.
struct SecretBytes(Zeroizing<Vec<u8>>);

impl<'py> IntoPyObject<'py> for SecretBytes {
    type Target = PyBytes;
    type Output = Bound<'py, PyBytes>;
    type Error = std::convert::Infallible;

    fn into_pyobject(self, py: Python<'py>) -> Result<Self::Output, Self::Error> {
        Ok(PyBytes::new(py, &self.0))
    }
}

/// A failed OS random generator is raised as `pykyber.RandomnessError` (a
/// `KyberError` subclass), like the ML-KEM functions do. Every other error keeps
/// the plain exception the legacy functions have always raised.
fn legacy_err(error: &KyberError) -> PyErr {
    match error {
        KyberError::RandomBytesGeneration => {
            Python::attach(|py| pymlkem::to_py_err(py, KyberError::RandomBytesGeneration))
        }
        _ => make_kyber_error(&error.to_string()),
    }
}

#[pyfunction]
fn generate_keypair(seed: Option<&[u8]>) -> PyResult<(Vec<u8>, SecretBytes)> {
    if seed.is_some_and(|s| s.len() != 2 * KYBER_SYMBYTES) {
        return Err(make_kyber_error("Seed must be 64 bytes"));
    }
    let mut pk = vec![0u8; KYBER_PUBLICKEYBYTES];
    let mut sk = Zeroizing::new(vec![0u8; KYBER_SECRETKEYBYTES]);
    let seed = seed.map(|s| s.split_at(KYBER_SYMBYTES));
    run_and_wipe::<KEM, _>(|| crypto_kem_keypair(&mut pk, &mut sk, &mut SysRng, seed))
        .map(|_| (pk, SecretBytes(sk)))
        .map_err(|e| legacy_err(&e))
}

#[pyfunction]
fn generate_keypair_512(seed: Option<&[u8]>) -> PyResult<(Vec<u8>, SecretBytes)> {
    let mut rng = SysRng;
    let mut pk = vec![0u8; KYBER_512_PUBLICKEYBYTES];
    let mut sk = Zeroizing::new(vec![0u8; KYBER_512_SECRETKEYBYTES]);
    let s_opt = if let Some(s) = seed {
        if s.len() != 64 {
            return Err(make_kyber_error("Seed must be 64 bytes"));
        }
        Some((&s[..32], &s[32..]))
    } else {
        None
    };
    run_and_wipe::<KEM, _>(|| crypto_kem_keypair_512(&mut pk, &mut sk, &mut rng, s_opt))
        .map(|_| (pk, SecretBytes(sk)))
        .map_err(|e| legacy_err(&e))
}

#[pyfunction]
fn generate_keypair_1024(seed: Option<&[u8]>) -> PyResult<(Vec<u8>, SecretBytes)> {
    let mut rng = SysRng;
    let mut pk = vec![0u8; KYBER_1024_PUBLICKEYBYTES];
    let mut sk = Zeroizing::new(vec![0u8; KYBER_1024_SECRETKEYBYTES]);
    let s_opt = if let Some(s) = seed {
        if s.len() != 64 {
            return Err(make_kyber_error("Seed must be 64 bytes"));
        }
        Some((&s[..32], &s[32..]))
    } else {
        None
    };
    run_and_wipe::<KYBER1024, _>(|| crypto_kem_keypair_1024(&mut pk, &mut sk, &mut rng, s_opt))
        .map(|_| (pk, SecretBytes(sk)))
        .map_err(|e| legacy_err(&e))
}

#[pyfunction]
fn encapsulate_key(pk: &[u8]) -> PyResult<(Vec<u8>, SecretBytes)> {
    let mut ct = vec![0u8; KYBER_CIPHERTEXTBYTES];
    let mut ss = Zeroizing::new(vec![0u8; KYBER_SSBYTES]);
    run_and_wipe::<KEM, _>(|| crypto_kem_enc(&mut ct, &mut ss, pk, &mut SysRng, None))
        .map(|_| (ct, SecretBytes(ss)))
        .map_err(|e| legacy_err(&e))
}

#[pyfunction]
fn decapsulate_key(ct: &[u8], sk: &[u8]) -> PyResult<SecretBytes> {
    let mut ss = Zeroizing::new(vec![0u8; KYBER_SSBYTES]);
    run_and_wipe::<KEM, _>(|| crypto_kem_dec(&mut ss, ct, sk))
        .map(|_| SecretBytes(ss))
        .map_err(|e| make_kyber_error(&e.to_string()))
}

#[pyfunction]
fn encapsulate_key_512(pk: &[u8]) -> PyResult<(Vec<u8>, SecretBytes)> {
    if pk.len() != KYBER_512_PUBLICKEYBYTES {
        return Err(make_kyber_error(
            &KyberError::invalid_input("pk", KYBER_512_PUBLICKEYBYTES, pk.len()).to_string(),
        ));
    }
    let mut rng = SysRng;
    let mut ct = vec![0u8; KYBER_512_CIPHERTEXTBYTES];
    let mut ss = Zeroizing::new(vec![0u8; 32]);
    run_and_wipe::<KEM, _>(|| crypto_kem_enc_512(&mut ct, &mut ss, pk, &mut rng, None))
        .map(|_| (ct, SecretBytes(ss)))
        .map_err(|e| legacy_err(&e))
}

#[pyfunction]
fn encapsulate_key_1024(pk: &[u8]) -> PyResult<(Vec<u8>, SecretBytes)> {
    if pk.len() != KYBER_1024_PUBLICKEYBYTES {
        return Err(make_kyber_error(
            &KyberError::invalid_input("pk", KYBER_1024_PUBLICKEYBYTES, pk.len()).to_string(),
        ));
    }
    let mut rng = SysRng;
    let mut ct = vec![0u8; KYBER_1024_CIPHERTEXTBYTES];
    let mut ss = Zeroizing::new(vec![0u8; 32]);
    run_and_wipe::<KYBER1024, _>(|| crypto_kem_enc_1024(&mut ct, &mut ss, pk, &mut rng, None))
        .map(|_| (ct, SecretBytes(ss)))
        .map_err(|e| legacy_err(&e))
}

#[pyfunction]
fn decapsulate_key_512(ct: &[u8], sk: &[u8]) -> PyResult<SecretBytes> {
    if ct.len() != KYBER_512_CIPHERTEXTBYTES {
        return Err(make_kyber_error(
            &KyberError::invalid_input("ct", KYBER_512_CIPHERTEXTBYTES, ct.len()).to_string(),
        ));
    }
    if sk.len() != KYBER_512_SECRETKEYBYTES {
        return Err(make_kyber_error(
            &KyberError::invalid_input("sk", KYBER_512_SECRETKEYBYTES, sk.len()).to_string(),
        ));
    }
    let mut ss = Zeroizing::new(vec![0u8; 32]);
    run_and_wipe::<KEM, _>(|| crypto_kem_dec_512(&mut ss, ct, sk))
        .map(|_| SecretBytes(ss))
        .map_err(|e| make_kyber_error(&e.to_string()))
}

#[pyfunction]
fn decapsulate_key_1024(ct: &[u8], sk: &[u8]) -> PyResult<SecretBytes> {
    if ct.len() != KYBER_1024_CIPHERTEXTBYTES {
        return Err(make_kyber_error(
            &KyberError::invalid_input("ct", KYBER_1024_CIPHERTEXTBYTES, ct.len()).to_string(),
        ));
    }
    if sk.len() != KYBER_1024_SECRETKEYBYTES {
        return Err(make_kyber_error(
            &KyberError::invalid_input("sk", KYBER_1024_SECRETKEYBYTES, sk.len()).to_string(),
        ));
    }
    let mut ss = Zeroizing::new(vec![0u8; 32]);
    run_and_wipe::<KYBER1024, _>(|| crypto_kem_dec_1024(&mut ss, ct, sk))
        .map(|_| SecretBytes(ss))
        .map_err(|e| make_kyber_error(&e.to_string()))
}

#[pymodule]
mod _pykyber {
    use pyo3::prelude::*;

    /// The version this extension was compiled as (`version` in Cargo.toml).
    #[pymodule_export]
    #[allow(non_upper_case_globals)]
    const __version__: &str = env!("CARGO_PKG_VERSION");

    #[pymodule_export]
    use super::pymlkem::{
        _mlkem_1024_check_keypair, _mlkem_1024_decaps, _mlkem_1024_encaps, _mlkem_1024_keygen,
        _mlkem_512_check_keypair, _mlkem_512_decaps, _mlkem_512_encaps, _mlkem_512_keygen,
        _mlkem_768_check_keypair, _mlkem_768_decaps, _mlkem_768_encaps, _mlkem_768_keygen,
    };

    #[pymodule_export]
    use super::pyhpke::{_hpke_setup_recipient, _hpke_setup_sender, HpkeRecipient, HpkeSender};

    #[pymodule_export]
    use super::pyhybrid::{
        _ml_kem_1024_p384_check_keypair, _ml_kem_1024_p384_decaps, _ml_kem_1024_p384_encaps,
        _ml_kem_1024_p384_keygen, _ml_kem_768_p256_check_keypair, _ml_kem_768_p256_decaps,
        _ml_kem_768_p256_encaps, _ml_kem_768_p256_keygen,
    };

    #[pymodule_export]
    use super::pytls::{
        _tls_secp256r1_mlkem768_check_keypair, _tls_secp256r1_mlkem768_decaps,
        _tls_secp256r1_mlkem768_encaps, _tls_secp256r1_mlkem768_keygen,
        _tls_secp384r1_mlkem1024_check_keypair, _tls_secp384r1_mlkem1024_decaps,
        _tls_secp384r1_mlkem1024_encaps, _tls_secp384r1_mlkem1024_keygen,
        _tls_x25519_mlkem768_check_keypair, _tls_x25519_mlkem768_decaps,
        _tls_x25519_mlkem768_encaps, _tls_x25519_mlkem768_keygen,
    };

    #[pymodule_export]
    use super::pyxwing::{
        _ml_kem_768_x25519_check_keypair, _ml_kem_768_x25519_decaps, _ml_kem_768_x25519_encaps,
        _ml_kem_768_x25519_keygen,
    };

    #[pyfunction]
    pub fn _generate_keypair(seed: Option<&[u8]>) -> PyResult<(Vec<u8>, super::SecretBytes)> {
        super::generate_keypair(seed)
    }

    #[pyfunction]
    pub fn _encapsulate(pk: &[u8]) -> PyResult<(Vec<u8>, super::SecretBytes)> {
        super::encapsulate_key(pk)
    }

    #[pyfunction]
    pub fn _decapsulate(ct: &[u8], sk: &[u8]) -> PyResult<super::SecretBytes> {
        super::decapsulate_key(ct, sk)
    }

    #[pyfunction]
    pub fn _keypair_512(seed: Option<&[u8]>) -> PyResult<(Vec<u8>, super::SecretBytes)> {
        super::generate_keypair_512(seed)
    }

    #[pyfunction]
    pub fn _keypair_768(seed: Option<&[u8]>) -> PyResult<(Vec<u8>, super::SecretBytes)> {
        super::generate_keypair(seed)
    }

    #[pyfunction]
    pub fn _keypair_1024(seed: Option<&[u8]>) -> PyResult<(Vec<u8>, super::SecretBytes)> {
        super::generate_keypair_1024(seed)
    }

    #[pyfunction]
    pub fn _encapsulate_512(pk: &[u8]) -> PyResult<(Vec<u8>, super::SecretBytes)> {
        super::encapsulate_key_512(pk)
    }

    #[pyfunction]
    pub fn _encapsulate_768(pk: &[u8]) -> PyResult<(Vec<u8>, super::SecretBytes)> {
        super::encapsulate_key(pk)
    }

    #[pyfunction]
    pub fn _encapsulate_1024(pk: &[u8]) -> PyResult<(Vec<u8>, super::SecretBytes)> {
        super::encapsulate_key_1024(pk)
    }

    #[pyfunction]
    pub fn _decapsulate_512(ct: &[u8], sk: &[u8]) -> PyResult<super::SecretBytes> {
        super::decapsulate_key_512(ct, sk)
    }

    #[pyfunction]
    pub fn _decapsulate_768(ct: &[u8], sk: &[u8]) -> PyResult<super::SecretBytes> {
        super::decapsulate_key(ct, sk)
    }

    #[pyfunction]
    pub fn _decapsulate_1024(ct: &[u8], sk: &[u8]) -> PyResult<super::SecretBytes> {
        super::decapsulate_key_1024(ct, sk)
    }
}
