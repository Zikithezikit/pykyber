//! PyO3 glue for X-Wing (`crate::xwing`): the same four functions as one
//! ML-KEM parameter set in `pymlkem`, with the same error mapping.
//!
//! The secret key that reaches Python is the 32-byte seed. The expanded
//! ML-KEM and X25519 keys and the two component secrets stay in Rust.

use crate::pymlkem::{to_py_err, BytesPair};
use crate::stack::{run_and_wipe, KEM};
use crate::xwing;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

/// `(pk, sk)`: from the seed `sk` when there is one, and from the OS
/// generator otherwise.
#[pyfunction]
#[pyo3(signature = (seed=None))]
pub fn _ml_kem_768_x25519_keygen<'py>(
    py: Python<'py>,
    seed: Option<&[u8]>,
) -> PyResult<BytesPair<'py>> {
    match seed {
        Some(seed) => {
            let pk = py
                .detach(|| run_and_wipe::<KEM, _>(|| xwing::public_key(seed)))
                .map_err(|e| to_py_err(py, e))?;
            Ok((PyBytes::new(py, &pk), PyBytes::new(py, seed)))
        }
        None => {
            let (pk, sk) = py
                .detach(|| run_and_wipe::<KEM, _>(xwing::keygen))
                .map_err(|e| to_py_err(py, e))?;
            Ok((PyBytes::new(py, &pk), PyBytes::new(py, &sk[..])))
        }
    }
}

/// `(ct, ss)`: ciphertext first, like the other families.
#[pyfunction]
pub fn _ml_kem_768_x25519_encaps<'py>(py: Python<'py>, pk: &[u8]) -> PyResult<BytesPair<'py>> {
    let (shared_secret, ciphertext) = py
        .detach(|| run_and_wipe::<KEM, _>(|| xwing::encaps(pk)))
        .map_err(|e| to_py_err(py, e))?;
    Ok((
        PyBytes::new(py, &ciphertext),
        PyBytes::new(py, &shared_secret[..]),
    ))
}

#[pyfunction]
pub fn _ml_kem_768_x25519_decaps<'py>(
    py: Python<'py>,
    ciphertext: &[u8],
    sk: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let shared_secret = py
        .detach(|| run_and_wipe::<KEM, _>(|| xwing::decaps(ciphertext, sk)))
        .map_err(|e| to_py_err(py, e))?;
    Ok(PyBytes::new(py, &shared_secret[..]))
}

/// Raises `KeyPairMismatchError` unless `pk` is the public key of the seed `sk`.
#[pyfunction]
pub fn _ml_kem_768_x25519_check_keypair(py: Python<'_>, pk: &[u8], sk: &[u8]) -> PyResult<()> {
    py.detach(|| run_and_wipe::<KEM, _>(|| xwing::check_keypair(pk, sk)))
        .map_err(|e| to_py_err(py, e))
}
