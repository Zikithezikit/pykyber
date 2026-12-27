//! PyO3 glue for the NIST-curve hybrids (`crate::hybrid`): the same four
//! functions as one ML-KEM parameter set in `pymlkem`, per KEM.
//!
//! The secret key that reaches Python is the 32-byte seed. The expanded
//! ML-KEM key, the private scalar and the two component secrets stay in Rust.

use crate::hybrid::{HybridError, MlKem1024P384, MlKem768P256};
use crate::pymlkem::{py_err, to_py_err, BytesPair};
use crate::stack::{run_and_wipe, KEM};
use pyo3::prelude::*;
use pyo3::types::PyBytes;

/// The Python exception for `error`. The curve cases reuse the classes of
/// the matching ML-KEM failures, with their own message.
pub(crate) fn to_py(py: Python<'_>, error: HybridError) -> PyErr {
    let (class, message) = match error {
        HybridError::Kem(error) => return to_py_err(py, error),
        HybridError::EncapsulationKeyPoint => (
            "InvalidEncapsulationKeyError",
            "Invalid encapsulation key: the curve part is not a point on the curve",
        ),
        HybridError::CiphertextPoint => (
            "DecapsulationError",
            "Invalid ciphertext: the curve part is not a point on the curve",
        ),
        HybridError::UnusableSeed => (
            "InvalidDecapsulationKeyError",
            "Invalid secret key: no private scalar can be derived from this seed",
        ),
    };
    py_err(py, class, message)
}

/// The four `#[pyfunction]`s of one KEM.
macro_rules! hybrid_kem {
    ($keygen:ident, $encaps:ident, $decaps:ident, $check:ident, $kem:ty) => {
        /// `(pk, sk)`: from the seed `sk` when there is one, and from the OS
        /// generator otherwise.
        #[pyfunction]
        #[pyo3(signature = (seed=None))]
        pub fn $keygen<'py>(py: Python<'py>, seed: Option<&[u8]>) -> PyResult<BytesPair<'py>> {
            match seed {
                Some(seed) => {
                    let pk = py
                        .detach(|| run_and_wipe::<KEM, _>(|| <$kem>::public_key(seed)))
                        .map_err(|e| to_py(py, e))?;
                    Ok((PyBytes::new(py, &pk), PyBytes::new(py, seed)))
                }
                None => {
                    let (pk, sk) = py
                        .detach(|| run_and_wipe::<KEM, _>(<$kem>::keygen))
                        .map_err(|e| to_py(py, e))?;
                    Ok((PyBytes::new(py, &pk), PyBytes::new(py, &sk[..])))
                }
            }
        }

        /// `(ct, ss)`: ciphertext first, like the other families.
        #[pyfunction]
        pub fn $encaps<'py>(py: Python<'py>, pk: &[u8]) -> PyResult<BytesPair<'py>> {
            let (shared_secret, ciphertext) = py
                .detach(|| run_and_wipe::<KEM, _>(|| <$kem>::encaps(pk)))
                .map_err(|e| to_py(py, e))?;
            Ok((
                PyBytes::new(py, &ciphertext),
                PyBytes::new(py, &shared_secret[..]),
            ))
        }

        #[pyfunction]
        pub fn $decaps<'py>(
            py: Python<'py>,
            ciphertext: &[u8],
            sk: &[u8],
        ) -> PyResult<Bound<'py, PyBytes>> {
            let shared_secret = py
                .detach(|| run_and_wipe::<KEM, _>(|| <$kem>::decaps(ciphertext, sk)))
                .map_err(|e| to_py(py, e))?;
            Ok(PyBytes::new(py, &shared_secret[..]))
        }

        /// Raises `KeyPairMismatchError` unless `pk` is the public key of
        /// the seed `sk`.
        #[pyfunction]
        pub fn $check(py: Python<'_>, pk: &[u8], sk: &[u8]) -> PyResult<()> {
            py.detach(|| run_and_wipe::<KEM, _>(|| <$kem>::check_keypair(pk, sk)))
                .map_err(|e| to_py(py, e))
        }
    };
}

hybrid_kem!(
    _ml_kem_768_p256_keygen,
    _ml_kem_768_p256_encaps,
    _ml_kem_768_p256_decaps,
    _ml_kem_768_p256_check_keypair,
    MlKem768P256
);
hybrid_kem!(
    _ml_kem_1024_p384_keygen,
    _ml_kem_1024_p384_encaps,
    _ml_kem_1024_p384_decaps,
    _ml_kem_1024_p384_check_keypair,
    MlKem1024P384
);
