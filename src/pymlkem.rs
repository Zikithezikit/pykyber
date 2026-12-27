//! PyO3 glue for ML-KEM: one keygen, encaps and decaps function per parameter
//! set, calling the public functions of `crate::mlkem::kem`. The `acvp`
//! feature and `kem::acvp` are never used here (FIPS 203 section 3.3).
//!
//! Every `KyberError` becomes an instance of a Python subclass of
//! `pykyber.KyberError`, looked up by name in `pykyber._error` when the error
//! is raised. Secrets reach Python as `bytes` built straight from the Rust
//! slice, so the only copy besides the zeroized Rust one is the Python object,
//! which cannot be wiped.

use crate::kyber::error::KyberError;
use crate::kyber::params::KYBER_SYMBYTES;
use crate::mlkem::kem;
use crate::mlkem::params::{MlKem1024, MlKem512, MlKem768};
use crate::stack::{run_and_wipe, KEM};
use pyo3::prelude::*;
use pyo3::types::PyBytes;

/// Python module that defines the exception classes.
const ERROR_MODULE: &str = "pykyber._error";
/// The seed is `d || z`, 32 bytes each (FIPS 203 Algorithm 19, steps 1-2).
const SEED_BYTES: usize = 2 * KYBER_SYMBYTES;

/// Name of the `KyberError` subclass in `ERROR_MODULE` for `error`.
fn error_class(error: &KyberError) -> &'static str {
    match error {
        KyberError::InvalidInput { .. } => "InvalidInputError",
        KyberError::Decapsulation => "DecapsulationError",
        KyberError::RandomBytesGeneration => "RandomnessError",
        KyberError::InvalidEncapsulationKey => "InvalidEncapsulationKeyError",
        KyberError::InvalidDecapsulationKey => "InvalidDecapsulationKeyError",
        KyberError::KeyPairMismatch => "KeyPairMismatchError",
    }
}

/// An instance of the exception `class` of `ERROR_MODULE` with `message`.
pub(crate) fn py_err(py: Python<'_>, class: &str, message: &str) -> PyErr {
    py.import(ERROR_MODULE)
        .and_then(|module| module.getattr(class))
        .and_then(|class| class.call1((message,)))
        .map_or_else(|failure| failure, PyErr::from_value)
}

pub(crate) fn to_py_err(py: Python<'_>, error: KyberError) -> PyErr {
    py_err(py, error_class(&error), &error.to_string())
}

/// Split the 64-byte seed into `(d, z)`.
fn split_seed(seed: &[u8]) -> Result<(&[u8; KYBER_SYMBYTES], &[u8; KYBER_SYMBYTES]), KyberError> {
    let wrong_size = || KyberError::invalid_input("seed", SEED_BYTES, seed.len());
    if seed.len() != SEED_BYTES {
        return Err(wrong_size());
    }
    let (d, z) = seed.split_at(KYBER_SYMBYTES);
    Ok((
        d.try_into().map_err(|_| wrong_size())?,
        z.try_into().map_err(|_| wrong_size())?,
    ))
}

pub(crate) type BytesPair<'py> = (Bound<'py, PyBytes>, Bound<'py, PyBytes>);
type BytesTriple<'py> = (
    Bound<'py, PyBytes>,
    Bound<'py, PyBytes>,
    Bound<'py, PyBytes>,
);

/// `(ek, dk, seed)`, from the seed when there is one and from a seed drawn
/// from the OS generator otherwise. The seed is returned so that the caller
/// can keep it, as RFC 9935 section 7 recommends.
fn keygen<'py, const K: usize>(py: Python<'py>, seed: Option<&[u8]>) -> PyResult<BytesTriple<'py>> {
    let triple = |ek: &[u8], dk: &[u8], seed: &[u8]| {
        (
            PyBytes::new(py, ek),
            PyBytes::new(py, dk),
            PyBytes::new(py, seed),
        )
    };
    match seed {
        Some(seed) => {
            let (d, z) = split_seed(seed).map_err(|e| to_py_err(py, e))?;
            let (ek, dk) =
                py.detach(|| run_and_wipe::<KEM, _>(|| kem::keygen_from_seed::<K>(d, z)));
            Ok(triple(&ek, &dk, seed))
        }
        None => {
            let ((ek, dk), seed) = py
                .detach(|| run_and_wipe::<KEM, _>(kem::keygen::<K>))
                .map_err(|e| to_py_err(py, e))?;
            Ok(triple(&ek, &dk, &seed[..]))
        }
    }
}

/// `(c, K)`: ciphertext first, like the legacy functions.
fn encaps<'py, const K: usize>(py: Python<'py>, ek: &[u8]) -> PyResult<BytesPair<'py>> {
    let (shared_secret, ciphertext) = py
        .detach(|| run_and_wipe::<KEM, _>(|| kem::encaps::<K>(ek)))
        .map_err(|e| to_py_err(py, e))?;
    Ok((
        PyBytes::new(py, &ciphertext),
        PyBytes::new(py, &shared_secret[..]),
    ))
}

fn decaps<'py, const K: usize>(
    py: Python<'py>,
    ciphertext: &[u8],
    dk: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let shared_secret = py
        .detach(|| run_and_wipe::<KEM, _>(|| kem::decaps::<K>(dk, ciphertext)))
        .map_err(|e| to_py_err(py, e))?;
    Ok(PyBytes::new(py, &shared_secret[..]))
}

/// Returns nothing: the secrets of the pairwise check never leave Rust.
fn check_keypair<const K: usize>(py: Python<'_>, ek: &[u8], dk: &[u8]) -> PyResult<()> {
    py.detach(|| run_and_wipe::<KEM, _>(|| kem::check_keypair::<K>(ek, dk)))
        .map_err(|e| to_py_err(py, e))
}

/// The four `#[pyfunction]`s of one parameter set.
macro_rules! parameter_set {
    ($keygen:ident, $encaps:ident, $decaps:ident, $check:ident, $params:ty) => {
        #[pyfunction]
        #[pyo3(signature = (seed=None))]
        pub fn $keygen<'py>(py: Python<'py>, seed: Option<&[u8]>) -> PyResult<BytesTriple<'py>> {
            keygen::<{ <$params>::K }>(py, seed)
        }

        #[pyfunction]
        pub fn $encaps<'py>(py: Python<'py>, ek: &[u8]) -> PyResult<BytesPair<'py>> {
            encaps::<{ <$params>::K }>(py, ek)
        }

        #[pyfunction]
        pub fn $decaps<'py>(
            py: Python<'py>,
            ciphertext: &[u8],
            dk: &[u8],
        ) -> PyResult<Bound<'py, PyBytes>> {
            decaps::<{ <$params>::K }>(py, ciphertext, dk)
        }

        #[pyfunction]
        pub fn $check(py: Python<'_>, ek: &[u8], dk: &[u8]) -> PyResult<()> {
            check_keypair::<{ <$params>::K }>(py, ek, dk)
        }
    };
}

parameter_set!(
    _mlkem_512_keygen,
    _mlkem_512_encaps,
    _mlkem_512_decaps,
    _mlkem_512_check_keypair,
    MlKem512
);
parameter_set!(
    _mlkem_768_keygen,
    _mlkem_768_encaps,
    _mlkem_768_decaps,
    _mlkem_768_check_keypair,
    MlKem768
);
parameter_set!(
    _mlkem_1024_keygen,
    _mlkem_1024_encaps,
    _mlkem_1024_decaps,
    _mlkem_1024_check_keypair,
    MlKem1024
);
