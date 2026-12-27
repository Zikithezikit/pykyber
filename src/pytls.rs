//! PyO3 glue for the TLS 1.3 hybrid groups (`crate::tls`): four functions
//! per group, shaped like those of the hybrid KEMs in `pyhybrid`.
//!
//! In the names below `pk` is the client share, `ciphertext` the server
//! share and `sk` the client's private state. The shared secret that reaches
//! Python is the raw concatenation of RFC 10024 section 4.3.

use crate::pymlkem::{py_err, to_py_err, BytesPair};
use crate::stack::{run_and_wipe, KEM};
use crate::tls::{SecP256r1MlKem768, SecP384r1MlKem1024, TlsError, X25519MlKem768};
use pyo3::prelude::*;
use pyo3::types::PyBytes;

/// The key share an operation was given. It decides which exception a bad
/// curve part raises: the classes of the matching ML-KEM failures.
#[derive(Clone, Copy)]
enum Given {
    ClientShare,
    ServerShare,
}

/// The Python exception for `error`.
fn to_py(py: Python<'_>, error: TlsError, given: Given) -> PyErr {
    let (class, share) = match given {
        Given::ClientShare => ("InvalidEncapsulationKeyError", "client share"),
        Given::ServerShare => ("DecapsulationError", "server share"),
    };
    match error {
        TlsError::Kem(error) => to_py_err(py, error),
        TlsError::SharePoint => py_err(
            py,
            class,
            &format!("Invalid {share}: the curve part is not a point on the curve"),
        ),
        TlsError::ZeroSharedSecret => py_err(
            py,
            class,
            &format!("Invalid {share}: the X25519 shared secret is all zero"),
        ),
        TlsError::PrivateKey => py_err(
            py,
            "InvalidDecapsulationKeyError",
            "Invalid secret key: the curve part is not a private key of the curve",
        ),
    }
}

/// The four `#[pyfunction]`s of one group.
macro_rules! tls_group {
    ($keygen:ident, $encaps:ident, $decaps:ident, $check:ident, $group:ty) => {
        /// `(pk, sk)` from the OS generator.
        #[pyfunction]
        pub fn $keygen<'py>(py: Python<'py>) -> PyResult<BytesPair<'py>> {
            let (pk, sk) = py
                .detach(|| run_and_wipe::<KEM, _>(<$group>::keygen))
                .map_err(|e| to_py(py, e, Given::ClientShare))?;
            Ok((PyBytes::new(py, &pk), PyBytes::new(py, &sk[..])))
        }

        /// `(ct, ss)`: the server share first, like the other families.
        #[pyfunction]
        pub fn $encaps<'py>(py: Python<'py>, pk: &[u8]) -> PyResult<BytesPair<'py>> {
            let (shared_secret, ciphertext) = py
                .detach(|| run_and_wipe::<KEM, _>(|| <$group>::encaps(pk)))
                .map_err(|e| to_py(py, e, Given::ClientShare))?;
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
                .detach(|| run_and_wipe::<KEM, _>(|| <$group>::decaps(ciphertext, sk)))
                .map_err(|e| to_py(py, e, Given::ServerShare))?;
            Ok(PyBytes::new(py, &shared_secret[..]))
        }

        /// Raises `KeyPairMismatchError` unless `pk` is the client share of
        /// the private state `sk`.
        #[pyfunction]
        pub fn $check(py: Python<'_>, pk: &[u8], sk: &[u8]) -> PyResult<()> {
            py.detach(|| run_and_wipe::<KEM, _>(|| <$group>::check_keypair(pk, sk)))
                .map_err(|e| to_py(py, e, Given::ClientShare))
        }
    };
}

tls_group!(
    _tls_x25519_mlkem768_keygen,
    _tls_x25519_mlkem768_encaps,
    _tls_x25519_mlkem768_decaps,
    _tls_x25519_mlkem768_check_keypair,
    X25519MlKem768
);
tls_group!(
    _tls_secp256r1_mlkem768_keygen,
    _tls_secp256r1_mlkem768_encaps,
    _tls_secp256r1_mlkem768_decaps,
    _tls_secp256r1_mlkem768_check_keypair,
    SecP256r1MlKem768
);
tls_group!(
    _tls_secp384r1_mlkem1024_keygen,
    _tls_secp384r1_mlkem1024_encaps,
    _tls_secp384r1_mlkem1024_decaps,
    _tls_secp384r1_mlkem1024_check_keypair,
    SecP384r1MlKem1024
);
