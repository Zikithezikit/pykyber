//! PyO3 glue for HPKE (`crate::hpke`): the two setup functions and the two
//! context classes, with the suite named by the identifiers of RFC 9180 and
//! draft-ietf-hpke-pq-05. The keys, nonces and exporter secret of a context
//! stay in Rust and are wiped when Python drops it (what a call leaves on
//! the stack is wiped by `crate::stack`); plaintexts and exported secrets reach
//! Python as `bytes`, which cannot be wiped.

use crate::hpke::{HpkeError, Kem, RecipientContext, SenderContext, Suite};
use crate::pyhybrid::to_py as kem_error;
use crate::pymlkem::py_err;
use crate::stack::{run_and_wipe, HPKE_MESSAGE, KEM};
use crate::symmetric::{Aead, Kdf, SymmetricError};
use pyo3::prelude::*;
use pyo3::types::PyBytes;

fn to_py(py: Python<'_>, error: HpkeError) -> PyErr {
    let (class, message) = match error {
        HpkeError::Kem(error) => return kem_error(py, error),
        HpkeError::Open => (
            "OpenError",
            "HPKE open failed: the ciphertext does not authenticate under this context and aad",
        ),
        HpkeError::MessageLimitReached => (
            "MessageLimitReachedError",
            "This HPKE context has used all of its sequence numbers",
        ),
        HpkeError::ExportOnly => (
            "InvalidInputError",
            "A context of the export-only AEAD has no seal or open",
        ),
        HpkeError::Symmetric(SymmetricError::OutputTooLong) => (
            "InvalidInputError",
            "An HPKE export is at most 255 times the hash size of the KDF",
        ),
        HpkeError::Symmetric(_) => (
            "InvalidInputError",
            "The AEAD refused the message: it is over the AEAD's length limit",
        ),
    };
    py_err(py, class, message)
}

/// The suite with these identifiers, or `InvalidInputError`.
fn suite(py: Python<'_>, kem: u16, kdf: u16, aead: u16) -> PyResult<Suite> {
    match (Kem::from_id(kem), Kdf::from_id(kdf), Aead::from_id(aead)) {
        (Some(kem), Some(kdf), Some(aead)) => Ok(Suite { kem, kdf, aead }),
        _ => Err(py_err(
            py,
            "InvalidInputError",
            &format!("No HPKE suite with the identifiers {kem:#06x}, {kdf:#06x}, {aead:#06x}"),
        )),
    }
}

/// The sender's context of RFC 9180 section 5.2: seal and export.
#[pyclass(module = "pykyber._pykyber", name = "_HpkeSender")]
pub struct HpkeSender(SenderContext);

#[pymethods]
impl HpkeSender {
    fn seal<'py>(
        &mut self,
        py: Python<'py>,
        aad: &[u8],
        plaintext: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let context = &mut self.0;
        let ciphertext = py
            .detach(|| run_and_wipe::<HPKE_MESSAGE, _>(|| context.seal(aad, plaintext)))
            .map_err(|e| to_py(py, e))?;
        Ok(PyBytes::new(py, &ciphertext))
    }

    fn export<'py>(
        &self,
        py: Python<'py>,
        exporter_context: &[u8],
        length: usize,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let secret = py
            .detach(|| run_and_wipe::<HPKE_MESSAGE, _>(|| self.0.export(exporter_context, length)))
            .map_err(|e| to_py(py, e))?;
        Ok(PyBytes::new(py, &secret))
    }
}

/// The recipient's context of RFC 9180 section 5.2: open and export.
#[pyclass(module = "pykyber._pykyber", name = "_HpkeRecipient")]
pub struct HpkeRecipient(RecipientContext);

#[pymethods]
impl HpkeRecipient {
    fn open<'py>(
        &mut self,
        py: Python<'py>,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let context = &mut self.0;
        let plaintext = py
            .detach(|| run_and_wipe::<HPKE_MESSAGE, _>(|| context.open(aad, ciphertext)))
            .map_err(|e| to_py(py, e))?;
        Ok(PyBytes::new(py, &plaintext))
    }

    fn export<'py>(
        &self,
        py: Python<'py>,
        exporter_context: &[u8],
        length: usize,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let secret = py
            .detach(|| run_and_wipe::<HPKE_MESSAGE, _>(|| self.0.export(exporter_context, length)))
            .map_err(|e| to_py(py, e))?;
        Ok(PyBytes::new(py, &secret))
    }
}

/// SetupBaseS (RFC 9180 section 5.1.1): `(enc, context)`.
#[pyfunction]
pub fn _hpke_setup_sender<'py>(
    py: Python<'py>,
    kem: u16,
    kdf: u16,
    aead: u16,
    pk: &[u8],
    info: &[u8],
) -> PyResult<(Bound<'py, PyBytes>, HpkeSender)> {
    let suite = suite(py, kem, kdf, aead)?;
    let (enc, context) = py
        .detach(|| run_and_wipe::<KEM, _>(|| suite.setup_sender(pk, info)))
        .map_err(|e| to_py(py, e))?;
    Ok((PyBytes::new(py, &enc), HpkeSender(context)))
}

/// SetupBaseR (RFC 9180 section 5.1.1), with the KEM's own secret key.
#[pyfunction]
pub fn _hpke_setup_recipient(
    py: Python<'_>,
    kem: u16,
    kdf: u16,
    aead: u16,
    enc: &[u8],
    sk: &[u8],
    info: &[u8],
) -> PyResult<HpkeRecipient> {
    let suite = suite(py, kem, kdf, aead)?;
    let context = py
        .detach(|| run_and_wipe::<KEM, _>(|| suite.setup_recipient(enc, sk, info)))
        .map_err(|e| to_py(py, e))?;
    Ok(HpkeRecipient(context))
}
