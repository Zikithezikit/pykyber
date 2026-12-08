//! HPKE (RFC 9180) in base mode for the KEMs of this crate, with the KEM
//! identifiers of draft-ietf-hpke-pq-05: ML-KEM-512, -768 and -1024
//! (section 3), MLKEM768-P256, MLKEM1024-P384 and MLKEM768-X25519, which
//! is X-Wing (section 4). Issue #150.
//!
//! The KEMs are this crate's own; the KDF and the AEAD come from
//! `src/symmetric.rs`. Only mode_base is here: the PSK mode needs a
//! pre-shared key we have no API for, and the authenticated modes are not
//! defined for these KEMs (draft section 7.2). DeriveKeyPair is not here
//! either: key pairs come from the KEM classes.
//!
//! The private key the recipient passes is the KEM's own secret key: the
//! expanded decapsulation key for ML-KEM, which is what the draft's Decap
//! expands its 64-byte seed to (section 3), and the 32-byte seed for the
//! hybrids, which is the draft's skR (section 4).

// Nothing calls this before the Python bindings (issue #150, next PR) are in.
#![allow(dead_code)]

use crate::hybrid::{HybridError, MlKem1024P384, MlKem768P256};
use crate::kyber::error::KyberError;
use crate::mlkem::kem::{self, SharedSecret};
use crate::mlkem::params::{MlKem1024, MlKem512, MlKem768};
use crate::symmetric::{Aead, Kdf, SymmetricError};
use crate::xwing;
use rand::rngs::SysRng;
use rand_core::TryCryptoRng;
use zeroize::Zeroizing;

/// The prefix of every labeled input (RFC 9180 section 4).
const VERSION_LABEL: &[u8] = b"HPKE-v1";
/// The prefix of suite_id (RFC 9180 section 5.1).
const SUITE_LABEL: &[u8] = b"HPKE";
/// mode_base (RFC 9180 table 1).
const MODE_BASE: u8 = 0x00;
/// default_psk and default_psk_id (RFC 9180 section 5.1), both empty.
const DEFAULT_PSK: &[u8] = b"";
const DEFAULT_PSK_ID: &[u8] = b"";

/// Why an HPKE operation failed.
#[derive(Debug, PartialEq)]
pub(crate) enum HpkeError {
    /// The KEM refused a key or `enc` (EncapError or DecapError), or the
    /// random generator failed.
    Kem(HybridError),
    /// Seal or Open on a context of the export-only AEAD (RFC 9180 section 5.3).
    ExportOnly,
    /// OpenError: the ciphertext does not authenticate (RFC 9180 section 5.2).
    Open,
    /// MessageLimitReachedError: the sequence number is used up (section 5.2).
    MessageLimitReached,
    /// An export over 255 * Nh bytes (section 5.3), or a message over the
    /// AEAD's limit.
    Symmetric(SymmetricError),
}

impl From<HybridError> for HpkeError {
    fn from(error: HybridError) -> Self {
        HpkeError::Kem(error)
    }
}

impl From<KyberError> for HpkeError {
    fn from(error: KyberError) -> Self {
        HpkeError::Kem(HybridError::Kem(error))
    }
}

impl From<SymmetricError> for HpkeError {
    fn from(error: SymmetricError) -> Self {
        HpkeError::Symmetric(error)
    }
}

/// The KEMs of draft-ietf-hpke-pq-05 sections 8.1 and 8.2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kem {
    MlKem512,
    MlKem768,
    MlKem1024,
    MlKem768P256,
    MlKem1024P384,
    MlKem768X25519,
}

impl Kem {
    const ALL: [Kem; 6] = [
        Kem::MlKem512,
        Kem::MlKem768,
        Kem::MlKem1024,
        Kem::MlKem768P256,
        Kem::MlKem1024P384,
        Kem::MlKem768X25519,
    ];

    /// The identifier of draft-ietf-hpke-pq-05 sections 8.1 and 8.2.
    pub(crate) const fn id(self) -> u16 {
        match self {
            Kem::MlKem512 => 0x0040,
            Kem::MlKem768 => 0x0041,
            Kem::MlKem1024 => 0x0042,
            Kem::MlKem768P256 => 0x0050,
            Kem::MlKem1024P384 => 0x0051,
            Kem::MlKem768X25519 => 0x647a,
        }
    }

    /// The KEM with the identifier `id`, if we have it.
    pub(crate) fn from_id(id: u16) -> Option<Self> {
        Kem::ALL.into_iter().find(|kem| kem.id() == id)
    }

    /// Encap(pkR) with the generator as a parameter. Each KEM checks the key
    /// before it draws randomness, and draws it in the order of its
    /// derandomized form, which the draft's `ikmE` follows.
    fn encap_with<R: TryCryptoRng>(
        self,
        pk: &[u8],
        rng: &mut R,
    ) -> Result<(SharedSecret, Vec<u8>), HpkeError> {
        Ok(match self {
            Kem::MlKem512 => kem::encaps_with::<{ MlKem512::K }, R>(pk, rng)?,
            Kem::MlKem768 => kem::encaps_with::<{ MlKem768::K }, R>(pk, rng)?,
            Kem::MlKem1024 => kem::encaps_with::<{ MlKem1024::K }, R>(pk, rng)?,
            Kem::MlKem768P256 => MlKem768P256::encaps_with(pk, rng)?,
            Kem::MlKem1024P384 => MlKem1024P384::encaps_with(pk, rng)?,
            Kem::MlKem768X25519 => xwing::encaps_with(pk, rng)?,
        })
    }

    /// Decap(enc, skR), with the KEM's own secret key (see the module notes).
    fn decap(self, enc: &[u8], sk: &[u8]) -> Result<SharedSecret, HpkeError> {
        Ok(match self {
            Kem::MlKem512 => kem::decaps::<{ MlKem512::K }>(sk, enc)?,
            Kem::MlKem768 => kem::decaps::<{ MlKem768::K }>(sk, enc)?,
            Kem::MlKem1024 => kem::decaps::<{ MlKem1024::K }>(sk, enc)?,
            Kem::MlKem768P256 => MlKem768P256::decaps(enc, sk)?,
            Kem::MlKem1024P384 => MlKem1024P384::decaps(enc, sk)?,
            Kem::MlKem768X25519 => xwing::decaps(enc, sk)?,
        })
    }
}

/// An HPKE ciphersuite: a KEM, a KDF and an AEAD.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Suite {
    pub(crate) kem: Kem,
    pub(crate) kdf: Kdf,
    pub(crate) aead: Aead,
}

impl Suite {
    fn schedule(self) -> Schedule {
        Schedule::new(self.kem.id(), self.kdf, self.aead)
    }

    /// SetupBaseS (RFC 9180 section 5.1.1): `enc` and the sender's context.
    pub(crate) fn setup_sender(
        self,
        pk: &[u8],
        info: &[u8],
    ) -> Result<(Vec<u8>, SenderContext), HpkeError> {
        self.setup_sender_with(pk, info, &mut SysRng)
    }

    /// SetupBaseS with the generator as a parameter, so the draft's vectors
    /// run through the same code.
    fn setup_sender_with<R: TryCryptoRng>(
        self,
        pk: &[u8],
        info: &[u8],
        rng: &mut R,
    ) -> Result<(Vec<u8>, SenderContext), HpkeError> {
        // shared_secret, enc = Encap(pkR)
        let (shared_secret, enc) = self.kem.encap_with(pk, rng)?;
        let context = self.schedule().key_schedule(&shared_secret[..], info)?;
        Ok((enc, SenderContext(context)))
    }

    /// SetupBaseR (RFC 9180 section 5.1.1): the recipient's context.
    pub(crate) fn setup_recipient(
        self,
        enc: &[u8],
        sk: &[u8],
        info: &[u8],
    ) -> Result<RecipientContext, HpkeError> {
        // shared_secret = Decap(enc, skR)
        let shared_secret = self.kem.decap(enc, sk)?;
        let context = self.schedule().key_schedule(&shared_secret[..], info)?;
        Ok(RecipientContext(context))
    }
}

/// What the key schedule and the contexts use of a suite. The KEM appears
/// only through its identifier in suite_id, so the RFC 9180 vectors, whose
/// KEMs we do not have, can check this part.
struct Schedule {
    /// suite_id = concat("HPKE", I2OSP(kem_id, 2), I2OSP(kdf_id, 2),
    /// I2OSP(aead_id, 2)) (RFC 9180 section 5.1).
    suite_id: Vec<u8>,
    kdf: Kdf,
    aead: Aead,
}

impl Schedule {
    fn new(kem_id: u16, kdf: Kdf, aead: Aead) -> Self {
        let suite_id = [
            SUITE_LABEL,
            &kem_id.to_be_bytes(),
            &kdf.id().to_be_bytes(),
            &aead.id().to_be_bytes(),
        ]
        .concat();
        Schedule {
            suite_id,
            kdf,
            aead,
        }
    }

    /// LabeledExtract (RFC 9180 section 4):
    /// Extract(salt, concat("HPKE-v1", suite_id, label, ikm)).
    fn labeled_extract(
        &self,
        salt: &[u8],
        label: &[u8],
        ikm: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, HpkeError> {
        let labeled_ikm = [VERSION_LABEL, &self.suite_id, label, ikm];
        Ok(self.kdf.extract(salt, &labeled_ikm)?)
    }

    /// LabeledExpand (RFC 9180 section 4): Expand(prk, concat(I2OSP(L, 2),
    /// "HPKE-v1", suite_id, label, info), L).
    fn labeled_expand(
        &self,
        prk: &[u8],
        label: &[u8],
        info: &[u8],
        length: usize,
    ) -> Result<Zeroizing<Vec<u8>>, HpkeError> {
        let encoded_length = u16::try_from(length)
            .map_err(|_| SymmetricError::OutputTooLong)?
            .to_be_bytes();
        let labeled_info = [&encoded_length, VERSION_LABEL, &self.suite_id, label, info];
        Ok(self.kdf.expand(prk, &labeled_info, length)?)
    }

    /// KeySchedule (RFC 9180 section 5.1) for mode_base, with the default
    /// psk and psk_id; VerifyPSKInputs has nothing to refuse in this mode.
    fn key_schedule(self, shared_secret: &[u8], info: &[u8]) -> Result<Context, HpkeError> {
        // The empty salts are the RFC's; psk_id and info are public inputs.
        let psk_id_hash = self.labeled_extract(b"", b"psk_id_hash", DEFAULT_PSK_ID)?;
        let info_hash = self.labeled_extract(b"", b"info_hash", info)?;
        let key_schedule_context = [&[MODE_BASE], &psk_id_hash[..], &info_hash[..]].concat();
        let secret = self.labeled_extract(shared_secret, b"secret", DEFAULT_PSK)?;
        let (aead, kdf) = (self.aead, self.kdf);
        let key = self.labeled_expand(&secret, b"key", &key_schedule_context, aead.key_size())?;
        let base_nonce = self.labeled_expand(
            &secret,
            b"base_nonce",
            &key_schedule_context,
            aead.nonce_size(),
        )?;
        let exporter_secret =
            self.labeled_expand(&secret, b"exp", &key_schedule_context, kdf.hash_size())?;
        Ok(Context {
            schedule: self,
            key,
            base_nonce,
            exporter_secret,
            seq: 0,
        })
    }
}

/// The context of RFC 9180 section 5.2, as both sides hold it. The secrets
/// are wiped when it is dropped.
struct Context {
    schedule: Schedule,
    key: Zeroizing<Vec<u8>>,
    base_nonce: Zeroizing<Vec<u8>>,
    exporter_secret: Zeroizing<Vec<u8>>,
    /// The sequence number. Section 5.2 allows one shorter than the nonce if
    /// running out of it is an error, which it is: `next_seq`.
    seq: u64,
}

impl Context {
    /// ComputeNonce(seq) = xor(base_nonce, I2OSP(seq, Nn)) (section 5.2);
    /// every AEAD with a nonce has Nn = 12, longer than `seq`.
    fn nonce(&self) -> Zeroizing<Vec<u8>> {
        let mut nonce = self.base_nonce.clone();
        for (byte, seq_byte) in nonce
            .iter_mut()
            .rev()
            .zip(self.seq.to_be_bytes().iter().rev())
        {
            *byte ^= seq_byte;
        }
        nonce
    }

    /// The sequence number after this one; MessageLimitReachedError when
    /// there is none (IncrementSeq, section 5.2). Checked before the AEAD
    /// runs, so the last value is never used.
    fn next_seq(&self) -> Result<u64, HpkeError> {
        if self.schedule.aead == Aead::ExportOnly {
            return Err(HpkeError::ExportOnly);
        }
        self.seq
            .checked_add(1)
            .ok_or(HpkeError::MessageLimitReached)
    }

    /// Context.Export (section 5.3):
    /// LabeledExpand(exporter_secret, "sec", exporter_context, L).
    fn export(
        &self,
        exporter_context: &[u8],
        length: usize,
    ) -> Result<Zeroizing<Vec<u8>>, HpkeError> {
        self.schedule
            .labeled_expand(&self.exporter_secret, b"sec", exporter_context, length)
    }
}

/// The sender's context: Seal and Export (RFC 9180 section 5.2). It cannot
/// open, as the RFC requires.
pub(crate) struct SenderContext(Context);

impl SenderContext {
    /// ContextS.Seal (section 5.2). The sequence number moves only when a
    /// ciphertext is returned.
    pub(crate) fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, HpkeError> {
        let next = self.0.next_seq()?;
        let Context { schedule, key, .. } = &self.0;
        let ciphertext = schedule.aead.seal(key, &self.0.nonce(), aad, plaintext)?;
        self.0.seq = next;
        Ok(ciphertext)
    }

    /// Context.Export (section 5.3).
    pub(crate) fn export(
        &self,
        exporter_context: &[u8],
        length: usize,
    ) -> Result<Zeroizing<Vec<u8>>, HpkeError> {
        self.0.export(exporter_context, length)
    }
}

/// The recipient's context: Open and Export (RFC 9180 section 5.2). It
/// cannot seal, as the RFC requires.
pub(crate) struct RecipientContext(Context);

impl RecipientContext {
    /// ContextR.Open (section 5.2): OpenError for a ciphertext that does not
    /// authenticate, and then the sequence number does not move.
    pub(crate) fn open(
        &mut self,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, HpkeError> {
        let next = self.0.next_seq()?;
        let Context { schedule, key, .. } = &self.0;
        let plaintext = schedule
            .aead
            .open(key, &self.0.nonce(), aad, ciphertext)
            .map_err(|_| HpkeError::Open)?;
        self.0.seq = next;
        Ok(plaintext)
    }

    /// Context.Export (section 5.3).
    pub(crate) fn export(
        &self,
        exporter_context: &[u8],
        length: usize,
    ) -> Result<Zeroizing<Vec<u8>>, HpkeError> {
        self.0.export(exporter_context, length)
    }
}

#[cfg(test)]
mod tests;
