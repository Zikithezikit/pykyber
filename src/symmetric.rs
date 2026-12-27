//! The KDFs and AEADs of HPKE (RFC 9180 sections 7.2 and 7.3): HKDF with
//! SHA-256, SHA-384 or SHA-512, and AES-128-GCM, AES-256-GCM or
//! ChaCha20Poly1305 (issue #150).
//!
//! This is the only file that touches the `hmac`, `sha2`, `aes-gcm` and
//! `chacha20poly1305` crates, all pinned exactly in `Cargo.toml`. HKDF itself
//! is written here from RFC 5869, over their HMAC. Secrets leave this module
//! in `Zeroizing` buffers, and the crates wipe their key states when dropped
//! (their `zeroize` features). A cipher is built from a borrowed key and not
//! with `new_from_slice`: taking it out of a `Result` would move it, and the
//! copy that a move leaves is not wiped.
//!
//! The crates do not wipe everything they put on the stack: AES round keys and
//! HMAC states stay there, and the keys of a context can be computed from those.
//! For calls from Python `crate::stack` wipes it.

use aes_gcm::aead::{AeadInOut, Key, KeyInit, Nonce, Tag};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use chacha20poly1305::ChaCha20Poly1305;
use hmac::{Hmac, Mac};
use sha2::{Sha256, Sha384, Sha512};
use zeroize::{Zeroize, Zeroizing};

/// HKDF-Expand counts its output blocks in one byte, so it gives at most this
/// many blocks of Nh bytes (RFC 5869 section 2.3: L <= 255 * HashLen).
const MAX_EXPAND_BLOCKS: u8 = u8::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SymmetricError {
    /// HKDF-Expand was asked for more than 255 * Nh bytes (RFC 5869 section 2.3).
    OutputTooLong,
    /// A key or nonce of the wrong size for the AEAD. HMAC takes keys of any
    /// size, and HPKE derives keys and nonces of exactly Nk and Nn bytes.
    KeySize,
    /// The AEAD refused: a ciphertext that does not authenticate, a message
    /// over the AEAD's limit, or the export-only AEAD, which has no Seal or Open.
    Aead,
}

/// The KDFs of RFC 9180 table 3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kdf {
    HkdfSha256,
    HkdfSha384,
    HkdfSha512,
}

impl Kdf {
    /// The identifier of RFC 9180 table 3.
    pub(crate) const fn id(self) -> u16 {
        match self {
            Kdf::HkdfSha256 => 0x0001,
            Kdf::HkdfSha384 => 0x0002,
            Kdf::HkdfSha512 => 0x0003,
        }
    }

    /// The KDF with the identifier `id` of RFC 9180 table 3, if we have it.
    pub(crate) fn from_id(id: u16) -> Option<Self> {
        [Kdf::HkdfSha256, Kdf::HkdfSha384, Kdf::HkdfSha512]
            .into_iter()
            .find(|kdf| kdf.id() == id)
    }

    /// Nh, the output size of Extract (RFC 9180 table 3).
    pub(crate) const fn hash_size(self) -> usize {
        match self {
            Kdf::HkdfSha256 => 32,
            Kdf::HkdfSha384 => 48,
            Kdf::HkdfSha512 => 64,
        }
    }

    fn hmac(self, key: &[u8], parts: &[&[u8]]) -> Result<Zeroizing<Vec<u8>>, SymmetricError> {
        match self {
            Kdf::HkdfSha256 => hmac_parts::<Hmac<Sha256>>(key, parts),
            Kdf::HkdfSha384 => hmac_parts::<Hmac<Sha384>>(key, parts),
            Kdf::HkdfSha512 => hmac_parts::<Hmac<Sha512>>(key, parts),
        }
    }

    /// HKDF-Extract (RFC 5869 section 2.2) of the concatenated `ikm` parts. An
    /// empty salt needs no special case: HMAC pads its key with zeros to the
    /// block size, so it is the same key as the HashLen zero bytes of the RFC.
    pub(crate) fn extract(
        self,
        salt: &[u8],
        ikm: &[&[u8]],
    ) -> Result<Zeroizing<Vec<u8>>, SymmetricError> {
        self.hmac(salt, ikm)
    }

    /// HKDF-Expand (RFC 5869 section 2.3) of `prk` to `length` bytes, with the
    /// concatenated `info` parts: T(i) = HMAC(PRK, T(i-1) | info | i).
    pub(crate) fn expand(
        self,
        prk: &[u8],
        info: &[&[u8]],
        length: usize,
    ) -> Result<Zeroizing<Vec<u8>>, SymmetricError> {
        let hash_size = self.hash_size();
        if length > usize::from(MAX_EXPAND_BLOCKS) * hash_size {
            return Err(SymmetricError::OutputTooLong);
        }
        // Room for whole blocks, so the buffer never moves and leaves no copy behind.
        let mut okm = Zeroizing::new(Vec::with_capacity(length.next_multiple_of(hash_size)));
        let mut block = Zeroizing::new(Vec::new());
        for counter in 1..=MAX_EXPAND_BLOCKS {
            if okm.len() >= length {
                break;
            }
            let counter = [counter];
            let mut parts = Vec::with_capacity(info.len() + 2);
            parts.push(block.as_slice());
            parts.extend_from_slice(info);
            parts.push(&counter);
            block = self.hmac(prk, &parts)?;
            okm.extend_from_slice(&block);
        }
        okm.truncate(length);
        Ok(okm)
    }
}

/// HMAC (RFC 2104) under `key` of the concatenated `parts`.
fn hmac_parts<M: Mac + KeyInit>(
    key: &[u8],
    parts: &[&[u8]],
) -> Result<Zeroizing<Vec<u8>>, SymmetricError> {
    let mut mac = <M as KeyInit>::new_from_slice(key).map_err(|_| SymmetricError::KeySize)?;
    for part in parts {
        mac.update(part);
    }
    let mut tag = mac.finalize().into_bytes();
    let out = Zeroizing::new(tag.to_vec());
    tag.as_mut_slice().zeroize();
    Ok(out)
}

/// The AEADs of RFC 9180 table 5.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Aead {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
    /// Section 5.3: a context for secret export only, with no Seal or Open.
    ExportOnly,
}

impl Aead {
    /// The identifier of RFC 9180 table 5.
    pub(crate) const fn id(self) -> u16 {
        match self {
            Aead::Aes128Gcm => 0x0001,
            Aead::Aes256Gcm => 0x0002,
            Aead::ChaCha20Poly1305 => 0x0003,
            Aead::ExportOnly => 0xFFFF,
        }
    }

    /// The AEAD with the identifier `id` of RFC 9180 table 5, if we have it.
    pub(crate) fn from_id(id: u16) -> Option<Self> {
        [
            Aead::Aes128Gcm,
            Aead::Aes256Gcm,
            Aead::ChaCha20Poly1305,
            Aead::ExportOnly,
        ]
        .into_iter()
        .find(|aead| aead.id() == id)
    }

    /// Nk, the key size (RFC 9180 table 5); none for export only.
    pub(crate) const fn key_size(self) -> usize {
        match self {
            Aead::Aes128Gcm => 16,
            Aead::Aes256Gcm | Aead::ChaCha20Poly1305 => 32,
            Aead::ExportOnly => 0,
        }
    }

    /// Nn, the nonce size (RFC 9180 table 5); none for export only.
    pub(crate) const fn nonce_size(self) -> usize {
        match self {
            Aead::Aes128Gcm | Aead::Aes256Gcm | Aead::ChaCha20Poly1305 => 12,
            Aead::ExportOnly => 0,
        }
    }

    /// Nt, the tag size (RFC 9180 table 5); none for export only.
    pub(crate) const fn tag_size(self) -> usize {
        match self {
            Aead::Aes128Gcm | Aead::Aes256Gcm | Aead::ChaCha20Poly1305 => 16,
            Aead::ExportOnly => 0,
        }
    }

    /// Seal(key, nonce, aad, pt) of RFC 9180 section 4: the ciphertext with
    /// the tag after it.
    pub(crate) fn seal(
        self,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, SymmetricError> {
        let tag_size = self.tag_size();
        match self {
            Aead::Aes128Gcm => seal_with::<Aes128Gcm>(key, nonce, aad, plaintext, tag_size),
            Aead::Aes256Gcm => seal_with::<Aes256Gcm>(key, nonce, aad, plaintext, tag_size),
            Aead::ChaCha20Poly1305 => {
                seal_with::<ChaCha20Poly1305>(key, nonce, aad, plaintext, tag_size)
            }
            Aead::ExportOnly => Err(SymmetricError::Aead),
        }
    }

    /// Open(key, nonce, aad, ct) of RFC 9180 section 4. Any failure is the
    /// one error, whatever its cause.
    pub(crate) fn open(
        self,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, SymmetricError> {
        let tag_size = self.tag_size();
        match self {
            Aead::Aes128Gcm => open_with::<Aes128Gcm>(key, nonce, aad, ciphertext, tag_size),
            Aead::Aes256Gcm => open_with::<Aes256Gcm>(key, nonce, aad, ciphertext, tag_size),
            Aead::ChaCha20Poly1305 => {
                open_with::<ChaCha20Poly1305>(key, nonce, aad, ciphertext, tag_size)
            }
            Aead::ExportOnly => Err(SymmetricError::Aead),
        }
    }
}

fn seal_with<A: AeadInOut + KeyInit>(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    tag_size: usize,
) -> Result<Vec<u8>, SymmetricError> {
    let key = <&Key<A>>::try_from(key).map_err(|_| SymmetricError::KeySize)?;
    let cipher = A::new(key);
    let nonce = Nonce::<A>::try_from(nonce).map_err(|_| SymmetricError::KeySize)?;
    // Holds the plaintext until it is encrypted in place, so it is wiped if
    // sealing fails; room for the tag, so it never moves.
    let mut sealed = Zeroizing::new(Vec::with_capacity(plaintext.len() + tag_size));
    sealed.extend_from_slice(plaintext);
    let tag = cipher
        .encrypt_inout_detached(&nonce, aad, sealed.as_mut_slice().into())
        .map_err(|_| SymmetricError::Aead)?;
    sealed.extend_from_slice(&tag);
    Ok(std::mem::take(&mut *sealed))
}

fn open_with<A: AeadInOut + KeyInit>(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
    tag_size: usize,
) -> Result<Zeroizing<Vec<u8>>, SymmetricError> {
    let key = <&Key<A>>::try_from(key).map_err(|_| SymmetricError::KeySize)?;
    let cipher = A::new(key);
    let nonce = Nonce::<A>::try_from(nonce).map_err(|_| SymmetricError::KeySize)?;
    let body_size = ciphertext
        .len()
        .checked_sub(tag_size)
        .ok_or(SymmetricError::Aead)?;
    let (body, tag) = ciphertext.split_at(body_size);
    let tag = Tag::<A>::try_from(tag).map_err(|_| SymmetricError::Aead)?;
    let mut plaintext = Zeroizing::new(body.to_vec());
    cipher
        .decrypt_inout_detached(&nonce, aad, plaintext.as_mut_slice().into(), &tag)
        .map_err(|_| SymmetricError::Aead)?;
    Ok(plaintext)
}

#[cfg(test)]
mod tests;
