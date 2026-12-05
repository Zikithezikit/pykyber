//! X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024: the hybrid key
//! agreements of RFC 10024 for TLS 1.3, which apply RFC 9954 to ML-KEM.
//!
//! These are not the hybrid KEMs of `crate::xwing` and `crate::hybrid`. There
//! is no combiner: the key shares are the two parts side by side (RFC 10024
//! sections 4.1 and 4.2) and the shared secret is the two component secrets
//! side by side (section 4.3: 64, 64 and 80 bytes). TLS feeds that value into
//! its key schedule, which hashes it with the handshake transcript. Outside
//! TLS it is not a key: RFC 10024 section 6 says the security analysis relies
//! on the transcript.
//!
//! The order of the two parts is not the same in every group. ML-KEM comes
//! first in X25519MLKEM768, "for historical reasons" (section 4.1), and the
//! curve comes first in the other two.
//!
//! The client's private state is the ML-KEM decapsulation key and the ECDHE
//! private key, in the order of the group's shares. That layout is ours: no
//! document defines one, because TLS key shares are used once and dropped.
//!
//! Both private keys, both component secrets and their concatenation are
//! wiped. What cannot be wiped: the stack of the curve crates
//! (`crate::x25519`, `crate::nistec`) and the Keccak round temporaries
//! (SECURITY.md item 15).

use crate::kyber::error::KyberError;
use crate::mlkem::check::check_len;
use crate::mlkem::ct::equal;
use crate::mlkem::kem;
use crate::mlkem::params::{MlKem1024, MlKem768, ParamSet};
use crate::nistec::{base_mul, decode_point, diffie_hellman, scalar, NistCurve, Point};
use crate::x25519::{x25519, X25519_BASE, X25519_BYTES};
use core::marker::PhantomData;
use p256::NistP256;
use p384::NistP384;
use rand::rngs::SysRng;
use rand_core::TryCryptoRng;
use zeroize::Zeroizing;

/// `(client share, private state)`; the private state is wiped on drop.
pub(crate) type Keypair = (Vec<u8>, Zeroizing<Vec<u8>>);
/// `(shared secret, server share)`; the secret is wiped on drop.
pub(crate) type Encapsulation = (Zeroizing<Vec<u8>>, Vec<u8>);

/// Why an operation failed. TLS aborts the handshake on each of them
/// (RFC 10024 sections 4.2 and 4.3).
#[derive(Debug, PartialEq)]
pub(crate) enum TlsError {
    /// A wrong length, a failing ML-KEM check or a failing random generator.
    Kem(KyberError),
    /// The curve part of a key share is not a point on the curve (RFC 9846
    /// section 4.3.8.2).
    SharePoint,
    /// The X25519 shared secret is all zero (RFC 9846 section 7.4.2).
    ZeroSharedSecret,
    /// The curve part of the private state is not a scalar in `[1, n - 1]`.
    PrivateKey,
}

impl From<KyberError> for TlsError {
    fn from(error: KyberError) -> Self {
        TlsError::Kem(error)
    }
}

/// `len` bytes from `rng`; a failing generator is an error, never a fallback.
fn random_bytes<R: TryCryptoRng>(
    rng: &mut R,
    len: usize,
) -> Result<Zeroizing<Vec<u8>>, KyberError> {
    let mut bytes = Zeroizing::new(vec![0u8; len]);
    rng.try_fill_bytes(&mut bytes[..])
        .map_err(|_| KyberError::RandomBytesGeneration)?;
    Ok(bytes)
}

/// The ECDHE half of a group (RFC 9846 sections 4.3.8.2 and 7.4.2).
pub(crate) trait Ecdhe {
    /// Bytes in a private key.
    const PRIVATE_BYTES: usize;
    /// Bytes in a key share.
    const SHARE_BYTES: usize;
    /// A peer's key share that passed the checks that need no private key.
    type Peer;

    /// A new private key.
    fn generate<R: TryCryptoRng>(rng: &mut R) -> Result<Zeroizing<Vec<u8>>, KyberError>;
    /// The key share of `private`.
    fn share(private: &[u8]) -> Result<Vec<u8>, TlsError>;
    /// The peer's key share `share`, checked. `share` is public.
    fn peer(share: &[u8]) -> Result<Self::Peer, TlsError>;
    /// The shared secret of `private` and `peer`.
    fn agree(private: &[u8], peer: &Self::Peer) -> Result<Zeroizing<Vec<u8>>, TlsError>;
}

/// X25519 (RFC 7748 section 5) as the ECDHE half.
pub(crate) struct X25519;

/// `bytes` as an X25519 scalar or u-coordinate.
fn x25519_bytes(
    param: &'static str,
    bytes: &[u8],
) -> Result<Zeroizing<[u8; X25519_BYTES]>, KyberError> {
    check_len(param, X25519_BYTES, bytes.len())?;
    let mut array = Zeroizing::new([0u8; X25519_BYTES]);
    array.copy_from_slice(bytes);
    Ok(array)
}

impl Ecdhe for X25519 {
    const PRIVATE_BYTES: usize = X25519_BYTES;
    const SHARE_BYTES: usize = X25519_BYTES;
    type Peer = [u8; X25519_BYTES];

    /// RFC 7748 section 6.1: 32 random bytes. `x25519` clamps them.
    fn generate<R: TryCryptoRng>(rng: &mut R) -> Result<Zeroizing<Vec<u8>>, KyberError> {
        random_bytes(rng, X25519_BYTES)
    }

    /// RFC 9846 section 7.4.2: the scalar multiplication of the private key
    /// and the standard base point.
    fn share(private: &[u8]) -> Result<Vec<u8>, TlsError> {
        let k = x25519_bytes("private key", private)?;
        Ok(x25519(&k, &X25519_BASE).to_vec())
    }

    /// RFC 9846 section 4.3.8.2: 32 bytes. Nothing else can be checked
    /// without a private key; the all-zero check is in `agree`.
    fn peer(share: &[u8]) -> Result<Self::Peer, TlsError> {
        Ok(*x25519_bytes("key share", share)?)
    }

    /// RFC 9846 section 7.4.2: the scalar multiplication of the private key
    /// and the peer's share, "used raw", after the check that it is not all
    /// zero ("MUST check ... and abort if so").
    fn agree(private: &[u8], peer: &Self::Peer) -> Result<Zeroizing<Vec<u8>>, TlsError> {
        let k = x25519_bytes("private key", private)?;
        let secret = x25519(&k, peer);
        // `equal` reads every byte and only its answer is branched on. The
        // answer is public: the scalar is clamped to a multiple of the
        // cofactor, so the output is zero exactly when the peer's share is a
        // point of small order, whatever the private key is.
        if equal(&secret, &[0u8; X25519_BYTES]) {
            return Err(TlsError::ZeroSharedSecret);
        }
        Ok(Zeroizing::new(secret.to_vec()))
    }
}

/// The private scalar with the encoding `private`.
fn private_scalar<C: NistCurve>(
    private: &[u8],
) -> Result<crate::nistec::SecretScalar<C>, TlsError> {
    scalar::<C>(private)?.ok_or(TlsError::PrivateKey)
}

/// secp256r1 and secp384r1 as the ECDHE half.
impl<C: NistCurve> Ecdhe for C {
    const PRIVATE_BYTES: usize = C::SCALAR_BYTES;
    const SHARE_BYTES: usize = C::POINT_BYTES;
    type Peer = Point<C>;

    /// A uniform scalar in `[1, n - 1]`, by rejection: the first candidate of
    /// `C::SEED_BYTES` random bytes that is in range, as in
    /// `nistec::random_scalar`. Which candidate was taken is not hidden; it
    /// says nothing about the one returned.
    fn generate<R: TryCryptoRng>(rng: &mut R) -> Result<Zeroizing<Vec<u8>>, KyberError> {
        let candidates = random_bytes(rng, C::SEED_BYTES)?;
        for candidate in candidates.chunks_exact(C::SCALAR_BYTES) {
            if scalar::<C>(candidate)?.is_some() {
                return Ok(Zeroizing::new(candidate.to_vec()));
            }
        }
        // No candidate in range: below 2^-128 for a working generator.
        Err(KyberError::RandomBytesGeneration)
    }

    /// RFC 9846 section 4.3.8.2: the uncompressed point `04 || X || Y`.
    fn share(private: &[u8]) -> Result<Vec<u8>, TlsError> {
        Ok(base_mul(&private_scalar::<C>(private)?))
    }

    /// RFC 9846 section 4.3.8.2: "peers MUST validate each other's public
    /// value Q by ensuring that the point is a valid point on the elliptic
    /// curve". `decode_point` accepts only `04 || X || Y` with both
    /// coordinates below the field prime and on the curve, which also
    /// excludes the point at infinity.
    fn peer(share: &[u8]) -> Result<Self::Peer, TlsError> {
        decode_point::<C>(share)?.ok_or(TlsError::SharePoint)
    }

    /// RFC 9846 section 7.4.2: "the x-coordinate of the ECDH shared secret
    /// elliptic curve point represented as an octet string", of constant
    /// length, with its leading zeros.
    fn agree(private: &[u8], peer: &Self::Peer) -> Result<Zeroizing<Vec<u8>>, TlsError> {
        Ok(diffie_hellman(&private_scalar::<C>(private)?, peer))
    }
}

/// One group: ML-KEM with `K` and the ECDHE half `E`.
pub(crate) struct Group<const K: usize, E>(PhantomData<E>);
/// X25519MLKEM768 (RFC 10024 section 7.1, code point 4588).
pub(crate) type X25519MlKem768 = Group<{ MlKem768::K }, X25519>;
/// SecP256r1MLKEM768 (RFC 10024 section 7.2, code point 4587).
pub(crate) type SecP256r1MlKem768 = Group<{ MlKem768::K }, NistP256>;
/// SecP384r1MLKEM1024 (RFC 10024 section 7.3, code point 4589).
pub(crate) type SecP384r1MlKem1024 = Group<{ MlKem1024::K }, NistP384>;

/// The combinations RFC 10024 defines, each with the order of its parts.
pub(crate) trait Defined {
    /// Whether the ECDHE part comes before the ML-KEM part in the client
    /// share, the server share and the shared secret.
    const ECDHE_FIRST: bool;
}

impl Defined for X25519MlKem768 {
    /// Section 4.1: "the concatenation of the client's ML-KEM-768
    /// encapsulation key and the client's X25519 ephemeral share"; sections
    /// 4.2 and 4.3 keep that order.
    const ECDHE_FIRST: bool = false;
}

impl Defined for SecP256r1MlKem768 {
    /// Section 4.1: "the concatenation of the secp256r1 ephemeral share and
    /// ML-KEM-768 encapsulation key"; sections 4.2 and 4.3 keep that order.
    const ECDHE_FIRST: bool = true;
}

impl Defined for SecP384r1MlKem1024 {
    /// Section 4.1: "the concatenation of the secp384r1 ephemeral share and
    /// the ML-KEM-1024 encapsulation key"; sections 4.2 and 4.3 keep that
    /// order.
    const ECDHE_FIRST: bool = true;
}

impl<const K: usize, E: Ecdhe> Group<K, E>
where
    Self: Defined,
{
    /// Client share (section 4.1: 1216, 1249 and 1665 bytes).
    pub(crate) const CLIENT_SHARE_BYTES: usize = ParamSet::<K>::EK_BYTES + E::SHARE_BYTES;
    /// Server share (section 4.2: 1120, 1153 and 1665 bytes).
    pub(crate) const SERVER_SHARE_BYTES: usize = ParamSet::<K>::CT_BYTES + E::SHARE_BYTES;
    /// The client's private state: both private keys.
    pub(crate) const SK_BYTES: usize = ParamSet::<K>::DK_BYTES + E::PRIVATE_BYTES;

    /// The two parts in the order of the group, in one buffer of the final
    /// size, so no copy is left behind by a growing vector.
    fn join(ml_kem: &[u8], ecdhe: &[u8]) -> Vec<u8> {
        let (first, second) = if Self::ECDHE_FIRST {
            (ecdhe, ml_kem)
        } else {
            (ml_kem, ecdhe)
        };
        let mut joined = Vec::with_capacity(first.len() + second.len());
        let capacity = joined.capacity();
        joined.extend_from_slice(first);
        joined.extend_from_slice(second);
        debug_assert_eq!(joined.capacity(), capacity);
        joined
    }

    /// `(ML-KEM part, ECDHE part)` of `joined`, whose length the caller has
    /// checked and whose ML-KEM part has `ml_kem_len` bytes.
    fn split(joined: &[u8], ml_kem_len: usize) -> (&[u8], &[u8]) {
        debug_assert!(ml_kem_len <= joined.len());
        if Self::ECDHE_FIRST {
            let (ecdhe, ml_kem) = joined.split_at(joined.len() - ml_kem_len);
            (ml_kem, ecdhe)
        } else {
            joined.split_at(ml_kem_len)
        }
    }

    /// The client's side of section 4.1, with the generator as a parameter
    /// so tests can make it fail.
    fn keygen_with<R: TryCryptoRng>(rng: &mut R) -> Result<Keypair, TlsError> {
        // ML-KEM.KeyGen (FIPS 203 Algorithm 19): d and z, 32 random bytes each.
        let d = kem::random_seed(rng)?;
        let z = kem::random_seed(rng)?;
        let (ek, dk) = kem::keygen_from_seed::<K>(&d, &z);
        let private = E::generate(rng)?;
        let share = E::share(&private)?;
        Ok((
            Self::join(&ek, &share),
            Zeroizing::new(Self::join(&dk, &private)),
        ))
    }

    /// A client share and its private state, from the OS generator.
    pub(crate) fn keygen() -> Result<Keypair, TlsError> {
        Self::keygen_with(&mut SysRng)
    }

    /// The server's side of sections 4.2 and 4.3, with the generator as a
    /// parameter. Everything that can be checked on the client share alone
    /// is checked before any randomness is drawn.
    fn encaps_with<R: TryCryptoRng>(
        client_share: &[u8],
        rng: &mut R,
    ) -> Result<Encapsulation, TlsError> {
        check_len("client share", Self::CLIENT_SHARE_BYTES, client_share.len())?;
        let (ek, peer_share) = Self::split(client_share, ParamSet::<K>::EK_BYTES);
        // Section 4.2: "process the ECDHE part as described in Section
        // 4.3.8.2 of [RFC9846], including all validity checks".
        let peer = E::peer(peer_share)?;
        // Section 4.2: "the server MUST perform the encapsulation key check
        // described in Section 7.2 of [NIST-FIPS-203]". `encaps_with` does it
        // first, then ML-KEM.Encaps (FIPS 203 Algorithm 20).
        let (ml_kem_secret, ct) = kem::encaps_with::<K, R>(ek, rng)?;
        let private = E::generate(rng)?;
        let share = E::share(&private)?;
        // Section 4.3: the ECDHE part "as described in Section 7.4.2 of
        // [RFC9846], including the all-zero shared secret check for X25519".
        let ecdhe_secret = E::agree(&private, &peer)?;
        Ok((
            Zeroizing::new(Self::join(&ml_kem_secret[..], &ecdhe_secret)),
            Self::join(&ct, &share),
        ))
    }

    /// `(shared secret, server share)` for a client share.
    pub(crate) fn encaps(client_share: &[u8]) -> Result<Encapsulation, TlsError> {
        Self::encaps_with(client_share, &mut SysRng)
    }

    /// The client's side of sections 4.2 and 4.3: the shared secret for a
    /// server share. Both lengths and the server's ECDHE share are checked
    /// before the private state is read.
    pub(crate) fn decaps(server_share: &[u8], sk: &[u8]) -> Result<Zeroizing<Vec<u8>>, TlsError> {
        // Section 4.2: "the client MUST check if the ciphertext length
        // matches the selected group".
        check_len("server share", Self::SERVER_SHARE_BYTES, server_share.len())?;
        check_len("sk", Self::SK_BYTES, sk.len())?;
        let (ct, peer_share) = Self::split(server_share, ParamSet::<K>::CT_BYTES);
        let peer = E::peer(peer_share)?;
        let (dk, private) = Self::split(sk, ParamSet::<K>::DK_BYTES);
        // ML-KEM.Decaps (FIPS 203 Algorithm 21). A ciphertext that was not
        // made for this key is not an error: the result is another secret,
        // and the handshake fails when the Finished messages do not verify.
        let ml_kem_secret = kem::decaps::<K>(dk, ct)?;
        let ecdhe_secret = E::agree(private, &peer)?;
        Ok(Zeroizing::new(Self::join(
            &ml_kem_secret[..],
            &ecdhe_secret,
        )))
    }

    /// Whether `client_share` belongs to the private state `sk`: the checks
    /// of FIPS 203 section 7.1 on the ML-KEM half, and the ECDHE share
    /// derived again from its private key. The shares compared are public.
    pub(crate) fn check_keypair(client_share: &[u8], sk: &[u8]) -> Result<(), TlsError> {
        check_len("client share", Self::CLIENT_SHARE_BYTES, client_share.len())?;
        check_len("sk", Self::SK_BYTES, sk.len())?;
        let (ek, share) = Self::split(client_share, ParamSet::<K>::EK_BYTES);
        let (dk, private) = Self::split(sk, ParamSet::<K>::DK_BYTES);
        kem::check_keypair::<K>(ek, dk)?;
        if E::share(private)? == share {
            Ok(())
        } else {
            Err(KyberError::KeyPairMismatch.into())
        }
    }
}

#[cfg(test)]
mod tests;
