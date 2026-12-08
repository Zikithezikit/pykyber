//! MLKEM768-P256 and MLKEM1024-P384: the hybrid KEMs of
//! draft-irtf-cfrg-concrete-hybrid-kems-04 sections 4.1 and 4.3, built with
//! the CG framework of draft-irtf-cfrg-hybrid-kems-12 section 5.5. Both are
//! Internet-Drafts, not RFCs. Below, "concrete" and "framework" name the two.
//!
//! The decapsulation key is a 32-byte seed. It is expanded on every use
//! (framework 5.1.1) and the expanded keys never leave this module: framework
//! 5.2 forbids using the component keys outside the hybrid.
//!
//! The combiner (framework 5.1.3, C2PRICombiner) hashes both shared secrets
//! with the curve part of the ciphertext and of the encapsulation key, but
//! not the ML-KEM ciphertext. That is sound only because the re-encryption
//! check of ML-KEM ties its ciphertext to its shared secret, so this combiner
//! must not be reused with another KEM.
//!
//! Unlike X-Wing, these KEMs can refuse a ciphertext. A byte string of the
//! right length is not always a curve point, and framework 4.2 makes that an
//! error: the check reads only public data. A ciphertext whose curve part is
//! a valid point but which was not made for the key is still not an error:
//! the ML-KEM half rejects implicitly and the result is a different secret.
//!
//! The seed, its expansion, both private scalars, both component secrets and
//! the combiner input are wiped. What cannot be wiped: the stack of the curve
//! crates (`crate::nistec`) and the Keccak round temporaries (SECURITY.md
//! item 15).

use crate::kyber::error::KyberError;
use crate::kyber::fips202::shake256;
use crate::kyber::params::{KYBER_SSBYTES, KYBER_SYMBYTES};
use crate::kyber::symmetric::hash_sha3_256;
use crate::mlkem::check::check_len;
use crate::mlkem::kem::{self, SharedSecret};
use crate::mlkem::params::{MlKem1024, MlKem768, ParamSet};
use crate::nistec::{
    base_mul, decode_point, diffie_hellman, random_scalar, NistCurve, SecretScalar,
};
use core::marker::PhantomData;
use p256::NistP256;
use p384::NistP384;
use rand::rngs::SysRng;
use rand_core::TryCryptoRng;
use zeroize::Zeroizing;

/// Decapsulation key: a seed (concrete 4.1 and 4.3, "Ndk: 32").
pub(crate) const SK_BYTES: usize = KYBER_SYMBYTES;
/// Seed of the ML-KEM key pair: `d || z` (concrete 3.2.1, "Nseed: 64").
const PQ_SEED_BYTES: usize = 2 * KYBER_SYMBYTES;

type Seed = [u8; SK_BYTES];
/// `(pk, sk)`; the seed `sk` is wiped on drop.
pub(crate) type Keypair = (Vec<u8>, Zeroizing<Seed>);

/// Why an operation failed. The curve cases have no variant in `KyberError`,
/// whose messages describe the checks of ML-KEM.
#[derive(Debug, PartialEq)]
pub(crate) enum HybridError {
    /// A wrong length, a failing ML-KEM check or a failing random generator.
    Kem(KyberError),
    /// The curve part of the encapsulation key is not a point on the curve.
    EncapsulationKeyPoint,
    /// The curve part of the ciphertext is not a point on the curve.
    CiphertextPoint,
    /// RandomScalar found no scalar in range in the expansion of the seed
    /// (concrete 3.1.1: below 2^-128 for a random seed).
    UnusableSeed,
}

impl From<KyberError> for HybridError {
    fn from(error: KyberError) -> Self {
        HybridError::Kem(error)
    }
}

/// One hybrid KEM: ML-KEM with `K` and the curve `C`.
pub(crate) struct Hybrid<const K: usize, C>(PhantomData<C>);
/// MLKEM768-P256 (concrete 4.1).
pub(crate) type MlKem768P256 = Hybrid<{ MlKem768::K }, NistP256>;
/// MLKEM1024-P384 (concrete 4.3).
pub(crate) type MlKem1024P384 = Hybrid<{ MlKem1024::K }, NistP384>;

/// The combinations the draft defines, each with its domain separation label.
pub(crate) trait Instance {
    const LABEL: &'static [u8];
}

impl Instance for MlKem768P256 {
    /// Concrete 4.1, "Label: MLKEM768-P256".
    const LABEL: &'static [u8] = b"MLKEM768-P256";
}

impl Instance for MlKem1024P384 {
    /// Concrete 4.3, "Label: MLKEM1024-P384".
    const LABEL: &'static [u8] = b"MLKEM1024-P384";
}

/// `(ek_PQ, ek_T, dk_PQ, dk_T)` of expandDecapsKeyG.
struct ExpandedKey<C: NistCurve> {
    dk_pq: Zeroizing<Vec<u8>>,
    dk_t: SecretScalar<C>,
    ek_pq: Vec<u8>,
    ek_t: Vec<u8>,
}

/// The seed as an array, or an error for a wrong length.
fn seed_from(sk: &[u8]) -> Result<Zeroizing<Seed>, KyberError> {
    check_len("sk", SK_BYTES, sk.len())?;
    let mut seed = Zeroizing::new([0u8; SK_BYTES]);
    seed.copy_from_slice(sk);
    Ok(seed)
}

impl<const K: usize, C: NistCurve> Hybrid<K, C>
where
    Self: Instance,
{
    /// Encapsulation key: `ek_PQ || ek_T` (1249 and 1665 bytes).
    pub(crate) const PK_BYTES: usize = ParamSet::<K>::EK_BYTES + C::POINT_BYTES;
    /// Ciphertext: `ct_PQ || ct_T` (1153 and 1665 bytes).
    pub(crate) const CT_BYTES: usize = ParamSet::<K>::CT_BYTES + C::POINT_BYTES;
    /// Output of the PRG: `seed_PQ || seed_T` (concrete 3.3.1,
    /// "Nout == Group_T.Nseed + KEM_PQ.Nseed").
    const EXPANDED_BYTES: usize = PQ_SEED_BYTES + C::SEED_BYTES;

    /// expandDecapsKeyG (framework 5.1.1).
    fn expand(seed: &Seed) -> Result<ExpandedKey<C>, HybridError> {
        // seed_full = PRG(seed), SHAKE256 (concrete 3.3.1)
        let mut seed_full = Zeroizing::new(vec![0u8; Self::EXPANDED_BYTES]);
        shake256(&mut seed_full[..], Self::EXPANDED_BYTES, seed, seed.len());
        // (seed_PQ, seed_T) = split(KEM_PQ.Nseed, Group_T.Nseed, seed_full)
        let (seed_pq, seed_t) = seed_full.split_at(PQ_SEED_BYTES);
        // (dk_PQ, ek_PQ) = KEM_PQ.DeriveKeyPair(seed_PQ), which is
        // KeyGen_internal(seed[0:32], seed[32:64]) (concrete 3.2.1)
        let (d_bytes, z_bytes) = seed_pq.split_at(KYBER_SYMBYTES);
        let mut d = Zeroizing::new([0u8; KYBER_SYMBYTES]);
        d.copy_from_slice(d_bytes);
        let mut z = Zeroizing::new([0u8; KYBER_SYMBYTES]);
        z.copy_from_slice(z_bytes);
        let (ek_pq, dk_pq) = kem::keygen_from_seed::<K>(&d, &z);
        // dk_T = Group_T.RandomScalar(seed_T)
        let dk_t = random_scalar::<C>(seed_t)?.ok_or(HybridError::UnusableSeed)?;
        // ek_T = Group_T.Exp(Group_T.g, dk_T); a public value.
        let ek_t = base_mul(&dk_t);
        Ok(ExpandedKey {
            dk_pq,
            dk_t,
            ek_pq,
            ek_t,
        })
    }

    /// C2PRICombiner (framework 5.1.3) with SHA3-256 as the KDF (concrete
    /// 3.4.1), over one buffer of the final size, so no copy of the secrets
    /// is left behind by a growing vector.
    fn combiner(
        ss_pq: &[u8; KYBER_SSBYTES],
        ss_t: &[u8],
        ct_t: &[u8],
        ek_t: &[u8],
    ) -> SharedSecret {
        debug_assert_eq!(ss_t.len(), C::SCALAR_BYTES);
        debug_assert_eq!(ct_t.len(), C::POINT_BYTES);
        debug_assert_eq!(ek_t.len(), C::POINT_BYTES);
        // KDF(concat(ss_PQ, ss_T, ct_T, ek_T, label))
        let parts = [&ss_pq[..], ss_t, ct_t, ek_t, Self::LABEL];
        let total = parts.iter().map(|part| part.len()).sum();
        let mut input = Zeroizing::new(vec![0u8; total]);
        let mut offset = 0;
        for part in parts {
            input[offset..offset + part.len()].copy_from_slice(part);
            offset += part.len();
        }
        let mut ss = Zeroizing::new([0u8; KYBER_SSBYTES]);
        hash_sha3_256(&mut ss[..], &input[..], total);
        ss
    }

    /// `concat(ek_PQ, ek_T)` for an expanded key.
    fn encode_pk(expanded: &ExpandedKey<C>) -> Vec<u8> {
        let mut pk = Vec::with_capacity(Self::PK_BYTES);
        pk.extend_from_slice(&expanded.ek_pq);
        pk.extend_from_slice(&expanded.ek_t);
        debug_assert_eq!(pk.len(), Self::PK_BYTES);
        pk
    }

    /// GenerateKeyPair (framework 5.2) with the generator as a parameter, so
    /// tests can make it fail.
    fn keygen_with<R: TryCryptoRng>(rng: &mut R) -> Result<Keypair, HybridError> {
        // seed = random(Nseed)
        let sk = kem::random_seed(rng)?;
        // A seed that RandomScalar cannot use (chance below 2^-128) is
        // reported as a generator failure, so the caller can simply retry.
        // This does not detect a stuck generator: the seed goes through
        // SHAKE256 first, so a constant seed gives a valid, constant key.
        let expanded = Self::expand(&sk).map_err(|_| KyberError::RandomBytesGeneration)?;
        Ok((Self::encode_pk(&expanded), sk))
    }

    /// GenerateKeyPair (framework 5.2), with the seed from the OS generator.
    pub(crate) fn keygen() -> Result<Keypair, HybridError> {
        Self::keygen_with(&mut SysRng)
    }

    /// DecapsToEncaps (framework 5.2): the encapsulation key of the seed
    /// `sk`. This is how a stored key is loaded, not a test-only path.
    pub(crate) fn public_key(sk: &[u8]) -> Result<Vec<u8>, HybridError> {
        let sk = seed_from(sk)?;
        Ok(Self::encode_pk(&Self::expand(&sk)?))
    }

    /// Encaps (framework 5.5) with the generator as a parameter. Both halves
    /// of the key are checked before any randomness is drawn: the curve point
    /// here, the ML-KEM part by its FIPS 203 section 7.2 check. The generator
    /// yields the ML-KEM `m` first and the seed of the ephemeral scalar
    /// second, which is the `randomness` layout of EncapsDerand (framework
    /// appendix A). The draft's vectors therefore run through this function,
    /// and so do HPKE's (`src/hpke.rs`).
    pub(crate) fn encaps_with<R: TryCryptoRng>(
        pk: &[u8],
        rng: &mut R,
    ) -> Result<(SharedSecret, Vec<u8>), HybridError> {
        check_len("pk", Self::PK_BYTES, pk.len())?;
        // (ek_PQ, ek_T) = split(KEM_PQ.Nek, Group_T.Nelem, ek)
        let (ek_pq, ek_t) = pk.split_at(ParamSet::<K>::EK_BYTES);
        // Group_T.Exp refuses an element that is not on the curve (framework 4.2).
        let peer = decode_point::<C>(ek_t)?.ok_or(HybridError::EncapsulationKeyPoint)?;
        // (ss_PQ, ct_PQ) = KEM_PQ.Encaps(ek_PQ)
        let (ss_pq, ct_pq) = kem::encaps_with::<K, R>(ek_pq, rng)?;
        // sk_E = Group_T.RandomScalar(random(Group_T.Nseed))
        let mut seed_e = Zeroizing::new(vec![0u8; C::SEED_BYTES]);
        rng.try_fill_bytes(&mut seed_e[..])
            .map_err(|_| KyberError::RandomBytesGeneration)?;
        let sk_e = random_scalar::<C>(&seed_e)?.ok_or(KyberError::RandomBytesGeneration)?;
        // ct_T = Group_T.Exp(Group_T.g, sk_E)
        let ct_t = base_mul(&sk_e);
        // ss_T = Group_T.ElementToSharedSecret(Group_T.Exp(ek_T, sk_E))
        let ss_t = diffie_hellman(&sk_e, &peer);
        // ss_H = C2PRICombiner(ss_PQ, ss_T, ct_T, ek_T, Label)
        let ss = Self::combiner(&ss_pq, &ss_t, &ct_t, ek_t);
        // ct_H = concat(ct_PQ, ct_T)
        let mut ct = Vec::with_capacity(Self::CT_BYTES);
        ct.extend_from_slice(&ct_pq);
        ct.extend_from_slice(&ct_t);
        Ok((ss, ct))
    }

    /// Encaps (framework 5.5): `(ss, ct)` for the encapsulation key `pk`.
    pub(crate) fn encaps(pk: &[u8]) -> Result<(SharedSecret, Vec<u8>), HybridError> {
        Self::encaps_with(pk, &mut SysRng)
    }

    /// Decaps (framework 5.5). Both lengths and the curve point of the
    /// ciphertext are checked before the seed is touched.
    pub(crate) fn decaps(ct: &[u8], sk: &[u8]) -> Result<SharedSecret, HybridError> {
        check_len("ct", Self::CT_BYTES, ct.len())?;
        let sk = seed_from(sk)?;
        // (ct_PQ, ct_T) = split(KEM_PQ.Nct, Group_T.Nelem, ct)
        let (ct_pq, ct_t) = ct.split_at(ParamSet::<K>::CT_BYTES);
        // Group_T.Exp refuses an element that is not on the curve, and then
        // Decaps returns an error (framework 4.2). The ciphertext is public.
        let peer = decode_point::<C>(ct_t)?.ok_or(HybridError::CiphertextPoint)?;
        // (ek_PQ, ek_T, dk_PQ, dk_T) = expandDecapsKeyG(dk)
        let expanded = Self::expand(&sk)?;
        // ss_PQ = KEM_PQ.Decaps(dk_PQ, ct_PQ)
        let ss_pq = kem::decaps::<K>(&expanded.dk_pq, ct_pq)?;
        // ss_T = Group_T.ElementToSharedSecret(Group_T.Exp(ct_T, dk_T))
        let ss_t = diffie_hellman(&expanded.dk_t, &peer);
        // ss_H = C2PRICombiner(ss_PQ, ss_T, ct_T, ek_T, Label)
        Ok(Self::combiner(&ss_pq, &ss_t, ct_t, &expanded.ek_t))
    }

    /// Whether `pk` is the encapsulation key of the seed `sk`. Both sides of
    /// the comparison are public values.
    pub(crate) fn check_keypair(pk: &[u8], sk: &[u8]) -> Result<(), HybridError> {
        check_len("pk", Self::PK_BYTES, pk.len())?;
        if Self::public_key(sk)? == pk {
            Ok(())
        } else {
            Err(KyberError::KeyPairMismatch.into())
        }
    }
}

#[cfg(test)]
mod tests;
