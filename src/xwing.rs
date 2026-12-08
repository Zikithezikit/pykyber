//! X-Wing, the hybrid KEM of ML-KEM-768 and X25519
//! (draft-connolly-cfrg-xwing-kem-11: an Internet-Draft, not an RFC). The
//! section numbers in this file are the draft's.
//!
//! The decapsulation key is a 32-byte seed. It is expanded on every use
//! (section 5.2) and the expanded keys never leave this module. Section 5.5.1
//! forbids moving them between implementations: the binding properties of
//! X-Wing do not hold for a bare ML-KEM decapsulation key.
//!
//! The combiner (section 5.3) hashes both shared secrets with the X25519
//! ciphertext and public key, but not the ML-KEM ciphertext. That is sound
//! only because the re-encryption check of ML-KEM ties its ciphertext to its
//! shared secret, so this combiner must not be reused with another KEM.
//!
//! A ciphertext that was not made for the key is not an error: the ML-KEM half
//! rejects implicitly and the result is a different secret. Errors are a wrong
//! length, a public key whose ML-KEM part fails the FIPS 203 section 7.2
//! check, and a failing random generator.
//!
//! The seed, its expansion, `sk_X`, the ephemeral scalar, both component
//! secrets and the combiner input are `Zeroizing`. What cannot be wiped: the
//! stack of the curve crate (`crate::x25519`) and the Keccak round temporaries
//! (SECURITY.md item 15).

use crate::kyber::error::KyberError;
use crate::kyber::fips202::shake256;
use crate::kyber::params::{KYBER_SSBYTES, KYBER_SYMBYTES};
use crate::kyber::symmetric::hash_sha3_256;
use crate::mlkem::check::check_len;
use crate::mlkem::kem::{self, SharedSecret};
use crate::mlkem::params::MlKem768;
use crate::x25519::{x25519, X25519_BASE, X25519_BYTES};
use rand::rngs::SysRng;
use rand_core::TryCryptoRng;
use zeroize::Zeroizing;

/// The ML-KEM parameter set of X-Wing (section 4).
const K: usize = MlKem768::K;

/// Decapsulation key: a seed (section 5.1, "32 bytes").
pub(crate) const SK_BYTES: usize = KYBER_SYMBYTES;
/// Encapsulation key: `pk_M || pk_X` (section 5.1, 1216 bytes).
pub(crate) const PK_BYTES: usize = MlKem768::EK_BYTES + X25519_BYTES;
/// Ciphertext: `ct_M || ct_X` (section 5.1, 1120 bytes).
pub(crate) const CT_BYTES: usize = MlKem768::CT_BYTES + X25519_BYTES;
/// SHAKE256 output of expandDecapsulationKey: `d || z || sk_X` (section 5.2,
/// 96 bytes).
const EXPANDED_BYTES: usize = 2 * KYBER_SYMBYTES + X25519_BYTES;
/// XWingLabel (section 5.3): the six ASCII bytes `\.//^\`, 5c2e2f2f5e5c.
const LABEL: &[u8] = br"\.//^\";
/// Input of the combiner: `ss_M || ss_X || ct_X || pk_X || XWingLabel`.
const COMBINER_INPUT_BYTES: usize = KYBER_SSBYTES + 3 * X25519_BYTES + LABEL.len();

type Seed = [u8; SK_BYTES];
type CurveBytes = [u8; X25519_BYTES];
/// `(pk, sk)`; the seed `sk` is wiped on drop.
pub(crate) type Keypair = (Vec<u8>, Zeroizing<Seed>);

/// `(sk_M, sk_X, pk_M, pk_X)` of expandDecapsulationKey.
struct ExpandedKey {
    sk_m: Zeroizing<Vec<u8>>,
    sk_x: Zeroizing<CurveBytes>,
    pk_m: Vec<u8>,
    pk_x: CurveBytes,
}

/// A fixed-size copy of `bytes`, whose length the caller has checked.
fn curve_bytes(bytes: &[u8]) -> CurveBytes {
    debug_assert_eq!(bytes.len(), X25519_BYTES);
    let mut out = [0u8; X25519_BYTES];
    out.copy_from_slice(bytes);
    out
}

/// The seed as an array, or an error for a wrong length.
fn seed_from(sk: &[u8]) -> Result<Zeroizing<Seed>, KyberError> {
    check_len("sk", SK_BYTES, sk.len())?;
    let mut seed = Zeroizing::new([0u8; SK_BYTES]);
    seed.copy_from_slice(sk);
    Ok(seed)
}

/// expandDecapsulationKey (section 5.2).
fn expand(sk: &Seed) -> ExpandedKey {
    // expanded = SHAKE256(sk, 96*8)
    let mut expanded = Zeroizing::new([0u8; EXPANDED_BYTES]);
    shake256(&mut expanded[..], EXPANDED_BYTES, sk, sk.len());
    let (d_bytes, rest) = expanded.split_at(KYBER_SYMBYTES);
    let (z_bytes, sk_x_bytes) = rest.split_at(KYBER_SYMBYTES);
    let mut d = Zeroizing::new([0u8; KYBER_SYMBYTES]);
    d.copy_from_slice(d_bytes);
    let mut z = Zeroizing::new([0u8; KYBER_SYMBYTES]);
    z.copy_from_slice(z_bytes);
    // (pk_M, sk_M) = ML-KEM-768.KeyGen_internal(expanded[0:32], expanded[32:64])
    let (pk_m, sk_m) = kem::keygen_from_seed::<K>(&d, &z);
    // sk_X = expanded[64:96]
    let sk_x = Zeroizing::new(curve_bytes(sk_x_bytes));
    // pk_X = X25519(sk_X, X25519_BASE); a public value.
    let pk_x = *x25519(&sk_x, &X25519_BASE);
    ExpandedKey {
        sk_m,
        sk_x,
        pk_m,
        pk_x,
    }
}

/// Combiner (section 5.3): SHA3-256 over one fixed-size buffer, so no copy of
/// the secrets is left behind by a growing vector.
fn combiner(
    ss_m: &[u8; KYBER_SSBYTES],
    ss_x: &CurveBytes,
    ct_x: &CurveBytes,
    pk_x: &CurveBytes,
) -> SharedSecret {
    let mut input = Zeroizing::new([0u8; COMBINER_INPUT_BYTES]);
    let mut offset = 0;
    for part in [&ss_m[..], &ss_x[..], &ct_x[..], &pk_x[..], LABEL] {
        input[offset..offset + part.len()].copy_from_slice(part);
        offset += part.len();
    }
    debug_assert_eq!(offset, COMBINER_INPUT_BYTES);
    let mut ss = Zeroizing::new([0u8; KYBER_SSBYTES]);
    hash_sha3_256(&mut ss[..], &input[..], COMBINER_INPUT_BYTES);
    ss
}

/// `concat(pk_M, pk_X)` for an expanded key.
fn encode_pk(expanded: &ExpandedKey) -> Vec<u8> {
    let mut pk = Vec::with_capacity(PK_BYTES);
    pk.extend_from_slice(&expanded.pk_m);
    pk.extend_from_slice(&expanded.pk_x);
    debug_assert_eq!(pk.len(), PK_BYTES);
    pk
}

/// GenerateKeyPair (section 5.2) with the generator as a parameter, so tests
/// can make it fail.
fn keygen_with<R: TryCryptoRng>(rng: &mut R) -> Result<Keypair, KyberError> {
    // sk = random(32)
    let sk = kem::random_seed(rng)?;
    let pk = encode_pk(&expand(&sk));
    Ok((pk, sk))
}

/// GenerateKeyPair (section 5.2), with the seed from the OS generator.
pub(crate) fn keygen() -> Result<Keypair, KyberError> {
    keygen_with(&mut SysRng)
}

/// GenerateKeyPairDerand (section 5.2.1): the encapsulation key of the seed
/// `sk`. This is how a stored key is loaded, not a test-only path.
pub(crate) fn public_key(sk: &[u8]) -> Result<Vec<u8>, KyberError> {
    let sk = seed_from(sk)?;
    Ok(encode_pk(&expand(&sk)))
}

/// Encapsulate (section 5.4) with the generator as a parameter. The ML-KEM
/// half goes first: its section 7.2 check then runs before any randomness is
/// drawn, and `m` is the first half and `ek_X` the second half of what the
/// generator yields, which is the `eseed` layout of EncapsulateDerand
/// (section 5.4.1). The draft's vectors therefore run through this function,
/// and so do HPKE's (`src/hpke.rs`).
pub(crate) fn encaps_with<R: TryCryptoRng>(
    pk: &[u8],
    rng: &mut R,
) -> Result<(SharedSecret, Vec<u8>), KyberError> {
    check_len("pk", PK_BYTES, pk.len())?;
    // pk_M = pk[0:1184], pk_X = pk[1184:1216]
    let (pk_m, pk_x) = pk.split_at(MlKem768::EK_BYTES);
    let pk_x = curve_bytes(pk_x);
    // (ss_M, ct_M) = ML-KEM-768.Encaps(pk_M)
    let (ss_m, ct_m) = kem::encaps_with::<K, R>(pk_m, rng)?;
    // ek_X = random(32)
    let ek_x = kem::random_seed(rng)?;
    // ct_X = X25519(ek_X, X25519_BASE)
    let ct_x = x25519(&ek_x, &X25519_BASE);
    // ss_X = X25519(ek_X, pk_X)
    let ss_x = x25519(&ek_x, &pk_x);
    // ss = Combiner(ss_M, ss_X, ct_X, pk_X)
    let ss = combiner(&ss_m, &ss_x, &ct_x, &pk_x);
    // ct = concat(ct_M, ct_X)
    let mut ct = Vec::with_capacity(CT_BYTES);
    ct.extend_from_slice(&ct_m);
    ct.extend_from_slice(&ct_x[..]);
    Ok((ss, ct))
}

/// Encapsulate (section 5.4): `(ss, ct)` for the encapsulation key `pk`.
pub(crate) fn encaps(pk: &[u8]) -> Result<(SharedSecret, Vec<u8>), KyberError> {
    encaps_with(pk, &mut SysRng)
}

/// Decapsulate (section 5.5). Both lengths are checked before the seed is
/// touched.
pub(crate) fn decaps(ct: &[u8], sk: &[u8]) -> Result<SharedSecret, KyberError> {
    check_len("ct", CT_BYTES, ct.len())?;
    let sk = seed_from(sk)?;
    // (sk_M, sk_X, pk_M, pk_X) = expandDecapsulationKey(sk)
    let expanded = expand(&sk);
    // ct_M = ct[0:1088], ct_X = ct[1088:1120]
    let (ct_m, ct_x) = ct.split_at(MlKem768::CT_BYTES);
    let ct_x = curve_bytes(ct_x);
    // ss_M = ML-KEM-768.Decapsulate(ct_M, sk_M)
    let ss_m = kem::decaps::<K>(&expanded.sk_m, ct_m)?;
    // ss_X = X25519(sk_X, ct_X)
    let ss_x = x25519(&expanded.sk_x, &ct_x);
    // return Combiner(ss_M, ss_X, ct_X, pk_X)
    Ok(combiner(&ss_m, &ss_x, &ct_x, &expanded.pk_x))
}

/// Whether `pk` is the encapsulation key of the seed `sk`. Both sides of the
/// comparison are public values.
pub(crate) fn check_keypair(pk: &[u8], sk: &[u8]) -> Result<(), KyberError> {
    check_len("pk", PK_BYTES, pk.len())?;
    if public_key(sk)? == pk {
        Ok(())
    } else {
        Err(KyberError::KeyPairMismatch)
    }
}

#[cfg(test)]
pub(crate) mod tests;
