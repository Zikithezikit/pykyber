//! Tests of the X-Wing core: the draft's own vectors, the properties the
//! design relies on, and a differential test against RustCrypto `x-wing`
//! (a dev-dependency written independently of this crate; no code is shared).

use super::*;
use rand::rngs::StdRng;
use rand::SeedableRng;
use serde_json::Value;
use std::num::NonZeroU32;
use x_wing::{Decapsulate, Decapsulator, KeyExport};

/// `spec/test-vectors.json` of the draft's repository at the commit tagged
/// draft-connolly-cfrg-xwing-kem-11, fetched by `scripts/fetch_vectors.py`
/// (pinned in the manifest, never committed). A missing file fails the test.
const VECTOR_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/vectors/external/xwing/test-vectors.json"
);
/// Vectors in that file (the three of the draft's Appendix C).
const VECTOR_COUNT: usize = 3;
const HEX_DIGITS_PER_BYTE: usize = 2;
const HEX_RADIX: u32 = 16;
/// `eseed` of EncapsulateDerand (section 5.4.1): `m || ek_X`.
const ESEED_BYTES: usize = KYBER_SYMBYTES + X25519_BYTES;
/// Rounds of the randomized tests.
const ROUNDS: usize = 50;
/// Seed of the generator for reproducible test inputs.
const PRNG_SEED: u64 = 0x5857_494e_4731_3121;
/// The top bit of the last byte of a u-coordinate, which X25519 ignores
/// (RFC 7748 section 5).
const IGNORED_BIT: u8 = 1 << (u8::BITS - 1);
/// Bits of a coefficient in the encoding of an ML-KEM key (ByteEncode12).
const COEFFICIENT_BITS: u32 = 12;
/// The bits of the first coefficient that sit in the second byte of the key.
pub(crate) const COEFFICIENT_HIGH_BITS: u8 = (1 << (COEFFICIENT_BITS - u8::BITS)) - 1;

pub(crate) fn unhex(digits: &str) -> Vec<u8> {
    (0..digits.len())
        .step_by(HEX_DIGITS_PER_BYTE)
        .map(|i| u8::from_str_radix(&digits[i..i + HEX_DIGITS_PER_BYTE], HEX_RADIX).unwrap())
        .collect()
}

/// A generator that hands out the given bytes in order and fails once they
/// are used up: the draft's `eseed`, or a generator that breaks part-way.
pub(crate) struct ReplayRng {
    bytes: Vec<u8>,
    used: usize,
}

impl ReplayRng {
    pub(crate) fn new(bytes: &[u8]) -> Self {
        ReplayRng {
            bytes: bytes.to_vec(),
            used: 0,
        }
    }
}

impl RngCore for ReplayRng {
    fn next_u32(&mut self) -> u32 {
        unimplemented!("the KEM only fills byte buffers")
    }
    fn next_u64(&mut self) -> u64 {
        unimplemented!("the KEM only fills byte buffers")
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.try_fill_bytes(dest).unwrap()
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        let end = self.used + dest.len();
        if end > self.bytes.len() {
            return Err(NonZeroU32::new(rand_core::Error::CUSTOM_START)
                .unwrap()
                .into());
        }
        dest.copy_from_slice(&self.bytes[self.used..end]);
        self.used = end;
        Ok(())
    }
}
impl CryptoRng for ReplayRng {}

fn random<const N: usize>(rng: &mut StdRng) -> [u8; N] {
    let mut out = [0u8; N];
    rng.fill_bytes(&mut out);
    out
}

/// Appendix C: key generation from `seed`, encapsulation with `eseed` and
/// decapsulation, all through the functions the bindings call.
#[test]
fn draft_vectors() {
    let text = std::fs::read_to_string(VECTOR_FILE)
        .unwrap_or_else(|e| panic!("{VECTOR_FILE}: {e}; run scripts/fetch_vectors.py"));
    let vectors: Value = serde_json::from_str(&text).unwrap();
    let vectors = vectors.as_array().unwrap();
    assert_eq!(vectors.len(), VECTOR_COUNT);
    for (number, vector) in vectors.iter().enumerate() {
        let field = |name: &str| unhex(vector[name].as_str().unwrap());
        let (seed, sk, pk) = (field("seed"), field("sk"), field("pk"));
        let (eseed, ct, ss) = (field("eseed"), field("ct"), field("ss"));
        assert_eq!(sk, seed, "vector {number}: the key is the seed");

        // GenerateKeyPairDerand, and GenerateKeyPair fed the same bytes.
        assert_eq!(public_key(&seed).unwrap(), pk, "vector {number}: pk");
        let (generated_pk, generated_sk) = keygen_with(&mut ReplayRng::new(&seed)).unwrap();
        assert_eq!(generated_pk, pk, "vector {number}: generated pk");
        assert_eq!(generated_sk[..], sk[..], "vector {number}: generated sk");

        assert_eq!(eseed.len(), ESEED_BYTES);
        let (our_ss, our_ct) = encaps_with(&pk, &mut ReplayRng::new(&eseed)).unwrap();
        assert_eq!(our_ct, ct, "vector {number}: ct");
        assert_eq!(our_ss[..], ss[..], "vector {number}: ss");

        assert_eq!(
            decaps(&ct, &sk).unwrap()[..],
            ss[..],
            "vector {number}: decaps"
        );
        check_keypair(&pk, &sk).unwrap();
    }
}

/// SHAKE256 with the 96-byte output of expandDecapsulationKey. A wrong
/// expansion would still round-trip against itself, so this is a known answer:
/// `hashlib.shake_256(seed).hexdigest(96)` for the seed of the first vector.
#[test]
fn expansion_known_answer() {
    let seed = unhex("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26");
    let expected = unhex(concat!(
        "c44829d2b269887f6150dfaee5a25a704cbc607e57d18a2ffc8734633333cff0",
        "f0fc6fa4e4827531168087ef223e9b070c5a78a789fd46d4c604d69b1139d4da",
        "cd3f2cce66ed130e5e73a0ebd454e15488885a2a1544252a20e0f58b6e8fc27b",
    ));
    let mut expanded = [0u8; EXPANDED_BYTES];
    shake256(&mut expanded, EXPANDED_BYTES, &seed, seed.len());
    assert_eq!(expanded[..], expected[..]);
}

#[test]
fn sizes_match_the_draft() {
    // Section 5.1.
    assert_eq!((SK_BYTES, PK_BYTES, CT_BYTES), (32, 1216, 1120));
    assert_eq!(LABEL, unhex("5c2e2f2f5e5c"));
    let (pk, sk) = keygen().unwrap();
    let (ss, ct) = encaps(&pk).unwrap();
    assert_eq!((pk.len(), ct.len(), ss.len()), (PK_BYTES, CT_BYTES, 32));
    assert_eq!(decaps(&ct, &sk[..]).unwrap(), ss);
}

/// Changing any part of the ciphertext gives a different secret and never an
/// error. That includes the top bit of `ct_X`, which X25519 itself ignores:
/// the combiner hashes `ct_X` as received.
#[test]
fn a_changed_ciphertext_gives_another_secret() {
    let (pk, sk) = keygen().unwrap();
    let (ss, ct) = encaps(&pk).unwrap();
    for position in 0..CT_BYTES {
        let mut changed = ct.clone();
        changed[position] ^= 1;
        assert_ne!(decaps(&changed, &sk[..]).unwrap(), ss, "byte {position}");
    }
    let mut changed = ct.clone();
    changed[CT_BYTES - 1] ^= IGNORED_BIT;
    assert_ne!(decaps(&changed, &sk[..]).unwrap(), ss);
}

/// Every byte of the seed matters.
#[test]
fn a_changed_seed_gives_another_secret() {
    let (pk, sk) = keygen().unwrap();
    let (ss, ct) = encaps(&pk).unwrap();
    for position in 0..SK_BYTES {
        let mut changed = *sk;
        changed[position] ^= 1;
        assert_ne!(decaps(&ct, &changed).unwrap(), ss, "byte {position}");
    }
}

/// `pk_X` is hashed as given. With its ignored top bit set the X25519 results
/// are the same, but the sender's secret no longer matches the receiver's.
#[test]
fn the_x25519_public_key_is_bound() {
    let (pk, sk) = keygen().unwrap();
    let mut other_encoding = pk.clone();
    other_encoding[PK_BYTES - 1] ^= IGNORED_BIT;
    let (ss, ct) = encaps(&other_encoding).unwrap();
    assert_ne!(decaps(&ct, &sk[..]).unwrap(), ss);
    assert_eq!(
        check_keypair(&other_encoding, &sk[..]),
        Err(KyberError::KeyPairMismatch)
    );
}

#[test]
fn wrong_lengths_are_errors() {
    let (pk, sk) = keygen().unwrap();
    let (_, ct) = encaps(&pk).unwrap();
    let wrong =
        |param, expected: usize, actual| Some(KyberError::invalid_input(param, expected, actual));
    for delta in [-1isize, 1] {
        let resize = |bytes: &[u8]| {
            let mut out = bytes.to_vec();
            out.resize((bytes.len() as isize + delta) as usize, 0);
            out
        };
        let (bad_pk, bad_ct, bad_sk) = (resize(&pk), resize(&ct), resize(&sk[..]));
        let (pk_error, ct_error, sk_error) = (
            wrong("pk", PK_BYTES, bad_pk.len()),
            wrong("ct", CT_BYTES, bad_ct.len()),
            wrong("sk", SK_BYTES, bad_sk.len()),
        );
        assert_eq!(encaps(&bad_pk).err(), pk_error);
        assert_eq!(decaps(&bad_ct, &sk[..]).err(), ct_error);
        assert_eq!(decaps(&ct, &bad_sk).err(), sk_error);
        assert_eq!(public_key(&bad_sk).err(), sk_error);
        assert_eq!(check_keypair(&bad_pk, &sk[..]).err(), pk_error);
        assert_eq!(check_keypair(&pk, &bad_sk).err(), sk_error);
    }
}

/// A public key whose first ML-KEM coefficient is not reduced mod q fails the
/// FIPS 203 section 7.2 check, and it fails before the generator is asked for
/// anything: the empty generator below would otherwise report its own error.
#[test]
fn a_bad_ml_kem_key_is_refused_before_randomness_is_drawn() {
    let (mut pk, _) = keygen().unwrap();
    pk[0] = u8::MAX;
    pk[1] |= COEFFICIENT_HIGH_BITS;
    assert_eq!(
        encaps_with(&pk, &mut ReplayRng::new(&[])).err(),
        Some(KyberError::InvalidEncapsulationKey)
    );
}

/// A generator that fails at any point is an error, never a fallback.
#[test]
fn a_failing_generator_is_an_error() {
    assert_eq!(
        keygen_with(&mut ReplayRng::new(&[])).err(),
        Some(KyberError::RandomBytesGeneration)
    );
    let (pk, _) = keygen().unwrap();
    for available in [0, KYBER_SYMBYTES, ESEED_BYTES - 1] {
        let mut rng = ReplayRng::new(&vec![0u8; available]);
        assert_eq!(
            encaps_with(&pk, &mut rng).err(),
            Some(KyberError::RandomBytesGeneration),
            "{available} bytes available"
        );
    }
}

#[test]
fn check_keypair_tells_pairs_apart() {
    let (pk, sk) = keygen().unwrap();
    let (other_pk, other_sk) = keygen().unwrap();
    check_keypair(&pk, &sk[..]).unwrap();
    assert_eq!(
        check_keypair(&pk, &other_sk[..]),
        Err(KyberError::KeyPairMismatch)
    );
    assert_eq!(
        check_keypair(&other_pk, &sk[..]),
        Err(KyberError::KeyPairMismatch)
    );
}

/// Against RustCrypto `x-wing`: same public key for a seed, same ciphertext
/// and secret for a given `eseed`, and each side decapsulates what the other
/// produced, including a ciphertext with a flipped bit.
#[test]
fn differential_against_rustcrypto() {
    let mut rng = StdRng::seed_from_u64(PRNG_SEED);
    for round in 0..ROUNDS {
        let seed: [u8; SK_BYTES] = random(&mut rng);
        let eseed: [u8; ESEED_BYTES] = random(&mut rng);
        let theirs = x_wing::DecapsulationKey::from(seed);
        let their_pk = theirs.encapsulation_key().to_bytes();

        let pk = public_key(&seed).unwrap();
        assert_eq!(pk[..], their_pk[..], "round {round}: pk");

        let (ss, ct) = encaps_with(&pk, &mut ReplayRng::new(&eseed)).unwrap();
        let (their_ct, their_ss) = theirs
            .encapsulation_key()
            .encapsulate_deterministic(&eseed.into());
        assert_eq!(ct[..], their_ct[..], "round {round}: ct");
        assert_eq!(ss[..], their_ss[..], "round {round}: ss");
        assert_eq!(
            decaps(&their_ct, &seed).unwrap()[..],
            their_ss[..],
            "round {round}"
        );

        let mut changed = ct.clone();
        let position = rng.next_u64() as usize % CT_BYTES;
        changed[position] ^= 1 << (rng.next_u32() % u8::BITS);
        let their_changed = x_wing::Ciphertext::try_from(&changed[..]).unwrap();
        assert_eq!(
            decaps(&changed, &seed).unwrap()[..],
            theirs.decapsulate(&their_changed)[..],
            "round {round}: changed byte {position}"
        );
    }
}
