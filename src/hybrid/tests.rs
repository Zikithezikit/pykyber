//! Tests of the NIST-curve hybrids: the draft's own vectors and the
//! properties the design relies on. Every test runs for both KEMs.

use super::*;
use crate::xwing::tests::{unhex, ReplayRng, COEFFICIENT_HIGH_BITS};
use rand::rngs::StdRng;
use rand::SeedableRng;
use serde_json::Value;

/// `test-vectors.json` of the draft's repository at the commit tagged
/// draft-irtf-cfrg-concrete-hybrid-kems-04, fetched by
/// `scripts/fetch_vectors.py` (pinned in the manifest, never committed). A
/// missing file fails the test.
const VECTOR_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/vectors/external/hybrid_kems/test-vectors.json"
);
/// Vectors per KEM in that file.
const VECTOR_COUNT: usize = 10;
/// Seed of the generator for reproducible test inputs.
const PRNG_SEED: u64 = 0x4859_4252_4944_3331;
/// Tags of SEC 1 encodings this KEM must refuse although the bytes after
/// them are a point: the identity, both compressed forms, compact and both
/// hybrid forms.
const OTHER_TAGS: [u8; 6] = [0x00, 0x02, 0x03, 0x05, 0x06, 0x07];

/// Runs each generic test for MLKEM768-P256 and MLKEM1024-P384.
macro_rules! for_both_kems {
    ($($test:ident),* $(,)?) => {
        mod mlkem768_p256 {
            $(#[test]
            fn $test() {
                super::$test::<{ super::MlKem768::K }, super::NistP256>("mlkem768_p256");
            })*
        }
        mod mlkem1024_p384 {
            $(#[test]
            fn $test() {
                super::$test::<{ super::MlKem1024::K }, super::NistP384>("mlkem1024_p384");
            })*
        }
    };
}

for_both_kems!(
    draft_vectors,
    sizes_match_the_draft,
    a_changed_ml_kem_ciphertext_gives_another_secret,
    a_changed_curve_point_is_refused_or_gives_another_secret,
    a_changed_seed_gives_another_secret,
    the_curve_public_key_is_bound,
    wrong_lengths_are_errors,
    a_bad_key_is_refused_before_randomness_is_drawn,
    a_failing_generator_is_an_error,
    check_keypair_tells_pairs_apart,
);

fn vectors(name: &str) -> Vec<Value> {
    let text = std::fs::read_to_string(VECTOR_FILE)
        .unwrap_or_else(|e| panic!("{VECTOR_FILE}: {e}; run scripts/fetch_vectors.py"));
    let file: Value = serde_json::from_str(&text).unwrap();
    let vectors = file[name].as_array().unwrap().clone();
    assert_eq!(vectors.len(), VECTOR_COUNT);
    vectors
}

/// A key pair and an encapsulation to it, from a seeded generator.
fn fixture<const K: usize, C: NistCurve>() -> (Vec<u8>, Secret<SK_BYTES>, SharedSecret, Vec<u8>)
where
    Hybrid<K, C>: Instance,
{
    let mut rng = StdRng::seed_from_u64(PRNG_SEED);
    let (pk, sk) = Hybrid::<K, C>::keygen_with(&mut rng).unwrap();
    let (ss, ct) = Hybrid::<K, C>::encaps_with(&pk, &mut rng).unwrap();
    assert_eq!(Hybrid::<K, C>::decaps(&ct, &sk[..]).unwrap(), ss);
    (pk, sk, ss, ct)
}

/// Concrete appendix B: key generation from `seed`, encapsulation with
/// `randomness` and decapsulation, all through the functions the bindings
/// call. The two sub-keys of each vector check the SHAKE256 expansion: a
/// wrong one would still round-trip against itself.
fn draft_vectors<const K: usize, C: NistCurve>(name: &str)
where
    Hybrid<K, C>: Instance,
{
    for (number, vector) in vectors(name).iter().enumerate() {
        let field = |name: &str| unhex(vector[name].as_str().unwrap());
        let (seed, sk, pk) = (
            field("seed"),
            field("decapsulation_key"),
            field("encapsulation_key"),
        );
        let (randomness, ct, ss) = (
            field("randomness"),
            field("ciphertext"),
            field("shared_secret"),
        );
        assert_eq!(sk, seed, "vector {number}: the key is the seed");

        let mut expanded = vec![0u8; Hybrid::<K, C>::EXPANDED_BYTES];
        shake256(
            &mut expanded,
            Hybrid::<K, C>::EXPANDED_BYTES,
            &seed,
            seed.len(),
        );
        let (seed_pq, seed_t) = expanded.split_at(PQ_SEED_BYTES);
        assert_eq!(seed_pq, field("decapsulation_key_pq"), "vector {number}");
        // No vector of the draft has a rejected first candidate.
        assert_eq!(
            seed_t[..C::SCALAR_BYTES],
            field("decapsulation_key_t"),
            "vector {number}"
        );

        // DecapsToEncaps, and GenerateKeyPair fed the same bytes.
        assert_eq!(
            Hybrid::<K, C>::public_key(&seed).unwrap(),
            pk,
            "vector {number}: pk"
        );
        let (generated_pk, generated_sk) =
            Hybrid::<K, C>::keygen_with(&mut ReplayRng::new(&seed)).unwrap();
        assert_eq!(generated_pk, pk, "vector {number}: generated pk");
        assert_eq!(generated_sk[..], sk[..], "vector {number}: generated sk");

        assert_eq!(randomness.len(), KYBER_SYMBYTES + C::SEED_BYTES);
        let (our_ss, our_ct) =
            Hybrid::<K, C>::encaps_with(&pk, &mut ReplayRng::new(&randomness)).unwrap();
        assert_eq!(our_ct, ct, "vector {number}: ct");
        assert_eq!(our_ss[..], ss[..], "vector {number}: ss");

        assert_eq!(
            Hybrid::<K, C>::decaps(&ct, &sk).unwrap()[..],
            ss[..],
            "vector {number}: decaps"
        );
        Hybrid::<K, C>::check_keypair(&pk, &sk).unwrap();
    }
}

/// The same file has vectors for MLKEM768-X25519, which concrete 4.2 says is
/// X-Wing. `crate::xwing` was written from the X-Wing draft and must agree.
#[test]
fn the_x25519_vectors_agree_with_the_x_wing_module() {
    for (number, vector) in vectors("mlkem768_x25519").iter().enumerate() {
        let field = |name: &str| unhex(vector[name].as_str().unwrap());
        let (sk, pk) = (field("decapsulation_key"), field("encapsulation_key"));
        assert_eq!(
            crate::xwing::public_key(&sk).unwrap(),
            pk,
            "vector {number}"
        );
        assert_eq!(
            crate::xwing::decaps(&field("ciphertext"), &sk).unwrap()[..],
            field("shared_secret")[..],
            "vector {number}"
        );
    }
}

fn sizes_match_the_draft<const K: usize, C: NistCurve>(name: &str)
where
    Hybrid<K, C>: Instance,
{
    // Concrete 4.1 and 4.3: Nseed/Ndk, Nek, Nct and the label.
    let expected: (usize, usize, usize, &[u8]) = match name {
        "mlkem768_p256" => (32, 1249, 1153, b"MLKEM768-P256"),
        _ => (32, 1665, 1665, b"MLKEM1024-P384"),
    };
    assert_eq!(
        (
            SK_BYTES,
            Hybrid::<K, C>::PK_BYTES,
            Hybrid::<K, C>::CT_BYTES,
            Hybrid::<K, C>::LABEL
        ),
        expected
    );
    // The OS generator, not a seeded one.
    let (pk, sk) = Hybrid::<K, C>::keygen().unwrap();
    let (ss, ct) = Hybrid::<K, C>::encaps(&pk).unwrap();
    assert_eq!((pk.len(), ct.len()), (expected.1, expected.2));
    assert_eq!(Hybrid::<K, C>::decaps(&ct, &sk[..]).unwrap(), ss);
}

/// The ML-KEM part of the ciphertext rejects implicitly: any change gives a
/// different secret and never an error.
fn a_changed_ml_kem_ciphertext_gives_another_secret<const K: usize, C: NistCurve>(_: &str)
where
    Hybrid<K, C>: Instance,
{
    let (_, sk, ss, ct) = fixture::<K, C>();
    for position in 0..ParamSet::<K>::CT_BYTES {
        let mut changed = ct.clone();
        changed[position] ^= 1;
        assert_ne!(
            Hybrid::<K, C>::decaps(&changed, &sk[..]).unwrap(),
            ss,
            "byte {position}"
        );
    }
}

/// The curve part of the ciphertext rejects explicitly (framework 4.2). A
/// changed byte or another tag is not a point of the curve and is an error;
/// another valid point is accepted and gives a different secret.
fn a_changed_curve_point_is_refused_or_gives_another_secret<const K: usize, C: NistCurve>(_: &str)
where
    Hybrid<K, C>: Instance,
{
    let (pk, sk, ss, ct) = fixture::<K, C>();
    let point_start = ParamSet::<K>::CT_BYTES;
    for position in point_start..Hybrid::<K, C>::CT_BYTES {
        let mut changed = ct.clone();
        changed[position] ^= 1;
        assert_eq!(
            Hybrid::<K, C>::decaps(&changed, &sk[..]).err(),
            Some(HybridError::CiphertextPoint),
            "byte {position}"
        );
    }
    for tag in OTHER_TAGS {
        let mut changed = ct.clone();
        changed[point_start] = tag;
        assert_eq!(
            Hybrid::<K, C>::decaps(&changed, &sk[..]).err(),
            Some(HybridError::CiphertextPoint),
            "tag {tag}"
        );
    }
    let (_, other_ct) = Hybrid::<K, C>::encaps(&pk).unwrap();
    let mut spliced = ct.clone();
    spliced[point_start..].copy_from_slice(&other_ct[point_start..]);
    assert_ne!(Hybrid::<K, C>::decaps(&spliced, &sk[..]).unwrap(), ss);
}

/// Every byte of the seed matters.
fn a_changed_seed_gives_another_secret<const K: usize, C: NistCurve>(_: &str)
where
    Hybrid<K, C>: Instance,
{
    let (_, sk, ss, ct) = fixture::<K, C>();
    for position in 0..SK_BYTES {
        let mut changed = **sk;
        changed[position] ^= 1;
        assert_ne!(
            Hybrid::<K, C>::decaps(&ct, &changed).unwrap(),
            ss,
            "byte {position}"
        );
    }
}

/// `ek_T` goes into the combiner. A sender who used another valid point in
/// its place does not share a secret with the receiver.
fn the_curve_public_key_is_bound<const K: usize, C: NistCurve>(_: &str)
where
    Hybrid<K, C>: Instance,
{
    let (pk, sk, _, _) = fixture::<K, C>();
    let (other_pk, _) = Hybrid::<K, C>::keygen().unwrap();
    let point_start = ParamSet::<K>::EK_BYTES;
    let mut spliced = pk.clone();
    spliced[point_start..].copy_from_slice(&other_pk[point_start..]);
    let (ss, ct) = Hybrid::<K, C>::encaps(&spliced).unwrap();
    assert_ne!(Hybrid::<K, C>::decaps(&ct, &sk[..]).unwrap(), ss);
    assert_eq!(
        Hybrid::<K, C>::check_keypair(&spliced, &sk[..]),
        Err(KyberError::KeyPairMismatch.into())
    );
}

fn wrong_lengths_are_errors<const K: usize, C: NistCurve>(_: &str)
where
    Hybrid<K, C>: Instance,
{
    let (pk, sk, _, ct) = fixture::<K, C>();
    let wrong = |param, expected, actual| {
        Some(HybridError::Kem(KyberError::invalid_input(
            param, expected, actual,
        )))
    };
    let (pk_bytes, ct_bytes) = (Hybrid::<K, C>::PK_BYTES, Hybrid::<K, C>::CT_BYTES);
    for cut in [1, pk_bytes] {
        let short = &pk[..pk_bytes - cut];
        assert_eq!(
            Hybrid::<K, C>::encaps(short).err(),
            wrong("pk", pk_bytes, short.len())
        );
        assert_eq!(
            Hybrid::<K, C>::check_keypair(short, &sk[..]).err(),
            wrong("pk", pk_bytes, short.len())
        );
    }
    let long_ct = [&ct[..], &[0]].concat();
    assert_eq!(
        Hybrid::<K, C>::decaps(&long_ct, &sk[..]).err(),
        wrong("ct", ct_bytes, ct_bytes + 1)
    );
    for sk_len in [0, SK_BYTES - 1, SK_BYTES + 1, ParamSet::<K>::DK_BYTES] {
        let bad_sk = vec![0u8; sk_len];
        assert_eq!(
            Hybrid::<K, C>::decaps(&ct, &bad_sk).err(),
            wrong("sk", SK_BYTES, sk_len)
        );
        assert_eq!(
            Hybrid::<K, C>::public_key(&bad_sk).err(),
            wrong("sk", SK_BYTES, sk_len)
        );
    }
}

/// A key whose curve point is not on the curve, or whose first ML-KEM
/// coefficient is not reduced mod q (FIPS 203 section 7.2), is refused, and
/// before the generator is asked for anything: the empty generator below
/// would otherwise report its own error.
fn a_bad_key_is_refused_before_randomness_is_drawn<const K: usize, C: NistCurve>(_: &str)
where
    Hybrid<K, C>: Instance,
{
    let (pk, _, _, _) = fixture::<K, C>();
    let encaps = |pk: &[u8]| Hybrid::<K, C>::encaps_with(pk, &mut ReplayRng::new(&[])).err();
    let point_start = ParamSet::<K>::EK_BYTES;
    for position in [point_start + 1, Hybrid::<K, C>::PK_BYTES - 1] {
        let mut off_curve = pk.clone();
        off_curve[position] ^= 1;
        assert_eq!(encaps(&off_curve), Some(HybridError::EncapsulationKeyPoint));
    }
    for tag in OTHER_TAGS {
        let mut other_tag = pk.clone();
        other_tag[point_start] = tag;
        assert_eq!(encaps(&other_tag), Some(HybridError::EncapsulationKeyPoint));
    }
    let mut not_reduced = pk.clone();
    not_reduced[0] = u8::MAX;
    not_reduced[1] |= COEFFICIENT_HIGH_BITS;
    assert_eq!(
        encaps(&not_reduced),
        Some(KyberError::InvalidEncapsulationKey.into())
    );
}

/// A generator that fails at any point is an error, never a fallback. So is
/// one that is stuck: all zeros gives the scalar 0 and all ones a scalar
/// above the order, and RandomScalar accepts neither.
fn a_failing_generator_is_an_error<const K: usize, C: NistCurve>(_: &str)
where
    Hybrid<K, C>: Instance,
{
    let failure = Some(HybridError::Kem(KyberError::RandomBytesGeneration));
    assert_eq!(
        Hybrid::<K, C>::keygen_with(&mut ReplayRng::new(&[])).err(),
        failure
    );
    let (pk, _, _, _) = fixture::<K, C>();
    let randomness_bytes = KYBER_SYMBYTES + C::SEED_BYTES;
    for available in [0, KYBER_SYMBYTES, randomness_bytes - 1] {
        let mut rng = ReplayRng::new(&vec![0u8; available]);
        assert_eq!(
            Hybrid::<K, C>::encaps_with(&pk, &mut rng).err(),
            failure,
            "{available} bytes available"
        );
    }
    for stuck in [u8::MIN, u8::MAX] {
        let mut rng = ReplayRng::new(&vec![stuck; randomness_bytes]);
        assert_eq!(
            Hybrid::<K, C>::encaps_with(&pk, &mut rng).err(),
            failure,
            "generator stuck on {stuck}"
        );
    }
}

fn check_keypair_tells_pairs_apart<const K: usize, C: NistCurve>(_: &str)
where
    Hybrid<K, C>: Instance,
{
    let (pk, sk) = Hybrid::<K, C>::keygen().unwrap();
    let (other_pk, other_sk) = Hybrid::<K, C>::keygen().unwrap();
    Hybrid::<K, C>::check_keypair(&pk, &sk[..]).unwrap();
    let mismatch = Err(KyberError::KeyPairMismatch.into());
    assert_eq!(Hybrid::<K, C>::check_keypair(&pk, &other_sk[..]), mismatch);
    assert_eq!(Hybrid::<K, C>::check_keypair(&other_pk, &sk[..]), mismatch);
}
