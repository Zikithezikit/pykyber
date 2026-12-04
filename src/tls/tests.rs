//! Tests of the TLS 1.3 hybrid groups. RFC 10024 has no test vectors, so the
//! layout is checked against the sizes and the order its sections 4.1 to 4.3
//! state, and the exchange with an independent implementation is in
//! `python/tests/test_tls_hybrid_groups.py`.

use super::*;
use crate::kyber::params::KYBER_SYMBYTES;
use crate::xwing::tests::{unhex, ReplayRng, COEFFICIENT_HIGH_BITS};
use rand::rngs::StdRng;
use rand::SeedableRng;
use serde_json::Value;

/// One group as RFC 10024 states it: which part comes first (sections 4.1 to
/// 4.3) and the sizes in bytes of the ML-KEM encapsulation key and
/// ciphertext, the ECDHE key share and the ECDHE shared secret.
struct Rfc {
    ml_kem_first: bool,
    ek: usize,
    ct: usize,
    ecdhe_share: usize,
    ecdhe_secret: usize,
}

/// "1216 bytes (1184 bytes for the ML-KEM part and 32 bytes for X25519)",
/// "1120 bytes (1088 ... and 32 ...)", "64 bytes (32 bytes for each part)".
const X25519_MLKEM768: Rfc = Rfc {
    ml_kem_first: true,
    ek: 1184,
    ct: 1088,
    ecdhe_share: 32,
    ecdhe_secret: 32,
};
/// "1249 bytes (65 bytes for the secp256r1 part and 1184 bytes for ML-KEM)",
/// "1153 bytes (1088 ... and 65 ...)", "64 bytes (32 bytes for each part)".
const SECP256R1_MLKEM768: Rfc = Rfc {
    ml_kem_first: false,
    ek: 1184,
    ct: 1088,
    ecdhe_share: 65,
    ecdhe_secret: 32,
};
/// "1665 bytes (97 bytes for the secp384r1 part and 1568 for ML-KEM)", "1665
/// bytes (1568 ... and 97 ...)", "80 bytes (48 bytes for the ECDHE part and
/// 32 bytes for the ML-KEM part)".
const SECP384R1_MLKEM1024: Rfc = Rfc {
    ml_kem_first: false,
    ek: 1568,
    ct: 1568,
    ecdhe_share: 97,
    ecdhe_secret: 48,
};
/// The ML-KEM shared secret: "32 bytes" in each group of section 4.3.
const ML_KEM_SECRET: usize = 32;

impl Rfc {
    /// `(ML-KEM part, ECDHE part)` of a value whose ML-KEM part has `ml_kem`
    /// bytes, by the offsets the RFC gives rather than by `Group::split`.
    fn parts<'a>(&self, joined: &'a [u8], ml_kem: usize) -> (&'a [u8], &'a [u8]) {
        if self.ml_kem_first {
            joined.split_at(ml_kem)
        } else {
            let (ecdhe, ml_kem) = joined.split_at(joined.len() - ml_kem);
            (ml_kem, ecdhe)
        }
    }

    /// The two parts in the order of the RFC.
    fn concat(&self, ml_kem: &[u8], ecdhe: &[u8]) -> Vec<u8> {
        if self.ml_kem_first {
            [ml_kem, ecdhe].concat()
        } else {
            [ecdhe, ml_kem].concat()
        }
    }
}

/// Seed of the generator for reproducible test inputs.
const PRNG_SEED: u64 = 0x544c_5331_3348_5942;
/// Tags of SEC 1 encodings a share must not have although the bytes after
/// them are a point: the identity, both compressed forms, compact and both
/// hybrid forms.
const OTHER_TAGS: [u8; 6] = [0x00, 0x02, 0x03, 0x05, 0x06, 0x07];
/// Fetched by `scripts/fetch_vectors.py` (pinned in the manifest, never
/// committed). A missing file fails the test.
const WYCHEPROOF_X25519: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/vectors/external/wycheproof/x25519_test.json"
);

/// Runs each generic test for the three groups.
macro_rules! for_all_groups {
    ($($test:ident),* $(,)?) => {
        mod x25519_mlkem768 {
            $(#[test]
            fn $test() {
                super::$test::<{ super::MlKem768::K }, super::X25519>(&super::X25519_MLKEM768);
            })*
        }
        mod secp256r1_mlkem768 {
            $(#[test]
            fn $test() {
                super::$test::<{ super::MlKem768::K }, super::NistP256>(&super::SECP256R1_MLKEM768);
            })*
        }
        mod secp384r1_mlkem1024 {
            $(#[test]
            fn $test() {
                super::$test::<{ super::MlKem1024::K }, super::NistP384>(&super::SECP384R1_MLKEM1024);
            })*
        }
    };
}

for_all_groups!(
    layout_follows_the_rfc,
    a_changed_ml_kem_ciphertext_gives_another_secret,
    wrong_lengths_are_errors,
    a_bad_encapsulation_key_is_refused_before_randomness_is_drawn,
    a_bad_decapsulation_key_is_refused,
    a_failing_generator_is_an_error,
    check_keypair_tells_pairs_apart,
);

/// `(client share, private state, shared secret, server share)`.
type Exchange = (Vec<u8>, Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>, Vec<u8>);

/// A client share, its private state and a server's answer, from a seeded
/// generator.
fn fixture<const K: usize, E: Ecdhe>() -> Exchange
where
    Group<K, E>: Defined,
{
    let mut rng = StdRng::seed_from_u64(PRNG_SEED);
    let (client_share, sk) = Group::<K, E>::keygen_with(&mut rng).unwrap();
    let (secret, server_share) = Group::<K, E>::encaps_with(&client_share, &mut rng).unwrap();
    assert_eq!(Group::<K, E>::decaps(&server_share, &sk).unwrap(), secret);
    (client_share, sk, secret, server_share)
}

/// RFC 10024 sections 4.1 to 4.3: the sizes, the order of the parts, and the
/// shared secret as the two component secrets side by side with nothing
/// added. The component secrets are computed again here from the parts.
fn layout_follows_the_rfc<const K: usize, E: Ecdhe>(rfc: &Rfc)
where
    Group<K, E>: Defined,
{
    let (client_share, sk, secret, server_share) = fixture::<K, E>();
    assert_eq!(client_share.len(), rfc.ek + rfc.ecdhe_share);
    assert_eq!(server_share.len(), rfc.ct + rfc.ecdhe_share);
    assert_eq!(secret.len(), ML_KEM_SECRET + rfc.ecdhe_secret);
    assert_eq!(Group::<K, E>::CLIENT_SHARE_BYTES, client_share.len());
    assert_eq!(Group::<K, E>::SERVER_SHARE_BYTES, server_share.len());

    let (ek, client_ecdhe) = rfc.parts(&client_share, rfc.ek);
    let (ct, server_ecdhe) = rfc.parts(&server_share, rfc.ct);
    let (dk, private) = rfc.parts(&sk, ParamSet::<K>::DK_BYTES);
    // The ML-KEM parts are an ML-KEM key pair and a ciphertext for it.
    kem::check_keypair::<K>(ek, dk).unwrap();
    let ml_kem_secret = kem::decaps::<K>(dk, ct).unwrap();
    // The ECDHE parts are the two public values of one exchange.
    assert_eq!(E::share(private).unwrap(), client_ecdhe);
    let ecdhe_secret = E::agree(private, &E::peer(server_ecdhe).unwrap()).unwrap();
    assert_eq!(ecdhe_secret.len(), rfc.ecdhe_secret);
    assert_eq!(
        secret[..],
        rfc.concat(&ml_kem_secret[..], &ecdhe_secret)[..]
    );
}

/// ML-KEM rejects implicitly, so a changed ML-KEM ciphertext is not an
/// error. Only the ML-KEM half of the secret changes.
fn a_changed_ml_kem_ciphertext_gives_another_secret<const K: usize, E: Ecdhe>(rfc: &Rfc)
where
    Group<K, E>: Defined,
{
    let (_, sk, secret, server_share) = fixture::<K, E>();
    let ct_start = if rfc.ml_kem_first { 0 } else { rfc.ecdhe_share };
    for position in [ct_start, ct_start + rfc.ct - 1] {
        let mut changed = server_share.clone();
        changed[position] ^= 1;
        let other = Group::<K, E>::decaps(&changed, &sk).unwrap();
        let (ml_kem, ecdhe) = rfc.parts(&secret, ML_KEM_SECRET);
        let (other_ml_kem, other_ecdhe) = rfc.parts(&other, ML_KEM_SECRET);
        assert_ne!(other_ml_kem, ml_kem);
        assert_eq!(other_ecdhe, ecdhe);
    }
}

fn wrong_lengths_are_errors<const K: usize, E: Ecdhe>(_: &Rfc)
where
    Group<K, E>: Defined,
{
    let (client_share, sk, _, server_share) = fixture::<K, E>();
    let wrong = |param, expected, actual| {
        Some(TlsError::Kem(KyberError::invalid_input(
            param, expected, actual,
        )))
    };
    let client_bytes = Group::<K, E>::CLIENT_SHARE_BYTES;
    let server_bytes = Group::<K, E>::SERVER_SHARE_BYTES;
    let sk_bytes = Group::<K, E>::SK_BYTES;
    for len in [0, client_bytes - 1, client_bytes + 1] {
        let share = vec![0u8; len];
        assert_eq!(
            Group::<K, E>::encaps(&share).err(),
            wrong("client share", client_bytes, len)
        );
        assert_eq!(
            Group::<K, E>::check_keypair(&share, &sk).err(),
            wrong("client share", client_bytes, len)
        );
    }
    for len in [0, server_bytes - 1, server_bytes + 1] {
        assert_eq!(
            Group::<K, E>::decaps(&vec![0u8; len], &sk).err(),
            wrong("server share", server_bytes, len)
        );
    }
    for len in [0, sk_bytes - 1, sk_bytes + 1, ParamSet::<K>::DK_BYTES] {
        let bad_sk = vec![0u8; len];
        assert_eq!(
            Group::<K, E>::decaps(&server_share, &bad_sk).err(),
            wrong("sk", sk_bytes, len)
        );
        assert_eq!(
            Group::<K, E>::check_keypair(&client_share, &bad_sk).err(),
            wrong("sk", sk_bytes, len)
        );
    }
}

/// RFC 10024 section 4.2: a client share whose first ML-KEM coefficient is
/// not reduced mod q fails the check of FIPS 203 section 7.2. It is refused
/// before the generator is asked for anything: the empty generator below
/// would otherwise report its own error.
fn a_bad_encapsulation_key_is_refused_before_randomness_is_drawn<const K: usize, E: Ecdhe>(
    rfc: &Rfc,
) where
    Group<K, E>: Defined,
{
    let (client_share, _, _, _) = fixture::<K, E>();
    let ek_start = if rfc.ml_kem_first { 0 } else { rfc.ecdhe_share };
    let mut not_reduced = client_share.clone();
    not_reduced[ek_start] = u8::MAX;
    not_reduced[ek_start + 1] |= COEFFICIENT_HIGH_BITS;
    assert_eq!(
        Group::<K, E>::encaps_with(&not_reduced, &mut ReplayRng::new(&[])).err(),
        Some(KyberError::InvalidEncapsulationKey.into())
    );
}

/// A private state whose ML-KEM key fails the hash check of FIPS 203 section
/// 7.3 is refused.
fn a_bad_decapsulation_key_is_refused<const K: usize, E: Ecdhe>(rfc: &Rfc)
where
    Group<K, E>: Defined,
{
    let (_, sk, _, server_share) = fixture::<K, E>();
    let dk_start = if rfc.ml_kem_first {
        0
    } else {
        E::PRIVATE_BYTES
    };
    // dk = dk_PKE || ek || H(ek) || z: the last byte of H(ek).
    let hash_end = dk_start + ParamSet::<K>::DK_BYTES - KYBER_SYMBYTES - 1;
    let mut bad_hash = sk.to_vec();
    bad_hash[hash_end] ^= 1;
    assert_eq!(
        Group::<K, E>::decaps(&server_share, &bad_hash).err(),
        Some(KyberError::InvalidDecapsulationKey.into())
    );
}

/// A generator that fails at any point is an error, never a fallback.
fn a_failing_generator_is_an_error<const K: usize, E: Ecdhe>(_: &Rfc)
where
    Group<K, E>: Defined,
{
    let failure = Some(TlsError::Kem(KyberError::RandomBytesGeneration));
    // Key generation draws d, z and then the ECDHE private key.
    for available in [0, KYBER_SYMBYTES, 2 * KYBER_SYMBYTES] {
        let mut rng = ReplayRng::new(&vec![1u8; available]);
        assert_eq!(
            Group::<K, E>::keygen_with(&mut rng).err(),
            failure,
            "{available} bytes available"
        );
    }
    // Encapsulation draws m and then the ECDHE private key.
    let (client_share, _, _, _) = fixture::<K, E>();
    for available in [0, KYBER_SYMBYTES] {
        let mut rng = ReplayRng::new(&vec![1u8; available]);
        assert_eq!(
            Group::<K, E>::encaps_with(&client_share, &mut rng).err(),
            failure,
            "{available} bytes available"
        );
    }
}

/// Each half of the client share is bound to its half of the private state.
fn check_keypair_tells_pairs_apart<const K: usize, E: Ecdhe>(rfc: &Rfc)
where
    Group<K, E>: Defined,
{
    let (share, sk) = Group::<K, E>::keygen().unwrap();
    let (other_share, other_sk) = Group::<K, E>::keygen().unwrap();
    Group::<K, E>::check_keypair(&share, &sk).unwrap();
    let mismatch = Err(KyberError::KeyPairMismatch.into());
    assert_eq!(Group::<K, E>::check_keypair(&share, &other_sk), mismatch);
    assert_eq!(Group::<K, E>::check_keypair(&other_share, &sk), mismatch);
    // The right ML-KEM key with the ECDHE share of another key.
    let (ek, _) = rfc.parts(&share, rfc.ek);
    let (_, other_ecdhe) = rfc.parts(&other_share, rfc.ek);
    let mixed = rfc.concat(ek, other_ecdhe);
    assert_eq!(Group::<K, E>::check_keypair(&mixed, &sk), mismatch);
}

/// RFC 9846 section 4.3.8.2 for the two NIST groups: a share whose curve
/// part is not a point on the curve, or not in uncompressed form, is refused
/// by the server and by the client. The server refuses it before the
/// generator is asked for anything.
fn a_share_off_the_curve_is_refused<const K: usize, C: NistCurve>()
where
    Group<K, C>: Defined,
{
    let (client_share, sk, _, server_share) = fixture::<K, C>();
    let encaps = |share: &[u8]| Group::<K, C>::encaps_with(share, &mut ReplayRng::new(&[])).err();
    let decaps = |share: &[u8]| Group::<K, C>::decaps(share, &sk).err();
    // The curve part comes first: byte 0 is the tag, then X, then Y.
    for position in [1, C::POINT_BYTES - 1] {
        let (mut client, mut server) = (client_share.clone(), server_share.clone());
        client[position] ^= 1;
        server[position] ^= 1;
        assert_eq!(encaps(&client), Some(TlsError::SharePoint));
        assert_eq!(decaps(&server), Some(TlsError::SharePoint));
    }
    for tag in OTHER_TAGS {
        let (mut client, mut server) = (client_share.clone(), server_share.clone());
        client[0] = tag;
        server[0] = tag;
        assert_eq!(encaps(&client), Some(TlsError::SharePoint));
        assert_eq!(decaps(&server), Some(TlsError::SharePoint));
    }
}

#[test]
fn a_share_off_the_curve_is_refused_secp256r1() {
    a_share_off_the_curve_is_refused::<{ MlKem768::K }, NistP256>();
}

#[test]
fn a_share_off_the_curve_is_refused_secp384r1() {
    a_share_off_the_curve_is_refused::<{ MlKem1024::K }, NistP384>();
}

/// A private state whose scalar is zero or not below the group order is
/// refused, for the two NIST groups.
fn a_scalar_out_of_range_is_refused<const K: usize, C: NistCurve>()
where
    Group<K, C>: Defined,
{
    let (client_share, sk, _, server_share) = fixture::<K, C>();
    for stuck in [u8::MIN, u8::MAX] {
        let mut bad_sk = sk.to_vec();
        bad_sk[..C::SCALAR_BYTES].fill(stuck);
        assert_eq!(
            Group::<K, C>::decaps(&server_share, &bad_sk).err(),
            Some(TlsError::PrivateKey)
        );
        assert_eq!(
            Group::<K, C>::check_keypair(&client_share, &bad_sk).err(),
            Some(TlsError::PrivateKey)
        );
    }
}

#[test]
fn a_scalar_out_of_range_is_refused_secp256r1() {
    a_scalar_out_of_range_is_refused::<{ MlKem768::K }, NistP256>();
}

#[test]
fn a_scalar_out_of_range_is_refused_secp384r1() {
    a_scalar_out_of_range_is_refused::<{ MlKem1024::K }, NistP384>();
}

/// RFC 9846 section 7.4.2 for X25519MLKEM768: an X25519 share that gives an
/// all-zero shared secret is refused by the server and by the client. The
/// shares are the public keys of the Wycheproof X25519 cases whose expected
/// shared secret is all zero.
#[test]
fn an_all_zero_x25519_secret_is_refused() {
    let (client_share, sk, _, server_share) = fixture::<{ MlKem768::K }, X25519>();
    let text = std::fs::read_to_string(WYCHEPROOF_X25519)
        .unwrap_or_else(|e| panic!("{WYCHEPROOF_X25519}: {e}; run scripts/fetch_vectors.py"));
    let file: Value = serde_json::from_str(&text).unwrap();
    let zero = [0u8; X25519_BYTES];
    let mut cases = 0;
    for group in file["testGroups"].as_array().unwrap() {
        for test in group["tests"].as_array().unwrap() {
            if unhex(test["shared"].as_str().unwrap()) != zero {
                continue;
            }
            let low_order = unhex(test["public"].as_str().unwrap());
            // The X25519 share is the last part of both shares.
            let mut client = client_share.clone();
            client[X25519_MLKEM768.ek..].copy_from_slice(&low_order);
            let mut server = server_share.clone();
            server[X25519_MLKEM768.ct..].copy_from_slice(&low_order);
            assert_eq!(
                X25519MlKem768::encaps(&client).err(),
                Some(TlsError::ZeroSharedSecret),
                "tcId {}",
                test["tcId"]
            );
            assert_eq!(
                X25519MlKem768::decaps(&server, &sk).err(),
                Some(TlsError::ZeroSharedSecret),
                "tcId {}",
                test["tcId"]
            );
            cases += 1;
        }
    }
    assert!(cases > 0, "the file has cases with an all-zero secret");
}
