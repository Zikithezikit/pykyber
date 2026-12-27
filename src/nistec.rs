//! P-256 and P-384 (SP 800-186 section 3.2.1) for the hybrid KEMs: the
//! nominal groups of draft-irtf-cfrg-concrete-hybrid-kems-04 section 3.1.1.
//!
//! The curve arithmetic is not ours. It comes from the RustCrypto `p256` and
//! `p384` crates, pinned to one exact version in `Cargo.toml` (issue #63), and
//! this module is the only place that names them. It uses one code path:
//! `NonZeroScalar::from_repr` for the range check of a scalar,
//! `AffinePoint::from_coordinates` for the curve check of a point, and the
//! constant-time `ProjectivePoint * scalar` (a fixed-window multiplication
//! with a table built per call and selected without secret indices). No ECDSA,
//! no key or point format code of the crates, no precomputed base-point table
//! and no `*_vartime` function is reached from here.
//!
//! Points are accepted only as SEC 1 uncompressed encodings of a point on the
//! curve. That is the invalid-curve defence: a peer cannot move the
//! multiplication to a weaker curve. Both curves have cofactor 1, so every
//! point on the curve has the full prime order and no subgroup check is
//! needed. The identity has no uncompressed encoding, and a scalar in
//! `[1, n - 1]` times a point of order `n` is never the identity, so no result
//! here can be the identity either.
//!
//! The crates take scalars and field elements by value and do not wipe their
//! own stack, so copies of a scalar and of the multiplication state stay there.
//! What this module owns is wiped here, and the rest by `crate::stack` for calls
//! from Python.

use crate::kyber::error::KyberError;
use crate::mlkem::check::check_len;
use p256::elliptic_curve::array::typenum::Unsigned;
use p256::elliptic_curve::group::{Curve as _, Group as _};
use p256::elliptic_curve::point::AffineCoordinates;
use p256::elliptic_curve::{
    AffinePoint, CurveArithmetic, FieldBytes, NonZeroScalar, ProjectivePoint,
};
use zeroize::{Zeroize, Zeroizing};

/// First byte of an uncompressed point (SEC 1 version 2 section 2.3.3: "04").
const UNCOMPRESSED_TAG: u8 = 0x04;
/// Coordinates in an uncompressed point: x and y.
const COORDINATES: usize = 2;

/// A curve this module supports. The sizes are those of the draft's section
/// 3.1.1 and follow from the size of a field element.
pub(crate) trait NistCurve: CurveArithmetic {
    /// Nscalar and Nss: a scalar, and the x-coordinate that is the shared
    /// secret, as big-endian bytes (32 for P-256, 48 for P-384).
    const SCALAR_BYTES: usize = <Self::FieldBytesSize as Unsigned>::USIZE;
    /// Nelem: the tag byte and two coordinates (65 for P-256, 97 for P-384).
    const POINT_BYTES: usize = 1 + COORDINATES * Self::SCALAR_BYTES;
    /// Nseed: the input of RandomScalar, a whole number of scalar candidates.
    const SEED_BYTES: usize;
}

impl NistCurve for p256::NistP256 {
    /// Section 3.1.1, "Nseed: 128": four candidates, because one is out of
    /// range with probability 2^-32.
    const SEED_BYTES: usize = 128;
}

impl NistCurve for p384::NistP384 {
    /// Section 3.1.1, "Nseed: 48": one candidate, out of range with
    /// probability below 2^-192.
    const SEED_BYTES: usize = 48;
}

/// A private scalar in `[1, n - 1]`, wiped on drop.
pub(crate) type SecretScalar<C> = Zeroizing<NonZeroScalar<C>>;
/// A point that passed the curve check. Public: it is a peer's or our own
/// public value.
pub(crate) type Point<C> = AffinePoint<C>;

/// `OS2IP(bytes)` as a private scalar, or `None` unless `0 < OS2IP(bytes) < n`.
/// This is the acceptance test of RandomScalar; the comparison with the order
/// is constant time, the answer is not hidden.
pub(crate) fn scalar<C: NistCurve>(bytes: &[u8]) -> Result<Option<SecretScalar<C>>, KyberError> {
    check_len("scalar", C::SCALAR_BYTES, bytes.len())?;
    let mut repr = FieldBytes::<C>::default();
    repr.copy_from_slice(bytes);
    let candidate = NonZeroScalar::<C>::from_repr(repr);
    repr.zeroize();
    Ok(candidate.into_option().map(Zeroizing::new))
}

/// RandomScalar (section 3.1.1): the first `Nscalar`-byte candidate of `seed`
/// that is in `[1, n - 1]`, or `None` if none is ("Rejection sampling
/// failed"). There is no reduction modulo the order: it would bias the scalar
/// and give other keys than the draft.
///
/// How many candidates were read is not hidden. It tells an observer that the
/// earlier candidates were out of range and nothing about the one returned,
/// and for a uniform seed it happens once in 2^32 calls on P-256.
pub(crate) fn random_scalar<C: NistCurve>(
    seed: &[u8],
) -> Result<Option<SecretScalar<C>>, KyberError> {
    check_len("seed", C::SEED_BYTES, seed.len())?;
    debug_assert_eq!(C::SEED_BYTES % C::SCALAR_BYTES, 0);
    for candidate in seed.chunks_exact(C::SCALAR_BYTES) {
        if let Some(k) = scalar::<C>(candidate)? {
            return Ok(Some(k));
        }
    }
    Ok(None)
}

/// The point with the uncompressed encoding `bytes`, or `None` if the tag is
/// not 04, a coordinate is not below the field prime, or the point is not on
/// the curve. `bytes` is public.
pub(crate) fn decode_point<C: NistCurve>(bytes: &[u8]) -> Result<Option<Point<C>>, KyberError> {
    check_len("point", C::POINT_BYTES, bytes.len())?;
    let (tag, coordinates) = bytes.split_at(1);
    if tag != [UNCOMPRESSED_TAG] {
        return Ok(None);
    }
    let (x_bytes, y_bytes) = coordinates.split_at(C::SCALAR_BYTES);
    let mut x = FieldBytes::<C>::default();
    x.copy_from_slice(x_bytes);
    let mut y = FieldBytes::<C>::default();
    y.copy_from_slice(y_bytes);
    Ok(Point::<C>::from_coordinates(&x, &y).into_option())
}

/// `Exp(g, k)` as an uncompressed point: the public value of `k`.
pub(crate) fn base_mul<C: NistCurve>(k: &SecretScalar<C>) -> Vec<u8> {
    let mut product = ProjectivePoint::<C>::mul_by_generator(k);
    let public = product.to_affine();
    product.zeroize();
    let mut encoded = Vec::with_capacity(C::POINT_BYTES);
    encoded.push(UNCOMPRESSED_TAG);
    encoded.extend_from_slice(&public.x());
    encoded.extend_from_slice(&public.y());
    debug_assert_eq!(encoded.len(), C::POINT_BYTES);
    encoded
}

/// `ElementToSharedSecret(Exp(point, k))`: the x-coordinate of `k * point`.
pub(crate) fn diffie_hellman<C: NistCurve>(
    k: &SecretScalar<C>,
    point: &Point<C>,
) -> Zeroizing<Vec<u8>> {
    let scalar: &C::Scalar = k;
    let mut product = ProjectivePoint::<C>::from(*point) * scalar;
    let mut shared = product.to_affine();
    product.zeroize();
    let mut x = shared.x();
    shared.zeroize();
    let secret = Zeroizing::new(x.to_vec());
    x.zeroize();
    debug_assert_eq!(secret.len(), C::SCALAR_BYTES);
    secret
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::NistP256;
    use p384::NistP384;
    use serde_json::Value;

    const HEX_DIGITS_PER_BYTE: usize = 2;
    const HEX_RADIX: u32 = 16;
    /// Fetched by `scripts/fetch_vectors.py` (pinned in the manifest, never
    /// committed). A missing file fails the test: run the fetch script.
    const WYCHEPROOF_DIRECTORY: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/external/wycheproof/"
    );
    /// Order of the P-256 group (the draft's section 3.1.1, from SP 800-186
    /// section 3.2.1.3).
    const P256_ORDER: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
    /// Order of the P-384 group (same sections, 3.2.1.4 in SP 800-186).
    const P384_ORDER: &str = concat!(
        "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf",
        "581a0db248b0a77aecec196accc52973"
    );

    fn unhex(digits: &str) -> Vec<u8> {
        (0..digits.len())
            .step_by(HEX_DIGITS_PER_BYTE)
            .map(|i| u8::from_str_radix(&digits[i..i + HEX_DIGITS_PER_BYTE], HEX_RADIX).unwrap())
            .collect()
    }

    /// `04 || x || y`.
    fn uncompressed(x: &str, y: &str) -> Vec<u8> {
        [vec![UNCOMPRESSED_TAG], unhex(x), unhex(y)].concat()
    }

    fn sizes<C: NistCurve>() -> (usize, usize, usize) {
        (C::SEED_BYTES, C::SCALAR_BYTES, C::POINT_BYTES)
    }

    /// Nseed, Nscalar and Nelem of the draft's section 3.1.1.
    #[test]
    fn sizes_match_the_draft() {
        assert_eq!(sizes::<NistP256>(), (128, 32, 65));
        assert_eq!(sizes::<NistP384>(), (48, 48, 97));
    }

    /// RandomScalar takes the first candidate in range and fails only when
    /// there is none. The public keys tell which candidate was taken.
    fn random_scalar_takes_the_first_candidate_in_range<C: NistCurve>(order: &str) {
        let candidates = C::SEED_BYTES / C::SCALAR_BYTES;
        let out_of_range = unhex(order);
        let in_range = |last_byte: u8| {
            let mut bytes = vec![0u8; C::SCALAR_BYTES];
            bytes[C::SCALAR_BYTES - 1] = last_byte;
            bytes
        };
        let public = |bytes: &[u8]| base_mul(&scalar::<C>(bytes).unwrap().unwrap());
        // `rejected` candidates out of range, then distinct ones in range.
        for rejected in 0..=candidates {
            let mut seed = Vec::new();
            for index in 0..candidates {
                if index < rejected {
                    seed.extend_from_slice(&out_of_range);
                } else {
                    seed.extend_from_slice(&in_range(index as u8 + 1));
                }
            }
            let k = random_scalar::<C>(&seed).unwrap();
            if rejected == candidates {
                assert!(k.is_none());
            } else {
                assert_eq!(base_mul(&k.unwrap()), public(&in_range(rejected as u8 + 1)));
            }
        }
        assert!(random_scalar::<C>(&vec![0u8; C::SEED_BYTES])
            .unwrap()
            .is_none());
        assert!(random_scalar::<C>(&vec![1u8; C::SEED_BYTES - 1]).is_err());
    }

    #[test]
    fn random_scalar_p256() {
        random_scalar_takes_the_first_candidate_in_range::<NistP256>(P256_ORDER);
    }

    #[test]
    fn random_scalar_p384() {
        random_scalar_takes_the_first_candidate_in_range::<NistP384>(P384_ORDER);
    }

    /// RFC 5903 section 8: private keys `i` and `r`, their public keys and
    /// the x-coordinate both sides share.
    fn rfc5903<C: NistCurve>(i: &str, gi: (&str, &str), r: &str, gr: (&str, &str), girx: &str) {
        let i = scalar::<C>(&unhex(i)).unwrap().unwrap();
        let r = scalar::<C>(&unhex(r)).unwrap().unwrap();
        let (gi, gr) = (uncompressed(gi.0, gi.1), uncompressed(gr.0, gr.1));
        assert_eq!(base_mul(&i), gi);
        assert_eq!(base_mul(&r), gr);
        let shared = unhex(girx);
        let peer = |bytes: &[u8]| decode_point::<C>(bytes).unwrap().unwrap();
        assert_eq!(*diffie_hellman(&i, &peer(&gr)), shared);
        assert_eq!(*diffie_hellman(&r, &peer(&gi)), shared);
    }

    /// RFC 5903 section 8.1.
    #[test]
    fn rfc5903_p256() {
        rfc5903::<NistP256>(
            "c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433",
            (
                "dad0b65394221cf9b051e1feca5787d098dfe637fc90b9ef945d0c3772581180",
                "5271a0461cdb8252d61f1c456fa3e59ab1f45b33accf5f58389e0577b8990bb3",
            ),
            "c6ef9c5d78ae012a011164acb397ce2088685d8f06bf9be0b283ab46476bee53",
            (
                "d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf63",
                "56fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872ab",
            ),
            "d6840f6b42f6edafd13116e0e12565202fef8e9ece7dce03812464d04b9442de",
        );
    }

    /// RFC 5903 section 8.2.
    #[test]
    fn rfc5903_p384() {
        rfc5903::<NistP384>(
            concat!(
                "099f3c7034d4a2c699884d73a375a67f7624ef7c6b3c0f160647b67414dce655",
                "e35b538041e649ee3faef896783ab194"
            ),
            (
                concat!(
                    "667842d7d180ac2cde6f74f37551f55755c7645c20ef73e31634fe72b4c55ee6",
                    "de3ac808acb4bdb4c88732aee95f41aa"
                ),
                concat!(
                    "9482ed1fc0eeb9cafc4984625ccfc23f65032149e0e144ada024181535a0f38e",
                    "eb9fcff3c2c947dae69b4c634573a81c"
                ),
            ),
            concat!(
                "41cb0779b4bdb85d47846725fbec3c9430fab46cc8dc5060855cc9bda0aa2942",
                "e0308312916b8ed2960e4bd55a7448fc"
            ),
            (
                concat!(
                    "e558dbef53eecde3d3fccfc1aea08a89a987475d12fd950d83cfa41732bc509d",
                    "0d1ac43a0336def96fda41d0774a3571"
                ),
                concat!(
                    "dcfbec7aacf3196472169e838430367f66eebe3c6e70c416dd5f0c68759dd1ff",
                    "f83fa40142209dff5eaad96db9e6386c"
                ),
            ),
            concat!(
                "11187331c279962d93d604243fd592cb9d0a926f422e47187521287e7156c5c4",
                "d603135569b9e9d09cf5d4a270f59746"
            ),
        );
    }

    /// RandomScalar accepts exactly `1 ..= n - 1` (the draft's section 3.1.1:
    /// "while sk == 0 || sk >= order").
    fn scalar_range<C: NistCurve>(order: &str) {
        let accepted = |bytes: &[u8]| scalar::<C>(bytes).unwrap().is_some();
        let order = unhex(order);
        let last = order.len() - 1;
        let with_last_byte = |byte: u8| {
            let mut bytes = order.clone();
            bytes[last] = byte;
            bytes
        };
        let mut one = vec![0u8; order.len()];
        one[last] = 1;
        assert!(!accepted(&vec![0u8; order.len()]));
        assert!(accepted(&one));
        // Both orders are odd, so the neighbours differ in the last byte only.
        assert!(accepted(&with_last_byte(order[last] - 1)));
        assert!(!accepted(&order));
        assert!(!accepted(&with_last_byte(order[last] + 1)));
        assert!(!accepted(&vec![u8::MAX; order.len()]));
        assert!(scalar::<C>(&order[1..]).is_err());
    }

    #[test]
    fn scalar_range_p256() {
        scalar_range::<NistP256>(P256_ORDER);
    }

    #[test]
    fn scalar_range_p384() {
        scalar_range::<NistP384>(P384_ORDER);
    }

    /// Only the tag 04 is accepted, whatever follows it, and a coordinate that
    /// is not a field element is refused.
    fn point_encoding<C: NistCurve>() {
        let mut one = vec![0u8; C::SCALAR_BYTES];
        one[C::SCALAR_BYTES - 1] = 1;
        let good = base_mul(&scalar::<C>(&one).unwrap().unwrap());
        assert!(decode_point::<C>(&good).unwrap().is_some());
        for tag in (u8::MIN..=u8::MAX).filter(|&tag| tag != UNCOMPRESSED_TAG) {
            let mut bytes = good.clone();
            bytes[0] = tag;
            assert!(decode_point::<C>(&bytes).unwrap().is_none(), "tag {tag}");
        }
        let mut not_field_elements = vec![u8::MAX; C::POINT_BYTES];
        not_field_elements[0] = UNCOMPRESSED_TAG;
        assert!(decode_point::<C>(&not_field_elements).unwrap().is_none());
        let mut off_curve = good.clone();
        off_curve[C::POINT_BYTES - 1] ^= 1;
        assert!(decode_point::<C>(&off_curve).unwrap().is_none());
        assert!(decode_point::<C>(&good[1..]).is_err());
    }

    /// A coordinate must be below the field prime `p` (SEC 1 version 2
    /// section 2.3.4). `x + p` names the same field element as `x`, so a
    /// decoder that reduced it would accept a second encoding of the point.
    /// `y_hex` is a root of `x^3 - 3x + b` for the small `x`, and
    /// `x_plus_p_hex` is `x + p` with `p` from SP 800-186 section 3.2.1; both
    /// were computed with Python integers. The origin is not on either curve.
    fn unreduced_coordinates<C: NistCurve>(x: u8, y_hex: &str, x_plus_p_hex: &str) {
        let mut good = vec![0u8; C::POINT_BYTES];
        good[0] = UNCOMPRESSED_TAG;
        good[C::SCALAR_BYTES] = x;
        good[1 + C::SCALAR_BYTES..].copy_from_slice(&unhex(y_hex));
        assert!(decode_point::<C>(&good).unwrap().is_some());

        let mut alias = good.clone();
        alias[1..=C::SCALAR_BYTES].copy_from_slice(&unhex(x_plus_p_hex));
        assert!(decode_point::<C>(&alias).unwrap().is_none());

        let mut origin = vec![0u8; C::POINT_BYTES];
        origin[0] = UNCOMPRESSED_TAG;
        assert!(decode_point::<C>(&origin).unwrap().is_none());
    }

    #[test]
    fn unreduced_coordinates_p256() {
        unreduced_coordinates::<NistP256>(
            5,
            "459243b9aa581806fe913bce99817ade11ca503c64d9a3c533415c083248fbcc",
            "ffffffff00000001000000000000000000000001000000000000000000000004",
        );
    }

    #[test]
    fn unreduced_coordinates_p384() {
        unreduced_coordinates::<NistP384>(
            2,
            concat!(
                "8cdeadbbd04911a3c1931e26df3fa6439dca9c7eb286fbd4",
                "6fc319f0e2bb780232baf57825fc0c1912ada2fefe84024c"
            ),
            concat!(
                "ffffffffffffffffffffffffffffffffffffffffffffffff",
                "fffffffffffffffeffffffff000000000000000100000001"
            ),
        );
    }

    #[test]
    fn point_encoding_p256() {
        point_encoding::<NistP256>();
    }

    #[test]
    fn point_encoding_p384() {
        point_encoding::<NistP384>();
    }

    /// Wycheproof `ecdh_*_ecpoint_test.json` (schema
    /// `ecdh_ecpoint_test_schema_v1.json`): `public` is an encoded point,
    /// `private` a big-endian integer of any length. A `valid` case must give
    /// `shared`. Every other case must be refused: the `invalid` ones are
    /// points off the curve or malformed encodings, and the `acceptable` ones
    /// are compressed points, which the draft does not allow.
    fn wycheproof<C: NistCurve>(file: &str, curve: &str) {
        let path = format!("{WYCHEPROOF_DIRECTORY}{file}");
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("{path}: {e}; run scripts/fetch_vectors.py"));
        let file: Value = serde_json::from_str(&text).unwrap();
        let (mut cases, mut refused) = (0, 0);
        for group in file["testGroups"].as_array().unwrap() {
            assert_eq!(group["curve"], curve);
            for test in group["tests"].as_array().unwrap() {
                let tc_id = test["tcId"].as_u64().unwrap();
                let field = |name: &str| unhex(test[name].as_str().unwrap());
                let point = decode_point::<C>(&field("public")).ok().flatten();
                cases += 1;
                if test["result"] != "valid" {
                    assert!(point.is_none(), "tcId {tc_id}: accepted a bad point");
                    refused += 1;
                    continue;
                }
                // The integer without leading zero bytes, left-padded to Nscalar.
                let private = field("private");
                let digits = &private[private.iter().take_while(|&&b| b == 0).count()..];
                let mut padded = vec![0u8; C::SCALAR_BYTES - digits.len()];
                padded.extend_from_slice(digits);
                let k = scalar::<C>(&padded).unwrap().expect("a scalar in range");
                let point = point.unwrap_or_else(|| panic!("tcId {tc_id}: refused a valid point"));
                assert_eq!(*diffie_hellman(&k, &point), field("shared"), "tcId {tc_id}");
            }
        }
        assert_eq!(cases, file["numberOfTests"].as_u64().unwrap());
        assert!(refused > 0);
    }

    #[test]
    fn wycheproof_p256() {
        wycheproof::<NistP256>("ecdh_secp256r1_ecpoint_test.json", "secp256r1");
    }

    #[test]
    fn wycheproof_p384() {
        wycheproof::<NistP384>("ecdh_secp384r1_ecpoint_test.json", "secp384r1");
    }
}
