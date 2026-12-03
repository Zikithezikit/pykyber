//! X25519 (RFC 7748 section 5) for the hybrid KEMs.
//!
//! The curve arithmetic is not ours. It comes from `curve25519-dalek`, pinned
//! to one exact version in `Cargo.toml` (issue #58), and it is the only
//! third-party cryptography in the wheel. This module is the only place that
//! names the crate, and it uses one code path: `MontgomeryPoint::mul_clamped`,
//! which clamps the scalar (RFC 7748 section 5, `decodeScalar25519`) and runs
//! the Montgomery ladder over the crate's serial field arithmetic. No Edwards
//! point, no precomputed table and no vector (AVX2 / AVX-512) backend is
//! reached from here; RUSTSEC-2026-0620 was in that backend.
//!
//! There is no check for an all-zero output on purpose. RFC 7748 section 6.1
//! makes it optional ("MAY"), and X-Wing has none: it hashes the public values
//! into the shared secret instead (draft-connolly-cfrg-xwing-kem-11, 5.3).
//!
//! Known limit: `mul_clamped` takes the scalar by value and the crate wipes
//! neither that copy nor its ladder state, so both stay on the stack after the
//! call. Only the output is wiped here.

// Nothing calls this before the X-Wing core (issue #59) is in.
#![allow(dead_code)]

use curve25519_dalek::montgomery::MontgomeryPoint;
use zeroize::{Zeroize, Zeroizing};

/// Bytes in a scalar, a u-coordinate and the output (RFC 7748 section 5:
/// "32 bytes" for X25519).
pub(crate) const X25519_BYTES: usize = 32;

/// u-coordinate of the base point (RFC 7748 section 4.1, "U(P) 9").
const BASE_POINT_U: u8 = 9;

/// The base point as a little-endian u-coordinate: `X25519_BASE` in
/// draft-connolly-cfrg-xwing-kem-11 section 4.
pub(crate) const X25519_BASE: [u8; X25519_BYTES] = {
    let mut u = [0u8; X25519_BYTES];
    u[0] = BASE_POINT_U;
    u
};

/// `X25519(k, u)` of RFC 7748 section 5: the u-coordinate of `k` times the
/// point with u-coordinate `u`. `k` is clamped inside; the top bit of `u` is
/// ignored and a non-canonical `u` is reduced, as the RFC requires.
pub(crate) fn x25519(
    k: &[u8; X25519_BYTES],
    u: &[u8; X25519_BYTES],
) -> Zeroizing<[u8; X25519_BYTES]> {
    let mut product = MontgomeryPoint(*u).mul_clamped(*k);
    let output = Zeroizing::new(product.to_bytes());
    product.zeroize();
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    const HEX_DIGITS_PER_BYTE: usize = 2;
    const HEX_RADIX: u32 = 16;
    /// Fetched by `scripts/fetch_vectors.py` (pinned in the manifest, never
    /// committed). A missing file fails the test: run the fetch script.
    const WYCHEPROOF_FILE: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/external/wycheproof/x25519_test.json"
    );
    /// Iterations of the second RFC 7748 section 5.2 test that run by default.
    const DEFAULT_ITERATIONS: usize = 1_000;
    /// The longest iteration count RFC 7748 section 5.2 gives a result for.
    const FULL_ITERATIONS: usize = 1_000_000;
    /// Set to `1000000` to run the full iterated test (use `--release`).
    const ITERATIONS_VARIABLE: &str = "PYKYBER_X25519_ITERATIONS";

    fn unhex(digits: &str) -> [u8; X25519_BYTES] {
        let bytes: Vec<u8> = (0..digits.len())
            .step_by(HEX_DIGITS_PER_BYTE)
            .map(|i| u8::from_str_radix(&digits[i..i + HEX_DIGITS_PER_BYTE], HEX_RADIX).unwrap())
            .collect();
        bytes.try_into().expect("32 bytes")
    }

    /// RFC 7748 section 5.2, the two single-call vectors.
    #[test]
    fn rfc7748_single_calls() {
        let cases = [
            (
                "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
                "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
                "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
            ),
            (
                "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
                "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
                "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
            ),
        ];
        for (scalar, u, output) in cases {
            assert_eq!(*x25519(&unhex(scalar), &unhex(u)), unhex(output));
        }
    }

    /// RFC 7748 section 5.2, the iterated vector: start with `k = u = 9`, then
    /// each call's output becomes `k` and the old `k` becomes `u`.
    #[test]
    fn rfc7748_iterated() {
        let after = |iterations: usize| {
            let (mut k, mut u) = (X25519_BASE, X25519_BASE);
            for _ in 0..iterations {
                let next = *x25519(&k, &u);
                u = k;
                k = next;
            }
            k
        };
        assert_eq!(
            after(1),
            unhex("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079")
        );
        assert_eq!(
            after(DEFAULT_ITERATIONS),
            unhex("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51")
        );
        let requested = std::env::var(ITERATIONS_VARIABLE).map_or(0, |v| v.parse().unwrap());
        if requested == FULL_ITERATIONS {
            assert_eq!(
                after(FULL_ITERATIONS),
                unhex("7c3911e0ab2586fd864497297e575e6f3bc601c0883c30df5f4dd2d24f665424")
            );
        }
    }

    /// RFC 7748 section 6.1: both public keys and the shared secret.
    #[test]
    fn rfc7748_diffie_hellman() {
        let alice = unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let bob = unhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let alice_public = x25519(&alice, &X25519_BASE);
        let bob_public = x25519(&bob, &X25519_BASE);
        assert_eq!(
            *alice_public,
            unhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        );
        assert_eq!(
            *bob_public,
            unhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        );
        let shared = unhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        assert_eq!(*x25519(&alice, &bob_public), shared);
        assert_eq!(*x25519(&bob, &alice_public), shared);
    }

    /// Wycheproof `x25519_test.json` (schema `xdh_comp_schema_v1.json`): every
    /// case gives `private`, `public` and the expected `shared`. The results
    /// are `valid` or `acceptable`; `acceptable` marks inputs that some
    /// libraries refuse (low-order or non-canonical public keys, twist points,
    /// an all-zero shared secret). Plain X25519 refuses nothing, so every case
    /// must give `shared`, including the all-zero ones.
    #[test]
    fn wycheproof() {
        let text = std::fs::read_to_string(WYCHEPROOF_FILE)
            .unwrap_or_else(|e| panic!("{WYCHEPROOF_FILE}: {e}; run scripts/fetch_vectors.py"));
        let file: Value = serde_json::from_str(&text).unwrap();
        let mut cases = 0;
        for group in file["testGroups"].as_array().unwrap() {
            assert_eq!(group["curve"], "curve25519");
            for test in group["tests"].as_array().unwrap() {
                let tc_id = test["tcId"].as_u64().unwrap();
                let field = |name: &str| unhex(test[name].as_str().unwrap());
                let result = test["result"].as_str().unwrap();
                assert!(
                    matches!(result, "valid" | "acceptable"),
                    "tcId {tc_id}: unexpected result {result}"
                );
                assert_eq!(
                    *x25519(&field("private"), &field("public")),
                    field("shared"),
                    "tcId {tc_id}"
                );
                cases += 1;
            }
        }
        assert_eq!(cases, file["numberOfTests"].as_u64().unwrap());
    }
}
