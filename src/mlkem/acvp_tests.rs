//! K-PKE against the NIST ACVP ML-KEM vectors (ACVP-Server, internalProjection
//! files, fetched by `scripts/fetch_vectors.py` and never committed).
//!
//! KeyGen_internal (Algorithm 16) starts with K-PKE.KeyGen(d), so the keyGen
//! vectors pin `ek_PKE` and `dk_PKE` through `kpke`, and the whole `(ek, dk)`
//! through `kem::acvp::keygen_internal`. The encapDecap vectors run
//! `encaps_internal` and `decaps_internal` (Algorithms 17 and 18) and the key
//! checks of FIPS 203 sections 7.2 and 7.3. The `FIPS203-tr1` encapDecap
//! revision (a new test revision against the same standard, ACVP ML-KEM draft
//! section 5) adds cases for the same functions plus decapsulation groups whose
//! key is given as the seed `d || z`. A missing file fails the test: run the
//! fetch script.

use super::check::{check_dk, check_ek};
use super::kem::acvp;
use super::kpke::{encrypt, keygen};
use super::params::{MlKem1024, MlKem512, MlKem768, ParamSet};
use crate::kyber::fips202::{sha3_256, sha3_512};
use crate::kyber::params::KYBER_SYMBYTES;
use serde_json::Value;

/// Folder the fetch script fills, under `tests/vectors/external`.
const ACVP_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/external/acvp/");
const KEYGEN_FILE: &str = "ML-KEM-keyGen-FIPS203/internalProjection.json";
const ENCAP_DECAP_FILE: &str = "ML-KEM-encapDecap-FIPS203/internalProjection.json";
const TR1_FILE: &str = "ML-KEM-encapDecap-FIPS203-tr1/internalProjection.json";
/// Hex digits per byte.
const HEX_DIGITS_PER_BYTE: usize = 2;
const HEX_RADIX: u32 = 16;
const SEED_BYTES: usize = KYBER_SYMBYTES;

fn load(file: &str) -> Value {
    let path = format!("{ACVP_DIR}{file}");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{path}: {e}; run scripts/fetch_vectors.py"));
    serde_json::from_str(&text).expect("ACVP file is JSON")
}

fn hex(value: &Value, field: &str) -> Vec<u8> {
    let digits = value[field]
        .as_str()
        .unwrap_or_else(|| panic!("no {field}"));
    (0..digits.len())
        .step_by(HEX_DIGITS_PER_BYTE)
        .map(|i| u8::from_str_radix(&digits[i..i + HEX_DIGITS_PER_BYTE], HEX_RADIX).unwrap())
        .collect()
}

fn seed(value: &Value, field: &str) -> [u8; SEED_BYTES] {
    hex(value, field).try_into().expect("32-byte field")
}

fn h(input: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; SEED_BYTES];
    sha3_256(&mut out, input, input.len());
    out
}

fn g(input: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 2 * SEED_BYTES];
    sha3_512(&mut out, input, input.len());
    out
}

/// Run `check` for the groups of `function` (None for keyGen groups).
fn for_groups(file: &str, function: Option<&str>, check: fn(usize, &Value) -> usize) -> usize {
    for_groups_where(
        file,
        |group| function.is_none() || group["function"].as_str() == function,
        check,
    )
}

/// Run `check` for the groups of `file` that `wanted` accepts; returns the case count.
fn for_groups_where(
    file: &str,
    wanted: impl Fn(&Value) -> bool,
    check: fn(usize, &Value) -> usize,
) -> usize {
    let mut cases = 0;
    for group in load(file)["testGroups"].as_array().unwrap() {
        if !wanted(group) {
            continue;
        }
        let k = match group["parameterSet"].as_str().unwrap() {
            "ML-KEM-512" => MlKem512::K,
            "ML-KEM-768" => MlKem768::K,
            "ML-KEM-1024" => MlKem1024::K,
            other => panic!("unknown parameter set {other}"),
        };
        for test in group["tests"].as_array().unwrap() {
            cases += check(k, test);
        }
    }
    cases
}

/// Calls the generic `$f::<K>` for the runtime `k` of a vector group.
macro_rules! by_k {
    ($f:ident, $k:expr, $($arg:expr),*) => {
        match $k {
            MlKem512::K => $f::<{ MlKem512::K }>($($arg),*),
            MlKem768::K => $f::<{ MlKem768::K }>($($arg),*),
            MlKem1024::K => $f::<{ MlKem1024::K }>($($arg),*),
            other => panic!("unsupported k = {other}"),
        }
    };
}

fn keygen_case<const K: usize>(t: &Value) -> usize {
    let (ek, dk) = keygen::<K>(&seed(t, "d")).unwrap();
    assert_eq!(ek, hex(t, "ek"), "tcId {}", t["tcId"]);
    // dk = dk_PKE || ek || H(ek) || z (Algorithm 16 step 3).
    assert_eq!(
        dk.to_vec(),
        hex(t, "dk")[..ParamSet::<K>::DK_PKE_BYTES],
        "tcId {}",
        t["tcId"]
    );
    1
}

#[test]
fn k_pke_keygen_matches_acvp() {
    let cases = for_groups(KEYGEN_FILE, None, |k, t| by_k!(keygen_case, k, t));
    assert_eq!(cases, 3 * 25);
}

/// Algorithm 17 steps 1-2: (K, r) = G(m || H(ek)); c = K-PKE.Encrypt(ek, m, r).
fn encaps_case<const K: usize>(t: &Value) -> usize {
    let (ek, m) = (hex(t, "ek"), seed(t, "m"));
    let kr = g(&[&m[..], &h(&ek)].concat());
    assert_eq!(kr[..SEED_BYTES], hex(t, "k"), "tcId {}", t["tcId"]);
    let r = kr[SEED_BYTES..].try_into().unwrap();
    assert_eq!(
        encrypt::<K>(&ek, &m, &r).unwrap(),
        hex(t, "c"),
        "tcId {}",
        t["tcId"]
    );
    1
}

#[test]
fn k_pke_encrypt_matches_acvp_encapsulation() {
    let cases = for_groups(ENCAP_DECAP_FILE, Some("encapsulation"), |k, t| {
        by_k!(encaps_case, k, t)
    });
    assert_eq!(cases, 3 * 25);
}

/// Algorithm 17 end to end: `encaps_internal(ek, m)` gives `(k, c)`.
fn encaps_internal_case<const K: usize>(t: &Value) -> usize {
    let (k, c) = acvp::encaps_internal::<K>(&hex(t, "ek"), &seed(t, "m")).unwrap();
    assert_eq!(*k, hex(t, "k")[..], "tcId {}", t["tcId"]);
    assert_eq!(c, hex(t, "c"), "tcId {}", t["tcId"]);
    1
}

#[test]
fn encaps_internal_matches_acvp() {
    let cases = for_groups(ENCAP_DECAP_FILE, Some("encapsulation"), |k, t| {
        by_k!(encaps_internal_case, k, t)
    });
    assert_eq!(cases, 3 * 25);
}

/// Algorithm 16 end to end: `keygen_internal(d, z)` gives the whole `(ek, dk)`.
fn keygen_internal_case<const K: usize>(t: &Value) -> usize {
    let (ek, dk) = acvp::keygen_internal::<K>(&seed(t, "d"), &seed(t, "z")).unwrap();
    assert_eq!(ek, hex(t, "ek"), "tcId {}", t["tcId"]);
    assert_eq!(dk.to_vec(), hex(t, "dk"), "tcId {}", t["tcId"]);
    1
}

#[test]
fn keygen_internal_matches_acvp() {
    let cases = for_groups(KEYGEN_FILE, None, |k, t| by_k!(keygen_internal_case, k, t));
    assert_eq!(cases, 3 * 25);
}

/// Algorithm 18: the expected secret is `K'` for a valid ciphertext and
/// `J(z || c)` for a modified one, so one equality covers both.
fn decaps_internal_case<const K: usize>(t: &Value) -> usize {
    let k = acvp::decaps_internal::<K>(&hex(t, "dk"), &hex(t, "c")).unwrap();
    assert_eq!(*k, hex(t, "k")[..], "tcId {}", t["tcId"]);
    1
}

#[test]
fn decaps_internal_matches_acvp() {
    let cases = for_groups(ENCAP_DECAP_FILE, Some("decapsulation"), |k, t| {
        by_k!(decaps_internal_case, k, t)
    });
    // Five valid and five modified ciphertexts in each of the three groups.
    assert_eq!(cases, 3 * 10);
}

/// Sections 7.2 and 7.3: `testPassed` says whether the check accepts the key.
fn key_check_case<const K: usize>(t: &Value, encapsulation: bool) -> usize {
    let passed = t["testPassed"].as_bool().unwrap();
    let result = if encapsulation {
        check_ek::<K>(&hex(t, "ek"))
    } else {
        check_dk::<K>(&hex(t, "dk"))
    };
    assert_eq!(result.is_ok(), passed, "tcId {}: {result:?}", t["tcId"]);
    1
}

#[test]
fn key_checks_match_acvp() {
    let ek_cases = for_groups(ENCAP_DECAP_FILE, Some("encapsulationKeyCheck"), |k, t| {
        by_k!(key_check_case, k, t, true)
    });
    let dk_cases = for_groups(ENCAP_DECAP_FILE, Some("decapsulationKeyCheck"), |k, t| {
        by_k!(key_check_case, k, t, false)
    });
    assert_eq!((ek_cases, dk_cases), (3 * 10, 3 * 10));
}

/// Decapsulation cases in each tr1 group whose key is a seed (ACVP-Server
/// v1.1.0.44): five each with the `reason` "valid decapsulation", "modified
/// ciphertext" and "decrypt pass decapsulation fail". The last is a ciphertext
/// that decrypts to a message but fails the re-encryption check of FIPS 203
/// Algorithm 18.
const TR1_DECAPS_SEED_CASES: usize = 3 * 5;
/// Decapsulation cases in each tr1 group with an expanded key: the same
/// fifteen, and twelve whose `dk` was made with too much noise, so that an
/// honest ciphertext decrypts to another message ("m' mismatch": five "off by
/// one term", two "off by one value in one term" and five "off by many
/// terms"). A seed cannot express such a key, so the seed groups have none.
const TR1_DECAPS_EXPANDED_CASES: usize = TR1_DECAPS_SEED_CASES + 5 + 2 + 5;

/// The tr1 groups of `function` whose `keyFormat` is `key_format`.
fn tr1_cases(function: &str, key_format: &str, check: fn(usize, &Value) -> usize) -> usize {
    for_groups_where(
        TR1_FILE,
        |group| group["function"] == function && group["keyFormat"] == key_format,
        check,
    )
}

#[test]
fn tr1_encaps_internal_matches_acvp() {
    let cases = tr1_cases("encapsulation", "none", |k, t| {
        by_k!(encaps_internal_case, k, t)
    });
    assert_eq!(cases, 3 * 25);
}

#[test]
fn tr1_decaps_internal_matches_acvp_expanded_keys() {
    let cases = tr1_cases("decapsulation", "expanded", |k, t| {
        by_k!(decaps_internal_case, k, t)
    });
    assert_eq!(cases, 3 * TR1_DECAPS_EXPANDED_CASES);
}

/// A seed-form key is `d || z`; the expanded `dk` is what Algorithm 16 makes of
/// it, so the vector's `dk` must equal `keygen_internal(d, z)` and decapsulating
/// with that key must give the vector's `k`.
fn decaps_seed_case<const K: usize>(t: &Value) -> usize {
    let (ek, dk) = acvp::keygen_internal::<K>(&seed(t, "d"), &seed(t, "z")).unwrap();
    assert_eq!(ek, hex(t, "ek"), "tcId {}", t["tcId"]);
    assert_eq!(dk.to_vec(), hex(t, "dk"), "tcId {}", t["tcId"]);
    let k = acvp::decaps_internal::<K>(&dk, &hex(t, "c")).unwrap();
    assert_eq!(*k, hex(t, "k")[..], "tcId {}", t["tcId"]);
    1
}

#[test]
fn tr1_decaps_internal_matches_acvp_seed_keys() {
    let cases = tr1_cases("decapsulation", "seed", |k, t| {
        by_k!(decaps_seed_case, k, t)
    });
    assert_eq!(cases, 3 * TR1_DECAPS_SEED_CASES);
}

#[test]
fn tr1_key_checks_match_acvp() {
    let ek_cases = tr1_cases("encapsulationKeyCheck", "none", |k, t| {
        by_k!(key_check_case, k, t, true)
    });
    let dk_cases = tr1_cases("decapsulationKeyCheck", "expanded", |k, t| {
        by_k!(key_check_case, k, t, false)
    });
    assert_eq!((ek_cases, dk_cases), (3 * 10, 3 * 10));
}
