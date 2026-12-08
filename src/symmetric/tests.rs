//! Tests of the KDFs and AEADs: the SHA-256 cases of RFC 5869 for HKDF, and
//! every encryption of the RFC 9180 vectors for the AEADs. HKDF-SHA384 and
//! HKDF-SHA512 are checked through the HPKE key schedule (`src/hpke/tests.rs`).

use super::*;
use crate::xwing::tests::unhex;
use serde_json::Value;

/// `test-vectors.json` of the RFC 9180 repository, fetched by
/// `scripts/fetch_vectors.py` (pinned in the manifest, never committed). A
/// missing file fails the test.
const VECTOR_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/vectors/external/hpke/test-vectors.json"
);
/// Vectors in that file: 4 modes, 4 KEMs, 2 KDFs and 4 AEADs.
const VECTOR_COUNT: usize = 128;

/// One test case of RFC 5869 Appendix A.
struct HkdfCase {
    ikm: &'static str,
    salt: &'static str,
    info: &'static str,
    length: usize,
    prk: &'static str,
    okm: &'static str,
}

/// RFC 5869 Appendix A.1 to A.3, the cases for SHA-256.
const RFC5869_SHA256: [HkdfCase; 3] = [
    HkdfCase {
        ikm: "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
        salt: "000102030405060708090a0b0c",
        info: "f0f1f2f3f4f5f6f7f8f9",
        length: 42,
        prk: "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
        okm: "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
    },
    HkdfCase {
        ikm: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
              202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f\
              404142434445464748494a4b4c4d4e4f",
        salt: "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f\
               808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f\
               a0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
        info: "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf\
               d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef\
               f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
        length: 82,
        prk: "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
        okm: "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c\
              59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71\
              cc30c58179ec3e87c14c01d5c1f3434f1d87",
    },
    HkdfCase {
        ikm: "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
        salt: "",
        info: "",
        length: 42,
        prk: "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
        okm: "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
    },
];

const KDFS: [Kdf; 3] = [Kdf::HkdfSha256, Kdf::HkdfSha384, Kdf::HkdfSha512];
const AEADS: [Aead; 3] = [Aead::Aes128Gcm, Aead::Aes256Gcm, Aead::ChaCha20Poly1305];

/// Bytes for the tests that need some key or nonce: expanded from the PRK
/// of RFC 5869 A.1 rather than written out, so no test runs on a constant key.
fn test_bytes(label: &[u8], size: usize) -> Zeroizing<Vec<u8>> {
    let prk = unhex(RFC5869_SHA256[0].prk);
    Kdf::HkdfSha256.expand(&prk, &[label], size).unwrap()
}

fn hex(vector: &Value, field: &str) -> Vec<u8> {
    unhex(
        vector[field]
            .as_str()
            .unwrap_or_else(|| panic!("no field {field}")),
    )
}

#[test]
fn hkdf_sha256_matches_rfc5869() {
    for case in &RFC5869_SHA256 {
        let (ikm, salt, info) = (unhex(case.ikm), unhex(case.salt), unhex(case.info));
        let prk = Kdf::HkdfSha256.extract(&salt, &[&ikm]).unwrap();
        assert_eq!(*prk, unhex(case.prk));
        let okm = Kdf::HkdfSha256.expand(&prk, &[&info], case.length).unwrap();
        assert_eq!(*okm, unhex(case.okm));
        // The parts are concatenated, wherever they are split.
        let (head, tail) = info.split_at(info.len() / 2);
        let split = Kdf::HkdfSha256.expand(&prk, &[head, &[], tail], case.length);
        assert_eq!(split.unwrap(), okm);
        let (head, tail) = ikm.split_at(1);
        assert_eq!(Kdf::HkdfSha256.extract(&salt, &[head, tail]).unwrap(), prk);
    }
}

#[test]
fn expand_gives_at_most_255_blocks() {
    for kdf in KDFS {
        let prk = test_bytes(b"prk", kdf.hash_size());
        let limit = usize::from(u8::MAX) * kdf.hash_size();
        let longest = kdf.expand(&prk, &[], limit).unwrap();
        assert_eq!(longest.len(), limit);
        // A shorter output is a prefix of a longer one (RFC 5869 section 2.3).
        assert_eq!(*kdf.expand(&prk, &[], 1).unwrap(), longest[..1]);
        assert!(kdf.expand(&prk, &[], 0).unwrap().is_empty());
        assert_eq!(
            kdf.expand(&prk, &[], limit + 1),
            Err(SymmetricError::OutputTooLong)
        );
    }
}

#[test]
fn identifiers_match_the_tables() {
    for kdf in KDFS {
        assert_eq!(Kdf::from_id(kdf.id()), Some(kdf));
    }
    for aead in AEADS.into_iter().chain([Aead::ExportOnly]) {
        assert_eq!(Aead::from_id(aead.id()), Some(aead));
    }
    for unknown in [0x0000, 0x0004, 0xFFFE] {
        assert_eq!(
            (Kdf::from_id(unknown), Aead::from_id(unknown)),
            (None, None)
        );
    }
}

#[test]
fn aeads_match_the_rfc9180_encryptions() {
    let text = std::fs::read_to_string(VECTOR_FILE)
        .unwrap_or_else(|e| panic!("{VECTOR_FILE}: {e}; run scripts/fetch_vectors.py"));
    let vectors: Vec<Value> = serde_json::from_str(&text).unwrap();
    assert_eq!(vectors.len(), VECTOR_COUNT);
    let mut checked = 0;
    for vector in &vectors {
        let id = u16::try_from(vector["aead_id"].as_u64().unwrap()).unwrap();
        let aead = Aead::from_id(id).unwrap();
        let key = hex(vector, "key");
        assert_eq!(key.len(), aead.key_size());
        for encryption in vector["encryptions"].as_array().unwrap() {
            let (nonce, aad) = (hex(encryption, "nonce"), hex(encryption, "aad"));
            let (pt, ct) = (hex(encryption, "pt"), hex(encryption, "ct"));
            assert_eq!(aead.seal(&key, &nonce, &aad, &pt).unwrap(), ct);
            assert_eq!(*aead.open(&key, &nonce, &aad, &ct).unwrap(), pt);
            let mut changed = ct.clone();
            changed[0] ^= 1;
            assert_eq!(
                aead.open(&key, &nonce, &aad, &changed),
                Err(SymmetricError::Aead)
            );
            let wrong_aad = [aad.as_slice(), &[0]].concat();
            assert_eq!(
                aead.open(&key, &nonce, &wrong_aad, &ct),
                Err(SymmetricError::Aead)
            );
            checked += 1;
        }
    }
    assert!(checked > 0);
}

#[test]
fn export_only_has_no_seal_or_open() {
    let aead = Aead::ExportOnly;
    assert_eq!(
        (aead.key_size(), aead.nonce_size(), aead.tag_size()),
        (0, 0, 0)
    );
    assert_eq!(aead.seal(&[], &[], &[], b"pt"), Err(SymmetricError::Aead));
    assert_eq!(aead.open(&[], &[], &[], b"ct"), Err(SymmetricError::Aead));
}

#[test]
fn wrong_sizes_are_errors() {
    for aead in AEADS {
        let key = test_bytes(b"key", aead.key_size());
        let nonce = test_bytes(b"nonce", aead.nonce_size());
        let ct = aead.seal(&key, &nonce, &[], b"").unwrap();
        assert_eq!(ct.len(), aead.tag_size());
        for (key, nonce) in [(&key[1..], &nonce[..]), (&key[..], &nonce[1..])] {
            assert_eq!(
                aead.seal(key, nonce, &[], b""),
                Err(SymmetricError::KeySize)
            );
            assert_eq!(
                aead.open(key, nonce, &[], &ct),
                Err(SymmetricError::KeySize)
            );
        }
        let short = &ct[1..];
        assert_eq!(
            aead.open(&key, &nonce, &[], short),
            Err(SymmetricError::Aead)
        );
    }
}
