//! Tests of HPKE: the RFC 9180 vectors for the key schedule, the contexts
//! and export (their KEMs are not ours, so they start from the vector's
//! shared_secret), the HKDF suites of draft-ietf-hpke-pq-05 Appendix A end
//! to end in both directions, and what RFC 9180 section 5.2 asks of a
//! context.

use super::*;
use crate::xwing::tests::{unhex, ReplayRng};
use rand_core::TryRng;
use serde_json::Value;

/// `test-vectors.json` of the RFC 9180 repository and of the
/// draft-ietf-hpke-pq-05 repository, fetched by `scripts/fetch_vectors.py`
/// (pinned in the manifest, never committed). A missing file fails the test.
const RFC9180_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/vectors/external/hpke/test-vectors.json"
);
const PQ_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/vectors/external/hpke_pq/test-vectors.json"
);
/// mode_base vectors of the RFC 9180 file: 4 KEMs, 2 KDFs and 4 AEADs.
const RFC9180_BASE_VECTORS: usize = 32;
/// Vectors of the draft's file with an HKDF suite: one per KEM (A.1 to A.6).
const PQ_HKDF_VECTORS: usize = 6;

const KDFS: [Kdf; 3] = [Kdf::HkdfSha256, Kdf::HkdfSha384, Kdf::HkdfSha512];
const AEADS: [Aead; 4] = [
    Aead::Aes128Gcm,
    Aead::Aes256Gcm,
    Aead::ChaCha20Poly1305,
    Aead::ExportOnly,
];
/// The suite of the tests that need only one.
const SUITE: Suite = Suite {
    kem: Kem::MlKem768,
    kdf: Kdf::HkdfSha256,
    aead: Aead::Aes128Gcm,
};

fn load(path: &str) -> Vec<Value> {
    let text = std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("{path}: {e}; run scripts/fetch_vectors.py"));
    serde_json::from_str(&text).unwrap()
}

fn hex(value: &Value, field: &str) -> Vec<u8> {
    unhex(
        value[field]
            .as_str()
            .unwrap_or_else(|| panic!("no field {field}")),
    )
}

fn id(value: &Value, field: &str) -> u16 {
    u16::try_from(value[field].as_u64().unwrap()).unwrap()
}

fn check_secrets(vector: &Value, context: &Context) {
    assert_eq!(*context.key, hex(vector, "key"));
    assert_eq!(*context.base_nonce, hex(vector, "base_nonce"));
    assert_eq!(*context.exporter_secret, hex(vector, "exporter_secret"));
}

/// Every encryption in order, sealed by one side and opened by the other,
/// then every export from both.
fn check_messages(vector: &Value, sender: &mut SenderContext, recipient: &mut RecipientContext) {
    for encryption in vector["encryptions"].as_array().unwrap() {
        let (aad, pt, ct) = (
            hex(encryption, "aad"),
            hex(encryption, "pt"),
            hex(encryption, "ct"),
        );
        assert_eq!(*sender.0.nonce(), hex(encryption, "nonce"));
        assert_eq!(sender.seal(&aad, &pt).unwrap(), ct);
        assert_eq!(*recipient.open(&aad, &ct).unwrap(), pt);
    }
    for export in vector["exports"].as_array().unwrap() {
        let context = hex(export, "exporter_context");
        let length = usize::try_from(export["L"].as_u64().unwrap()).unwrap();
        let value = hex(export, "exported_value");
        assert_eq!(*sender.export(&context, length).unwrap(), value);
        assert_eq!(*recipient.export(&context, length).unwrap(), value);
    }
}

#[test]
fn rfc9180_key_schedule_contexts_and_exports() {
    let vectors = load(RFC9180_FILE);
    let base: Vec<&Value> = vectors.iter().filter(|v| v["mode"] == MODE_BASE).collect();
    assert_eq!(base.len(), RFC9180_BASE_VECTORS);
    for vector in base {
        let kdf = Kdf::from_id(id(vector, "kdf_id")).unwrap();
        let aead = Aead::from_id(id(vector, "aead_id")).unwrap();
        let (shared_secret, info) = (hex(vector, "shared_secret"), hex(vector, "info"));
        let context = || {
            let schedule = Schedule::new(id(vector, "kem_id"), kdf, aead);
            schedule.key_schedule(&shared_secret, &info).unwrap()
        };
        let mut sender = SenderContext(context());
        check_secrets(vector, &sender.0);
        check_messages(vector, &mut sender, &mut RecipientContext(context()));
        if aead == Aead::ExportOnly {
            assert_eq!(sender.seal(b"", b""), Err(HpkeError::ExportOnly));
            assert_eq!(
                RecipientContext(context()).open(b"", b""),
                Err(HpkeError::ExportOnly)
            );
        }
    }
}

/// The recipient's secret key in this crate's form, from the draft's skRm,
/// checking on the way that it gives pkRm.
fn secret_key(which: Kem, sk_rm: &[u8], pk_rm: &[u8]) -> Vec<u8> {
    let (d, z) = sk_rm.split_at(sk_rm.len() / 2);
    let seed = || (d.try_into().unwrap(), z.try_into().unwrap());
    let (pk, sk) = match which {
        Kem::MlKem512 => {
            let (d, z) = seed();
            let (ek, dk) = kem::keygen_from_seed::<{ MlKem512::K }>(d, z);
            (ek, dk.to_vec())
        }
        Kem::MlKem768 => {
            let (d, z) = seed();
            let (ek, dk) = kem::keygen_from_seed::<{ MlKem768::K }>(d, z);
            (ek, dk.to_vec())
        }
        Kem::MlKem1024 => {
            let (d, z) = seed();
            let (ek, dk) = kem::keygen_from_seed::<{ MlKem1024::K }>(d, z);
            (ek, dk.to_vec())
        }
        Kem::MlKem768P256 => (MlKem768P256::public_key(sk_rm).unwrap(), sk_rm.to_vec()),
        Kem::MlKem1024P384 => (MlKem1024P384::public_key(sk_rm).unwrap(), sk_rm.to_vec()),
        Kem::MlKem768X25519 => (xwing::public_key(sk_rm).unwrap(), sk_rm.to_vec()),
    };
    assert_eq!(pk, pk_rm);
    sk
}

#[test]
fn draft_vectors_in_both_directions() {
    let vectors = load(PQ_FILE);
    let hkdf: Vec<&Value> = vectors
        .iter()
        .filter(|v| Kdf::from_id(id(v, "kdf_id")).is_some())
        .collect();
    assert_eq!(hkdf.len(), PQ_HKDF_VECTORS);
    let mut kems = Vec::new();
    for vector in hkdf {
        assert_eq!(vector["mode"], MODE_BASE);
        let suite = Suite {
            kem: Kem::from_id(id(vector, "kem_id")).unwrap(),
            kdf: Kdf::from_id(id(vector, "kdf_id")).unwrap(),
            aead: Aead::from_id(id(vector, "aead_id")).unwrap(),
        };
        assert_eq!(suite.schedule().suite_id, hex(vector, "suite_id"));
        let (pk, info, enc) = (hex(vector, "pkRm"), hex(vector, "info"), hex(vector, "enc"));
        let sk = secret_key(suite.kem, &hex(vector, "skRm"), &pk);
        let shared_secret = suite.kem.decap(&enc, &sk).unwrap();
        assert_eq!(shared_secret[..], hex(vector, "shared_secret"));
        // The sender draws exactly ikmE.
        let mut rng = ReplayRng::new(&hex(vector, "ikmE"));
        let (sent_enc, mut sender) = suite.setup_sender_with(&pk, &info, &mut rng).unwrap();
        assert!(rng.try_fill_bytes(&mut [0]).is_err());
        assert_eq!(sent_enc, enc);
        let mut recipient = suite.setup_recipient(&enc, &sk, &info).unwrap();
        check_secrets(vector, &sender.0);
        check_secrets(vector, &recipient.0);
        check_messages(vector, &mut sender, &mut recipient);
        kems.push(suite.kem);
    }
    assert!(Kem::ALL.iter().all(|kem| kems.contains(kem)));
}

/// A fresh key pair `(pk, sk)` of `which`, in this crate's form.
fn keypair(which: Kem) -> (Vec<u8>, Vec<u8>) {
    let ml_kem = |((ek, dk), _): (kem::Keypair, kem::KeySeed)| (ek, dk.to_vec());
    let seeded = |(pk, sk): xwing::Keypair| (pk, sk.to_vec());
    match which {
        Kem::MlKem512 => ml_kem(kem::keygen::<{ MlKem512::K }>().unwrap()),
        Kem::MlKem768 => ml_kem(kem::keygen::<{ MlKem768::K }>().unwrap()),
        Kem::MlKem1024 => ml_kem(kem::keygen::<{ MlKem1024::K }>().unwrap()),
        Kem::MlKem768P256 => seeded(MlKem768P256::keygen().unwrap()),
        Kem::MlKem1024P384 => seeded(MlKem1024P384::keygen().unwrap()),
        Kem::MlKem768X25519 => seeded(xwing::keygen().unwrap()),
    }
}

#[test]
fn every_suite_round_trips() {
    for which in Kem::ALL {
        let (pk, sk) = keypair(which);
        for (kdf, aead) in KDFS
            .into_iter()
            .flat_map(|kdf| AEADS.map(|aead| (kdf, aead)))
        {
            let suite = Suite {
                kem: which,
                kdf,
                aead,
            };
            let (enc, mut sender) = suite.setup_sender(&pk, b"info").unwrap();
            let mut recipient = suite.setup_recipient(&enc, &sk, b"info").unwrap();
            let exported = sender.export(b"label", kdf.hash_size()).unwrap();
            assert_eq!(
                recipient.export(b"label", kdf.hash_size()).unwrap(),
                exported
            );
            // Another info is another context.
            let other = suite.setup_recipient(&enc, &sk, b"other").unwrap();
            assert_ne!(other.export(b"label", kdf.hash_size()).unwrap(), exported);
            if aead == Aead::ExportOnly {
                assert_eq!(sender.seal(b"", b"m"), Err(HpkeError::ExportOnly));
                assert_eq!(recipient.open(b"", b"c"), Err(HpkeError::ExportOnly));
                continue;
            }
            for message in [&b""[..], b"first", b"second"] {
                let ciphertext = sender.seal(b"aad", message).unwrap();
                assert_eq!(ciphertext.len(), message.len() + aead.tag_size());
                assert_eq!(*recipient.open(b"aad", &ciphertext).unwrap(), message);
            }
        }
    }
}

#[test]
fn a_failed_open_does_not_move_the_sequence() {
    let (pk, sk) = keypair(SUITE.kem);
    let (enc, mut sender) = SUITE.setup_sender(&pk, b"").unwrap();
    let mut recipient = SUITE.setup_recipient(&enc, &sk, b"").unwrap();
    let first = sender.seal(b"aad", b"first").unwrap();
    let second = sender.seal(b"aad", b"second").unwrap();
    let mut changed = first.clone();
    changed[0] ^= 1;
    for wrong in [&second[..], &changed, &first[1..]] {
        assert_eq!(recipient.open(b"aad", wrong), Err(HpkeError::Open));
    }
    assert_eq!(recipient.open(b"other aad", &first), Err(HpkeError::Open));
    assert_eq!(*recipient.open(b"aad", &first).unwrap(), b"first");
    assert_eq!(*recipient.open(b"aad", &second).unwrap(), b"second");
}

#[test]
fn the_sequence_number_runs_out() {
    let (pk, sk) = keypair(SUITE.kem);
    let (enc, mut sender) = SUITE.setup_sender(&pk, b"").unwrap();
    let mut recipient = SUITE.setup_recipient(&enc, &sk, b"").unwrap();
    sender.0.seq = u64::MAX - 1;
    recipient.0.seq = u64::MAX - 1;
    let last = sender.seal(b"", b"last").unwrap();
    assert_eq!(
        sender.seal(b"", b"one more"),
        Err(HpkeError::MessageLimitReached)
    );
    assert_eq!(*recipient.open(b"", &last).unwrap(), b"last");
    assert_eq!(
        recipient.open(b"", &last),
        Err(HpkeError::MessageLimitReached)
    );
}

#[test]
fn exports_are_at_most_255_blocks() {
    let (pk, _) = keypair(SUITE.kem);
    for kdf in KDFS {
        let (_, sender) = Suite { kdf, ..SUITE }.setup_sender(&pk, b"").unwrap();
        let limit = usize::from(u8::MAX) * kdf.hash_size();
        assert_eq!(sender.export(b"", limit).unwrap().len(), limit);
        assert!(sender.export(b"", 0).unwrap().is_empty());
        for over in [limit + 1, usize::from(u16::MAX) + 1] {
            let refused = Err(HpkeError::Symmetric(SymmetricError::OutputTooLong));
            assert_eq!(sender.export(b"", over), refused);
        }
    }
}

#[test]
fn bad_keys_and_a_failing_generator_are_kem_errors() {
    for which in Kem::ALL {
        let suite = Suite {
            kem: which,
            ..SUITE
        };
        let (pk, sk) = keypair(which);
        let (enc, _) = suite.setup_sender(&pk, b"").unwrap();
        assert!(matches!(
            suite.setup_sender(&pk[1..], b""),
            Err(HpkeError::Kem(_))
        ));
        assert!(matches!(
            suite.setup_recipient(&enc[1..], &sk, b""),
            Err(HpkeError::Kem(_))
        ));
        assert!(matches!(
            suite.setup_recipient(&enc, &sk[1..], b""),
            Err(HpkeError::Kem(_))
        ));
        let failing = suite.setup_sender_with(&pk, b"", &mut ReplayRng::new(&[]));
        let expected = HybridError::Kem(KyberError::RandomBytesGeneration);
        assert!(matches!(failing, Err(HpkeError::Kem(error)) if error == expected));
    }
}

#[test]
fn identifiers_match_the_draft() {
    for which in Kem::ALL {
        assert_eq!(Kem::from_id(which.id()), Some(which));
    }
    // DHKEM(X25519, HKDF-SHA256) and an unassigned value.
    assert_eq!(Kem::from_id(0x0020), None);
    assert_eq!(Kem::from_id(0x0043), None);
}
