//! Offline unit and integration tests for `viv_vault`.
//!
//! Uses a test-only `TestEntropy` seeded from OS-randomized `std::collections::hash_map::RandomState`
//! (never included in production code) so tests run cleanly on both MSVC CI and local GNU toolchains.

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::sync::Arc;
use viv_common_rs::{
    ErrorCode, RingBufferSink, SecretBytes, ServiceState, VerifiedOrigin, VivResult,
};
use viv_vault::{
    canonicalize_origin, evaluate_password_strength, generate_password, mask_username,
    CredentialInput, EntropySource, KdfParams, KeySealer, PasswordGenOptions, StrengthLabel,
    UnsealedDevKeySealer, VaultCrypto, VaultLockState, VaultStore, HEADER_LEN,
    MAX_ARGON2_M_COST_KIB, MAX_ARGON2_P_COST, MAX_ARGON2_T_COST, MAX_GENERATED_LEN,
    MAX_MASTER_PASSWORD_BYTES, MAX_USERNAME_LEN, MIN_ARGON2_M_COST_KIB, MIN_GENERATED_LEN,
    MIN_MASTER_PASSWORD_BYTES, TAG_LEN, VAULT_FORMAT_VERSION,
};

/// Fast valid Argon2id parameters for unit/integration tests (still real Argon2id v0x13).
const TEST_KDF: KdfParams = KdfParams {
    m_cost_kib: MIN_ARGON2_M_COST_KIB,
    t_cost: 1,
    p_cost: 1,
};

/// Test-only entropy source backed by OS-seeded `RandomState` hash mixing.
struct TestEntropy {
    counter: u64,
}

impl TestEntropy {
    fn new() -> Self {
        Self { counter: 0 }
    }
}

impl EntropySource for TestEntropy {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> VivResult<()> {
        for chunk in dest.chunks_mut(8) {
            self.counter = self.counter.wrapping_add(1);
            let value = RandomState::new().hash_one(self.counter).to_le_bytes();
            chunk.copy_from_slice(&value[..chunk.len()]);
        }
        Ok(())
    }
}

fn secret(s: &str) -> SecretBytes {
    SecretBytes::new(s.as_bytes().to_vec())
}

fn origin(raw: &str) -> VerifiedOrigin {
    VerifiedOrigin::parse(raw).expect("valid test origin")
}

fn sample_input(org: &str, title: &str, user: &str, pass: &str, note: &str) -> CredentialInput {
    CredentialInput {
        origin: origin(org),
        title: title.to_owned(),
        username: secret(user),
        password: secret(pass),
        note: secret(note),
        login_url: Some(format!("{org}/login")),
    }
}

#[test]
fn create_crud_exact_origin_lock_unlock_lifecycle() {
    let mut entropy = TestEntropy::new();
    let sink = Arc::new(RingBufferSink::new(32));
    let master_pw = secret("Correct-Horse-Battery-Staple-99!");
    let sealer = Box::new(UnsealedDevKeySealer::new_for_testing_only());

    let mut store =
        VaultStore::create(&master_pw, TEST_KDF, sealer, sink.clone(), &mut entropy).unwrap();
    assert_eq!(store.lock_state(), VaultLockState::Unlocked);
    assert_eq!(store.status().state, ServiceState::Ready);
    assert!(!store.is_key_sealer_hardware_backed());

    let id = store
        .add_entry(
            sample_input(
                "https://Example.COM:443",
                "Example Primary",
                "alice@example.com",
                "s3cr3t-pass-value",
                "recovery-code-xyz",
            ),
            1_766_500_000,
            &mut entropy,
        )
        .unwrap();
    assert_eq!(store.entry_count().unwrap(), 1);

    // Exact canonical match succeeds (case-insensitive host + stripped default :443).
    let (matches, err) = store.list_entries_for_origin(&origin("https://example.com"));
    assert!(err.is_none());
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].entry_id, id);
    assert_eq!(matches[0].origin_display, "https://example.com");
    assert_eq!(matches[0].username_masked, "a***@example.com");

    // Scheme downgrade (http vs https), subdomain, port, and suffix lookalike must NOT match.
    for mismatched in [
        "http://example.com",
        "https://sub.example.com",
        "https://example.com:8443",
        "https://notexample.com",
        "https://example.com.evil.test",
    ] {
        let (res, e) = store.list_entries_for_origin(&origin(mismatched));
        assert!(e.is_none());
        assert!(
            res.is_empty(),
            "mismatched origin {mismatched} must not match"
        );
        assert_eq!(
            store.get_entry(&id, &origin(mismatched)).unwrap_err().code,
            ErrorCode::UnauthorizedOrigin
        );
    }

    // Update entry and verify persisted fields via exact-origin get_entry.
    store
        .update_entry(
            &id,
            sample_input(
                "https://example.com",
                "Example Updated",
                "bob@example.com",
                "new-super-secret-42",
                "updated-note",
            ),
            1_766_500_100,
        )
        .unwrap();
    let rec = store
        .get_entry(&id, &origin("https://example.com"))
        .unwrap();
    assert_eq!(rec.updated_at, 1_766_500_100);
    rec.password
        .expose(|p| assert_eq!(p, b"new-super-secret-42"));

    // Export while unlocked before locking.
    let exported = store.export_encrypted(&master_pw, &mut entropy).unwrap();

    // Lock clears sensitive state and fails closed on every operation.
    assert_eq!(store.lock(), ServiceState::Unavailable);
    assert_eq!(store.lock_state(), VaultLockState::Locked);
    assert_eq!(store.status().state, ServiceState::Unavailable);
    assert_eq!(
        store.entry_count().unwrap_err().code,
        ErrorCode::PermissionDenied
    );
    assert_eq!(
        store
            .get_entry(&id, &origin("https://example.com"))
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );
    let (locked_list, locked_err) = store.list_entries_for_origin(&origin("https://example.com"));
    assert!(locked_list.is_empty());
    assert_eq!(locked_err, Some(ErrorCode::PermissionDenied));
    assert_eq!(
        store
            .add_entry(
                sample_input("https://example.com", "t", "u", "p1234567", "n"),
                1_766_500_200,
                &mut entropy,
            )
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );
    assert_eq!(
        store
            .export_encrypted(&master_pw, &mut entropy)
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );
    assert_eq!(
        store.delete_entry(&id).unwrap_err().code,
        ErrorCode::PermissionDenied
    );

    // Unlock restores access cleanly.
    let unlocked_status = store.unlock(&master_pw, &exported).unwrap();
    assert_eq!(unlocked_status.state, ServiceState::Ready);
    assert_eq!(store.entry_count().unwrap(), 1);
    assert!(store.delete_entry(&id).unwrap());
    assert!(!store.delete_entry(&id).unwrap());
    assert_eq!(store.entry_count().unwrap(), 0);

    // Ensure diagnostics never leaked secrets, master password, or origins.
    let logs = sink.snapshot();
    assert!(!logs.is_empty());
    for event in logs {
        let rendered = format!("{event:?} {}", event.message);
        for forbidden in [
            "Correct-Horse-Battery-Staple-99!",
            "s3cr3t-pass-value",
            "new-super-secret-42",
            "alice@example.com",
            "bob@example.com",
            "recovery-code-xyz",
            "example.com",
        ] {
            assert!(
                !rendered.contains(forbidden),
                "diagnostic leaked {forbidden}"
            );
        }
    }
}

#[test]
fn decrypt_rejects_wrong_password_tampering_aad_flips_truncation_and_oversized_kdf() {
    let mut entropy = TestEntropy::new();
    let pw = secret("Strong-Master-Password-2026!");
    let wrong_pw = secret("Wrong-Master-Password-2026!");
    let plaintext = br#"{"schema_version":1,"entries":[]}"#;

    let blob = VaultCrypto::encrypt_blob(&pw, plaintext, &TEST_KDF, &mut entropy).unwrap();
    assert!(blob.len() == HEADER_LEN + plaintext.len() + TAG_LEN);

    // Baseline decrypt succeeds.
    let dec = VaultCrypto::decrypt_blob(&pw, &blob).unwrap();
    dec.plaintext.expose(|p| assert_eq!(p, plaintext));

    // Wrong master password rejected fail-closed.
    assert_eq!(
        VaultCrypto::decrypt_blob(&wrong_pw, &blob)
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );

    // Truncated blob rejected.
    assert_eq!(
        VaultCrypto::decrypt_blob(&pw, &blob[..HEADER_LEN + TAG_LEN - 1])
            .unwrap_err()
            .code,
        ErrorCode::InvalidInput
    );

    // Flipped magic byte rejected.
    let mut bad_magic = blob.clone();
    bad_magic[0] ^= 0x01;
    assert_eq!(
        VaultCrypto::decrypt_blob(&pw, &bad_magic).unwrap_err().code,
        ErrorCode::InvalidInput
    );

    // Flipped format version rejected.
    let mut bad_version = blob.clone();
    bad_version[8..10].copy_from_slice(&(VAULT_FORMAT_VERSION + 1).to_le_bytes());
    assert_eq!(
        VaultCrypto::decrypt_blob(&pw, &bad_version)
            .unwrap_err()
            .code,
        ErrorCode::SerializationError
    );

    // Flipped suite ID rejected.
    let mut bad_suite = blob.clone();
    bad_suite[10..12].copy_from_slice(&2u16.to_le_bytes());
    assert_eq!(
        VaultCrypto::decrypt_blob(&pw, &bad_suite).unwrap_err().code,
        ErrorCode::SerializationError
    );

    // Flipped salt / nonce header byte (AAD binding) rejected by AEAD authentication.
    let mut bad_salt = blob.clone();
    bad_salt[24] ^= 0x80;
    assert_eq!(
        VaultCrypto::decrypt_blob(&pw, &bad_salt).unwrap_err().code,
        ErrorCode::PermissionDenied
    );
    let mut bad_nonce = blob.clone();
    bad_nonce[40] ^= 0x04;
    assert_eq!(
        VaultCrypto::decrypt_blob(&pw, &bad_nonce).unwrap_err().code,
        ErrorCode::PermissionDenied
    );

    // Tampered ciphertext byte and tampered Poly1305 tag byte rejected.
    let mut bad_ct = blob.clone();
    bad_ct[HEADER_LEN] ^= 0x01;
    assert_eq!(
        VaultCrypto::decrypt_blob(&pw, &bad_ct).unwrap_err().code,
        ErrorCode::PermissionDenied
    );
    let mut bad_tag = blob.clone();
    let last = bad_tag.len() - 1;
    bad_tag[last] ^= 0x01;
    assert_eq!(
        VaultCrypto::decrypt_blob(&pw, &bad_tag).unwrap_err().code,
        ErrorCode::PermissionDenied
    );

    // Oversized Argon2id DoS parameters rejected BEFORE invoking KDF.
    let mut huge_m = blob.clone();
    huge_m[12..16].copy_from_slice(&(MAX_ARGON2_M_COST_KIB + 1).to_le_bytes());
    assert_eq!(
        VaultCrypto::decrypt_blob(&pw, &huge_m).unwrap_err().code,
        ErrorCode::InvalidInput
    );
    let mut huge_t = blob.clone();
    huge_t[16..20].copy_from_slice(&(MAX_ARGON2_T_COST + 1).to_le_bytes());
    assert_eq!(
        VaultCrypto::decrypt_blob(&pw, &huge_t).unwrap_err().code,
        ErrorCode::InvalidInput
    );
    let mut huge_p = blob.clone();
    huge_p[20..24].copy_from_slice(&(MAX_ARGON2_P_COST + 1).to_le_bytes());
    assert_eq!(
        VaultCrypto::decrypt_blob(&pw, &huge_p).unwrap_err().code,
        ErrorCode::InvalidInput
    );

    // Master password bounds enforced.
    let too_short = SecretBytes::new(vec![b'a'; MIN_MASTER_PASSWORD_BYTES - 1]);
    assert_eq!(
        VaultCrypto::encrypt_blob(&too_short, plaintext, &TEST_KDF, &mut entropy)
            .unwrap_err()
            .code,
        ErrorCode::InvalidInput
    );
    let too_long = SecretBytes::new(vec![b'a'; MAX_MASTER_PASSWORD_BYTES + 1]);
    assert_eq!(
        VaultCrypto::encrypt_blob(&too_long, plaintext, &TEST_KDF, &mut entropy)
            .unwrap_err()
            .code,
        ErrorCode::PayloadTooLarge
    );
}

#[test]
fn export_import_roundtrip_and_tampered_import_preserves_existing_state() {
    let mut entropy = TestEntropy::new();
    let pw = secret("Export-Import-Master-Key!");
    let sink = Arc::new(RingBufferSink::new(16));

    let mut source = VaultStore::create(
        &pw,
        TEST_KDF,
        Box::new(UnsealedDevKeySealer::new_for_testing_only()),
        sink.clone(),
        &mut entropy,
    )
    .unwrap();
    let id1 = source
        .add_entry(
            sample_input(
                "https://bank.example",
                "Bank",
                "user1",
                "pw-bank-123",
                "pin",
            ),
            1_766_500_000,
            &mut entropy,
        )
        .unwrap();
    let exported1 = source.export_encrypted(&pw, &mut entropy).unwrap();
    let exported2 = source.export_encrypted(&pw, &mut entropy).unwrap();
    // Fresh salt and 192-bit nonce ensure distinct ciphertexts on every export.
    assert_ne!(exported1, exported2);

    // Import into a separate locked store succeeds.
    let mut target = VaultStore::new_locked(
        Box::new(UnsealedDevKeySealer::new_for_testing_only()),
        TEST_KDF,
        sink,
    )
    .unwrap();
    target.import_encrypted(&pw, &exported1).unwrap();
    assert_eq!(target.lock_state(), VaultLockState::Unlocked);
    assert_eq!(target.entry_count().unwrap(), 1);
    let imported = target
        .get_entry(&id1, &origin("https://bank.example"))
        .unwrap();
    imported.password.expose(|p| assert_eq!(p, b"pw-bank-123"));

    // Failed tampered import preserves existing unlocked entry untouched.
    let mut tampered = exported2;
    tampered[HEADER_LEN] ^= 0xff;
    assert_eq!(
        target.import_encrypted(&pw, &tampered).unwrap_err().code,
        ErrorCode::PermissionDenied
    );
    assert_eq!(target.lock_state(), VaultLockState::Unlocked);
    assert_eq!(target.entry_count().unwrap(), 1);
    assert!(target
        .get_entry(&id1, &origin("https://bank.example"))
        .is_ok());

    // Wrong password import also preserves state.
    assert_eq!(
        target
            .import_encrypted(&secret("Different-Password-999!"), &exported1)
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );
    assert_eq!(target.entry_count().unwrap(), 1);
}

#[test]
fn debug_impls_redact_all_sensitive_fields() {
    let mut entropy = TestEntropy::new();
    let pw = secret("UltraSecretMasterPass!");
    let sink = Arc::new(RingBufferSink::new(8));
    let mut store = VaultStore::create(
        &pw,
        TEST_KDF,
        Box::new(UnsealedDevKeySealer::new_for_testing_only()),
        sink,
        &mut entropy,
    )
    .unwrap();

    let input = sample_input(
        "https://private.example",
        "PrivateTitle",
        "secret_user@private.example",
        "TopSecretPassword123!",
        "TopSecretNote987!",
    );
    let input_dbg = format!("{input:?}");
    let id = store.add_entry(input, 1_766_500_000, &mut entropy).unwrap();
    let rec = store
        .get_entry(&id, &origin("https://private.example"))
        .unwrap();
    let rec_dbg = format!("{rec:?}");
    let store_dbg = format!("{store:?}");
    let blob = store.export_encrypted(&pw, &mut entropy).unwrap();
    let env_dbg = format!("{:?}", VaultCrypto::decrypt_blob(&pw, &blob).unwrap());

    for dbg in [input_dbg, rec_dbg, store_dbg, env_dbg] {
        for needle in [
            "UltraSecretMasterPass!",
            "private.example",
            "PrivateTitle",
            "secret_user@private.example",
            "TopSecretPassword123!",
            "TopSecretNote987!",
        ] {
            assert!(!dbg.contains(needle), "Debug leaked {needle}: {dbg}");
        }
        assert!(dbg.contains("REDACTED"));
    }
}

#[test]
fn password_generator_and_strength_evaluator_and_helpers() {
    let mut entropy = TestEntropy::new();

    // Bounds validation.
    assert_eq!(
        generate_password(
            &PasswordGenOptions {
                length: MIN_GENERATED_LEN - 1,
                ..Default::default()
            },
            &mut entropy,
        )
        .unwrap_err()
        .code,
        ErrorCode::InvalidInput
    );
    assert_eq!(
        generate_password(
            &PasswordGenOptions {
                length: MAX_GENERATED_LEN + 1,
                ..Default::default()
            },
            &mut entropy,
        )
        .unwrap_err()
        .code,
        ErrorCode::InvalidInput
    );
    assert_eq!(
        generate_password(
            &PasswordGenOptions {
                length: 16,
                lowercase: false,
                uppercase: false,
                digits: false,
                symbols: false,
            },
            &mut entropy,
        )
        .unwrap_err()
        .code,
        ErrorCode::InvalidInput
    );

    // Generated password honors length and includes every enabled class.
    let opts = PasswordGenOptions {
        length: 24,
        ..Default::default()
    };
    let generated = generate_password(&opts, &mut entropy).unwrap();
    assert_eq!(generated.len(), 24);
    generated.expose(|bytes| {
        assert!(bytes.iter().any(u8::is_ascii_lowercase));
        assert!(bytes.iter().any(u8::is_ascii_uppercase));
        assert!(bytes.iter().any(u8::is_ascii_digit));
        assert!(bytes
            .iter()
            .any(|b| b.is_ascii_graphic() && !b.is_ascii_alphanumeric()));
    });
    let strength_strong = evaluate_password_strength(&generated);
    assert!(strength_strong.score >= 3);
    assert!(matches!(
        strength_strong.label,
        StrengthLabel::Strong | StrengthLabel::VeryStrong
    ));

    // Weak and empty passwords scored accurately without leaking text.
    assert_eq!(
        evaluate_password_strength(&secret("")).label,
        StrengthLabel::VeryWeak
    );
    assert!(evaluate_password_strength(&secret("password123456")).score <= 2);
    assert!(evaluate_password_strength(&secret("aaaa")).score <= 1);

    // Dev sealer invariants.
    let sealer = UnsealedDevKeySealer::new_for_testing_only();
    assert!(!sealer.is_hardware_backed());
    let key = SecretBytes::new(vec![0x42; 32]);
    let sealed = sealer.seal(&key).unwrap();
    let unsealed = sealer.unseal(&sealed).unwrap();
    unsealed.expose(|b| assert_eq!(b, &[0x42; 32]));
    assert_eq!(
        sealer.unseal(b"wrong-prefix-blob").unwrap_err().code,
        ErrorCode::InvalidInput
    );

    // Origin canonicalization and username masking.
    assert_eq!(
        canonicalize_origin(&origin("https://Example.COM:443")),
        "https://example.com"
    );
    assert_eq!(
        canonicalize_origin(&origin("http://Example.COM:80")),
        "http://example.com"
    );
    assert_eq!(
        canonicalize_origin(&origin("https://Example.COM:8443")),
        "https://example.com:8443"
    );
    assert_eq!(mask_username(b"alice@example.com"), "a***@example.com");
    assert_eq!(mask_username(b"alice"), "a***");
    assert_eq!(mask_username(b"x"), "***");

    // Input bound validation.
    let oversized_user = CredentialInput {
        origin: origin("https://example.com"),
        title: "t".to_owned(),
        username: SecretBytes::new(vec![b'u'; MAX_USERNAME_LEN + 1]),
        password: secret("valid-pass"),
        note: secret(""),
        login_url: None,
    };
    assert_eq!(
        oversized_user.validate().unwrap_err().code,
        ErrorCode::PayloadTooLarge
    );
}
