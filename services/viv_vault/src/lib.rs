//! `VIV Vault` pure-Rust encrypted credential core.
//!
//! # Security & Boundary Guarantees
//! - `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`, `clippy::all = "deny"`.
//! - Memory-hard **Argon2id (v0x13)** KDF with strict DoS bounds on `m_cost`, `t_cost`, and `p_cost`.
//! - **XChaCha20-Poly1305** AEAD (192-bit random nonces) with domain-separated AAD binding the
//!   entire 64-byte envelope header (magic, version, suite ID, KDF params, salt, nonce).
//! - Derived keys and decrypted entries are zeroized on lock and drop (`ZeroizeOnDrop`).
//! - OS-level `VirtualLock`, Windows DPAPI, and TPM sealing require `unsafe` FFI and belong in
//!   the Windows platform/broker adapter implementing [`KeySealer`].
//! - All origin-scoped queries require a Broker-derived [`viv_common_rs::VerifiedOrigin`] and
//!   perform exact canonical origin matching (no substring, subdomain, or scheme downgrade).

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod crypto;
pub mod entropy;
pub mod generator;
pub mod sealer;
pub mod store;
pub mod types;

pub use crypto::{
    DecryptedEnvelope, KdfParams, VaultCrypto, DEFAULT_ARGON2_M_COST_KIB, DEFAULT_ARGON2_P_COST,
    DEFAULT_ARGON2_T_COST, HEADER_LEN, KEY_LEN, MAX_ARGON2_M_COST_KIB, MAX_ARGON2_P_COST,
    MAX_ARGON2_T_COST, MAX_MASTER_PASSWORD_BYTES, MAX_VAULT_PAYLOAD_BYTES, MIN_ARGON2_M_COST_KIB,
    MIN_ARGON2_P_COST, MIN_ARGON2_T_COST, MIN_MASTER_PASSWORD_BYTES, NONCE_LEN, SALT_LEN, TAG_LEN,
    VAULT_FORMAT_VERSION, VAULT_MAGIC, VAULT_SUITE_ARGON2ID_XCHACHA20POLY1305,
};
pub use entropy::EntropySource;
pub use generator::{
    evaluate_password_strength, generate_password, PasswordGenOptions, PasswordStrength,
    StrengthLabel, MAX_GENERATED_LEN, MIN_GENERATED_LEN,
};
pub use sealer::{KeySealer, UnsealedDevKeySealer, MAX_SEALED_KEY_BYTES};
pub use store::VaultStore;
pub use types::{
    canonicalize_origin, mask_username, CredentialInput, CredentialRecord, MaskedEntry,
    VaultLockState, MAX_ENTRIES, MAX_ENTRY_ID_LEN, MAX_LOGIN_URL_LEN, MAX_NOTE_LEN,
    MAX_PASSWORD_LEN, MAX_TITLE_LEN, MAX_USERNAME_LEN,
};
