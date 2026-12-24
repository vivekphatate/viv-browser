//! Versioned Argon2id + XChaCha20-Poly1305 cryptographic envelope for `viv_vault`.
//!
//! # Envelope Format (v1)
//! - `[0..8]`   : magic (`b"VIVVLT01"`)
//! - `[8..10]`  : format version (`u16` LE, currently `1`)
//! - `[10..12]` : algorithm suite ID (`u16` LE, `1` = Argon2id v0x13 + XChaCha20-Poly1305)
//! - `[12..16]` : Argon2id memory cost in KiB (`u32` LE)
//! - `[16..20]` : Argon2id iterations (`u32` LE)
//! - `[20..24]` : Argon2id parallelism (`u32` LE)
//! - `[24..40]` : random salt (16 bytes)
//! - `[40..64]` : random XChaCha20 nonce (24 bytes)
//! - `[64..N-16]`: AEAD ciphertext
//! - `[N-16..N]`: Poly1305 authentication tag (16 bytes)
//!
//! Associated Data (AAD) passed to XChaCha20-Poly1305 is:
//! `b"VIV-VAULT-AEAD-V1\0" || header[0..64]`, binding magic, format version,
//! suite ID, KDF parameters, salt, and nonce against tampering and downgrade attacks.

use crate::entropy::EntropySource;
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::AeadInOut;
use chacha20poly1305::{Key, KeyInit, Tag, XChaCha20Poly1305, XNonce};
use viv_common_rs::{ErrorCode, SecretBytes, VivError, VivResult};
use zeroize::Zeroizing;

/// Fixed magic header identifying a VIV Vault binary envelope.
pub const VAULT_MAGIC: [u8; 8] = *b"VIVVLT01";

/// Current supported binary vault format version.
pub const VAULT_FORMAT_VERSION: u16 = 1;

/// Algorithm suite ID for Argon2id (v0x13) + XChaCha20-Poly1305.
pub const VAULT_SUITE_ARGON2ID_XCHACHA20POLY1305: u16 = 1;

/// Salt byte length (128 bits).
pub const SALT_LEN: usize = 16;

/// XChaCha20-Poly1305 nonce byte length (192 bits).
pub const NONCE_LEN: usize = 24;

/// Poly1305 authentication tag byte length (128 bits).
pub const TAG_LEN: usize = 16;

/// Derived symmetric key byte length (256 bits).
pub const KEY_LEN: usize = 32;

/// Fixed header byte length preceding AEAD ciphertext.
pub const HEADER_LEN: usize = 8 + 2 + 2 + 4 + 4 + 4 + SALT_LEN + NONCE_LEN;

/// Domain-separation prefix mixed into AEAD Associated Data (AAD).
const AAD_DOMAIN: &[u8] = b"VIV-VAULT-AEAD-V1\0";

/// Minimum master password length required when creating or re-keying a vault.
pub const MIN_MASTER_PASSWORD_BYTES: usize = 8;

/// Maximum master password length accepted (mitigates DoS on KDF inputs).
pub const MAX_MASTER_PASSWORD_BYTES: usize = 1024;

/// Maximum plaintext vault payload size accepted (16 MiB).
pub const MAX_VAULT_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;

/// Default Argon2id memory cost (64 MiB).
pub const DEFAULT_ARGON2_M_COST_KIB: u32 = 64 * 1024;

/// Default Argon2id iteration count.
pub const DEFAULT_ARGON2_T_COST: u32 = 3;

/// Default Argon2id parallelism degree.
pub const DEFAULT_ARGON2_P_COST: u32 = 1;

/// Minimum accepted Argon2id memory cost (8 MiB).
pub const MIN_ARGON2_M_COST_KIB: u32 = 8 * 1024;

/// Maximum accepted Argon2id memory cost (256 MiB, DoS guard).
pub const MAX_ARGON2_M_COST_KIB: u32 = 256 * 1024;

/// Minimum accepted Argon2id iteration count.
pub const MIN_ARGON2_T_COST: u32 = 1;

/// Maximum accepted Argon2id iteration count (DoS guard).
pub const MAX_ARGON2_T_COST: u32 = 16;

/// Minimum accepted Argon2id parallelism degree.
pub const MIN_ARGON2_P_COST: u32 = 1;

/// Maximum accepted Argon2id parallelism degree (DoS guard).
pub const MAX_ARGON2_P_COST: u32 = 8;

/// Validated Argon2id key-derivation parameters stored in the vault envelope header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory cost in KiB (`MIN_ARGON2_M_COST_KIB..=MAX_ARGON2_M_COST_KIB`).
    pub m_cost_kib: u32,
    /// Iteration count (`MIN_ARGON2_T_COST..=MAX_ARGON2_T_COST`).
    pub t_cost: u32,
    /// Parallelism lanes (`MIN_ARGON2_P_COST..=MAX_ARGON2_P_COST`).
    pub p_cost: u32,
}

impl KdfParams {
    /// OWASP-aligned default Argon2id parameters (64 MiB, 3 iterations, 1 lane).
    pub const DEFAULT: Self = Self {
        m_cost_kib: DEFAULT_ARGON2_M_COST_KIB,
        t_cost: DEFAULT_ARGON2_T_COST,
        p_cost: DEFAULT_ARGON2_P_COST,
    };

    /// Validates parameter bounds strictly before invoking Argon2id.
    pub fn validate(&self) -> VivResult<()> {
        if !(MIN_ARGON2_M_COST_KIB..=MAX_ARGON2_M_COST_KIB).contains(&self.m_cost_kib) {
            return Err(VivError::new(
                ErrorCode::InvalidInput,
                format!(
                    "argon2 m_cost_kib must be between {MIN_ARGON2_M_COST_KIB} and {MAX_ARGON2_M_COST_KIB}"
                ),
            )
            .with_field("kdf.m_cost_kib"));
        }
        if !(MIN_ARGON2_T_COST..=MAX_ARGON2_T_COST).contains(&self.t_cost) {
            return Err(VivError::new(
                ErrorCode::InvalidInput,
                format!(
                    "argon2 t_cost must be between {MIN_ARGON2_T_COST} and {MAX_ARGON2_T_COST}"
                ),
            )
            .with_field("kdf.t_cost"));
        }
        if !(MIN_ARGON2_P_COST..=MAX_ARGON2_P_COST).contains(&self.p_cost) {
            return Err(VivError::new(
                ErrorCode::InvalidInput,
                format!(
                    "argon2 p_cost must be between {MIN_ARGON2_P_COST} and {MAX_ARGON2_P_COST}"
                ),
            )
            .with_field("kdf.p_cost"));
        }
        let min_mem_for_lanes = self.p_cost.saturating_mul(8);
        if self.m_cost_kib < min_mem_for_lanes {
            return Err(VivError::new(
                ErrorCode::InvalidInput,
                "argon2 m_cost_kib must be at least 8 * p_cost",
            )
            .with_field("kdf.m_cost_kib"));
        }
        Ok(())
    }

    fn to_argon2_params(self) -> VivResult<Params> {
        self.validate()?;
        Params::new(self.m_cost_kib, self.t_cost, self.p_cost, Some(KEY_LEN)).map_err(|_| {
            VivError::new(ErrorCode::InvalidInput, "invalid Argon2id parameters").with_field("kdf")
        })
    }
}

impl Default for KdfParams {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Result of successfully decrypting a vault envelope.
pub struct DecryptedEnvelope {
    /// Decrypted plaintext bytes (zeroized on drop).
    pub plaintext: SecretBytes,
    /// Validated Argon2id parameters extracted from the authenticated header.
    pub kdf_params: KdfParams,
    /// Derived 256-bit key used to decrypt the envelope (zeroized on drop).
    pub derived_key: SecretBytes,
}

impl std::fmt::Debug for DecryptedEnvelope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecryptedEnvelope")
            .field("plaintext", &self.plaintext)
            .field("kdf_params", &self.kdf_params)
            .field("derived_key", &self.derived_key)
            .finish()
    }
}

/// Stateless pure-Rust vault cryptography helper (Argon2id + XChaCha20-Poly1305).
pub struct VaultCrypto;

impl VaultCrypto {
    /// Validates a master password for vault creation or password change.
    pub fn validate_new_master_password(password: &SecretBytes) -> VivResult<()> {
        if password.len() < MIN_MASTER_PASSWORD_BYTES {
            return Err(VivError::new(
                ErrorCode::InvalidInput,
                format!("master password must be at least {MIN_MASTER_PASSWORD_BYTES} bytes"),
            )
            .with_field("master_password"));
        }
        Self::validate_master_password_upper_bound(password)
    }

    fn validate_master_password_upper_bound(password: &SecretBytes) -> VivResult<()> {
        if password.is_empty() {
            return Err(
                VivError::new(ErrorCode::InvalidInput, "master password cannot be empty")
                    .with_field("master_password"),
            );
        }
        if password.len() > MAX_MASTER_PASSWORD_BYTES {
            return Err(VivError::new(
                ErrorCode::PayloadTooLarge,
                format!("master password exceeds {MAX_MASTER_PASSWORD_BYTES} bytes"),
            )
            .with_field("master_password"));
        }
        Ok(())
    }

    /// Derives a 256-bit key from `master_password` and `salt` using Argon2id (v0x13).
    pub fn derive_key(
        master_password: &SecretBytes,
        salt: &[u8; SALT_LEN],
        params: &KdfParams,
    ) -> VivResult<SecretBytes> {
        Self::validate_master_password_upper_bound(master_password)?;
        let argon_params = params.to_argon2_params()?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);

        let mut derived = Zeroizing::new([0u8; KEY_LEN]);
        master_password.expose(|pw_bytes| {
            argon2
                .hash_password_into(pw_bytes, salt, &mut *derived)
                .map_err(|_| {
                    VivError::new(ErrorCode::InternalError, "Argon2id key derivation failed")
                        .with_field("kdf")
                })
        })?;

        Ok(SecretBytes::new(derived.to_vec()))
    }

    /// Encrypts `plaintext` into a versioned binary vault envelope with fresh salt and 192-bit nonce.
    pub fn encrypt_blob(
        master_password: &SecretBytes,
        plaintext: &[u8],
        params: &KdfParams,
        entropy: &mut dyn EntropySource,
    ) -> VivResult<Vec<u8>> {
        Self::validate_new_master_password(master_password)?;
        params.validate()?;
        if plaintext.len() > MAX_VAULT_PAYLOAD_BYTES {
            return Err(VivError::new(
                ErrorCode::PayloadTooLarge,
                format!("vault plaintext exceeds {MAX_VAULT_PAYLOAD_BYTES} bytes"),
            )
            .with_field("vault_payload"));
        }

        let mut salt = Zeroizing::new([0u8; SALT_LEN]);
        let mut nonce_bytes = [0u8; NONCE_LEN];
        entropy.fill_bytes(&mut *salt)?;
        entropy.fill_bytes(&mut nonce_bytes)?;

        let derived_key = Self::derive_key(master_password, &salt, params)?;
        let header = encode_header(params, &salt, &nonce_bytes);
        let aad = build_aad(&header);

        let mut buffer = Zeroizing::new(plaintext.to_vec());
        let nonce = XNonce::from(nonce_bytes);
        let tag = derived_key.expose(|key_bytes| {
            let key_arr: [u8; KEY_LEN] = key_bytes.try_into().map_err(|_| {
                VivError::new(ErrorCode::InternalError, "invalid derived key length")
            })?;
            let cipher = XChaCha20Poly1305::new(&Key::from(key_arr));
            cipher
                .encrypt_inout_detached(&nonce, &aad, (&mut buffer[..]).into())
                .map_err(|_| {
                    VivError::new(ErrorCode::InternalError, "vault AEAD encryption failed")
                })
        })?;

        let mut out = Vec::with_capacity(HEADER_LEN + buffer.len() + TAG_LEN);
        out.extend_from_slice(&header);
        out.extend_from_slice(&buffer);
        out.extend_from_slice(tag.as_slice());
        Ok(out)
    }

    /// Decrypts and authenticates a versioned binary vault envelope.
    ///
    /// Fail-closed: rejects truncated/oversized blobs, bad magic, unsupported format version
    /// or suite ID, out-of-bounds Argon2id parameters, wrong master passwords, flipped AAD
    /// header bytes, and tampered ciphertext or tags.
    pub fn decrypt_blob(
        master_password: &SecretBytes,
        blob: &[u8],
    ) -> VivResult<DecryptedEnvelope> {
        Self::validate_master_password_upper_bound(master_password)?;

        if blob.len() < HEADER_LEN + TAG_LEN {
            return Err(
                VivError::new(ErrorCode::InvalidInput, "vault envelope is truncated")
                    .with_field("vault_blob"),
            );
        }
        let max_blob_len = HEADER_LEN + MAX_VAULT_PAYLOAD_BYTES + TAG_LEN;
        if blob.len() > max_blob_len {
            return Err(VivError::new(
                ErrorCode::PayloadTooLarge,
                format!("vault envelope exceeds {max_blob_len} bytes"),
            )
            .with_field("vault_blob"));
        }

        let header = &blob[..HEADER_LEN];
        let (params, salt, nonce_bytes) = decode_and_validate_header(header)?;
        let derived_key = Self::derive_key(master_password, &salt, &params)?;
        let aad = build_aad(header);

        let ct_end = blob.len() - TAG_LEN;
        let mut buffer = Zeroizing::new(blob[HEADER_LEN..ct_end].to_vec());
        let tag_bytes: [u8; TAG_LEN] = blob[ct_end..].try_into().map_err(|_| {
            VivError::new(ErrorCode::InvalidInput, "vault envelope tag is malformed")
                .with_field("vault_blob")
        })?;
        let nonce = XNonce::from(nonce_bytes);
        let tag = Tag::from(tag_bytes);

        derived_key.expose(|key_bytes| {
            let key_arr: [u8; KEY_LEN] = key_bytes.try_into().map_err(|_| {
                VivError::new(ErrorCode::InternalError, "invalid derived key length")
            })?;
            let cipher = XChaCha20Poly1305::new(&Key::from(key_arr));
            cipher
                .decrypt_inout_detached(&nonce, &aad, (&mut buffer[..]).into(), &tag)
                .map_err(|_| {
                    VivError::new(
                        ErrorCode::PermissionDenied,
                        "vault decryption failed: invalid password or tampered envelope",
                    )
                    .with_field("vault_blob")
                })
        })?;

        Ok(DecryptedEnvelope {
            plaintext: SecretBytes::new(std::mem::take(&mut *buffer)),
            kdf_params: params,
            derived_key,
        })
    }
}

fn encode_header(
    params: &KdfParams,
    salt: &[u8; SALT_LEN],
    nonce: &[u8; NONCE_LEN],
) -> [u8; HEADER_LEN] {
    let mut h = [0u8; HEADER_LEN];
    h[0..8].copy_from_slice(&VAULT_MAGIC);
    h[8..10].copy_from_slice(&VAULT_FORMAT_VERSION.to_le_bytes());
    h[10..12].copy_from_slice(&VAULT_SUITE_ARGON2ID_XCHACHA20POLY1305.to_le_bytes());
    h[12..16].copy_from_slice(&params.m_cost_kib.to_le_bytes());
    h[16..20].copy_from_slice(&params.t_cost.to_le_bytes());
    h[20..24].copy_from_slice(&params.p_cost.to_le_bytes());
    h[24..40].copy_from_slice(salt);
    h[40..64].copy_from_slice(nonce);
    h
}

fn decode_and_validate_header(
    header: &[u8],
) -> VivResult<(KdfParams, [u8; SALT_LEN], [u8; NONCE_LEN])> {
    if header.len() != HEADER_LEN {
        return Err(
            VivError::new(ErrorCode::InvalidInput, "invalid vault header length")
                .with_field("vault_header"),
        );
    }
    if header[0..8] != VAULT_MAGIC {
        return Err(
            VivError::new(ErrorCode::InvalidInput, "unrecognized vault magic header")
                .with_field("vault_header.magic"),
        );
    }
    let version = u16::from_le_bytes([header[8], header[9]]);
    if version != VAULT_FORMAT_VERSION {
        return Err(VivError::new(
            ErrorCode::SerializationError,
            format!("unsupported vault format version: {version}"),
        )
        .with_field("vault_header.version"));
    }
    let suite_id = u16::from_le_bytes([header[10], header[11]]);
    if suite_id != VAULT_SUITE_ARGON2ID_XCHACHA20POLY1305 {
        return Err(VivError::new(
            ErrorCode::SerializationError,
            format!("unsupported vault algorithm suite: {suite_id}"),
        )
        .with_field("vault_header.suite_id"));
    }

    let params = KdfParams {
        m_cost_kib: u32::from_le_bytes([header[12], header[13], header[14], header[15]]),
        t_cost: u32::from_le_bytes([header[16], header[17], header[18], header[19]]),
        p_cost: u32::from_le_bytes([header[20], header[21], header[22], header[23]]),
    };
    params.validate()?;

    let salt: [u8; SALT_LEN] = header[24..40].try_into().map_err(|_| {
        VivError::new(ErrorCode::InvalidInput, "malformed vault salt")
            .with_field("vault_header.salt")
    })?;
    let nonce: [u8; NONCE_LEN] = header[40..64].try_into().map_err(|_| {
        VivError::new(ErrorCode::InvalidInput, "malformed vault nonce")
            .with_field("vault_header.nonce")
    })?;

    Ok((params, salt, nonce))
}

fn build_aad(header: &[u8]) -> [u8; AAD_DOMAIN.len() + HEADER_LEN] {
    let mut aad = [0u8; AAD_DOMAIN.len() + HEADER_LEN];
    aad[..AAD_DOMAIN.len()].copy_from_slice(AAD_DOMAIN);
    aad[AAD_DOMAIN.len()..].copy_from_slice(header);
    aad
}
