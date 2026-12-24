//! Encrypted in-memory credential store with fail-closed lock/unlock lifecycle and
//! exact-origin matching aligned with `src/viv/mojom/vault.mojom` v1.0.

use crate::crypto::{KdfParams, VaultCrypto};
use crate::entropy::EntropySource;
use crate::sealer::KeySealer;
use crate::types::{
    canonicalize_origin, CredentialInput, CredentialRecord, MaskedEntry, VaultLockState,
    MAX_ENTRIES,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::sync::Arc;
use viv_common_rs::{
    DiagnosticEvent, DiagnosticLevel, DiagnosticSink, ErrorCode, ProtocolVersion, SecretBytes,
    ServiceId, ServiceState, ServiceStatus, VerifiedOrigin, VivError, VivResult,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const STORE_SCHEMA_VERSION: u32 = 1;

#[derive(Serialize, Deserialize)]
struct PersistedEntry {
    entry_id: String,
    origin: String,
    title: String,
    username: Vec<u8>,
    password: Vec<u8>,
    note: Vec<u8>,
    login_url: Option<String>,
    created_at: u64,
    updated_at: u64,
}

impl Zeroize for PersistedEntry {
    fn zeroize(&mut self) {
        self.origin.zeroize();
        self.title.zeroize();
        self.username.zeroize();
        self.password.zeroize();
        self.note.zeroize();
        if let Some(url) = &mut self.login_url {
            url.zeroize();
        }
    }
}

impl Drop for PersistedEntry {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for PersistedEntry {}

#[derive(Serialize, Deserialize)]
struct PersistedVault {
    schema_version: u32,
    entries: Vec<PersistedEntry>,
}

impl Drop for PersistedVault {
    fn drop(&mut self) {
        for entry in &mut self.entries {
            entry.zeroize();
        }
        self.entries.clear();
    }
}

/// Fail-closed credential vault managing lock state, zeroization, exact-origin queries,
/// and encrypted export/import.
///
/// # Privacy & Logging Guarantee
/// Diagnostic events and `Debug` output NEVER contain master passwords, salts, keys,
/// credentials, titles, notes, or origins/URLs.
pub struct VaultStore {
    lock_state: VaultLockState,
    kdf_params: KdfParams,
    derived_key: Option<SecretBytes>,
    sealed_key: Option<Vec<u8>>,
    entries: Option<Vec<CredentialRecord>>,
    sealer: Box<dyn KeySealer>,
    diagnostics: Arc<dyn DiagnosticSink>,
}

impl VaultStore {
    /// Constructs a new vault in [`VaultLockState::Locked`].
    pub fn new_locked(
        sealer: Box<dyn KeySealer>,
        kdf_params: KdfParams,
        diagnostics: Arc<dyn DiagnosticSink>,
    ) -> VivResult<Self> {
        kdf_params.validate()?;
        Ok(Self {
            lock_state: VaultLockState::Locked,
            kdf_params,
            derived_key: None,
            sealed_key: None,
            entries: None,
            sealer,
            diagnostics,
        })
    }

    /// Creates a brand-new empty vault encrypted under `master_password` and leaves it unlocked.
    pub fn create(
        master_password: &SecretBytes,
        kdf_params: KdfParams,
        sealer: Box<dyn KeySealer>,
        diagnostics: Arc<dyn DiagnosticSink>,
        entropy: &mut dyn EntropySource,
    ) -> VivResult<Self> {
        VaultCrypto::validate_new_master_password(master_password)?;
        kdf_params.validate()?;

        let mut salt = Zeroizing::new([0u8; crate::crypto::SALT_LEN]);
        entropy.fill_bytes(&mut *salt)?;
        let derived_key = VaultCrypto::derive_key(master_password, &salt, &kdf_params)?;
        let sealed_key = sealer.seal(&derived_key)?;

        let store = Self {
            lock_state: VaultLockState::Unlocked,
            kdf_params,
            derived_key: Some(derived_key),
            sealed_key: Some(sealed_key),
            entries: Some(Vec::new()),
            sealer,
            diagnostics,
        };
        store.record(DiagnosticLevel::Info, "vault.create", "new vault created");
        Ok(store)
    }

    /// Returns the current [`VaultLockState`].
    pub fn lock_state(&self) -> VaultLockState {
        self.lock_state
    }

    /// Returns the honest [`ServiceStatus`] aligned with `viv.vault.mojom::GetStatus`.
    pub fn status(&self) -> ServiceStatus {
        let last_error = match self.lock_state {
            VaultLockState::Unlocked => None,
            VaultLockState::Locked => Some(VivError::new(
                ErrorCode::PermissionDenied,
                "vault is locked",
            )),
            VaultLockState::Unavailable => Some(VivError::new(
                ErrorCode::EngineNotIntegrated,
                "vault is unavailable",
            )),
        };
        ServiceStatus {
            service_id: ServiceId::Vault,
            service_version: env!("CARGO_PKG_VERSION").to_owned(),
            protocol: ProtocolVersion::CURRENT,
            state: self.lock_state.to_service_state(),
            last_error,
        }
    }

    /// Returns whether the configured [`KeySealer`] is backed by real OS/hardware protection.
    pub fn is_key_sealer_hardware_backed(&self) -> bool {
        self.sealer.is_hardware_backed()
    }

    /// Locks the vault immediately, zeroizing derived keys, sealed key copy, and decrypted entries.
    ///
    /// Aligned with `viv.vault.mojom::Lock`.
    pub fn lock(&mut self) -> ServiceState {
        self.clear_sensitive_state();
        self.lock_state = VaultLockState::Locked;
        self.record(
            DiagnosticLevel::Info,
            "vault.lock",
            "vault locked and zeroized",
        );
        self.lock_state.to_service_state()
    }

    /// Unlocks the vault by authenticating and decrypting `encrypted_blob` with `master_password`.
    ///
    /// Fail-closed: if decryption or schema validation fails, sensitive state remains cleared
    /// and the vault stays locked.
    pub fn unlock(
        &mut self,
        master_password: &SecretBytes,
        encrypted_blob: &[u8],
    ) -> VivResult<ServiceStatus> {
        let decrypted = match VaultCrypto::decrypt_blob(master_password, encrypted_blob) {
            Ok(d) => d,
            Err(err) => {
                self.record(
                    DiagnosticLevel::Warn,
                    "vault.unlock_failed",
                    "vault unlock rejected",
                );
                return Err(err);
            }
        };

        let entries = match deserialize_and_validate_vault(&decrypted.plaintext) {
            Ok(e) => e,
            Err(err) => {
                self.record(
                    DiagnosticLevel::Warn,
                    "vault.unlock_invalid_schema",
                    "decrypted vault payload failed validation",
                );
                return Err(err);
            }
        };

        let sealed_key = self.sealer.seal(&decrypted.derived_key)?;
        self.clear_sensitive_state();
        self.kdf_params = decrypted.kdf_params;
        self.derived_key = Some(decrypted.derived_key);
        self.sealed_key = Some(sealed_key);
        self.entries = Some(entries);
        self.lock_state = VaultLockState::Unlocked;
        self.record(DiagnosticLevel::Info, "vault.unlock", "vault unlocked");
        Ok(self.status())
    }

    /// Exports all vault entries as a freshly salted, freshly nonced AEAD-encrypted envelope.
    ///
    /// Fail-closed while locked.
    pub fn export_encrypted(
        &self,
        master_password: &SecretBytes,
        entropy: &mut dyn EntropySource,
    ) -> VivResult<Vec<u8>> {
        let entries = self.require_unlocked_entries()?;
        let serialized = serialize_vault(entries)?;
        let blob =
            VaultCrypto::encrypt_blob(master_password, &serialized, &self.kdf_params, entropy)?;
        self.record(
            DiagnosticLevel::Info,
            "vault.export",
            "exported encrypted vault snapshot",
        );
        Ok(blob)
    }

    /// Authenticates, validates, and atomically replaces in-memory vault contents from an
    /// encrypted export blob.
    ///
    /// Fail-closed: if decryption, version, AAD, KDF bounds, or schema validation fails,
    /// existing unlocked state (or locked state) is preserved untouched.
    pub fn import_encrypted(
        &mut self,
        master_password: &SecretBytes,
        encrypted_blob: &[u8],
    ) -> VivResult<()> {
        let decrypted = VaultCrypto::decrypt_blob(master_password, encrypted_blob)?;
        let new_entries = deserialize_and_validate_vault(&decrypted.plaintext)?;
        let new_sealed_key = self.sealer.seal(&decrypted.derived_key)?;

        self.clear_sensitive_state();
        self.kdf_params = decrypted.kdf_params;
        self.derived_key = Some(decrypted.derived_key);
        self.sealed_key = Some(new_sealed_key);
        self.entries = Some(new_entries);
        self.lock_state = VaultLockState::Unlocked;
        self.record(
            DiagnosticLevel::Info,
            "vault.import",
            "imported encrypted vault snapshot",
        );
        Ok(())
    }

    /// Returns the number of stored entries (fails closed while locked).
    pub fn entry_count(&self) -> VivResult<usize> {
        Ok(self.require_unlocked_entries()?.len())
    }

    /// Adds a new credential entry with a freshly generated opaque ID (fails closed while locked).
    pub fn add_entry(
        &mut self,
        input: CredentialInput,
        timestamp: u64,
        entropy: &mut dyn EntropySource,
    ) -> VivResult<String> {
        input.validate()?;
        if self.lock_state != VaultLockState::Unlocked {
            return Err(VivError::new(
                ErrorCode::PermissionDenied,
                "cannot add credential while vault is locked",
            )
            .with_field("vault_state"));
        }
        if self
            .entries
            .as_ref()
            .is_some_and(|e| e.len() >= MAX_ENTRIES)
        {
            return Err(VivError::new(
                ErrorCode::PayloadTooLarge,
                format!("vault entry capacity ({MAX_ENTRIES}) exceeded"),
            )
            .with_field("entries"));
        }

        let mut id_bytes = [0u8; 16];
        entropy.fill_bytes(&mut id_bytes)?;
        let entry_id = encode_hex_lower(&id_bytes);
        let origin = canonicalize_origin(&input.origin);

        let record = CredentialRecord {
            entry_id: entry_id.clone(),
            origin,
            title: input.title.clone(),
            username: input.username.clone(),
            password: input.password.clone(),
            note: input.note.clone(),
            login_url: input.login_url.clone(),
            created_at: timestamp,
            updated_at: timestamp,
        };

        let entries = self.require_unlocked_entries_mut()?;
        entries.push(record);
        self.record(DiagnosticLevel::Info, "vault.entry_add", "entry added");
        Ok(entry_id)
    }

    /// Lists masked entries matching `verified_origin` **exactly** (scheme, host, port).
    ///
    /// Aligned with `viv.vault.mojom::ListEntriesForOrigin`. Returns `None` for the error
    /// slot on success (because `viv_common_rs::ErrorCode` intentionally has no `Ok` variant,
    /// avoiding conflation with `ErrorCode::InternalError`).
    pub fn list_entries_for_origin(
        &self,
        verified_origin: &VerifiedOrigin,
    ) -> (Vec<MaskedEntry>, Option<ErrorCode>) {
        let Ok(entries) = self.require_unlocked_entries() else {
            return (Vec::new(), Some(ErrorCode::PermissionDenied));
        };
        let target = canonicalize_origin(verified_origin);
        let matches = entries
            .iter()
            .filter(|entry| entry.origin == target)
            .map(CredentialRecord::to_masked)
            .collect();
        (matches, None)
    }

    /// Returns masked entries matching `verified_origin` exactly, using [`VivResult`]
    /// for idiomatic Rust callers.
    pub fn query_masked_for_origin(
        &self,
        verified_origin: &VerifiedOrigin,
    ) -> VivResult<Vec<MaskedEntry>> {
        let entries = self.require_unlocked_entries()?;
        let target = canonicalize_origin(verified_origin);
        Ok(entries
            .iter()
            .filter(|entry| entry.origin == target)
            .map(CredentialRecord::to_masked)
            .collect())
    }

    /// Retrieves a decrypted credential ONLY when unlocked AND `verified_origin` matches exactly.
    pub fn get_entry(
        &self,
        entry_id: &str,
        verified_origin: &VerifiedOrigin,
    ) -> VivResult<CredentialRecord> {
        let entries = self.require_unlocked_entries()?;
        let target = canonicalize_origin(verified_origin);
        let entry = entries
            .iter()
            .find(|e| e.entry_id == entry_id)
            .ok_or_else(|| {
                VivError::new(ErrorCode::InvalidInput, "credential entry not found")
                    .with_field("entry_id")
            })?;
        if entry.origin != target {
            return Err(VivError::new(
                ErrorCode::UnauthorizedOrigin,
                "credential origin does not exactly match verified origin",
            )
            .with_field("verified_origin"));
        }
        Ok(entry.clone())
    }

    /// Updates an existing credential entry (fails closed while locked).
    pub fn update_entry(
        &mut self,
        entry_id: &str,
        input: CredentialInput,
        timestamp: u64,
    ) -> VivResult<()> {
        input.validate()?;
        let entries = self.require_unlocked_entries_mut()?;
        let entry = entries
            .iter_mut()
            .find(|e| e.entry_id == entry_id)
            .ok_or_else(|| {
                VivError::new(ErrorCode::InvalidInput, "credential entry not found")
                    .with_field("entry_id")
            })?;

        entry.origin = canonicalize_origin(&input.origin);
        entry.title = input.title.clone();
        entry.username = input.username.clone();
        entry.password = input.password.clone();
        entry.note = input.note.clone();
        entry.login_url = input.login_url.clone();
        entry.updated_at = timestamp;
        self.record(DiagnosticLevel::Info, "vault.entry_update", "entry updated");
        Ok(())
    }

    /// Deletes a credential entry by ID (fails closed while locked).
    ///
    /// Returns `true` if the entry existed and was zeroized/removed.
    pub fn delete_entry(&mut self, entry_id: &str) -> VivResult<bool> {
        let entries = self.require_unlocked_entries_mut()?;
        if let Some(pos) = entries.iter().position(|e| e.entry_id == entry_id) {
            let mut removed = entries.swap_remove(pos);
            removed.zeroize();
            self.record(DiagnosticLevel::Info, "vault.entry_delete", "entry deleted");
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn require_unlocked_entries(&self) -> VivResult<&Vec<CredentialRecord>> {
        if self.lock_state != VaultLockState::Unlocked {
            return Err(VivError::new(
                ErrorCode::PermissionDenied,
                "vault is locked; unlock before accessing credentials",
            )
            .with_field("vault_state"));
        }
        self.entries.as_ref().ok_or_else(|| {
            VivError::new(ErrorCode::PermissionDenied, "vault entries are unavailable")
                .with_field("vault_state")
        })
    }

    fn require_unlocked_entries_mut(&mut self) -> VivResult<&mut Vec<CredentialRecord>> {
        if self.lock_state != VaultLockState::Unlocked {
            return Err(VivError::new(
                ErrorCode::PermissionDenied,
                "vault is locked; unlock before modifying credentials",
            )
            .with_field("vault_state"));
        }
        self.entries.as_mut().ok_or_else(|| {
            VivError::new(ErrorCode::PermissionDenied, "vault entries are unavailable")
                .with_field("vault_state")
        })
    }

    fn clear_sensitive_state(&mut self) {
        self.derived_key = None;
        if let Some(sealed) = &mut self.sealed_key {
            sealed.zeroize();
        }
        self.sealed_key = None;
        if let Some(entries) = &mut self.entries {
            for entry in entries.iter_mut() {
                entry.zeroize();
            }
            entries.clear();
        }
        self.entries = None;
    }

    fn record(&self, level: DiagnosticLevel, event_code: &'static str, message: &'static str) {
        self.diagnostics.record(DiagnosticEvent::new(
            ServiceId::Vault,
            level,
            event_code,
            message,
        ));
    }
}

impl Drop for VaultStore {
    fn drop(&mut self) {
        self.clear_sensitive_state();
        self.lock_state = VaultLockState::Locked;
    }
}

impl fmt::Debug for VaultStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.entries.as_ref().map(Vec::len);
        f.debug_struct("VaultStore")
            .field("lock_state", &self.lock_state)
            .field("kdf_params", &self.kdf_params)
            .field("sealer_backend", &self.sealer.backend_name())
            .field("hardware_backed", &self.sealer.is_hardware_backed())
            .field("entry_count", &count)
            .field("derived_key", &self.derived_key)
            .finish()
    }
}

fn serialize_vault(entries: &[CredentialRecord]) -> VivResult<Zeroizing<Vec<u8>>> {
    if entries.len() > MAX_ENTRIES {
        return Err(VivError::new(
            ErrorCode::PayloadTooLarge,
            format!("vault entry count exceeds {MAX_ENTRIES}"),
        )
        .with_field("entries"));
    }
    let persisted = PersistedVault {
        schema_version: STORE_SCHEMA_VERSION,
        entries: entries
            .iter()
            .map(|e| PersistedEntry {
                entry_id: e.entry_id.clone(),
                origin: e.origin.clone(),
                title: e.title.clone(),
                username: e.username.expose(|b| b.to_vec()),
                password: e.password.expose(|b| b.to_vec()),
                note: e.note.expose(|b| b.to_vec()),
                login_url: e.login_url.clone(),
                created_at: e.created_at,
                updated_at: e.updated_at,
            })
            .collect(),
    };
    let bytes = serde_json::to_vec(&persisted).map_err(|_| {
        VivError::new(
            ErrorCode::SerializationError,
            "failed to serialize vault payload",
        )
    })?;
    Ok(Zeroizing::new(bytes))
}

fn deserialize_and_validate_vault(plaintext: &SecretBytes) -> VivResult<Vec<CredentialRecord>> {
    let persisted: PersistedVault = plaintext.expose(|bytes| {
        serde_json::from_slice(bytes).map_err(|_| {
            VivError::new(
                ErrorCode::SerializationError,
                "failed to deserialize vault payload",
            )
        })
    })?;

    if persisted.schema_version != STORE_SCHEMA_VERSION {
        return Err(VivError::new(
            ErrorCode::SerializationError,
            format!(
                "unsupported vault schema version: {}",
                persisted.schema_version
            ),
        )
        .with_field("schema_version"));
    }
    if persisted.entries.len() > MAX_ENTRIES {
        return Err(VivError::new(
            ErrorCode::PayloadTooLarge,
            format!("vault entry count exceeds {MAX_ENTRIES}"),
        )
        .with_field("entries"));
    }

    let mut seen_ids = HashSet::with_capacity(persisted.entries.len());
    let mut records = Vec::with_capacity(persisted.entries.len());
    for entry in &persisted.entries {
        if !seen_ids.insert(entry.entry_id.as_str()) {
            return Err(VivError::new(
                ErrorCode::InvalidInput,
                "duplicate entry_id detected in vault payload",
            )
            .with_field("entry_id"));
        }
        let record = CredentialRecord {
            entry_id: entry.entry_id.clone(),
            origin: entry.origin.clone(),
            title: entry.title.clone(),
            username: SecretBytes::new(entry.username.clone()),
            password: SecretBytes::new(entry.password.clone()),
            note: SecretBytes::new(entry.note.clone()),
            login_url: entry.login_url.clone(),
            created_at: entry.created_at,
            updated_at: entry.updated_at,
        };
        record.validate()?;
        records.push(record);
    }
    Ok(records)
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}
