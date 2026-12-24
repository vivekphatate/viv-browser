//! Credential DTOs, strict input bounds, and exact-origin helpers aligned with
//! `src/viv/mojom/vault.mojom` v1.0.
//!
//! # Broker Trust Invariant
//! All origin-scoped operations accept [`viv_common_rs::VerifiedOrigin`], which **MUST**
//! be derived by the Browser Broker from `RenderFrameHost` — never trusted directly from
//! renderer payloads.

use serde::{Deserialize, Serialize};
use std::fmt;
use viv_common_rs::{ErrorCode, SecretBytes, ServiceState, VerifiedOrigin, VivError, VivResult};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Maximum number of credential entries stored in a single vault.
pub const MAX_ENTRIES: usize = 4096;

/// Maximum byte length allowed for an opaque entry identifier.
pub const MAX_ENTRY_ID_LEN: usize = 64;

/// Maximum byte length allowed for a credential username.
pub const MAX_USERNAME_LEN: usize = 256;

/// Maximum byte length allowed for a credential password.
pub const MAX_PASSWORD_LEN: usize = 1024;

/// Maximum byte length allowed for a credential note.
pub const MAX_NOTE_LEN: usize = 4096;

/// Maximum byte length allowed for a credential title/label.
pub const MAX_TITLE_LEN: usize = 256;

/// Maximum byte length allowed for an optional login URL.
pub const MAX_LOGIN_URL_LEN: usize = 2048;

/// Vault lock/availability state mapped cleanly to `viv.common.mojom::ServiceState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VaultLockState {
    /// Vault is locked; keys and decrypted entries are cleared and zeroized.
    Locked,
    /// Vault is unlocked and ready for Broker-authorized operations.
    Unlocked,
    /// Vault service is unavailable (e.g., failed initialization or unrecoverable error).
    Unavailable,
}

impl VaultLockState {
    /// Maps this lock state to the IPC-synchronized [`ServiceState`].
    pub const fn to_service_state(self) -> ServiceState {
        match self {
            Self::Locked => ServiceState::Unavailable,
            Self::Unlocked => ServiceState::Ready,
            Self::Unavailable => ServiceState::Unavailable,
        }
    }
}

/// Masked credential summary aligned with `viv.vault.mojom::MaskedEntry`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaskedEntry {
    /// Opaque entry identifier.
    pub entry_id: String,
    /// Display string for the matching canonical origin.
    pub origin_display: String,
    /// Redacted/masked username preview (never exposes full username).
    pub username_masked: String,
}

/// Caller-supplied credential payload for add/update operations.
///
/// Automatically zeroized on drop and redacted in `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct CredentialInput {
    /// Broker-verified canonical origin (`https://`, `http://`, or `viv://`).
    #[zeroize(skip)]
    pub origin: VerifiedOrigin,
    /// Human-readable entry label (optional; may be empty).
    pub title: String,
    /// Secret username or email bytes.
    pub username: SecretBytes,
    /// Secret password bytes.
    pub password: SecretBytes,
    /// Optional secret notes bytes.
    pub note: SecretBytes,
    /// Optional full login URL (display/autofill hint only; never used for origin matching).
    pub login_url: Option<String>,
}

impl CredentialInput {
    /// Validates all field byte caps and rejects disallowed ASCII control characters.
    pub fn validate(&self) -> VivResult<()> {
        if self.title.len() > MAX_TITLE_LEN {
            return Err(VivError::new(
                ErrorCode::PayloadTooLarge,
                format!("title exceeds {MAX_TITLE_LEN} bytes"),
            )
            .with_field("title"));
        }
        if self.title.bytes().any(|b| b.is_ascii_control()) {
            return Err(VivError::new(
                ErrorCode::InvalidInput,
                "title contains disallowed ASCII control characters",
            )
            .with_field("title"));
        }
        if self.username.len() > MAX_USERNAME_LEN {
            return Err(VivError::new(
                ErrorCode::PayloadTooLarge,
                format!("username exceeds {MAX_USERNAME_LEN} bytes"),
            )
            .with_field("username"));
        }
        if self.password.is_empty() {
            return Err(VivError::new(
                ErrorCode::InvalidInput,
                "credential password cannot be empty",
            )
            .with_field("password"));
        }
        if self.password.len() > MAX_PASSWORD_LEN {
            return Err(VivError::new(
                ErrorCode::PayloadTooLarge,
                format!("password exceeds {MAX_PASSWORD_LEN} bytes"),
            )
            .with_field("password"));
        }
        if self.note.len() > MAX_NOTE_LEN {
            return Err(VivError::new(
                ErrorCode::PayloadTooLarge,
                format!("note exceeds {MAX_NOTE_LEN} bytes"),
            )
            .with_field("note"));
        }
        if let Some(url) = &self.login_url {
            if url.is_empty() || url.len() > MAX_LOGIN_URL_LEN {
                return Err(VivError::new(
                    ErrorCode::PayloadTooLarge,
                    format!("login_url length must be between 1 and {MAX_LOGIN_URL_LEN} bytes"),
                )
                .with_field("login_url"));
            }
            if url.bytes().any(|b| b.is_ascii_control()) {
                return Err(VivError::new(
                    ErrorCode::InvalidInput,
                    "login_url contains disallowed ASCII control characters",
                )
                .with_field("login_url"));
            }
        }
        Ok(())
    }
}

impl fmt::Debug for CredentialInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialInput")
            .field("origin", &"[REDACTED]")
            .field("title", &"[REDACTED]")
            .field("username", &self.username)
            .field("password", &self.password)
            .field("note", &self.note)
            .field("login_url", &self.login_url.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Decrypted in-memory credential entry.
///
/// Automatically zeroized on drop and strictly redacted in `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct CredentialRecord {
    /// Opaque stable entry identifier.
    #[zeroize(skip)]
    pub entry_id: String,
    /// Canonical exact origin string derived from [`VerifiedOrigin`].
    pub origin: String,
    /// Entry label.
    pub title: String,
    /// Secret username bytes.
    pub username: SecretBytes,
    /// Secret password bytes.
    pub password: SecretBytes,
    /// Secret notes bytes.
    pub note: SecretBytes,
    /// Optional login URL.
    pub login_url: Option<String>,
    /// Creation Unix timestamp in seconds.
    #[zeroize(skip)]
    pub created_at: u64,
    /// Last-modified Unix timestamp in seconds.
    #[zeroize(skip)]
    pub updated_at: u64,
}

impl CredentialRecord {
    /// Produces an IPC-safe masked summary aligned with `viv.vault.mojom::MaskedEntry`.
    pub fn to_masked(&self) -> MaskedEntry {
        let username_masked = self.username.expose(mask_username);
        MaskedEntry {
            entry_id: self.entry_id.clone(),
            origin_display: self.origin.clone(),
            username_masked,
        }
    }

    /// Validates deserialized record invariants (used during encrypted import/unlock).
    pub(crate) fn validate(&self) -> VivResult<()> {
        if self.entry_id.is_empty() || self.entry_id.len() > MAX_ENTRY_ID_LEN {
            return Err(VivError::new(
                ErrorCode::InvalidInput,
                format!("entry_id length must be between 1 and {MAX_ENTRY_ID_LEN} bytes"),
            )
            .with_field("entry_id"));
        }
        if !self
            .entry_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(VivError::new(
                ErrorCode::InvalidInput,
                "entry_id contains disallowed characters",
            )
            .with_field("entry_id"));
        }
        // Re-validate stored origin strictly through VerifiedOrigin parser.
        let parsed = VerifiedOrigin::parse(&self.origin).map_err(|_| {
            VivError::new(
                ErrorCode::InvalidInput,
                "stored credential origin is malformed",
            )
            .with_field("origin")
        })?;
        if canonicalize_origin(&parsed) != self.origin {
            return Err(VivError::new(
                ErrorCode::InvalidInput,
                "stored credential origin is not canonical",
            )
            .with_field("origin"));
        }
        if self.title.len() > MAX_TITLE_LEN || self.title.bytes().any(|b| b.is_ascii_control()) {
            return Err(
                VivError::new(ErrorCode::InvalidInput, "stored title is invalid")
                    .with_field("title"),
            );
        }
        if self.username.len() > MAX_USERNAME_LEN {
            return Err(
                VivError::new(ErrorCode::PayloadTooLarge, "stored username exceeds limit")
                    .with_field("username"),
            );
        }
        if self.password.is_empty() || self.password.len() > MAX_PASSWORD_LEN {
            return Err(VivError::new(
                ErrorCode::InvalidInput,
                "stored password length is invalid",
            )
            .with_field("password"));
        }
        if self.note.len() > MAX_NOTE_LEN {
            return Err(
                VivError::new(ErrorCode::PayloadTooLarge, "stored note exceeds limit")
                    .with_field("note"),
            );
        }
        if let Some(url) = &self.login_url {
            if url.is_empty()
                || url.len() > MAX_LOGIN_URL_LEN
                || url.bytes().any(|b| b.is_ascii_control())
            {
                return Err(
                    VivError::new(ErrorCode::InvalidInput, "stored login_url is invalid")
                        .with_field("login_url"),
                );
            }
        }
        Ok(())
    }
}

impl fmt::Debug for CredentialRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialRecord")
            .field("entry_id", &self.entry_id)
            .field("origin", &"[REDACTED]")
            .field("title", &"[REDACTED]")
            .field("username", &self.username)
            .field("password", &self.password)
            .field("note", &self.note)
            .field("login_url", &self.login_url.as_ref().map(|_| "[REDACTED]"))
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// Canonicalizes a Broker-verified origin for exact RFC 6454-style matching.
///
/// - Lowercases scheme and ASCII host.
/// - Strips default ports (`:443` for `https`, `:80` for `http`).
/// - Preserves scheme distinction (`http` never matches `https`), exact subdomain, and
///   non-default ports.
pub fn canonicalize_origin(origin: &VerifiedOrigin) -> String {
    let raw = origin.as_str();
    let Some((scheme, rest)) = raw.split_once("://") else {
        return raw.to_ascii_lowercase();
    };
    let scheme_lower = scheme.to_ascii_lowercase();
    let rest_lower = rest.to_ascii_lowercase();
    let normalized_authority = match (scheme_lower.as_str(), rest_lower.strip_suffix(":443")) {
        ("https", Some(host)) if !host.is_empty() => host,
        _ => match (scheme_lower.as_str(), rest_lower.strip_suffix(":80")) {
            ("http", Some(host)) if !host.is_empty() => host,
            _ => rest_lower.as_str(),
        },
    };
    format!("{scheme_lower}://{normalized_authority}")
}

/// Masks a username/email for safe display in [`MaskedEntry`] without exposing the full value.
pub fn mask_username(raw: &[u8]) -> String {
    let Ok(s) = std::str::from_utf8(raw) else {
        return "***".to_owned();
    };
    if s.is_empty() {
        return String::new();
    }
    if let Some((local, domain)) = s.split_once('@') {
        let first = local
            .chars()
            .next()
            .map(|c| c.to_string())
            .unwrap_or_default();
        return format!("{first}***@{domain}");
    }
    let mut chars = s.chars();
    match (chars.next(), chars.next()) {
        (Some(first), Some(_)) => format!("{first}***"),
        _ => "***".to_owned(),
    }
}
