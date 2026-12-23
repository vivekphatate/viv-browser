//! Strict Ed25519 signature verification for canonical framed filter-list bundles.
//!
//! All verification failures are fail-closed and return structured
//! [`viv_common_rs::ErrorCode`] values without leaking cryptographic internals.

use crate::types::FilterListMetadata;
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use viv_common_rs::{ErrorCode, VivError, VivResult};

/// Default maximum raw filter-list payload size accepted (8 MiB).
pub const DEFAULT_MAX_FILTER_LIST_BYTES: usize = 8 * 1024 * 1024;

/// Maximum byte length allowed for a filter list identifier (`list_id`).
pub const MAX_LIST_ID_LEN: usize = 128;

/// Maximum byte length allowed for a filter list version string.
pub const MAX_VERSION_LEN: usize = 64;

/// Raw byte length of an Ed25519 public key.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;

/// Raw byte length of an Ed25519 signature.
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// Domain-separation prefix for canonical signed filter-list framing.
const CANONICAL_FRAME_DOMAIN: &[u8] = b"VIV-SHIELD-FILTER-LIST-V1\0";

/// Signed metadata header covering a single filter-list payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedFilterListHeader {
    /// Logical identifier (e.g., `easylist`, `viv-trackers`).
    ///
    /// Must be 1..=[`MAX_LIST_ID_LEN`] ASCII bytes from `[a-zA-Z0-9._-]`.
    pub list_id: String,
    /// Monotonic version label or serial string.
    ///
    /// Must be 1..=[`MAX_VERSION_LEN`] non-whitespace, non-control UTF-8 bytes.
    pub version: String,
    /// Creation/publication Unix timestamp in seconds (must be non-zero).
    pub timestamp: u64,
}

impl SignedFilterListHeader {
    /// Validates header field bounds and rejects missing or malformed metadata.
    pub fn validate(&self) -> VivResult<()> {
        if self.list_id.is_empty() || self.list_id.len() > MAX_LIST_ID_LEN {
            return Err(VivError::new(
                ErrorCode::InvalidInput,
                format!("list_id length must be between 1 and {MAX_LIST_ID_LEN} bytes"),
            )
            .with_field("list_id"));
        }
        if !self
            .list_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(VivError::new(
                ErrorCode::InvalidInput,
                "list_id must contain only ASCII alphanumeric, '-', '_', or '.' characters",
            )
            .with_field("list_id"));
        }
        if self.version.is_empty() || self.version.len() > MAX_VERSION_LEN {
            return Err(VivError::new(
                ErrorCode::InvalidInput,
                format!("version length must be between 1 and {MAX_VERSION_LEN} bytes"),
            )
            .with_field("version"));
        }
        if self
            .version
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(VivError::new(
                ErrorCode::InvalidInput,
                "version must not contain whitespace or ASCII control characters",
            )
            .with_field("version"));
        }
        if self.timestamp == 0 {
            return Err(VivError::new(
                ErrorCode::InvalidInput,
                "timestamp must be a non-zero Unix epoch second",
            )
            .with_field("timestamp"));
        }
        Ok(())
    }
}

/// Unverified signed filter-list bundle submitted for Ed25519 verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedFilterListBundle {
    /// Metadata header covered by the signature.
    pub header: SignedFilterListHeader,
    /// Raw UTF-8 filter-list bytes covered by the signature.
    pub payload: Vec<u8>,
    /// Detached 64-byte Ed25519 signature over [`canonical_signing_bytes`].
    pub signature: [u8; ED25519_SIGNATURE_LEN],
}

/// Proof-carrying filter list that passed strict Ed25519 and bounds verification.
///
/// Fields are private so callers cannot construct this type without going through
/// [`SignedFilterListVerifier::verify`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedFilterList {
    header: SignedFilterListHeader,
    list_text: String,
    sha256_hex: String,
    byte_len: usize,
}

impl VerifiedFilterList {
    /// Returns the verified metadata header.
    pub fn header(&self) -> &SignedFilterListHeader {
        &self.header
    }

    /// Returns the verified UTF-8 filter-list text.
    pub fn list_text(&self) -> &str {
        &self.list_text
    }

    /// Returns the lowercase SHA-256 hex digest of the verified raw payload bytes.
    pub fn sha256_hex(&self) -> &str {
        &self.sha256_hex
    }

    /// Returns the verified raw payload byte length.
    pub fn byte_len(&self) -> usize {
        self.byte_len
    }

    /// Converts verified metadata into the shared [`FilterListMetadata`] DTO.
    pub fn to_metadata(&self) -> FilterListMetadata {
        FilterListMetadata {
            list_id: self.header.list_id.clone(),
            version: self.header.version.clone(),
            sha256_hex: self.sha256_hex.clone(),
            signature_verified: true,
        }
    }
}

/// Constructs the unambiguous, domain-separated canonical byte framing covered by Ed25519.
///
/// Format:
/// - `b"VIV-SHIELD-FILTER-LIST-V1\0"` (26 bytes)
/// - `u32` LE byte length of `header.list_id` followed by `header.list_id` UTF-8 bytes
/// - `u32` LE byte length of `header.version` followed by `header.version` UTF-8 bytes
/// - `u64` LE `header.timestamp`
/// - `u64` LE byte length of `payload` followed by raw `payload` bytes
pub fn canonical_signing_bytes(
    header: &SignedFilterListHeader,
    payload: &[u8],
) -> VivResult<Vec<u8>> {
    header.validate()?;

    let list_id_bytes = header.list_id.as_bytes();
    let version_bytes = header.version.as_bytes();

    let list_id_len = u32::try_from(list_id_bytes.len())
        .map_err(|_| VivError::new(ErrorCode::PayloadTooLarge, "list_id length overflow"))?;
    let version_len = u32::try_from(version_bytes.len())
        .map_err(|_| VivError::new(ErrorCode::PayloadTooLarge, "version length overflow"))?;
    let payload_len = u64::try_from(payload.len())
        .map_err(|_| VivError::new(ErrorCode::PayloadTooLarge, "payload length overflow"))?;

    let total_len = CANONICAL_FRAME_DOMAIN
        .len()
        .checked_add(4)
        .and_then(|n| n.checked_add(list_id_bytes.len()))
        .and_then(|n| n.checked_add(4))
        .and_then(|n| n.checked_add(version_bytes.len()))
        .and_then(|n| n.checked_add(8))
        .and_then(|n| n.checked_add(8))
        .and_then(|n| n.checked_add(payload.len()))
        .ok_or_else(|| VivError::new(ErrorCode::PayloadTooLarge, "framed size overflow"))?;

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(CANONICAL_FRAME_DOMAIN);
    out.extend_from_slice(&list_id_len.to_le_bytes());
    out.extend_from_slice(list_id_bytes);
    out.extend_from_slice(&version_len.to_le_bytes());
    out.extend_from_slice(version_bytes);
    out.extend_from_slice(&header.timestamp.to_le_bytes());
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Verifies detached Ed25519 signatures on filter-list bundles against a pinned public key.
///
/// Uses [`VerifyingKey::verify_strict`] to reject malleable/non-canonical signatures and
/// small-order public keys or `R` points.
#[derive(Debug, Clone)]
pub struct SignedFilterListVerifier {
    verifying_key: VerifyingKey,
    max_list_bytes: usize,
}

impl SignedFilterListVerifier {
    /// Creates a verifier pinned to the supplied 32-byte compressed Ed25519 public key.
    ///
    /// Rejects invalid curve encodings and small-order (weak) public keys fail-closed.
    pub fn new(public_key_bytes: [u8; ED25519_PUBLIC_KEY_LEN]) -> VivResult<Self> {
        let verifying_key = VerifyingKey::from_bytes(&public_key_bytes).map_err(|_| {
            VivError::new(
                ErrorCode::InvalidInput,
                "invalid Ed25519 public key encoding",
            )
            .with_field("public_key")
        })?;

        if verifying_key.is_weak() {
            return Err(VivError::new(
                ErrorCode::InvalidInput,
                "rejecting weak small-order Ed25519 public key",
            )
            .with_field("public_key"));
        }

        Ok(Self {
            verifying_key,
            max_list_bytes: DEFAULT_MAX_FILTER_LIST_BYTES,
        })
    }

    /// Overrides the maximum accepted raw filter-list payload size in bytes.
    pub fn with_max_list_bytes(mut self, max_bytes: usize) -> VivResult<Self> {
        if max_bytes == 0 {
            return Err(VivError::new(
                ErrorCode::InvalidInput,
                "max_list_bytes must be greater than zero",
            )
            .with_field("max_list_bytes"));
        }
        self.max_list_bytes = max_bytes;
        Ok(self)
    }

    /// Returns the configured maximum raw filter-list payload size in bytes.
    pub fn max_list_bytes(&self) -> usize {
        self.max_list_bytes
    }

    /// Returns the pinned 32-byte compressed Ed25519 public key.
    pub fn public_key_bytes(&self) -> [u8; ED25519_PUBLIC_KEY_LEN] {
        self.verifying_key.to_bytes()
    }

    /// Strictly verifies a detached Ed25519 signature over the canonical framing of
    /// `header` and `payload`.
    pub fn verify(
        &self,
        header: &SignedFilterListHeader,
        payload: &[u8],
        signature: &[u8; ED25519_SIGNATURE_LEN],
    ) -> VivResult<VerifiedFilterList> {
        // Check size bounds before any allocation or cryptographic work.
        if payload.is_empty() {
            return Err(VivError::new(
                ErrorCode::InvalidInput,
                "filter list payload cannot be empty",
            )
            .with_field("payload"));
        }
        if payload.len() > self.max_list_bytes {
            return Err(VivError::new(
                ErrorCode::PayloadTooLarge,
                format!(
                    "filter list payload ({} bytes) exceeds limit of {} bytes",
                    payload.len(),
                    self.max_list_bytes
                ),
            )
            .with_field("payload"));
        }

        header.validate()?;

        let list_text = std::str::from_utf8(payload).map_err(|_| {
            VivError::new(
                ErrorCode::InvalidInput,
                "filter list payload must be valid UTF-8",
            )
            .with_field("payload")
        })?;

        let framed = canonical_signing_bytes(header, payload)?;
        let sig = Signature::from_bytes(signature);

        self.verifying_key
            .verify_strict(&framed, &sig)
            .map_err(|_| {
                VivError::new(
                    ErrorCode::PermissionDenied,
                    "Ed25519 strict signature verification failed for filter list",
                )
                .with_field("signature")
            })?;

        let digest = Sha256::digest(payload);
        let sha256_hex = encode_hex_lower(&digest);

        Ok(VerifiedFilterList {
            header: header.clone(),
            list_text: list_text.to_owned(),
            sha256_hex,
            byte_len: payload.len(),
        })
    }

    /// Strictly verifies a [`SignedFilterListBundle`].
    pub fn verify_bundle(&self, bundle: &SignedFilterListBundle) -> VivResult<VerifiedFilterList> {
        self.verify(&bundle.header, &bundle.payload, &bundle.signature)
    }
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
