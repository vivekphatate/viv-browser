//! Typed request/decision DTOs aligned with `src/viv/mojom/shield.mojom` v1.0.

use serde::{Deserialize, Serialize};
use viv_common_rs::{ContainerId, ErrorCode, TabId, VivError, VivResult};

/// Maximum URL length accepted across the `viv_shield` boundary.
pub const MAX_URL_LEN: usize = 8192;

/// Resource classification aligned with `viv.shield.mojom::ResourceType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u32)]
pub enum ResourceType {
    /// Fallback / unclassified request.
    Other = 0,
    /// Top-level document navigation.
    Document = 1,
    /// JavaScript module or classic script.
    Script = 2,
    /// Image asset.
    Image = 3,
    /// CSS stylesheet.
    Stylesheet = 4,
    /// Fetch / XHR request.
    XmlHttpRequest = 5,
    /// Web font resource.
    Font = 6,
    /// Audio / video media request.
    Media = 7,
    /// Nested iframe / subframe navigation.
    SubFrame = 8,
    /// WebSocket upgrade request.
    WebSocket = 9,
}

/// Filtering decision aligned with `viv.shield.mojom::FilterAction`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u32)]
pub enum FilterAction {
    /// Engine could not reach a definitive decision.
    Indeterminate = 0,
    /// Request explicitly allowed by real filter rules.
    Allow = 1,
    /// Request explicitly blocked by real filter rules.
    Block = 2,
    /// Request redirected by real filter rules.
    Redirect = 3,
    /// Honest Phase 1 status: no real filtering engine is integrated yet.
    EngineNotIntegrated = 4,
}

/// Bounded request metadata evaluated by a [`crate::FilterEngine`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestMeta {
    /// Target request URL (validated bounded UTF-8, no control chars).
    pub url: String,
    /// First-party document URL computed by the Browser/Network Service.
    pub first_party_url: String,
    /// Request resource classification.
    pub resource_type: ResourceType,
    /// Originating tab ID.
    pub tab_id: TabId,
    /// Container ID (`VIV Ghost`).
    pub container_id: ContainerId,
    /// Indicates whether the request originates from a `VIV Conduit` Tor partition.
    pub is_tor_context: bool,
}

impl RequestMeta {
    /// Validates URL lengths and rejects empty strings or ASCII control characters.
    pub fn validate(&self) -> VivResult<()> {
        validate_url_field(&self.url, "url")?;
        validate_url_field(&self.first_party_url, "first_party_url")?;
        Ok(())
    }
}

fn validate_url_field(value: &str, field: &str) -> VivResult<()> {
    if value.is_empty() {
        return Err(
            VivError::new(ErrorCode::InvalidInput, "URL cannot be empty").with_field(field),
        );
    }
    if value.len() > MAX_URL_LEN {
        return Err(VivError::new(
            ErrorCode::PayloadTooLarge,
            format!("URL length exceeds {MAX_URL_LEN} bytes"),
        )
        .with_field(field));
    }
    if value.bytes().any(|b| b.is_ascii_control()) {
        return Err(VivError::new(
            ErrorCode::InvalidInput,
            "URL contains disallowed ASCII control characters",
        )
        .with_field(field));
    }
    if !value.contains("://") {
        return Err(VivError::new(
            ErrorCode::InvalidInput,
            "URL must include an explicit scheme separator",
        )
        .with_field(field));
    }
    Ok(())
}

/// Result returned from filtering evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterDecision {
    /// Action taken or honest status indicator.
    pub action: FilterAction,
    /// Matched rule identifier when backed by a real filter engine.
    pub rule_id: Option<String>,
    /// Redirect target when `action == FilterAction::Redirect`.
    pub redirect_target: Option<String>,
    /// Safe human-readable explanation.
    pub reason: String,
}

/// Metadata describing a future signed filter list bundle (Phase 2 verification gate).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterListMetadata {
    /// Logical list identifier (e.g., `easylist`).
    pub list_id: String,
    /// Monotonic version string or serial number.
    pub version: String,
    /// Expected SHA-256 hex digest (64 hex chars).
    pub sha256_hex: String,
    /// Whether Ed25519 signature verification has passed in a real verifier.
    pub signature_verified: bool,
}

impl FilterListMetadata {
    /// Rejects unverified or malformed filter list bundles.
    pub fn validate_for_load(&self) -> VivResult<()> {
        if self.list_id.trim().is_empty() || self.version.trim().is_empty() {
            return Err(VivError::new(
                ErrorCode::InvalidInput,
                "filter list_id and version must be non-empty",
            )
            .with_field("filter_list"));
        }
        if self.sha256_hex.len() != 64 || !self.sha256_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(VivError::new(
                ErrorCode::InvalidInput,
                "sha256_hex must be exactly 64 hexadecimal characters",
            )
            .with_field("sha256_hex"));
        }
        if !self.signature_verified {
            return Err(VivError::new(
                ErrorCode::PermissionDenied,
                "refusing to load unverified filter list bundle",
            )
            .with_field("signature_verified"));
        }
        Ok(())
    }
}
