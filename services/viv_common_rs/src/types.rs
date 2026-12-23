//! Strongly typed identifiers and validated domain primitives.

use crate::error::{ErrorCode, VivError, VivResult};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Protocol version pair matching `viv.common.mojom`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolVersion {
    /// Breaking-change version number.
    pub major: u32,
    /// Backwards-compatible additive version number.
    pub minor: u32,
}

impl ProtocolVersion {
    /// Current Phase 1 contract version (`1.0`).
    pub const CURRENT: Self = Self { major: 1, minor: 0 };

    /// Returns `true` when `other` shares the same major version and is compatible.
    pub fn is_compatible_with(self, other: Self) -> bool {
        self.major == other.major && self.minor >= other.minor
    }
}

impl fmt::Display for ProtocolVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// Logical identifier for an isolated VIV service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ServiceId {
    /// Shared infrastructure libraries (not a standalone process).
    Common,
    /// Native content & tracker filtering service (`adblock-rust` planned Phase 2).
    Shield,
    /// Hardware-backed encrypted credential service (planned Phase 3).
    Vault,
    /// Zero-network untrusted HTML/DOM sanitizer (planned Phase 4).
    Sanitizer,
    /// Zero-network offline ONNX Runtime local AI service (planned Phase 4).
    Ai,
    /// Isolated Arti Tor client (planned Phase 4, API gate required).
    Conduit,
}

impl ServiceId {
    /// Canonical lowercase service identifier used in status & diagnostics.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Common => "viv_common_rs",
            Self::Shield => "viv_shield",
            Self::Vault => "viv_vault",
            Self::Sanitizer => "viv_sanitizer",
            Self::Ai => "viv_ai",
            Self::Conduit => "viv_conduit",
        }
    }
}

impl fmt::Display for ServiceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Supported Windows platform tiers per ADR-0007.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WindowsTargetTier {
    /// Primary hardened target: Windows 11 x64 (`23H2/24H2+`).
    Win11Primary,
    /// Separately tested compatibility target: Windows 10 22H2 x64.
    Win10Compat22H2,
}

/// Tab identifier scoped to a Browser Broker process instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TabId(pub u32);

/// Validated container identifier for `VIV Ghost` StoragePartition isolation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ContainerId(String);

impl ContainerId {
    /// Maximum allowed length for a container identifier.
    pub const MAX_LEN: usize = 64;

    /// Validates and constructs a `ContainerId` (ASCII alphanumeric, `-`, `_`).
    pub fn parse(raw: impl Into<String>) -> VivResult<Self> {
        let s = raw.into();
        if s.is_empty() || s.len() > Self::MAX_LEN {
            return Err(VivError::new(
                ErrorCode::InvalidInput,
                "container_id length must be between 1 and 64 bytes",
            )
            .with_field("container_id"));
        }
        if !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(VivError::new(
                ErrorCode::InvalidInput,
                "container_id must contain only ASCII alphanumeric, '-', or '_' characters",
            )
            .with_field("container_id"));
        }
        Ok(Self(s))
    }

    /// Returns the validated identifier string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Validated origin string expected to be computed by the Browser Broker (`RenderFrameHost`).
///
/// Services must never construct this from unvalidated renderer payloads for authorization.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VerifiedOrigin(String);

impl VerifiedOrigin {
    /// Maximum allowed length for a serialized origin.
    pub const MAX_LEN: usize = 512;

    /// Validates that `raw` is a clean `http://`, `https://`, or `viv://` origin without path/query.
    pub fn parse(raw: impl Into<String>) -> VivResult<Self> {
        let s = raw.into();
        if s.is_empty() || s.len() > Self::MAX_LEN {
            return Err(VivError::new(
                ErrorCode::UnauthorizedOrigin,
                "origin length must be between 1 and 512 bytes",
            )
            .with_field("verified_origin"));
        }
        if s.bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(VivError::new(
                ErrorCode::UnauthorizedOrigin,
                "origin contains disallowed whitespace or control characters",
            )
            .with_field("verified_origin"));
        }
        let Some((scheme, rest)) = s.split_once("://") else {
            return Err(VivError::new(
                ErrorCode::UnauthorizedOrigin,
                "origin must include an explicit scheme separator",
            )
            .with_field("verified_origin"));
        };
        if !matches!(scheme, "https" | "http" | "viv") {
            return Err(VivError::new(
                ErrorCode::UnauthorizedOrigin,
                "origin scheme must be https, http, or viv",
            )
            .with_field("verified_origin"));
        }
        if rest.is_empty() || rest.contains('/') || rest.contains('?') || rest.contains('#') {
            return Err(VivError::new(
                ErrorCode::UnauthorizedOrigin,
                "origin must contain host[:port] only (no path, query, or fragment)",
            )
            .with_field("verified_origin"));
        }
        Ok(Self(s))
    }

    /// Returns the validated origin string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
