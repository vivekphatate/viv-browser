//! Structured error codes and error types aligned with `viv.common.mojom` v1.0.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Error codes synchronized with `viv.common.mojom::ErrorCode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u32)]
pub enum ErrorCode {
    /// Generic unexpected internal failure.
    InternalError = 0,
    /// Caller supplied malformed, empty, or disallowed input.
    InvalidInput = 1,
    /// Serialized IPC frame or field exceeded its hard byte limit.
    PayloadTooLarge = 2,
    /// Operation rejected because origin was missing or not Broker-verified.
    UnauthorizedOrigin = 3,
    /// Underlying real security engine is not yet integrated (honest state).
    EngineNotIntegrated = 4,
    /// Attempted an illegal lifecycle state transition.
    InvalidLifecycleTransition = 5,
    /// Configuration failed schema or ADR policy validation.
    ConfigInvalid = 6,
    /// OS or capability boundary denied the requested operation.
    PermissionDenied = 7,
    /// Operation exceeded its allowed execution deadline.
    Timeout = 8,
    /// Network access attempted inside a zero-network service boundary.
    NetworkForbidden = 9,
    /// Serialization, deserialization, or protocol version check failed.
    SerializationError = 10,
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

/// Structured, non-sensitive error returned across VIV Rust service boundaries.
///
/// Messages must never include plaintext secrets, tokens, or full user browsing history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VivError {
    /// Stable IPC-compatible error classification.
    pub code: ErrorCode,
    /// Short, safe diagnostic context (never includes secrets).
    pub message: String,
    /// Optional component or field name where validation failed.
    pub field: Option<String>,
}

impl VivError {
    /// Constructs a new structured error.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            field: None,
        }
    }

    /// Attaches a field or component name to the error.
    pub fn with_field(mut self, field: impl Into<String>) -> Self {
        self.field = Some(field.into());
        self
    }
}

impl fmt::Display for VivError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.field {
            Some(field) => write!(f, "[{:?}] ({field}) {}", self.code, self.message),
            None => write!(f, "[{:?}] {}", self.code, self.message),
        }
    }
}

impl std::error::Error for VivError {}

/// Convenience result alias for VIV Rust services.
pub type VivResult<T> = Result<T, VivError>;
