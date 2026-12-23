//! Zeroized, redacted wrapper for sensitive in-memory byte buffers.
//!
//! Note: This does NOT replace OS-level page locking (`VirtualLock`) or TPM sealing,
//! which are scoped to Phase 3 `viv_vault`.

use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Sensitive byte buffer automatically zeroized on drop and redacted in `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    /// Wraps raw secret bytes for zeroization-on-drop handling.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Returns the length of the wrapped buffer without exposing contents.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if the buffer contains zero bytes.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Exposes secret bytes temporarily to a scoped closure.
    pub fn expose<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R {
        f(&self.0)
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[REDACTED; {} bytes]", self.0.len())
    }
}
