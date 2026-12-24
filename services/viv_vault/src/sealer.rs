//! Safe master-key sealing boundary separating `viv_vault` from OS-level unsafe FFI.
//!
//! # Security Boundary
//! Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`), TPM 2.0 sealing, and
//! `VirtualLock` page locking require `unsafe` Win32 FFI and **must NOT** live inside
//! `services/viv_vault` (`#![forbid(unsafe_code)]`). Production builds MUST inject a
//! hardware/OS-backed [`KeySealer`] implemented in the Windows platform/broker adapter.

use viv_common_rs::{ErrorCode, SecretBytes, VivError, VivResult};

/// Magic prefix tagging blobs created by [`UnsealedDevKeySealer`] so they can never be
/// mistaken for real DPAPI or TPM-sealed blobs.
const DEV_UNSEALED_PREFIX: &[u8] = b"VIV-DEV-UNSEALED-V1\0";

/// Maximum sealed key blob size accepted across the [`KeySealer`] boundary.
pub const MAX_SEALED_KEY_BYTES: usize = 4096;

/// Abstraction for sealing and unsealing derived master-key material at rest or in memory.
pub trait KeySealer: Send + Sync {
    /// Seals `plaintext_key` using the underlying platform protection mechanism.
    fn seal(&self, plaintext_key: &SecretBytes) -> VivResult<Vec<u8>>;

    /// Unseals a previously sealed blob into a zeroized [`SecretBytes`] buffer.
    fn unseal(&self, sealed_blob: &[u8]) -> VivResult<SecretBytes>;

    /// Human-readable backend label safe for diagnostics (never contains secrets).
    fn backend_name(&self) -> &'static str;

    /// Returns `true` only when backed by real OS/hardware protection (DPAPI/TPM).
    fn is_hardware_backed(&self) -> bool;
}

/// Explicit non-production pass-through sealer for offline unit/integration tests and dev harnesses.
///
/// **WARNING:** This type does NOT encrypt or hardware-seal keys. It tags blobs with an
/// explicit `VIV-DEV-UNSEALED-V1\0` prefix and reports `is_hardware_backed() == false`.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnsealedDevKeySealer;

impl UnsealedDevKeySealer {
    /// Constructs a development/testing-only sealer that provides NO hardware sealing.
    pub fn new_for_testing_only() -> Self {
        Self
    }
}

impl KeySealer for UnsealedDevKeySealer {
    fn seal(&self, plaintext_key: &SecretBytes) -> VivResult<Vec<u8>> {
        if plaintext_key.is_empty() || plaintext_key.len() > MAX_SEALED_KEY_BYTES {
            return Err(VivError::new(
                ErrorCode::InvalidInput,
                "master key length is out of bounds for sealing",
            )
            .with_field("master_key"));
        }
        plaintext_key.expose(|bytes| {
            let mut out = Vec::with_capacity(DEV_UNSEALED_PREFIX.len() + bytes.len());
            out.extend_from_slice(DEV_UNSEALED_PREFIX);
            out.extend_from_slice(bytes);
            Ok(out)
        })
    }

    fn unseal(&self, sealed_blob: &[u8]) -> VivResult<SecretBytes> {
        if sealed_blob.len() > MAX_SEALED_KEY_BYTES {
            return Err(VivError::new(
                ErrorCode::PayloadTooLarge,
                "sealed key blob exceeds maximum allowed size",
            )
            .with_field("sealed_key"));
        }
        let Some(rest) = sealed_blob.strip_prefix(DEV_UNSEALED_PREFIX) else {
            return Err(VivError::new(
                ErrorCode::InvalidInput,
                "sealed blob does not match expected UnsealedDevKeySealer format",
            )
            .with_field("sealed_key"));
        };
        if rest.is_empty() {
            return Err(
                VivError::new(ErrorCode::InvalidInput, "sealed key payload is empty")
                    .with_field("sealed_key"),
            );
        }
        Ok(SecretBytes::new(rest.to_vec()))
    }

    fn backend_name(&self) -> &'static str {
        "unsealed-dev-test-only"
    }

    fn is_hardware_backed(&self) -> bool {
        false
    }
}
