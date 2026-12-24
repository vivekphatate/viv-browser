//! Safe cryptographic entropy injection seam for `viv_vault`.
//!
//! # Production vs. Test Boundary
//! `viv_vault` intentionally avoids linking `getrandom 0.4` (`sys_rng` / `raw-dylib`
//! `bcryptprimitives.dll`) directly so the crate stays pure-Rust, `#![forbid(unsafe_code)]`,
//! and builds uniformly across `x86_64-pc-windows-msvc` CI and local `x86_64-pc-windows-gnu`
//! toolchains.
//!
//! **Production requirement:** The Windows Broker/platform adapter MUST supply an
//! implementation backed by an OS CSPRNG (e.g., `BCryptGenRandom` / `ProcessPrng` or
//! `getrandom`). Deterministic implementations may only be used in isolated tests.

use viv_common_rs::VivResult;

/// Caller-supplied source of cryptographically secure random bytes.
pub trait EntropySource: Send + Sync {
    /// Fills `dest` completely with random bytes or fails closed with a [`viv_common_rs::VivError`].
    fn fill_bytes(&mut self, dest: &mut [u8]) -> VivResult<()>;
}
