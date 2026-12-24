# `viv_vault` (Phase 2B — Encrypted Credential Core)

Pure-Rust, zero-`unsafe` (`#![forbid(unsafe_code)]`) credential vault core aligned with `src/viv/mojom/vault.mojom` v1.0:
- **KDF**: Argon2id v0x13 (`argon2 0.6.0`, strict min/max memory, iteration, and parallelism bounds).
- **AEAD**: XChaCha20-Poly1305 (`chacha20poly1305 0.11.0`, 192-bit random nonces, domain-separated AAD binding the full 64-byte header).
- **Key sealing seam**: safe `KeySealer` trait (`UnsealedDevKeySealer` for tests/dev only). Production Windows DPAPI/TPM sealing and `VirtualLock` page locking require `unsafe` FFI and belong in the Windows platform/broker adapter.
- **Entropy seam**: safe `EntropySource` trait (avoids direct `getrandom 0.4` `raw-dylib` linking inside this crate). Production broker builds must inject an OS CSPRNG.
- **Origin invariant**: `list_entries_for_origin`, `query_masked_for_origin`, and `get_entry` require Broker-derived `VerifiedOrigin` and enforce exact canonical origin matching.
