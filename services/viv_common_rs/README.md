# `viv_common_rs`

Shared infrastructure crate for VIV Browser's isolated Rust services (`#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`).

## Modules
- `error`: `ErrorCode` & `VivError` aligned with `src/viv/mojom/common.mojom` v1.0
- `types`: `ProtocolVersion`, `ServiceId`, `TabId`, `ContainerId`, `VerifiedOrigin`, `WindowsTargetTier`
- `config`: strict `viv.config.json` loader enforcing ADR policy invariants & non-OneDrive build paths
- `lifecycle`: finite-state `LifecycleController`, `ServiceState`, `ServiceStatus`, `ServiceLifecycle`
- `diagnostics`: zero-telemetry local-only `DiagnosticSink`, `NullSink`, bounded `RingBufferSink`
- `ipc`: versioned bounded `IpcEnvelope<T>` (`1 MiB` hard ceiling)
- `secret`: `SecretBytes` (`zeroize::ZeroizeOnDrop` + redacted `Debug`)
