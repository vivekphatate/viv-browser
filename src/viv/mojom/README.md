# VIV Browser — Versioned Mojo IPC Contracts (`src/viv/mojom/`)

> **Status:** `PHASE 1 CONTRACT SPECIFICATIONS — NOT YET COMPILED BY MOJOM`
> These `.mojom` definitions establish the versioned IPC boundary between the Chromium C++ Broker/Network Service and VIV's isolated Rust services.
> They are intentionally not wired into Chromium until Phase 1+ remote builder integration begins.

## Versioning & Security Policy

1. Every interface carries a `kSchemaVersion` constant (`major.minor`) and uses Chromium's `[Extensible]` enum annotation where forward-compatible evolution is required.
2. **Broker-Verified Origins:** Origin strings (`url.mojom.Origin`) for security-sensitive operations (`viv.vault.*`, `viv.shield.*`) **must** be derived inside the Browser Broker from the committed `RenderFrameHost`—never trusted from renderer IPC payloads.
3. **Bounded Payloads:** All variable-length arrays/strings are bounded both in `.mojom` validation and inside `viv_common_rs::ipc::BoundedFrame`.
4. **Honest Status Fields:** Every service exposes real `ServiceState` (`Uninitialized`, `Starting`, `Ready`, `Degraded`, `Unavailable`, `Stopped`). Unintegrated backends (e.g., `viv_shield` before `adblock-rust` lands) **must** report `Unavailable` / `EngineNotIntegrated`, never fake success.

## Contract Inventory

| File | Interface | Version | Trust Boundary |
| :--- | :--- | :--- | :--- |
| `common.mojom` | Shared enums, `ServiceState`, `ErrorCode` | `1.0` | All VIV services |
| `shield.mojom` | `viv.shield.ShieldService` | `1.0` | Broker / LPAC NetService → `viv_shield` |
| `ledger.mojom` | `viv.ledger.LedgerObserver` | `1.0` | NetService / Blink → Broker (read-only ring) |
| `vault.mojom` | `viv.vault.VaultService` | `1.0` | Broker → `viv_vault` (Zero-Net) |
| `conduit.mojom` | `viv.conduit.TorControlService` | `1.0` | Broker → `viv_conduit` (Arti, Phase 4 gate) |
| `ai.mojom` | `viv.ai.LensService` | `1.0` | Broker → `viv_ai` (Zero-Net ONNX AppContainer) |
