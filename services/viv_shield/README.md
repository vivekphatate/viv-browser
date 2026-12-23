# `viv_shield` (Phase 1 Infrastructure Only)

> **Honest Status:** Advertising and tracker blocking is **NOT functional yet**. No filtering engine (`adblock-rust`) is linked in Phase 1.

Provides validated `RequestMeta` / `FilterDecision` / `FilterListMetadata` DTOs aligned with `src/viv/mojom/shield.mojom` v1.0, the `FilterEngine` trait seam for Phase 2 `adblock-rust` integration, and `ShieldService` implementing `ServiceLifecycle` with `UnintegratedFilterEngine` honestly reporting `ServiceState::Unavailable` / `ErrorCode::EngineNotIntegrated`.
