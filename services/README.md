# `services/` — Isolated Memory-Safe Rust Services

Per **ADR-0002** and **ADR-0005**, security-critical components live here as separate Rust crates activated phase-by-phase:
- `viv_common_rs/` (Phase 1): shared zeroizing types, strict error types, IPC helpers
- `viv_shield/` (Phase 2): `adblock-rust` + Ed25519 filter-list verifier
- `viv_vault/` (Phase 3): Argon2id + XChaCha20-Poly1305 + Windows TPM/DPAPI/CNG
- `viv_sanitizer/` (Phase 4): zero-net untrusted HTML/DOM stripper (prompt-injection defense)
- `viv_ai/` (Phase 4): zero-net AppContainer ONNX Runtime (DirectML/CPU) inference service
- `viv_conduit/` (Phase 4): Arti Tor client — **blocked until Phase 4 API verification gate passes**
