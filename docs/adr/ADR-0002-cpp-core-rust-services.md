# ADR-0002: C++ Native Core with Rust Security Services

- **Status:** `APPROVED`
- **Date:** 2026-12-23
- **Deciders:** VIV Browser Architecture Review

## Context

Chromium's UI shell (`Views`), lifecycle broker, and `StoragePartition` APIs are native C++, while modern security-critical subsystems (content filtering, cryptography, untrusted HTML sanitization, Tor networking, local AI orchestration) benefit strongly from memory safety.

## Decision

1. Implement the browser shell, tab/workspace/container manager, security policy broker, and `VIV Ledger` ring buffer in **C++ inside `src/viv/`**.
2. Implement security-sensitive engines as **modular Rust crates inside `services/`** (`viv_shield`, `viv_vault`, `viv_sanitizer`, `viv_conduit`, `viv_ai`, `viv_common_rs`).
3. Connect C++ and Rust exclusively through typed, audited **Mojo IPC (`.mojom`)** interfaces or minimal FFI shims inside the dedicated service boundary.
4. Internal dashboards (`viv://settings`, `viv://shield`, `viv://vault`, `viv://ai`, `viv://conduit`) use sandboxed WebUI talking to the Broker over Mojo WebUI bindings.

## Consequences

- **Positive:** Eliminates whole classes of memory-corruption vulnerabilities in newly authored parsers, crypto vaults, and networking components while preserving native Chromium Views performance.
- **Negative:** Dual C++/Rust toolchain management (`gn`/`ninja`/`clang-cl` + `cargo`), requiring pinned `Cargo.lock` and `cargo audit`/`cargo deny` CI checks.

## Verification Criteria

- All Rust services pass `cargo test`, `cargo clippy -- -D warnings`, and `cargo audit` in CI.
- Every `.mojom` interface includes bounds checking and Broker-side origin verification.
