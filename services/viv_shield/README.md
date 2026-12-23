# `viv_shield` (Phase 2A — `adblock-rust` + Ed25519 List Verification)

Provides:
- `SignedFilterListVerifier` enforcing strict Ed25519 (`verify_strict`) signatures over a domain-separated canonical framing of `(list_id, version, timestamp)` + raw UTF-8 filter-list bytes against a pinned public key, with explicit payload size caps and fail-closed rejection.
- `AdblockFilterEngine` implementing `FilterEngine` using Brave's `adblock-rust` (`0.13.11`, MPL-2.0, `single-thread` disabled for `Send + Sync`), per-site allowlisting, atomic fail-closed reloads, and real global/per-tab blocking counters.
- `UnintegratedFilterEngine` retained for tests and honest `ServiceState::Unavailable` fallback.
- `ShieldService` implementing `ServiceLifecycle`, reporting `Ready` only after at least one signature-verified filter list is loaded.
