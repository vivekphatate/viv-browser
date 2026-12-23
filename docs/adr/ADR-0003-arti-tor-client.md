# ADR-0003: Arti Tor Client with Fail-Closed Networking & API Gate

- **Status:** `APPROVED (PRE-IMPLEMENTATION API GATE REQUIRED)`
- **Date:** 2026-12-23
- **Deciders:** VIV Browser Architecture Review

## Context

VIV Conduit provides an isolated Tor-routed browsing mode. Embedding the legacy C `tor` daemon expands memory-corruption risk, whereas **Arti** is the Tor Project's official memory-safe Rust implementation. However, Arti's API surface, Windows stability, bridge/pluggable-transport support, and onion-service capabilities continue evolving.

## Decision

1. Adopt **Arti (MIT / Apache-2.0)** as the **planned** Tor client inside an isolated `viv_conduit` utility process.
2. Enforce **fail-closed networking**: Tor windows run inside a dedicated ephemeral `BrowserContext` forced through an authenticated loopback SOCKS5 endpoint. Direct clearnet fallback is strictly prohibited if `viv_conduit` crashes or terminates.
3. Enforce **stream isolation** per site/window using isolated SOCKS5 auth credentials, remote DNS resolution only, and hard blocking of WebRTC UDP candidates and speculative prefetching.
4. **Honest Threat Model:** VIV Conduit will **never** claim Tor Browser-level anonymity parity. A visible disclosure on `viv://conduit` explains the difference between circuit routing and Tor Browser's uniform ESR engine/crowd guarantees.
5. **Mandatory Phase 4 Pre-Implementation Gate:** Before committing to full integration, verify the exact pinned Arti crate version for:
   - Embeddable client API stability & async runtime compatibility
   - SOCKS5 stream isolation flags & `.onion` v3 support
   - Bridge / pluggable transport readiness (e.g., obfs4 / Snowflake)
   - Windows x64 build footprint, memory usage, and bootstrap latency
   - Fallback option: only evaluate a pinned external `tor` binary if a hard requirement fails the Arti gate.

## Consequences

- **Positive:** Memory-safe Rust Tor implementation; eliminates silent clearnet/DNS leaks via fail-closed enforcement.
- **Negative:** Feature gaps in bridges/pluggable transports could delay specific censorship-circumvention features until Arti matures.

## Verification Criteria

- Kill-switch test terminates `viv_conduit` mid-navigation and asserts `0` clearnet packets leave the VM.
- Automated DNS, IPv6, and WebRTC leak suites pass with `0` leaks.
