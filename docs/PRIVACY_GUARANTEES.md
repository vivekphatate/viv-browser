# VIV Browser — Privacy Guarantees & Explicit Non-Claims

This document defines what VIV Browser **commits to enforce and verify through automated tests**—and equally importantly, what it **does not claim**.

## What VIV Enforces (Verified via CI & Security Tests)

1. **Zero Silent Telemetry (`VIV Zero`):** Compile-time removal of Chromium UMA metrics, RLZ, Google Sync, and silent Google URL reporting. Idle clean-profile network tests assert `0` unauthorized outbound packets.
2. **Native Content & Tracker Blocking (`VIV Shield`):** `adblock-rust` runs below the extension layer, immune to Manifest V3 DNR rule caps. Counters in `VIV Ledger` reflect only real aborted/modified requests.
3. **Cross-Site Anti-Fingerprinting:** Deterministic session-seeded farbling keyed per `(eTLD+1, session_nonce)` so values stay usable within a session and unlinkable across sites.
4. **Hard Container Isolation (`VIV Ghost`):** Each container uses an isolated `StoragePartition` (cookies, IndexedDB, localStorage, HTTP cache, service workers). Ephemeral tabs purge storage on close.
5. **Local-First Zero-Network AI (`VIV Lens`):** `viv_ai` executes inside a Windows AppContainer with zero outbound network capability (`WSAEACCES` verified in CI).
6. **Hardware-Backed Secrets (`VIV Vault`):** Argon2id + XChaCha20-Poly1305 encrypted at rest with optional Windows TPM/DPAPI sealing and Broker-verified origin checks.

## What VIV Explicitly Does NOT Claim

1. **Not Tor Browser Anonymity Parity:** `VIV Conduit` provides Tor circuit routing, stream isolation, and fail-closed leak protection—but does **not** guarantee parity with Tor Browser's Gecko ESR uniformity, window letterboxing, and homogeneous crowd anonymity. High-risk users requiring strong anonymity should use the official Tor Browser.
2. **No Absolute Fingerprinting Immunity:** Farbling reduces linkability across sites, but unique installed fonts, network latency, OS/GPU characteristics, or user behavior can still carry residual entropy.
3. **No Server-Invisible Email Relay:** When `VIV Relay` is optionally enabled, the relay operator sees routing metadata (`From`, `alias`, `destination`) during live transit, even though bodies are never persisted at rest.
4. **No DRM Support Yet:** Widevine L3 remains deferred until legal/commercial licensing gates are completed.
5. **Windows 10 22H2 OS Limits:** Windows 11 x64 is the primary hardened target. On Windows 10 22H2 (compat target), overall platform security depends on Microsoft OS patching/ESU status and available CPU/hardware security capabilities.
