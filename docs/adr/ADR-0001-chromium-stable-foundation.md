# ADR-0001: Hardened Chromium Stable Foundation

- **Status:** `APPROVED`
- **Date:** 2026-12-23
- **Deciders:** VIV Browser Architecture Review

## Context

VIV Browser aims to combine native privacy shielding (Brave-class), strong Windows usability and performance (Edge-class), extension/web compatibility (Chrome-class), and isolated Tor routing options without building a WebView wrapper or simulating security features.

## Decision

1. Base VIV Browser on **Chromium Stable** pinned to explicit release tags inside `viv.config.json`.
2. Enforce the three-tier override discipline to keep upstream rebases sustainable:
   1. `src/viv/` (isolated VIV C++ code — preferred)
   2. `chromium_src/` (header/source shadowing — secondary)
   3. `patches/` (minimal unified diffs — last resort only, with owner + expiry)
3. Strip Google telemetry, UMA metrics, RLZ, Chrome Sync, and real-time URL reporting at compile time (`VIV Zero`).
4. **Defer Widevine CDM integration** until legal entity vetting, Widevine licensing, and commercial requirements are satisfied.

## Consequences

- **Positive:** Best-in-class Windows sandboxing (Site Isolation, LPAC AppContainer, PartitionAlloc, MiraclePtr), ~99.9% web compatibility, permissive `BSD-3-Clause` core, MV3-independent native filtering via `adblock-rust`.
- **Negative:** Heavy upstream build requirements and ~4-week milestone rebase cadence requiring automated CI and remote build runners (see [ADR-0007](ADR-0007-windows-target-and-build-topology.md)).
- **Explicit Trade-off:** DRM streaming services requiring Widevine L3 remain unsupported during early releases.

## Verification Criteria

- Clean reproducible Windows build via `scripts/sync.py` + `scripts/build.py` on remote CI.
- Automated idle telemetry test confirms `0` unauthorized outbound Google requests.
- `patches/` inventory audit enforces strict minimal patch count per milestone.
