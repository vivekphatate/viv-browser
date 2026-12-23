# ADR-0005: Modular Auditable Services with Strict Process Isolation

- **Status:** `APPROVED`
- **Date:** 2026-12-23
- **Deciders:** VIV Browser Architecture Review

## Context

Privacy browsers lose credibility when security features are implemented inside the privileged browser process, simulated via UI badges, or coupled in ways that widen blast radius during exploitation.

## Decision

1. Every major VIV capability must run behind an explicit privilege boundary and auditable interface:
   - **Browser Broker:** Medium integrity, UI + policy + `VIV Ledger`, zero direct untrusted parsing.
   - **Web Renderers:** Strict Site Isolation + Windows restricted token / Low integrity / AppContainer.
   - **Network Service:** Windows **LPAC AppContainer** hosting HTTP/TLS stack + `VIV Shield` filtering path.
   - **`viv_vault`:** Zero-net restricted token, TPM/DPAPI/CNG-backed sealing, Broker-verified origins only.
   - **`viv_sanitizer`:** Zero-net AppContainer, zero filesystem access.
   - **`viv_ai`:** Zero-net AppContainer, read-only model handle only.
   - **`viv_conduit`:** Restricted token, loopback SOCKS5 server + outbound Tor relays only (RFC1918 LAN blocked).
2. No UI counter, grade, or shield status may display synthetic/simulated values—every metric maps to a real logged Mojo event.

## Consequences

- **Positive:** Strong defense-in-depth, small auditable failure domains, verifiable via automated Windows token inspection.
- **Negative:** Higher IPC design overhead and slight RAM overhead per utility process (mitigated by lazy spawning and idle shutdown).

## Verification Criteria

- Automated `tests/security/test_sandbox_tokens.ps1` verifies live integrity levels, AppContainer SIDs, and LPAC flags on every release candidate.
- `viv_vault` rejects origin strings originating from untrusted renderer IPC payloads.
