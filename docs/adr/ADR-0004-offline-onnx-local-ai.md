# ADR-0004: Offline-First ONNX Runtime Local AI

- **Status:** `APPROVED`
- **Date:** 2026-12-23
- **Deciders:** VIV Browser Architecture Review

## Context

Users increasingly expect page summarization, privacy/security explanations, and tab assistance, but cloud-first browser AI leaks page DOMs, cookies, and browsing patterns to third-party servers.

## Decision

1. Use **ONNX Runtime** (DirectML GPU/NPU acceleration with CPU fallback) as the initial offline-first inference backend inside `viv_ai`.
2. Run `viv_ai` inside a **Zero-Network Windows AppContainer** (no `internetClient` capability SID) so the process is structurally incapable of opening outbound TCP/UDP sockets.
3. Route all untrusted page content through `viv_sanitizer` (separate zero-net Rust HTML/text sanitizer) before inference to mitigate hidden prompt-injection payloads.
4. Keep model outputs strictly as **escaped plain text/markdown** with **zero automated browser tool-calling** (no autonomous navigation, form submission, downloads, or vault reads).
5. Defer any optional cloud/BYO-API mode until post-audit, gated behind explicit per-query user approval and header/PII stripping.

## Consequences

- **Positive:** Provable zero-exfiltration AI execution, works 100% offline, leverages Windows DirectML across GPU vendors.
- **Negative:** Lower parameter capacity/reasoning quality than frontier cloud LLMs; model weights must be downloaded or shipped separately with SHA-256 verification and explicit license checks.

## Verification Criteria

- OS-level test confirms `viv_ai` receives access denied (`WSAEACCES`) on outbound network socket attempts.
- Functions end-to-end with network adapter disabled.
- Adversarial prompt-injection test suite verifies `0` script executions or unauthorized actions.
