# VIV Browser — Baseline Threat Model

## 1. Security Objectives

1. Contain web-origin compromise inside isolated low-privilege Renderer processes.
2. Prevent malicious network responses from escaping the Windows LPAC Network Service.
3. Prevent silent exfiltration of page contents, browsing history, or credentials.
4. Guarantee fail-closed behavior in Tor mode (`VIV Conduit`)—errors are always safer than clearnet leaks.
5. Ensure honest UI trust signals backed strictly by enforced kernel/engine state.

## 2. In-Scope Adversaries

| Adversary | Capabilities | Primary Defenses |
| :--- | :--- | :--- |
| **A1: Malicious Web Origin / Drive-By Exploit** | Arbitrary HTML/CSS/JS/Wasm/WebGPU payload | Strict Site Isolation, Renderer AppContainer, MiraclePtr, LPAC Network Service, rapid CVE SLA (`≤ 72h` KEV) |
| **A2: Cross-Site Tracker / Fingerprinter** | 3P scripts, CNAME cloaking, Canvas/WebGL/Audio APIs | `adblock-rust` (`VIV Shield`), StoragePartitioning (`VIV Ghost`), session-seeded farbling |
| **A3: Prompt-Injected Webpage targeting AI** | Hidden text, zero-width instructions, fake markdown | `viv_sanitizer` stripping, Zero-Net AppContainer `viv_ai`, zero tool-calling, escaped plain-text rendering |
| **A4: Local Passive Network Observer / ISP** | Observes DNS, SNI, IP metadata | DoH (standard mode), Arti onion routing + fail-closed proxy + WebRTC/DNS block (`VIV Conduit`) |
| **A5: Compromised Filter List / Update Channel** | MITM or tampered update payload | Ed25519 signature verification on filter lists, Omaha CRX3/Ed25519 + Authenticode signing + rollback |
| **A6: Local Unprivileged Process / Stolen Disk** | Reads user profile directory offline | `viv_vault` Argon2id + XChaCha20-Poly1305 + TPM/DPAPI sealing, memory zeroize on lock |

## 3. Out-of-Scope Adversaries (Explicit)

- **State-level global passive traffic correlation adversary** (even Tor does not fully eliminate global timing correlation; VIV Conduit is strictly not a Tor Browser replacement).
- **Compromised Windows kernel / admin malware / physical hardware implant** running inside the user's session with SYSTEM/Admin rights.
- **Compromised upstream Chromium maintainer supply chain** (mitigated partially via pinning, reproducible SBOM checks, and staged rollouts, not eliminated).

## 4. High-Priority Attack Surfaces Requiring Mandatory Review

1. All `.mojom` IPC definitions and deserializers inside `src/viv/mojom/`.
2. Origin verification logic inside `src/viv/browser/vault/` (must never accept renderer-asserted origins).
3. Windows sandbox policy definitions inside `src/viv/sandbox/`.
4. `services/viv_sanitizer/` HTML parsing and `services/viv_shield/` rule parsing (continuous fuzzing).
5. `services/viv_conduit/` fail-closed proxy routing and kill-switch paths.
