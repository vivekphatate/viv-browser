# VIV Browser

A privacy-first desktop browser designed around a **Hardened Chromium Stable** foundation with isolated **memory-safe Rust security services**, audited **Mojo IPC**, native content filtering (`adblock-rust`), encrypted local credential storage (`VIV Vault`), HTML/DOM prompt-injection sanitization (`VIV Sanitizer`), compartmentalized containers (`VIV Ghost`), local-first Zero-Net AI (`VIV Lens`), and planned fail-closed Tor routing (`VIV Conduit` via Arti).

> **Current Phase:** `Phase 2C + Live Demo Complete` — Five pure-Rust workspace crates are implemented, locally verified, and green on `windows-2022` MSVC CI (**31 passing tests**, **91 locked external crates**, **zero `unsafe` code** across `services/`).
> **Architecture Status:** `APPROVED WITH REVISIONS (Rev 1.1)` — see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/adr/](docs/adr/).

---

## Core Engineering & Security Constraints

Every active Rust crate in `services/` enforces these baseline guarantees:
- **`#![forbid(unsafe_code)]`** — zero `unsafe` blocks in workspace crates (enforced by compiler lint and CI scan across `services/**/*.rs`).
- **`#![deny(missing_docs)]`** and **`clippy::all = "deny"`** — strict documentation and warning-free builds.
- **Fail-closed defaults** — unverified filter lists, locked vaults, malformed/oversized inputs, and uninitialized services are rejected with structured `viv_common_rs::ErrorCode` values rather than returning simulated success.
- **Supply-chain gates** — `cargo-deny` (`advisories`, `bans`, `licenses`, `sources`) and `cargo-audit` run on every push/PR in [rust-phase1.yml](.github/workflows/rust-phase1.yml).

---

## Implemented vs. Planned Status

### Implemented & CI-Tested (Pure Rust — 5 Workspace Crates, 31 Tests)

| Crate | Purpose & Key Dependencies | Tests |
| :--- | :--- | :---: |
| [`services/viv_common_rs`](services/viv_common_rs/) | Shared domain types (`VerifiedOrigin`, `ContainerId`, `TabId`), `ErrorCode`, config validation, `LifecycleController` / `ServiceState`, `ZeroizeOnDrop` `SecretBytes`, bounded IPC envelopes, and redacted `DiagnosticSink` ring buffer (`serde 1.0.230`, `serde_json 1.0.157`, `zeroize 1.9.2`). | 7 |
| [`services/viv_shield`](services/viv_shield/) | Native content filtering backed by **`adblock` `0.13.11`** (`MPL-2.0`, `single-thread` disabled for `Send + Sync`), strict Ed25519 signed filter-list verification via **`ed25519-dalek` `3.0.0`** (`verify_strict`, `curve25519-dalek` `5.1.0`, `sha2` `0.11.3`), atomic fail-closed reloads, per-site allowlisting, and real global/per-tab counters. | 11 |
| [`services/viv_vault`](services/viv_vault/) | Encrypted credential core using **`argon2` `0.6.0`** (Argon2id v0x13 with explicit DoS bounds) and **`chacha20poly1305` `0.11.0`** (XChaCha20-Poly1305 with 192-bit nonces and header-bound AAD), exact canonical `VerifiedOrigin` matching, fail-closed lock/zeroize lifecycle, password generator & strength evaluator, and safe `KeySealer` / `EntropySource` traits. | 5 |
| [`services/viv_sanitizer`](services/viv_sanitizer/) | Zero-external-dependency (beyond `viv_common_rs`) non-recursive HTML/DOM & inline-CSS stripper (`<script>`, `display:none`, white-on-white, zero-width/bidi/Unicode Tag chars, markdown link/fence neutralization, prompt-injection cues), bounded to **64 KiB** output (`kMaxSanitizedPromptBytes`), redacted `Debug` & numeric-only diagnostics. | 6 |
| [`services/viv_demo`](services/viv_demo/) | Runnable standalone CLI walking through `viv_shield`, `viv_vault`, and `viv_sanitizer` (`--scenario shield\|vault\|sanitizer\|all`) using only local workspace crates + already-locked `ed25519-dalek` `3.0.0`. | 2 |

> [!WARNING]
> **`viv_demo` is NOT a production browser executable.** It is clearly marked `[DEMO ONLY — NOT FOR PRODUCTION]` and uses an ephemeral Ed25519 keypair, demo-only entropy (`std::collections::hash_map::RandomState`), and `UnsealedDevKeySealer` (no DPAPI/TPM sealing).

### Planned / Not Yet Built

| Component | Repository Location | Current Status |
| :--- | :--- | :--- |
| **Chromium C++ fork & native browser UI** | `chromium_src/`, `src/viv/`, `webui/` | Directory scaffold and GN build args only (`build/args/*`); no Chromium checkout/build yet. |
| **Compiled Mojo IPC** | `src/viv/mojom/*.mojom` | Interface specifications only (v1.0 blueprints; not yet compiled by Chromium's mojom generator). |
| **Windows broker / platform adapters** | `src/viv/sandbox/`, `src/viv/browser/` | Planned DPAPI, TPM 2.0, `VirtualLock`, OS CSPRNG injection, and Zero-Network AppContainer launcher (`unsafe` Win32 FFI stays outside `services/`). |
| **`VIV Conduit` (Tor via Arti)** | `services/viv_conduit/` | Placeholder scaffold (`.gitkeep`); blocked pending Phase 4 Arti API verification gate. |
| **`VIV Lens` (local ONNX AI)** | `services/viv_ai/` | Placeholder scaffold (`.gitkeep`); planned Zero-Network AppContainer ONNX Runtime service. |
| **`VIV Ledger` & `VIV Relay`** | `src/viv/mojom/ledger.mojom`, `relay-backend/` | `VIV Ledger` (in-memory per-tab privacy audit ring) and `VIV Relay` (decoupled email alias backend, see [EMAIL_ALIAS_BACKEND.md](docs/EMAIL_ALIAS_BACKEND.md)) are specifications/scaffolds only. |

---

## Supported Targets

| Platform | Tier | Notes |
| :--- | :--- | :--- |
| **Windows 11 x64** (`23H2/24H2+`) | **Primary Target** | Mica chrome, Snap Layouts, full hardware security baseline, LPAC defaults. |
| **Windows 10 22H2 x64** | **Compatibility Target** | Separately tested. Subject to Windows 10 OS support/ESU limitations; graceful non-Mica UI fallback. |

---

## Quick Start (Windows PowerShell)

Full Chromium compilation requires **100+ GB free NTFS NVMe** (250–500 GB practically) and **32–64+ GB RAM** (see [ADR-0007](docs/adr/ADR-0007-windows-target-and-build-topology.md)). All Rust service crates and the live CLI demo build and run cleanly on a normal laptop outside OneDrive:

```powershell
# Run from C:\src\viv-browser with build artifacts outside OneDrive
cd C:\src\viv-browser
$env:CARGO_TARGET_DIR = "C:\viv-build\cargo"

# 1. Run the live interactive demo (all three cores, or one at a time)
cargo run -p viv_demo -- --scenario all
cargo run -p viv_demo -- --scenario shield
cargo run -p viv_demo -- --scenario vault
cargo run -p viv_demo -- --scenario sanitizer

# 2. Run all unit, integration, and smoke tests across all 5 crates
cargo test --workspace --all-targets

# 3. Verify repository layout, ADR policy invariants, and patch budget
python scripts/verify_layout.py
```

Additional Phase 0 dry-run checks:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/check_toolchain.ps1
python scripts/sync.py --dry-run
python scripts/build.py --target win11_x64_debug --dry-run
```

---

## Key Engineering Decisions & Debugging Notes

- **Repo & build relocation off OneDrive:** Keeping the repository at `C:\src\viv-browser` and `CARGO_TARGET_DIR` at `C:\viv-build\cargo` avoids OneDrive file-locking, sync bloat, and path policy violations enforced by `viv_common_rs` tests and [ADR-0007](docs/adr/ADR-0007-windows-target-and-build-topology.md).
- **`.gitkeep` tracking for `verify_layout.py`:** Git does not track empty directories; adding `.gitkeep` files inside planned scaffold directories (`services/viv_ai`, `services/viv_conduit`, `patches/*`, `tests/*`, etc.) keeps fresh CI checkouts passing `scripts/verify_layout.py`.
- **`cargo-deny` policy choices ([deny.toml](deny.toml)):** `allow-wildcard-paths = true` permits local workspace path dependencies (`viv_common_rs`, etc.) while keeping registry wildcards denied. `MPL-2.0` is explicitly allowed solely for the unmodified `adblock` (`0.13.11`) crate; strong copyleft, networking, and telemetry crates remain blocked.
- **Local 32-bit `C:\MinGW\bin\dlltool.exe` workaround:** On this local `stable-x86_64-pc-windows-gnu` toolchain, `C:\MinGW\bin\dlltool.exe` is 32-bit, which breaks crates using `raw-dylib` against `bcryptprimitives.dll` (such as `getrandom 0.4` `sys_rng`). Avoiding `getrandom 0.4` — using `EntropySource` trait injection in `viv_vault` and OS-seeded `std::collections::hash_map::RandomState` strictly in tests/`viv_demo` — keeps both local GNU and `windows-2022` MSVC CI builds clean with zero duplicate crypto crates.
- **`RUSTSEC-2026-0613` mitigation note:** `RUSTSEC-2026-0613` was filed against `sequoia-openpgp` (unbounded Argon2 S2K parameters), not `argon2 0.6.0`. To guard against the same class of resource-exhaustion DoS, `viv_vault` strictly validates Argon2id `m_cost` (`8 MiB..=256 MiB`), `t_cost` (`1..=16`), and `p_cost` (`1..=8`) bounds *before* running the KDF.
- **`RUSTSEC-2026-0620` coverage:** Selecting `ed25519-dalek 3.0.0` resolved `curve25519-dalek 5.1.0`, which includes the fix for the AVX-512 scalar multiplication advisory affecting `1.1.0..=5.0.0`.

---

## Documentation Map

- [ARCHITECTURE.md](docs/ARCHITECTURE.md) — Approved Rev 1.1 master blueprint
- [docs/adr/](docs/adr/) — Formal Architecture Decision Records (ADR-0001 through ADR-0007)
- [EMAIL_ALIAS_BACKEND.md](docs/EMAIL_ALIAS_BACKEND.md) — Decoupled `VIV Relay` backend architecture
- [PRIVACY_GUARANTEES.md](docs/PRIVACY_GUARANTEES.md) — Verified guarantees & explicit non-claims
- [THREAT_MODEL.md](docs/THREAT_MODEL.md) — Baseline threat model & high-priority attack surfaces
- [LICENSING_COMPLIANCE.md](docs/LICENSING_COMPLIANCE.md) — SBOM, license obligations, and deferred Widevine policy

## Licensing Notice

Original VIV module licensing is **`PENDING FINAL LEGAL SELECTION`** (recommended: MPL-2.0 or BSD-3-Clause). Third-party obligations are tracked in [LICENSING_COMPLIANCE.md](docs/LICENSING_COMPLIANCE.md).
