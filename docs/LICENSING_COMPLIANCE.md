# VIV Browser — Licensing & Supply-Chain Compliance

> **Legal Status Note:** The final license for VIV's original modules (`src/viv/`, `services/`, `webui/`) is marked **`PENDING FINAL LEGAL SELECTION`** (recommended: **MPL-2.0** or **BSD-3-Clause** for independent privacy-browser auditability). No proprietary external code may be committed.

## Core Third-Party Component Licenses

| Component | License | Obligations |
| :--- | :--- | :--- |
| **Chromium Core** | `BSD-3-Clause` (+ bundled MIT/Apache/LGPL/MPL) | Preserve copyright notices & `viv://credits`; run `//tools/licenses/licenses.py` every release; respect LGPL dynamic-linking rules for bundled media libs. |
| **`adblock-rust` (`adblock 0.13.11`)** | `MPL-2.0` | File-level weak copyleft: unmodified crates.io dependency used by `services/viv_shield` (`default-features = false`, `embedded-domain-resolver`, `full-regex-handling`). If any `adblock-rust` source files are modified, those modified files must be published under MPL-2.0 with source availability and copyright notices preserved; VIV's own files may remain under their chosen license. |
| **`ed25519-dalek 3.0.0` / `curve25519-dalek 5.1.0` / `subtle 2.6.1`** | `BSD-3-Clause` | Preserve copyright notices, license text, and no-endorsement clause. Uses `verify_strict` without `hazmat` or `legacy_compatibility`. `curve25519-dalek 5.1.0` includes the fix for `RUSTSEC-2026-0620`. |
| **`argon2 0.6.0` / `chacha20poly1305 0.11.0`** (+ RustCrypto `aead`, `base64ct`, `blake2`, `chacha20`, `cipher`, `cmov`, `ctutils`, `inout`, `poly1305`, `universal-hash`) | `MIT OR Apache-2.0` / `Apache-2.0 OR MIT` | Pure-Rust crates used by `services/viv_vault` with `default-features = false` (`alloc`, `zeroize`; no `getrandom` or `password-hash`). Preserve copyright notices and Apache-2.0/MIT terms. *(Note: `RUSTSEC-2026-0613` was filed against `sequoia-openpgp`, not `argon2`; VIV enforces strict Argon2id `m_cost`/`t_cost`/`p_cost` bounds in `viv_vault` to mitigate the same class of parameter-DoS risk.)* |
| **Arti (Tor)** | `MIT OR Apache-2.0` | Include license & NOTICE attributions. |
| **ONNX Runtime** | `MIT` | Include MIT notice; verify `Microsoft.AI.DirectML` redistribution terms before bundling. |
| **Filter Lists** (EasyList / uBlock assets) | `GPL-3.0` / `CC-BY-SA-3.0` | Attribute authors visibly; publish modifications if altering lists. |
| **Rust Crates (`Cargo.lock`)** | `MIT` / `Apache-2.0` / `BSD-3-Clause` / `Unicode-3.0` / `ISC` / `MPL-2.0` (solely `adblock`) | Enforced via `cargo deny` allowlist in CI (block GPL/AGPL/LGPL-only/proprietary accidental linking). Dual-licensed/tri-licensed transitive crates satisfy the allowlist via their permissive branches (`aho-corasick` / `memchr` via `MIT`; `fiat-crypto` via `MIT` / `Apache-2.0`; `unicode-ident` via `(MIT OR Apache-2.0) AND Unicode-3.0`). |
| **AI Model Weights** | Model-specific (Apache-2.0 / custom) | Verify license explicitly per weight manifest before offering download/bundling. |
| **Widevine CDM** | Proprietary (Google LLC) | **DEFERRED.** Do not download, copy, extract, or bundle without an executed Widevine license agreement. |
| **H.264 / AAC Software Codecs** | Commercial patent considerations | Default to royalty-free codecs (`AV1`, `VP9`, `Opus`); obtain legal review prior to enabling commercial software H.264/AAC builds. |

## Supply-Chain Controls

- Pin Chromium commits, Arti tags, Rust crate hashes (`Cargo.lock`), and AI model SHA-256 checksums.
- Generate an SPDX/CycloneDX SBOM for every release candidate.
- Gate CI on `cargo audit` (no Critical/High CVEs) and `cargo deny check licenses bans`.
