# VIV Browser — Licensing & Supply-Chain Compliance

> **Legal Status Note:** The final license for VIV's original modules (`src/viv/`, `services/`, `webui/`) is marked **`PENDING FINAL LEGAL SELECTION`** (recommended: **MPL-2.0** or **BSD-3-Clause** for independent privacy-browser auditability). No proprietary external code may be committed.

## Core Third-Party Component Licenses

| Component | License | Obligations |
| :--- | :--- | :--- |
| **Chromium Core** | `BSD-3-Clause` (+ bundled MIT/Apache/LGPL/MPL) | Preserve copyright notices & `viv://credits`; run `//tools/licenses/licenses.py` every release; respect LGPL dynamic-linking rules for bundled media libs. |
| **`adblock-rust`** | `MPL-2.0` | File-level copyleft: any modifications to `adblock-rust` source files must be released under MPL-2.0. |
| **Arti (Tor)** | `MIT OR Apache-2.0` | Include license & NOTICE attributions. |
| **ONNX Runtime** | `MIT` | Include MIT notice; verify `Microsoft.AI.DirectML` redistribution terms before bundling. |
| **Filter Lists** (EasyList / uBlock assets) | `GPL-3.0` / `CC-BY-SA-3.0` | Attribute authors visibly; publish modifications if altering lists. |
| **Rust Crates (`Cargo.lock`)** | Primarily `MIT` / `Apache-2.0` / `ISC` | Enforced via `cargo deny` allowlist in CI (block GPL/AGPL accidental linking). |
| **AI Model Weights** | Model-specific (Apache-2.0 / custom) | Verify license explicitly per weight manifest before offering download/bundling. |
| **Widevine CDM** | Proprietary (Google LLC) | **DEFERRED.** Do not download, copy, extract, or bundle without an executed Widevine license agreement. |
| **H.264 / AAC Software Codecs** | Commercial patent considerations | Default to royalty-free codecs (`AV1`, `VP9`, `Opus`); obtain legal review prior to enabling commercial software H.264/AAC builds. |

## Supply-Chain Controls

- Pin Chromium commits, Arti tags, Rust crate hashes (`Cargo.lock`), and AI model SHA-256 checksums.
- Generate an SPDX/CycloneDX SBOM for every release candidate.
- Gate CI on `cargo audit` (no Critical/High CVEs) and `cargo deny check licenses bans`.
