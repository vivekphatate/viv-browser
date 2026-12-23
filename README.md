# VIV Browser

A privacy-first desktop browser built on a **Hardened Chromium Stable** foundation with isolated **Rust security services**, audited **Mojo IPC**, native content filtering (`adblock-rust`), compartmentalized containers (`VIV Ghost`), local-first Zero-Net AI (`VIV Lens`), and planned fail-closed Tor routing (`VIV Conduit` via Arti).

> **Current Phase:** `Phase 0 — Repository Scaffolding, Toolchain Verification & Build Automation`
> **Architecture Status:** `APPROVED WITH REVISIONS (Rev 1.1)` — see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/adr/](docs/adr/).

---

## Supported Targets

| Platform | Tier | Notes |
| :--- | :--- | :--- |
| **Windows 11 x64** (`23H2/24H2+`) | **Primary Target** | Mica chrome, Snap Layouts, full hardware security baseline, LPAC defaults. |
| **Windows 10 22H2 x64** | **Compatibility Target** | Separately tested. Subject to Windows 10 OS support/ESU limitations; graceful non-Mica UI fallback. |

## Important Build Infrastructure Notice

Full Chromium compilation requires **100+ GB free NTFS NVMe** (practically 250–500 GB for symbols/PGO/incremental artifacts) and **32–64+ GB RAM**.
- **Never** check out Chromium (`engine/src/`) or place `CARGO_TARGET_DIR` / `out/` inside a **OneDrive-synced folder**.
- Local laptops (e.g., 16 GB RAM / 256 GB SSD) should be used for docs, ADRs, Rust/WebUI development, `chromium_src` / patch authoring, and verification scripts, with **dedicated build hardware or cloud CI** running full Chromium builds (see [ADR-0007](docs/adr/ADR-0007-windows-target-and-build-topology.md)).

## Quick Phase 0 Commands

```powershell
# 1. Inspect local OS, disk, RAM/CPU, and installed toolchains
powershell -ExecutionPolicy Bypass -File scripts/check_toolchain.ps1

# 2. Validate repository layout, required ADRs, and patch budget
python scripts/verify_layout.py

# 3. Preview Chromium sync plan (dry-run only; does not download ~30GB+ source)
python scripts/sync.py --dry-run

# 4. Preview build plan for primary Windows 11 x64 target
python scripts/build.py --target win11_x64_debug --dry-run
```

## Documentation Map

- [ARCHITECTURE.md](docs/ARCHITECTURE.md) — Approved Rev 1.1 master blueprint
- [docs/adr/](docs/adr/) — Formal Architecture Decision Records (ADR-0001 through ADR-0007)
- [EMAIL_ALIAS_BACKEND.md](docs/EMAIL_ALIAS_BACKEND.md) — Decoupled `VIV Relay` backend architecture
- [PRIVACY_GUARANTEES.md](docs/PRIVACY_GUARANTEES.md) — Verified guarantees & explicit non-claims
- [THREAT_MODEL.md](docs/THREAT_MODEL.md) — Baseline threat model & high-priority attack surfaces
- [LICENSING_COMPLIANCE.md](docs/LICENSING_COMPLIANCE.md) — SBOM, license obligations, and deferred Widevine policy

## Licensing Notice

Original VIV module licensing is **`PENDING FINAL LEGAL SELECTION`** (recommended: MPL-2.0 or BSD-3-Clause). Third-party obligations are tracked in [LICENSING_COMPLIANCE.md](docs/LICENSING_COMPLIANCE.md).
