# ADR-0007: Windows 11 Primary Target & Split Build Topology

- **Status:** `APPROVED`
- **Date:** 2026-12-23
- **Deciders:** VIV Browser Architecture Review

## Context

Verified local hardware inspection on the primary development laptop shows:
- OS: Windows 11 x64 (`NT 10.0.26300.0`), 12 logical processors
- RAM: 16 GB
- Disk (`C:`): 237.4 GB NTFS total, **40.6 GB free**
- Workspace location: `OneDrive\Documents\viv` (cloud-synced — unsuitable for massive build trees)

Full Chromium checkout and release linking requires **100+ GB free NTFS NVMe** (practically 250–500 GB for symbols/PGO/incremental outputs) and **32–64+ GB RAM** for reliable linking without thrashing/OOM.

## Decision

1. Make **Windows 11 x64** (23H2/24H2+) the **primary development, optimization, and security target** (Mica backdrops, Snap Layouts, modern Hardware-enforced Stack Protection/CET, LPAC defaults).
2. Treat **Windows 10 22H2 x64** as a **separately tested compatibility target** with documented limitations:
   - End-of-support / ESU OS security caveats disclosed clearly to users.
   - Graceful UI fallback (no native Mica backdrop).
   - No guarantee of Windows 11-only hardware security features on legacy hardware.
3. Enforce a **Split Build Topology**:
   - **Local laptop (16 GB / 256 GB):** Docs, ADRs, `src/viv/` and `chromium_src/` editing, patch authoring, Rust services dev (`cargo` — keep `CARGO_TARGET_DIR` outside OneDrive, e.g. `C:\viv-build\cargo`), WebUI dev, unit/script checks.
   - **Dedicated Build Machine / Cloud CI Runner (64+ GB RAM, 500 GB+ NVMe, outside OneDrive):** Full Chromium checkout (`C:\src\viv-engine\`), GN/Ninja compilation, LTO/PGO linking, Fuzzing, Omaha delta packaging, and Azure Trusted Signing.

## Consequences

- **Positive:** Prevents wasted days trying to compile Chromium on an undersized disk/RAM laptop or corrupting builds via OneDrive sync locks; sets honest Windows 10 support expectations.
- **Negative:** Requires provisioning either a dedicated desktop workstation or cloud CI budget (with `sccache`/remote caching) before Phase 0 full-binary compilation exit gate completes.

## Verification Criteria

- `scripts/check_toolchain.ps1` accurately classifies machine role (`LOCAL_DEV_ONLY` vs. `FULL_CHROMIUM_BUILDER`).
- CI pipeline produces signed binaries tested independently on Windows 11 x64 (primary) and Windows 10 22H2 x64 (compat) VMs.
