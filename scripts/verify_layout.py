#!/usr/bin/env python3
"""VIV Browser — Phase 0 repository layout, ADR, and policy gate verifier."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

REQUIRED_DIRS = [
    "docs/adr",
    "build/args",
    "patches/net-stack",
    "patches/blink-farbling",
    "patches/privacy-degoogle",
    "chromium_src",
    "src/viv/app",
    "src/viv/browser",
    "src/viv/mojom",
    "src/viv/sandbox",
    "src/viv/ui",
    "services/viv_shield",
    "services/viv_vault",
    "services/viv_sanitizer",
    "services/viv_ai",
    "services/viv_conduit",
    "services/viv_common_rs",
    "webui/shared",
    "relay-backend",
    "scripts",
    "tests/unit",
    "tests/integration",
    "tests/security",
    "tests/fingerprinting",
    "tests/e2e",
    "tests/fuzz",
]

REQUIRED_FILES = [
    "README.md",
    "viv.config.json",
    "Cargo.toml",
    ".gitignore",
    "docs/ARCHITECTURE.md",
    "docs/EMAIL_ALIAS_BACKEND.md",
    "docs/PRIVACY_GUARANTEES.md",
    "docs/THREAT_MODEL.md",
    "docs/LICENSING_COMPLIANCE.md",
    "docs/adr/README.md",
    "docs/adr/ADR-0001-chromium-stable-foundation.md",
    "docs/adr/ADR-0002-cpp-core-rust-services.md",
    "docs/adr/ADR-0003-arti-tor-client.md",
    "docs/adr/ADR-0004-offline-onnx-local-ai.md",
    "docs/adr/ADR-0005-modular-process-isolation.md",
    "docs/adr/ADR-0006-viv-relay-email-alias-backend.md",
    "docs/adr/ADR-0007-windows-target-and-build-topology.md",
    "build/args/win11_x64_debug.gn",
    "build/args/win11_x64_release.gn",
    "build/args/win10_22h2_compat.gn",
    "patches/README.md",
    "scripts/check_toolchain.ps1",
    "scripts/sync.py",
    "scripts/build.py",
]


def main() -> int:
    errors: list[str] = []

    for d in REQUIRED_DIRS:
        if not (ROOT / d).is_dir():
            errors.append(f"Missing directory: {d}")

    for f in REQUIRED_FILES:
        if not (ROOT / f).is_file():
            errors.append(f"Missing file: {f}")

    cfg_path = ROOT / "viv.config.json"
    cfg: dict = {}
    if cfg_path.is_file():
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        policy = cfg.get("policy", {})
        if policy.get("allow_webview_wrapper") is not False:
            errors.append("Policy violation: allow_webview_wrapper must be false.")
        if policy.get("claim_tor_browser_parity") is not False:
            errors.append("Policy violation: claim_tor_browser_parity must be false.")
        if policy.get("enforce_zero_telemetry_gate") is not True:
            errors.append("Policy violation: enforce_zero_telemetry_gate must be true.")
        if cfg.get("deferred", {}).get("widevine_cdm") is not True:
            errors.append("Policy violation: widevine_cdm must remain deferred until licensed.")
        if cfg.get("primary_target") != "win11_x64":
            errors.append("Target mismatch: primary_target must be win11_x64.")

        max_patches = int(policy.get("max_direct_chromium_patches", 150))
        patch_files = list((ROOT / "patches").rglob("*.patch"))
        if len(patch_files) > max_patches:
            errors.append(f"Patch budget exceeded: {len(patch_files)} > {max_patches}")
        else:
            print(f"[OK] Patch budget: {len(patch_files)} / {max_patches} direct .patch files")

    if errors:
        for e in errors:
            print(f"[FAIL] {e}")
        return 1

    print(f"[OK] Verified {len(REQUIRED_DIRS)} directories and {len(REQUIRED_FILES)} core files.")
    print(f"[OK] Architecture Rev {cfg.get('architecture_revision')} policy invariants satisfied.")
    print(f"[OK] Primary target: {cfg.get('primary_target')} | Compat: {cfg.get('compatibility_targets')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
