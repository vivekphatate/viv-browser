#!/usr/bin/env python3
"""VIV Browser — Safe Phase 0 Chromium sync planner.

Defaults to --dry-run. Refuses to check out Chromium inside OneDrive or when
upstream refs are still marked UNPINNED_VERIFY_BEFORE_SYNC.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    parser = argparse.ArgumentParser(description="Sync pinned Chromium engine for VIV Browser.")
    parser.add_argument("--engine-root", default=None, help="External NTFS NVMe path outside OneDrive.")
    parser.add_argument("--dry-run", action="store_true", default=True, help="Print planned actions only (default).")
    parser.add_argument("--execute", action="store_true", help="Actually execute sync (requires pinned ref + external builder).")
    args = parser.parse_args()

    cfg = json.loads((ROOT / "viv.config.json").read_text(encoding="utf-8"))
    engine_root = args.engine_root or cfg["paths"]["recommended_external_engine_root"]
    chromium_ref = cfg["upstream"]["chromium_ref"]
    chromium_repo = cfg["upstream"]["chromium_repo"]

    print("=== VIV Browser Engine Sync Plan ===")
    print(f"Repo root    : {ROOT}")
    print(f"Engine root  : {engine_root}")
    print(f"Chromium ref : {chromium_ref}")
    print(f"Chromium repo: {chromium_repo}")
    print(f"Widevine     : {'DEFERRED (disabled)' if cfg['deferred']['widevine_cdm'] else 'enabled'}")

    if "onedrive" in engine_root.lower():
        print("[FAIL] Refusing to place Chromium checkout inside OneDrive.", file=sys.stderr)
        return 1

    if not args.execute:
        print("[DRY-RUN] Planned steps on dedicated builder:")
        print(f"  1. Ensure depot_tools is on PATH and fetch Chromium at {chromium_ref} into {engine_root}")
        print(f"  2. Overlay VIV sources from {ROOT / 'src/viv'} and {ROOT / 'chromium_src'}")
        print(f"  3. Apply minimal diffs from {ROOT / 'patches'} (max {cfg['policy']['max_direct_chromium_patches']})")
        print("  4. Run gn gen with build/args/win11_x64_debug.gn or win11_x64_release.gn")
        return 0

    if chromium_ref.startswith("UNPINNED"):
        print("[FAIL] Cannot execute sync while upstream.chromium_ref is unpinned in viv.config.json.", file=sys.stderr)
        return 1

    print("[BLOCKED] Remote Chromium sync execution is intentionally gated until builder provisioning completes.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
