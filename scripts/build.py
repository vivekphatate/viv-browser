#!/usr/bin/env python3
"""VIV Browser — Safe Phase 0 Build Planner & GN Arg Validator."""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

TARGETS = {
    "win11_x64_debug": "build/args/win11_x64_debug.gn",
    "win11_x64_release": "build/args/win11_x64_release.gn",
    "win10_22h2_compat": "build/args/win10_22h2_compat.gn",
}


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate and invoke VIV Browser build targets.")
    parser.add_argument("--target", choices=sorted(TARGETS.keys()), default="win11_x64_debug")
    parser.add_argument("--dry-run", action="store_true", default=True)
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args()

    cfg = json.loads((ROOT / "viv.config.json").read_text(encoding="utf-8"))
    gn_args_path = ROOT / TARGETS[args.target]
    out_dir = Path(cfg["paths"]["recommended_gn_out_root"]) / args.target

    if not gn_args_path.is_file():
        print(f"[FAIL] Missing GN args file: {gn_args_path}", file=sys.stderr)
        return 1

    print("=== VIV Browser Build Plan ===")
    print(f"Target       : {args.target}")
    print(f"GN args file : {gn_args_path}")
    print(f"Output dir   : {out_dir}")
    print(f"gn on PATH   : {'yes' if shutil.which('gn') else 'no'}")
    print(f"ninja on PATH: {'yes' if shutil.which('ninja') else 'no'}")

    if not args.execute:
        print("[DRY-RUN] Validation passed. Commands to run on FULL_CHROMIUM_BUILDER:")
        print(f"  gn gen \"{out_dir}\" --args-file=\"{gn_args_path}\"")
        print(f"  autoninja -C \"{out_dir}\" chrome")
        return 0

    for tool in ("gn", "ninja"):
        if not shutil.which(tool):
            print(f"[FAIL] Required builder tool missing: {tool}. Run scripts/check_toolchain.ps1.", file=sys.stderr)
            return 1

    engine_src = Path(cfg["paths"]["recommended_external_engine_root"]) / "src"
    if not engine_src.is_dir():
        print(f"[FAIL] Chromium source tree not found at {engine_src}. Run sync on builder first.", file=sys.stderr)
        return 1

    print("[BLOCKED] Full build invocation waits for Phase 1 //viv/BUILD.gn target hookup.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
