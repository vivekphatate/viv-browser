# `patches/` — Last-Resort Chromium Unified Diffs

Policy per **ADR-0001**:
1. Never put code here if it can live in `src/viv/`.
2. Never put code here if it can be shadowed cleanly via `chromium_src/`.
3. Every `.patch` file **must** include a header note specifying:
   - Owner
   - Reason `chromium_src/` cannot achieve the hook
   - Target upstream file & Chromium milestone introduced
   - Exit / removal condition (e.g., upstreamed or refactored)
4. Maximum allowed direct patch count (`viv.config.json`): **`150` files**. `scripts/verify_layout.py` enforces this budget in CI.
