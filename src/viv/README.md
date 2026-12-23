# `src/viv/` — Primary VIV C++ Core & Native Shell

Preferred implementation tier per **ADR-0001** and **ADR-0002**. Contains all VIV-owned C++ code:
- `app/`: entry point, branding, Windows manifest, icons
- `browser/`: Broker core, `containers` (Ghost), `ledger`, `shield`, `conduit`, `vault`, `ai`, `policy`
- `mojom/`: strongly typed audited Mojo IPC contracts
- `sandbox/`: Windows AppContainer / LPAC policy profiles
- `ui/`: Chromium Views shell, Obsidian Precision theme, Windows 11 Mica (+ Win10 fallback)
