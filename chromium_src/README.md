# `chromium_src/` — Compile-Time File Shadowing Layer

Secondary override tier per **ADR-0001**. Mirrors upstream Chromium relative paths (e.g., `chromium_src/chrome/browser/profiles/profile.h`) so headers/sources can be extended via preprocessor hooks or subclass wrappers without brittle `.patch` line conflicts during 4-week milestone rebases.

No Chromium engine files are duplicated here during Phase 0.
