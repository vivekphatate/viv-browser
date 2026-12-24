# `viv_sanitizer` (Phase 2C — Pure-Rust HTML/DOM Stripper & Prompt-Injection Defense)

Pure-Rust, zero-`unsafe` (`#![forbid(unsafe_code)]`), zero-external-dependency (beyond `viv_common_rs`) sanitizer preparing untrusted webpage HTML/DOM snapshots for `viv_ai` (`src/viv/mojom/ai.mojom`, `kMaxSanitizedPromptBytes = 65536`).

- Strips non-content/executable subtrees (`script`, `style`, `noscript`, `template`, `iframe`, `svg`, `math`, `head`, `form`, media, etc.) and HTML comments (non-recursive bounded state stack).
- Strips hidden elements (`hidden`, `aria-hidden="true"`, `type="hidden"`, `display:none`, `visibility:hidden|collapse`, `opacity:0`, `font-size:0`/`<=1px`, off-screen offsets, `clip`/`clip-path`, zero-size overflow-hidden boxes, transparent text, and same-color/white-on-white inline CSS — with CSS comment stripping and HTML entity decoding).
- Strips zero-width, bidi override/isolate, Unicode Tag (`U+E0000..=U+E007F`), and disallowed control characters.
- Neutralizes fake markdown links/images and code fences, and drops high-signal prompt-injection cue lines.
- Redacts page content in `Debug` output and logs only safe numeric counters in `DiagnosticEvent`.
- **Sandbox note:** OS-level Zero-Network AppContainer and zero-filesystem isolation are enforced by the Windows host launcher (`src/viv/sandbox/`), not by this library crate.
