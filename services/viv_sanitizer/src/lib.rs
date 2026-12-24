//! `VIV Sanitizer` pure-Rust zero-`unsafe` HTML/DOM stripper and prompt-injection defense.
//!
//! Aligned with:
//! - `docs/ARCHITECTURE.md` (§4.5, §5.1–§5.4, §10): strips executable/non-content elements,
//!   hidden CSS text (including white-on-white), invisible/zero-width/tag Unicode chars,
//!   fake markdown links/code fences, and prompt-injection cues before feeding `viv_ai`.
//! - `docs/THREAT_MODEL.md` (Adversary A3): mitigates prompt-injected webpages targeting AI.
//! - `src/viv/mojom/ai.mojom` (`kMaxSanitizedPromptBytes = 65536`): enforces the 64 KiB cap.
//! - `ADR-0004` & `ADR-0005`: pure-Rust logic only; OS Zero-Net AppContainer isolation and
//!   zero-filesystem token restriction are enforced by the Windows host launcher.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod css;
pub mod html;
pub mod limits;
pub mod service;
pub mod text;
pub mod types;

pub use html::sanitize_html;
pub use limits::{
    SanitizeOptions, MAX_DOM_DEPTH, MAX_ENTITY_BYTES, MAX_RAW_HTML_BYTES,
    MAX_SANITIZED_PROMPT_BYTES, MAX_TAG_BYTES,
};
pub use service::SanitizerService;
pub use types::{RawDocument, SanitizationReport, SanitizedOutput};
