//! Bounds and configuration options for `viv_sanitizer`.
//!
//! [`MAX_SANITIZED_PROMPT_BYTES`] matches `kMaxSanitizedPromptBytes` in
//! `src/viv/mojom/ai.mojom` v1.0 (64 KiB).

use viv_common_rs::{ErrorCode, VivError, VivResult};

/// Maximum raw HTML/DOM input size accepted (2 MiB).
pub const MAX_RAW_HTML_BYTES: usize = 2 * 1024 * 1024;

/// Maximum sanitized plain-text output size aligned with `viv.ai.mojom::kMaxSanitizedPromptBytes`.
pub const MAX_SANITIZED_PROMPT_BYTES: usize = 65_536;

/// Maximum tracked DOM element nesting depth (guards against deeply nested tag DoS).
pub const MAX_DOM_DEPTH: usize = 128;

/// Maximum byte length scanned inside a single HTML tag or comment header.
pub const MAX_TAG_BYTES: usize = 8192;

/// Maximum byte length of a single HTML character reference (`&...;`).
pub const MAX_ENTITY_BYTES: usize = 16;

/// Configuration controlling sanitization bounds and defense layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SanitizeOptions {
    /// Maximum accepted raw input byte length (`1..=MAX_RAW_HTML_BYTES`).
    pub max_raw_bytes: usize,
    /// Maximum emitted UTF-8 output byte length (`1..=MAX_SANITIZED_PROMPT_BYTES`).
    pub max_output_bytes: usize,
    /// Remove lines containing high-signal imperative prompt-injection cues.
    pub strip_prompt_injection_cues: bool,
    /// Neutralize fake markdown links (`[text](url)`) and images (`![alt](url)`).
    pub neutralize_markdown_links: bool,
    /// Neutralize markdown code fences (```` ``` ```` / `~~~`) so content cannot escape delimiters.
    pub neutralize_code_fences: bool,
}

impl Default for SanitizeOptions {
    fn default() -> Self {
        Self {
            max_raw_bytes: MAX_RAW_HTML_BYTES,
            max_output_bytes: MAX_SANITIZED_PROMPT_BYTES,
            strip_prompt_injection_cues: true,
            neutralize_markdown_links: true,
            neutralize_code_fences: true,
        }
    }
}

impl SanitizeOptions {
    /// Validates option bounds fail-closed.
    pub fn validate(&self) -> VivResult<()> {
        if self.max_raw_bytes == 0 || self.max_raw_bytes > MAX_RAW_HTML_BYTES {
            return Err(VivError::new(
                ErrorCode::ConfigInvalid,
                format!("max_raw_bytes must be between 1 and {MAX_RAW_HTML_BYTES}"),
            )
            .with_field("max_raw_bytes"));
        }
        if self.max_output_bytes == 0 || self.max_output_bytes > MAX_SANITIZED_PROMPT_BYTES {
            return Err(VivError::new(
                ErrorCode::ConfigInvalid,
                format!("max_output_bytes must be between 1 and {MAX_SANITIZED_PROMPT_BYTES}"),
            )
            .with_field("max_output_bytes"));
        }
        Ok(())
    }
}
