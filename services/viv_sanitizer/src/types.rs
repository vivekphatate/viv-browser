//! Redacted input/output DTOs and numeric sanitization counters.

use std::fmt;

/// Untrusted raw HTML/DOM snapshot submitted for sanitization.
///
/// `Debug` is strictly redacted so untrusted page content is never leaked into logs.
#[derive(Clone, PartialEq, Eq)]
pub struct RawDocument {
    /// Raw UTF-8 HTML/DOM markup captured from the renderer.
    pub html: String,
}

impl RawDocument {
    /// Wraps untrusted HTML markup for sanitization.
    pub fn new(html: impl Into<String>) -> Self {
        Self { html: html.into() }
    }
}

impl fmt::Debug for RawDocument {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RawDocument([REDACTED; {} bytes])", self.html.len())
    }
}

/// Safe numeric-only summary describing what sanitization stripped or bounded.
///
/// Never stores raw page text, URLs, attributes, or stripped payloads.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SanitizationReport {
    /// Raw input size in bytes.
    pub raw_bytes: usize,
    /// Final sanitized plain-text size in bytes.
    pub output_bytes: usize,
    /// Whether output was truncated to fit `max_output_bytes`.
    pub truncated: bool,
    /// Number of non-content blocks stripped (e.g., `script`, `style`, `svg`, `head`, `iframe`).
    pub stripped_non_content_blocks: u64,
    /// Number of hidden elements stripped (`hidden`, `aria-hidden="true"`, hidden inline CSS).
    pub stripped_hidden_elements: u64,
    /// Number of HTML comments stripped.
    pub stripped_comments: u64,
    /// Number of invisible, zero-width, bidi, Unicode tag, or disallowed control chars removed.
    pub stripped_invisible_chars: u64,
    /// Number of lines/delimiters removed as prompt-injection cues.
    pub stripped_prompt_injection_cues: u64,
    /// Number of fake markdown links, images, or code fences neutralized.
    pub neutralized_markdown_constructs: u64,
    /// Number of elements clamped due to exceeding `MAX_DOM_DEPTH`.
    pub nesting_depth_clamped: u64,
}

/// Bounded plain-text output produced by `viv_sanitizer` for `viv_ai`.
///
/// `Debug` redacts `text` while preserving the safe numeric [`SanitizationReport`].
#[derive(Clone, PartialEq, Eq)]
pub struct SanitizedOutput {
    /// Sanitized plain text bounded by `max_output_bytes` (valid UTF-8).
    pub text: String,
    /// Numeric-only report of sanitization actions taken.
    pub report: SanitizationReport,
}

impl fmt::Debug for SanitizedOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SanitizedOutput")
            .field("text", &format!("[REDACTED; {} bytes]", self.text.len()))
            .field("report", &self.report)
            .finish()
    }
}
