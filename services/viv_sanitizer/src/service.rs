//! Lifecycle-managed `VIV Sanitizer` service wrapper aligned with ADR-0004 & ADR-0005.
//!
//! # Sandbox Boundary Note
//! This crate implements the pure-Rust parsing, stripping, and prompt-injection defense
//! core only. OS-level Zero-Network AppContainer enforcement and zero-filesystem token
//! restriction are enforced by the Windows service host launcher (`src/viv/sandbox/`).

use crate::html::sanitize_html;
use crate::limits::SanitizeOptions;
use crate::types::{RawDocument, SanitizedOutput};
use std::sync::Arc;
use viv_common_rs::{
    DiagnosticEvent, DiagnosticLevel, DiagnosticSink, ErrorCode, LifecycleController, ServiceId,
    ServiceLifecycle, ServiceState, ServiceStatus, VivError, VivResult,
};

/// Isolated lifecycle-managed HTML/DOM sanitization service preparing text for `viv_ai`.
pub struct SanitizerService {
    lifecycle: LifecycleController,
    options: SanitizeOptions,
    diagnostics: Arc<dyn DiagnosticSink>,
}

impl SanitizerService {
    /// Constructs a new `SanitizerService` in `ServiceState::Uninitialized`.
    pub fn new(options: SanitizeOptions, diagnostics: Arc<dyn DiagnosticSink>) -> VivResult<Self> {
        options.validate()?;
        Ok(Self {
            lifecycle: LifecycleController::new(ServiceId::Sanitizer, env!("CARGO_PKG_VERSION")),
            options,
            diagnostics,
        })
    }

    /// Returns the active validated [`SanitizeOptions`].
    pub fn options(&self) -> SanitizeOptions {
        self.options
    }

    /// Sanitizes an untrusted [`RawDocument`] into bounded plain text suitable for `viv_ai`.
    ///
    /// Fails closed if the service is not in `ServiceState::Ready` or if bounds are violated.
    /// Diagnostics record numeric counts only — never raw HTML or extracted text.
    pub fn sanitize(&self, doc: &RawDocument) -> VivResult<SanitizedOutput> {
        if self.lifecycle.state() != ServiceState::Ready {
            return Err(VivError::new(
                ErrorCode::InvalidLifecycleTransition,
                format!(
                    "sanitizer service is not ready (state: {:?})",
                    self.lifecycle.state()
                ),
            )
            .with_field("service_state"));
        }

        let result = sanitize_html(&doc.html, &self.options);
        match &result {
            Ok(out) => {
                let r = out.report;
                self.diagnostics.record(DiagnosticEvent::new(
                    ServiceId::Sanitizer,
                    DiagnosticLevel::Info,
                    "sanitizer.ok",
                    format!(
                        "raw={} out={} truncated={} blocks={} hidden={} comments={} invis={} cues={} md={}",
                        r.raw_bytes,
                        r.output_bytes,
                        r.truncated,
                        r.stripped_non_content_blocks,
                        r.stripped_hidden_elements,
                        r.stripped_comments,
                        r.stripped_invisible_chars,
                        r.stripped_prompt_injection_cues,
                        r.neutralized_markdown_constructs
                    ),
                ));
            }
            Err(err) => {
                self.diagnostics.record(DiagnosticEvent::new(
                    ServiceId::Sanitizer,
                    DiagnosticLevel::Warn,
                    "sanitizer.rejected",
                    format!("error_code={:?}", err.code),
                ));
            }
        }
        result
    }
}

impl ServiceLifecycle for SanitizerService {
    fn initialize(&mut self) -> VivResult<ServiceStatus> {
        self.lifecycle
            .transition_to(ServiceState::Initializing, None)?;
        self.options.validate()?;
        self.lifecycle.transition_to(ServiceState::Ready, None)?;
        self.diagnostics.record(DiagnosticEvent::new(
            ServiceId::Sanitizer,
            DiagnosticLevel::Info,
            "sanitizer.init",
            "pure-Rust HTML/DOM sanitizer initialized",
        ));
        Ok(self.lifecycle.status())
    }

    fn status(&self) -> ServiceStatus {
        self.lifecycle.status()
    }

    fn shutdown(&mut self) -> VivResult<ServiceState> {
        self.lifecycle.transition_to(ServiceState::Stopping, None)?;
        self.lifecycle.transition_to(ServiceState::Stopped, None)?;
        self.diagnostics.record(DiagnosticEvent::new(
            ServiceId::Sanitizer,
            DiagnosticLevel::Info,
            "sanitizer.shutdown",
            "service stopped cleanly",
        ));
        Ok(self.lifecycle.state())
    }
}
