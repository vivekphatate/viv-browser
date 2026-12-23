//! Lifecycle-managed `VIV Shield` service shell wrapping a [`FilterEngine`].

use crate::engine::FilterEngine;
use crate::types::{FilterAction, FilterDecision, RequestMeta};
use std::sync::Arc;
use viv_common_rs::{
    DiagnosticEvent, DiagnosticLevel, DiagnosticSink, ErrorCode, LifecycleController, ServiceId,
    ServiceLifecycle, ServiceState, ServiceStatus, VivError, VivResult,
};

/// Isolated service container managing lifecycle, validation, and diagnostics for `VIV Shield`.
pub struct ShieldService<E: FilterEngine> {
    lifecycle: LifecycleController,
    engine: E,
    diagnostics: Arc<dyn DiagnosticSink>,
}

impl<E: FilterEngine> ShieldService<E> {
    /// Constructs a new `ShieldService` in `ServiceState::Uninitialized`.
    pub fn new(engine: E, diagnostics: Arc<dyn DiagnosticSink>) -> Self {
        Self {
            lifecycle: LifecycleController::new(ServiceId::Shield, env!("CARGO_PKG_VERSION")),
            engine,
            diagnostics,
        }
    }

    /// Returns a shared reference to the underlying [`FilterEngine`].
    pub fn engine(&self) -> &E {
        &self.engine
    }

    /// Returns a mutable reference to the underlying [`FilterEngine`].
    pub fn engine_mut(&mut self) -> &mut E {
        &mut self.engine
    }

    /// Validates input bounds and delegates request evaluation to the underlying engine.
    ///
    /// Returns [`ErrorCode::EngineNotIntegrated`] and an explicit
    /// [`FilterAction::EngineNotIntegrated`] decision when no verified engine is active.
    pub fn evaluate_request(&self, meta: &RequestMeta) -> (FilterDecision, Option<VivError>) {
        if let Err(err) = meta.validate() {
            self.diagnostics.record(DiagnosticEvent::new(
                ServiceId::Shield,
                DiagnosticLevel::Warn,
                "shield.invalid_request",
                err.to_string(),
            ));
            return (
                FilterDecision {
                    action: FilterAction::Indeterminate,
                    rule_id: None,
                    redirect_target: None,
                    reason: "request metadata validation failed".to_owned(),
                },
                Some(err),
            );
        }

        match self.lifecycle.state() {
            ServiceState::Ready => match self.engine.evaluate(meta) {
                Ok(decision) => (decision, None),
                Err(err) => (
                    FilterDecision {
                        action: FilterAction::Indeterminate,
                        rule_id: None,
                        redirect_target: None,
                        reason: "filtering engine returned an error".to_owned(),
                    },
                    Some(err),
                ),
            },
            ServiceState::Unavailable => (
                FilterDecision {
                    action: FilterAction::EngineNotIntegrated,
                    rule_id: None,
                    redirect_target: None,
                    reason: "no verified filtering engine is active".to_owned(),
                },
                Some(VivError::new(
                    ErrorCode::EngineNotIntegrated,
                    "viv_shield is unavailable until a signature-verified filter list is loaded",
                )),
            ),
            other => (
                FilterDecision {
                    action: FilterAction::Indeterminate,
                    rule_id: None,
                    redirect_target: None,
                    reason: format!("service not ready (state: {other:?})"),
                },
                Some(VivError::new(
                    ErrorCode::InvalidLifecycleTransition,
                    "service must be initialized before evaluation",
                )),
            ),
        }
    }
}

impl<E: FilterEngine> ServiceLifecycle for ShieldService<E> {
    fn initialize(&mut self) -> VivResult<ServiceStatus> {
        self.lifecycle
            .transition_to(ServiceState::Initializing, None)?;

        if self.engine.is_real_engine_integrated() {
            self.lifecycle.transition_to(ServiceState::Ready, None)?;
            self.diagnostics.record(DiagnosticEvent::new(
                ServiceId::Shield,
                DiagnosticLevel::Info,
                "shield.init",
                "initialized with active verified filtering engine",
            ));
        } else {
            let err = VivError::new(
                ErrorCode::EngineNotIntegrated,
                "no verified filtering engine or signed filter list is active",
            );
            self.lifecycle
                .transition_to(ServiceState::Unavailable, Some(err))?;
            self.diagnostics.record(DiagnosticEvent::new(
                ServiceId::Shield,
                DiagnosticLevel::Warn,
                "shield.init",
                "initialized in Unavailable state (no verified filtering engine active)",
            ));
        }
        Ok(self.lifecycle.status())
    }

    fn status(&self) -> ServiceStatus {
        self.lifecycle.status()
    }

    fn shutdown(&mut self) -> VivResult<ServiceState> {
        self.lifecycle.transition_to(ServiceState::Stopping, None)?;
        self.lifecycle.transition_to(ServiceState::Stopped, None)?;
        self.diagnostics.record(DiagnosticEvent::new(
            ServiceId::Shield,
            DiagnosticLevel::Info,
            "shield.shutdown",
            "service stopped cleanly",
        ));
        Ok(self.lifecycle.state())
    }
}
