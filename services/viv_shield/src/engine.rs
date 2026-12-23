//! Filtering engine trait seam and honest Phase 1 default implementation.

use crate::types::{FilterAction, FilterDecision, RequestMeta};
use viv_common_rs::{ErrorCode, VivError, VivResult};

/// Abstraction boundary separating `ShieldService` from the real filtering engine.
///
/// Phase 2 will implement this trait using `adblock-rust` behind signed list verification.
pub trait FilterEngine: Send + Sync {
    /// Returns `true` only when a real, verified filtering engine is active.
    fn is_real_engine_integrated(&self) -> bool;

    /// Evaluates a validated request against the active filtering engine.
    fn evaluate(&self, meta: &RequestMeta) -> VivResult<FilterDecision>;
}

/// Default Phase 1 implementation that refuses to fabricate ad/tracker blocking results.
#[derive(Debug, Default)]
pub struct UnintegratedFilterEngine;

impl FilterEngine for UnintegratedFilterEngine {
    fn is_real_engine_integrated(&self) -> bool {
        false
    }

    fn evaluate(&self, _meta: &RequestMeta) -> VivResult<FilterDecision> {
        let _ = FilterAction::EngineNotIntegrated;
        Err(VivError::new(
            ErrorCode::EngineNotIntegrated,
            "adblock-rust is not integrated in Phase 1; filtering is unavailable",
        )
        .with_field("viv_shield.engine"))
    }
}
