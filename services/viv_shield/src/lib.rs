//! Phase 1 infrastructure and testable filtering interfaces for `VIV Shield`.
//!
//! # Honest Implementation Status
//! **Advertising and tracker blocking is NOT yet functional in this crate.**
//! No filter engine (`adblock-rust`) is linked in Phase 1. The default
//! [`UnintegratedFilterEngine`] intentionally reports
//! [`FilterAction::EngineNotIntegrated`] and [`viv_common_rs::ErrorCode::EngineNotIntegrated`]
//! so no caller or UI can ever present fabricated blocking behavior.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod engine;
pub mod service;
pub mod types;

pub use engine::{FilterEngine, UnintegratedFilterEngine};
pub use service::ShieldService;
pub use types::{
    FilterAction, FilterDecision, FilterListMetadata, RequestMeta, ResourceType, MAX_URL_LEN,
};
