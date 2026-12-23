//! `VIV Shield` filtering service backed by `adblock-rust` (`0.13.x`) and
//! strict Ed25519 signed filter-list verification.
//!
//! # Fail-Closed Runtime Guarantees
//! - [`AdblockFilterEngine`] starts inactive and reports [`viv_common_rs::ServiceState::Unavailable`]
//!   until at least one Ed25519-verified filter list is loaded.
//! - Signatures are verified with `ed25519_dalek::VerifyingKey::verify_strict` over a
//!   domain-separated canonical framing of metadata header + raw filter-list bytes.
//! - Reloads are atomic and fail-closed: invalid updates leave the prior valid ruleset active.
//! - [`UnintegratedFilterEngine`] remains available for tests and honest unintegrated fallback.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod engine;
pub mod service;
pub mod types;
pub mod verifier;

pub use engine::{
    AdblockFilterEngine, FilterEngine, ShieldCounters, UnintegratedFilterEngine,
    MAX_ALLOWLIST_ENTRIES, MAX_HOST_LEN, MAX_TRACKED_TABS,
};
pub use service::ShieldService;
pub use types::{
    FilterAction, FilterDecision, FilterListMetadata, RequestMeta, ResourceType, MAX_URL_LEN,
};
pub use verifier::{
    canonical_signing_bytes, SignedFilterListBundle, SignedFilterListHeader,
    SignedFilterListVerifier, VerifiedFilterList, DEFAULT_MAX_FILTER_LIST_BYTES,
    ED25519_PUBLIC_KEY_LEN, ED25519_SIGNATURE_LEN, MAX_LIST_ID_LEN, MAX_VERSION_LEN,
};
