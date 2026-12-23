//! Shared infrastructure primitives for VIV Browser's isolated Rust services.
//!
//! This crate enforces:
//! - Zero `unsafe` code (`#![forbid(unsafe_code)]`)
//! - Strict input & configuration validation aligned with approved ADRs
//! - Bounded serialization envelopes matching `src/viv/mojom/common.mojom` v1.0
//! - Zero-telemetry, strictly local diagnostic event recording
//! - Redacted, zeroized wrappers for sensitive byte buffers

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod config;
pub mod diagnostics;
pub mod error;
pub mod ipc;
pub mod lifecycle;
pub mod secret;
pub mod types;

pub use config::{
    validate_build_path_outside_onedrive, BuildRequirements, DeferredFeatures, LocalDevSpec,
    PathsConfig, PolicyConfig, UpstreamConfig, VivConfig,
};
pub use diagnostics::{DiagnosticEvent, DiagnosticLevel, DiagnosticSink, NullSink, RingBufferSink};
pub use error::{ErrorCode, VivError, VivResult};
pub use ipc::{
    decode_bounded, encode_bounded, IpcEnvelope, MAX_FRAME_BYTES, PROTOCOL_MAJOR, PROTOCOL_MINOR,
};
pub use lifecycle::{LifecycleController, ServiceLifecycle, ServiceState, ServiceStatus};
pub use secret::SecretBytes;
pub use types::{
    ContainerId, ProtocolVersion, ServiceId, TabId, VerifiedOrigin, WindowsTargetTier,
};
