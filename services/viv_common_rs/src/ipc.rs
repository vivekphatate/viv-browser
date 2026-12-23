//! Bounded, versioned IPC serialization envelope matching `viv.common.mojom` v1.0.

use crate::error::{ErrorCode, VivError, VivResult};
use crate::types::ProtocolVersion;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

/// Major protocol version synchronized with `viv.common.mojom::kProtocolMajor`.
pub const PROTOCOL_MAJOR: u32 = 1;
/// Minor protocol version synchronized with `viv.common.mojom::kProtocolMinor`.
pub const PROTOCOL_MINOR: u32 = 0;
/// Hard maximum envelope size (`1 MiB`) matching `viv.common.mojom::kMaxFrameBytes`.
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// Versioned envelope wrapping messages exchanged across trust boundaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpcEnvelope<T> {
    /// Sender protocol major version.
    pub protocol_major: u32,
    /// Sender protocol minor version.
    pub protocol_minor: u32,
    /// Caller-assigned correlation ID.
    pub request_id: u64,
    /// Typed payload body.
    pub payload: T,
}

impl<T> IpcEnvelope<T> {
    /// Wraps a payload with the current protocol version (`1.0`).
    pub fn new(request_id: u64, payload: T) -> Self {
        Self {
            protocol_major: PROTOCOL_MAJOR,
            protocol_minor: PROTOCOL_MINOR,
            request_id,
            payload,
        }
    }

    /// Returns the envelope's declared protocol version.
    pub fn protocol_version(&self) -> ProtocolVersion {
        ProtocolVersion {
            major: self.protocol_major,
            minor: self.protocol_minor,
        }
    }
}

/// Serializes an envelope to UTF-8 JSON bytes while enforcing `max_bytes` (capped at `MAX_FRAME_BYTES`).
pub fn encode_bounded<T: Serialize>(
    envelope: &IpcEnvelope<T>,
    max_bytes: usize,
) -> VivResult<Vec<u8>> {
    let limit = max_bytes.min(MAX_FRAME_BYTES);
    let bytes = serde_json::to_vec(envelope).map_err(|err| {
        VivError::new(
            ErrorCode::SerializationError,
            format!("failed to serialize IPC envelope: {err}"),
        )
    })?;
    if bytes.len() > limit {
        return Err(VivError::new(
            ErrorCode::PayloadTooLarge,
            format!("IPC frame size {} exceeds limit {}", bytes.len(), limit),
        )
        .with_field("ipc_frame"));
    }
    Ok(bytes)
}

/// Deserializes an envelope strictly enforcing `max_bytes` and protocol major compatibility.
pub fn decode_bounded<T: DeserializeOwned>(
    frame: &[u8],
    max_bytes: usize,
) -> VivResult<IpcEnvelope<T>> {
    let limit = max_bytes.min(MAX_FRAME_BYTES);
    if frame.is_empty() {
        return Err(
            VivError::new(ErrorCode::InvalidInput, "IPC frame cannot be empty")
                .with_field("ipc_frame"),
        );
    }
    if frame.len() > limit {
        return Err(VivError::new(
            ErrorCode::PayloadTooLarge,
            format!("IPC frame size {} exceeds limit {}", frame.len(), limit),
        )
        .with_field("ipc_frame"));
    }
    let env: IpcEnvelope<T> = serde_json::from_slice(frame).map_err(|err| {
        VivError::new(
            ErrorCode::SerializationError,
            format!("failed to parse IPC envelope: {err}"),
        )
        .with_field("ipc_frame")
    })?;
    if env.protocol_major != PROTOCOL_MAJOR {
        return Err(VivError::new(
            ErrorCode::SerializationError,
            format!(
                "incompatible IPC protocol major version: expected {PROTOCOL_MAJOR}, got {}",
                env.protocol_major
            ),
        )
        .with_field("protocol_major"));
    }
    Ok(env)
}
