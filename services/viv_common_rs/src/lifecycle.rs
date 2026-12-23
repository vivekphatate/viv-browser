//! Explicit service lifecycle state machine aligned with `viv.common.mojom::ServiceState`.

use crate::error::{ErrorCode, VivError, VivResult};
use crate::types::{ProtocolVersion, ServiceId};
use serde::{Deserialize, Serialize};

/// Lifecycle state synchronized with `viv.common.mojom::ServiceState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u32)]
pub enum ServiceState {
    /// Unspecified or unrecognized state.
    Unknown = 0,
    /// Service constructed but not yet initialized.
    Uninitialized = 1,
    /// Initialization in progress.
    Initializing = 2,
    /// Fully operational with verified real backend.
    Ready = 3,
    /// Partially operational (must report reason honestly).
    Degraded = 4,
    /// Real backend missing/unintegrated or prerequisite unmet.
    Unavailable = 5,
    /// Graceful shutdown in progress.
    Stopping = 6,
    /// Cleanly shut down.
    Stopped = 7,
    /// Unrecoverable error occurred.
    Failed = 8,
}

/// Snapshot describing a service's honest runtime status and protocol version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceStatus {
    /// Canonical service identifier.
    pub service_id: ServiceId,
    /// Semantic version of the service crate.
    pub service_version: String,
    /// Supported IPC protocol version.
    pub protocol: ProtocolVersion,
    /// Current lifecycle state.
    pub state: ServiceState,
    /// Optional structured error explaining `Unavailable`, `Degraded`, or `Failed`.
    pub last_error: Option<VivError>,
}

/// Strictly validated finite-state controller guarding service lifecycle transitions.
#[derive(Debug, Clone)]
pub struct LifecycleController {
    service_id: ServiceId,
    service_version: String,
    state: ServiceState,
    last_error: Option<VivError>,
}

impl LifecycleController {
    /// Creates a new controller starting in `ServiceState::Uninitialized`.
    pub fn new(service_id: ServiceId, service_version: impl Into<String>) -> Self {
        Self {
            service_id,
            service_version: service_version.into(),
            state: ServiceState::Uninitialized,
            last_error: None,
        }
    }

    /// Returns the current lifecycle state.
    pub fn state(&self) -> ServiceState {
        self.state
    }

    /// Returns an honest snapshot of service status.
    pub fn status(&self) -> ServiceStatus {
        ServiceStatus {
            service_id: self.service_id,
            service_version: self.service_version.clone(),
            protocol: ProtocolVersion::CURRENT,
            state: self.state,
            last_error: self.last_error.clone(),
        }
    }

    /// Performs a validated state transition.
    pub fn transition_to(&mut self, next: ServiceState, error: Option<VivError>) -> VivResult<()> {
        let allowed = matches!(
            (self.state, next),
            (ServiceState::Uninitialized, ServiceState::Initializing)
                | (ServiceState::Initializing, ServiceState::Ready)
                | (ServiceState::Initializing, ServiceState::Degraded)
                | (ServiceState::Initializing, ServiceState::Unavailable)
                | (ServiceState::Initializing, ServiceState::Failed)
                | (ServiceState::Ready, ServiceState::Degraded)
                | (ServiceState::Ready, ServiceState::Stopping)
                | (ServiceState::Ready, ServiceState::Failed)
                | (ServiceState::Degraded, ServiceState::Ready)
                | (ServiceState::Degraded, ServiceState::Stopping)
                | (ServiceState::Degraded, ServiceState::Failed)
                | (ServiceState::Unavailable, ServiceState::Stopping)
                | (ServiceState::Unavailable, ServiceState::Initializing)
                | (ServiceState::Failed, ServiceState::Stopping)
                | (ServiceState::Stopping, ServiceState::Stopped)
        );

        if !allowed {
            return Err(VivError::new(
                ErrorCode::InvalidLifecycleTransition,
                format!(
                    "service '{}' cannot transition from {:?} to {:?}",
                    self.service_id, self.state, next
                ),
            )
            .with_field("service_state"));
        }

        self.state = next;
        self.last_error = error;
        Ok(())
    }
}

/// Common lifecycle contract implemented by every isolated VIV Rust service.
pub trait ServiceLifecycle {
    /// Initializes the service and validates prerequisites.
    fn initialize(&mut self) -> VivResult<ServiceStatus>;

    /// Returns the service's current honest runtime status.
    fn status(&self) -> ServiceStatus;

    /// Performs graceful shutdown and releases resources.
    fn shutdown(&mut self) -> VivResult<ServiceState>;
}
