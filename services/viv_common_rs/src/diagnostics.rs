//! Zero-telemetry, strictly local diagnostic logging interfaces.
//!
//! No network transport exists in this module by design.

use crate::types::ServiceId;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::Mutex;

/// Maximum characters allowed per diagnostic message.
pub const MAX_DIAGNOSTIC_MESSAGE_LEN: usize = 512;

/// Local diagnostic severity level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DiagnosticLevel {
    /// Verbose local developer trace.
    Trace,
    /// Debug event for local diagnostics.
    Debug,
    /// Informational lifecycle event.
    Info,
    /// Recoverable anomaly or degraded state.
    Warn,
    /// Hard failure or policy rejection.
    Error,
}

/// Structured, strictly local diagnostic event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticEvent {
    /// Originating service identifier.
    pub service_id: ServiceId,
    /// Severity level.
    pub level: DiagnosticLevel,
    /// Stable short event tag (e.g., `shield.init`).
    pub event_code: String,
    /// Bounded, redacted human-readable message.
    pub message: String,
}

impl DiagnosticEvent {
    /// Creates a bounded diagnostic event and scrubs obvious secret markers.
    pub fn new(
        service_id: ServiceId,
        level: DiagnosticLevel,
        event_code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        let mut msg = message.into();
        if msg.len() > MAX_DIAGNOSTIC_MESSAGE_LEN {
            msg.truncate(MAX_DIAGNOSTIC_MESSAGE_LEN);
        }
        // Basic defense-in-depth scrub against accidental bearer/password leaks in logs.
        let lower = msg.to_ascii_lowercase();
        if lower.contains("bearer ") || lower.contains("password=") || lower.contains("secret=") {
            msg = "[REDACTED: POTENTIAL SECRET CONTENT]".to_owned();
        }
        Self {
            service_id,
            level,
            event_code: event_code.into(),
            message: msg,
        }
    }
}

/// Sink trait for local-only diagnostic observation (zero telemetry guaranteed).
pub trait DiagnosticSink: Send + Sync {
    /// Records one structured local diagnostic event.
    fn record(&self, event: DiagnosticEvent);
}

/// Discards all diagnostic events (default for strict quiet operation).
#[derive(Debug, Default)]
pub struct NullSink;

impl DiagnosticSink for NullSink {
    fn record(&self, _event: DiagnosticEvent) {}
}

/// Bounded in-memory ring buffer sink suitable for tests and local inspection.
#[derive(Debug)]
pub struct RingBufferSink {
    capacity: usize,
    events: Mutex<VecDeque<DiagnosticEvent>>,
}

impl RingBufferSink {
    /// Creates a ring buffer retaining at most `capacity` most recent events.
    pub fn new(capacity: usize) -> Self {
        let bounded = capacity.max(1);
        Self {
            capacity: bounded,
            events: Mutex::new(VecDeque::with_capacity(bounded)),
        }
    }

    /// Returns a cloned snapshot of retained events in chronological order.
    pub fn snapshot(&self) -> Vec<DiagnosticEvent> {
        self.events
            .lock()
            .map(|guard| guard.iter().cloned().collect())
            .unwrap_or_default()
    }
}

impl DiagnosticSink for RingBufferSink {
    fn record(&self, event: DiagnosticEvent) {
        if let Ok(mut guard) = self.events.lock() {
            if guard.len() == self.capacity {
                guard.pop_front();
            }
            guard.push_back(event);
        }
    }
}
