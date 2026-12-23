//! Integration contract tests for `viv_shield`.

use std::sync::Arc;
use viv_common_rs::{
    ContainerId, ErrorCode, RingBufferSink, ServiceLifecycle, ServiceState, TabId, VivResult,
};
use viv_shield::{
    FilterAction, FilterDecision, FilterEngine, FilterListMetadata, RequestMeta, ResourceType,
    ShieldService, UnintegratedFilterEngine, MAX_URL_LEN,
};

fn sample_meta(url: &str) -> RequestMeta {
    RequestMeta {
        url: url.to_owned(),
        first_party_url: "https://example.com/".to_owned(),
        resource_type: ResourceType::Script,
        tab_id: TabId(1),
        container_id: ContainerId::parse("default").unwrap(),
        is_tor_context: false,
    }
}

#[test]
fn unintegrated_shield_reports_unavailable_honestly() {
    let sink = Arc::new(RingBufferSink::new(16));
    let mut svc = ShieldService::new(UnintegratedFilterEngine, sink.clone());

    let status = svc.initialize().unwrap();
    assert_eq!(status.state, ServiceState::Unavailable);
    assert_eq!(
        status.last_error.as_ref().unwrap().code,
        ErrorCode::EngineNotIntegrated
    );

    let (decision, err) = svc.evaluate_request(&sample_meta("https://tracker.example/ad.js"));
    assert_eq!(decision.action, FilterAction::EngineNotIntegrated);
    assert_eq!(err.unwrap().code, ErrorCode::EngineNotIntegrated);

    assert_eq!(svc.shutdown().unwrap(), ServiceState::Stopped);
    assert!(sink.snapshot().len() >= 2);
}

#[test]
fn rejects_malformed_and_oversized_urls() {
    let sink = Arc::new(RingBufferSink::new(8));
    let mut svc = ShieldService::new(UnintegratedFilterEngine, sink);
    svc.initialize().unwrap();

    let (_, err_ctrl) = svc.evaluate_request(&sample_meta("https://example.com/\nfoo"));
    assert_eq!(err_ctrl.unwrap().code, ErrorCode::InvalidInput);

    let long_url = format!("https://example.com/{}", "a".repeat(MAX_URL_LEN));
    let (_, err_len) = svc.evaluate_request(&sample_meta(&long_url));
    assert_eq!(err_len.unwrap().code, ErrorCode::PayloadTooLarge);
}

#[test]
fn rejects_unverified_filter_list_metadata() {
    let meta = FilterListMetadata {
        list_id: "easylist".to_owned(),
        version: "2026.12.23".to_owned(),
        sha256_hex: "0".repeat(64),
        signature_verified: false,
    };
    assert_eq!(
        meta.validate_for_load().unwrap_err().code,
        ErrorCode::PermissionDenied
    );
}

struct TestOnlyStubEngine;

impl FilterEngine for TestOnlyStubEngine {
    fn is_real_engine_integrated(&self) -> bool {
        true
    }

    fn evaluate(&self, _meta: &RequestMeta) -> VivResult<FilterDecision> {
        Ok(FilterDecision {
            action: FilterAction::Allow,
            rule_id: None,
            redirect_target: None,
            reason: "test-only seam verification".to_owned(),
        })
    }
}

#[test]
fn trait_seam_supports_future_real_engine_adapter() {
    let sink = Arc::new(RingBufferSink::new(8));
    let mut svc = ShieldService::new(TestOnlyStubEngine, sink);
    assert_eq!(svc.initialize().unwrap().state, ServiceState::Ready);

    let (decision, err) = svc.evaluate_request(&sample_meta("https://example.com/app.js"));
    assert!(err.is_none());
    assert_eq!(decision.action, FilterAction::Allow);
}
