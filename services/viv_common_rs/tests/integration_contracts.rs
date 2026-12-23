//! Integration contract tests for `viv_common_rs`.

use std::path::PathBuf;
use viv_common_rs::{
    decode_bounded, encode_bounded, validate_build_path_outside_onedrive, ContainerId,
    DiagnosticEvent, DiagnosticLevel, DiagnosticSink, ErrorCode, IpcEnvelope, LifecycleController,
    ProtocolVersion, RingBufferSink, SecretBytes, ServiceId, ServiceState, VerifiedOrigin,
    VivConfig, MAX_FRAME_BYTES,
};

#[test]
fn loads_real_repository_viv_config() {
    let cfg_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("viv.config.json");
    let cfg = VivConfig::load_from_path(&cfg_path).expect("viv.config.json must be valid");
    assert_eq!(cfg.primary_target, "win11_x64");
    assert!(!cfg.policy.allow_webview_wrapper);
    assert!(!cfg.policy.claim_tor_browser_parity);
    assert!(cfg.policy.enforce_zero_telemetry_gate);
    assert!(cfg.deferred.widevine_cdm);
}

#[test]
fn rejects_config_violating_policy_invariants() {
    let cfg_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("viv.config.json");
    let raw = std::fs::read_to_string(cfg_path).unwrap();
    let tampered = raw.replace(
        "\"allow_webview_wrapper\": false",
        "\"allow_webview_wrapper\": true",
    );
    let err = VivConfig::parse_and_validate(&tampered).unwrap_err();
    assert_eq!(err.code, ErrorCode::ConfigInvalid);

    let tampered_tor = raw.replace(
        "\"claim_tor_browser_parity\": false",
        "\"claim_tor_browser_parity\": true",
    );
    assert_eq!(
        VivConfig::parse_and_validate(&tampered_tor)
            .unwrap_err()
            .code,
        ErrorCode::ConfigInvalid
    );
}

#[test]
fn rejects_onedrive_build_paths() {
    let err = validate_build_path_outside_onedrive(r"C:\Users\me\OneDrive\engine", "engine_root")
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ConfigInvalid);
    assert!(validate_build_path_outside_onedrive(r"C:\src\viv-engine", "engine_root").is_ok());
}

#[test]
fn validates_origins_and_container_ids() {
    assert!(VerifiedOrigin::parse("https://example.com").is_ok());
    assert!(VerifiedOrigin::parse("https://example.com:8443").is_ok());
    assert!(VerifiedOrigin::parse("viv://shield").is_ok());
    assert_eq!(
        VerifiedOrigin::parse("https://example.com/path")
            .unwrap_err()
            .code,
        ErrorCode::UnauthorizedOrigin
    );
    assert_eq!(
        VerifiedOrigin::parse("javascript:alert(1)")
            .unwrap_err()
            .code,
        ErrorCode::UnauthorizedOrigin
    );

    assert!(ContainerId::parse("work_01-main").is_ok());
    assert_eq!(
        ContainerId::parse("bad space").unwrap_err().code,
        ErrorCode::InvalidInput
    );
}

#[test]
fn enforces_strict_lifecycle_state_machine() {
    let mut ctrl = LifecycleController::new(ServiceId::Shield, "0.1.0");
    assert_eq!(ctrl.state(), ServiceState::Uninitialized);

    // Skipping Initializing -> Ready must be rejected.
    let err = ctrl.transition_to(ServiceState::Ready, None).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidLifecycleTransition);

    ctrl.transition_to(ServiceState::Initializing, None)
        .unwrap();
    ctrl.transition_to(ServiceState::Unavailable, None).unwrap();
    ctrl.transition_to(ServiceState::Stopping, None).unwrap();
    ctrl.transition_to(ServiceState::Stopped, None).unwrap();

    // Stopped cannot jump back to Ready.
    let err = ctrl.transition_to(ServiceState::Ready, None).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidLifecycleTransition);
}

#[test]
fn bounded_ipc_envelope_round_trip_and_limits() {
    let env = IpcEnvelope::new(42, "hello".to_owned());
    assert_eq!(env.protocol_version(), ProtocolVersion::CURRENT);

    let encoded = encode_bounded(&env, MAX_FRAME_BYTES).unwrap();
    let decoded: IpcEnvelope<String> = decode_bounded(&encoded, MAX_FRAME_BYTES).unwrap();
    assert_eq!(decoded, env);

    // Reject oversized frame.
    let err = encode_bounded(&env, 8).unwrap_err();
    assert_eq!(err.code, ErrorCode::PayloadTooLarge);

    // Reject incompatible major version.
    let bad_major = br#"{"protocol_major":99,"protocol_minor":0,"request_id":1,"payload":"x"}"#;
    let err = decode_bounded::<String>(bad_major, MAX_FRAME_BYTES).unwrap_err();
    assert_eq!(err.code, ErrorCode::SerializationError);
}

#[test]
fn redacts_secrets_and_caps_diagnostics() {
    let secret = SecretBytes::new(b"super-secret-key".to_vec());
    let dbg = format!("{secret:?}");
    assert!(!dbg.contains("super-secret-key"));
    assert!(dbg.contains("REDACTED"));

    let sink = RingBufferSink::new(2);
    sink.record(DiagnosticEvent::new(
        ServiceId::Vault,
        DiagnosticLevel::Warn,
        "vault.auth",
        "Authorization: Bearer abc123",
    ));
    sink.record(DiagnosticEvent::new(
        ServiceId::Common,
        DiagnosticLevel::Info,
        "sys.one",
        "first",
    ));
    sink.record(DiagnosticEvent::new(
        ServiceId::Common,
        DiagnosticLevel::Info,
        "sys.two",
        "second",
    ));

    let events = sink.snapshot();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].event_code, "sys.one");
    assert_eq!(events[1].event_code, "sys.two");

    let redacted = DiagnosticEvent::new(
        ServiceId::Vault,
        DiagnosticLevel::Error,
        "vault.err",
        "failed with password=hunter2",
    );
    assert!(redacted.message.contains("REDACTED"));
}
