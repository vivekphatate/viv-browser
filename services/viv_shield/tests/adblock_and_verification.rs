//! Offline integration tests for `AdblockFilterEngine` and `SignedFilterListVerifier`.
//!
//! All Ed25519 keypairs are generated ephemerally at test runtime from OS-seeded
//! `std::collections::hash_map::RandomState` outputs mixed with SHA-256; no production
//! or hardcoded private keys exist in this file.

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::sync::Arc;
use viv_common_rs::{
    ContainerId, ErrorCode, RingBufferSink, ServiceLifecycle, ServiceState, TabId,
};
use viv_shield::{
    canonical_signing_bytes, AdblockFilterEngine, FilterAction, FilterEngine, RequestMeta,
    ResourceType, ShieldService, SignedFilterListBundle, SignedFilterListHeader,
    SignedFilterListVerifier, ED25519_SIGNATURE_LEN, MAX_LIST_ID_LEN, MAX_URL_LEN, MAX_VERSION_LEN,
};

/// Generates a fresh ephemeral test-only Ed25519 keypair without hardcoded key material.
///
/// Uses Rust std's OS-seeded `RandomState` (avoids pulling `getrandom` `raw-dylib` linking
/// into this crate's dev-dependencies on 32-bit MinGW `dlltool` setups).
fn ephemeral_signing_key() -> SigningKey {
    let mut hasher = Sha256::new();
    for i in 0u64..4 {
        let state = RandomState::new();
        hasher.update(state.hash_one(i).to_le_bytes());
    }
    let digest = hasher.finalize();
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&digest);
    SigningKey::from_bytes(&seed)
}

fn sample_header(list_id: &str, version: &str, timestamp: u64) -> SignedFilterListHeader {
    SignedFilterListHeader {
        list_id: list_id.to_owned(),
        version: version.to_owned(),
        timestamp,
    }
}

fn sign_bundle(
    signing_key: &SigningKey,
    header: SignedFilterListHeader,
    payload: &[u8],
) -> SignedFilterListBundle {
    let framed = canonical_signing_bytes(&header, payload).expect("test header must be valid");
    let sig = signing_key.sign(&framed);
    SignedFilterListBundle {
        header,
        payload: payload.to_vec(),
        signature: sig.to_bytes(),
    }
}

fn req(url: &str, first_party_url: &str, resource_type: ResourceType, tab: u32) -> RequestMeta {
    RequestMeta {
        url: url.to_owned(),
        first_party_url: first_party_url.to_owned(),
        resource_type,
        tab_id: TabId(tab),
        container_id: ContainerId::parse("default").expect("valid container id"),
        is_tor_context: false,
    }
}

#[test]
fn engine_and_service_are_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<AdblockFilterEngine>();
    assert_send_sync::<ShieldService<AdblockFilterEngine>>();
    assert_send_sync::<SignedFilterListVerifier>();
}

#[test]
fn valid_signed_list_loads_and_blocks_ads_while_allowing_normal_urls() {
    let sk = ephemeral_signing_key();
    let verifier = SignedFilterListVerifier::new(sk.verifying_key().to_bytes()).unwrap();
    let sink = Arc::new(RingBufferSink::new(16));
    let mut svc = ShieldService::new(AdblockFilterEngine::new(verifier), sink);

    // Before loading any verified list, service must honestly report Unavailable.
    let init_status = svc.initialize().unwrap();
    assert_eq!(init_status.state, ServiceState::Unavailable);
    assert_eq!(
        init_status.last_error.as_ref().unwrap().code,
        ErrorCode::EngineNotIntegrated
    );

    let rules =
        b"! Test list\n||ads.example^\n||tracker.example/pixel.gif\n@@||ads.example/allowed.js\n";
    let bundle = sign_bundle(
        &sk,
        sample_header("viv-test", "2026.12.23", 1_766_500_000),
        rules,
    );
    let meta = svc
        .engine()
        .load_signed_list(&bundle.header, &bundle.payload, &bundle.signature)
        .unwrap();

    assert!(meta.signature_verified);
    assert_eq!(meta.list_id, "viv-test");
    assert_eq!(meta.version, "2026.12.23");
    assert_eq!(meta.sha256_hex.len(), 64);
    assert!(meta.validate_for_load().is_ok());

    // After verified load, lifecycle can transition Unavailable -> Initializing -> Ready.
    let ready_status = svc.initialize().unwrap();
    assert_eq!(ready_status.state, ServiceState::Ready);

    // Matching ad URL is blocked with rule attribution.
    let (blocked, err) = svc.evaluate_request(&req(
        "https://ads.example/banner.js",
        "https://news.example/",
        ResourceType::Script,
        7,
    ));
    assert!(err.is_none());
    assert_eq!(blocked.action, FilterAction::Block);
    assert_eq!(blocked.rule_id.as_deref(), Some("||ads.example^"));

    // Matching tracker URL is blocked.
    let (tracker, err) = svc.evaluate_request(&req(
        "https://tracker.example/pixel.gif",
        "https://news.example/",
        ResourceType::Image,
        7,
    ));
    assert!(err.is_none());
    assert_eq!(tracker.action, FilterAction::Block);

    // Exception rule in the signed list overrides blocking.
    let (excepted, err) = svc.evaluate_request(&req(
        "https://ads.example/allowed.js",
        "https://news.example/",
        ResourceType::Script,
        7,
    ));
    assert!(err.is_none());
    assert_eq!(excepted.action, FilterAction::Allow);
    assert_eq!(excepted.reason, "allowed by filter exception rule");

    // Normal benign URL is allowed.
    let (allowed, err) = svc.evaluate_request(&req(
        "https://news.example/article.js",
        "https://news.example/",
        ResourceType::Script,
        7,
    ));
    assert!(err.is_none());
    assert_eq!(allowed.action, FilterAction::Allow);

    // Counters match exact evaluated requests (never fabricated).
    let counters = svc.engine().counters();
    assert_eq!(counters.evaluated_total, 4);
    assert_eq!(counters.blocked_total, 2);
    assert_eq!(counters.allowed_total, 2);
    assert_eq!(counters.redirected_total, 0);
    assert_eq!(counters.allowlisted_bypass_total, 0);
    assert_eq!(counters.error_total, 0);
    assert_eq!(svc.engine().tab_blocked_count(TabId(7)).unwrap(), 2);
    assert_eq!(svc.engine().tab_blocked_count(TabId(99)).unwrap(), 0);
    assert_eq!(svc.shutdown().unwrap(), ServiceState::Stopped);
}

#[test]
fn rejects_tampered_payload_metadata_wrong_key_and_bad_signatures() {
    let sk = ephemeral_signing_key();
    let other_sk = ephemeral_signing_key();
    let verifier = SignedFilterListVerifier::new(sk.verifying_key().to_bytes()).unwrap();
    let engine = AdblockFilterEngine::new(verifier);

    let rules = b"||ads.example/^\n";
    let valid_header = sample_header("easylist", "1.0.0", 1_766_500_000);
    let valid = sign_bundle(&sk, valid_header.clone(), rules);

    // 1. Tampered payload -> rejected, engine stays unintegrated.
    let tampered_payload = b"||ads.example/^\n||evil.example/^\n";
    let err = engine
        .load_signed_list(&valid.header, tampered_payload, &valid.signature)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);
    assert!(!engine.is_real_engine_integrated());

    // 2. Modified list_id -> rejected.
    let mut bad_id = valid.header.clone();
    bad_id.list_id = "otherlist".to_owned();
    assert_eq!(
        engine
            .load_signed_list(&bad_id, &valid.payload, &valid.signature)
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );

    // 3. Modified version -> rejected.
    let mut bad_ver = valid.header.clone();
    bad_ver.version = "1.0.1".to_owned();
    assert_eq!(
        engine
            .load_signed_list(&bad_ver, &valid.payload, &valid.signature)
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );

    // 4. Modified timestamp -> rejected.
    let mut bad_ts = valid.header.clone();
    bad_ts.timestamp += 1;
    assert_eq!(
        engine
            .load_signed_list(&bad_ts, &valid.payload, &valid.signature)
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );

    // 5. Wrong signing key -> rejected.
    let wrong_key_bundle = sign_bundle(&other_sk, valid_header, rules);
    assert_eq!(
        engine
            .load_signed_list(
                &wrong_key_bundle.header,
                &wrong_key_bundle.payload,
                &wrong_key_bundle.signature
            )
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );

    // 6. Corrupted signature bit flip -> rejected.
    let mut bad_sig = valid.signature;
    bad_sig[0] ^= 0x01;
    assert_eq!(
        engine
            .load_signed_list(&valid.header, &valid.payload, &bad_sig)
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );

    // 7. Non-canonical scalar S (>= L) -> rejected by verify_strict.
    let mut non_canonical_sig = [0u8; ED25519_SIGNATURE_LEN];
    non_canonical_sig[..32].copy_from_slice(&valid.signature[..32]);
    non_canonical_sig[32..].fill(0xff);
    assert_eq!(
        engine
            .load_signed_list(&valid.header, &valid.payload, &non_canonical_sig)
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );

    // Engine must still be inactive after all failed attempts.
    assert!(!engine.is_real_engine_integrated());
    assert_eq!(
        engine
            .evaluate(&req(
                "https://ads.example/a.js",
                "https://example.com/",
                ResourceType::Script,
                1,
            ))
            .unwrap_err()
            .code,
        ErrorCode::EngineNotIntegrated
    );
}

#[test]
fn rejects_weak_public_keys_oversized_payloads_and_malformed_metadata() {
    // Compressed identity point (order 1) is a weak small-order Ed25519 public key.
    let mut identity_key = [0u8; 32];
    identity_key[0] = 1;
    assert_eq!(
        SignedFilterListVerifier::new(identity_key)
            .unwrap_err()
            .code,
        ErrorCode::InvalidInput
    );

    let sk = ephemeral_signing_key();
    let verifier = SignedFilterListVerifier::new(sk.verifying_key().to_bytes())
        .unwrap()
        .with_max_list_bytes(64)
        .unwrap();

    // Oversized payload rejected before verification.
    let oversized = vec![b'a'; 65];
    let dummy_sig = [0u8; ED25519_SIGNATURE_LEN];
    let header = sample_header("bounded", "1", 1_766_500_000);
    assert_eq!(
        verifier
            .verify(&header, &oversized, &dummy_sig)
            .unwrap_err()
            .code,
        ErrorCode::PayloadTooLarge
    );

    // Empty payload rejected.
    assert_eq!(
        verifier.verify(&header, b"", &dummy_sig).unwrap_err().code,
        ErrorCode::InvalidInput
    );

    // Invalid UTF-8 payload rejected.
    assert_eq!(
        verifier
            .verify(&header, &[0xff, 0xfe], &dummy_sig)
            .unwrap_err()
            .code,
        ErrorCode::InvalidInput
    );

    // Malformed headers rejected.
    let bad_headers = [
        sample_header("", "1", 1_766_500_000),
        sample_header("bad id", "1", 1_766_500_000),
        sample_header(&"a".repeat(MAX_LIST_ID_LEN + 1), "1", 1_766_500_000),
        sample_header("ok", "", 1_766_500_000),
        sample_header("ok", "1 2", 1_766_500_000),
        sample_header("ok", &"1".repeat(MAX_VERSION_LEN + 1), 1_766_500_000),
        sample_header("ok", "1", 0),
    ];
    for bad in bad_headers {
        assert_eq!(
            verifier
                .verify(&bad, b"||a.example/^", &dummy_sig)
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );
    }

    // Zero byte cap rejected.
    assert_eq!(
        SignedFilterListVerifier::new(sk.verifying_key().to_bytes())
            .unwrap()
            .with_max_list_bytes(0)
            .unwrap_err()
            .code,
        ErrorCode::InvalidInput
    );
}

#[test]
fn failed_reload_preserves_previous_valid_ruleset_atomically() {
    let sk = ephemeral_signing_key();
    let other_sk = ephemeral_signing_key();
    let verifier = SignedFilterListVerifier::new(sk.verifying_key().to_bytes()).unwrap();
    let engine = AdblockFilterEngine::new(verifier);

    let v1 = sign_bundle(
        &sk,
        sample_header("core", "1", 1_766_500_000),
        b"||old-tracker.example^\n",
    );
    engine
        .load_signed_list(&v1.header, &v1.payload, &v1.signature)
        .unwrap();

    // Multi-bundle reload where the second bundle is signed by the wrong key must fail atomically.
    let v2_good = sign_bundle(
        &sk,
        sample_header("core", "2", 1_766_500_100),
        b"||new-tracker.example^\n",
    );
    let v2_bad = sign_bundle(
        &other_sk,
        sample_header("extra", "2", 1_766_500_100),
        b"||extra-tracker.example^\n",
    );
    assert_eq!(
        engine
            .load_signed_lists(&[v2_good, v2_bad])
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );

    // Prior v1 ruleset remains active and metadata still reflects version "1".
    let active = engine.active_lists().unwrap();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].version, "1");
    assert_eq!(
        engine
            .evaluate(&req(
                "https://old-tracker.example/t.js",
                "https://site.example/",
                ResourceType::Script,
                1,
            ))
            .unwrap()
            .action,
        FilterAction::Block
    );
    assert_eq!(
        engine
            .evaluate(&req(
                "https://new-tracker.example/t.js",
                "https://site.example/",
                ResourceType::Script,
                1,
            ))
            .unwrap()
            .action,
        FilterAction::Allow
    );
}

#[test]
fn per_site_allowlist_bypasses_blocking_and_tracks_accurate_counters() {
    let sk = ephemeral_signing_key();
    let verifier = SignedFilterListVerifier::new(sk.verifying_key().to_bytes()).unwrap();
    let engine = AdblockFilterEngine::new(verifier);

    let bundle = sign_bundle(
        &sk,
        sample_header("core", "1", 1_766_500_000),
        b"||ads.example^\n",
    );
    engine
        .load_signed_list(&bundle.header, &bundle.payload, &bundle.signature)
        .unwrap();

    engine
        .allowlist_site("https://Trusted.Example:8443/path")
        .unwrap();

    // Exact host and subdomain are bypassed.
    assert_eq!(
        engine
            .evaluate(&req(
                "https://ads.example/a.js",
                "https://trusted.example/",
                ResourceType::Script,
                3,
            ))
            .unwrap()
            .action,
        FilterAction::Allow
    );
    assert_eq!(
        engine
            .evaluate(&req(
                "https://ads.example/a.js",
                "https://sub.trusted.example/page",
                ResourceType::Script,
                3,
            ))
            .unwrap()
            .action,
        FilterAction::Allow
    );

    // Suffix lookalike must NOT be bypassed.
    assert_eq!(
        engine
            .evaluate(&req(
                "https://ads.example/a.js",
                "https://nottrusted.example/",
                ResourceType::Script,
                3,
            ))
            .unwrap()
            .action,
        FilterAction::Block
    );

    // Removing the allowlist entry restores blocking.
    assert!(engine.remove_allowlisted_site("trusted.example").unwrap());
    assert_eq!(
        engine
            .evaluate(&req(
                "https://ads.example/a.js",
                "https://trusted.example/",
                ResourceType::Script,
                3,
            ))
            .unwrap()
            .action,
        FilterAction::Block
    );

    let counters = engine.counters();
    assert_eq!(counters.evaluated_total, 4);
    assert_eq!(counters.blocked_total, 2);
    assert_eq!(counters.allowed_total, 2);
    assert_eq!(counters.allowlisted_bypass_total, 2);
    assert_eq!(engine.tab_blocked_count(TabId(3)).unwrap(), 2);

    engine.clear_tab_stats(TabId(3)).unwrap();
    assert_eq!(engine.tab_blocked_count(TabId(3)).unwrap(), 0);
}

#[test]
fn handles_resource_types_and_rejects_malformed_or_oversized_urls() {
    let sk = ephemeral_signing_key();
    let verifier = SignedFilterListVerifier::new(sk.verifying_key().to_bytes()).unwrap();
    let engine = AdblockFilterEngine::new(verifier);

    let rules = b"||media.example/banner$image\n||metrics.example/collect$script\n||ws.example/$websocket\n";
    let bundle = sign_bundle(&sk, sample_header("types", "1", 1_766_500_000), rules);
    engine
        .load_signed_list(&bundle.header, &bundle.payload, &bundle.signature)
        .unwrap();

    // $image blocks Image but allows Script.
    assert_eq!(
        engine
            .evaluate(&req(
                "https://media.example/banner",
                "https://site.example/",
                ResourceType::Image,
                1,
            ))
            .unwrap()
            .action,
        FilterAction::Block
    );
    assert_eq!(
        engine
            .evaluate(&req(
                "https://media.example/banner",
                "https://site.example/",
                ResourceType::Script,
                1,
            ))
            .unwrap()
            .action,
        FilterAction::Allow
    );

    // $script blocks Script but allows XmlHttpRequest.
    assert_eq!(
        engine
            .evaluate(&req(
                "https://metrics.example/collect",
                "https://site.example/",
                ResourceType::Script,
                1,
            ))
            .unwrap()
            .action,
        FilterAction::Block
    );
    assert_eq!(
        engine
            .evaluate(&req(
                "https://metrics.example/collect",
                "https://site.example/",
                ResourceType::XmlHttpRequest,
                1,
            ))
            .unwrap()
            .action,
        FilterAction::Allow
    );

    // $websocket blocks WebSocket.
    assert_eq!(
        engine
            .evaluate(&req(
                "wss://ws.example/stream",
                "https://site.example/",
                ResourceType::WebSocket,
                1,
            ))
            .unwrap()
            .action,
        FilterAction::Block
    );

    // Malformed & oversized URLs rejected with structured errors.
    assert_eq!(
        engine
            .evaluate(&req(
                "https://",
                "https://site.example/",
                ResourceType::Script,
                1,
            ))
            .unwrap_err()
            .code,
        ErrorCode::InvalidInput
    );
    assert_eq!(
        engine
            .evaluate(&req(
                "not-a-url",
                "https://site.example/",
                ResourceType::Script,
                1,
            ))
            .unwrap_err()
            .code,
        ErrorCode::InvalidInput
    );
    let too_long = format!("https://site.example/{}", "x".repeat(MAX_URL_LEN));
    assert_eq!(
        engine
            .evaluate(&req(
                &too_long,
                "https://site.example/",
                ResourceType::Script,
                1,
            ))
            .unwrap_err()
            .code,
        ErrorCode::PayloadTooLarge
    );

    let counters = engine.counters();
    assert_eq!(counters.evaluated_total, 5);
    assert_eq!(counters.blocked_total, 3);
    assert_eq!(counters.allowed_total, 2);
    assert_eq!(counters.error_total, 3);
}
