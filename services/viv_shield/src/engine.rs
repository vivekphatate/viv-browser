//! Filtering engine trait seam, honest unintegrated fallback, and real `adblock-rust` engine.

use crate::types::{FilterAction, FilterDecision, FilterListMetadata, RequestMeta, ResourceType};
use crate::verifier::{
    SignedFilterListBundle, SignedFilterListHeader, SignedFilterListVerifier, VerifiedFilterList,
    ED25519_SIGNATURE_LEN,
};
use adblock::lists::{FilterSet, ParseOptions};
use adblock::request::Request as AdblockRequest;
use adblock::Engine as AdblockCoreEngine;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};
use viv_common_rs::{ErrorCode, TabId, VivError, VivResult};

/// Maximum number of per-site allowlist entries retained in memory.
pub const MAX_ALLOWLIST_ENTRIES: usize = 4096;

/// Maximum number of per-tab block counters retained in memory.
pub const MAX_TRACKED_TABS: usize = 4096;

/// Maximum byte length allowed for an allowlisted host string.
pub const MAX_HOST_LEN: usize = 253;

/// Abstraction boundary separating `ShieldService` from the active filtering engine.
pub trait FilterEngine: Send + Sync {
    /// Returns `true` only when a real, signature-verified filtering engine is active.
    fn is_real_engine_integrated(&self) -> bool;

    /// Evaluates a validated request against the active filtering engine.
    fn evaluate(&self, meta: &RequestMeta) -> VivResult<FilterDecision>;
}

/// Honest fallback implementation that refuses to fabricate ad/tracker blocking results.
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
            "no filtering engine is integrated; filtering is unavailable",
        )
        .with_field("viv_shield.engine"))
    }
}

/// Snapshot of real, non-fabricated filtering counters recorded by [`AdblockFilterEngine`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldCounters {
    /// Total requests that produced a filtering decision (`blocked + allowed + redirected`).
    pub evaluated_total: u64,
    /// Total requests blocked by active filter rules.
    pub blocked_total: u64,
    /// Total requests allowed (unmatched, filter exception, or per-site allowlist bypass).
    pub allowed_total: u64,
    /// Total requests redirected by active `$redirect` filter rules.
    pub redirected_total: u64,
    /// Subset of `allowed_total` bypassed by an explicit per-site allowlist entry.
    pub allowlisted_bypass_total: u64,
    /// Total evaluation errors (validation, parse, or engine-not-loaded failures).
    pub error_total: u64,
}

#[derive(Default)]
struct AtomicCounters {
    evaluated_total: AtomicU64,
    blocked_total: AtomicU64,
    allowed_total: AtomicU64,
    redirected_total: AtomicU64,
    allowlisted_bypass_total: AtomicU64,
    error_total: AtomicU64,
}

impl AtomicCounters {
    fn snapshot(&self) -> ShieldCounters {
        ShieldCounters {
            evaluated_total: self.evaluated_total.load(Ordering::Relaxed),
            blocked_total: self.blocked_total.load(Ordering::Relaxed),
            allowed_total: self.allowed_total.load(Ordering::Relaxed),
            redirected_total: self.redirected_total.load(Ordering::Relaxed),
            allowlisted_bypass_total: self.allowlisted_bypass_total.load(Ordering::Relaxed),
            error_total: self.error_total.load(Ordering::Relaxed),
        }
    }
}

struct ActiveRuleset {
    engine: AdblockCoreEngine,
    lists: Vec<FilterListMetadata>,
}

/// Thread-safe filtering engine backed by Brave's `adblock-rust` (`0.13.x`) behind
/// strict Ed25519 signed filter-list verification.
///
/// Starts inactive (`is_real_engine_integrated() == false`) until at least one
/// signature-verified filter list is loaded. Subsequent reloads are atomic and
/// fail-closed: if verification fails, the previous valid ruleset remains active.
pub struct AdblockFilterEngine {
    verifier: SignedFilterListVerifier,
    active: RwLock<Option<ActiveRuleset>>,
    allowlist: RwLock<HashSet<String>>,
    counters: AtomicCounters,
    tab_blocked_counts: Mutex<HashMap<TabId, u64>>,
    collect_rule_debug_info: bool,
}

impl AdblockFilterEngine {
    /// Creates an empty `AdblockFilterEngine` pinned to the supplied verifier.
    ///
    /// Rule debug info is enabled by default so [`FilterDecision::rule_id`] reports
    /// matched filter rules accurately. Use [`Self::with_debug_info`] to disable it
    /// for lower memory footprint.
    pub fn new(verifier: SignedFilterListVerifier) -> Self {
        Self {
            verifier,
            active: RwLock::new(None),
            allowlist: RwLock::new(HashSet::new()),
            counters: AtomicCounters::default(),
            tab_blocked_counts: Mutex::new(HashMap::new()),
            collect_rule_debug_info: true,
        }
    }

    /// Configures whether compiled filter sets retain raw rule text for `rule_id` reporting.
    pub fn with_debug_info(mut self, enabled: bool) -> Self {
        self.collect_rule_debug_info = enabled;
        self
    }

    /// Verifies and atomically activates a single signed filter list.
    ///
    /// Fail-closed: if verification fails, the currently active ruleset (if any) is
    /// preserved unchanged.
    pub fn load_signed_list(
        &self,
        header: &SignedFilterListHeader,
        payload: &[u8],
        signature: &[u8; ED25519_SIGNATURE_LEN],
    ) -> VivResult<FilterListMetadata> {
        let verified = self.verifier.verify(header, payload, signature)?;
        let metadata = verified.to_metadata();
        self.swap_verified_lists(vec![verified])?;
        Ok(metadata)
    }

    /// Verifies all supplied signed bundles and atomically replaces the active ruleset.
    ///
    /// Fail-closed: every bundle is verified before compilation, and the previous valid
    /// ruleset is preserved untouched if any single bundle fails verification.
    pub fn load_signed_lists(
        &self,
        bundles: &[SignedFilterListBundle],
    ) -> VivResult<Vec<FilterListMetadata>> {
        if bundles.is_empty() {
            return Err(VivError::new(
                ErrorCode::InvalidInput,
                "at least one signed filter list bundle is required",
            )
            .with_field("bundles"));
        }

        let mut verified_lists = Vec::with_capacity(bundles.len());
        let mut metadata_list = Vec::with_capacity(bundles.len());
        for bundle in bundles {
            let verified = self.verifier.verify_bundle(bundle)?;
            metadata_list.push(verified.to_metadata());
            verified_lists.push(verified);
        }

        self.swap_verified_lists(verified_lists)?;
        Ok(metadata_list)
    }

    fn swap_verified_lists(&self, verified_lists: Vec<VerifiedFilterList>) -> VivResult<()> {
        // Compile outside the write lock so concurrent evaluations remain unblocked.
        let mut filter_set = FilterSet::new(self.collect_rule_debug_info);
        let mut lists = Vec::with_capacity(verified_lists.len());
        for verified in verified_lists {
            lists.push(verified.to_metadata());
            filter_set.add_filter_list(verified.list_text().to_owned(), ParseOptions::default());
        }
        let compiled = AdblockCoreEngine::new_with_filter_set(filter_set);

        let mut guard = self.active.write().map_err(|_| {
            VivError::new(
                ErrorCode::InternalError,
                "filtering engine state lock poisoned",
            )
            .with_field("viv_shield.engine")
        })?;
        *guard = Some(ActiveRuleset {
            engine: compiled,
            lists,
        });
        Ok(())
    }

    /// Returns metadata for all currently active, signature-verified filter lists.
    pub fn active_lists(&self) -> VivResult<Vec<FilterListMetadata>> {
        let guard = self.active.read().map_err(|_| {
            VivError::new(
                ErrorCode::InternalError,
                "filtering engine state lock poisoned",
            )
            .with_field("viv_shield.engine")
        })?;
        Ok(guard
            .as_ref()
            .map(|ruleset| ruleset.lists.clone())
            .unwrap_or_default())
    }

    /// Adds a normalized host (or full URL) to the per-site allowlist.
    ///
    /// Allowlisting `example.com` bypasses blocking for first-party requests originating
    /// from `example.com` and its subdomains (e.g., `www.example.com`), without affecting
    /// unrelated domains like `notexample.com`.
    pub fn allowlist_site(&self, site: &str) -> VivResult<()> {
        let host = normalize_site_host(site)?;
        let mut guard = self.allowlist.write().map_err(|_| {
            VivError::new(ErrorCode::InternalError, "allowlist lock poisoned")
                .with_field("viv_shield.allowlist")
        })?;
        if !guard.contains(&host) && guard.len() >= MAX_ALLOWLIST_ENTRIES {
            return Err(VivError::new(
                ErrorCode::PayloadTooLarge,
                format!("per-site allowlist capacity ({MAX_ALLOWLIST_ENTRIES}) exceeded"),
            )
            .with_field("viv_shield.allowlist"));
        }
        guard.insert(host);
        Ok(())
    }

    /// Removes a host (or full URL) from the per-site allowlist.
    ///
    /// Returns `true` if the host was present and removed.
    pub fn remove_allowlisted_site(&self, site: &str) -> VivResult<bool> {
        let host = normalize_site_host(site)?;
        let mut guard = self.allowlist.write().map_err(|_| {
            VivError::new(ErrorCode::InternalError, "allowlist lock poisoned")
                .with_field("viv_shield.allowlist")
        })?;
        Ok(guard.remove(&host))
    }

    /// Returns a snapshot of global blocking, allowing, redirecting, and error counters.
    pub fn counters(&self) -> ShieldCounters {
        self.counters.snapshot()
    }

    /// Returns the recorded blocked-request count for a specific tab.
    pub fn tab_blocked_count(&self, tab_id: TabId) -> VivResult<u64> {
        let guard = self.tab_blocked_counts.lock().map_err(|_| {
            VivError::new(ErrorCode::InternalError, "tab counter lock poisoned")
                .with_field("viv_shield.counters")
        })?;
        Ok(guard.get(&tab_id).copied().unwrap_or(0))
    }

    /// Clears the recorded blocked-request counter for a closed or reset tab.
    pub fn clear_tab_stats(&self, tab_id: TabId) -> VivResult<()> {
        let mut guard = self.tab_blocked_counts.lock().map_err(|_| {
            VivError::new(ErrorCode::InternalError, "tab counter lock poisoned")
                .with_field("viv_shield.counters")
        })?;
        guard.remove(&tab_id);
        Ok(())
    }

    fn is_host_allowlisted(&self, first_party_host: &str) -> VivResult<bool> {
        let guard = self.allowlist.read().map_err(|_| {
            VivError::new(ErrorCode::InternalError, "allowlist lock poisoned")
                .with_field("viv_shield.allowlist")
        })?;
        if guard.is_empty() {
            return Ok(false);
        }
        if guard.contains(first_party_host) {
            return Ok(true);
        }
        let mut rest = first_party_host;
        while let Some((_, parent)) = rest.split_once('.') {
            if guard.contains(parent) {
                return Ok(true);
            }
            rest = parent;
        }
        Ok(false)
    }

    fn record_tab_block(&self, tab_id: TabId) {
        if let Ok(mut guard) = self.tab_blocked_counts.lock() {
            if let Some(count) = guard.get_mut(&tab_id) {
                *count = count.saturating_add(1);
            } else if guard.len() < MAX_TRACKED_TABS {
                guard.insert(tab_id, 1);
            }
        }
    }
}

impl FilterEngine for AdblockFilterEngine {
    fn is_real_engine_integrated(&self) -> bool {
        self.active
            .read()
            .map(|guard| guard.is_some())
            .unwrap_or(false)
    }

    fn evaluate(&self, meta: &RequestMeta) -> VivResult<FilterDecision> {
        if let Err(err) = meta.validate() {
            self.counters.error_total.fetch_add(1, Ordering::Relaxed);
            return Err(err);
        }

        let first_party_host = match extract_host(&meta.first_party_url) {
            Ok(host) => host,
            Err(err) => {
                self.counters.error_total.fetch_add(1, Ordering::Relaxed);
                return Err(err);
            }
        };

        let request = match AdblockRequest::new(
            &meta.url,
            &meta.first_party_url,
            resource_type_to_adblock(meta.resource_type),
            "get",
        ) {
            Ok(req) => req,
            Err(_) => {
                self.counters.error_total.fetch_add(1, Ordering::Relaxed);
                return Err(VivError::new(
                    ErrorCode::InvalidInput,
                    "failed to parse request or first-party URL for filtering",
                )
                .with_field("url"));
            }
        };

        let guard = match self.active.read() {
            Ok(guard) => guard,
            Err(_) => {
                self.counters.error_total.fetch_add(1, Ordering::Relaxed);
                return Err(VivError::new(
                    ErrorCode::InternalError,
                    "filtering engine state lock poisoned",
                )
                .with_field("viv_shield.engine"));
            }
        };

        let Some(ruleset) = guard.as_ref() else {
            self.counters.error_total.fetch_add(1, Ordering::Relaxed);
            return Err(VivError::new(
                ErrorCode::EngineNotIntegrated,
                "no signature-verified filter list is loaded yet",
            )
            .with_field("viv_shield.engine"));
        };

        if self.is_host_allowlisted(&first_party_host)? {
            self.counters
                .evaluated_total
                .fetch_add(1, Ordering::Relaxed);
            self.counters.allowed_total.fetch_add(1, Ordering::Relaxed);
            self.counters
                .allowlisted_bypass_total
                .fetch_add(1, Ordering::Relaxed);
            return Ok(FilterDecision {
                action: FilterAction::Allow,
                rule_id: None,
                redirect_target: None,
                reason: "allowed by per-site allowlist".to_owned(),
            });
        }

        let result = ruleset.engine.check_network_request(&request);
        self.counters
            .evaluated_total
            .fetch_add(1, Ordering::Relaxed);

        if result.should_block() {
            let rule_id = result.filter.as_ref().and_then(format_rule_id);
            self.counters.blocked_total.fetch_add(1, Ordering::Relaxed);
            self.record_tab_block(meta.tab_id);
            Ok(FilterDecision {
                action: FilterAction::Block,
                rule_id,
                redirect_target: None,
                reason: "matched blocking filter rule".to_owned(),
            })
        } else if let Some(target) = result.redirect {
            let rule_id = result.filter.as_ref().and_then(format_rule_id);
            self.counters
                .redirected_total
                .fetch_add(1, Ordering::Relaxed);
            Ok(FilterDecision {
                action: FilterAction::Redirect,
                rule_id,
                redirect_target: Some(target),
                reason: "matched redirect filter rule".to_owned(),
            })
        } else {
            let (rule_id, reason) = if let Some(exc) = result.exception.as_ref() {
                (format_rule_id(exc), "allowed by filter exception rule")
            } else {
                (None, "no blocking rule matched")
            };
            self.counters.allowed_total.fetch_add(1, Ordering::Relaxed);
            Ok(FilterDecision {
                action: FilterAction::Allow,
                rule_id,
                redirect_target: None,
                reason: reason.to_owned(),
            })
        }
    }
}

fn format_rule_id(info: &adblock::sourcemap::FilterRuleDebugInfo) -> Option<String> {
    info.raw_line
        .clone()
        .or_else(|| info.source_location.as_ref().map(ToString::to_string))
}

fn resource_type_to_adblock(resource_type: ResourceType) -> &'static str {
    match resource_type {
        ResourceType::Other => "other",
        ResourceType::Document => "document",
        ResourceType::Script => "script",
        ResourceType::Image => "image",
        ResourceType::Stylesheet => "stylesheet",
        ResourceType::XmlHttpRequest => "xmlhttprequest",
        ResourceType::Font => "font",
        ResourceType::Media => "media",
        ResourceType::SubFrame => "subdocument",
        ResourceType::WebSocket => "websocket",
    }
}

fn normalize_site_host(input: &str) -> VivResult<String> {
    if input.contains("://") {
        extract_host(input)
    } else {
        extract_host_from_authority(input)
    }
}

fn extract_host(url: &str) -> VivResult<String> {
    let Some((_, rest)) = url.split_once("://") else {
        return Err(VivError::new(
            ErrorCode::InvalidInput,
            "URL must include an explicit scheme separator",
        )
        .with_field("first_party_url"));
    };
    extract_host_from_authority(rest)
}

fn extract_host_from_authority(raw: &str) -> VivResult<String> {
    let authority = raw.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);

    let host = if let Some(bracketed) = host_port.strip_prefix('[') {
        let Some((ipv6, _)) = bracketed.split_once(']') else {
            return Err(
                VivError::new(ErrorCode::InvalidInput, "malformed IPv6 host literal")
                    .with_field("host"),
            );
        };
        ipv6
    } else {
        host_port
            .rsplit_once(':')
            .map(|(h, _)| h)
            .unwrap_or(host_port)
    };

    let normalized = host.trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() || normalized.len() > MAX_HOST_LEN {
        return Err(VivError::new(
            ErrorCode::InvalidInput,
            format!("host length must be between 1 and {MAX_HOST_LEN} bytes"),
        )
        .with_field("host"));
    }
    if normalized
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(VivError::new(
            ErrorCode::InvalidInput,
            "host contains disallowed whitespace or control characters",
        )
        .with_field("host"));
    }
    Ok(normalized)
}
