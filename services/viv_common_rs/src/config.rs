//! Configuration schema loading and ADR policy validation (`viv.config.json`).

use crate::error::{ErrorCode, VivError, VivResult};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

/// Maximum permitted direct Chromium `.patch` files per ADR-0001.
pub const MAX_ALLOWED_PATCH_BUDGET: u32 = 150;

/// Maximum JSON config file size allowed during loading (256 KiB).
pub const MAX_CONFIG_BYTES: u64 = 256 * 1024;

/// Root configuration matching `viv.config.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VivConfig {
    /// Product name.
    pub project: String,
    /// Active project phase number.
    pub phase: u32,
    /// Approved architecture revision string.
    pub architecture_revision: String,
    /// Primary target identifier (`win11_x64`).
    pub primary_target: String,
    /// Separately tested compatibility targets.
    pub compatibility_targets: Vec<String>,
    /// External build path recommendations.
    pub paths: PathsConfig,
    /// Upstream dependency pinning metadata.
    pub upstream: UpstreamConfig,
    /// Explicitly deferred features.
    pub deferred: DeferredFeatures,
    /// Non-negotiable architectural and security policies.
    pub policy: PolicyConfig,
    /// Host hardware requirements for remote vs. local dev.
    pub build_requirements: BuildRequirements,
}

/// Build directory policy settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathsConfig {
    /// External NVMe path for Chromium checkout (outside OneDrive).
    pub recommended_external_engine_root: String,
    /// External Cargo target directory (outside OneDrive).
    pub recommended_cargo_target_dir: String,
    /// External GN build output root (outside OneDrive).
    pub recommended_gn_out_root: String,
    /// Must remain `false` to prevent cloud-sync corruption.
    pub onedrive_sync_allowed_for_builds: bool,
}

/// Upstream dependency pinning references.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamConfig {
    /// Target Chromium release channel.
    pub chromium_channel: String,
    /// Pinned Chromium commit or `UNPINNED_VERIFY_BEFORE_SYNC`.
    pub chromium_ref: String,
    /// Canonical Chromium source repository URL.
    pub chromium_repo: String,
    /// Pinned `adblock-rust` tag or unpinned placeholder.
    pub adblock_rust_ref: String,
    /// Pinned Arti tag or Phase 4 API gate placeholder.
    pub arti_ref: String,
    /// Pinned ONNX Runtime tag or unpinned placeholder.
    pub onnx_runtime_ref: String,
}

/// Explicitly deferred commercial/legal features.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeferredFeatures {
    /// Widevine CDM stays deferred until legal/commercial vetting passes.
    pub widevine_cdm: bool,
    /// Documented rationale for deferral.
    pub widevine_reason: String,
}

/// Hard policy invariants enforced across CI and runtime configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    /// Maximum allowed `.patch` files against upstream Chromium.
    pub max_direct_chromium_patches: u32,
    /// Must remain `true` (`VIV Zero`).
    pub enforce_zero_telemetry_gate: bool,
    /// Must remain `true` (Windows LPAC Network Service).
    pub enforce_lpac_network_service: bool,
    /// Must remain `false` (no WebView wrapper).
    pub allow_webview_wrapper: bool,
    /// Must remain `false` (honest Tor non-parity policy).
    pub claim_tor_browser_parity: bool,
}

/// Hardware sizing policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildRequirements {
    /// Requirements for a full Chromium build runner.
    pub full_chromium_builder: FullBuilderSpec,
    /// Scope allowed on a local developer laptop.
    pub local_dev_laptop: LocalDevSpec,
}

/// Full Chromium builder minimums.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FullBuilderSpec {
    /// Minimum RAM in GiB.
    pub min_ram_gb: u32,
    /// Recommended RAM in GiB.
    pub recommended_ram_gb: u32,
    /// Minimum free disk space in GiB.
    pub min_free_disk_gb: u32,
    /// Recommended free disk space in GiB.
    pub recommended_free_disk_gb: u32,
    /// Required filesystem format (`NTFS`).
    pub filesystem: String,
}

/// Local developer laptop scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalDevSpec {
    /// Minimum laptop RAM in GiB.
    pub min_ram_gb: u32,
    /// Explicitly permitted lightweight local workflows.
    pub allowed_tasks: Vec<String>,
}

impl VivConfig {
    /// Loads and strictly validates a `viv.config.json` file from disk.
    pub fn load_from_path(path: impl AsRef<Path>) -> VivResult<Self> {
        let path_ref = path.as_ref();
        let meta = fs::metadata(path_ref).map_err(|err| {
            VivError::new(
                ErrorCode::ConfigInvalid,
                format!("failed to inspect config file metadata: {err}"),
            )
            .with_field("config_path")
        })?;
        if meta.len() > MAX_CONFIG_BYTES {
            return Err(VivError::new(
                ErrorCode::PayloadTooLarge,
                "config file exceeds 256 KiB safety limit",
            )
            .with_field("config_path"));
        }
        let raw = fs::read_to_string(path_ref).map_err(|err| {
            VivError::new(
                ErrorCode::ConfigInvalid,
                format!("failed to read config file: {err}"),
            )
            .with_field("config_path")
        })?;
        Self::parse_and_validate(&raw)
    }

    /// Parses JSON text and enforces all non-negotiable ADR policy invariants.
    pub fn parse_and_validate(raw_json: &str) -> VivResult<Self> {
        if raw_json.len() as u64 > MAX_CONFIG_BYTES {
            return Err(VivError::new(
                ErrorCode::PayloadTooLarge,
                "config payload exceeds 256 KiB safety limit",
            )
            .with_field("raw_json"));
        }
        let cfg: Self = serde_json::from_str(raw_json).map_err(|err| {
            VivError::new(
                ErrorCode::ConfigInvalid,
                format!("invalid viv.config.json schema: {err}"),
            )
            .with_field("raw_json")
        })?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Enforces all ADR invariants on an already-parsed configuration.
    pub fn validate(&self) -> VivResult<()> {
        if self.primary_target != "win11_x64" {
            return Err(VivError::new(
                ErrorCode::ConfigInvalid,
                "primary_target must be 'win11_x64' per ADR-0007",
            )
            .with_field("primary_target"));
        }
        if self.policy.allow_webview_wrapper {
            return Err(VivError::new(
                ErrorCode::ConfigInvalid,
                "allow_webview_wrapper must remain false per ADR-0001",
            )
            .with_field("policy.allow_webview_wrapper"));
        }
        if self.policy.claim_tor_browser_parity {
            return Err(VivError::new(
                ErrorCode::ConfigInvalid,
                "claim_tor_browser_parity must remain false per ADR-0003",
            )
            .with_field("policy.claim_tor_browser_parity"));
        }
        if !self.policy.enforce_zero_telemetry_gate {
            return Err(VivError::new(
                ErrorCode::ConfigInvalid,
                "enforce_zero_telemetry_gate must remain true",
            )
            .with_field("policy.enforce_zero_telemetry_gate"));
        }
        if !self.policy.enforce_lpac_network_service {
            return Err(VivError::new(
                ErrorCode::ConfigInvalid,
                "enforce_lpac_network_service must remain true per ADR-0005",
            )
            .with_field("policy.enforce_lpac_network_service"));
        }
        if self.policy.max_direct_chromium_patches > MAX_ALLOWED_PATCH_BUDGET {
            return Err(VivError::new(
                ErrorCode::ConfigInvalid,
                "max_direct_chromium_patches exceeds the 150-file ceiling",
            )
            .with_field("policy.max_direct_chromium_patches"));
        }
        if self.paths.onedrive_sync_allowed_for_builds {
            return Err(VivError::new(
                ErrorCode::ConfigInvalid,
                "onedrive_sync_allowed_for_builds must be false per ADR-0007",
            )
            .with_field("paths.onedrive_sync_allowed_for_builds"));
        }
        validate_build_path_outside_onedrive(
            &self.paths.recommended_external_engine_root,
            "paths.recommended_external_engine_root",
        )?;
        validate_build_path_outside_onedrive(
            &self.paths.recommended_cargo_target_dir,
            "paths.recommended_cargo_target_dir",
        )?;
        validate_build_path_outside_onedrive(
            &self.paths.recommended_gn_out_root,
            "paths.recommended_gn_out_root",
        )?;
        Ok(())
    }
}

/// Ensures heavy build/checkout paths are never placed inside a OneDrive-synced folder.
pub fn validate_build_path_outside_onedrive(path: &str, field_name: &str) -> VivResult<()> {
    if path.trim().is_empty() {
        return Err(
            VivError::new(ErrorCode::InvalidInput, "build path cannot be empty")
                .with_field(field_name),
        );
    }
    if path.to_ascii_lowercase().contains("onedrive") {
        return Err(VivError::new(
            ErrorCode::ConfigInvalid,
            "heavy build paths must not reside inside OneDrive",
        )
        .with_field(field_name));
    }
    Ok(())
}
