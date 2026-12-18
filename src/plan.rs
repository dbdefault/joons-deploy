use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::SCHEMA_VERSION;
use crate::archive::sha256_bytes;
use crate::config::{ConsumerKind, DeployConfig, PinsCatalog, TargetConfig};
use crate::error::{DeployError, DeployResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanAction {
    Apply,
    Retry,
    Rollback,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlannedTarget {
    pub alias: String,
    pub platform: String,
    pub consumer: ConsumerKind,
    pub asset: String,
    pub archive_sha256: String,
    pub receipt_sha256: String,
    pub signature_asset: Option<String>,
    pub min_glibc: Option<String>,
    pub previous_receipt: Option<String>,
    pub local_archive: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployPlan {
    pub schema_version: u32,
    pub run_id: String,
    pub created_at_utc: String,
    pub expires_at_utc: String,
    pub action: PlanAction,
    pub module: String,
    pub repository: String,
    pub tag: String,
    pub commit: String,
    pub signature_required: bool,
    pub rollback_policy: String,
    pub retain_healthy_slots: usize,
    pub targets: Vec<PlannedTarget>,
}

pub fn now_utc() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

pub fn format_utc(dt: OffsetDateTime) -> String {
    dt.format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into())
}

pub fn parse_utc(raw: &str) -> DeployResult<OffsetDateTime> {
    OffsetDateTime::parse(raw, &Rfc3339)
        .map_err(|_| DeployError::Input(format!("invalid RFC3339 timestamp '{raw}'")))
}

pub fn generate_run_id(now: OffsetDateTime, module: &str, tag: &str) -> String {
    let ts = now.unix_timestamp_nanos();
    let seed = format!("{ts}:{module}:{tag}:{}", std::process::id());
    let hash = sha256_bytes(seed.as_bytes());
    format!("run-{}", &hash[..16])
}

#[allow(clippy::too_many_arguments)]
pub fn build_apply_plan(
    cfg: &DeployConfig,
    pins: &PinsCatalog,
    module: &str,
    tag: &str,
    selected: &[&TargetConfig],
    previous_receipts: &std::collections::HashMap<String, Option<String>>,
    local_archive: Option<&Path>,
    action: PlanAction,
) -> DeployResult<DeployPlan> {
    let release = pins.find_release(module, tag)?;
    let now = now_utc();
    let expires = now + time::Duration::seconds(cfg.defaults.plan_ttl_secs as i64);

    let mut targets = Vec::with_capacity(selected.len());
    for t in selected {
        if !t.approved_modules.iter().any(|m| m == module) {
            return Err(DeployError::Config(format!(
                "module '{module}' is not approved for target '{}'",
                t.alias
            )));
        }
        if t.consumer == ConsumerKind::WebBridge && t.consumer_hook.is_none() {
            return Err(DeployError::UnsupportedConsumer(format!(
                "target '{}' uses web_bridge without a configured consumer_hook",
                t.alias
            )));
        }
        let plat_pin = release.platforms.get(&t.platform).ok_or_else(|| {
            DeployError::PlatformMismatch(format!(
                "no trusted pin for platform '{}' on target '{}'",
                t.platform, t.alias
            ))
        })?;
        targets.push(PlannedTarget {
            alias: t.alias.clone(),
            platform: t.platform.clone(),
            consumer: t.consumer,
            asset: plat_pin.asset.clone(),
            archive_sha256: plat_pin.archive_sha256.clone(),
            receipt_sha256: plat_pin.receipt_sha256.clone(),
            signature_asset: plat_pin.signature_asset.clone(),
            min_glibc: plat_pin.min_glibc.clone(),
            previous_receipt: previous_receipts.get(&t.alias).cloned().flatten(),
            local_archive: local_archive.map(|p| p.to_string_lossy().into_owned()),
        });
    }

    Ok(DeployPlan {
        schema_version: SCHEMA_VERSION,
        run_id: generate_run_id(now, module, tag),
        created_at_utc: format_utc(now),
        expires_at_utc: format_utc(expires),
        action,
        module: release.module.clone(),
        repository: release.repository.clone(),
        tag: release.tag.clone(),
        commit: release.commit.clone(),
        signature_required: release.signature_required,
        rollback_policy: "auto_rollback_on_probe_failure".into(),
        retain_healthy_slots: cfg.defaults.retain_healthy_slots,
        targets,
    })
}

pub fn build_rollback_plan(
    cfg: &DeployConfig,
    target: &TargetConfig,
    module: &str,
    repository: &str,
    target_receipt: &str,
    current_receipt: Option<String>,
) -> DeployResult<DeployPlan> {
    if !target.approved_modules.iter().any(|m| m == module) {
        return Err(DeployError::Config(format!(
            "module '{module}' is not approved for target '{}'",
            target.alias
        )));
    }
    if !crate::config::is_valid_sha256(target_receipt) {
        return Err(DeployError::Input(
            "rollback receipt must be a 64-char lowercase hex SHA-256".into(),
        ));
    }
    let now = now_utc();
    let expires = now + time::Duration::seconds(cfg.defaults.plan_ttl_secs as i64);

    Ok(DeployPlan {
        schema_version: SCHEMA_VERSION,
        run_id: generate_run_id(now, module, target_receipt),
        created_at_utc: format_utc(now),
        expires_at_utc: format_utc(expires),
        action: PlanAction::Rollback,
        module: module.to_owned(),
        repository: repository.to_owned(),
        tag: "rollback".into(),
        commit: "0000000000000000000000000000000000000000".into(),
        signature_required: false,
        rollback_policy: "restore_verified_slot".into(),
        retain_healthy_slots: cfg.defaults.retain_healthy_slots,
        targets: vec![PlannedTarget {
            alias: target.alias.clone(),
            platform: target.platform.clone(),
            consumer: target.consumer,
            asset: String::new(),
            archive_sha256: String::new(),
            receipt_sha256: target_receipt.to_owned(),
            signature_asset: None,
            min_glibc: None,
            previous_receipt: current_receipt,
            local_archive: None,
        }],
    })
}

pub fn save_plan(path: &Path, plan: &DeployPlan) -> DeployResult<String> {
    let bytes = serde_json::to_vec_pretty(plan)
        .map_err(|e| DeployError::Input(format!("failed to serialize plan: {e}")))?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, &bytes)?;
    Ok(sha256_bytes(&bytes))
}

pub fn load_and_verify_plan(
    path: &Path,
    confirm_sha256: &str,
    ledger_path: Option<&Path>,
) -> DeployResult<(DeployPlan, String)> {
    let bytes =
        fs::read(path).map_err(|_| DeployError::Input("failed to read plan file".into()))?;
    let actual_sha = sha256_bytes(&bytes);
    if actual_sha != confirm_sha256 {
        return Err(DeployError::PlanModified(format!(
            "plan digest mismatch: expected {confirm_sha256}, actual {actual_sha}"
        )));
    }
    let plan: DeployPlan = serde_json::from_slice(&bytes)
        .map_err(|_| DeployError::Input("invalid plan JSON".into()))?;
    if plan.schema_version != SCHEMA_VERSION {
        return Err(DeployError::Input(format!(
            "unsupported plan schema_version {}",
            plan.schema_version
        )));
    }
    let expires = parse_utc(&plan.expires_at_utc)?;
    if now_utc() > expires {
        return Err(DeployError::PlanExpired(format!(
            "plan {} expired at {}",
            plan.run_id, plan.expires_at_utc
        )));
    }
    if let Some(ledger) = ledger_path {
        let used = load_used_plan_hashes(ledger)?;
        if used.contains(&actual_sha) {
            return Err(DeployError::PlanReplayed(format!(
                "plan digest {actual_sha} was already executed"
            )));
        }
    }
    Ok((plan, actual_sha))
}

pub fn verify_plan_against_pins(plan: &DeployPlan, pins: &PinsCatalog) -> DeployResult<()> {
    if plan.action == PlanAction::Rollback {
        return Ok(());
    }
    let release = pins.find_release(&plan.module, &plan.tag)?;
    if release.repository != plan.repository || release.commit != plan.commit {
        return Err(DeployError::PinMismatch(
            "plan repository or commit does not match independent trusted pins".into(),
        ));
    }
    if release.signature_required && !plan.signature_required {
        return Err(DeployError::SignatureInvalid(
            "plan attempted to downgrade required signature".into(),
        ));
    }
    for t in &plan.targets {
        let plat_pin = release.platforms.get(&t.platform).ok_or_else(|| {
            DeployError::PlatformMismatch(format!(
                "plan platform '{}' missing from trusted pins",
                t.platform
            ))
        })?;
        if plat_pin.archive_sha256 != t.archive_sha256
            || plat_pin.receipt_sha256 != t.receipt_sha256
            || plat_pin.asset != t.asset
        {
            return Err(DeployError::PinMismatch(format!(
                "plan digests for target '{}' do not match independent trusted pins",
                t.alias
            )));
        }
    }
    Ok(())
}

pub fn default_ledger_path(cfg: &DeployConfig) -> Option<PathBuf> {
    if let Some(p) = &cfg.defaults.ledger_path {
        return Some(PathBuf::from(p));
    }
    crate::config::default_config_path()
        .and_then(|p| p.parent().map(|d| d.join("used-plans.jsonl")))
}

fn load_used_plan_hashes(path: &Path) -> DeployResult<HashSet<String>> {
    let mut set = HashSet::new();
    if !path.exists() {
        return Ok(set);
    }
    let text = fs::read_to_string(path)?;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(line)
            && let Some(h) = v.get("plan_sha256").and_then(|x| x.as_str())
        {
            set.insert(h.to_owned());
        }
    }
    Ok(set)
}

pub fn record_used_plan(path: &Path, run_id: &str, plan_sha256: &str) -> DeployResult<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut f = OpenOptions::new().create(true).append(true).open(path)?;
    let entry = serde_json::json!({
        "run_id": run_id,
        "plan_sha256": plan_sha256,
        "recorded_at_utc": format_utc(now_utc()),
    });
    writeln!(f, "{entry}")?;
    f.sync_all()?;
    Ok(())
}
