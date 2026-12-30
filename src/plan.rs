use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::SCHEMA_VERSION;
use crate::archive::sha256_bytes;
use crate::config::{
    ConsumerKind, DeployConfig, PinsCatalog, ServiceRef, TargetConfig, TransportKind,
};
use crate::error::{DeployError, DeployResult};
use crate::transport::resolve_ssh_effective_identity;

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
    pub target_binding_sha256: String,
    pub target_exec_binding_sha256: String,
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

#[derive(Serialize)]
struct TargetExecBinding<'a> {
    schema: u32,
    platform: &'a str,
    module: &'a str,
    install_root: &'a str,
    staging_root: &'a str,
    effective_lock_dir: String,
    release_bin: &'a str,
    launcher_identity: String,
    consumer: ConsumerKind,
    service: Option<&'a ServiceRef>,
    consumer_hook: Option<&'a str>,
    retain_healthy_slots: usize,
}

#[derive(Serialize)]
struct TargetCoordinatorBinding<'a> {
    schema: u32,
    alias: &'a str,
    transport: TransportKind,
    ssh_alias: Option<&'a str>,
    effective_ssh_destination: Option<String>,
    effective_ssh_host: Option<String>,
    effective_ssh_user: Option<String>,
    effective_ssh_port: Option<u16>,
    pinned_host_identity_sha256: Option<String>,
    effective_deploy_bin: &'a str,
    permitted_module: &'a str,
    rollback_policy: &'a str,
    exec_binding_sha256: &'a str,
}

pub fn effective_lock_dir_string(
    staging_root: &str,
    install_root: &str,
    lock_dir: Option<&str>,
    is_rollback: bool,
) -> String {
    if let Some(ld) = lock_dir {
        return ld.to_owned();
    }
    let base = if is_rollback {
        install_root
    } else {
        staging_root
    };
    let sep = if base.contains('\\') && !base.contains('/') {
        "\\"
    } else {
        "/"
    };
    format!("{}{sep}.locks", base.trim_end_matches(['/', '\\']))
}

#[allow(clippy::too_many_arguments)]
pub fn compute_target_exec_binding_sha256(
    platform: &str,
    module: &str,
    install_root: &str,
    staging_root: &str,
    lock_dir: Option<&str>,
    release_bin: &str,
    launcher_dir: Option<&str>,
    consumer: ConsumerKind,
    service: Option<&ServiceRef>,
    consumer_hook: Option<&str>,
    retain_healthy_slots: usize,
    is_rollback: bool,
) -> String {
    let effective_lock_dir =
        effective_lock_dir_string(staging_root, install_root, lock_dir, is_rollback);
    let launcher_identity = launcher_dir.unwrap_or(install_root).to_owned();
    let payload = TargetExecBinding {
        schema: 1,
        platform,
        module,
        install_root,
        staging_root,
        effective_lock_dir,
        release_bin,
        launcher_identity,
        consumer,
        service,
        consumer_hook,
        retain_healthy_slots,
    };
    let bytes = serde_json::to_vec(&payload).expect("canonical binding serialization must succeed");
    sha256_bytes(&bytes)
}

pub fn compute_target_binding_digests(
    target: &TargetConfig,
    module: &str,
    rollback_policy: &str,
    retain_healthy_slots: usize,
    is_rollback: bool,
) -> DeployResult<(String, String)> {
    if target.direct_sha256.is_some() {
        return Err(DeployError::Config(format!(
            "direct installation '{}' is inventory-only",
            target.alias
        )));
    }
    let exec_binding = compute_target_exec_binding_sha256(
        &target.platform,
        module,
        &target.install_root,
        &target.staging_root,
        target.lock_dir.as_deref(),
        &target.release_bin,
        target.launcher_dir.as_deref(),
        target.consumer,
        target.service.as_ref(),
        target.consumer_hook.as_deref(),
        retain_healthy_slots,
        is_rollback,
    );

    let (eff_dest, eff_host, eff_user, eff_port, host_id_sha) = match target.transport {
        TransportKind::Local => (None, None, None, None, None),
        TransportKind::Ssh => {
            let id = resolve_ssh_effective_identity(target)?;
            (
                Some(id.destination),
                Some(id.hostname),
                id.user,
                Some(id.port),
                Some(id.pinned_host_identity_sha256),
            )
        }
    };

    let coord = TargetCoordinatorBinding {
        schema: 1,
        alias: &target.alias,
        transport: target.transport,
        ssh_alias: target.ssh_alias.as_deref(),
        effective_ssh_destination: eff_dest,
        effective_ssh_host: eff_host,
        effective_ssh_user: eff_user,
        effective_ssh_port: eff_port,
        pinned_host_identity_sha256: host_id_sha,
        effective_deploy_bin: target.deploy_bin.as_deref().unwrap_or("joons-deploy"),
        permitted_module: module,
        rollback_policy,
        exec_binding_sha256: &exec_binding,
    };
    let bytes = serde_json::to_vec(&coord).expect("canonical binding serialization must succeed");
    Ok((sha256_bytes(&bytes), exec_binding))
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
    let rollback_policy = "auto_rollback_on_probe_failure";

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
        let (target_binding_sha256, target_exec_binding_sha256) = compute_target_binding_digests(
            t,
            module,
            rollback_policy,
            cfg.defaults.retain_healthy_slots,
            false,
        )?;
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
            target_binding_sha256,
            target_exec_binding_sha256,
        });
    }
    if local_archive.is_some() {
        let unique_shas: std::collections::BTreeSet<&str> =
            targets.iter().map(|t| t.archive_sha256.as_str()).collect();
        if unique_shas.len() > 1 {
            return Err(DeployError::Input(
                "single --local-archive cannot satisfy targets expecting different platform archive hashes; split plan by platform".into(),
            ));
        }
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
        rollback_policy: rollback_policy.into(),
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
    let rollback_policy = "restore_verified_slot";
    let (target_binding_sha256, target_exec_binding_sha256) = compute_target_binding_digests(
        target,
        module,
        rollback_policy,
        cfg.defaults.retain_healthy_slots,
        true,
    )?;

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
        rollback_policy: rollback_policy.into(),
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
            target_binding_sha256,
            target_exec_binding_sha256,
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
        let claim_file = plan_claim_file_path(ledger, &actual_sha);
        if claim_file.exists() {
            return Err(DeployError::PlanReplayed(format!(
                "plan digest {actual_sha} was already claimed"
            )));
        }
        let used = load_used_plan_hashes(ledger)?;
        if used.contains(&actual_sha) {
            return Err(DeployError::PlanReplayed(format!(
                "plan digest {actual_sha} was already executed"
            )));
        }
    }
    Ok((plan, actual_sha))
}

pub fn verify_plan_target_bindings(plan: &DeployPlan, cfg: &DeployConfig) -> DeployResult<()> {
    let is_rollback = plan.action == PlanAction::Rollback;
    for pt in &plan.targets {
        let target_cfg = cfg
            .targets
            .iter()
            .find(|t| t.alias == pt.alias)
            .ok_or_else(|| {
                DeployError::TargetChanged(format!(
                    "target alias '{}' no longer exists in configuration",
                    pt.alias
                ))
            })?;
        if !target_cfg
            .approved_modules
            .iter()
            .any(|m| m == &plan.module)
        {
            return Err(DeployError::TargetChanged(format!(
                "module '{}' is no longer approved for target '{}'",
                plan.module, pt.alias
            )));
        }
        let (actual_binding, actual_exec_binding) = compute_target_binding_digests(
            target_cfg,
            &plan.module,
            &plan.rollback_policy,
            plan.retain_healthy_slots,
            is_rollback,
        )?;
        if actual_binding != pt.target_binding_sha256
            || actual_exec_binding != pt.target_exec_binding_sha256
        {
            return Err(DeployError::TargetChanged(format!(
                "effective target configuration or SSH identity drifted for '{}' after plan approval; generate a new plan",
                pt.alias
            )));
        }
    }
    Ok(())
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
        .or_else(|| {
            Some(
                std::env::temp_dir()
                    .join("joons-deploy-state")
                    .join("used-plans.jsonl"),
            )
        })
}

pub fn plan_claims_dir(ledger_path: &Path) -> PathBuf {
    ledger_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .join("claims")
}

pub fn plan_claim_file_path(ledger_path: &Path, plan_sha256: &str) -> PathBuf {
    plan_claims_dir(ledger_path).join(format!("{plan_sha256}.claim.json"))
}

fn ensure_private_dir(dir: &Path) -> DeployResult<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn sync_dir_best_effort(dir: &Path) {
    #[cfg(unix)]
    if let Ok(d) = fs::File::open(dir) {
        let _ = d.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

/// Atomically claims a plan digest via exclusive file creation (O_CREAT | O_EXCL) before any side effects.
/// Appends an audit record to the append-only ledger. Never deletes the claim after creation.
pub fn claim_plan_atomic(
    ledger_path: &Path,
    run_id: &str,
    plan_sha256: &str,
) -> DeployResult<PathBuf> {
    if !crate::config::is_valid_sha256(plan_sha256) {
        return Err(DeployError::Input("invalid plan_sha256 digest".into()));
    }
    if let Some(parent) = ledger_path.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_private_dir(parent)?;
    }
    let claims_dir = plan_claims_dir(ledger_path);
    ensure_private_dir(&claims_dir)?;

    let claim_path = claims_dir.join(format!("{plan_sha256}.claim.json"));
    let mut file = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&claim_path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            return Err(DeployError::PlanReplayed(format!(
                "plan digest {plan_sha256} was already claimed or executed"
            )));
        }
        Err(e) => return Err(DeployError::Io(e)),
    };

    let claim_doc = serde_json::json!({
        "run_id": run_id,
        "plan_sha256": plan_sha256,
        "state": "claimed",
        "pid": std::process::id(),
        "claimed_at_utc": format_utc(now_utc()),
    });
    let bytes = serde_json::to_vec_pretty(&claim_doc).unwrap_or_default();
    file.write_all(&bytes)?;
    file.sync_all()?;
    drop(file);
    sync_dir_best_effort(&claims_dir);

    append_ledger_entry(ledger_path, run_id, plan_sha256, "claimed", None)?;
    Ok(claim_path)
}

/// Updates claim state after execution while keeping the claim file intact to prevent replay after crash/restart.
pub fn finalize_plan_claim(
    ledger_path: &Path,
    claim_path: &Path,
    run_id: &str,
    plan_sha256: &str,
    state: &str,
    exit_code: i32,
) -> DeployResult<()> {
    let updated = serde_json::json!({
        "run_id": run_id,
        "plan_sha256": plan_sha256,
        "state": state,
        "exit_code": exit_code,
        "pid": std::process::id(),
        "updated_at_utc": format_utc(now_utc()),
    });
    let tmp_path = claim_path.with_extension("json.tmp");
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp_path)?;
    f.write_all(&serde_json::to_vec_pretty(&updated).unwrap_or_default())?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp_path, claim_path)?;
    append_ledger_entry(ledger_path, run_id, plan_sha256, state, Some(exit_code))
}

fn append_ledger_entry(
    path: &Path,
    run_id: &str,
    plan_sha256: &str,
    state: &str,
    exit_code: Option<i32>,
) -> DeployResult<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_private_dir(parent)?;
    }
    let mut f = OpenOptions::new().create(true).append(true).open(path)?;
    let entry = serde_json::json!({
        "run_id": run_id,
        "plan_sha256": plan_sha256,
        "state": state,
        "exit_code": exit_code,
        "recorded_at_utc": format_utc(now_utc()),
    });
    writeln!(f, "{entry}")?;
    f.sync_all()?;
    Ok(())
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
    let _ = claim_plan_atomic(path, run_id, plan_sha256)?;
    Ok(())
}
