use std::collections::HashMap;
use std::path::Path;
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::archive::sha256_file;
use crate::config::{DeployConfig, PinsCatalog, TargetConfig, TransportKind};
use crate::error::{DeployError, DeployResult};
use crate::plan::{
    DeployPlan, PlanAction, PlannedTarget, claim_plan_atomic, default_ledger_path,
    finalize_plan_claim, format_utc, now_utc, verify_plan_against_pins,
    verify_plan_target_bindings,
};
use crate::probe::ProbeResult;
use crate::target::{TargetRequest, TargetResponse, execute_target_request, inspect_local_version};
use crate::transport::{acquire_artifact, scp_upload, ssh_exec_stdin_json};
use crate::{BUILD_COMMIT, MODULE, PRODUCT, REVISION, SCHEMA_VERSION};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetReportEntry {
    pub alias: String,
    pub platform: String,
    pub status: String,
    pub phase: String,
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub previous_receipt: Option<String>,
    pub requested_receipt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_sha256: Option<String>,
    pub observed_build: Option<String>,
    pub installed_state: String,
    pub live_state: String,
    pub catalog_synced: Option<bool>,
    pub probe_result: Option<ProbeResult>,
    pub rollback_result: Option<String>,
    pub cleanup_candidates: Vec<String>,
    #[serde(default)]
    pub cleanup_error: Option<String>,
    pub elapsed_ms: u64,
    pub timestamp_utc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployReport {
    pub schema_version: u32,
    pub product: String,
    pub module: String,
    pub revision: String,
    pub build_commit: String,
    pub run_id: String,
    pub plan_sha256: String,
    pub action: PlanAction,
    pub target_module: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_repository: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_source_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_source_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision_note: Option<String>,
    pub tag: String,
    pub timestamp_utc: String,
    pub exit_code: i32,
    pub results: Vec<TargetReportEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_saved: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_write_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledger_finalized: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledger_error: Option<String>,
}

pub async fn query_target_version(
    cfg: &DeployConfig,
    target: &TargetConfig,
    allow_remote: bool,
) -> (Option<String>, Option<String>, String) {
    match target.transport {
        TransportKind::Local => {
            if let Some(expected) = &target.direct_sha256 {
                let path = Path::new(&target.install_root).join(format!(
                    "{}{}",
                    target.approved_modules[0],
                    std::env::consts::EXE_SUFFIX
                ));
                let state = match path.symlink_metadata() {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => "uninstalled",
                    Ok(meta) if meta.is_file() => match sha256_file(&path) {
                        Ok(hash) if hash == *expected => "direct_match",
                        Ok(_) => "direct_mismatch",
                        Err(_) => "unknown",
                    },
                    _ => "unknown",
                };
                return (None, None, state.into());
            }
            let info = inspect_local_version(Path::new(&target.install_root));
            (info.active_receipt, info.active_commit, info.state)
        }
        TransportKind::Ssh => {
            if !allow_remote {
                return (None, None, "remote_unprobed".into());
            }
            let deploy_bin = target.deploy_bin.as_deref().unwrap_or("joons-deploy");
            let req = TargetRequest::Versions {
                install_root: target.install_root.clone(),
            };
            let Ok(payload) = serde_json::to_vec(&req) else {
                return (None, None, "unknown".into());
            };
            match ssh_exec_stdin_json(
                target,
                deploy_bin,
                &payload,
                cfg.defaults.connect_timeout_secs,
                cfg.defaults.command_timeout_secs,
                false,
            )
            .await
            {
                Ok(stdout) => match serde_json::from_slice::<TargetResponse>(&stdout) {
                    Ok(resp) => (
                        resp.active_receipt,
                        resp.observed_build,
                        resp.installed_state,
                    ),
                    Err(_) => (None, None, "unknown".into()),
                },
                Err(DeployError::PendingUnreachable(_)) => {
                    (None, None, "pending_unreachable".into())
                }
                Err(_) => (None, None, "unknown".into()),
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetVersionObservation {
    pub active_receipt: Option<String>,
    pub active_commit: Option<String>,
    pub state: String,
}

fn sanitize_report_detail(raw: Option<String>) -> Option<String> {
    let s = raw?;
    let collapsed: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if collapsed.is_empty() {
        return None;
    }
    let lowered = collapsed.to_ascii_lowercase();
    for needle in [
        "bearer ",
        "token=",
        "password=",
        "secret=",
        "api_key=",
        "apikey=",
    ] {
        if lowered.contains(needle) {
            return Some("[redacted]".into());
        }
    }
    const MAX_DETAIL_CHARS: usize = 160;
    let truncated = if collapsed.chars().count() > MAX_DETAIL_CHARS {
        let mut out: String = collapsed.chars().take(MAX_DETAIL_CHARS).collect();
        out.push_str("...");
        out
    } else {
        collapsed
    };
    Some(truncated)
}

pub type TargetVersionTuple = (Option<String>, Option<String>, String);

pub async fn query_targets_versions(
    cfg: &DeployConfig,
    selected: &[&TargetConfig],
    allow_remote: bool,
) -> Vec<TargetVersionTuple> {
    const MAX_CONCURRENCY: usize = 4;
    // Only local targets need work when SSH probes are disabled.
    if selected.len() <= 1
        || (!allow_remote
            && selected
                .iter()
                .filter(|t| t.transport == TransportKind::Local)
                .nth(1)
                .is_none())
    {
        let mut out = Vec::with_capacity(selected.len());
        for t in selected {
            out.push(query_target_version(cfg, t, allow_remote).await);
        }
        return out;
    }
    let mut ordered = vec![None; selected.len()];
    let cfg = std::sync::Arc::new(cfg.clone());
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENCY));
    let mut set = tokio::task::JoinSet::new();
    for (idx, t) in selected.iter().enumerate() {
        if !allow_remote && t.transport == TransportKind::Ssh {
            ordered[idx] = Some(query_target_version(&cfg, t, false).await);
            continue;
        }
        let cfg_c = std::sync::Arc::clone(&cfg);
        let t_c = (*t).clone();
        let sem_c = std::sync::Arc::clone(&sem);
        set.spawn(async move {
            let _permit = sem_c.acquire_owned().await;
            let res = query_target_version(&cfg_c, &t_c, allow_remote).await;
            (idx, res)
        });
    }
    while let Some(joined) = set.join_next().await {
        if let Ok((idx, res)) = joined {
            ordered[idx] = Some(res);
        }
    }
    ordered
        .into_iter()
        .map(|item| item.unwrap_or((None, None, "unknown".into())))
        .collect()
}

pub async fn collect_previous_receipt_observations(
    cfg: &DeployConfig,
    selected: &[&TargetConfig],
    allow_remote: bool,
) -> HashMap<String, TargetVersionObservation> {
    let mut map = HashMap::with_capacity(selected.len());
    let rows = query_targets_versions(cfg, selected, allow_remote).await;
    for (t, (active_receipt, active_commit, state)) in selected.iter().zip(rows) {
        map.insert(
            t.alias.clone(),
            TargetVersionObservation {
                active_receipt,
                active_commit,
                state,
            },
        );
    }
    map
}

pub fn resolve_verified_previous_receipts(
    selected: &[&TargetConfig],
    observations: &HashMap<String, TargetVersionObservation>,
) -> DeployResult<HashMap<String, Option<String>>> {
    let mut verified = HashMap::with_capacity(selected.len());
    let mut unprobed = Vec::new();
    let mut unreachable_or_unknown = Vec::new();

    for t in selected {
        let Some(obs) = observations.get(&t.alias) else {
            unreachable_or_unknown.push(format!("{}(missing_observation)", t.alias));
            continue;
        };
        match obs.state.as_str() {
            "installed" | "direct_match" | "direct_mismatch" => {
                verified.insert(t.alias.clone(), obs.active_receipt.clone());
            }
            "uninstalled" => {
                verified.insert(t.alias.clone(), None);
            }
            "remote_unprobed" => {
                unprobed.push(t.alias.clone());
            }
            other => {
                unreachable_or_unknown.push(format!("{}({})", t.alias, other));
            }
        }
    }

    if !unprobed.is_empty() {
        return Err(DeployError::Input(format!(
            "cannot build safe retry plan for unprobed remote target(s) [{}]; re-run with --probe-remote to verify current installed receipt",
            unprobed.join(", ")
        )));
    }
    if !unreachable_or_unknown.is_empty() {
        return Err(DeployError::PendingUnreachable(format!(
            "cannot build retry plan because target state could not be verified for [{}]; wait until reachable and re-run with --probe-remote",
            unreachable_or_unknown.join(", ")
        )));
    }

    Ok(verified)
}

pub async fn collect_previous_receipts(
    cfg: &DeployConfig,
    selected: &[&TargetConfig],
    allow_remote: bool,
) -> HashMap<String, Option<String>> {
    collect_previous_receipt_observations(cfg, selected, allow_remote)
        .await
        .into_iter()
        .map(|(k, v)| (k, v.active_receipt))
        .collect()
}

pub async fn execute_plan(
    cfg: &DeployConfig,
    pins: Option<&PinsCatalog>,
    plan: &DeployPlan,
    plan_sha256: &str,
) -> DeployResult<DeployReport> {
    if plan.action != PlanAction::Rollback {
        let pins = pins.ok_or_else(|| {
            DeployError::Config("independent trusted pins file required for apply/retry".into())
        })?;
        verify_plan_against_pins(plan, pins)?;
    }

    // Validate all bound target configurations & SSH identities BEFORE claiming or uploading anything.
    verify_plan_target_bindings(plan, cfg)?;

    if plan.targets.is_empty() {
        return Err(DeployError::Input(
            "plan contains no target work (0 targets to apply); refusing to claim or consume plan"
                .into(),
        ));
    }

    // Atomically claim the plan digest via O_EXCL before any side effects.
    let ledger = default_ledger_path(cfg)
        .ok_or_else(|| DeployError::Config("unable to resolve coordinator state ledger".into()))?;
    let claim_path = claim_plan_atomic(&ledger, &plan.run_id, plan_sha256)?;

    let dl_tmp = tempfile::tempdir()?;
    let mut results = Vec::with_capacity(plan.targets.len());
    let mut halted = false;

    for pt in &plan.targets {
        let start = Instant::now();
        if halted {
            results.push(TargetReportEntry {
                alias: pt.alias.clone(),
                platform: pt.platform.clone(),
                status: "skipped_after_failure".into(),
                phase: "skipped".into(),
                error_code: None,
                detail: None,
                previous_receipt: pt.previous_receipt.clone(),
                requested_receipt: pt.receipt_sha256.clone(),
                archive_sha256: (!pt.archive_sha256.is_empty()).then(|| pt.archive_sha256.clone()),
                observed_build: None,
                installed_state: "unchanged".into(),
                live_state: "unchanged".into(),
                catalog_synced: None,
                probe_result: None,
                rollback_result: None,
                cleanup_candidates: Vec::new(),
                cleanup_error: None,
                elapsed_ms: 0,
                timestamp_utc: format_utc(now_utc()),
            });
            continue;
        }

        let target_cfg = match cfg.targets.iter().find(|t| t.alias == pt.alias) {
            Some(t) => t,
            None => {
                halted = true;
                results.push(failure_entry(
                    pt,
                    "preflight",
                    "TARGET_CHANGED",
                    "failed",
                    start.elapsed().as_millis() as u64,
                ));
                continue;
            }
        };

        let resp = match plan.action {
            PlanAction::Rollback => {
                execute_single_rollback(cfg, target_cfg, plan, plan_sha256, pt).await
            }
            PlanAction::Apply | PlanAction::Retry => {
                let pubkey = pins
                    .and_then(|p| p.find_release(&plan.module, &plan.tag).ok())
                    .and_then(|r| r.minisign_pubkey.clone());
                execute_single_apply(
                    cfg,
                    target_cfg,
                    plan,
                    plan_sha256,
                    pt,
                    pubkey,
                    dl_tmp.path(),
                )
                .await
            }
        };

        let elapsed = start.elapsed().as_millis() as u64;
        let is_hard_stop = !matches!(
            resp.status.as_str(),
            "verified" | "unchanged" | "pending_unreachable"
        );
        if is_hard_stop {
            halted = true;
        }

        results.push(TargetReportEntry {
            alias: pt.alias.clone(),
            platform: pt.platform.clone(),
            status: resp.status,
            phase: resp.phase,
            error_code: resp.error_code,
            detail: sanitize_report_detail(resp.detail),
            previous_receipt: resp.previous_receipt,
            requested_receipt: pt.receipt_sha256.clone(),
            archive_sha256: (!pt.archive_sha256.is_empty()).then(|| pt.archive_sha256.clone()),
            observed_build: resp.observed_build,
            installed_state: resp.installed_state,
            live_state: resp.live_state,
            catalog_synced: resp.catalog_synced,
            probe_result: resp.probe_result,
            rollback_result: resp.rollback_result,
            cleanup_candidates: resp.cleanup_candidates,
            cleanup_error: resp.cleanup_error,
            elapsed_ms: elapsed,
            timestamp_utc: format_utc(now_utc()),
        });
    }

    let exit_code = compute_report_exit_code(plan.action, &results);
    let final_state = compute_final_claim_state(exit_code, &results);
    let (ledger_finalized, ledger_error) = match finalize_plan_claim(
        &ledger,
        &claim_path,
        &plan.run_id,
        plan_sha256,
        final_state,
        exit_code,
    ) {
        Ok(()) => (Some(true), None),
        Err(e) => (Some(false), Some(e.code().to_owned())),
    };

    Ok(DeployReport {
        schema_version: SCHEMA_VERSION,
        product: PRODUCT.into(),
        module: MODULE.into(),
        revision: REVISION.into(),
        build_commit: BUILD_COMMIT.into(),
        run_id: plan.run_id.clone(),
        plan_sha256: plan_sha256.to_owned(),
        action: plan.action,
        target_module: plan.module.clone(),
        target_repository: Some(plan.repository.clone()),
        target_source_commit: Some(plan.commit.clone()),
        target_source_ref: Some(format!("{}@{}", plan.repository, plan.commit)),
        revision_note: Some("revision is the static module series label; source provenance is bound by target_source_ref (repo@source_sha), requested_receipt, archive_sha256, and observed_build.".into()),
        tag: plan.tag.clone(),
        timestamp_utc: format_utc(now_utc()),
        exit_code,
        results,
        report_saved: None,
        report_write_error: None,
        ledger_finalized,
        ledger_error,
    })
}

pub fn compute_final_claim_state(exit_code: i32, results: &[TargetReportEntry]) -> &'static str {
    if results.iter().any(|r| r.status == "unknown") {
        "unknown"
    } else if exit_code == 0 {
        "completed"
    } else if exit_code == 3 {
        "pending_unreachable"
    } else {
        "failed"
    }
}

pub fn compute_report_exit_code(action: PlanAction, results: &[TargetReportEntry]) -> i32 {
    let mut has_pending = false;
    for r in results {
        match r.status.as_str() {
            "verified" | "unchanged" => {}
            "rolled_back" if action == PlanAction::Rollback && r.error_code.is_none() => {}
            "pending_unreachable" => has_pending = true,
            _ => return 1,
        }
    }
    if has_pending { 3 } else { 0 }
}

fn failure_entry(
    pt: &PlannedTarget,
    phase: &str,
    code: &str,
    status: &str,
    elapsed_ms: u64,
) -> TargetReportEntry {
    TargetReportEntry {
        alias: pt.alias.clone(),
        platform: pt.platform.clone(),
        status: status.into(),
        phase: phase.into(),
        error_code: Some(code.into()),
        detail: None,
        previous_receipt: pt.previous_receipt.clone(),
        requested_receipt: pt.receipt_sha256.clone(),
        archive_sha256: (!pt.archive_sha256.is_empty()).then(|| pt.archive_sha256.clone()),
        observed_build: None,
        installed_state: "unknown".into(),
        live_state: "unknown".into(),
        catalog_synced: None,
        probe_result: None,
        rollback_result: None,
        cleanup_candidates: Vec::new(),
        cleanup_error: None,
        elapsed_ms,
        timestamp_utc: format_utc(now_utc()),
    }
}

async fn execute_single_apply(
    cfg: &DeployConfig,
    target: &TargetConfig,
    plan: &DeployPlan,
    plan_sha256: &str,
    pt: &PlannedTarget,
    minisign_pubkey: Option<String>,
    dl_dir: &Path,
) -> TargetResponse {
    let local_override = pt.local_archive.as_deref().map(Path::new);
    let archive_local = match acquire_artifact(
        &plan.repository,
        &plan.tag,
        &pt.asset,
        local_override,
        dl_dir,
        cfg.defaults.command_timeout_secs,
    )
    .await
    {
        Ok(p) => p,
        Err(e) => {
            return TargetResponse {
                status: "failed".into(),
                phase: "acquire".into(),
                error_code: Some(e.code().into()),
                detail: Some(e.to_string()),
                previous_receipt: pt.previous_receipt.clone(),
                active_receipt: pt.previous_receipt.clone(),
                observed_build: None,
                installed_state: "unchanged".into(),
                live_state: "unchanged".into(),
                catalog_synced: None,
                probe_result: None,
                rollback_result: None,
                cleanup_candidates: Vec::new(),
                cleanup_error: None,
            };
        }
    };

    let sig_local = if plan.signature_required {
        if let Some(sig_asset) = pt.signature_asset.as_deref() {
            let local_sig = local_override.map(|p| {
                let mut s = p.as_os_str().to_os_string();
                s.push(".minisig");
                std::path::PathBuf::from(s)
            });
            acquire_artifact(
                &plan.repository,
                &plan.tag,
                sig_asset,
                local_sig.as_deref().filter(|p| p.is_file()),
                dl_dir,
                cfg.defaults.command_timeout_secs,
            )
            .await
            .ok()
        } else {
            None
        }
    } else {
        None
    };

    match target.transport {
        TransportKind::Local => {
            let req = TargetRequest::Apply {
                run_id: plan.run_id.clone(),
                plan_sha256: plan_sha256.to_owned(),
                expected_exec_binding_sha256: pt.target_exec_binding_sha256.clone(),
                module: plan.module.clone(),
                repository: plan.repository.clone(),
                commit: plan.commit.clone(),
                expected_platform: pt.platform.clone(),
                archive_path: archive_local.to_string_lossy().into_owned(),
                archive_sha256: pt.archive_sha256.clone(),
                receipt_sha256: pt.receipt_sha256.clone(),
                signature_required: plan.signature_required,
                signature_path: sig_local.map(|p| p.to_string_lossy().into_owned()),
                minisign_pubkey,
                min_glibc: pt.min_glibc.clone(),
                expected_previous_receipt: pt.previous_receipt.clone(),
                install_root: target.install_root.clone(),
                staging_root: target.staging_root.clone(),
                release_bin: target.release_bin.clone(),
                launcher_dir: target.launcher_dir.clone(),
                lock_dir: target.lock_dir.clone(),
                consumer: target.consumer,
                service: target.service.clone(),
                consumer_hook: target.consumer_hook.clone(),
                retain_healthy_slots: plan.retain_healthy_slots,
                command_timeout_secs: cfg.defaults.command_timeout_secs,
            };
            execute_target_request(req).await
        }
        TransportKind::Ssh => {
            // 1. Create unique private per-run upload directory on the target first.
            let prep_req = TargetRequest::PrepareRun {
                run_id: plan.run_id.clone(),
                staging_root: target.staging_root.clone(),
            };
            let prep_resp = dispatch_ssh_target(cfg, target, &prep_req, pt, false).await;
            if prep_resp.status != "verified" {
                return prep_resp;
            }
            let sep = if target.platform.starts_with("windows") {
                "\\"
            } else {
                "/"
            };
            let remote_upload_dir = prep_resp.detail.unwrap_or_else(|| {
                format!(
                    "{}{sep}runs{sep}{}{sep}upload",
                    target.staging_root.trim_end_matches(['/', '\\']),
                    plan.run_id
                )
            });
            let remote_archive = format!(
                "{}{sep}{}",
                remote_upload_dir.trim_end_matches(['/', '\\']),
                pt.asset
            );

            if let Err(e) = scp_upload(
                target,
                &archive_local,
                &remote_archive,
                cfg.defaults.connect_timeout_secs,
                cfg.defaults.command_timeout_secs,
            )
            .await
            {
                return TargetResponse {
                    status: if matches!(e, DeployError::PendingUnreachable(_)) {
                        "pending_unreachable".into()
                    } else {
                        "failed".into()
                    },
                    phase: "transfer".into(),
                    error_code: Some(e.code().into()),
                    detail: Some(e.to_string()),
                    previous_receipt: pt.previous_receipt.clone(),
                    active_receipt: pt.previous_receipt.clone(),
                    observed_build: None,
                    installed_state: "unchanged".into(),
                    live_state: "unchanged".into(),
                    catalog_synced: None,
                    probe_result: None,
                    rollback_result: None,
                    cleanup_candidates: Vec::new(),
                    cleanup_error: None,
                };
            }

            let mut remote_sig = None;
            if let Some(sig_path) = sig_local {
                let rsig = format!("{remote_archive}.minisig");
                if scp_upload(
                    target,
                    &sig_path,
                    &rsig,
                    cfg.defaults.connect_timeout_secs,
                    cfg.defaults.command_timeout_secs,
                )
                .await
                .is_ok()
                {
                    remote_sig = Some(rsig);
                }
            }

            let req = TargetRequest::Apply {
                run_id: plan.run_id.clone(),
                plan_sha256: plan_sha256.to_owned(),
                expected_exec_binding_sha256: pt.target_exec_binding_sha256.clone(),
                module: plan.module.clone(),
                repository: plan.repository.clone(),
                commit: plan.commit.clone(),
                expected_platform: pt.platform.clone(),
                archive_path: remote_archive,
                archive_sha256: pt.archive_sha256.clone(),
                receipt_sha256: pt.receipt_sha256.clone(),
                signature_required: plan.signature_required,
                signature_path: remote_sig,
                minisign_pubkey,
                min_glibc: pt.min_glibc.clone(),
                expected_previous_receipt: pt.previous_receipt.clone(),
                install_root: target.install_root.clone(),
                staging_root: target.staging_root.clone(),
                release_bin: target.release_bin.clone(),
                launcher_dir: target.launcher_dir.clone(),
                lock_dir: target.lock_dir.clone(),
                consumer: target.consumer,
                service: target.service.clone(),
                consumer_hook: target.consumer_hook.clone(),
                retain_healthy_slots: plan.retain_healthy_slots,
                command_timeout_secs: cfg.defaults.command_timeout_secs,
            };
            dispatch_ssh_target(cfg, target, &req, pt, true).await
        }
    }
}

async fn execute_single_rollback(
    cfg: &DeployConfig,
    target: &TargetConfig,
    plan: &DeployPlan,
    plan_sha256: &str,
    pt: &PlannedTarget,
) -> TargetResponse {
    let req = TargetRequest::Rollback {
        run_id: plan.run_id.clone(),
        plan_sha256: plan_sha256.to_owned(),
        expected_exec_binding_sha256: pt.target_exec_binding_sha256.clone(),
        module: plan.module.clone(),
        expected_platform: pt.platform.clone(),
        target_receipt: pt.receipt_sha256.clone(),
        expected_previous_receipt: pt.previous_receipt.clone(),
        install_root: target.install_root.clone(),
        staging_root: target.staging_root.clone(),
        release_bin: target.release_bin.clone(),
        launcher_dir: target.launcher_dir.clone(),
        lock_dir: target.lock_dir.clone(),
        consumer: target.consumer,
        service: target.service.clone(),
        consumer_hook: target.consumer_hook.clone(),
        retain_healthy_slots: plan.retain_healthy_slots,
        command_timeout_secs: cfg.defaults.command_timeout_secs,
    };
    match target.transport {
        TransportKind::Local => execute_target_request(req).await,
        TransportKind::Ssh => dispatch_ssh_target(cfg, target, &req, pt, true).await,
    }
}

async fn dispatch_ssh_target(
    cfg: &DeployConfig,
    target: &TargetConfig,
    req: &TargetRequest,
    pt: &PlannedTarget,
    post_switch_possible: bool,
) -> TargetResponse {
    let deploy_bin = target.deploy_bin.as_deref().unwrap_or("joons-deploy");
    let payload = match serde_json::to_vec(req) {
        Ok(b) => b,
        Err(_) => {
            return TargetResponse {
                status: "failed".into(),
                phase: "serialize".into(),
                error_code: Some("INPUT_ERROR".into()),
                detail: Some("failed to serialize target request".into()),
                previous_receipt: pt.previous_receipt.clone(),
                active_receipt: pt.previous_receipt.clone(),
                observed_build: None,
                installed_state: "unchanged".into(),
                live_state: "unchanged".into(),
                catalog_synced: None,
                probe_result: None,
                rollback_result: None,
                cleanup_candidates: Vec::new(),
                cleanup_error: None,
            };
        }
    };

    match ssh_exec_stdin_json(
        target,
        deploy_bin,
        &payload,
        cfg.defaults.connect_timeout_secs,
        cfg.defaults.command_timeout_secs,
        post_switch_possible,
    )
    .await
    {
        Ok(stdout) => {
            serde_json::from_slice::<TargetResponse>(&stdout).unwrap_or_else(|_| TargetResponse {
                status: "unknown".into(),
                phase: "activate".into(),
                error_code: Some("DISCONNECT_AFTER_SWITCH".into()),
                detail: Some("invalid or truncated response from target after invocation".into()),
                previous_receipt: pt.previous_receipt.clone(),
                active_receipt: None,
                observed_build: None,
                installed_state: "unknown".into(),
                live_state: "unknown".into(),
                catalog_synced: None,
                probe_result: None,
                rollback_result: None,
                cleanup_candidates: Vec::new(),
                cleanup_error: None,
            })
        }
        Err(e) => TargetResponse {
            status: match e {
                DeployError::PendingUnreachable(_) => "pending_unreachable".into(),
                DeployError::DisconnectAfterSwitch(_) => "unknown".into(),
                _ => "failed".into(),
            },
            phase: "remote_exec".into(),
            error_code: Some(e.code().into()),
            detail: Some(e.to_string()),
            previous_receipt: pt.previous_receipt.clone(),
            active_receipt: None,
            observed_build: None,
            installed_state: "unknown".into(),
            live_state: "unknown".into(),
            catalog_synced: None,
            probe_result: None,
            rollback_result: None,
            cleanup_candidates: Vec::new(),
            cleanup_error: None,
        },
    }
}

#[cfg(test)]
mod engine_state_tests {
    use super::*;
    use crate::config::{ConsumerKind, TransportKind};

    fn entry(status: &str) -> TargetReportEntry {
        TargetReportEntry {
            alias: "node-a".into(),
            platform: "linux-x86_64".into(),
            status: status.into(),
            phase: "apply".into(),
            error_code: None,
            detail: None,
            previous_receipt: None,
            requested_receipt: "a".repeat(64),
            archive_sha256: None,
            observed_build: None,
            installed_state: "unchanged".into(),
            live_state: "unchanged".into(),
            catalog_synced: None,
            probe_result: None,
            rollback_result: None,
            cleanup_candidates: Vec::new(),
            cleanup_error: None,
            elapsed_ms: 1,
            timestamp_utc: "2026-12-21T00:00:00Z".into(),
        }
    }

    fn dummy_target(alias: &str) -> TargetConfig {
        TargetConfig {
            alias: alias.into(),
            platform: "linux-x86_64".into(),
            transport: TransportKind::Ssh,
            groups: vec!["prod".into()],
            ssh_alias: None,
            ssh_host: Some("example".into()),
            ssh_user: None,
            ssh_port: None,
            ssh_host_key: None,
            ssh_known_hosts: None,
            install_root: "/opt/slots".into(),
            staging_root: "/tmp/stage".into(),
            release_bin: "/usr/local/bin/joons-release".into(),
            deploy_bin: Some("/usr/local/bin/joons-deploy".into()),
            launcher_dir: None,
            lock_dir: None,
            approved_modules: vec!["joons-deploy".into()],
            consumer: ConsumerKind::Stdio,
            service: None,
            consumer_hook: None,
            direct_sha256: None,
        }
    }

    #[test]
    fn final_claim_state_distinguishes_completed_failed_pending_and_unknown() {
        let ok = vec![entry("verified")];
        assert_eq!(compute_report_exit_code(PlanAction::Apply, &ok), 0);
        assert_eq!(compute_final_claim_state(0, &ok), "completed");

        let pending = vec![entry("pending_unreachable")];
        let pending_code = compute_report_exit_code(PlanAction::Apply, &pending);
        assert_eq!(pending_code, 3);
        assert_eq!(
            compute_final_claim_state(pending_code, &pending),
            "pending_unreachable"
        );

        let failed = vec![entry("failed")];
        let fail_code = compute_report_exit_code(PlanAction::Apply, &failed);
        assert_eq!(fail_code, 1);
        assert_eq!(compute_final_claim_state(fail_code, &failed), "failed");

        let unk = vec![entry("unknown")];
        let unk_code = compute_report_exit_code(PlanAction::Apply, &unk);
        assert_eq!(unk_code, 1);
        assert_eq!(compute_final_claim_state(unk_code, &unk), "unknown");
    }

    #[test]
    fn verified_previous_receipts_separates_installed_uninstalled_unprobed_and_unreachable() {
        let t_inst = dummy_target("recovered-ssh");
        let t_uninst = dummy_target("fresh-ssh");
        let mut obs = HashMap::new();
        obs.insert(
            "recovered-ssh".into(),
            TargetVersionObservation {
                active_receipt: Some("r".repeat(64)),
                active_commit: Some("c".repeat(40)),
                state: "installed".into(),
            },
        );
        obs.insert(
            "fresh-ssh".into(),
            TargetVersionObservation {
                active_receipt: None,
                active_commit: None,
                state: "uninstalled".into(),
            },
        );
        let resolved = resolve_verified_previous_receipts(&[&t_inst, &t_uninst], &obs)
            .expect("verified installed and uninstalled should succeed");
        assert_eq!(
            resolved.get("recovered-ssh").cloned().flatten(),
            Some("r".repeat(64))
        );
        assert_eq!(resolved.get("fresh-ssh").cloned().flatten(), None);

        let mut obs_unprobed = HashMap::new();
        obs_unprobed.insert(
            "recovered-ssh".into(),
            TargetVersionObservation {
                active_receipt: None,
                active_commit: None,
                state: "remote_unprobed".into(),
            },
        );
        let err = resolve_verified_previous_receipts(&[&t_inst], &obs_unprobed)
            .expect_err("unprobed remote host must not be treated as uninstalled");
        assert!(matches!(err, DeployError::Input(_)));

        let mut obs_unreachable = HashMap::new();
        obs_unreachable.insert(
            "recovered-ssh".into(),
            TargetVersionObservation {
                active_receipt: None,
                active_commit: None,
                state: "pending_unreachable".into(),
            },
        );
        let err2 = resolve_verified_previous_receipts(&[&t_inst], &obs_unreachable)
            .expect_err("unreachable remote host must defer instead of assuming uninstalled");
        assert!(matches!(err2, DeployError::PendingUnreachable(_)));
    }

    #[test]
    fn sanitize_report_detail_redacts_and_truncates() {
        assert_eq!(sanitize_report_detail(None), None);
        assert_eq!(sanitize_report_detail(Some("   \n\t ".into())), None);
        assert_eq!(
            sanitize_report_detail(Some("line1\nline2\tmsg".into())),
            Some("line1 line2 msg".into())
        );
        assert_eq!(
            sanitize_report_detail(Some("Authorization: Bearer abc123".into())),
            Some("[redacted]".into())
        );
        let long = "x".repeat(200);
        let out = sanitize_report_detail(Some(long)).unwrap();
        assert_eq!(out.chars().count(), 163);
        assert!(out.ends_with("..."));
    }

    #[tokio::test]
    async fn query_targets_versions_preserves_order_and_handles_multiple() {
        let cfg = DeployConfig {
            schema_version: 1,
            defaults: crate::config::DefaultsConfig::default(),
            targets: Vec::new(),
        };
        let mut t1 = dummy_target("alpha");
        t1.transport = TransportKind::Ssh;
        let mut t2 = dummy_target("beta");
        t2.transport = TransportKind::Ssh;
        let refs = vec![&t1, &t2];
        let rows = query_targets_versions(&cfg, &refs, false).await;
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].2, "remote_unprobed");
        assert_eq!(rows[1].2, "remote_unprobed");
    }

    #[tokio::test]
    async fn unprobed_ssh_rows_are_ready_without_scheduling_tasks() {
        use std::task::{Context, Waker};

        let cfg = DeployConfig::default();
        let targets = [dummy_target("a"), dummy_target("b")];
        let selected = targets.iter().collect::<Vec<_>>();
        let mut versions = std::pin::pin!(query_targets_versions(&cfg, &selected, false));
        let result = versions
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()));
        assert!(result.is_ready());
    }

    #[tokio::test]
    async fn mixed_versions_keep_order_and_local_receipt() {
        let tmp = tempfile::tempdir().unwrap();
        let mut installed = dummy_target("installed");
        installed.transport = TransportKind::Local;
        installed.install_root = tmp.path().to_string_lossy().into_owned();
        std::fs::create_dir(tmp.path().join("slot")).unwrap();
        std::fs::write(
            tmp.path().join("current.json"),
            r#"{"receipt":"slot","commit":"revision"}"#,
        )
        .unwrap();
        let mut missing = installed.clone();
        missing.alias = "missing".into();
        missing.install_root = tmp.path().join("missing").to_string_lossy().into_owned();
        let cfg = DeployConfig {
            targets: vec![
                dummy_target("first"),
                installed,
                dummy_target("third"),
                missing,
            ],
            ..Default::default()
        };
        let selected = cfg.targets.iter().collect::<Vec<_>>();
        let rows = query_targets_versions(&cfg, &selected, false).await;
        assert_eq!(
            rows,
            [
                (None, None, "remote_unprobed".into()),
                (
                    Some("slot".into()),
                    Some("revision".into()),
                    "installed".into()
                ),
                (None, None, "remote_unprobed".into()),
                (None, None, "uninstalled".into()),
            ]
        );
        let local = [&cfg.targets[1], &cfg.targets[3]];
        let direct = query_targets_versions(&cfg, &local, true).await;
        assert_eq!(direct, [rows[1].clone(), rows[3].clone()]);
    }
}
