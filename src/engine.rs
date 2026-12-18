use std::collections::HashMap;
use std::path::Path;
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::config::{DeployConfig, PinsCatalog, TargetConfig, TransportKind};
use crate::error::{DeployError, DeployResult};
use crate::plan::{
    DeployPlan, PlanAction, PlannedTarget, default_ledger_path, format_utc, now_utc,
    record_used_plan, verify_plan_against_pins,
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
    pub previous_receipt: Option<String>,
    pub requested_receipt: String,
    pub observed_build: Option<String>,
    pub installed_state: String,
    pub live_state: String,
    pub catalog_synced: Option<bool>,
    pub probe_result: Option<ProbeResult>,
    pub rollback_result: Option<String>,
    pub cleanup_candidates: Vec<String>,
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
    pub tag: String,
    pub timestamp_utc: String,
    pub exit_code: i32,
    pub results: Vec<TargetReportEntry>,
}

pub async fn query_target_version(
    cfg: &DeployConfig,
    target: &TargetConfig,
    allow_remote: bool,
) -> (Option<String>, Option<String>, String) {
    match target.transport {
        TransportKind::Local => {
            let info = inspect_local_version(Path::new(&target.install_root));
            (info.active_receipt, info.active_commit, info.state)
        }
        TransportKind::Ssh => {
            if !allow_remote {
                return (None, None, "remote_unprobed".into());
            }
            let Some(ssh_alias) = target.ssh_alias.as_deref() else {
                return (None, None, "unknown".into());
            };
            let deploy_bin = target.deploy_bin.as_deref().unwrap_or("joons-deploy");
            let req = TargetRequest::Versions {
                install_root: target.install_root.clone(),
            };
            let Ok(payload) = serde_json::to_vec(&req) else {
                return (None, None, "unknown".into());
            };
            match ssh_exec_stdin_json(
                ssh_alias,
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

pub async fn collect_previous_receipts(
    cfg: &DeployConfig,
    selected: &[&TargetConfig],
    allow_remote: bool,
) -> HashMap<String, Option<String>> {
    let mut map = HashMap::new();
    for t in selected {
        let (receipt, _, _) = query_target_version(cfg, t, allow_remote).await;
        map.insert(t.alias.clone(), receipt);
    }
    map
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

    // Record plan digest in replay ledger before mutating targets.
    if let Some(ledger) = default_ledger_path(cfg) {
        record_used_plan(&ledger, &plan.run_id, plan_sha256)?;
    }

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
                previous_receipt: pt.previous_receipt.clone(),
                requested_receipt: pt.receipt_sha256.clone(),
                observed_build: None,
                installed_state: "unchanged".into(),
                live_state: "unchanged".into(),
                catalog_synced: None,
                probe_result: None,
                rollback_result: None,
                cleanup_candidates: Vec::new(),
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
                    "CONFIG_ERROR",
                    "failed",
                    start.elapsed().as_millis() as u64,
                ));
                continue;
            }
        };

        let resp = match plan.action {
            PlanAction::Rollback => execute_single_rollback(cfg, target_cfg, plan, pt).await,
            PlanAction::Apply | PlanAction::Retry => {
                let pubkey = pins
                    .and_then(|p| p.find_release(&plan.module, &plan.tag).ok())
                    .and_then(|r| r.minisign_pubkey.clone());
                execute_single_apply(cfg, target_cfg, plan, pt, pubkey, dl_tmp.path()).await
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
            previous_receipt: resp.previous_receipt,
            requested_receipt: pt.receipt_sha256.clone(),
            observed_build: resp.observed_build,
            installed_state: resp.installed_state,
            live_state: resp.live_state,
            catalog_synced: resp.catalog_synced,
            probe_result: resp.probe_result,
            rollback_result: resp.rollback_result,
            cleanup_candidates: resp.cleanup_candidates,
            elapsed_ms: elapsed,
            timestamp_utc: format_utc(now_utc()),
        });
    }

    let exit_code = compute_report_exit_code(plan.action, &results);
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
        tag: plan.tag.clone(),
        timestamp_utc: format_utc(now_utc()),
        exit_code,
        results,
    })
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
        previous_receipt: pt.previous_receipt.clone(),
        requested_receipt: pt.receipt_sha256.clone(),
        observed_build: None,
        installed_state: "unknown".into(),
        live_state: "unknown".into(),
        catalog_synced: None,
        probe_result: None,
        rollback_result: None,
        cleanup_candidates: Vec::new(),
        elapsed_ms,
        timestamp_utc: format_utc(now_utc()),
    }
}

async fn execute_single_apply(
    cfg: &DeployConfig,
    target: &TargetConfig,
    plan: &DeployPlan,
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
    ) {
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
            )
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
            let Some(ssh_alias) = target.ssh_alias.as_deref() else {
                return TargetResponse {
                    status: "failed".into(),
                    phase: "preflight".into(),
                    error_code: Some("CONFIG_ERROR".into()),
                    detail: Some("missing ssh_alias".into()),
                    previous_receipt: pt.previous_receipt.clone(),
                    active_receipt: pt.previous_receipt.clone(),
                    observed_build: None,
                    installed_state: "unchanged".into(),
                    live_state: "unchanged".into(),
                    catalog_synced: None,
                    probe_result: None,
                    rollback_result: None,
                    cleanup_candidates: Vec::new(),
                };
            };
            let sep = if target.platform.starts_with("windows") {
                "\\"
            } else {
                "/"
            };
            let remote_archive = format!(
                "{}{}{}-{}",
                target.staging_root.trim_end_matches(['/', '\\']),
                sep,
                plan.run_id,
                pt.asset
            );
            if let Err(e) = scp_upload(
                ssh_alias,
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
                };
            }

            let mut remote_sig = None;
            if let Some(sig_path) = sig_local {
                let rsig = format!("{remote_archive}.minisig");
                if scp_upload(
                    ssh_alias,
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
                lock_dir: target.lock_dir.clone(),
                consumer: target.consumer,
                service: target.service.clone(),
                consumer_hook: target.consumer_hook.clone(),
                retain_healthy_slots: plan.retain_healthy_slots,
                command_timeout_secs: cfg.defaults.command_timeout_secs,
            };
            dispatch_ssh_target(cfg, target, ssh_alias, &req, pt).await
        }
    }
}

async fn execute_single_rollback(
    cfg: &DeployConfig,
    target: &TargetConfig,
    plan: &DeployPlan,
    pt: &PlannedTarget,
) -> TargetResponse {
    let req = TargetRequest::Rollback {
        run_id: plan.run_id.clone(),
        module: plan.module.clone(),
        target_receipt: pt.receipt_sha256.clone(),
        expected_previous_receipt: pt.previous_receipt.clone(),
        install_root: target.install_root.clone(),
        release_bin: target.release_bin.clone(),
        lock_dir: target.lock_dir.clone(),
        consumer: target.consumer,
        service: target.service.clone(),
        consumer_hook: target.consumer_hook.clone(),
        retain_healthy_slots: plan.retain_healthy_slots,
        command_timeout_secs: cfg.defaults.command_timeout_secs,
    };
    match target.transport {
        TransportKind::Local => execute_target_request(req).await,
        TransportKind::Ssh => {
            let Some(ssh_alias) = target.ssh_alias.as_deref() else {
                return TargetResponse {
                    status: "failed".into(),
                    phase: "preflight".into(),
                    error_code: Some("CONFIG_ERROR".into()),
                    detail: Some("missing ssh_alias".into()),
                    previous_receipt: pt.previous_receipt.clone(),
                    active_receipt: pt.previous_receipt.clone(),
                    observed_build: None,
                    installed_state: "unchanged".into(),
                    live_state: "unchanged".into(),
                    catalog_synced: None,
                    probe_result: None,
                    rollback_result: None,
                    cleanup_candidates: Vec::new(),
                };
            };
            dispatch_ssh_target(cfg, target, ssh_alias, &req, pt).await
        }
    }
}

async fn dispatch_ssh_target(
    cfg: &DeployConfig,
    target: &TargetConfig,
    ssh_alias: &str,
    req: &TargetRequest,
    pt: &PlannedTarget,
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
            };
        }
    };

    match ssh_exec_stdin_json(
        ssh_alias,
        deploy_bin,
        &payload,
        cfg.defaults.connect_timeout_secs,
        cfg.defaults.command_timeout_secs,
        true,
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
        },
    }
}
