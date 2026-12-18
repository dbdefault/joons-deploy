use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::archive::{extract_and_verify_archive, sha256_file};
use crate::config::{ConsumerKind, ServiceRef, current_platform};
use crate::error::{DeployError, DeployResult};
use crate::plan::{format_utc, now_utc};
use crate::probe::{ProbeResult, probe_launcher};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum TargetRequest {
    Versions {
        install_root: String,
    },
    Apply {
        run_id: String,
        module: String,
        repository: String,
        commit: String,
        expected_platform: String,
        archive_path: String,
        archive_sha256: String,
        receipt_sha256: String,
        signature_required: bool,
        signature_path: Option<String>,
        minisign_pubkey: Option<String>,
        min_glibc: Option<String>,
        expected_previous_receipt: Option<String>,
        install_root: String,
        staging_root: String,
        release_bin: String,
        lock_dir: Option<String>,
        consumer: ConsumerKind,
        service: Option<ServiceRef>,
        consumer_hook: Option<String>,
        retain_healthy_slots: usize,
        command_timeout_secs: u64,
    },
    Rollback {
        run_id: String,
        module: String,
        target_receipt: String,
        expected_previous_receipt: Option<String>,
        install_root: String,
        release_bin: String,
        lock_dir: Option<String>,
        consumer: ConsumerKind,
        service: Option<ServiceRef>,
        consumer_hook: Option<String>,
        retain_healthy_slots: usize,
        command_timeout_secs: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetResponse {
    pub status: String,
    pub phase: String,
    pub error_code: Option<String>,
    pub detail: Option<String>,
    pub previous_receipt: Option<String>,
    pub active_receipt: Option<String>,
    pub observed_build: Option<String>,
    pub installed_state: String,
    pub live_state: String,
    pub catalog_synced: Option<bool>,
    pub probe_result: Option<ProbeResult>,
    pub rollback_result: Option<String>,
    pub cleanup_candidates: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct LocalVersionInfo {
    pub active_receipt: Option<String>,
    pub active_commit: Option<String>,
    pub state: String,
}

pub fn inspect_local_version(install_root: &Path) -> LocalVersionInfo {
    let ptr = install_root.join("current.json");
    if !ptr.is_file() {
        return LocalVersionInfo {
            active_receipt: None,
            active_commit: None,
            state: "uninstalled".into(),
        };
    }
    match fs::read(&ptr)
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
    {
        Some(v) => LocalVersionInfo {
            active_receipt: v.get("receipt").and_then(|x| x.as_str()).map(str::to_owned),
            active_commit: v.get("commit").and_then(|x| x.as_str()).map(str::to_owned),
            state: "installed".into(),
        },
        None => LocalVersionInfo {
            active_receipt: None,
            active_commit: None,
            state: "unknown".into(),
        },
    }
}

pub async fn execute_target_request(req: TargetRequest) -> TargetResponse {
    match req {
        TargetRequest::Versions { install_root } => {
            let info = inspect_local_version(Path::new(&install_root));
            TargetResponse {
                status: "verified".into(),
                phase: "inspect".into(),
                error_code: None,
                detail: None,
                previous_receipt: info.active_receipt.clone(),
                active_receipt: info.active_receipt,
                observed_build: info.active_commit,
                installed_state: info.state,
                live_state: "not_probed".into(),
                catalog_synced: None,
                probe_result: None,
                rollback_result: None,
                cleanup_candidates: Vec::new(),
            }
        }
        TargetRequest::Apply {
            run_id,
            module,
            repository,
            commit,
            expected_platform,
            archive_path,
            archive_sha256,
            receipt_sha256,
            signature_required,
            signature_path,
            minisign_pubkey,
            min_glibc,
            expected_previous_receipt,
            install_root,
            staging_root,
            release_bin,
            lock_dir,
            consumer,
            service,
            consumer_hook,
            retain_healthy_slots,
            command_timeout_secs,
        } => {
            execute_apply(ApplyParams {
                run_id,
                module,
                repository,
                commit,
                expected_platform,
                archive_path: PathBuf::from(archive_path),
                archive_sha256,
                receipt_sha256,
                signature_required,
                signature_path: signature_path.map(PathBuf::from),
                minisign_pubkey,
                min_glibc,
                expected_previous_receipt,
                install_root: PathBuf::from(install_root),
                staging_root: PathBuf::from(staging_root),
                release_bin: PathBuf::from(release_bin),
                lock_dir: lock_dir.map(PathBuf::from),
                consumer,
                service,
                consumer_hook,
                retain_healthy_slots,
                command_timeout_secs,
            })
            .await
        }
        TargetRequest::Rollback {
            run_id,
            module,
            target_receipt,
            expected_previous_receipt,
            install_root,
            release_bin,
            lock_dir,
            consumer,
            service,
            consumer_hook,
            retain_healthy_slots,
            command_timeout_secs,
        } => {
            execute_rollback(RollbackParams {
                run_id,
                module,
                target_receipt,
                expected_previous_receipt,
                install_root: PathBuf::from(install_root),
                release_bin: PathBuf::from(release_bin),
                lock_dir: lock_dir.map(PathBuf::from),
                consumer,
                service,
                consumer_hook,
                retain_healthy_slots,
                command_timeout_secs,
            })
            .await
        }
    }
}

struct ApplyParams {
    run_id: String,
    module: String,
    repository: String,
    commit: String,
    expected_platform: String,
    archive_path: PathBuf,
    archive_sha256: String,
    receipt_sha256: String,
    signature_required: bool,
    signature_path: Option<PathBuf>,
    minisign_pubkey: Option<String>,
    min_glibc: Option<String>,
    expected_previous_receipt: Option<String>,
    install_root: PathBuf,
    staging_root: PathBuf,
    release_bin: PathBuf,
    lock_dir: Option<PathBuf>,
    consumer: ConsumerKind,
    service: Option<ServiceRef>,
    consumer_hook: Option<String>,
    retain_healthy_slots: usize,
    command_timeout_secs: u64,
}

struct RollbackParams {
    run_id: String,
    module: String,
    target_receipt: String,
    expected_previous_receipt: Option<String>,
    install_root: PathBuf,
    release_bin: PathBuf,
    lock_dir: Option<PathBuf>,
    consumer: ConsumerKind,
    service: Option<ServiceRef>,
    consumer_hook: Option<String>,
    retain_healthy_slots: usize,
    command_timeout_secs: u64,
}

fn acquire_host_lock(lock_dir: &Path) -> DeployResult<File> {
    fs::create_dir_all(lock_dir)
        .map_err(|_| DeployError::PrivilegeError("cannot create host lock directory".into()))?;
    let lock_path = lock_dir.join("deploy-host.lock");
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|_| DeployError::PrivilegeError("cannot open host lock file".into()))?;
    file.try_lock().map_err(|_| {
        DeployError::TargetLocked("another deployment holds deploy-host.lock".into())
    })?;
    Ok(file)
}

fn check_glibc_requirement(min_glibc: Option<&str>) -> DeployResult<()> {
    #[cfg(target_os = "linux")]
    if let Some(req) = min_glibc
        && let Ok(out) = Command::new("ldd").arg("--version").output()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        if let Some(first_line) = text.lines().next()
            && let Some(ver) = first_line.split_whitespace().last()
            && !version_ge(ver, req)
        {
            return Err(DeployError::PlatformMismatch(format!(
                "target glibc {ver} is older than required {req}"
            )));
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = min_glibc;
    Ok(())
}

#[cfg(target_os = "linux")]
fn version_ge(actual: &str, required: &str) -> bool {
    let parse = |s: &str| -> Vec<u32> {
        s.split('.')
            .map(|p| {
                p.chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect::<String>()
            })
            .filter_map(|p| p.parse::<u32>().ok())
            .collect()
    };
    let a = parse(actual);
    let r = parse(required);
    for i in 0..a.len().max(r.len()) {
        let av = *a.get(i).unwrap_or(&0);
        let rv = *r.get(i).unwrap_or(&0);
        if av != rv {
            return av > rv;
        }
    }
    true
}

fn run_release_verify(
    release_bin: &Path,
    unpacked_dir: &Path,
    receipt_pin: &str,
) -> DeployResult<Value> {
    let out = Command::new(release_bin)
        .arg("verify")
        .arg(unpacked_dir)
        .args(["--receipt", receipt_pin])
        .output()
        .map_err(|_| DeployError::BootstrapRequired("failed to invoke joons-release".into()))?;
    if !out.status.success() {
        return Err(DeployError::ReleaseVerifyFailed(
            "joons-release verify rejected candidate package".into(),
        ));
    }
    serde_json::from_slice(&out.stdout).map_err(|_| {
        DeployError::ReleaseVerifyFailed("invalid JSON from joons-release verify".into())
    })
}

fn run_release_apply(
    release_bin: &Path,
    unpacked_dir: &Path,
    root: &Path,
    receipt_pin: &str,
) -> DeployResult<Value> {
    let out = Command::new(release_bin)
        .arg("apply")
        .arg(unpacked_dir)
        .arg(root)
        .args(["--confirm", receipt_pin])
        .output()
        .map_err(|_| DeployError::BootstrapRequired("failed to invoke joons-release".into()))?;
    if !out.status.success() {
        return Err(DeployError::ReleaseApplyFailed(
            "joons-release apply failed".into(),
        ));
    }
    serde_json::from_slice(&out.stdout).map_err(|_| {
        DeployError::ReleaseApplyFailed("invalid JSON from joons-release apply".into())
    })
}

fn extract_launcher_path(apply_output: &Value, module: &str) -> Option<PathBuf> {
    apply_output
        .get("mcpServers")
        .and_then(|s| s.get(module))
        .and_then(|m| m.get("command"))
        .and_then(|c| c.as_str())
        .map(PathBuf::from)
}

fn find_existing_launcher(install_root: &Path) -> Option<PathBuf> {
    let entries = fs::read_dir(install_root).ok()?;
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if name.starts_with("launcher-") && e.path().is_file() {
            return Some(e.path());
        }
    }
    None
}

fn list_cleanup_candidates(
    install_root: &Path,
    active_receipt: Option<&str>,
    retain_prev: usize,
) -> Vec<String> {
    let history_path = install_root.join("history.jsonl");
    let mut healthy_order: Vec<String> = Vec::new();
    if let Ok(text) = fs::read_to_string(&history_path) {
        for line in text.lines() {
            if let Ok(v) = serde_json::from_str::<Value>(line)
                && let Some(h) = v.get("healthy").and_then(|x| x.as_str())
            {
                healthy_order.push(h.to_owned());
            }
        }
    }

    let mut keep = BTreeSet::new();
    if let Some(a) = active_receipt {
        keep.insert(a.to_owned());
    }
    for pin in healthy_order.into_iter().rev() {
        if keep.len() > retain_prev {
            break;
        }
        keep.insert(pin);
    }

    let mut candidates = Vec::new();
    if let Ok(entries) = fs::read_dir(install_root) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.len() == 64
                && name.bytes().all(|b| b.is_ascii_hexdigit())
                && e.path().is_dir()
                && !keep.contains(&name)
            {
                candidates.push(name);
            }
        }
    }
    candidates.sort();
    candidates
}

fn persist_intent(
    staging_root: &Path,
    run_id: &str,
    receipt: &str,
    prev: Option<&str>,
) -> DeployResult<()> {
    fs::create_dir_all(staging_root)?;
    let intent = serde_json::json!({
        "run_id": run_id,
        "requested_receipt": receipt,
        "previous_receipt": prev,
        "timestamp_utc": format_utc(now_utc()),
    });
    fs::write(
        staging_root.join("intent.json"),
        serde_json::to_vec_pretty(&intent).unwrap_or_default(),
    )?;
    Ok(())
}

fn run_consumer_activation(
    consumer: ConsumerKind,
    service: Option<&ServiceRef>,
    consumer_hook: Option<&str>,
    install_root: &Path,
    launcher: &Path,
) -> DeployResult<Option<bool>> {
    match consumer {
        ConsumerKind::Stdio => Ok(None),
        ConsumerKind::Service => {
            let svc = service.ok_or_else(|| {
                DeployError::UnsupportedConsumer("missing [service] configuration".into())
            })?;
            match svc.manager.as_str() {
                "systemd" => {
                    let mut cmd = Command::new("systemctl");
                    if svc.user_unit {
                        cmd.arg("--user");
                    }
                    let status = cmd
                        .args(["restart", &svc.name])
                        .status()
                        .map_err(|_| DeployError::ExternalTool("systemctl not available".into()))?;
                    if !status.success() {
                        return Err(DeployError::ExternalTool(format!(
                            "systemctl restart {} failed",
                            svc.name
                        )));
                    }
                    Ok(None)
                }
                "winsw" => {
                    let status = Command::new(&svc.name)
                        .arg("restart")
                        .status()
                        .map_err(|_| {
                            DeployError::ExternalTool("WinSW executable not available".into())
                        })?;
                    if !status.success() {
                        return Err(DeployError::ExternalTool("WinSW restart failed".into()));
                    }
                    Ok(None)
                }
                _ => Err(DeployError::UnsupportedConsumer(
                    "unsupported service manager".into(),
                )),
            }
        }
        ConsumerKind::WebBridge => {
            let hook = consumer_hook.ok_or_else(|| {
                DeployError::UnsupportedConsumer(
                    "web_bridge target requires a configured consumer_hook".into(),
                )
            })?;
            let status = Command::new(hook)
                .arg(install_root)
                .arg(launcher)
                .status()
                .map_err(|_| {
                    DeployError::UnsupportedConsumer("failed to invoke consumer_hook".into())
                })?;
            if !status.success() {
                return Err(DeployError::ProbeFailed(
                    "consumer_hook activation failed".into(),
                ));
            }
            // Downstream AI client catalog sync is still distinct from bridge restart.
            Ok(Some(false))
        }
    }
}

fn error_response(
    err: DeployError,
    phase: &str,
    previous_receipt: Option<String>,
    active_receipt: Option<String>,
    installed_state: &str,
    live_state: &str,
) -> TargetResponse {
    TargetResponse {
        status: if matches!(err, DeployError::PendingUnreachable(_)) {
            "pending_unreachable".into()
        } else {
            "failed".into()
        },
        phase: phase.into(),
        error_code: Some(err.code().into()),
        detail: Some(err.to_string()),
        previous_receipt,
        active_receipt,
        observed_build: None,
        installed_state: installed_state.into(),
        live_state: live_state.into(),
        catalog_synced: None,
        probe_result: None,
        rollback_result: None,
        cleanup_candidates: Vec::new(),
    }
}

async fn execute_apply(p: ApplyParams) -> TargetResponse {
    // 1. Platform & glibc check
    let actual_plat = current_platform();
    if actual_plat != p.expected_platform {
        return error_response(
            DeployError::PlatformMismatch(format!(
                "target is {actual_plat}, plan expects {}",
                p.expected_platform
            )),
            "preflight",
            None,
            None,
            "unknown",
            "unknown",
        );
    }
    if let Err(e) = check_glibc_requirement(p.min_glibc.as_deref()) {
        return error_response(e, "preflight", None, None, "unknown", "unknown");
    }

    // 2. Trusted target-side Release binary check
    if !p.release_bin.is_file() {
        return error_response(
            DeployError::BootstrapRequired(
                "trusted joons-release binary not found on target".into(),
            ),
            "preflight",
            None,
            None,
            "unknown",
            "unknown",
        );
    }

    // 3. Acquire host-wide lock (distinct from Release's install_root/deploy.lock)
    let lock_dir = p.lock_dir.unwrap_or_else(|| p.staging_root.join(".locks"));
    let _host_lock = match acquire_host_lock(&lock_dir) {
        Ok(l) => l,
        Err(e) => return error_response(e, "lock", None, None, "unknown", "unknown"),
    };

    // 4. Inspect current state under lock and check staleness
    let current = inspect_local_version(&p.install_root);
    if p.expected_previous_receipt != current.active_receipt {
        return error_response(
            DeployError::StaleTargetState(format!(
                "expected previous receipt {:?}, found {:?}",
                p.expected_previous_receipt, current.active_receipt
            )),
            "preflight",
            current.active_receipt.clone(),
            current.active_receipt,
            &current.state,
            "unknown",
        );
    }

    // 5. No-op repeat check: if already active, verify live consumer before returning unchanged
    if current.active_receipt.as_deref() == Some(p.receipt_sha256.as_str()) {
        let launcher = find_existing_launcher(&p.install_root);
        let exe_path = p.install_root.join(&p.receipt_sha256).join(format!(
            "{}{}",
            p.module,
            std::env::consts::EXE_SUFFIX
        ));
        if let Some(l) = launcher {
            match probe_launcher(
                &l,
                &p.install_root,
                &p.module,
                Some(&p.commit),
                Some(&exe_path),
                p.command_timeout_secs,
            )
            .await
            {
                Ok(pr) => {
                    let cleanup = list_cleanup_candidates(
                        &p.install_root,
                        current.active_receipt.as_deref(),
                        p.retain_healthy_slots,
                    );
                    return TargetResponse {
                        status: "unchanged".into(),
                        phase: "verify_live".into(),
                        error_code: None,
                        detail: Some("target already active and live probe verified".into()),
                        previous_receipt: current.active_receipt.clone(),
                        active_receipt: current.active_receipt,
                        observed_build: pr.observed_commit.clone(),
                        installed_state: "installed".into(),
                        live_state: "activated".into(),
                        catalog_synced: None,
                        probe_result: Some(pr),
                        rollback_result: None,
                        cleanup_candidates: cleanup,
                    };
                }
                Err(e) => {
                    return error_response(
                        e,
                        "verify_live",
                        current.active_receipt.clone(),
                        current.active_receipt,
                        "installed",
                        "failed",
                    );
                }
            }
        }
    }

    // 6. Verify archive & extract into per-run private staging dir
    let run_stage = p.staging_root.join(&p.run_id);
    if let Err(e) = fs::create_dir_all(&run_stage) {
        return error_response(
            DeployError::Io(e),
            "stage",
            current.active_receipt.clone(),
            current.active_receipt,
            &current.state,
            "unknown",
        );
    }

    let extract_res = extract_and_verify_archive(
        &p.archive_path,
        &run_stage,
        &p.archive_sha256,
        &p.receipt_sha256,
        &p.repository,
        &p.commit,
        &p.expected_platform,
        p.signature_required,
        p.signature_path.as_deref(),
        p.minisign_pubkey.as_deref(),
    );
    if let Err(e) = extract_res {
        let _ = fs::remove_dir_all(&run_stage);
        return error_response(
            e,
            "verify_archive",
            current.active_receipt.clone(),
            current.active_receipt,
            &current.state,
            "unchanged",
        );
    }

    // 7. Invoke trusted `joons-release verify`
    if let Err(e) = run_release_verify(&p.release_bin, &run_stage, &p.receipt_sha256) {
        let _ = fs::remove_dir_all(&run_stage);
        return error_response(
            e,
            "release_verify",
            current.active_receipt.clone(),
            current.active_receipt,
            &current.state,
            "unchanged",
        );
    }

    // 8. Persist intent before switch
    if let Err(e) = persist_intent(
        &p.staging_root,
        &p.run_id,
        &p.receipt_sha256,
        current.active_receipt.as_deref(),
    ) {
        let _ = fs::remove_dir_all(&run_stage);
        return error_response(
            e,
            "intent",
            current.active_receipt.clone(),
            current.active_receipt,
            &current.state,
            "unchanged",
        );
    }

    // 9. Invoke trusted `joons-release apply`
    let apply_out = match run_release_apply(
        &p.release_bin,
        &run_stage,
        &p.install_root,
        &p.receipt_sha256,
    ) {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_dir_all(&run_stage);
            let after = inspect_local_version(&p.install_root);
            return error_response(
                e,
                "release_apply",
                current.active_receipt,
                after.active_receipt,
                &after.state,
                "failed",
            );
        }
    };
    let _ = fs::remove_dir_all(&run_stage);

    let launcher = extract_launcher_path(&apply_out, &p.module)
        .or_else(|| find_existing_launcher(&p.install_root));

    // 10. Consumer activation + external live MCP probe
    let activation_and_probe = async {
        let launcher_path = launcher.as_deref().ok_or_else(|| {
            DeployError::ProbeFailed("launcher path missing from apply output".into())
        })?;
        let catalog_synced = run_consumer_activation(
            p.consumer,
            p.service.as_ref(),
            p.consumer_hook.as_deref(),
            &p.install_root,
            launcher_path,
        )?;
        let exe_path = p.install_root.join(&p.receipt_sha256).join(format!(
            "{}{}",
            p.module,
            std::env::consts::EXE_SUFFIX
        ));
        let pr = probe_launcher(
            launcher_path,
            &p.install_root,
            &p.module,
            Some(&p.commit),
            Some(&exe_path),
            p.command_timeout_secs,
        )
        .await?;
        Ok::<(ProbeResult, Option<bool>), DeployError>((pr, catalog_synced))
    }
    .await;

    match activation_and_probe {
        Ok((pr, catalog_synced)) => {
            let cleanup = list_cleanup_candidates(
                &p.install_root,
                Some(&p.receipt_sha256),
                p.retain_healthy_slots,
            );
            TargetResponse {
                status: "verified".into(),
                phase: "complete".into(),
                error_code: None,
                detail: Some("installed, activated, and verified via live MCP probe".into()),
                previous_receipt: current.active_receipt,
                active_receipt: Some(p.receipt_sha256),
                observed_build: pr.observed_commit.clone(),
                installed_state: "installed".into(),
                live_state: "activated".into(),
                catalog_synced,
                probe_result: Some(pr),
                rollback_result: None,
                cleanup_candidates: cleanup,
            }
        }
        Err(probe_err) => {
            // Automatic recovery on external verification failure
            attempt_post_failure_recovery(
                &p.release_bin,
                &p.install_root,
                &p.module,
                current.active_receipt.as_deref(),
                p.consumer,
                p.service.as_ref(),
                p.consumer_hook.as_deref(),
                p.retain_healthy_slots,
                p.command_timeout_secs,
                probe_err,
            )
            .await
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn attempt_post_failure_recovery(
    release_bin: &Path,
    install_root: &Path,
    module: &str,
    previous_receipt: Option<&str>,
    consumer: ConsumerKind,
    service: Option<&ServiceRef>,
    consumer_hook: Option<&str>,
    retain_healthy_slots: usize,
    command_timeout_secs: u64,
    original_err: DeployError,
) -> TargetResponse {
    let Some(prev_pin) = previous_receipt else {
        // First install failed: isolate new consumer by removing current.json pointer if present.
        let _ = fs::remove_file(install_root.join("current.json"));
        return TargetResponse {
            status: "failed_first_install".into(),
            phase: "recover".into(),
            error_code: Some(original_err.code().into()),
            detail: Some(original_err.to_string()),
            previous_receipt: None,
            active_receipt: None,
            observed_build: None,
            installed_state: "isolated".into(),
            live_state: "inactive".into(),
            catalog_synced: None,
            probe_result: None,
            rollback_result: Some("not_applicable_first_install".into()),
            cleanup_candidates: Vec::new(),
        };
    };

    let prev_slot = install_root.join(prev_pin);
    if !prev_slot.is_dir() {
        return TargetResponse {
            status: "rollback_failed".into(),
            phase: "recover".into(),
            error_code: Some("ROLLBACK_FAILED".into()),
            detail: Some("previous verified slot directory missing".into()),
            previous_receipt: Some(prev_pin.to_owned()),
            active_receipt: inspect_local_version(install_root).active_receipt,
            observed_build: None,
            installed_state: "unknown".into(),
            live_state: "failed".into(),
            catalog_synced: None,
            probe_result: None,
            rollback_result: Some("rollback_failed".into()),
            cleanup_candidates: Vec::new(),
        };
    }

    let prev_commit = fs::read(prev_slot.join("receipt.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .and_then(|v| v.get("commit").and_then(|c| c.as_str()).map(str::to_owned));

    match run_release_apply(release_bin, &prev_slot, install_root, prev_pin) {
        Ok(apply_out) => {
            let launcher = extract_launcher_path(&apply_out, module)
                .or_else(|| find_existing_launcher(install_root));
            if let Some(l) = launcher {
                let _ = run_consumer_activation(consumer, service, consumer_hook, install_root, &l);
                let exe_path = prev_slot.join(format!("{module}{}", std::env::consts::EXE_SUFFIX));
                if let Ok(pr) = probe_launcher(
                    &l,
                    install_root,
                    module,
                    prev_commit.as_deref(),
                    Some(&exe_path),
                    command_timeout_secs,
                )
                .await
                {
                    let cleanup =
                        list_cleanup_candidates(install_root, Some(prev_pin), retain_healthy_slots);
                    return TargetResponse {
                        status: "rolled_back".into(),
                        phase: "recover".into(),
                        error_code: Some(original_err.code().into()),
                        detail: Some(format!(
                            "activation failed ({original_err}); restored previous verified slot"
                        )),
                        previous_receipt: Some(prev_pin.to_owned()),
                        active_receipt: Some(prev_pin.to_owned()),
                        observed_build: pr.observed_commit.clone(),
                        installed_state: "installed".into(),
                        live_state: "activated".into(),
                        catalog_synced: None,
                        probe_result: Some(pr),
                        rollback_result: Some("rolled_back".into()),
                        cleanup_candidates: cleanup,
                    };
                }
            }
            TargetResponse {
                status: "rollback_failed".into(),
                phase: "recover".into(),
                error_code: Some("ROLLBACK_FAILED".into()),
                detail: Some("reapplied previous slot but live probe failed".into()),
                previous_receipt: Some(prev_pin.to_owned()),
                active_receipt: inspect_local_version(install_root).active_receipt,
                observed_build: None,
                installed_state: "installed".into(),
                live_state: "failed".into(),
                catalog_synced: None,
                probe_result: None,
                rollback_result: Some("rollback_failed".into()),
                cleanup_candidates: Vec::new(),
            }
        }
        Err(_) => TargetResponse {
            status: "rollback_failed".into(),
            phase: "recover".into(),
            error_code: Some("ROLLBACK_FAILED".into()),
            detail: Some("joons-release apply failed while restoring previous slot".into()),
            previous_receipt: Some(prev_pin.to_owned()),
            active_receipt: inspect_local_version(install_root).active_receipt,
            observed_build: None,
            installed_state: "unknown".into(),
            live_state: "failed".into(),
            catalog_synced: None,
            probe_result: None,
            rollback_result: Some("rollback_failed".into()),
            cleanup_candidates: Vec::new(),
        },
    }
}

async fn execute_rollback(p: RollbackParams) -> TargetResponse {
    if !p.release_bin.is_file() {
        return error_response(
            DeployError::BootstrapRequired(
                "trusted joons-release binary not found on target".into(),
            ),
            "preflight",
            None,
            None,
            "unknown",
            "unknown",
        );
    }
    let lock_dir = p.lock_dir.unwrap_or_else(|| p.install_root.join(".locks"));
    let _host_lock = match acquire_host_lock(&lock_dir) {
        Ok(l) => l,
        Err(e) => return error_response(e, "lock", None, None, "unknown", "unknown"),
    };

    let current = inspect_local_version(&p.install_root);
    if p.expected_previous_receipt != current.active_receipt {
        return error_response(
            DeployError::StaleTargetState(
                "target state changed since rollback plan was created".into(),
            ),
            "preflight",
            current.active_receipt.clone(),
            current.active_receipt,
            &current.state,
            "unknown",
        );
    }

    let slot_dir = p.install_root.join(&p.target_receipt);
    if !slot_dir.is_dir() {
        return error_response(
            DeployError::RollbackFailed("requested rollback slot does not exist on target".into()),
            "rollback",
            current.active_receipt.clone(),
            current.active_receipt,
            &current.state,
            "unchanged",
        );
    }

    if let Err(e) = sha256_file(&slot_dir.join("receipt.json")).and_then(|h| {
        if h == p.target_receipt {
            Ok(())
        } else {
            Err(DeployError::PinMismatch(
                "slot receipt hash mismatch".into(),
            ))
        }
    }) {
        return error_response(
            e,
            "rollback",
            current.active_receipt.clone(),
            current.active_receipt,
            &current.state,
            "unchanged",
        );
    }

    let expected_commit = fs::read(slot_dir.join("receipt.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .and_then(|v| v.get("commit").and_then(|c| c.as_str()).map(str::to_owned));

    match run_release_apply(
        &p.release_bin,
        &slot_dir,
        &p.install_root,
        &p.target_receipt,
    ) {
        Ok(apply_out) => {
            let launcher = extract_launcher_path(&apply_out, &p.module)
                .or_else(|| find_existing_launcher(&p.install_root));
            if let Some(l) = launcher {
                if let Err(e) = run_consumer_activation(
                    p.consumer,
                    p.service.as_ref(),
                    p.consumer_hook.as_deref(),
                    &p.install_root,
                    &l,
                ) {
                    return error_response(
                        e,
                        "rollback_activate",
                        current.active_receipt,
                        Some(p.target_receipt),
                        "installed",
                        "failed",
                    );
                }
                let exe_path =
                    slot_dir.join(format!("{}{}", p.module, std::env::consts::EXE_SUFFIX));
                match probe_launcher(
                    &l,
                    &p.install_root,
                    &p.module,
                    expected_commit.as_deref(),
                    Some(&exe_path),
                    p.command_timeout_secs,
                )
                .await
                {
                    Ok(pr) => {
                        let cleanup = list_cleanup_candidates(
                            &p.install_root,
                            Some(&p.target_receipt),
                            p.retain_healthy_slots,
                        );
                        TargetResponse {
                            status: "rolled_back".into(),
                            phase: "complete".into(),
                            error_code: None,
                            detail: Some(format!("rollback run {} verified", p.run_id)),
                            previous_receipt: current.active_receipt,
                            active_receipt: Some(p.target_receipt),
                            observed_build: pr.observed_commit.clone(),
                            installed_state: "installed".into(),
                            live_state: "activated".into(),
                            catalog_synced: None,
                            probe_result: Some(pr),
                            rollback_result: Some("rolled_back".into()),
                            cleanup_candidates: cleanup,
                        }
                    }
                    Err(e) => error_response(
                        e,
                        "rollback_probe",
                        current.active_receipt,
                        Some(p.target_receipt),
                        "installed",
                        "failed",
                    ),
                }
            } else {
                error_response(
                    DeployError::RollbackFailed("launcher missing after rollback apply".into()),
                    "rollback_probe",
                    current.active_receipt,
                    Some(p.target_receipt),
                    "installed",
                    "failed",
                )
            }
        }
        Err(_) => error_response(
            DeployError::RollbackFailed("joons-release apply failed during rollback".into()),
            "rollback",
            current.active_receipt.clone(),
            current.active_receipt,
            &current.state,
            "unchanged",
        ),
    }
}
