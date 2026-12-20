use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::archive::{extract_and_verify_archive, sha256_file};
use crate::config::{ConsumerKind, ServiceRef, current_platform, is_valid_run_id, is_valid_sha256};
use crate::error::{DeployError, DeployResult};
use crate::manifest::load_verified_slot_manifest;
use crate::plan::{compute_target_exec_binding_sha256, format_utc, now_utc};
use crate::probe::{ProbeResult, probe_launcher};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum TargetRequest {
    Versions {
        install_root: String,
    },
    PrepareRun {
        run_id: String,
        staging_root: String,
    },
    Apply {
        run_id: String,
        plan_sha256: String,
        expected_exec_binding_sha256: String,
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
        launcher_dir: Option<String>,
        lock_dir: Option<String>,
        consumer: ConsumerKind,
        service: Option<ServiceRef>,
        consumer_hook: Option<String>,
        retain_healthy_slots: usize,
        command_timeout_secs: u64,
    },
    Rollback {
        run_id: String,
        plan_sha256: String,
        expected_exec_binding_sha256: String,
        module: String,
        expected_platform: String,
        target_receipt: String,
        expected_previous_receipt: Option<String>,
        install_root: String,
        staging_root: String,
        release_bin: String,
        launcher_dir: Option<String>,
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
    #[serde(default)]
    pub cleanup_error: Option<String>,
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
                cleanup_error: None,
            }
        }
        TargetRequest::PrepareRun {
            run_id,
            staging_root,
        } => {
            if !is_valid_run_id(&run_id) {
                return error_response(
                    DeployError::Input(format!("invalid run_id '{run_id}'")),
                    "prepare_run",
                    None,
                    None,
                    "unknown",
                    "unknown",
                );
            }
            let upload_dir = PathBuf::from(&staging_root)
                .join("runs")
                .join(&run_id)
                .join("upload");
            if let Err(e) = create_private_dir(&upload_dir) {
                return error_response(e, "prepare_run", None, None, "unknown", "unknown");
            }
            TargetResponse {
                status: "verified".into(),
                phase: "prepare_run".into(),
                error_code: None,
                detail: Some(upload_dir.to_string_lossy().into_owned()),
                previous_receipt: None,
                active_receipt: None,
                observed_build: None,
                installed_state: "unchanged".into(),
                live_state: "unchanged".into(),
                catalog_synced: None,
                probe_result: None,
                rollback_result: None,
                cleanup_candidates: Vec::new(),
                cleanup_error: None,
            }
        }
        TargetRequest::Apply {
            run_id,
            plan_sha256,
            expected_exec_binding_sha256,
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
            launcher_dir,
            lock_dir,
            consumer,
            service,
            consumer_hook,
            retain_healthy_slots,
            command_timeout_secs,
        } => {
            execute_apply(ApplyParams {
                run_id,
                plan_sha256,
                expected_exec_binding_sha256,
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
                install_root_raw: install_root.clone(),
                install_root: PathBuf::from(install_root),
                staging_root_raw: staging_root.clone(),
                staging_root: PathBuf::from(staging_root),
                release_bin_raw: release_bin.clone(),
                release_bin: PathBuf::from(release_bin),
                launcher_dir_raw: launcher_dir,
                lock_dir_raw: lock_dir.clone(),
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
            plan_sha256,
            expected_exec_binding_sha256,
            module,
            expected_platform,
            target_receipt,
            expected_previous_receipt,
            install_root,
            staging_root,
            release_bin,
            launcher_dir,
            lock_dir,
            consumer,
            service,
            consumer_hook,
            retain_healthy_slots,
            command_timeout_secs,
        } => {
            execute_rollback(RollbackParams {
                run_id,
                plan_sha256,
                expected_exec_binding_sha256,
                module,
                expected_platform,
                target_receipt,
                expected_previous_receipt,
                install_root_raw: install_root.clone(),
                install_root: PathBuf::from(install_root),
                staging_root_raw: staging_root.clone(),
                staging_root: PathBuf::from(staging_root),
                release_bin_raw: release_bin.clone(),
                release_bin: PathBuf::from(release_bin),
                launcher_dir_raw: launcher_dir,
                lock_dir_raw: lock_dir.clone(),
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
    plan_sha256: String,
    expected_exec_binding_sha256: String,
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
    install_root_raw: String,
    install_root: PathBuf,
    staging_root_raw: String,
    staging_root: PathBuf,
    release_bin_raw: String,
    release_bin: PathBuf,
    launcher_dir_raw: Option<String>,
    lock_dir_raw: Option<String>,
    lock_dir: Option<PathBuf>,
    consumer: ConsumerKind,
    service: Option<ServiceRef>,
    consumer_hook: Option<String>,
    retain_healthy_slots: usize,
    command_timeout_secs: u64,
}

struct RollbackParams {
    run_id: String,
    plan_sha256: String,
    expected_exec_binding_sha256: String,
    module: String,
    expected_platform: String,
    target_receipt: String,
    expected_previous_receipt: Option<String>,
    install_root_raw: String,
    install_root: PathBuf,
    staging_root_raw: String,
    staging_root: PathBuf,
    release_bin_raw: String,
    release_bin: PathBuf,
    launcher_dir_raw: Option<String>,
    lock_dir_raw: Option<String>,
    lock_dir: Option<PathBuf>,
    consumer: ConsumerKind,
    service: Option<ServiceRef>,
    consumer_hook: Option<String>,
    retain_healthy_slots: usize,
    command_timeout_secs: u64,
}

fn create_private_dir(dir: &Path) -> DeployResult<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

#[cfg(all(test, unix))]
#[test]
fn finished_deployment_releases_lock_even_with_inherited_descriptor() {
    let dir = tempfile::tempdir().unwrap();
    let lock = acquire_host_lock(dir.path()).unwrap();
    let inherited = lock.0.try_clone().unwrap();
    assert!(matches!(
        acquire_host_lock(dir.path()),
        Err(DeployError::TargetLocked(_))
    ));
    drop(lock);
    let _next = acquire_host_lock(dir.path()).unwrap();
    drop(inherited);
}

struct HostLock(File);

impl Drop for HostLock {
    fn drop(&mut self) {
        // A concurrent fork can keep the open file description alive after close.
        if let Err(error) = self.0.unlock() {
            tracing::warn!(%error, "failed to release deployment lock");
        }
    }
}

fn acquire_host_lock(lock_dir: &Path) -> DeployResult<HostLock> {
    create_private_dir(lock_dir)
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
    Ok(HostLock(file))
}

/// Durable target-side plan deduplication under `deploy-host.lock`.
/// Prevents a second coordinator from replaying the same approved plan digest on this host.
fn claim_target_plan_under_lock(
    lock_dir: &Path,
    plan_sha256: &str,
    run_id: &str,
) -> DeployResult<PathBuf> {
    if !is_valid_sha256(plan_sha256) {
        return Err(DeployError::Input(
            "invalid plan_sha256 in target request".into(),
        ));
    }
    let dir = lock_dir.join("consumed-plans");
    create_private_dir(&dir)?;
    let path = dir.join(format!("{plan_sha256}.json"));
    let mut f = match OpenOptions::new().write(true).create_new(true).open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            return Err(DeployError::PlanReplayed(format!(
                "plan digest {plan_sha256} was already consumed on this target"
            )));
        }
        Err(e) => return Err(DeployError::Io(e)),
    };
    let doc = serde_json::json!({
        "plan_sha256": plan_sha256,
        "run_id": run_id,
        "status": "in_progress",
        "started_at_utc": format_utc(now_utc()),
    });
    f.write_all(&serde_json::to_vec_pretty(&doc).unwrap_or_default())?;
    f.sync_all()?;
    Ok(path)
}

fn update_target_plan_claim(claim_path: &Path, plan_sha256: &str, run_id: &str, status: &str) {
    let doc = serde_json::json!({
        "plan_sha256": plan_sha256,
        "run_id": run_id,
        "status": status,
        "completed_at_utc": format_utc(now_utc()),
    });
    let tmp = claim_path.with_extension("json.tmp");
    if let Ok(mut f) = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp)
    {
        let _ = f.write_all(&serde_json::to_vec_pretty(&doc).unwrap_or_default());
        let _ = f.sync_all();
        drop(f);
        let _ = fs::rename(&tmp, claim_path);
    }
}

#[cfg(windows)]
fn is_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    meta.file_attributes() & 0x400 != 0
}
#[cfg(not(windows))]
fn is_reparse_point(_: &fs::Metadata) -> bool {
    false
}

/// Removes ONLY this run's private staging directory (`<staging_root>/runs/<validated_run_id>`).
/// Never deletes arbitrary paths from incoming JSON, active/rollback slots, or `intent.json`.
/// Returns `Some(error_message)` if cleanup fails, without altering deployment status.
pub fn cleanup_run_staging(staging_root: &Path, run_id: &str) -> Option<String> {
    if !is_valid_run_id(run_id) {
        return Some(format!(
            "refused cleanup: invalid run_id '{run_id}' outside safe run directory pattern"
        ));
    }
    let runs = staging_root.join("runs");
    let run_dir = runs.join(run_id);
    for dir in [&runs, &run_dir] {
        match fs::symlink_metadata(dir) {
            Ok(meta) if meta.is_dir() && !meta.is_symlink() && !is_reparse_point(&meta) => (),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
            _ => return Some("refused cleanup: invalid staging directory".into()),
        }
    }

    if let Err(e) = fs::remove_dir_all(&run_dir) {
        return Some(format!("failed to remove temporary run staging dir: {e}"));
    }
    None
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
    create_private_dir(staging_root)?;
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
        cleanup_error: None,
    }
}

async fn execute_apply(p: ApplyParams) -> TargetResponse {
    if !is_valid_run_id(&p.run_id) {
        return error_response(
            DeployError::Input(format!("invalid run_id '{}'", p.run_id)),
            "preflight",
            None,
            None,
            "unknown",
            "unknown",
        );
    }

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

    // 4. Verify target-side execution binding under the host lock before switching
    let actual_exec_binding = compute_target_exec_binding_sha256(
        &p.expected_platform,
        &p.module,
        &p.install_root_raw,
        &p.staging_root_raw,
        p.lock_dir_raw.as_deref(),
        &p.release_bin_raw,
        p.launcher_dir_raw.as_deref(),
        p.consumer,
        p.service.as_ref(),
        p.consumer_hook.as_deref(),
        p.retain_healthy_slots,
        false,
    );
    if actual_exec_binding != p.expected_exec_binding_sha256 {
        return error_response(
            DeployError::TargetChanged(
                "target execution parameters drifted from approved plan binding".into(),
            ),
            "preflight",
            None,
            None,
            "unchanged",
            "unchanged",
        );
    }

    // 5. Target-side durable plan deduplication across coordinators under host lock
    let target_claim_path = match claim_target_plan_under_lock(&lock_dir, &p.plan_sha256, &p.run_id)
    {
        Ok(path) => path,
        Err(e) => return error_response(e, "dedup", None, None, "unchanged", "unchanged"),
    };

    // 6. Inspect current state under lock and check staleness
    let current = inspect_local_version(&p.install_root);
    if p.expected_previous_receipt != current.active_receipt {
        update_target_plan_claim(&target_claim_path, &p.plan_sha256, &p.run_id, "failed");
        return error_response(
            DeployError::StaleTargetState(format!(
                "expected previous receipt {:?}, found {:?}; re-run 'joons-deploy plan --probe-remote' to refresh target state",
                p.expected_previous_receipt, current.active_receipt
            )),
            "preflight",
            current.active_receipt.clone(),
            current.active_receipt,
            &current.state,
            "unknown",
        );
    }

    // 7. No-op repeat check: if already active, verify manifest & live consumer before returning unchanged
    if current.active_receipt.as_deref() == Some(p.receipt_sha256.as_str()) {
        let slot_dir = p.install_root.join(&p.receipt_sha256);
        let launcher = find_existing_launcher(&p.install_root);
        let exe_path = slot_dir.join(format!("{}{}", p.module, std::env::consts::EXE_SUFFIX));
        if let Some(l) = launcher {
            let slot_manifest = match load_verified_slot_manifest(&slot_dir) {
                Ok(m) => m,
                Err(e) => {
                    update_target_plan_claim(
                        &target_claim_path,
                        &p.plan_sha256,
                        &p.run_id,
                        "failed",
                    );
                    return error_response(
                        e,
                        "verify_live",
                        current.active_receipt.clone(),
                        current.active_receipt,
                        "installed",
                        "failed",
                    );
                }
            };
            match probe_launcher(
                &l,
                &p.install_root,
                &slot_manifest,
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
                    let cleanup_error = cleanup_run_staging(&p.staging_root, &p.run_id);
                    update_target_plan_claim(
                        &target_claim_path,
                        &p.plan_sha256,
                        &p.run_id,
                        "unchanged",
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
                        cleanup_error,
                    };
                }
                Err(e) => {
                    update_target_plan_claim(
                        &target_claim_path,
                        &p.plan_sha256,
                        &p.run_id,
                        "failed",
                    );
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

    // 8. Verify archive & extract into per-run private staging dir (`runs/<run_id>/unpack`)
    let run_unpack = p.staging_root.join("runs").join(&p.run_id).join("unpack");
    if let Err(e) = create_private_dir(&run_unpack) {
        update_target_plan_claim(&target_claim_path, &p.plan_sha256, &p.run_id, "failed");
        return error_response(
            e,
            "stage",
            current.active_receipt.clone(),
            current.active_receipt,
            &current.state,
            "unknown",
        );
    }

    let verified_pkg = match extract_and_verify_archive(
        &p.archive_path,
        &run_unpack,
        &p.archive_sha256,
        &p.receipt_sha256,
        &p.repository,
        &p.commit,
        &p.expected_platform,
        p.signature_required,
        p.signature_path.as_deref(),
        p.minisign_pubkey.as_deref(),
    ) {
        Ok(pkg) => pkg,
        Err(e) => {
            // Preserve run dir as evidence on verification failure.
            update_target_plan_claim(&target_claim_path, &p.plan_sha256, &p.run_id, "failed");
            return error_response(
                e,
                "verify_archive",
                current.active_receipt.clone(),
                current.active_receipt,
                &current.state,
                "unchanged",
            );
        }
    };

    // 9. Invoke trusted `joons-release verify`
    if let Err(e) = run_release_verify(&p.release_bin, &run_unpack, &p.receipt_sha256) {
        update_target_plan_claim(&target_claim_path, &p.plan_sha256, &p.run_id, "failed");
        return error_response(
            e,
            "release_verify",
            current.active_receipt.clone(),
            current.active_receipt,
            &current.state,
            "unchanged",
        );
    }

    // 10. Persist intent before switch (outside `runs/<run_id>`, always preserved)
    if let Err(e) = persist_intent(
        &p.staging_root,
        &p.run_id,
        &p.receipt_sha256,
        current.active_receipt.as_deref(),
    ) {
        update_target_plan_claim(&target_claim_path, &p.plan_sha256, &p.run_id, "failed");
        return error_response(
            e,
            "intent",
            current.active_receipt.clone(),
            current.active_receipt,
            &current.state,
            "unchanged",
        );
    }

    // 11. Invoke trusted `joons-release apply`
    let apply_out = match run_release_apply(
        &p.release_bin,
        &run_unpack,
        &p.install_root,
        &p.receipt_sha256,
    ) {
        Ok(v) => v,
        Err(e) => {
            update_target_plan_claim(&target_claim_path, &p.plan_sha256, &p.run_id, "failed");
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

    let launcher = extract_launcher_path(&apply_out, &p.module)
        .or_else(|| find_existing_launcher(&p.install_root));

    // 12. Consumer activation + external live MCP probe using verified manifest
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
            &verified_pkg.manifest,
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
            let cleanup_error = cleanup_run_staging(&p.staging_root, &p.run_id);
            update_target_plan_claim(&target_claim_path, &p.plan_sha256, &p.run_id, "verified");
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
                cleanup_error,
            }
        }
        Err(probe_err) => {
            // Automatic recovery on external verification failure
            let mut rec = attempt_post_failure_recovery(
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
            .await;
            if rec.status == "rolled_back" {
                rec.cleanup_error = cleanup_run_staging(&p.staging_root, &p.run_id);
            }
            update_target_plan_claim(&target_claim_path, &p.plan_sha256, &p.run_id, &rec.status);
            rec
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
            cleanup_error: None,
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
            cleanup_error: None,
        };
    }

    let prev_manifest = match load_verified_slot_manifest(&prev_slot) {
        Ok(m) => m,
        Err(_) => {
            return TargetResponse {
                status: "rollback_failed".into(),
                phase: "recover".into(),
                error_code: Some("ROLLBACK_FAILED".into()),
                detail: Some("previous slot manifest failed receipt verification".into()),
                previous_receipt: Some(prev_pin.to_owned()),
                active_receipt: inspect_local_version(install_root).active_receipt,
                observed_build: None,
                installed_state: "unknown".into(),
                live_state: "failed".into(),
                catalog_synced: None,
                probe_result: None,
                rollback_result: Some("rollback_failed".into()),
                cleanup_candidates: Vec::new(),
                cleanup_error: None,
            };
        }
    };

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
                    &prev_manifest,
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
                        cleanup_error: None,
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
                cleanup_error: None,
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
            cleanup_error: None,
        },
    }
}

async fn execute_rollback(p: RollbackParams) -> TargetResponse {
    if !is_valid_run_id(&p.run_id) {
        return error_response(
            DeployError::Input(format!("invalid run_id '{}'", p.run_id)),
            "preflight",
            None,
            None,
            "unknown",
            "unknown",
        );
    }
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

    // Verify target-side execution binding under host lock before switching
    let actual_exec_binding = compute_target_exec_binding_sha256(
        &p.expected_platform,
        &p.module,
        &p.install_root_raw,
        &p.staging_root_raw,
        p.lock_dir_raw.as_deref(),
        &p.release_bin_raw,
        p.launcher_dir_raw.as_deref(),
        p.consumer,
        p.service.as_ref(),
        p.consumer_hook.as_deref(),
        p.retain_healthy_slots,
        true,
    );
    if actual_exec_binding != p.expected_exec_binding_sha256 {
        return error_response(
            DeployError::TargetChanged(
                "target execution parameters drifted from approved rollback plan binding".into(),
            ),
            "preflight",
            None,
            None,
            "unchanged",
            "unchanged",
        );
    }

    let target_claim_path = match claim_target_plan_under_lock(&lock_dir, &p.plan_sha256, &p.run_id)
    {
        Ok(path) => path,
        Err(e) => return error_response(e, "dedup", None, None, "unchanged", "unchanged"),
    };

    let current = inspect_local_version(&p.install_root);
    if p.expected_previous_receipt != current.active_receipt {
        update_target_plan_claim(&target_claim_path, &p.plan_sha256, &p.run_id, "failed");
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
        update_target_plan_claim(&target_claim_path, &p.plan_sha256, &p.run_id, "failed");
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
        update_target_plan_claim(&target_claim_path, &p.plan_sha256, &p.run_id, "failed");
        return error_response(
            e,
            "rollback",
            current.active_receipt.clone(),
            current.active_receipt,
            &current.state,
            "unchanged",
        );
    }

    let slot_manifest = match load_verified_slot_manifest(&slot_dir) {
        Ok(m) => m,
        Err(e) => {
            update_target_plan_claim(&target_claim_path, &p.plan_sha256, &p.run_id, "failed");
            return error_response(
                e,
                "rollback",
                current.active_receipt.clone(),
                current.active_receipt,
                &current.state,
                "unchanged",
            );
        }
    };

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
                    update_target_plan_claim(
                        &target_claim_path,
                        &p.plan_sha256,
                        &p.run_id,
                        "failed",
                    );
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
                    &slot_manifest,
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
                        let cleanup_error = cleanup_run_staging(&p.staging_root, &p.run_id);
                        update_target_plan_claim(
                            &target_claim_path,
                            &p.plan_sha256,
                            &p.run_id,
                            "rolled_back",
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
                            cleanup_error,
                        }
                    }
                    Err(e) => {
                        update_target_plan_claim(
                            &target_claim_path,
                            &p.plan_sha256,
                            &p.run_id,
                            "failed",
                        );
                        error_response(
                            e,
                            "rollback_probe",
                            current.active_receipt,
                            Some(p.target_receipt),
                            "installed",
                            "failed",
                        )
                    }
                }
            } else {
                update_target_plan_claim(&target_claim_path, &p.plan_sha256, &p.run_id, "failed");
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
        Err(_) => {
            update_target_plan_claim(&target_claim_path, &p.plan_sha256, &p.run_id, "failed");
            error_response(
                DeployError::RollbackFailed("joons-release apply failed during rollback".into()),
                "rollback",
                current.active_receipt.clone(),
                current.active_receipt,
                &current.state,
                "unchanged",
            )
        }
    }
}
