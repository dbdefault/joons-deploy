use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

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

fn is_safe_slot_name(name: &str) -> bool {
    !name.is_empty() && !name.contains('/') && !name.contains('\\') && !name.contains("..")
}

pub fn inspect_local_version(install_root: &Path) -> LocalVersionInfo {
    let ptr = install_root.join("current.json");
    let meta = fs::symlink_metadata(&ptr);
    if !matches!(&meta,Ok(m) if m.is_file()) {
        return LocalVersionInfo {
            active_receipt: None,
            active_commit: None,
            state: if matches!(meta, Err(e) if e.kind()==std::io::ErrorKind::NotFound) {
                "uninstalled"
            } else {
                "unknown"
            }
            .into(),
        };
    }
    let Some(obj) = fs::read(&ptr)
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .and_then(|v| v.as_object().cloned())
    else {
        return LocalVersionInfo {
            active_receipt: None,
            active_commit: None,
            state: "unknown".into(),
        };
    };

    let active_receipt = obj
        .get("receipt")
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let active_commit = obj
        .get("commit")
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let slot_verified = active_receipt
        .as_deref()
        .is_some_and(|r| is_safe_slot_name(r) && install_root.join(r).is_dir())
        && active_commit.is_some();

    LocalVersionInfo {
        active_receipt,
        active_commit,
        state: if slot_verified {
            "installed".into()
        } else {
            "unverified".into()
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
    {
        let Some(req) = min_glibc else {
            return Ok(());
        };
        let probe = crate::background_sync("ldd").arg("--version").output();
        judge_ldd_probe(Some(req), probe)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = min_glibc;
        Ok(())
    }
}

/// Fails closed whenever `min_glibc` is required but cannot be measured; a measurement
/// failure is reported as `ExternalTool`, distinct from a measured older glibc.
#[cfg(any(target_os = "linux", test))]
fn judge_ldd_probe(
    min_glibc: Option<&str>,
    probe: std::io::Result<std::process::Output>,
) -> DeployResult<()> {
    let Some(req) = min_glibc else {
        return Ok(());
    };
    let out = match probe {
        Ok(out) => out,
        Err(e) => {
            return Err(DeployError::ExternalTool(format!(
                "cannot measure target glibc for min_glibc {req}: failed to run ldd --version: {e}"
            )));
        }
    };
    if !out.status.success() {
        return Err(DeployError::ExternalTool(format!(
            "cannot measure target glibc for min_glibc {req}: ldd --version exited with status {}",
            out.status
        )));
    }
    let Some(ver) = parse_ldd_glibc_version(&out.stdout) else {
        return Err(DeployError::ExternalTool(format!(
            "cannot measure target glibc for min_glibc {req}: unparseable ldd --version output"
        )));
    };
    if !version_ge(&ver, req) {
        return Err(DeployError::PlatformMismatch(format!(
            "target glibc {ver} is older than required {req}"
        )));
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn parse_ldd_glibc_version(stdout: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(stdout);
    let token = text.lines().next()?.split_whitespace().last()?;
    let dotted_numeric = token
        .split('.')
        .all(|seg| seg.bytes().next().is_some_and(|b| b.is_ascii_digit()));
    dotted_numeric.then(|| token.to_owned())
}

#[cfg(any(target_os = "linux", test))]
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

async fn run_command_with_timeout(
    program: &std::ffi::OsStr,
    args: &[std::ffi::OsString],
    timeout_secs: u64,
    label: &str,
) -> Result<std::process::Output, (bool, String)> {
    let secs = timeout_secs.max(1);
    let mut cmd = crate::background_async(program);
    cmd.args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    match tokio::time::timeout(std::time::Duration::from_secs(secs), cmd.output()).await {
        Ok(Ok(out)) => Ok(out),
        Ok(Err(e)) => Err((false, format!("failed to invoke {label}: {e}"))),
        Err(_) => Err((true, format!("{label} timed out after {secs}s"))),
    }
}

async fn run_release_verify(
    release_bin: &Path,
    unpacked_dir: &Path,
    receipt_pin: &str,
    timeout_secs: u64,
) -> DeployResult<Value> {
    let args = vec![
        std::ffi::OsString::from("verify"),
        unpacked_dir.as_os_str().to_os_string(),
        std::ffi::OsString::from("--receipt"),
        std::ffi::OsString::from(receipt_pin),
    ];
    let out = run_command_with_timeout(
        release_bin.as_os_str(),
        &args,
        timeout_secs,
        "joons-release verify",
    )
    .await
    .map_err(|(timed_out, msg)| {
        if timed_out {
            DeployError::ReleaseVerifyFailed(msg)
        } else {
            DeployError::BootstrapRequired("failed to invoke joons-release".into())
        }
    })?;
    if !out.status.success() {
        return Err(DeployError::ReleaseVerifyFailed(
            "joons-release verify rejected candidate package".into(),
        ));
    }
    serde_json::from_slice(&out.stdout).map_err(|_| {
        DeployError::ReleaseVerifyFailed("invalid JSON from joons-release verify".into())
    })
}

async fn run_release_apply(
    release_bin: &Path,
    unpacked_dir: &Path,
    root: &Path,
    receipt_pin: &str,
    timeout_secs: u64,
) -> DeployResult<Value> {
    let args = vec![
        std::ffi::OsString::from("apply"),
        unpacked_dir.as_os_str().to_os_string(),
        root.as_os_str().to_os_string(),
        std::ffi::OsString::from("--confirm"),
        std::ffi::OsString::from(receipt_pin),
    ];
    let out = run_command_with_timeout(
        release_bin.as_os_str(),
        &args,
        timeout_secs,
        "joons-release apply",
    )
    .await
    .map_err(|(timed_out, msg)| {
        if timed_out {
            DeployError::DisconnectAfterSwitch(format!(
                "{msg}; post-switch state unknown (do not auto-retry without inspecting target)"
            ))
        } else {
            DeployError::BootstrapRequired("failed to invoke joons-release".into())
        }
    })?;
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

fn resolve_verified_launcher(install_root: &Path, release_bin: &Path) -> Option<PathBuf> {
    if !release_bin.is_file() {
        return None;
    }
    let hash = sha256_file(release_bin).ok()?;
    let candidate = install_root.join(format!("launcher-{hash}{}", std::env::consts::EXE_SUFFIX));
    if candidate.is_file() {
        Some(candidate)
    } else {
        None
    }
}

fn list_cleanup_candidates(
    install_root: &Path,
    active_receipt: Option<&str>,
    retain_prev: usize,
) -> Result<Vec<String>, String> {
    let healthy_order = read_healthy_history(install_root)?;

    let mut keep = BTreeSet::new();
    if let Some(a) = active_receipt {
        keep.insert(a.to_owned());
    }
    for pin in healthy_order.into_iter().rev() {
        if keep.len() > retain_prev {
            break;
        }
        if !install_root.join(&pin).is_dir() {
            continue;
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
    Ok(candidates)
}

/// Reads `history.jsonl` and fails closed whenever it cannot be trusted, so previous healthy
/// rollback slots are never offered for deletion on a missing, unreadable or corrupted history.
fn read_healthy_history(install_root: &Path) -> Result<Vec<String>, String> {
    let history_path = install_root.join("history.jsonl");
    let bytes = fs::read(&history_path).map_err(|e| {
        format!("holding cleanup: cannot trust history.jsonl ({e}); no cleanup candidates")
    })?;
    let text = String::from_utf8(bytes).map_err(|_| {
        "holding cleanup: history.jsonl is not valid UTF-8; no cleanup candidates".to_string()
    })?;
    let mut healthy_order = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let value = serde_json::from_str::<Value>(line).map_err(|e| {
            format!(
                "holding cleanup: history.jsonl line {} is corrupted ({e}); no cleanup candidates",
                index + 1
            )
        })?;
        if let Some(h) = value.get("healthy").and_then(|x| x.as_str())
            && is_safe_slot_name(h)
        {
            healthy_order.push(h.to_owned());
        } else if value.get("healthy").is_some() {
            return Err(format!(
                "holding cleanup: history.jsonl line {} has invalid healthy field; no cleanup candidates",
                index + 1
            ));
        }
    }
    if healthy_order.is_empty() {
        return Err(
            "holding cleanup: history.jsonl records no healthy slots; no cleanup candidates".into(),
        );
    }
    Ok(healthy_order)
}

fn merge_cleanup_errors(first: Option<String>, second: Option<String>) -> Option<String> {
    match (first, second) {
        (Some(a), Some(b)) => Some(format!("{a}; {b}")),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

fn resolve_cleanup(
    install_root: &Path,
    active_receipt: Option<&str>,
    retain_prev: usize,
    staging: Option<(&Path, &str)>,
) -> (Vec<String>, Option<String>) {
    let (candidates, hold) =
        match list_cleanup_candidates(install_root, active_receipt, retain_prev) {
            Ok(c) => (c, None),
            Err(msg) => (Vec::new(), Some(msg)),
        };
    let staging_err = staging.and_then(|(root, run_id)| cleanup_run_staging(root, run_id));
    (candidates, merge_cleanup_errors(hold, staging_err))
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

async fn run_consumer_activation(
    consumer: ConsumerKind,
    service: Option<&ServiceRef>,
    consumer_hook: Option<&str>,
    install_root: &Path,
    launcher: &Path,
    timeout_secs: u64,
) -> DeployResult<Option<bool>> {
    match consumer {
        ConsumerKind::Stdio => Ok(None),
        ConsumerKind::Service => {
            let svc = service.ok_or_else(|| {
                DeployError::UnsupportedConsumer("missing [service] configuration".into())
            })?;
            match svc.manager.as_str() {
                "systemd" => {
                    let mut args = Vec::new();
                    if svc.user_unit {
                        args.push(std::ffi::OsString::from("--user"));
                    }
                    args.push(std::ffi::OsString::from("restart"));
                    args.push(std::ffi::OsString::from(&svc.name));
                    let out = run_command_with_timeout(
                        std::ffi::OsStr::new("systemctl"),
                        &args,
                        timeout_secs,
                        "systemctl restart",
                    )
                    .await
                    .map_err(|(timed_out, msg)| {
                        if timed_out {
                            DeployError::DisconnectAfterSwitch(format!(
                                "{msg}; post-switch service state unknown (do not auto-retry)"
                            ))
                        } else {
                            DeployError::ExternalTool("systemctl not available".into())
                        }
                    })?;
                    if !out.status.success() {
                        return Err(DeployError::ExternalTool(format!(
                            "systemctl restart {} failed",
                            svc.name
                        )));
                    }
                    Ok(None)
                }
                "winsw" => {
                    let args = vec![std::ffi::OsString::from("restart")];
                    let out = run_command_with_timeout(
                        std::ffi::OsStr::new(&svc.name),
                        &args,
                        timeout_secs,
                        "WinSW restart",
                    )
                    .await
                    .map_err(|(timed_out, msg)| {
                        if timed_out {
                            DeployError::DisconnectAfterSwitch(format!(
                                "{msg}; post-switch service state unknown (do not auto-retry)"
                            ))
                        } else {
                            DeployError::ExternalTool("WinSW executable not available".into())
                        }
                    })?;
                    if !out.status.success() {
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
            let args = vec![
                install_root.as_os_str().to_os_string(),
                launcher.as_os_str().to_os_string(),
            ];
            let out = run_command_with_timeout(
                std::ffi::OsStr::new(hook),
                &args,
                timeout_secs,
                "consumer_hook activation",
            )
            .await
            .map_err(|(timed_out, msg)| {
                if timed_out {
                    DeployError::DisconnectAfterSwitch(format!(
                        "{msg}; post-switch web_bridge state unknown (do not auto-retry)"
                    ))
                } else {
                    DeployError::UnsupportedConsumer("failed to invoke consumer_hook".into())
                }
            })?;
            if !out.status.success() {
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
        } else if matches!(err, DeployError::DisconnectAfterSwitch(_)) {
            "state_unknown".into()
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
        let launcher = resolve_verified_launcher(&p.install_root, &p.release_bin);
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
                    let (cleanup, cleanup_error) = resolve_cleanup(
                        &p.install_root,
                        current.active_receipt.as_deref(),
                        p.retain_healthy_slots,
                        Some((&p.staging_root, &p.run_id)),
                    );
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
        } else {
            update_target_plan_claim(&target_claim_path, &p.plan_sha256, &p.run_id, "unknown");
            return error_response(
                DeployError::ProbeFailed(
                    "verified launcher for current release_bin not found; refusing heuristic launcher selection".into(),
                ),
                "verify_live",
                current.active_receipt.clone(),
                current.active_receipt,
                "installed",
                "unknown",
            );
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
    if let Err(e) = run_release_verify(
        &p.release_bin,
        &run_unpack,
        &p.receipt_sha256,
        p.command_timeout_secs,
    )
    .await
    {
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
        p.command_timeout_secs,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            let timed_out_post_switch = matches!(e, DeployError::DisconnectAfterSwitch(_));
            let claim_status = if timed_out_post_switch {
                "state_unknown"
            } else {
                "failed"
            };
            let live_state = if timed_out_post_switch {
                "unknown"
            } else {
                "failed"
            };
            update_target_plan_claim(&target_claim_path, &p.plan_sha256, &p.run_id, claim_status);
            let after = inspect_local_version(&p.install_root);
            return error_response(
                e,
                "release_apply",
                current.active_receipt,
                after.active_receipt,
                &after.state,
                live_state,
            );
        }
    };

    let launcher = extract_launcher_path(&apply_out, &p.module);

    // 12. Consumer activation + installed-launcher MCP contract probe using verified manifest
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
            p.command_timeout_secs,
        )
        .await?;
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
            let (cleanup, cleanup_error) = resolve_cleanup(
                &p.install_root,
                Some(&p.receipt_sha256),
                p.retain_healthy_slots,
                Some((&p.staging_root, &p.run_id)),
            );
            update_target_plan_claim(&target_claim_path, &p.plan_sha256, &p.run_id, "verified");
            TargetResponse {
                status: "verified".into(),
                phase: "complete".into(),
                error_code: None,
                detail: Some("Installed and activated. The launcher passed the MCP contract probe, which can return synthetic data. Verify external services, OAuth and normal operation separately with approval.".into()),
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
        Err(probe_err) if matches!(probe_err, DeployError::DisconnectAfterSwitch(_)) => {
            // Post-switch timeout: state is unknown; do not auto-retry or blindly roll back.
            update_target_plan_claim(
                &target_claim_path,
                &p.plan_sha256,
                &p.run_id,
                "state_unknown",
            );
            let after = inspect_local_version(&p.install_root);
            error_response(
                probe_err,
                "activation_timeout",
                current.active_receipt,
                after.active_receipt,
                &after.state,
                "unknown",
            )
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
                let staging_error = cleanup_run_staging(&p.staging_root, &p.run_id);
                rec.cleanup_error = merge_cleanup_errors(rec.cleanup_error.take(), staging_error);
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

    match run_release_apply(
        release_bin,
        &prev_slot,
        install_root,
        prev_pin,
        command_timeout_secs,
    )
    .await
    {
        Ok(apply_out) => {
            let launcher = extract_launcher_path(&apply_out, module);
            if let Some(l) = launcher {
                let activation_res = run_consumer_activation(
                    consumer,
                    service,
                    consumer_hook,
                    install_root,
                    &l,
                    command_timeout_secs,
                )
                .await;
                let exe_path = prev_slot.join(format!("{module}{}", std::env::consts::EXE_SUFFIX));
                let probe_res = probe_launcher(
                    &l,
                    install_root,
                    &prev_manifest,
                    prev_commit.as_deref(),
                    Some(&exe_path),
                    command_timeout_secs,
                )
                .await;

                if let Some(resp) = finalize_auto_rollback_outcome(
                    install_root,
                    prev_pin,
                    retain_healthy_slots,
                    &original_err,
                    activation_res,
                    probe_res,
                ) {
                    return resp;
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
        p.command_timeout_secs,
    )
    .await
    {
        Ok(apply_out) => {
            let launcher = extract_launcher_path(&apply_out, &p.module);
            if let Some(l) = launcher {
                if let Err(e) = run_consumer_activation(
                    p.consumer,
                    p.service.as_ref(),
                    p.consumer_hook.as_deref(),
                    &p.install_root,
                    &l,
                    p.command_timeout_secs,
                )
                .await
                {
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
                        let (cleanup, cleanup_error) = resolve_cleanup(
                            &p.install_root,
                            Some(&p.target_receipt),
                            p.retain_healthy_slots,
                            Some((&p.staging_root, &p.run_id)),
                        );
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

fn finalize_auto_rollback_outcome(
    install_root: &Path,
    prev_pin: &str,
    retain_healthy_slots: usize,
    original_err: &DeployError,
    activation_res: DeployResult<Option<bool>>,
    probe_res: DeployResult<ProbeResult>,
) -> Option<TargetResponse> {
    if let Err(act_err) = activation_res {
        let (observed_build, probe_result, probe_note) = match probe_res {
            Ok(pr) => (
                pr.observed_commit.clone(),
                Some(pr),
                "isolated launcher probe succeeded",
            ),
            Err(_) => (None, None, "isolated launcher probe also failed"),
        };
        return Some(TargetResponse {
            status: "rollback_failed".into(),
            phase: "rollback_activate".into(),
            error_code: Some(act_err.code().into()),
            detail: Some(format!(
                "activation failed ({original_err}); previous slot pointer restored and {probe_note}, but consumer reactivation failed ({act_err})"
            )),
            previous_receipt: Some(prev_pin.to_owned()),
            active_receipt: Some(prev_pin.to_owned()),
            observed_build,
            installed_state: "installed".into(),
            live_state: "failed".into(),
            catalog_synced: None,
            probe_result,
            rollback_result: Some("rollback_failed".into()),
            cleanup_candidates: Vec::new(),
            cleanup_error: None,
        });
    }

    if let Ok(pr) = probe_res {
        let (cleanup, cleanup_error) =
            resolve_cleanup(install_root, Some(prev_pin), retain_healthy_slots, None);
        return Some(TargetResponse {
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
            cleanup_error,
        });
    }

    None
}

#[cfg(test)]
mod auto_rollback_tests {
    use super::*;

    fn sample_probe() -> ProbeResult {
        ProbeResult {
            ok: true,
            tools_seen: vec!["deploy.plan".into()],
            probed_tools: vec!["deploy.plan".into()],
            observed_commit: Some("prev123".into()),
            executable_sha256: Some("b".repeat(64)),
            detail: "ok".into(),
        }
    }

    #[test]
    fn auto_rollback_activation_failure_never_reports_activated() {
        let dir = tempfile::tempdir().unwrap();
        let prev_pin = "a".repeat(64);
        let resp = finalize_auto_rollback_outcome(
            dir.path(),
            &prev_pin,
            2,
            &DeployError::ProbeFailed("new slot probe failed".into()),
            Err(DeployError::ExternalTool(
                "systemctl restart joons-next-gateway failed".into(),
            )),
            Ok(sample_probe()),
        )
        .expect("should return rollback_failed response");

        assert_eq!(resp.status, "rollback_failed");
        assert_eq!(resp.phase, "rollback_activate");
        assert_eq!(resp.installed_state, "installed");
        assert_eq!(resp.live_state, "failed");
        assert_eq!(resp.rollback_result.as_deref(), Some("rollback_failed"));
        assert_eq!(resp.active_receipt.as_deref(), Some(prev_pin.as_str()));
        assert!(resp.probe_result.is_some());
        assert!(
            resp.detail
                .as_deref()
                .unwrap()
                .contains("consumer reactivation failed")
        );
    }

    #[test]
    fn auto_rollback_activation_and_probe_success_reports_rolled_back() {
        let dir = tempfile::tempdir().unwrap();
        let prev_pin = "a".repeat(64);
        let resp = finalize_auto_rollback_outcome(
            dir.path(),
            &prev_pin,
            2,
            &DeployError::ProbeFailed("new slot probe failed".into()),
            Ok(None),
            Ok(sample_probe()),
        )
        .expect("should return rolled_back response");

        assert_eq!(resp.status, "rolled_back");
        assert_eq!(resp.phase, "recover");
        assert_eq!(resp.installed_state, "installed");
        assert_eq!(resp.live_state, "activated");
        assert_eq!(resp.rollback_result.as_deref(), Some("rolled_back"));
    }
}

#[cfg(test)]
mod launcher_selection_tests {
    use super::*;

    #[test]
    fn verified_launcher_selects_only_matching_release_bin_hash_regardless_of_other_launchers() {
        let dir =
            std::env::temp_dir().join(format!("joons-deploy-launcher-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let fake_release = dir.join(format!("fake-release{}", std::env::consts::EXE_SUFFIX));
        fs::write(&fake_release, b"release-binary-v2").unwrap();
        let expected_hash = sha256_file(&fake_release).unwrap();

        let decoy_a = dir.join(format!(
            "launcher-0000000000000000{}",
            std::env::consts::EXE_SUFFIX
        ));
        let decoy_z = dir.join(format!(
            "launcher-ffffffffffffffff{}",
            std::env::consts::EXE_SUFFIX
        ));
        let exact = dir.join(format!(
            "launcher-{expected_hash}{}",
            std::env::consts::EXE_SUFFIX
        ));
        fs::write(&decoy_a, b"old-launcher-a").unwrap();
        fs::write(&decoy_z, b"old-launcher-z").unwrap();

        // Without exact launcher, must return None rather than picking decoy_a or decoy_z
        assert_eq!(resolve_verified_launcher(&dir, &fake_release), None);

        // Once exact launcher exists, must select exact launcher regardless of decoys
        fs::write(&exact, b"release-binary-v2").unwrap();
        assert_eq!(resolve_verified_launcher(&dir, &fake_release), Some(exact));

        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod inspect_local_version_tests {
    use super::*;

    #[test]
    fn pointer_json_requires_receipt_commit_and_existing_slot_dir() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(inspect_local_version(dir.path()).state, "uninstalled");

        fs::write(dir.path().join("current.json"), b"{}").unwrap();
        assert_eq!(inspect_local_version(dir.path()).state, "unverified");

        fs::write(dir.path().join("current.json"), b"[]").unwrap();
        assert_eq!(inspect_local_version(dir.path()).state, "unknown");

        let receipt = "a".repeat(64);
        fs::write(
            dir.path().join("current.json"),
            format!(r#"{{"receipt":"{receipt}","commit":"1234567"}}"#),
        )
        .unwrap();
        assert_eq!(inspect_local_version(dir.path()).state, "unverified");

        fs::create_dir_all(dir.path().join(&receipt)).unwrap();
        let ok = inspect_local_version(dir.path());
        assert_eq!(ok.state, "installed");
        assert_eq!(ok.active_receipt.as_deref(), Some(receipt.as_str()));
        assert_eq!(ok.active_commit.as_deref(), Some("1234567"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn run_command_with_timeout_kills_hung_child_and_reports_timeout() {
        let start = std::time::Instant::now();
        let err = run_command_with_timeout(
            std::ffi::OsStr::new("sleep"),
            &[std::ffi::OsString::from("10")],
            1,
            "local switch test",
        )
        .await
        .unwrap_err();
        assert!(err.0, "expected timeout flag true");
        assert!(err.1.contains("timed out after 1s"), "{}", err.1);
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn post_switch_timeout_error_response_marks_state_unknown() {
        let resp = error_response(
            DeployError::DisconnectAfterSwitch("activation timed out after 1s".into()),
            "activation_timeout",
            Some("prev".into()),
            Some("next".into()),
            "installed",
            "unknown",
        );
        assert_eq!(resp.status, "state_unknown");
        assert_eq!(resp.live_state, "unknown");
        assert_eq!(resp.error_code.as_deref(), Some("DISCONNECT_AFTER_SWITCH"));
    }
}

#[cfg(test)]
mod ldd_probe_tests {
    use super::*;
    use std::process::Output;

    fn exit_status(success: bool) -> std::process::ExitStatus {
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            std::process::ExitStatus::from_raw(if success { 0 } else { 1 << 8 })
        }
        #[cfg(windows)]
        {
            let arg = if success { "exit 0" } else { "exit 1" };
            std::process::Command::new("cmd")
                .args(["/C", arg])
                .status()
                .unwrap()
        }
    }

    fn output(success: bool, stdout: &str) -> std::io::Result<Output> {
        Ok(Output {
            status: exit_status(success),
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
        })
    }

    #[test]
    fn ldd_missing_fails_closed_as_measurement_error() {
        let probe = Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "ldd not found",
        ));
        let err = judge_ldd_probe(Some("2.34"), probe).unwrap_err();
        assert!(matches!(err, DeployError::ExternalTool(_)));
        assert_eq!(err.code(), "EXTERNAL_TOOL_FAILED");
        assert!(err.to_string().contains("cannot measure"), "{err}");
    }

    #[test]
    fn ldd_non_zero_exit_fails_closed_as_measurement_error() {
        let err =
            judge_ldd_probe(Some("2.34"), output(false, "ldd (GNU libc) 2.39\n")).unwrap_err();
        assert!(matches!(err, DeployError::ExternalTool(_)));
        assert!(err.to_string().contains("cannot measure"), "{err}");
    }

    #[test]
    fn ldd_empty_stdout_fails_closed_as_measurement_error() {
        let err = judge_ldd_probe(Some("2.34"), output(true, "")).unwrap_err();
        assert!(matches!(err, DeployError::ExternalTool(_)));
        assert!(err.to_string().contains("unparseable"), "{err}");
    }

    #[test]
    fn ldd_unparseable_stdout_fails_closed_as_measurement_error() {
        let err = judge_ldd_probe(Some("2.34"), output(true, "not ld output\n")).unwrap_err();
        assert!(matches!(err, DeployError::ExternalTool(_)));
        assert!(err.to_string().contains("unparseable"), "{err}");
    }

    #[test]
    fn ldd_older_glibc_reports_version_mismatch() {
        let err = judge_ldd_probe(Some("2.34"), output(true, "ldd (GNU libc) 2.31\n")).unwrap_err();
        assert!(matches!(err, DeployError::PlatformMismatch(_)));
        assert_eq!(err.code(), "PLATFORM_MISMATCH");
        assert!(
            err.to_string().contains("2.31") && err.to_string().contains("2.34"),
            "{err}"
        );
    }

    #[test]
    fn ldd_equal_glibc_passes() {
        judge_ldd_probe(Some("2.34"), output(true, "ldd (GNU libc) 2.34\n")).unwrap();
    }

    #[test]
    fn ldd_not_invoked_when_min_glibc_absent() {
        let probe = Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "ldd not found",
        ));
        judge_ldd_probe(None, probe).unwrap();
        check_glibc_requirement(None).unwrap();
    }
}

#[cfg(test)]
mod cleanup_candidate_tests {
    use super::*;

    fn slot(root: &Path, byte: char) -> String {
        let pin = byte.to_string().repeat(64);
        fs::create_dir_all(root.join(&pin)).unwrap();
        pin
    }

    fn write_history(root: &Path, lines: &[String]) {
        fs::write(root.join("history.jsonl"), lines.join("\n") + "\n").unwrap();
    }

    #[test]
    fn valid_history_keeps_active_and_retained_healthy_slots() {
        let dir = tempfile::tempdir().unwrap();
        let a = slot(dir.path(), 'a');
        let b = slot(dir.path(), 'b');
        let c = slot(dir.path(), 'c');
        let junk = slot(dir.path(), '9');
        write_history(
            dir.path(),
            &[
                format!(r#"{{"switch":"{a}","previous":null}}"#),
                format!(r#"{{"healthy":"{a}"}}"#),
                format!(r#"{{"switch":"{b}","previous":"{a}"}}"#),
                format!(r#"{{"healthy":"{b}"}}"#),
                format!(r#"{{"switch":"{c}","previous":"{b}"}}"#),
                format!(r#"{{"healthy":"{c}"}}"#),
            ],
        );

        let candidates = list_cleanup_candidates(dir.path(), Some(&c), 1).unwrap();
        assert_eq!(candidates, vec![junk, a]);
        assert!(!candidates.contains(&b));
        assert!(!candidates.contains(&c));
    }

    #[test]
    fn missing_history_holds_cleanup_and_preserves_healthy_slots() {
        let dir = tempfile::tempdir().unwrap();
        let _a = slot(dir.path(), 'a');
        let _b = slot(dir.path(), 'b');
        let _c = slot(dir.path(), 'c');

        let err = list_cleanup_candidates(dir.path(), Some(&_c), 1).unwrap_err();
        assert!(err.contains("history.jsonl"), "{err}");
        let (candidates, cleanup_error) = resolve_cleanup(dir.path(), Some(&_c), 1, None);
        assert!(candidates.is_empty());
        assert!(cleanup_error.is_some());
    }

    #[test]
    fn corrupted_history_line_holds_cleanup_and_preserves_healthy_slots() {
        let dir = tempfile::tempdir().unwrap();
        let a = slot(dir.path(), 'a');
        let b = slot(dir.path(), 'b');
        let c = slot(dir.path(), 'c');
        write_history(
            dir.path(),
            &[
                format!(r#"{{"healthy":"{a}"}}"#),
                format!(r#"{{"healthy":"{b}"}}"#),
                "{\"healthy\":".to_string(),
                format!(r#"{{"healthy":"{c}"}}"#),
            ],
        );

        let err = list_cleanup_candidates(dir.path(), Some(&c), 1).unwrap_err();
        assert!(err.contains("corrupted"), "{err}");
        let (candidates, cleanup_error) = resolve_cleanup(dir.path(), Some(&c), 1, None);
        assert!(candidates.is_empty());
        assert!(cleanup_error.is_some());
    }

    #[test]
    fn unreadable_history_holds_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let b = slot(dir.path(), 'b');
        let c = slot(dir.path(), 'c');
        fs::create_dir(dir.path().join("history.jsonl")).unwrap();

        let (candidates, cleanup_error) = resolve_cleanup(dir.path(), Some(&c), 1, None);
        assert!(candidates.is_empty(), "must not offer {b} for deletion");
        assert!(cleanup_error.is_some());
    }
}

#[test]
fn distinguish_absent_from_invalid_installation_pointer() {
    let root = tempfile::tempdir().unwrap();
    let p = root.path().join("current.json");
    assert_eq!(inspect_local_version(root.path()).state, "uninstalled");
    fs::create_dir(&p).unwrap();
    assert_eq!(inspect_local_version(root.path()).state, "unknown");
    fs::remove_dir(&p).unwrap();
    fs::write(&p, b"broken").unwrap();
    assert_eq!(inspect_local_version(root.path()).state, "unknown");
}
