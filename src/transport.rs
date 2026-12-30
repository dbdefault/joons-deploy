use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;

use tokio::time::timeout;

use crate::archive::sha256_bytes;
use crate::config::TargetConfig;
use crate::error::{DeployError, DeployResult};

pub const MAX_REMOTE_OUTPUT_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandProbeStatus {
    Verified,
    StartedUnverified,
    NotInstalled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrerequisiteDetails {
    pub ssh: CommandProbeStatus,
    pub scp: CommandProbeStatus,
    pub sftp: CommandProbeStatus,
    pub gh: CommandProbeStatus,
    pub minisign: CommandProbeStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Prerequisites {
    pub ssh: bool,
    pub scp: bool,
    pub sftp: bool,
    pub gh: bool,
    pub minisign: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<PrerequisiteDetails>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshEffectiveIdentity {
    pub destination: String,
    pub hostname: String,
    pub user: Option<String>,
    pub port: u16,
    pub pinned_host_identity_sha256: String,
}

pub fn probe_command_status(
    bin: &str,
    version_args: &[&str],
    fallback_help_args: Option<&[&str]>,
) -> CommandProbeStatus {
    let run = |args: &[&str]| {
        crate::background_sync(bin)
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
    };

    match run(version_args) {
        Ok(status) if status.success() => CommandProbeStatus::Verified,
        Ok(_) => {
            if let Some(help_args) = fallback_help_args {
                match run(help_args) {
                    Ok(status) if status.success() => CommandProbeStatus::Verified,
                    Ok(_) | Err(_) => CommandProbeStatus::StartedUnverified,
                }
            } else {
                CommandProbeStatus::StartedUnverified
            }
        }
        Err(_) => CommandProbeStatus::NotInstalled,
    }
}

pub fn check_prerequisites() -> Prerequisites {
    let ssh = probe_command_status("ssh", &["-V"], None);
    let scp = probe_command_status("scp", &["-V"], Some(&["-h"]));
    let sftp = probe_command_status("sftp", &["-V"], Some(&["-h"]));
    let gh = probe_command_status("gh", &["--version"], None);
    let minisign = probe_command_status("minisign", &["-v"], None);
    Prerequisites {
        ssh: ssh == CommandProbeStatus::Verified,
        scp: scp == CommandProbeStatus::Verified,
        sftp: sftp == CommandProbeStatus::Verified,
        gh: gh == CommandProbeStatus::Verified,
        minisign: minisign == CommandProbeStatus::Verified,
        details: Some(PrerequisiteDetails {
            ssh,
            scp,
            sftp,
            gh,
            minisign,
        }),
    }
}

fn expand_tilde(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/").or_else(|| path.strip_prefix("~\\"))
        && let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(path)
}

fn collect_matching_known_hosts_lines(
    known_hosts_paths: &[PathBuf],
    candidates: &[String],
) -> Vec<String> {
    let mut matched = BTreeSet::new();
    for path in known_hosts_paths {
        let Ok(content) = fs::read_to_string(path) else {
            continue;
        };
        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.split_whitespace();
            let Some(host_field) = parts.next() else {
                continue;
            };
            let rest: Vec<&str> = parts.collect();
            if rest.len() < 2 {
                continue;
            }
            let host_patterns: Vec<&str> = host_field.split(',').collect();
            if candidates
                .iter()
                .any(|c| host_patterns.iter().any(|p| p.eq_ignore_ascii_case(c)))
            {
                // Normalize to "<keytype> <base64key>" so comments/ordering don't cause false drift
                matched.insert(format!("{} {}", rest[0], rest[1]));
            }
        }
    }
    matched.into_iter().collect()
}

/// Resolves effective SSH destination, account, port, and pinned host identity.
/// Does NOT rely on `ssh -G` alone: combines explicit TargetConfig pins, `ssh -G` resolution,
/// and matching `known_hosts` host-key material into a stable digest.
pub fn resolve_ssh_effective_identity(target: &TargetConfig) -> DeployResult<SshEffectiveIdentity> {
    let destination = target
        .ssh_alias
        .as_deref()
        .or(target.ssh_host.as_deref())
        .ok_or_else(|| {
            DeployError::Config(format!(
                "SSH target '{}' missing ssh_alias and ssh_host",
                target.alias
            ))
        })?
        .to_owned();

    let mut hostname = target
        .ssh_host
        .clone()
        .unwrap_or_else(|| destination.clone());
    let mut user = target.ssh_user.clone();
    let mut port = target.ssh_port.unwrap_or(22);
    let mut known_hosts_files: Vec<PathBuf> = Vec::new();

    if let Some(kh) = target.ssh_known_hosts.as_deref() {
        known_hosts_files.push(expand_tilde(kh));
    }

    if let Ok(out) = crate::background_sync("ssh")
        .args(["-G", "--", &destination])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        && out.status.success()
    {
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            let mut parts = line.split_whitespace();
            let Some(key) = parts.next() else {
                continue;
            };
            let val: Vec<&str> = parts.collect();
            if val.is_empty() {
                continue;
            }
            match key {
                "hostname" if target.ssh_host.is_none() => {
                    hostname = val[0].to_owned();
                }
                "user" if target.ssh_user.is_none() => {
                    user = Some(val[0].to_owned());
                }
                "port" if target.ssh_port.is_none() => {
                    if let Ok(p) = val[0].parse::<u16>() {
                        port = p;
                    }
                }
                "userknownhostsfile" | "globalknownhostsfile"
                    if target.ssh_known_hosts.is_none() =>
                {
                    for p in val {
                        if p != "none" {
                            known_hosts_files.push(expand_tilde(p));
                        }
                    }
                }
                _ => {}
            }
        }
    }

    if known_hosts_files.is_empty()
        && let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))
    {
        known_hosts_files.push(PathBuf::from(home).join(".ssh").join("known_hosts"));
    }

    let mut host_candidates = vec![hostname.clone(), destination.clone()];
    if port != 22 {
        host_candidates.push(format!("[{hostname}]:{port}"));
        host_candidates.push(format!("[{destination}]:{port}"));
    }

    let mut identity_parts: Vec<String> = Vec::new();
    if let Some(pin) = target.ssh_host_key.as_deref() {
        let trimmed = pin.trim();
        if !trimmed.is_empty() {
            identity_parts.push(format!("explicit_pin:{trimmed}"));
        }
    }
    for kh_key in collect_matching_known_hosts_lines(&known_hosts_files, &host_candidates) {
        identity_parts.push(format!("known_host:{kh_key}"));
    }
    if identity_parts.is_empty() {
        // Still bind the known_hosts file paths so changing the file path triggers drift.
        for p in &known_hosts_files {
            identity_parts.push(format!("known_hosts_path:{}", p.to_string_lossy()));
        }
    }
    identity_parts.sort();
    let joined = identity_parts.join("\n");
    let pinned_host_identity_sha256 = sha256_bytes(joined.as_bytes());

    Ok(SshEffectiveIdentity {
        destination,
        hostname,
        user,
        port,
        pinned_host_identity_sha256,
    })
}

fn sanitize_cache_key(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

pub async fn acquire_artifact(
    repository: &str,
    tag: &str,
    asset: &str,
    local_override: Option<&Path>,
    download_dir: &Path,
    command_timeout_secs: u64,
) -> DeployResult<PathBuf> {
    if let Some(local) = local_override {
        if !local.is_file() {
            return Err(DeployError::Input(
                "specified local archive does not exist".into(),
            ));
        }
        return Ok(local.to_path_buf());
    }
    let scoped_dir = download_dir.join(format!(
        "{}_{}",
        sanitize_cache_key(repository),
        sanitize_cache_key(tag)
    ));
    let cached_path = scoped_dir.join(asset);
    if cached_path.is_file() {
        return Ok(cached_path);
    }
    std::fs::create_dir_all(&scoped_dir)?;
    let mut cmd = crate::background_async("gh");
    cmd.args([
        "release",
        "download",
        tag,
        "--repo",
        repository,
        "--pattern",
        asset,
        "--dir",
    ])
    .arg(&scoped_dir)
    .arg("--clobber")
    .kill_on_drop(true);
    let out = match timeout(Duration::from_secs(command_timeout_secs), cmd.output()).await {
        Ok(res) => res.map_err(|_| DeployError::ExternalTool("gh CLI not available".into()))?,
        Err(_) => {
            let _ = fs::remove_file(&cached_path);
            return Err(DeployError::ExternalTool(format!(
                "gh release download timed out after {command_timeout_secs}s for {repository}@{tag} ({asset})"
            )));
        }
    };
    if !out.status.success() {
        let _ = fs::remove_file(&cached_path);
        return Err(DeployError::ExternalTool(format!(
            "gh release download failed for {repository}@{tag} ({asset})"
        )));
    }
    if !cached_path.is_file() {
        return Err(DeployError::ExternalTool(
            "downloaded asset missing after gh release download".into(),
        ));
    }
    Ok(cached_path)
}

fn ssh_destination_arg(target: &TargetConfig) -> DeployResult<String> {
    let host = target
        .ssh_alias
        .as_deref()
        .or(target.ssh_host.as_deref())
        .ok_or_else(|| {
            DeployError::Config(format!(
                "SSH target '{}' missing ssh_alias and ssh_host",
                target.alias
            ))
        })?;
    Ok(host.to_owned())
}

pub async fn scp_upload(
    target: &TargetConfig,
    local_file: &Path,
    remote_path: &str,
    connect_timeout_secs: u64,
    command_timeout_secs: u64,
) -> DeployResult<()> {
    let dest_host = ssh_destination_arg(target)?;
    let dest = format!("{dest_host}:{remote_path}");
    let mut cmd = crate::background_async("scp");
    cmd.args([
        "-s",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "ForwardAgent=no",
        "-o",
        &format!("ConnectTimeout={connect_timeout_secs}"),
    ]);
    if let Some(u) = target.ssh_user.as_deref() {
        cmd.args(["-o", &format!("User={u}")]);
    }
    if let Some(p) = target.ssh_port {
        cmd.args(["-P", &p.to_string()]);
    }
    if let Some(kh) = target.ssh_known_hosts.as_deref() {
        cmd.args(["-o", &format!("UserKnownHostsFile={kh}")]);
    }
    cmd.arg("--")
        .arg(local_file)
        .arg(&dest)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let out = timeout(Duration::from_secs(command_timeout_secs), cmd.output())
        .await
        .map_err(|_| DeployError::PendingUnreachable("SCP transfer timed out".into()))?
        .map_err(|_| DeployError::ExternalTool("scp binary not available".into()))?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(classify_ssh_error(&stderr, false));
    }
    Ok(())
}

pub async fn ssh_exec_stdin_json(
    target: &TargetConfig,
    remote_deploy_bin: &str,
    stdin_payload: &[u8],
    connect_timeout_secs: u64,
    command_timeout_secs: u64,
    post_switch_possible: bool,
) -> DeployResult<Vec<u8>> {
    let dest_host = ssh_destination_arg(target)?;
    // Fixed remote command: invokes the pinned target-side deploy binary with target-exec.
    // All structured parameters pass over stdin JSON (zero shell interpolation).
    let mut cmd = crate::background_async("ssh");
    cmd.args([
        "-T",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "ForwardAgent=no",
        "-o",
        &format!("ConnectTimeout={connect_timeout_secs}"),
    ]);
    if let Some(u) = target.ssh_user.as_deref() {
        cmd.args(["-o", &format!("User={u}")]);
    }
    if let Some(p) = target.ssh_port {
        cmd.args(["-p", &p.to_string()]);
    }
    if let Some(kh) = target.ssh_known_hosts.as_deref() {
        cmd.args(["-o", &format!("UserKnownHostsFile={kh}")]);
    }
    cmd.args(["--", &dest_host, remote_deploy_bin, "target-exec"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd
        .spawn()
        .map_err(|_| DeployError::ExternalTool("ssh binary not available".into()))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(stdin_payload)
            .await
            .map_err(|_| DeployError::PendingUnreachable("failed to write SSH stdin".into()))?;
        drop(stdin);
    }

    let out = timeout(
        Duration::from_secs(command_timeout_secs),
        child.wait_with_output(),
    )
    .await
    .map_err(|_| {
        if post_switch_possible {
            DeployError::DisconnectAfterSwitch("SSH command timed out during activation".into())
        } else {
            DeployError::PendingUnreachable("SSH command timed out before changes".into())
        }
    })?
    .map_err(|e| DeployError::ExternalTool(format!("SSH wait failed: {e}")))?;

    if out.stdout.len() > MAX_REMOTE_OUTPUT_BYTES {
        return Err(DeployError::ExternalTool(
            "remote output exceeded safety bound".into(),
        ));
    }

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        if out.stdout.is_empty() {
            return Err(classify_ssh_error(&stderr, post_switch_possible));
        }
    }
    Ok(out.stdout)
}

pub fn classify_ssh_error(stderr: &str, post_switch_possible: bool) -> DeployError {
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("host key verification failed")
        || lower.contains("remote host identification has changed")
        || lower.contains("offending")
    {
        return DeployError::SshHostKeyFailed("unknown or changed SSH host key".into());
    }
    if lower.contains("permission denied (publickey")
        || lower.contains("authentication failed")
        || lower.contains("too many authentication failures")
    {
        return DeployError::SshAuthFailed("SSH authentication rejected".into());
    }
    if lower.contains("command not found")
        || lower.contains("is not recognized")
        || lower.contains("no such file or directory")
    {
        return DeployError::BootstrapRequired(
            "target-side joons-deploy or joons-release binary missing".into(),
        );
    }
    if lower.contains("access is denied") || lower.contains("permission denied") {
        return DeployError::PrivilegeError("insufficient permissions on target".into());
    }
    if lower.contains("connection timed out")
        || lower.contains("connection refused")
        || lower.contains("no route to host")
        || lower.contains("network is unreachable")
        || lower.contains("could not resolve hostname")
    {
        if post_switch_possible {
            return DeployError::DisconnectAfterSwitch(
                "connection lost during target activation".into(),
            );
        }
        return DeployError::PendingUnreachable("target unreachable before changes".into());
    }
    if post_switch_possible {
        return DeployError::DisconnectAfterSwitch("SSH transport failed during activation".into());
    }
    DeployError::ExternalTool("SSH command failed".into())
}

#[cfg(test)]
mod prerequisite_probe_tests {
    use super::*;

    #[test]
    fn probe_distinguishes_exit_zero_nonzero_and_missing_binary() {
        #[cfg(windows)]
        let (ok_bin, ok_args, fail_bin, fail_args): (&str, &[&str], &str, &[&str]) =
            ("cmd", &["/C", "exit", "0"], "cmd", &["/C", "exit", "1"]);
        #[cfg(not(windows))]
        let (ok_bin, ok_args, fail_bin, fail_args): (&str, &[&str], &str, &[&str]) =
            ("sh", &["-c", "exit 0"], "sh", &["-c", "exit 1"]);

        assert_eq!(
            probe_command_status(ok_bin, ok_args, None),
            CommandProbeStatus::Verified
        );
        assert_eq!(
            probe_command_status(fail_bin, fail_args, None),
            CommandProbeStatus::StartedUnverified
        );
        assert_eq!(
            probe_command_status(
                "definitely-not-a-real-joons-binary-99999",
                &["--version"],
                None
            ),
            CommandProbeStatus::NotInstalled
        );
    }
}
