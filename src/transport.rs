use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::process::Command as TokioCommand;
use tokio::time::timeout;

use crate::error::{DeployError, DeployResult};

pub const MAX_REMOTE_OUTPUT_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Prerequisites {
    pub ssh: bool,
    pub scp: bool,
    pub sftp: bool,
    pub gh: bool,
    pub minisign: bool,
}

fn has_command(bin: &str, arg: &str) -> bool {
    Command::new(bin)
        .arg(arg)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
}

pub fn check_prerequisites() -> Prerequisites {
    Prerequisites {
        ssh: has_command("ssh", "-V"),
        scp: has_command("scp", "-V") || has_command("scp", "-h"),
        sftp: has_command("sftp", "-V") || has_command("sftp", "-h"),
        gh: has_command("gh", "--version"),
        minisign: has_command("minisign", "-v"),
    }
}

pub fn acquire_artifact(
    repository: &str,
    tag: &str,
    asset: &str,
    local_override: Option<&Path>,
    download_dir: &Path,
) -> DeployResult<PathBuf> {
    if let Some(local) = local_override {
        if !local.is_file() {
            return Err(DeployError::Input(
                "specified local archive does not exist".into(),
            ));
        }
        return Ok(local.to_path_buf());
    }
    std::fs::create_dir_all(download_dir)?;
    let out = Command::new("gh")
        .args([
            "release",
            "download",
            tag,
            "--repo",
            repository,
            "--pattern",
            asset,
            "--dir",
        ])
        .arg(download_dir)
        .arg("--clobber")
        .output()
        .map_err(|_| DeployError::ExternalTool("gh CLI not available".into()))?;
    if !out.status.success() {
        return Err(DeployError::ExternalTool(format!(
            "gh release download failed for {repository}@{tag} ({asset})"
        )));
    }
    let path = download_dir.join(asset);
    if !path.is_file() {
        return Err(DeployError::ExternalTool(
            "downloaded asset missing after gh release download".into(),
        ));
    }
    Ok(path)
}

pub async fn scp_upload(
    ssh_alias: &str,
    local_file: &Path,
    remote_path: &str,
    connect_timeout_secs: u64,
    command_timeout_secs: u64,
) -> DeployResult<()> {
    let dest = format!("{ssh_alias}:{remote_path}");
    let mut cmd = TokioCommand::new("scp");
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
        "--",
    ])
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
    ssh_alias: &str,
    remote_deploy_bin: &str,
    stdin_payload: &[u8],
    connect_timeout_secs: u64,
    command_timeout_secs: u64,
    post_switch_possible: bool,
) -> DeployResult<Vec<u8>> {
    // Fixed remote command: invokes the pinned target-side deploy binary with target-exec.
    // All structured parameters pass over stdin JSON (zero shell interpolation).
    let mut cmd = TokioCommand::new("ssh");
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
        "--",
        ssh_alias,
        remote_deploy_bin,
        "target-exec",
    ])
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
