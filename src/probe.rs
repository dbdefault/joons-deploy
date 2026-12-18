use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use rmcp::ServiceExt;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::TokioChildProcess;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tokio::process::Command;
use tokio::time::timeout;

use crate::archive::sha256_file;
use crate::error::{DeployError, DeployResult};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeResult {
    pub ok: bool,
    pub tools_seen: Vec<String>,
    pub observed_commit: Option<String>,
    pub executable_sha256: Option<String>,
    pub detail: String,
}

pub async fn probe_launcher(
    launcher: &Path,
    install_root: &Path,
    module_id: &str,
    expected_commit: Option<&str>,
    expected_executable_path: Option<&Path>,
    timeout_secs: u64,
) -> DeployResult<ProbeResult> {
    if !launcher.is_file() {
        return Err(DeployError::ProbeFailed("launcher binary missing".into()));
    }
    let exec_sha = match expected_executable_path {
        Some(p) if p.is_file() => Some(sha256_file(p)?),
        _ => None,
    };

    let fut = run_mcp_probe(launcher, install_root, module_id, expected_commit, exec_sha);
    timeout(Duration::from_secs(timeout_secs), fut)
        .await
        .map_err(|_| DeployError::ProbeFailed("MCP probe timed out".into()))?
}

async fn run_mcp_probe(
    launcher: &Path,
    install_root: &Path,
    module_id: &str,
    expected_commit: Option<&str>,
    executable_sha256: Option<String>,
) -> DeployResult<ProbeResult> {
    let mut cmd = Command::new(launcher);
    cmd.arg("start")
        .arg(install_root)
        .env_clear()
        .stderr(Stdio::null())
        .kill_on_drop(true);

    #[cfg(windows)]
    if let Some(root) = std::env::var_os("SystemRoot") {
        cmd.env("SystemRoot", root);
    }

    let io = TokioChildProcess::builder(cmd)
        .stderr(Stdio::null())
        .process_tree_cleanup(true)
        .spawn()
        .map_err(|e| DeployError::ProbeFailed(format!("failed to spawn launcher: {e}")))?
        .0;

    let client = ()
        .serve(io)
        .await
        .map_err(|e| DeployError::ProbeFailed(format!("MCP initialize failed: {e}")))?;

    let probe_res = async {
        let tools = client
            .list_all_tools()
            .await
            .map_err(|e| DeployError::ProbeFailed(format!("list_tools failed: {e}")))?;

        let mut tools_seen: Vec<String> = tools.iter().map(|t| t.name.to_string()).collect();
        tools_seen.sort();

        for t in &tools {
            if t.annotations.as_ref().and_then(|a| a.read_only_hint) != Some(true) {
                return Err(DeployError::ProbeFailed(format!(
                    "tool '{}' missing read_only_hint=true",
                    t.name
                )));
            }
        }

        let observed_commit = match module_id {
            "joons-check" => {
                require_tools(&tools_seen, &["check.list", "check.status"])?;
                call_tool_ok(&client, "check.list", Map::new()).await?;
                let status_val = call_tool_ok(&client, "check.status", Map::new()).await?;
                status_val
                    .get("results")
                    .and_then(|r| r.as_array())
                    .and_then(|arr| arr.first())
                    .and_then(|first| first.get("build_commit"))
                    .and_then(|c| c.as_str())
                    .map(str::to_owned)
            }
            "joons-release" => {
                require_tools(&tools_seen, &["release.info", "release.verify"])?;
                let info_val = call_tool_ok(&client, "release.info", Map::new()).await?;
                let verify_val = call_tool_ok(&client, "release.verify", Map::new()).await?;
                if verify_val.get("ok").and_then(|v| v.as_bool()) != Some(true) {
                    return Err(DeployError::ProbeFailed(
                        "release.verify returned ok != true".into(),
                    ));
                }
                let info_commit = info_val.get("commit").and_then(|c| c.as_str());
                let verify_commit = verify_val.get("commit").and_then(|c| c.as_str());
                if info_commit.is_some() && info_commit == verify_commit {
                    info_commit.map(str::to_owned)
                } else {
                    None
                }
            }
            "joons-developer" => {
                require_tools(&tools_seen, &["developer.info", "developer.check"])?;
                let _info_val = call_tool_ok(&client, "developer.info", Map::new()).await?;
                let check_val = call_tool_ok(&client, "developer.check", Map::new()).await?;
                if check_val.get("ok").and_then(|v| v.as_bool()) != Some(true) {
                    return Err(DeployError::ProbeFailed(
                        "developer.check returned ok != true".into(),
                    ));
                }
                // Developer does not expose build_commit in tool payload; never assign from plan.
                None
            }
            "joons-deploy" => {
                require_tools(&tools_seen, &["deploy.plan", "deploy.versions"])?;
                let plan_val = call_tool_ok(&client, "deploy.plan", Map::new()).await?;
                let _ver_val = call_tool_ok(&client, "deploy.versions", Map::new()).await?;
                plan_val
                    .get("build_commit")
                    .and_then(|c| c.as_str())
                    .map(str::to_owned)
            }
            _ => {
                if tools_seen.is_empty() {
                    return Err(DeployError::ProbeFailed("empty tool catalog".into()));
                }
                let first = &tools_seen[0];
                let val = call_tool_ok(&client, first, Map::new()).await?;
                val.get("build_commit")
                    .or_else(|| val.get("commit"))
                    .and_then(|c| c.as_str())
                    .map(str::to_owned)
            }
        };

        if let (Some(exp), Some(obs)) = (expected_commit, observed_commit.as_deref())
            && exp != "0000000000000000000000000000000000000000"
            && obs != exp
        {
            return Err(DeployError::ProbeFailed(format!(
                "observed build commit '{obs}' does not match expected '{exp}'"
            )));
        }

        // For joons-check and joons-release, live commit MUST be observable.
        if matches!(module_id, "joons-check" | "joons-release") && observed_commit.is_none() {
            return Err(DeployError::ProbeFailed(format!(
                "module '{module_id}' did not report an observable build commit"
            )));
        }

        Ok(ProbeResult {
            ok: true,
            tools_seen,
            observed_commit,
            executable_sha256,
            detail: "MCP catalog and read-only probe verified".into(),
        })
    }
    .await;

    let _ = client.cancel().await;
    probe_res
}

fn require_tools(seen: &[String], required: &[&str]) -> DeployResult<()> {
    for req in required {
        if !seen.iter().any(|t| t == req) {
            return Err(DeployError::ProbeFailed(format!(
                "expected tool '{req}' missing from catalog"
            )));
        }
    }
    Ok(())
}

async fn call_tool_ok(
    client: &rmcp::service::RunningService<rmcp::RoleClient, ()>,
    name: &str,
    args: Map<String, Value>,
) -> DeployResult<Value> {
    let resp = client
        .call_tool(CallToolRequestParams::new(name.to_owned()).with_arguments(args))
        .await
        .map_err(|e| DeployError::ProbeFailed(format!("tool '{name}' call failed: {e}")))?;
    if resp.is_error == Some(true) {
        return Err(DeployError::ProbeFailed(format!(
            "tool '{name}' returned error"
        )));
    }
    resp.structured_content
        .ok_or_else(|| DeployError::ProbeFailed(format!("tool '{name}' missing structured output")))
}
