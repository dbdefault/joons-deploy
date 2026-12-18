use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use rmcp::ServiceExt;
use rmcp::model::{CallToolRequestParams, Tool};
use rmcp::transport::TokioChildProcess;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tokio::process::Command;
use tokio::time::timeout;

use crate::archive::sha256_file;
use crate::error::{DeployError, DeployResult};
use crate::manifest::{ManifestTool, ModuleManifest, ToolAccess};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeResult {
    pub ok: bool,
    pub tools_seen: Vec<String>,
    #[serde(default)]
    pub probed_tools: Vec<String>,
    pub observed_commit: Option<String>,
    pub executable_sha256: Option<String>,
    pub detail: String,
}

pub async fn probe_launcher(
    launcher: &Path,
    install_root: &Path,
    manifest: &ModuleManifest,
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

    let fut = run_mcp_probe(
        launcher,
        install_root,
        manifest,
        expected_commit,
        exec_sha,
        false,
    );
    timeout(Duration::from_secs(timeout_secs), fut)
        .await
        .map_err(|_| DeployError::ProbeFailed("MCP probe timed out".into()))?
}

/// Directly probes a stdio MCP binary (`<bin> serve`) against a verified manifest.
/// Used for isolated contract testing without a Release launcher wrapper.
pub async fn probe_stdio_binary(
    binary: &Path,
    manifest: &ModuleManifest,
    expected_commit: Option<&str>,
    timeout_secs: u64,
) -> DeployResult<ProbeResult> {
    if !binary.is_file() {
        return Err(DeployError::ProbeFailed("target binary missing".into()));
    }
    let exec_sha = Some(sha256_file(binary)?);
    let fut = run_mcp_probe(binary, binary, manifest, expected_commit, exec_sha, true);
    timeout(Duration::from_secs(timeout_secs), fut)
        .await
        .map_err(|_| DeployError::ProbeFailed("MCP probe timed out".into()))?
}

async fn run_mcp_probe(
    program: &Path,
    install_root: &Path,
    manifest: &ModuleManifest,
    expected_commit: Option<&str>,
    executable_sha256: Option<String>,
    direct_serve: bool,
) -> DeployResult<ProbeResult> {
    let mut cmd = Command::new(program);
    if direct_serve {
        for arg in &manifest.args {
            cmd.arg(arg);
        }
    } else {
        cmd.arg("start").arg(install_root);
    }
    cmd.env_clear()
        .env("JOONS_CONTRACT_PROBE", "1")
        .stderr(Stdio::null())
        .kill_on_drop(true);

    #[cfg(windows)]
    if let Some(root) = std::env::var_os("SystemRoot") {
        cmd.env("SystemRoot", root)
            .env("TEMP", std::env::temp_dir())
            .env("TMP", std::env::temp_dir());
    }

    let io = TokioChildProcess::builder(cmd)
        .stderr(Stdio::null())
        .process_tree_cleanup(true)
        .spawn()
        .map_err(|e| DeployError::ProbeFailed(format!("failed to spawn server: {e}")))?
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

        let (tools_seen, probe_list) = validate_catalog_against_manifest(&tools, manifest)?;

        let mut probed_tools = Vec::new();
        let mut responses: BTreeMap<String, Value> = BTreeMap::new();

        for mt in probe_list {
            // Double defense-in-depth: never invoke a change tool or non-probe tool.
            if mt.access != ToolAccess::Read || !mt.probe {
                return Err(DeployError::ProbeFailed(format!(
                    "refusing to invoke non-probe or change tool '{}'",
                    mt.id
                )));
            }
            let val = call_tool_ok(&client, &mt.id, Map::new()).await?;
            probed_tools.push(mt.id.clone());
            responses.insert(mt.id.clone(), val);
        }

        if probed_tools.is_empty() {
            return Err(DeployError::ProbeFailed(
                "manifest contains no eligible read-only probe tools".into(),
            ));
        }

        let observed_commit = extract_and_verify_probe_responses(&manifest.executable, &responses)?;

        if let (Some(exp), Some(obs)) = (expected_commit, observed_commit.as_deref())
            && exp != "0000000000000000000000000000000000000000"
            && obs != exp
        {
            return Err(DeployError::ProbeFailed(format!(
                "observed build commit '{obs}' does not match expected '{exp}'"
            )));
        }

        // For joons-check, joons-release, and joons-gateway, live commit MUST be observable.
        if matches!(
            manifest.executable.as_str(),
            "joons-check" | "joons-release" | "joons-gateway"
        ) && observed_commit.is_none()
        {
            return Err(DeployError::ProbeFailed(format!(
                "module '{}' did not report an observable build commit",
                manifest.executable
            )));
        }

        Ok(ProbeResult {
            ok: true,
            tools_seen,
            probed_tools,
            observed_commit,
            executable_sha256,
            detail: "MCP catalog and manifest-approved read-only probes verified".into(),
        })
    }
    .await;

    let _ = client.cancel().await;
    probe_res
}

pub fn validate_catalog_against_manifest<'a>(
    live_tools: &[Tool],
    manifest: &'a ModuleManifest,
) -> DeployResult<(Vec<String>, Vec<&'a ManifestTool>)> {
    let mut declared: HashMap<&str, &'a ManifestTool> = HashMap::new();
    for mt in &manifest.tools {
        if mt.access == ToolAccess::Change && mt.probe {
            return Err(DeployError::ProbeFailed(format!(
                "change tool '{}' cannot be marked probe=true",
                mt.id
            )));
        }
        if declared.insert(mt.id.as_str(), mt).is_some() {
            return Err(DeployError::ProbeFailed(format!(
                "duplicate tool '{}' in manifest",
                mt.id
            )));
        }
    }

    let mut live_map: HashMap<&str, &Tool> = HashMap::new();
    let mut tools_seen = Vec::with_capacity(live_tools.len());
    for t in live_tools {
        let name = t.name.as_ref();
        if !declared.contains_key(name) {
            return Err(DeployError::ProbeFailed(format!(
                "unexpected undeclared tool '{name}' in isolated catalog"
            )));
        }
        if live_map.insert(name, t).is_some() {
            return Err(DeployError::ProbeFailed(format!(
                "duplicate tool '{name}' reported by live server"
            )));
        }
        tools_seen.push(name.to_owned());
    }
    tools_seen.sort();

    let mut probe_list = Vec::new();
    for mt in &manifest.tools {
        let live = live_map.get(mt.id.as_str()).ok_or_else(|| {
            DeployError::ProbeFailed(format!("expected tool '{}' missing from catalog", mt.id))
        })?;
        let ro_hint = live.annotations.as_ref().and_then(|a| a.read_only_hint);
        let destructive_hint = live.annotations.as_ref().and_then(|a| a.destructive_hint);

        match mt.access {
            ToolAccess::Read => {
                if ro_hint != Some(true) {
                    return Err(DeployError::ProbeFailed(format!(
                        "read tool '{}' missing readOnlyHint=true",
                        mt.id
                    )));
                }
                if mt.probe {
                    if destructive_hint == Some(true) {
                        return Err(DeployError::ProbeFailed(format!(
                            "probe tool '{}' must not set destructiveHint=true",
                            mt.id
                        )));
                    }
                    probe_list.push(mt);
                }
            }
            ToolAccess::Change => {
                if manifest.schema_version == 1
                    && (destructive_hint != Some(true)
                        || mt.input_schema.as_ref()
                            != Some(&Value::Object(live.input_schema.as_ref().clone())))
                {
                    return Err(DeployError::ProbeFailed(format!(
                        "mutation contract mismatch for {}",
                        mt.id
                    )));
                }
                if ro_hint != Some(false) {
                    return Err(DeployError::ProbeFailed(format!(
                        "change tool '{}' must declare readOnlyHint=false",
                        mt.id
                    )));
                }
            }
        }
    }

    if probe_list.is_empty() {
        return Err(DeployError::ProbeFailed(
            "manifest declares no approved read-only probe tools".into(),
        ));
    }

    Ok((tools_seen, probe_list))
}

fn extract_and_verify_probe_responses(
    module_id: &str,
    responses: &BTreeMap<String, Value>,
) -> DeployResult<Option<String>> {
    match module_id {
        "joons-gateway" => Ok(responses
            .get("gateway.info")
            .and_then(|v| v["commit"].as_str())
            .map(str::to_owned)),
        "joons-check" => {
            let status_val = responses.get("check.status").ok_or_else(|| {
                DeployError::ProbeFailed("check.status probe response missing".into())
            })?;
            Ok(status_val
                .get("results")
                .and_then(|r| r.as_array())
                .and_then(|arr| arr.first())
                .and_then(|first| first.get("build_commit"))
                .and_then(|c| c.as_str())
                .map(str::to_owned))
        }
        "joons-release" => {
            let info_val = responses.get("release.info").ok_or_else(|| {
                DeployError::ProbeFailed("release.info probe response missing".into())
            })?;
            let verify_val = responses.get("release.verify").ok_or_else(|| {
                DeployError::ProbeFailed("release.verify probe response missing".into())
            })?;
            if verify_val.get("ok").and_then(|v| v.as_bool()) != Some(true) {
                return Err(DeployError::ProbeFailed(
                    "release.verify returned ok != true".into(),
                ));
            }
            let info_commit = info_val.get("commit").and_then(|c| c.as_str());
            let verify_commit = verify_val.get("commit").and_then(|c| c.as_str());
            if info_commit.is_some() && info_commit == verify_commit {
                Ok(info_commit.map(str::to_owned))
            } else {
                Ok(None)
            }
        }
        "joons-developer" => {
            let check_val = responses.get("developer.check").ok_or_else(|| {
                DeployError::ProbeFailed("developer.check probe response missing".into())
            })?;
            if check_val.get("ok").and_then(|v| v.as_bool()) != Some(true) {
                return Err(DeployError::ProbeFailed(
                    "developer.check returned ok != true".into(),
                ));
            }
            // Developer does not expose build_commit in tool payload; never assign from plan.
            Ok(None)
        }
        "joons-deploy" => {
            let plan_val = responses.get("deploy.plan").ok_or_else(|| {
                DeployError::ProbeFailed("deploy.plan probe response missing".into())
            })?;
            Ok(plan_val
                .get("build_commit")
                .and_then(|c| c.as_str())
                .map(str::to_owned))
        }
        _ => {
            for val in responses.values() {
                if let Some(c) = val
                    .get("build_commit")
                    .or_else(|| val.get("commit"))
                    .and_then(|c| c.as_str())
                {
                    return Ok(Some(c.to_owned()));
                }
            }
            Ok(None)
        }
    }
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
