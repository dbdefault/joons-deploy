use std::path::PathBuf;
use std::sync::Arc;

use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ErrorData, Implementation,
    ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
    ToolAnnotations,
};
use rmcp::service::{RequestContext, RoleServer};
use rmcp::{ServerHandler, ServiceExt, transport::stdio};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::config::{ConsumerKind, load_config, load_pins};
use crate::engine::query_target_version;
use crate::transport::{Prerequisites, check_prerequisites};
use crate::{BUILD_COMMIT, MODULE, PRODUCT, REVISION, SCHEMA_VERSION};

const PLAN_INPUT_SCHEMA: &str = include_str!("../schema/plan-input.schema.json");
const PLAN_OUTPUT_SCHEMA: &str = include_str!("../schema/plan-output.schema.json");
const VERSIONS_INPUT_SCHEMA: &str = include_str!("../schema/versions-input.schema.json");
const VERSIONS_OUTPUT_SCHEMA: &str = include_str!("../schema/versions-output.schema.json");

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanInput {
    module: Option<String>,
    tag: Option<String>,
    group: Option<String>,
    host: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct VersionsInput {
    group: Option<String>,
    host: Option<String>,
    module: Option<String>,
}

#[derive(Debug, Serialize)]
struct PlanTargetPreview {
    alias: String,
    platform: String,
    groups: Vec<String>,
    consumer: ConsumerKind,
    pinned: bool,
    eligible: bool,
    reason: Option<String>,
}

#[derive(Debug, Serialize)]
struct PlanOutput {
    schema_version: u32,
    product: &'static str,
    module: &'static str,
    revision: &'static str,
    build_commit: &'static str,
    configured: bool,
    status: &'static str,
    action: &'static str,
    requested_module: Option<String>,
    requested_tag: Option<String>,
    targets: Vec<PlanTargetPreview>,
    prerequisites: Prerequisites,
    warnings: Vec<String>,
}

#[derive(Debug, Serialize)]
struct VersionTargetSummary {
    alias: String,
    platform: String,
    groups: Vec<String>,
    consumer: ConsumerKind,
    active_receipt: Option<String>,
    active_commit: Option<String>,
    state: String,
}

#[derive(Debug, Serialize)]
struct VersionsCounts {
    total: usize,
    installed: usize,
    uninstalled: usize,
    unknown: usize,
}

#[derive(Debug, Serialize)]
struct VersionsOutput {
    schema_version: u32,
    product: &'static str,
    module: &'static str,
    revision: &'static str,
    build_commit: &'static str,
    configured: bool,
    status: &'static str,
    targets: Vec<VersionTargetSummary>,
    summary: VersionsCounts,
    warnings: Vec<String>,
}

fn parse_schema_object(raw: &str) -> Arc<Map<String, Value>> {
    let value: Value = serde_json::from_str(raw).expect("embedded schema must be valid JSON");
    let map = value
        .as_object()
        .expect("embedded schema must be a JSON object")
        .clone();
    Arc::new(map)
}

fn read_only_annotations() -> ToolAnnotations {
    ToolAnnotations::new()
        .read_only(true)
        .destructive(false)
        .idempotent(true)
        .open_world(false)
}

/// A config file with no [[targets]] is not a configured deployment:
/// reporting it as configured with an empty target list reads exactly
/// like "0 targets exist". Only a config that names at least one
/// target counts as configured.
fn config_status(cfg: &Option<crate::config::DeployConfig>) -> (bool, &'static str) {
    match cfg {
        Some(cfg) if !cfg.targets.is_empty() => (true, "configured"),
        _ => (false, "not_configured"),
    }
}

fn not_configured_warning(cfg: &Option<crate::config::DeployConfig>) -> Option<String> {
    match cfg {
        None => Some(
            "No local joons-deploy.toml configured; no deployment targets are configured. This empty list does not mean 0 targets exist."
                .into(),
        ),
        Some(cfg) if cfg.targets.is_empty() => Some(
            "joons-deploy.toml is present but contains no [[targets]]; no deployment targets are configured. This empty list does not mean 0 targets exist."
                .into(),
        ),
        _ => None,
    }
}

#[derive(Clone)]
pub struct DeployServer {
    config_path: Option<PathBuf>,
    pins_path: Option<PathBuf>,
}

impl DeployServer {
    pub fn new(config_path: Option<PathBuf>, pins_path: Option<PathBuf>) -> Self {
        Self {
            config_path,
            pins_path,
        }
    }

    fn tools(&self) -> Vec<Tool> {
        let mut plan_tool = Tool::new(
            "deploy.plan",
            "Read a sanitized deployment plan preview without contacting remote hosts or modifying state. When no deployment targets are configured, returns configured=false and status=not_configured with an empty target list.",
            parse_schema_object(PLAN_INPUT_SCHEMA),
        );
        plan_tool.output_schema = Some(parse_schema_object(PLAN_OUTPUT_SCHEMA));
        plan_tool.annotations = Some(read_only_annotations());

        let mut versions_tool = Tool::new(
            "deploy.versions",
            "Read configured deployment targets and local installed version summaries without modifying state. When no deployment targets are configured, returns configured=false and status=not_configured with an empty target list.",
            parse_schema_object(VERSIONS_INPUT_SCHEMA),
        );
        versions_tool.output_schema = Some(parse_schema_object(VERSIONS_OUTPUT_SCHEMA));
        versions_tool.annotations = Some(read_only_annotations());

        vec![plan_tool, versions_tool]
    }
}

impl ServerHandler for DeployServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("joons-deploy", REVISION).with_title(MODULE))
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult::with_all_items(self.tools()))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let args_value = Value::Object(request.arguments.unwrap_or_default());

        match request.name.as_ref() {
            "deploy.plan" => {
                let input: PlanInput = serde_json::from_value(args_value).map_err(|e| {
                    ErrorData::invalid_params(format!("invalid deploy.plan arguments: {e}"), None)
                })?;

                let cfg = load_config(self.config_path.as_deref()).map_err(|_| {
                    ErrorData::internal_error(
                        "Deployment configuration unavailable or invalid",
                        None,
                    )
                })?;
                let pins = load_pins(self.pins_path.as_deref()).ok().flatten();
                let prereqs = check_prerequisites();

                let mut warnings = Vec::new();
                let mut targets = Vec::new();
                let (configured, status) = config_status(&cfg);
                if let Some(w) = not_configured_warning(&cfg) {
                    warnings.push(w);
                }

                if let Some(cfg) = cfg {
                    let selected = cfg
                        .select_targets(input.host.as_deref(), input.group.as_deref(), false)
                        .map_err(|e| ErrorData::invalid_params(e.to_string(), None))?;

                    let release_pin = match (&pins, &input.module, &input.tag) {
                        (Some(p), Some(m), Some(t)) => p.find_release(m, t).ok(),
                        _ => None,
                    };

                    if input.module.is_some() && input.tag.is_some() && release_pin.is_none() {
                        warnings.push("Requested module/tag is not present in the independent trusted pins catalog".into());
                    }

                    for t in selected {
                        let module_approved = input
                            .module
                            .as_deref()
                            .is_none_or(|m| t.approved_modules.iter().any(|x| x == m));
                        let pinned =
                            release_pin.is_some_and(|r| r.platforms.contains_key(&t.platform));
                        let consumer_ok =
                            !(t.consumer == ConsumerKind::WebBridge && t.consumer_hook.is_none());

                        let (eligible, reason) = if !module_approved {
                            (false, Some("module not approved for target".into()))
                        } else if t.direct_sha256.is_some() {
                            (false, Some("direct installation is inventory-only".into()))
                        } else if !consumer_ok {
                            (false, Some("web_bridge target lacks consumer_hook".into()))
                        } else if input.module.is_some() && input.tag.is_some() && !pinned {
                            (false, Some("no trusted pin for target platform".into()))
                        } else {
                            (true, None)
                        };

                        targets.push(PlanTargetPreview {
                            alias: t.alias.clone(),
                            platform: t.platform.clone(),
                            groups: t.groups.clone(),
                            consumer: t.consumer,
                            pinned,
                            eligible,
                            reason,
                        });
                    }
                }

                let output = PlanOutput {
                    schema_version: SCHEMA_VERSION,
                    product: PRODUCT,
                    module: MODULE,
                    revision: REVISION,
                    build_commit: BUILD_COMMIT,
                    configured,
                    status,
                    action: "preview",
                    requested_module: input.module,
                    requested_tag: input.tag,
                    targets,
                    prerequisites: prereqs,
                    warnings,
                };
                let value = serde_json::to_value(output)
                    .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
                Ok(CallToolResult::structured(value).into())
            }
            "deploy.versions" => {
                let input: VersionsInput = serde_json::from_value(args_value).map_err(|e| {
                    ErrorData::invalid_params(
                        format!("invalid deploy.versions arguments: {e}"),
                        None,
                    )
                })?;

                let cfg = load_config(self.config_path.as_deref()).map_err(|_| {
                    ErrorData::internal_error(
                        "Deployment configuration unavailable or invalid",
                        None,
                    )
                })?;

                let mut targets = Vec::new();
                let mut installed = 0usize;
                let mut uninstalled = 0usize;
                let mut unknown = 0usize;
                let (configured, status) = config_status(&cfg);
                let mut warnings: Vec<String> = not_configured_warning(&cfg).into_iter().collect();

                if let Some(cfg) = cfg {
                    let selected = cfg
                        .select_targets(input.host.as_deref(), input.group.as_deref(), false)
                        .map_err(|e| ErrorData::invalid_params(e.to_string(), None))?;

                    let mut direct = false;
                    let mut remote_unprobed = false;
                    for t in selected {
                        if let Some(m) = input.module.as_deref()
                            && !t.approved_modules.iter().any(|x| x == m)
                        {
                            continue;
                        }
                        let (active_receipt, active_commit, state) =
                            query_target_version(&cfg, t, false).await;
                        direct |= t.direct_sha256.is_some();
                        match state.as_str() {
                            "installed" | "direct_match" => installed += 1,
                            "uninstalled" => uninstalled += 1,
                            "remote_unprobed" => {
                                remote_unprobed = true;
                                unknown += 1;
                            }
                            _ => unknown += 1,
                        }
                        targets.push(VersionTargetSummary {
                            alias: t.alias.clone(),
                            platform: t.platform.clone(),
                            groups: t.groups.clone(),
                            consumer: t.consumer,
                            active_receipt,
                            active_commit,
                            state,
                        });
                    }
                    if remote_unprobed {
                        warnings.push("Remote SSH targets show remote_unprobed in read-only MCP queries; run 'joons-deploy versions --probe-remote' or 'joons-deploy plan --probe-remote' over CLI to inspect live remote state.".into());
                    }
                    if direct {
                        warnings.push("Direct installations are inventory-only. direct_match compares the executable with the configured SHA-256, not a release receipt. direct_mismatch counts as unknown.".into());
                    }
                }

                let output = VersionsOutput {
                    schema_version: SCHEMA_VERSION,
                    product: PRODUCT,
                    module: MODULE,
                    revision: REVISION,
                    build_commit: BUILD_COMMIT,
                    configured,
                    status,
                    warnings,
                    summary: VersionsCounts {
                        total: targets.len(),
                        installed,
                        uninstalled,
                        unknown,
                    },
                    targets,
                };
                let value = serde_json::to_value(output)
                    .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
                Ok(CallToolResult::structured(value).into())
            }
            other => Err(ErrorData::invalid_params(
                format!("unknown tool '{other}'"),
                None,
            )),
        }
    }
}

pub async fn serve_stdio(
    config_path: Option<PathBuf>,
    pins_path: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    let server = DeployServer::new(config_path, pins_path);
    server.serve(stdio()).await?.waiting().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DeployConfig;

    #[test]
    fn empty_targets_is_not_configured() {
        assert_eq!(config_status(&None), (false, "not_configured"));
        assert!(not_configured_warning(&None).is_some());

        let empty = Some(DeployConfig::default());
        assert_eq!(config_status(&empty), (false, "not_configured"));
        assert!(
            not_configured_warning(&empty)
                .unwrap()
                .contains("no [[targets]]")
        );
    }
}
