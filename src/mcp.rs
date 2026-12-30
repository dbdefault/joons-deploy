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
use crate::engine::query_targets_versions;
use crate::error::DeployError;
use crate::transport::{CommandProbeStatus, Prerequisites, check_prerequisites};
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
struct UnverifiedPrerequisite {
    name: &'static str,
    status: CommandProbeStatus,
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
    prerequisites_ok: bool,
    unverified_prerequisites: Vec<UnverifiedPrerequisite>,
    warning: Option<String>,
    warnings: Vec<String>,
}

fn prerequisite_status_text(status: CommandProbeStatus) -> &'static str {
    match status {
        CommandProbeStatus::Verified => "verified",
        CommandProbeStatus::StartedUnverified => "started_unverified",
        CommandProbeStatus::NotInstalled => "not_installed",
    }
}

fn summarize_prerequisites(
    prerequisites: &Prerequisites,
) -> (bool, Vec<UnverifiedPrerequisite>, Option<String>) {
    let unverified: Vec<UnverifiedPrerequisite> = prerequisites
        .details
        .as_ref()
        .map(|d| {
            [
                ("ssh", d.ssh),
                ("scp", d.scp),
                ("sftp", d.sftp),
                ("gh", d.gh),
                ("minisign", d.minisign),
            ]
            .into_iter()
            .filter(|(_, s)| *s != CommandProbeStatus::Verified)
            .map(|(name, status)| UnverifiedPrerequisite { name, status })
            .collect()
        })
        .unwrap_or_default();
    if unverified.is_empty() {
        (true, unverified, None)
    } else {
        let list = unverified
            .iter()
            .map(|u| format!("{}={}", u.name, prerequisite_status_text(u.status)))
            .collect::<Vec<_>>()
            .join(", ");
        (
            false,
            unverified,
            Some(format!(
                "Some prerequisites are missing or unverified ({list})."
            )),
        )
    }
}

fn plan_output(
    configured: bool,
    status: &'static str,
    requested_module: Option<String>,
    requested_tag: Option<String>,
    targets: Vec<PlanTargetPreview>,
    prerequisites: Prerequisites,
    warnings: Vec<String>,
) -> PlanOutput {
    let (prerequisites_ok, unverified_prerequisites, warning) =
        summarize_prerequisites(&prerequisites);
    PlanOutput {
        schema_version: SCHEMA_VERSION,
        product: PRODUCT,
        module: MODULE,
        revision: REVISION,
        build_commit: BUILD_COMMIT,
        configured,
        status,
        action: "preview",
        requested_module,
        requested_tag,
        targets,
        prerequisites,
        prerequisites_ok,
        unverified_prerequisites,
        warning,
        warnings,
    }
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
    Arc::new(serde_json::from_str(raw).expect("embedded schema must be a JSON object"))
}

fn read_only_annotations() -> ToolAnnotations {
    ToolAnnotations::new()
        .read_only(true)
        .destructive(false)
        .idempotent(true)
        .open_world(false)
}

fn unconfigured_target_error(host: Option<&str>, group: Option<&str>) -> Option<DeployError> {
    if let Some(h) = host.filter(|h| !h.is_empty()) {
        return Some(DeployError::Input(format!(
            "unknown target alias '{h}' (deploy not configured on this host)"
        )));
    }
    if let Some(g) = group.filter(|g| !g.is_empty()) {
        return Some(DeployError::Input(format!(
            "no targets match group '{g}' (deploy not configured on this host)"
        )));
    }
    None
}

fn select_mcp_targets<'a>(
    cfg: Option<&'a crate::config::DeployConfig>,
    host: Option<&str>,
    group: Option<&str>,
) -> Result<Vec<&'a crate::config::TargetConfig>, ErrorData> {
    match cfg {
        Some(c) if !c.targets.is_empty() => c
            .select_targets(host, group)
            .map_err(|e| ErrorData::invalid_params(e.to_string(), None)),
        _ => match unconfigured_target_error(host, group) {
            Some(e) => Err(ErrorData::invalid_params(e.to_string(), None)),
            None => Ok(Vec::new()),
        },
    }
}

/// A config file with no [[targets]] is not a configured deployment:
/// reporting it as configured with an empty target list reads exactly
/// like "0 targets exist". Only a config that names at least one
/// target counts as configured.
fn plan_preflight<'a, T>(
    cfg: Option<&'a crate::config::DeployConfig>,
    input: &PlanInput,
    inspect: impl FnOnce() -> T,
) -> Result<(Vec<&'a crate::config::TargetConfig>, T), ErrorData> {
    let selected = select_mcp_targets(cfg, input.host.as_deref(), input.group.as_deref())?;
    Ok((selected, inspect()))
}

fn versions_preflight<'a>(
    cfg: Option<&'a crate::config::DeployConfig>,
    input: &VersionsInput,
) -> Result<Vec<&'a crate::config::TargetConfig>, ErrorData> {
    select_mcp_targets(cfg, input.host.as_deref(), input.group.as_deref())
}

#[test]
fn reject_unknown_plan_targets_before_inspection() {
    let cfg = toml::from_str(include_str!("../fixtures/joons-deploy.toml")).unwrap();
    let calls = std::cell::Cell::new(0);
    let inspect = || calls.set(calls.get() + 1);
    for args in [
        serde_json::json!({"host":"missing"}),
        serde_json::json!({"group":"missing"}),
        serde_json::json!({"host":"lab-linux-a","group":"windows"}),
    ] {
        let input = serde_json::from_value(args).unwrap();
        let err = plan_preflight(Some(&cfg), &input, inspect).unwrap_err();
        assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
    }
    assert_eq!(calls.get(), 0);
    let input = PlanInput {
        host: Some("lab-linux-a".into()),
        ..Default::default()
    };
    assert_eq!(
        plan_preflight(Some(&cfg), &input, inspect).unwrap().0.len(),
        1
    );
    assert_eq!(calls.get(), 1);
    assert!(
        plan_preflight(None, &PlanInput::default(), inspect)
            .unwrap()
            .0
            .is_empty()
    );
    assert_eq!(calls.get(), 2);
    let empty = crate::config::DeployConfig::default();
    for (input, expected) in [
        (
            PlanInput {
                host: Some("seattle-check".into()),
                ..Default::default()
            },
            "input error: unknown target alias 'seattle-check' (deploy not configured on this host)",
        ),
        (
            PlanInput {
                group: Some("bogus-group-xyz".into()),
                ..Default::default()
            },
            "input error: no targets match group 'bogus-group-xyz' (deploy not configured on this host)",
        ),
    ] {
        for cfg in [None, Some(&empty)] {
            let err = plan_preflight(cfg, &input, inspect).unwrap_err();
            assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
            assert_eq!(err.message, expected);
        }
    }
    assert_eq!(calls.get(), 2);
}

#[test]
fn unconfigured_versions_keep_unfiltered_status_and_reject_filters() {
    let empty = crate::config::DeployConfig::default();
    for cfg in [None, Some(&empty)] {
        assert!(
            versions_preflight(cfg, &VersionsInput::default())
                .unwrap()
                .is_empty()
        );
        for (input, expected) in [
            (
                VersionsInput {
                    host: Some("seattle-check".into()),
                    ..Default::default()
                },
                "input error: unknown target alias 'seattle-check' (deploy not configured on this host)",
            ),
            (
                VersionsInput {
                    group: Some("bogus-group-xyz".into()),
                    ..Default::default()
                },
                "input error: no targets match group 'bogus-group-xyz' (deploy not configured on this host)",
            ),
        ] {
            let err = versions_preflight(cfg, &input).unwrap_err();
            assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
            assert_eq!(err.message, expected);
        }
    }
}

fn config_status(cfg: &Option<crate::config::DeployConfig>) -> (bool, &'static str) {
    match cfg {
        Some(cfg) if !cfg.targets.is_empty() => (true, "configured"),
        _ => (false, "not_configured"),
    }
}

fn remote_unprobed_warning(count: usize) -> Option<String> {
    (count > 0).then(|| {
        format!(
            "{count} SSH target(s) are not queried by this read-only MCP tool and report state=remote_unprobed, not a verified remote install state. Run 'joons-deploy versions --probe-remote' or 'joons-deploy plan --probe-remote' over the CLI to query live remote state."
        )
    })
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

#[test]
fn plan_explains_the_limits_of_local_prerequisites() {
    let tools = DeployServer::new(None, None).tools();
    let plan = tools.iter().find(|t| t.name == "deploy.plan").unwrap();
    let desc = plan.description.as_deref().unwrap();
    for scope in [
        "prerequisites",
        "local version or help",
        "SSH",
        "GitHub",
        "signatures",
        "approval",
    ] {
        assert!(desc.contains(scope), "{scope}");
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
            "Read a sanitized deployment plan preview without contacting remote hosts or modifying state. Supply module and tag together for a specific release. Check eligible, pinned and warnings separately. A target can be eligible without a verified pin when tag is omitted. A verified entry in prerequisites means a local version or help command succeeded. It does not establish SSH connectivity, GitHub login, valid signatures or approval. This preview cannot deploy. When no deployment targets are configured, returns configured=false and status=not_configured with an empty target list.",
            parse_schema_object(PLAN_INPUT_SCHEMA),
        );
        plan_tool.output_schema = Some(parse_schema_object(PLAN_OUTPUT_SCHEMA));
        plan_tool.annotations = Some(read_only_annotations());

        let mut versions_tool = Tool::new(
            "deploy.versions",
            "Read deployment targets and local version summaries without modifying state or querying remote hosts. SSH targets therefore report state=remote_unprobed, which is not a verified remote version; use the CLI versions --probe-remote to query live remote state. The module filter selects targets whose approved_modules includes the module. This does not establish deployment eligibility. Verify the installed module name separately against the active receipt. When no deployment targets are configured, returns configured=false and status=not_configured with an empty target list.",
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
                let (selected, (pins_res, prereqs)) = plan_preflight(cfg.as_ref(), &input, || {
                    (load_pins(self.pins_path.as_deref()), check_prerequisites())
                })?;
                let pins_failed = pins_res.is_err();
                let pins = pins_res.ok().flatten();

                let mut warnings = Vec::new();
                let mut targets = Vec::new();
                let (configured, status) = config_status(&cfg);
                if let Some(w) = not_configured_warning(&cfg) {
                    warnings.push(w);
                }

                if configured {
                    let release_pin = match (&pins, &input.module, &input.tag) {
                        (Some(p), Some(m), Some(t)) => p.find_release(m, t).ok(),
                        _ => None,
                    };

                    if input.tag.is_some() && input.module.is_none() {
                        warnings.push(
                            "Requested tag cannot be verified in the independent trusted pins catalog without specifying module"
                                .into(),
                        );
                    } else if input.module.is_some() && input.tag.is_some() && release_pin.is_none()
                    {
                        if pins_failed {
                            warnings.push(
                                "Independent trusted pins catalog could not be read or parsed"
                                    .into(),
                            );
                        } else if pins.is_none() {
                            warnings
                                .push("Independent trusted pins catalog is not configured".into());
                        } else {
                            warnings.push("Requested module/tag is not present in the independent trusted pins catalog".into());
                        }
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
                        } else if input.tag.is_some() && input.module.is_none() {
                            (false, Some("tag verification requires module".into()))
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

                let output = plan_output(
                    configured,
                    status,
                    input.module,
                    input.tag,
                    targets,
                    prereqs,
                    warnings,
                );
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
                let selected = versions_preflight(cfg.as_ref(), &input)?;
                let mut warnings: Vec<String> = not_configured_warning(&cfg).into_iter().collect();

                if let Some(cfg) = cfg.as_ref().filter(|_| configured) {
                    let mut direct = false;
                    let mut remote_unprobed = 0usize;
                    if input.module.is_some() {
                        warnings.push("Module filter matches target approved_modules; active_receipt reflects target-level install state, not necessarily the requested module".into());
                    }
                    let filtered: Vec<_> = selected
                        .into_iter()
                        .filter(|t| match input.module.as_deref() {
                            Some(m) => t.approved_modules.iter().any(|x| x == m),
                            None => true,
                        })
                        .collect();
                    if let Some(m) = input.module.as_deref()
                        && filtered.is_empty()
                    {
                        warnings.push(format!(
                            "No matched target approves module '{m}'; verify host/group/module combination or use deploy.plan for per-target eligibility reasons"
                        ));
                    }
                    let probed = query_targets_versions(cfg, &filtered, false).await;
                    for (t, (active_receipt, active_commit, state)) in
                        filtered.into_iter().zip(probed)
                    {
                        direct |= t.direct_sha256.is_some();
                        match state.as_str() {
                            "installed" | "direct_match" => installed += 1,
                            "uninstalled" => uninstalled += 1,
                            "remote_unprobed" => {
                                remote_unprobed += 1;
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
                    if let Some(warning) = remote_unprobed_warning(remote_unprobed) {
                        warnings.push(warning);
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
    use crate::transport::PrerequisiteDetails;
    fn validated_plan_value(output: PlanOutput) -> Value {
        let schema: Value = serde_json::from_str(PLAN_OUTPUT_SCHEMA).unwrap();
        let validator = jsonschema::validator_for(&schema).unwrap();
        let value = serde_json::to_value(output).unwrap();
        let errors: Vec<String> = validator
            .iter_errors(&value)
            .map(|e| e.to_string())
            .collect();
        assert!(
            errors.is_empty(),
            "deploy.plan output violates its declared output schema: {}",
            errors.join("; ")
        );
        value
    }

    #[test]
    fn plan_output_matches_declared_output_schema() {
        let observed = validated_plan_value(plan_output(
            false,
            "not_configured",
            None,
            None,
            Vec::new(),
            check_prerequisites(),
            vec!["no targets configured".into()],
        ));
        assert!(observed["prerequisites_ok"].is_boolean());
        assert!(observed["unverified_prerequisites"].is_array());
        assert!(observed.as_object().unwrap().contains_key("warning"));

        let unverified = validated_plan_value(plan_output(
            true,
            "configured",
            Some("joons-check".into()),
            Some("261218-test".into()),
            vec![PlanTargetPreview {
                alias: "lab".into(),
                platform: "linux-x86_64".into(),
                groups: vec!["lab".into()],
                consumer: ConsumerKind::Stdio,
                pinned: true,
                eligible: false,
                reason: Some("minisign is not verified".into()),
            }],
            Prerequisites {
                ssh: false,
                scp: false,
                sftp: false,
                gh: true,
                minisign: false,
                details: Some(PrerequisiteDetails {
                    ssh: CommandProbeStatus::NotInstalled,
                    scp: CommandProbeStatus::StartedUnverified,
                    sftp: CommandProbeStatus::StartedUnverified,
                    gh: CommandProbeStatus::Verified,
                    minisign: CommandProbeStatus::NotInstalled,
                }),
            },
            Vec::new(),
        ));
        assert_eq!(unverified["prerequisites_ok"], false);
        assert_eq!(
            unverified["unverified_prerequisites"],
            serde_json::json!([
                {"name": "ssh", "status": "not_installed"},
                {"name": "scp", "status": "started_unverified"},
                {"name": "sftp", "status": "started_unverified"},
                {"name": "minisign", "status": "not_installed"}
            ])
        );
        assert_eq!(
            unverified["warning"],
            "Some prerequisites are missing or unverified (ssh=not_installed, scp=started_unverified, sftp=started_unverified, minisign=not_installed)."
        );
    }

    #[test]
    fn versions_explains_remote_targets_are_not_queried() {
        let tools = DeployServer::new(None, None).tools();
        let versions = tools.iter().find(|t| t.name == "deploy.versions").unwrap();
        let desc = versions.description.as_deref().unwrap();
        for scope in [
            "without modifying state or querying remote hosts",
            "remote_unprobed",
            "versions --probe-remote",
        ] {
            assert!(desc.contains(scope), "{scope}");
        }
        assert_eq!(remote_unprobed_warning(0), None);
        let warning = remote_unprobed_warning(27).unwrap();
        assert!(warning.contains("27 SSH target(s)"));
        assert!(warning.contains("not a verified remote install state"));
        assert!(warning.contains("versions --probe-remote"));
    }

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

#[test]
fn advertised_prerequisites_cover_actual_command_probes() {
    let schema: serde_json::Value =
        serde_json::from_str(include_str!("../schema/plan-output.schema.json")).unwrap();
    let pr = &schema["properties"]["prerequisites"];
    let actual = serde_json::to_value(check_prerequisites()).unwrap();
    assert_eq!(pr["additionalProperties"], false);
    for key in actual.as_object().unwrap().keys() {
        assert!(pr["properties"].get(key).is_some());
    }
    let details = &pr["properties"]["details"];
    assert_eq!(details["additionalProperties"], false);
    for (key, status) in actual["details"].as_object().unwrap() {
        assert!(
            details["properties"][key]["enum"]
                .as_array()
                .unwrap()
                .contains(status)
        );
    }
}

#[test]
fn embedded_schema_maps_match_the_original_documents() {
    for raw in [
        PLAN_INPUT_SCHEMA,
        PLAN_OUTPUT_SCHEMA,
        VERSIONS_INPUT_SCHEMA,
        VERSIONS_OUTPUT_SCHEMA,
    ] {
        assert_eq!(
            serde_json::to_value(parse_schema_object(raw).as_ref()).unwrap(),
            serde_json::from_str::<Value>(raw).unwrap()
        );
    }
    for raw in ["null", "[]", "{"] {
        assert!(std::panic::catch_unwind(|| parse_schema_object(raw)).is_err());
    }
}
