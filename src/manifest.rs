use std::collections::HashSet;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::archive::sha256_file;
use crate::error::{DeployError, DeployResult};

const MODULE_V2_SCHEMA: &str = include_str!("../schema/module-v2.schema.json");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ToolAccess {
    Read,
    Change,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestTool {
    pub id: String,
    pub category: String,
    pub description: String,
    pub access: ToolAccess,
    pub probe: bool,
    pub input_schema: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleManifest {
    pub schema_version: u32,
    pub product: String,
    pub module: String,
    pub revision: String,
    pub repository: String,
    pub transport: String,
    pub executable: String,
    pub args: Vec<String>,
    pub targets: Vec<String>,
    pub tools: Vec<ManifestTool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawToolV1 {
    #[serde(default)]
    metadata_only: bool,
    input_schema: Option<Value>,
    id: String,
    category: String,
    description: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawManifestV1 {
    schema_version: u32,
    product: String,
    module: String,
    revision: String,
    repository: String,
    transport: String,
    executable: String,
    args: Vec<String>,
    targets: Vec<String>,
    tools: Vec<RawToolV1>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawToolV2 {
    id: String,
    category: String,
    description: String,
    access: ToolAccess,
    probe: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawManifestV2 {
    schema_version: u32,
    product: String,
    module: String,
    revision: String,
    repository: String,
    transport: String,
    executable: String,
    args: Vec<String>,
    targets: Vec<String>,
    tools: Vec<RawToolV2>,
}

/// Known verified read-only v1 modules and their explicit safe probes.
/// Unknown v1 modules are rejected for automatic deployment.
pub fn known_v1_probes(executable: &str) -> Option<&'static [&'static str]> {
    match executable {
        "joons-gateway" => Some(&[
            "gateway.info",
            "gateway.clients",
            "gateway.modules",
            "gateway.audit",
        ]),
        "joons-check" => Some(&["check.list", "check.status"]),
        "joons-release" => Some(&["release.info", "release.verify"]),
        "joons-developer" => Some(&["developer.info", "developer.check"]),
        "joons-deploy" => Some(&["deploy.plan", "deploy.versions"]),
        "joons-vpn" => Some(&["vpn.status", "vpn.exit"]),
        "joons-files" => Some(&["files.programs"]),
        "joons-exec" => Some(&["exec.which"]),
        "joons-link" => Some(&["link.devices"]),
        "joons-search" => Some(&["search.guide"]),
        "joons-obsidian" => Some(&["notes.guide"]),
        "joons-phone" => Some(&["phone.list"]),
        "joons-hands" => Some(&["screen.xcap"]),
        _ => None,
    }
}

pub fn parse_and_validate_manifest_bytes(bytes: &[u8]) -> DeployResult<ModuleManifest> {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(DeployError::ArchiveInvalid(
            "module.json must be UTF-8 without BOM".into(),
        ));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| DeployError::ArchiveInvalid("module.json is not valid UTF-8".into()))?;
    let val: Value = serde_json::from_str(text)
        .map_err(|_| DeployError::ArchiveInvalid("module.json is not valid JSON".into()))?;

    let version = val
        .get("schema_version")
        .and_then(Value::as_u64)
        .ok_or_else(|| DeployError::ArchiveInvalid("module.json missing schema_version".into()))?;

    match version {
        1 => parse_v1(val),
        2 => parse_v2(val),
        other => Err(DeployError::ArchiveInvalid(format!(
            "unsupported module.json schema_version {other}"
        ))),
    }
}

fn parse_v1(val: Value) -> DeployResult<ModuleManifest> {
    let schema: Value = serde_json::from_str(include_str!("../schema/module.schema.json"))
        .expect("embedded manifest schema");
    if !jsonschema::validator_for(&schema)
        .expect("valid embedded schema")
        .is_valid(&val)
    {
        return Err(DeployError::ArchiveInvalid(
            "invalid shared v1 manifest".into(),
        ));
    }
    let raw: RawManifestV1 = serde_json::from_value(val).map_err(|e| {
        DeployError::ArchiveInvalid(format!("invalid v1 module.json structure: {e}"))
    })?;
    if raw.product != crate::PRODUCT {
        return Err(DeployError::ArchiveInvalid(format!(
            "unsupported product '{}' in v1 module.json",
            raw.product
        )));
    }
    if raw.transport != "stdio" || raw.args != vec!["serve".to_owned()] {
        return Err(DeployError::ArchiveInvalid(
            "v1 module.json must declare stdio transport with args=[\"serve\"]".into(),
        ));
    }
    let trusted_probes = known_v1_probes(&raw.executable).ok_or_else(|| {
        DeployError::ArchiveInvalid(format!(
            "unknown v1 module '{}' has no trusted probe definition; upgrade to module.json schema_version 2",
            raw.executable
        ))
    })?;

    if raw.repository.split_once('/').map(|(_, name)| name) != Some(raw.executable.as_str()) {
        return Err(DeployError::ArchiveInvalid("repository mismatch".into()));
    }
    let mut seen_ids = HashSet::new();
    let mut tools = Vec::with_capacity(raw.tools.len());
    for t in raw.tools {
        if !seen_ids.insert(t.id.clone()) {
            return Err(DeployError::ArchiveInvalid(format!(
                "duplicate tool id '{}' in v1 module.json",
                t.id
            )));
        }
        let is_probe = trusted_probes.contains(&t.id.as_str());
        if t.metadata_only && is_probe
            || (!t.metadata_only && !is_probe && raw.executable == "joons-gateway")
        {
            return Err(DeployError::ArchiveInvalid(format!(
                "unexpected access for {}",
                t.id
            )));
        }
        if let Some(schema) = &t.input_schema {
            jsonschema::validator_for(schema)
                .map_err(|_| DeployError::ArchiveInvalid("invalid pinned input schema".into()))?;
        }
        tools.push(ManifestTool {
            id: t.id,
            category: t.category,
            description: t.description,
            access: if t.metadata_only {
                ToolAccess::Change
            } else {
                ToolAccess::Read
            },
            input_schema: t.input_schema,
            probe: is_probe,
        });
    }

    for req in trusted_probes {
        if !seen_ids.contains(*req) {
            return Err(DeployError::ArchiveInvalid(format!(
                "v1 module '{}' manifest missing trusted probe tool '{req}'",
                raw.executable
            )));
        }
    }

    Ok(ModuleManifest {
        schema_version: raw.schema_version,
        product: raw.product,
        module: raw.module,
        revision: raw.revision,
        repository: raw.repository,
        transport: raw.transport,
        executable: raw.executable,
        args: raw.args,
        targets: raw.targets,
        tools,
    })
}

fn parse_v2(val: Value) -> DeployResult<ModuleManifest> {
    let schema_val: Value =
        serde_json::from_str(MODULE_V2_SCHEMA).expect("embedded module-v2 schema must be valid");
    let validator = jsonschema::validator_for(&schema_val)
        .map_err(|e| DeployError::ArchiveInvalid(format!("failed to compile v2 schema: {e}")))?;
    if let Err(err) = validator.validate(&val) {
        return Err(DeployError::ArchiveInvalid(format!(
            "v2 module.json schema validation failed: {err}"
        )));
    }

    let raw: RawManifestV2 = serde_json::from_value(val).map_err(|e| {
        DeployError::ArchiveInvalid(format!("invalid v2 module.json structure: {e}"))
    })?;

    let mut seen_ids = HashSet::new();
    let mut has_read_probe = false;
    let mut tools = Vec::with_capacity(raw.tools.len());
    for t in raw.tools {
        if !seen_ids.insert(t.id.clone()) {
            return Err(DeployError::ArchiveInvalid(format!(
                "duplicate tool id '{}' in v2 module.json",
                t.id
            )));
        }
        if t.access == ToolAccess::Change && t.probe {
            return Err(DeployError::ArchiveInvalid(format!(
                "change tool '{}' cannot be marked probe=true",
                t.id
            )));
        }
        if t.access == ToolAccess::Read && t.probe {
            has_read_probe = true;
        }
        tools.push(ManifestTool {
            id: t.id,
            category: t.category,
            description: t.description,
            access: t.access,
            input_schema: None,
            probe: t.probe,
        });
    }

    if !has_read_probe {
        return Err(DeployError::ArchiveInvalid(
            "v2 module.json must declare at least one read tool with probe=true".into(),
        ));
    }

    Ok(ModuleManifest {
        schema_version: raw.schema_version,
        product: raw.product,
        module: raw.module,
        revision: raw.revision,
        repository: raw.repository,
        transport: raw.transport,
        executable: raw.executable,
        args: raw.args,
        targets: raw.targets,
        tools,
    })
}

/// Loads and validates `module.json` from an installed slot after verifying its SHA-256 against `receipt.json`.
pub fn load_verified_slot_manifest(slot_dir: &Path) -> DeployResult<ModuleManifest> {
    let receipt_path = slot_dir.join("receipt.json");
    let module_path = slot_dir.join("module.json");
    if !receipt_path.is_file() || !module_path.is_file() {
        return Err(DeployError::ArchiveInvalid(
            "slot missing receipt.json or module.json".into(),
        ));
    }
    let receipt: Value = serde_json::from_slice(&fs::read(&receipt_path)?)
        .map_err(|_| DeployError::ArchiveInvalid("invalid slot receipt.json".into()))?;
    let expected_mod_sha = receipt
        .get("files")
        .and_then(|f| f.get("module.json"))
        .and_then(Value::as_str)
        .ok_or_else(|| {
            DeployError::ArchiveInvalid("slot receipt.json missing files[\"module.json\"]".into())
        })?;
    let actual_mod_sha = sha256_file(&module_path)?;
    if actual_mod_sha != expected_mod_sha {
        return Err(DeployError::PinMismatch(
            "slot module.json SHA-256 does not match receipt.json".into(),
        ));
    }
    let bytes = fs::read(&module_path)?;
    let manifest = parse_and_validate_manifest_bytes(&bytes)?;
    if let Some(rcpt_exec) = receipt.get("executable").and_then(Value::as_str)
        && manifest.executable != rcpt_exec
    {
        return Err(DeployError::ArchiveInvalid(format!(
            "slot module.json executable '{}' does not match receipt '{}'",
            manifest.executable, rcpt_exec
        )));
    }
    Ok(manifest)
}

#[test]
fn obsidian_probe_is_read_only() {
    assert_eq!(
        known_v1_probes("joons-obsidian"),
        Some(&["notes.guide"][..])
    );
    assert_eq!(known_v1_probes("joons-obsidian-other"), None);
}
