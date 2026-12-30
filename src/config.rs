use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::SCHEMA_VERSION;
use crate::error::{DeployError, DeployResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportKind {
    Ssh,
    Local,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsumerKind {
    Stdio,
    WebBridge,
    Service,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefaultsConfig {
    #[serde(default = "default_connect_timeout")]
    pub connect_timeout_secs: u64,
    #[serde(default = "default_command_timeout")]
    pub command_timeout_secs: u64,
    #[serde(default = "default_plan_ttl")]
    pub plan_ttl_secs: u64,
    #[serde(default = "default_retain_slots")]
    pub retain_healthy_slots: usize,
    #[serde(default)]
    pub ledger_path: Option<String>,
}

fn default_connect_timeout() -> u64 {
    10
}
fn default_command_timeout() -> u64 {
    60
}
fn default_plan_ttl() -> u64 {
    900
}
fn default_retain_slots() -> usize {
    2
}

impl Default for DefaultsConfig {
    fn default() -> Self {
        Self {
            connect_timeout_secs: default_connect_timeout(),
            command_timeout_secs: default_command_timeout(),
            plan_ttl_secs: default_plan_ttl(),
            retain_healthy_slots: default_retain_slots(),
            ledger_path: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceRef {
    pub manager: String, // "systemd" or "winsw"
    pub name: String,
    #[serde(default)]
    pub user_unit: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetConfig {
    pub alias: String,
    #[serde(default)]
    pub groups: Vec<String>,
    pub transport: TransportKind,
    #[serde(default)]
    pub ssh_alias: Option<String>,
    #[serde(default)]
    pub ssh_host: Option<String>,
    #[serde(default)]
    pub ssh_user: Option<String>,
    #[serde(default)]
    pub ssh_port: Option<u16>,
    #[serde(default)]
    pub ssh_host_key: Option<String>,
    #[serde(default)]
    pub ssh_known_hosts: Option<String>,
    pub platform: String,
    pub approved_modules: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_sha256: Option<String>,
    pub install_root: String,
    pub staging_root: String,
    pub release_bin: String,
    #[serde(default)]
    pub deploy_bin: Option<String>,
    #[serde(default)]
    pub launcher_dir: Option<String>,
    pub consumer: ConsumerKind,
    #[serde(default)]
    pub service: Option<ServiceRef>,
    #[serde(default)]
    pub consumer_hook: Option<String>,
    #[serde(default)]
    pub lock_dir: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeployConfig {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub defaults: DefaultsConfig,
    #[serde(default)]
    pub targets: Vec<TargetConfig>,
}

fn default_schema_version() -> u32 {
    SCHEMA_VERSION
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformPin {
    pub asset: String,
    pub archive_sha256: String,
    pub receipt_sha256: String,
    #[serde(default)]
    pub signature_asset: Option<String>,
    #[serde(default)]
    pub min_glibc: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleasePin {
    pub module: String,
    pub repository: String,
    pub tag: String,
    pub commit: String,
    #[serde(default)]
    pub signature_required: bool,
    #[serde(default)]
    pub minisign_pubkey: Option<String>,
    pub platforms: BTreeMap<String, PlatformPin>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinsCatalog {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub releases: Vec<ReleasePin>,
}

pub fn is_valid_sha256(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn is_valid_commit(s: &str) -> bool {
    s.len() == 40
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn is_valid_platform(p: &str) -> bool {
    matches!(p, "linux-x86_64" | "windows-x86_64")
}

pub fn is_valid_identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub fn is_valid_module_id(s: &str) -> bool {
    s.starts_with("joons-")
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub fn is_valid_run_id(s: &str) -> bool {
    let Some(suffix) = s.strip_prefix("run-") else {
        return false;
    };
    !suffix.is_empty()
        && suffix.len() <= 32
        && suffix
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn current_platform() -> &'static str {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => "linux-x86_64",
        ("windows", "x86_64") => "windows-x86_64",
        _ => "unsupported",
    }
}

pub fn default_config_path() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("JOONS_DEPLOY_CONFIG")
        && !p.trim().is_empty()
    {
        return Some(PathBuf::from(p));
    }
    #[cfg(windows)]
    {
        std::env::var_os("APPDATA").map(|d| {
            PathBuf::from(d)
                .join("joons-deploy")
                .join("joons-deploy.toml")
        })
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
            .map(|d| d.join("joons-deploy").join("joons-deploy.toml"))
    }
}

pub fn default_pins_path() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("JOONS_DEPLOY_PINS")
        && !p.trim().is_empty()
    {
        return Some(PathBuf::from(p));
    }
    default_config_path().and_then(|p| p.parent().map(|dir| dir.join("pins.toml")))
}

fn read_settings(
    explicit: Option<&Path>,
    default: impl FnOnce() -> Option<PathBuf>,
    label: &str,
) -> DeployResult<Option<String>> {
    let Some(path) = explicit.map(Path::to_owned).or_else(default) else {
        return Ok(None);
    };
    match fs::read_to_string(path) {
        Ok(raw) => Ok(Some(raw)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if explicit.is_none() {
                Ok(None)
            } else {
                Err(DeployError::Config(format!("{label} file not found")))
            }
        }
        Err(_) => Err(DeployError::Config(format!("failed to read {label} file"))),
    }
}

#[test]
fn missing_settings_are_optional_only_for_defaults() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing.toml");
    assert!(
        read_settings(None, || None, "configuration")
            .unwrap()
            .is_none()
    );
    assert!(
        read_settings(None, || Some(missing.clone()), "configuration")
            .unwrap()
            .is_none()
    );
    assert!(read_settings(None, || Some(dir.path().to_owned()), "configuration").is_err());
    assert!(load_config(Some(&missing)).is_err());
    assert!(load_pins(Some(&missing)).is_err());
    assert!(load_config(Some(dir.path())).is_err());
    assert!(load_pins(Some(dir.path())).is_err());
}

pub fn load_config(explicit: Option<&Path>) -> DeployResult<Option<DeployConfig>> {
    let Some(raw) = read_settings(explicit, default_config_path, "configuration")? else {
        return Ok(None);
    };
    let cfg: DeployConfig = toml::from_str(&raw)
        .map_err(|_| DeployError::Config("invalid configuration TOML syntax or fields".into()))?;
    cfg.validate()?;
    Ok(Some(cfg))
}

pub fn load_pins(explicit: Option<&Path>) -> DeployResult<Option<PinsCatalog>> {
    let Some(raw) = read_settings(explicit, default_pins_path, "trusted pins")? else {
        return Ok(None);
    };
    let pins: PinsCatalog = toml::from_str(&raw)
        .map_err(|_| DeployError::Config("invalid trusted pins TOML syntax or fields".into()))?;
    pins.validate()?;
    Ok(Some(pins))
}

fn validate_safe_ssh_token(val: &str, field: &str, alias: &str) -> DeployResult<()> {
    if val.is_empty() || val.starts_with('-') || val.chars().any(char::is_whitespace) {
        return Err(DeployError::Config(format!(
            "invalid {field} for target '{alias}'"
        )));
    }
    Ok(())
}

impl DeployConfig {
    pub fn validate(&self) -> DeployResult<()> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(DeployError::Config(format!(
                "unsupported config schema_version {}",
                self.schema_version
            )));
        }
        let mut seen = HashSet::new();
        for t in &self.targets {
            if !is_valid_identifier(&t.alias) {
                return Err(DeployError::Config(format!(
                    "invalid target alias '{}'",
                    t.alias
                )));
            }
            if !seen.insert(&t.alias) {
                return Err(DeployError::Config(format!(
                    "duplicate target alias '{}'",
                    t.alias
                )));
            }
            if !is_valid_platform(&t.platform) {
                return Err(DeployError::Config(format!(
                    "unsupported platform '{}' for target '{}'",
                    t.platform, t.alias
                )));
            }
            if t.transport == TransportKind::Ssh {
                let alias = t.ssh_alias.as_deref().unwrap_or("");
                let host = t.ssh_host.as_deref().unwrap_or("");
                if alias.is_empty() && host.is_empty() {
                    return Err(DeployError::Config(format!(
                        "SSH target '{}' requires ssh_alias or ssh_host",
                        t.alias
                    )));
                }
                if !alias.is_empty() {
                    validate_safe_ssh_token(alias, "ssh_alias", &t.alias)?;
                }
                if !host.is_empty() {
                    validate_safe_ssh_token(host, "ssh_host", &t.alias)?;
                }
                if let Some(u) = t.ssh_user.as_deref() {
                    validate_safe_ssh_token(u, "ssh_user", &t.alias)?;
                }
                if let Some(p) = t.ssh_port
                    && p == 0
                {
                    return Err(DeployError::Config(format!(
                        "invalid ssh_port 0 for target '{}'",
                        t.alias
                    )));
                }
                if let Some(kh) = t.ssh_known_hosts.as_deref()
                    && (kh.trim().is_empty() || kh.starts_with('-'))
                {
                    return Err(DeployError::Config(format!(
                        "invalid ssh_known_hosts for target '{}'",
                        t.alias
                    )));
                }
            }
            if t.approved_modules.is_empty()
                || t.approved_modules.iter().any(|m| !is_valid_module_id(m))
            {
                return Err(DeployError::Config(format!(
                    "invalid approved_modules for target '{}'",
                    t.alias
                )));
            }
            if let Some(hash) = &t.direct_sha256
                && (t.transport != TransportKind::Local
                    || t.platform != current_platform()
                    || t.approved_modules.len() != 1
                    || !Path::new(&t.install_root).is_absolute()
                    || !is_valid_sha256(hash))
            {
                return Err(DeployError::Config(format!(
                    "invalid direct installation for '{}'",
                    t.alias
                )));
            }
            if t.consumer == ConsumerKind::Service {
                let svc = t.service.as_ref().ok_or_else(|| {
                    DeployError::Config(format!(
                        "service consumer requires [service] for '{}'",
                        t.alias
                    ))
                })?;
                if !matches!(svc.manager.as_str(), "systemd" | "winsw") {
                    return Err(DeployError::Config(format!(
                        "unsupported service manager '{}' for '{}'",
                        svc.manager, t.alias
                    )));
                }
            }
        }
        Ok(())
    }

    pub fn select_targets(
        &self,
        host: Option<&str>,
        group: Option<&str>,
    ) -> DeployResult<Vec<&TargetConfig>> {
        let mut selected = Vec::new();
        if let Some(h) = host {
            let t = self
                .targets
                .iter()
                .find(|t| t.alias == h)
                .ok_or_else(|| DeployError::Input(format!("unknown target alias '{h}'")))?;
            if let Some(g) = group
                && !t.groups.iter().any(|x| x == g)
            {
                return Err(DeployError::Input(format!(
                    "target '{h}' is not in group '{g}'"
                )));
            }
            selected.push(t);
        } else if let Some(g) = group {
            for t in &self.targets {
                if t.groups.iter().any(|x| x == g) {
                    selected.push(t);
                }
            }
            if selected.is_empty() {
                return Err(DeployError::Input(format!("no targets match group '{g}'")));
            }
        } else {
            selected.extend(self.targets.iter());
        }
        Ok(selected)
    }
}

impl PinsCatalog {
    pub fn validate(&self) -> DeployResult<()> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(DeployError::Config(format!(
                "unsupported pins schema_version {}",
                self.schema_version
            )));
        }
        for r in &self.releases {
            if !is_valid_module_id(&r.module) {
                return Err(DeployError::Config(format!(
                    "invalid module '{}'",
                    r.module
                )));
            }
            if !is_valid_commit(&r.commit) {
                return Err(DeployError::Config(format!(
                    "invalid commit for '{}'",
                    r.module
                )));
            }
            if r.signature_required && r.minisign_pubkey.as_deref().unwrap_or("").trim().is_empty()
            {
                return Err(DeployError::Config(format!(
                    "minisign_pubkey required when signature_required=true for '{}'",
                    r.module
                )));
            }
            for (plat, p) in &r.platforms {
                if !is_valid_platform(plat) {
                    return Err(DeployError::Config(format!(
                        "invalid platform '{plat}' in pins"
                    )));
                }
                if !is_valid_sha256(&p.archive_sha256) || !is_valid_sha256(&p.receipt_sha256) {
                    return Err(DeployError::Config(format!(
                        "invalid SHA-256 digest in pins for '{}' ({plat})",
                        r.module
                    )));
                }
            }
        }
        Ok(())
    }

    pub fn find_release(&self, module: &str, tag: &str) -> DeployResult<&ReleasePin> {
        self.releases
            .iter()
            .find(|r| r.module == module && r.tag == tag)
            .ok_or_else(|| {
                DeployError::PinMismatch(format!(
                    "no trusted pin found for module '{module}' tag '{tag}'"
                ))
            })
    }
}
