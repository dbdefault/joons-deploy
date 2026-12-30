use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use flate2::Compression;
use flate2::write::GzEncoder;
use joons_deploy::archive::{extract_and_verify_archive, sha256_bytes, sha256_file};
use joons_deploy::config::{
    ConsumerKind, DefaultsConfig, DeployConfig, PinsCatalog, PlatformPin, ReleasePin, TargetConfig,
    TransportKind, current_platform,
};
use joons_deploy::engine::{TargetReportEntry, compute_report_exit_code, execute_plan};
use joons_deploy::error::DeployError;
use joons_deploy::manifest::{ToolAccess, parse_and_validate_manifest_bytes};
use joons_deploy::plan::{
    PlanAction, build_apply_plan, claim_plan_atomic, compute_target_exec_binding_sha256,
    load_and_verify_plan, plan_claim_file_path, save_plan,
};
use joons_deploy::probe::validate_catalog_against_manifest;
use joons_deploy::target::{TargetRequest, cleanup_run_staging, execute_target_request};
use joons_deploy::transport::classify_ssh_error;
use rmcp::ServiceError;
use rmcp::ServiceExt;
use rmcp::model::{CallToolRequestParams, ErrorCode, Tool, ToolAnnotations};
use rmcp::transport::TokioChildProcess;
use serde_json::{Map, json};
use tar::Builder;
use tempfile::TempDir;

fn make_local_target(
    alias: &str,
    plat: &str,
    root: &Path,
    stage: &Path,
    release_bin: &Path,
    lock_dir: Option<&Path>,
) -> TargetConfig {
    TargetConfig {
        alias: alias.into(),
        groups: vec!["lab".into()],
        transport: TransportKind::Local,
        ssh_alias: None,
        ssh_host: None,
        ssh_user: None,
        ssh_port: None,
        ssh_host_key: None,
        ssh_known_hosts: None,
        platform: plat.into(),
        approved_modules: vec!["joons-check".into()],
        direct_sha256: None,
        install_root: root.to_string_lossy().into_owned(),
        staging_root: stage.to_string_lossy().into_owned(),
        release_bin: release_bin.to_string_lossy().into_owned(),
        deploy_bin: None,
        launcher_dir: None,
        consumer: ConsumerKind::Stdio,
        service: None,
        consumer_hook: None,
        lock_dir: lock_dir.map(|p| p.to_string_lossy().into_owned()),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_synthetic_tar_gz(
    dest_tar: &Path,
    module_id: &str,
    repo: &str,
    commit: &str,
    os: &str,
    arch: &str,
    exe_bytes: &[u8],
    extra_entry: Option<(&str, &[u8])>,
) -> (String, String) {
    let stage = TempDir::new().unwrap();
    let exe_name = if os == "windows" {
        format!("{module_id}.exe")
    } else {
        module_id.to_owned()
    };
    let module_json = match module_id {
        "joons-check" => json!({
            "schema_version": 1,
            "product": "JOONS 3.0",
            "module": "JOONS Check 261218",
            "revision": "261218",
            "repository": repo,
            "transport": "stdio",
            "executable": module_id,
            "args": ["serve"],
            "targets": ["windows-x86_64", "linux-x86_64"],
            "tools": [
                {"id": "check.list", "category": "Check/List", "description": "List"},
                {"id": "check.status", "category": "Check/Status", "description": "Status"}
            ]
        }),
        _ => json!({
            "schema_version": 1,
            "product": "JOONS 3.0",
            "module": "JOONS Deploy 261218",
            "revision": "261218",
            "repository": repo,
            "transport": "stdio",
            "executable": module_id,
            "args": ["serve"],
            "targets": ["windows-x86_64", "linux-x86_64"],
            "tools": [
                {"id": "deploy.plan", "category": "Deployment/Plan", "description": "Plan"},
                {"id": "deploy.versions", "category": "Deployment/Inventory", "description": "Versions"}
            ]
        }),
    };
    let license_bytes = b"MIT License\n";
    let module_bytes = serde_json::to_vec_pretty(&module_json).unwrap();

    fs::write(stage.path().join(&exe_name), exe_bytes).unwrap();
    fs::write(stage.path().join("module.json"), &module_bytes).unwrap();
    fs::write(stage.path().join("LICENSE"), license_bytes).unwrap();

    let receipt = json!({
        "product": "JOONS 3.0",
        "module": "JOONS Test 261218",
        "revision": "261218",
        "repository": repo,
        "executable": module_id,
        "commit": commit,
        "os": os,
        "arch": arch,
        "companions": [],
        "passed": true,
        "files": {
            exe_name.clone(): sha256_bytes(exe_bytes),
            "module.json": sha256_bytes(&module_bytes),
            "LICENSE": sha256_bytes(license_bytes),
        }
    });
    let receipt_bytes = serde_json::to_vec_pretty(&receipt).unwrap();
    let receipt_sha = sha256_bytes(&receipt_bytes);
    fs::write(stage.path().join("receipt.json"), &receipt_bytes).unwrap();

    let sums = format!(
        "{}  {exe_name}\n{}  module.json\n{}  LICENSE\n{}  receipt.json\n",
        sha256_bytes(exe_bytes),
        sha256_bytes(&module_bytes),
        sha256_bytes(license_bytes),
        receipt_sha
    );
    fs::write(stage.path().join("SHA256SUMS"), sums.as_bytes()).unwrap();

    let tar_file = File::create(dest_tar).unwrap();
    let enc = GzEncoder::new(tar_file, Compression::default());
    let mut tar = Builder::new(enc);
    for fname in [
        &exe_name,
        "module.json",
        "LICENSE",
        "receipt.json",
        "SHA256SUMS",
    ] {
        tar.append_path_with_name(stage.path().join(fname), fname)
            .unwrap();
    }
    if let Some((extra_name, extra_bytes)) = extra_entry {
        let mut header = tar::Header::new_gnu();
        header.set_size(extra_bytes.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(&mut header, extra_name, extra_bytes)
            .unwrap();
    }
    tar.into_inner().unwrap().finish().unwrap();

    let archive_sha = sha256_file(dest_tar).unwrap();
    (archive_sha, receipt_sha)
}

#[tokio::test]
async fn direct_install_is_read_only_and_checked_on_each_query() {
    let dir = TempDir::new().unwrap();
    let exe = dir
        .path()
        .join(format!("joons-check{}", std::env::consts::EXE_SUFFIX));
    let config = dir.path().join("inventory.toml");
    let mut target = make_local_target(
        "lab",
        current_platform(),
        dir.path(),
        dir.path(),
        &dir.path().join("joons-release"),
        None,
    );
    target.direct_sha256 = Some(sha256_bytes(b"original"));
    let cfg = DeployConfig {
        schema_version: 1,
        defaults: DefaultsConfig::default(),
        targets: vec![target.clone()],
    };
    fs::write(&config, toml::to_string(&cfg).unwrap()).unwrap();
    let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_joons-deploy"));
    cmd.arg("--config")
        .arg(&config)
        .arg("serve")
        .kill_on_drop(true);
    let io = TokioChildProcess::builder(cmd)
        .process_tree_cleanup(true)
        .spawn()
        .unwrap()
        .0;
    let client = ().serve(io).await.unwrap();
    for (contents, expected) in [
        (None, "uninstalled"),
        (Some("original"), "direct_match"),
        (Some("changed"), "direct_mismatch"),
    ] {
        if let Some(data) = contents {
            fs::write(&exe, data).unwrap();
        }
        let result = client
            .call_tool(CallToolRequestParams::new("deploy.versions").with_arguments(Map::new()))
            .await
            .unwrap()
            .structured_content
            .unwrap();
        assert_eq!(result["targets"][0]["state"], expected);
        assert_eq!(
            result["summary"]["installed"],
            usize::from(expected == "direct_match")
        );
        assert!(result["targets"][0]["active_receipt"].is_null());
    }
    let plan = client
        .call_tool(CallToolRequestParams::new("deploy.plan").with_arguments(Map::new()))
        .await
        .unwrap()
        .structured_content
        .unwrap();
    assert_eq!(plan["targets"][0]["eligible"], false);
    client.cancel().await.unwrap();
    for rollback in [true, false] {
        let result = joons_deploy::plan::compute_target_binding_digests(
            &target,
            "joons-check",
            "restore_verified_slot",
            2,
            rollback,
        );
        assert!(result.is_err());
    }
}

#[tokio::test]
async fn empty_inventory_rejects_filters_and_keeps_unfiltered_status() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("empty.toml");
    fs::write(&path, "targets = []\n").unwrap();
    let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_joons-deploy"));
    cmd.arg("--config")
        .arg(path)
        .arg("serve")
        .kill_on_drop(true);
    let io = TokioChildProcess::builder(cmd)
        .process_tree_cleanup(true)
        .spawn()
        .unwrap()
        .0;
    let client = ().serve(io).await.unwrap();
    for tool in ["deploy.plan", "deploy.versions"] {
        let response = client
            .call_tool(CallToolRequestParams::new(tool).with_arguments(Map::new()))
            .await
            .unwrap();
        let v = response.structured_content.unwrap();
        assert_eq!(v["status"], "not_configured");
        assert_eq!(v["configured"], false);
        assert_eq!(v["targets"], serde_json::json!([]));
        for (key, expected) in [
            (
                "host",
                "input error: unknown target alias 'sample' (deploy not configured on this host)",
            ),
            (
                "group",
                "input error: no targets match group 'sample' (deploy not configured on this host)",
            ),
        ] {
            let args = Map::from_iter([(key.to_owned(), serde_json::json!("sample"))]);
            let err = client
                .call_tool(CallToolRequestParams::new(tool).with_arguments(args))
                .await
                .unwrap_err();
            match err {
                ServiceError::McpError(e) => {
                    assert_eq!(e.code, ErrorCode::INVALID_PARAMS);
                    assert_eq!(e.message, expected);
                }
                other => panic!("expected MCP error, got {other:?}"),
            }
        }
    }
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn mcp_two_tool_contract_unconfigured_and_synthetic() {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_joons-deploy"));
    let mut cmd = tokio::process::Command::new(&bin);
    cmd.arg("serve").env_clear().kill_on_drop(true);
    #[cfg(windows)]
    if let Some(root) = std::env::var_os("SystemRoot") {
        cmd.env("SystemRoot", root);
    }
    let io = TokioChildProcess::builder(cmd)
        .process_tree_cleanup(true)
        .spawn()
        .unwrap()
        .0;
    let client = ().serve(io).await.unwrap();
    let tools = client.list_all_tools().await.unwrap();
    assert_eq!(tools.len(), 2);
    let plan = tools.iter().find(|t| t.name == "deploy.plan").unwrap();
    let description = plan.description.as_deref().unwrap();
    for field in ["module", "tag", "eligible", "pinned", "warnings"] {
        assert!(
            description.contains(field),
            "missing plan guidance for {field}"
        );
    }
    for t in &tools {
        assert_eq!(
            t.annotations.as_ref().and_then(|a| a.read_only_hint),
            Some(true)
        );
    }

    let plan_resp = client
        .call_tool(CallToolRequestParams::new("deploy.plan").with_arguments(Map::new()))
        .await
        .unwrap();
    assert_ne!(plan_resp.is_error, Some(true));
    let pv = plan_resp.structured_content.unwrap();
    assert_eq!(pv["configured"], false);
    assert_eq!(pv["status"], "not_configured");
    assert_eq!(pv["targets"].as_array().unwrap().len(), 0);
    assert!(!pv["warnings"].as_array().unwrap().is_empty());
    assert_eq!(pv["product"], "JOONS 3.0");

    let ver_resp = client
        .call_tool(CallToolRequestParams::new("deploy.versions").with_arguments(Map::new()))
        .await
        .unwrap();
    assert_ne!(ver_resp.is_error, Some(true));
    let vv = ver_resp.structured_content.unwrap();
    assert_eq!(vv["configured"], false);
    assert_eq!(vv["status"], "not_configured");
    assert_eq!(vv["targets"].as_array().unwrap().len(), 0);
    assert!(!vv["warnings"].as_array().unwrap().is_empty());
    assert_eq!(vv["summary"]["total"], 0);

    for tool in ["deploy.plan", "deploy.versions"] {
        for (key, expected) in [
            (
                "host",
                "input error: unknown target alias 'seattle-check' (deploy not configured on this host)",
            ),
            (
                "group",
                "input error: no targets match group 'bogus-group-xyz' (deploy not configured on this host)",
            ),
        ] {
            let value = if key == "host" {
                "seattle-check"
            } else {
                "bogus-group-xyz"
            };
            let args = Map::from_iter([(key.to_owned(), serde_json::json!(value))]);
            let err = client
                .call_tool(CallToolRequestParams::new(tool).with_arguments(args))
                .await
                .unwrap_err();
            match err {
                ServiceError::McpError(e) => {
                    assert_eq!(e.code, ErrorCode::INVALID_PARAMS);
                    assert_eq!(e.message, expected);
                }
                other => panic!("expected MCP error, got {other:?}"),
            }
        }
    }

    client.cancel().await.unwrap();
}

#[test]
fn common_contract_v2_gateway_manifest_and_rejection_cases() {
    let gateway_v2 = json!({
        "schema_version": 2,
        "product": "JOONS 3.0",
        "module": "JOONS Gateway 261218",
        "revision": "261218",
        "repository": "dbdefault/joons-gateway",
        "transport": "stdio",
        "executable": "joons-gateway",
        "args": ["serve"],
        "targets": ["windows-x86_64", "linux-x86_64"],
        "tools": [
            {"id": "gateway.info", "category": "Gateway/Status", "description": "Read status.", "access": "read", "probe": true},
            {"id": "gateway.clients", "category": "Gateway/Access", "description": "List clients.", "access": "read", "probe": false},
            {"id": "gateway.modules", "category": "Gateway/Registry", "description": "List modules.", "access": "read", "probe": false},
            {"id": "gateway.audit", "category": "Gateway/Audit", "description": "Read audit.", "access": "read", "probe": false},
            {"id": "gateway.allow_callback", "category": "Gateway/Access", "description": "Allow callback.", "access": "change", "probe": false},
            {"id": "gateway.revoke", "category": "Gateway/Access", "description": "Revoke client.", "access": "change", "probe": false},
            {"id": "gateway.register", "category": "Gateway/Registry", "description": "Register module.", "access": "change", "probe": false}
        ]
    });
    let manifest =
        parse_and_validate_manifest_bytes(&serde_json::to_vec(&gateway_v2).unwrap()).unwrap();
    assert_eq!(manifest.schema_version, 2);
    assert_eq!(manifest.tools.len(), 7);

    // Build simulated live Gateway 7-tool catalog and verify ONLY gateway.info is selected for probing
    let make_live_tool = |name: &str, ro: bool, destructive: bool| {
        let mut t = Tool::new(name.to_owned(), "desc", Arc::new(Map::new()));
        t.annotations = Some(
            ToolAnnotations::new()
                .read_only(ro)
                .destructive(destructive),
        );
        t
    };
    let live_tools = vec![
        make_live_tool("gateway.info", true, false),
        make_live_tool("gateway.clients", true, false),
        make_live_tool("gateway.modules", true, false),
        make_live_tool("gateway.audit", true, false),
        make_live_tool("gateway.allow_callback", false, true),
        make_live_tool("gateway.revoke", false, true),
        make_live_tool("gateway.register", false, true),
    ];
    let (seen, probes) = validate_catalog_against_manifest(&live_tools, &manifest).unwrap();
    assert_eq!(seen.len(), 7);
    assert_eq!(probes.len(), 1);
    assert_eq!(probes[0].id, "gateway.info");
    assert_eq!(probes[0].access, ToolAccess::Read);
    assert!(probes[0].probe);

    // Reject unknown tool in isolated catalog
    let mut extra_tools = live_tools.clone();
    extra_tools.push(make_live_tool("gateway.sneaky", true, false));
    assert_eq!(
        validate_catalog_against_manifest(&extra_tools, &manifest)
            .unwrap_err()
            .code(),
        "PROBE_FAILED"
    );

    // Reject mutation marked as probe=true
    let mut bad_mut_probe = gateway_v2.clone();
    bad_mut_probe["tools"][4]["probe"] = json!(true);
    assert_eq!(
        parse_and_validate_manifest_bytes(&serde_json::to_vec(&bad_mut_probe).unwrap())
            .unwrap_err()
            .code(),
        "ARCHIVE_INVALID"
    );

    // Reject duplicate tool IDs even when objects differ
    let mut bad_dup = gateway_v2.clone();
    bad_dup["tools"].as_array_mut().unwrap().push(json!({
        "id": "gateway.info",
        "category": "Gateway/Other",
        "description": "Different description",
        "access": "read",
        "probe": false
    }));
    assert_eq!(
        parse_and_validate_manifest_bytes(&serde_json::to_vec(&bad_dup).unwrap())
            .unwrap_err()
            .code(),
        "ARCHIVE_INVALID"
    );

    // Reject v2 manifest with zero probe=true tools
    let mut bad_no_probe = gateway_v2.clone();
    bad_no_probe["tools"][0]["probe"] = json!(false);
    assert_eq!(
        parse_and_validate_manifest_bytes(&serde_json::to_vec(&bad_no_probe).unwrap())
            .unwrap_err()
            .code(),
        "ARCHIVE_INVALID"
    );

    // Reject unknown schema version
    let mut bad_ver = gateway_v2.clone();
    bad_ver["schema_version"] = json!(3);
    assert_eq!(
        parse_and_validate_manifest_bytes(&serde_json::to_vec(&bad_ver).unwrap())
            .unwrap_err()
            .code(),
        "ARCHIVE_INVALID"
    );

    // Reject UTF-8 BOM
    let mut bom_bytes = vec![0xEF, 0xBB, 0xBF];
    bom_bytes.extend_from_slice(&serde_json::to_vec(&gateway_v2).unwrap());
    assert_eq!(
        parse_and_validate_manifest_bytes(&bom_bytes)
            .unwrap_err()
            .code(),
        "ARCHIVE_INVALID"
    );

    // Reject unknown v1 module (never sort-order fallback!)
    let unknown_v1 = json!({
        "schema_version": 1,
        "product": "JOONS 3.0",
        "module": "JOONS Unknown 261218",
        "revision": "261218",
        "repository": "dbdefault/joons-unknown",
        "transport": "stdio",
        "executable": "joons-unknown",
        "args": ["serve"],
        "targets": ["windows-x86_64", "linux-x86_64"],
        "tools": [
            {"id": "unknown.alpha", "category": "Test", "description": "Alpha"}
        ]
    });
    assert_eq!(
        parse_and_validate_manifest_bytes(&serde_json::to_vec(&unknown_v1).unwrap())
            .unwrap_err()
            .code(),
        "ARCHIVE_INVALID"
    );
}

#[test]
fn rejects_tampered_archive_wrong_platform_missing_sig_and_unexpected_entry() {
    let tmp = TempDir::new().unwrap();
    let tar_path = tmp.path().join("pkg.tar.gz");
    let commit = "4c9a698b507feb2f54e3ee802e46389f13a01e40";
    let (archive_sha, receipt_sha) = build_synthetic_tar_gz(
        &tar_path,
        "joons-check",
        "dbdefault/joons-check",
        commit,
        "linux",
        "x86_64",
        b"fake-binary",
        None,
    );

    // 1. Tampered archive hash
    let err = extract_and_verify_archive(
        &tar_path,
        &tmp.path().join("out1"),
        &"0".repeat(64),
        &receipt_sha,
        "dbdefault/joons-check",
        commit,
        "linux-x86_64",
        false,
        None,
        None,
    )
    .unwrap_err();
    assert_eq!(err.code(), "PIN_MISMATCH");

    // 2. Signature required with missing sig (never downgrades to unsigned)
    let err = extract_and_verify_archive(
        &tar_path,
        &tmp.path().join("out2"),
        &archive_sha,
        &receipt_sha,
        "dbdefault/joons-check",
        commit,
        "linux-x86_64",
        true,
        None,
        Some("RWTfakePubKey"),
    )
    .unwrap_err();
    assert_eq!(err.code(), "SIGNATURE_INVALID");

    // 3. Mismatched receipt pin
    let err = extract_and_verify_archive(
        &tar_path,
        &tmp.path().join("out3"),
        &archive_sha,
        &"f".repeat(64),
        "dbdefault/joons-check",
        commit,
        "linux-x86_64",
        false,
        None,
        None,
    )
    .unwrap_err();
    assert_eq!(err.code(), "PIN_MISMATCH");

    // 4. Wrong platform
    let err = extract_and_verify_archive(
        &tar_path,
        &tmp.path().join("out4"),
        &archive_sha,
        &receipt_sha,
        "dbdefault/joons-check",
        commit,
        "windows-x86_64",
        false,
        None,
        None,
    )
    .unwrap_err();
    assert_eq!(err.code(), "PLATFORM_MISMATCH");

    // 5. Unexpected extra entry in archive
    let bad_tar = tmp.path().join("extra.tar.gz");
    let (bad_arch_sha, bad_rcpt_sha) = build_synthetic_tar_gz(
        &bad_tar,
        "joons-check",
        "dbdefault/joons-check",
        commit,
        "linux",
        "x86_64",
        b"fake-binary",
        Some(("unexpected.sh", b"echo evil")),
    );
    let err = extract_and_verify_archive(
        &bad_tar,
        &tmp.path().join("out5"),
        &bad_arch_sha,
        &bad_rcpt_sha,
        "dbdefault/joons-check",
        commit,
        "linux-x86_64",
        false,
        None,
        None,
    )
    .unwrap_err();
    assert_eq!(err.code(), "ARCHIVE_INVALID");
}

#[test]
fn rejects_modified_expired_and_replayed_plans() {
    let tmp = TempDir::new().unwrap();
    let plat = current_platform().to_owned();
    let cfg = DeployConfig {
        schema_version: 1,
        defaults: DefaultsConfig {
            plan_ttl_secs: 600,
            ledger_path: Some(tmp.path().join("used.jsonl").to_string_lossy().into_owned()),
            ..Default::default()
        },
        targets: vec![make_local_target(
            "lab-a",
            &plat,
            &tmp.path().join("root"),
            &tmp.path().join("stage"),
            &tmp.path().join("missing-release"),
            None,
        )],
    };
    let mut platforms = BTreeMap::new();
    platforms.insert(
        plat,
        PlatformPin {
            asset: "pkg.tar.gz".into(),
            archive_sha256: "a".repeat(64),
            receipt_sha256: "b".repeat(64),
            signature_asset: None,
            min_glibc: None,
        },
    );
    let pins = PinsCatalog {
        schema_version: 1,
        releases: vec![ReleasePin {
            module: "joons-check".into(),
            repository: "dbdefault/joons-check".into(),
            tag: "261218-test".into(),
            commit: "4c9a698b507feb2f54e3ee802e46389f13a01e40".into(),
            signature_required: false,
            minisign_pubkey: None,
            platforms,
        }],
    };

    let selected: Vec<_> = cfg.targets.iter().collect();
    let mut plan = build_apply_plan(
        &cfg,
        &pins,
        "joons-check",
        "261218-test",
        &selected,
        &Default::default(),
        None,
        PlanAction::Apply,
    )
    .unwrap();
    let plan_path = tmp.path().join("plan.json");
    let sha = save_plan(&plan_path, &plan).unwrap();

    // Modified confirmation digest
    let err = load_and_verify_plan(&plan_path, &"0".repeat(64), None).unwrap_err();
    assert_eq!(err.code(), "PLAN_MODIFIED");

    // Expired plan
    plan.expires_at_utc = "2020-01-01T00:00:00Z".into();
    let exp_path = tmp.path().join("expired.json");
    let exp_sha = save_plan(&exp_path, &plan).unwrap();
    let err = load_and_verify_plan(&exp_path, &exp_sha, None).unwrap_err();
    assert_eq!(err.code(), "PLAN_EXPIRED");

    // Replay protection (claim file persists even after simulated crash before completion)
    let ledger = tmp.path().join("used.jsonl");
    let _claim = claim_plan_atomic(&ledger, "run-0123456789abcdef", &sha).unwrap();
    let err = load_and_verify_plan(&plan_path, &sha, Some(&ledger)).unwrap_err();
    assert_eq!(err.code(), "PLAN_REPLAYED");
}

#[tokio::test]
async fn target_binding_blocks_alias_remapping_known_hosts_and_path_drift() {
    let tmp = TempDir::new().unwrap();
    let plat = current_platform().to_owned();
    let known_hosts = tmp.path().join("known_hosts");
    fs::write(
        &known_hosts,
        "host-a.example.invalid ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOriginalKeyMaterial\n",
    )
    .unwrap();

    let mut target = make_local_target(
        "remote-node",
        &plat,
        &tmp.path().join("root"),
        &tmp.path().join("stage"),
        &tmp.path().join("release"),
        None,
    );
    target.transport = TransportKind::Ssh;
    target.ssh_alias = Some("host-a.example.invalid".into());
    target.ssh_host = Some("host-a.example.invalid".into());
    target.ssh_user = Some("deployuser".into());
    target.ssh_port = Some(2222);
    target.ssh_known_hosts = Some(known_hosts.to_string_lossy().into_owned());

    let cfg = DeployConfig {
        schema_version: 1,
        defaults: DefaultsConfig {
            ledger_path: Some(tmp.path().join("used.jsonl").to_string_lossy().into_owned()),
            ..Default::default()
        },
        targets: vec![target],
    };
    let mut platforms = BTreeMap::new();
    platforms.insert(
        plat.clone(),
        PlatformPin {
            asset: "pkg.tar.gz".into(),
            archive_sha256: "a".repeat(64),
            receipt_sha256: "b".repeat(64),
            signature_asset: None,
            min_glibc: None,
        },
    );
    let pins = PinsCatalog {
        schema_version: 1,
        releases: vec![ReleasePin {
            module: "joons-check".into(),
            repository: "dbdefault/joons-check".into(),
            tag: "261218-test".into(),
            commit: "4c9a698b507feb2f54e3ee802e46389f13a01e40".into(),
            signature_required: false,
            minisign_pubkey: None,
            platforms,
        }],
    };

    let selected: Vec<_> = cfg.targets.iter().collect();
    let plan = build_apply_plan(
        &cfg,
        &pins,
        "joons-check",
        "261218-test",
        &selected,
        &Default::default(),
        None,
        PlanAction::Apply,
    )
    .unwrap();
    let plan_path = tmp.path().join("plan.json");
    let sha = save_plan(&plan_path, &plan).unwrap();

    // Ensure saved plan JSON does NOT leak private SSH hostname/user/host-key inventory
    let raw_plan = fs::read_to_string(&plan_path).unwrap();
    assert!(!raw_plan.contains("host-a.example.invalid"));
    assert!(!raw_plan.contains("deployuser"));
    assert!(!raw_plan.contains("AAAAC3NzaC1lZDI1NTE5AAAAIOriginalKeyMaterial"));

    // 1. Alias remapping (ssh_host changed after approval) -> TARGET_CHANGED
    let mut remapped = cfg.clone();
    remapped.targets[0].ssh_host = Some("host-b.example.invalid".into());
    let err = execute_plan(&remapped, Some(&pins), &plan, &sha)
        .await
        .unwrap_err();
    assert_eq!(err.code(), "TARGET_CHANGED");

    // 2. Changed install_root after approval -> TARGET_CHANGED
    let mut changed_path = cfg.clone();
    changed_path.targets[0].install_root = tmp.path().join("evil-root").to_string_lossy().into();
    let err = execute_plan(&changed_path, Some(&pins), &plan, &sha)
        .await
        .unwrap_err();
    assert_eq!(err.code(), "TARGET_CHANGED");

    // 3. Pinned known_hosts identity changed after approval -> TARGET_CHANGED
    fs::write(
        &known_hosts,
        "host-a.example.invalid ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDifferentHostKey\n",
    )
    .unwrap();
    let err = execute_plan(&cfg, Some(&pins), &plan, &sha)
        .await
        .unwrap_err();
    assert_eq!(err.code(), "TARGET_CHANGED");

    // 4. Target-side under-lock binding check rejects drifted execution path
    let fake_release = tmp.path().join("fake-release");
    fs::write(&fake_release, b"stub").unwrap();
    let req = TargetRequest::Apply {
        run_id: "run-0123456789abcdef".into(),
        plan_sha256: sha.clone(),
        expected_exec_binding_sha256: "f".repeat(64),
        module: "joons-check".into(),
        repository: "dbdefault/joons-check".into(),
        commit: "4c9a698b507feb2f54e3ee802e46389f13a01e40".into(),
        expected_platform: plat,
        archive_path: tmp.path().join("pkg.tar.gz").to_string_lossy().into(),
        archive_sha256: "a".repeat(64),
        receipt_sha256: "b".repeat(64),
        signature_required: false,
        signature_path: None,
        minisign_pubkey: None,
        min_glibc: None,
        expected_previous_receipt: None,
        install_root: tmp.path().join("root").to_string_lossy().into(),
        staging_root: tmp.path().join("stage").to_string_lossy().into(),
        release_bin: fake_release.to_string_lossy().into(),
        launcher_dir: None,
        lock_dir: Some(tmp.path().join("locks").to_string_lossy().into()),
        consumer: ConsumerKind::Stdio,
        service: None,
        consumer_hook: None,
        retain_healthy_slots: 2,
        command_timeout_secs: 10,
    };
    let resp = execute_target_request(req).await;
    assert_eq!(resp.error_code.as_deref(), Some("TARGET_CHANGED"));
}

#[tokio::test]
async fn atomic_plan_claim_blocks_ten_simultaneous_callers_and_second_coordinator() {
    let tmp = TempDir::new().unwrap();
    let ledger = tmp.path().join("coord1").join("used-plans.jsonl");
    let plan_sha = "1".repeat(64);

    // 1. Ten simultaneous callers racing to claim the same plan digest: exactly 1 wins, 9 get PLAN_REPLAYED
    let mut handles = Vec::new();
    for i in 0..10 {
        let ledger_c = ledger.clone();
        let sha_c = plan_sha.clone();
        handles.push(tokio::spawn(async move {
            claim_plan_atomic(&ledger_c, &format!("run-{i:016x}"), &sha_c)
        }));
    }
    let mut wins = 0usize;
    let mut replayed = 0usize;
    for h in handles {
        match h.await.unwrap() {
            Ok(_) => wins += 1,
            Err(DeployError::PlanReplayed(_)) => replayed += 1,
            Err(other) => panic!("unexpected error: {other}"),
        }
    }
    assert_eq!(wins, 1);
    assert_eq!(replayed, 9);

    // 2. Second coordinator (independent state dir) attempting the exact same plan_sha256 on the same target
    let plat = current_platform().to_owned();
    let fake_release = tmp.path().join("fake-release");
    fs::write(&fake_release, b"stub").unwrap();
    let install_root = tmp.path().join("root");
    let staging_root = tmp.path().join("stage");
    let lock_dir = tmp.path().join("locks");
    let exec_binding = compute_target_exec_binding_sha256(
        &plat,
        "joons-check",
        &install_root.to_string_lossy(),
        &staging_root.to_string_lossy(),
        Some(&lock_dir.to_string_lossy()),
        &fake_release.to_string_lossy(),
        None,
        ConsumerKind::Stdio,
        None,
        None,
        2,
        false,
    );
    let make_req = |run_id: &str| TargetRequest::Apply {
        run_id: run_id.into(),
        plan_sha256: plan_sha.clone(),
        expected_exec_binding_sha256: exec_binding.clone(),
        module: "joons-check".into(),
        repository: "dbdefault/joons-check".into(),
        commit: "4c9a698b507feb2f54e3ee802e46389f13a01e40".into(),
        expected_platform: plat.clone(),
        archive_path: tmp.path().join("missing.tar.gz").to_string_lossy().into(),
        archive_sha256: "a".repeat(64),
        receipt_sha256: "b".repeat(64),
        signature_required: false,
        signature_path: None,
        minisign_pubkey: None,
        min_glibc: None,
        expected_previous_receipt: None,
        install_root: install_root.to_string_lossy().into(),
        staging_root: staging_root.to_string_lossy().into(),
        release_bin: fake_release.to_string_lossy().into(),
        launcher_dir: None,
        lock_dir: Some(lock_dir.to_string_lossy().into()),
        consumer: ConsumerKind::Stdio,
        service: None,
        consumer_hook: None,
        retain_healthy_slots: 2,
        command_timeout_secs: 10,
    };

    // First coordinator reaches target and consumes plan_sha under deploy-host.lock
    let first = execute_target_request(make_req("run-aaaaaaaaaaaaaaaa")).await;
    assert_ne!(first.error_code.as_deref(), Some("PLAN_REPLAYED"));

    // Second coordinator with the same plan_sha is rejected on target with PLAN_REPLAYED
    let second = execute_target_request(make_req("run-bbbbbbbbbbbbbbbb")).await;
    assert_eq!(second.error_code.as_deref(), Some("PLAN_REPLAYED"));
}

#[tokio::test]
async fn empty_work_plan_apply_is_not_claimed_but_non_empty_plan_is_claimed() {
    let tmp = TempDir::new().unwrap();
    let plat = current_platform().to_owned();
    let ledger = tmp.path().join("used.jsonl");
    let cfg = DeployConfig {
        schema_version: 1,
        defaults: DefaultsConfig {
            ledger_path: Some(ledger.to_string_lossy().into_owned()),
            ..Default::default()
        },
        targets: vec![make_local_target(
            "lab-a",
            &plat,
            &tmp.path().join("root"),
            &tmp.path().join("stage"),
            &tmp.path().join("fake-release"),
            None,
        )],
    };
    let mut platforms = BTreeMap::new();
    platforms.insert(
        plat.clone(),
        PlatformPin {
            asset: "pkg.tar.gz".into(),
            archive_sha256: "a".repeat(64),
            receipt_sha256: "b".repeat(64),
            signature_asset: None,
            min_glibc: None,
        },
    );
    let pins = PinsCatalog {
        schema_version: 1,
        releases: vec![ReleasePin {
            module: "joons-check".into(),
            repository: "dbdefault/joons-check".into(),
            tag: "261218-test".into(),
            commit: "4c9a698b507feb2f54e3ee802e46389f13a01e40".into(),
            signature_required: false,
            minisign_pubkey: None,
            platforms,
        }],
    };

    let empty_plan = build_apply_plan(
        &cfg,
        &pins,
        "joons-check",
        "261218-test",
        &[],
        &Default::default(),
        None,
        PlanAction::Apply,
    )
    .unwrap();
    assert!(empty_plan.targets.is_empty());
    let empty_path = tmp.path().join("empty-plan.json");
    let empty_sha = save_plan(&empty_path, &empty_plan).unwrap();

    let err = execute_plan(&cfg, Some(&pins), &empty_plan, &empty_sha)
        .await
        .unwrap_err();
    assert!(matches!(err, DeployError::Input(_)));
    assert!(err.to_string().contains("no target work"));
    assert!(!plan_claim_file_path(&ledger, &empty_sha).exists());
    assert!(!ledger.exists());
    assert!(empty_path.exists());
    let (_, verified_sha) = load_and_verify_plan(&empty_path, &empty_sha, Some(&ledger)).unwrap();
    assert_eq!(verified_sha, empty_sha);

    let non_empty_plan = build_apply_plan(
        &cfg,
        &pins,
        "joons-check",
        "261218-test",
        &[&cfg.targets[0]],
        &Default::default(),
        Some(&tmp.path().join("missing.tar.gz")),
        PlanAction::Apply,
    )
    .unwrap();
    let non_empty_path = tmp.path().join("non-empty-plan.json");
    let non_empty_sha = save_plan(&non_empty_path, &non_empty_plan).unwrap();
    let report = execute_plan(&cfg, Some(&pins), &non_empty_plan, &non_empty_sha)
        .await
        .unwrap();
    assert_eq!(report.exit_code, 1);
    assert!(plan_claim_file_path(&ledger, &non_empty_sha).exists());
    assert!(ledger.exists());
    let replay = load_and_verify_plan(&non_empty_path, &non_empty_sha, Some(&ledger)).unwrap_err();
    assert_eq!(replay.code(), "PLAN_REPLAYED");
}

#[tokio::test]
async fn prepare_run_and_scoped_cleanup_preserve_intent_and_reject_traversal() {
    let tmp = TempDir::new().unwrap();
    let staging = tmp.path().join("staging");
    let run_id = "run-0123456789abcdef";

    // PrepareRun creates `<staging>/runs/<run_id>/upload`
    let prep = execute_target_request(TargetRequest::PrepareRun {
        run_id: run_id.into(),
        staging_root: staging.to_string_lossy().into(),
    })
    .await;
    assert_eq!(prep.status, "verified");
    let upload_dir = staging.join("runs").join(run_id).join("upload");
    assert!(upload_dir.is_dir());

    // Place a temporary uploaded archive inside the run dir and an intent.json outside it
    fs::write(upload_dir.join("pkg.tar.gz"), b"temp-upload").unwrap();
    fs::write(staging.join("intent.json"), b"{\"keep\":true}").unwrap();
    let outside_file = tmp.path().join("outside-keep.txt");
    fs::write(&outside_file, b"untouched").unwrap();

    // Traversal run_id must be rejected by both PrepareRun and cleanup_run_staging
    let bad_prep = execute_target_request(TargetRequest::PrepareRun {
        run_id: "../escape".into(),
        staging_root: staging.to_string_lossy().into(),
    })
    .await;
    assert_eq!(bad_prep.error_code.as_deref(), Some("INPUT_ERROR"));
    assert!(cleanup_run_staging(&staging, "../escape").is_some());

    // Scoped cleanup removes ONLY this run's directory and preserves intent.json and outside files
    assert!(cleanup_run_staging(&staging, run_id).is_none());
    assert!(!staging.join("runs").join(run_id).exists());
    assert!(staging.join("intent.json").is_file());
    assert!(outside_file.is_file());
}

#[test]
fn ssh_error_classification_covers_host_key_auth_unreachable_and_disconnect() {
    assert_eq!(
        classify_ssh_error("Host key verification failed.", false).code(),
        "SSH_HOST_KEY_FAILED"
    );
    assert_eq!(
        classify_ssh_error("Permission denied (publickey).", false).code(),
        "SSH_AUTH_FAILED"
    );
    assert_eq!(
        classify_ssh_error(
            "ssh: connect to host example port 22: Connection timed out",
            false
        )
        .code(),
        "PENDING_UNREACHABLE"
    );
    assert_eq!(
        classify_ssh_error(
            "ssh: connect to host example port 22: Connection timed out",
            true
        )
        .code(),
        "DISCONNECT_AFTER_SWITCH"
    );
    assert_eq!(
        classify_ssh_error("bash: joons-deploy: command not found", false).code(),
        "BOOTSTRAP_REQUIRED"
    );
}

#[tokio::test]
async fn concurrent_lock_and_three_target_canary_halt_leave_third_untouched() {
    let tmp = TempDir::new().unwrap();
    let plat = current_platform().to_owned();
    let tar_path = tmp.path().join("pkg.tar.gz");
    let commit = "4c9a698b507feb2f54e3ee802e46389f13a01e40";
    let (os, arch) = plat.split_once('-').unwrap();
    let (archive_sha, receipt_sha) = build_synthetic_tar_gz(
        &tar_path,
        "joons-check",
        "dbdefault/joons-check",
        commit,
        os,
        arch,
        b"dummy",
        None,
    );

    // Pre-hold host lock on target 2 to simulate concurrent deploy
    let lock_dir_2 = tmp.path().join("lock2");
    fs::create_dir_all(&lock_dir_2).unwrap();
    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(lock_dir_2.join("deploy-host.lock"))
        .unwrap();
    lock_file.try_lock().unwrap();

    // Fake release binary placeholder so preflight reaches lock check on target 2
    let fake_release = tmp.path().join("fake-release");
    fs::write(&fake_release, b"stub").unwrap();

    let mut t1 = make_local_target(
        "t1-unreachable",
        &plat,
        &tmp.path().join("r1"),
        &tmp.path().join("s1"),
        &fake_release,
        None,
    );
    t1.transport = TransportKind::Ssh;
    t1.ssh_alias = Some("nonexistent.invalid".into());

    let cfg = DeployConfig {
        schema_version: 1,
        defaults: DefaultsConfig {
            ledger_path: Some(tmp.path().join("used.jsonl").to_string_lossy().into_owned()),
            ..Default::default()
        },
        targets: vec![
            t1,
            make_local_target(
                "t2-locked",
                &plat,
                &tmp.path().join("r2"),
                &tmp.path().join("s2"),
                &fake_release,
                Some(&lock_dir_2),
            ),
            make_local_target(
                "t3-untouched",
                &plat,
                &tmp.path().join("r3"),
                &tmp.path().join("s3"),
                &fake_release,
                None,
            ),
        ],
    };

    let mut platforms = BTreeMap::new();
    platforms.insert(
        plat,
        PlatformPin {
            asset: "pkg.tar.gz".into(),
            archive_sha256: archive_sha,
            receipt_sha256: receipt_sha,
            signature_asset: None,
            min_glibc: None,
        },
    );
    let pins = PinsCatalog {
        schema_version: 1,
        releases: vec![ReleasePin {
            module: "joons-check".into(),
            repository: "dbdefault/joons-check".into(),
            tag: "261218-test".into(),
            commit: commit.into(),
            signature_required: false,
            minisign_pubkey: None,
            platforms,
        }],
    };

    // Test target 2 (locked) -> target 3 (untouched)
    let selected = vec![&cfg.targets[1], &cfg.targets[2]];
    let plan = build_apply_plan(
        &cfg,
        &pins,
        "joons-check",
        "261218-test",
        &selected,
        &Default::default(),
        Some(&tar_path),
        PlanAction::Apply,
    )
    .unwrap();
    let plan_path = tmp.path().join("canary.json");
    let sha = save_plan(&plan_path, &plan).unwrap();

    let report = execute_plan(&cfg, Some(&pins), &plan, &sha).await.unwrap();
    assert_eq!(report.exit_code, 1);
    assert_eq!(report.results.len(), 2);
    assert_eq!(report.results[0].alias, "t2-locked");
    assert_eq!(
        report.results[0].error_code.as_deref(),
        Some("TARGET_LOCKED")
    );
    assert_eq!(report.results[1].alias, "t3-untouched");
    assert_eq!(report.results[1].status, "skipped_after_failure");
    assert!(!tmp.path().join("r3").exists());

    // Ensure DeployError::UnsupportedConsumer blocks web_bridge without hook
    let mut web_cfg = cfg.clone();
    web_cfg.targets[2].consumer = ConsumerKind::WebBridge;
    let web_err = build_apply_plan(
        &web_cfg,
        &pins,
        "joons-check",
        "261218-test",
        &[&web_cfg.targets[2]],
        &Default::default(),
        Some(&tar_path),
        PlanAction::Apply,
    )
    .unwrap_err();
    assert!(matches!(web_err, DeployError::UnsupportedConsumer(_)));
}

#[test]
fn rollback_exit_code_distinguishes_manual_success_and_auto_recovery() {
    let make_entry = |status: &str, error_code: Option<&str>| TargetReportEntry {
        alias: "lab-linux-a".into(),
        platform: "linux-x86_64".into(),
        status: status.into(),
        phase: "complete".into(),
        error_code: error_code.map(str::to_owned),
        detail: None,
        previous_receipt: Some("a".repeat(64)),
        requested_receipt: "b".repeat(64),
        archive_sha256: None,
        observed_build: Some("4c9a698b507feb2f54e3ee802e46389f13a01e40".into()),
        installed_state: "installed".into(),
        live_state: "activated".into(),
        catalog_synced: None,
        probe_result: None,
        rollback_result: Some("rolled_back".into()),
        cleanup_candidates: vec![],
        cleanup_error: None,
        elapsed_ms: 10,
        timestamp_utc: "2026-12-18T12:00:00Z".into(),
    };

    assert_eq!(
        compute_report_exit_code(PlanAction::Apply, &[make_entry("verified", None)]),
        0
    );
    assert_eq!(
        compute_report_exit_code(PlanAction::Rollback, &[make_entry("rolled_back", None)]),
        0
    );
    assert_eq!(
        compute_report_exit_code(
            PlanAction::Apply,
            &[make_entry("rolled_back", Some("PROBE_FAILED"))]
        ),
        1
    );
    assert_eq!(
        compute_report_exit_code(PlanAction::Retry, &[make_entry("rolled_back", None)]),
        1
    );
    assert_eq!(
        compute_report_exit_code(
            PlanAction::Rollback,
            &[make_entry("rolled_back", Some("PROBE_FAILED"))]
        ),
        1
    );
    assert_eq!(
        compute_report_exit_code(
            PlanAction::Rollback,
            &[make_entry("rollback_failed", Some("ROLLBACK_FAILED"))]
        ),
        1
    );
    assert_eq!(
        compute_report_exit_code(
            PlanAction::Apply,
            &[make_entry("pending_unreachable", Some("UNREACHABLE"))]
        ),
        3
    );
}

#[test]
fn shared_contract_checks_mutations_without_calling_them() {
    let mut doc: serde_json::Value = serde_json::from_str(include_str!("../module.json")).unwrap();
    doc["tools"].as_array_mut().unwrap().push(json!({"id":"sample.write","category":"Test","description":"Requires approval","metadata_only":true,"input_schema":{"type":"object"}}));
    let parse =
        |v: &serde_json::Value| parse_and_validate_manifest_bytes(&serde_json::to_vec(v).unwrap());
    let manifest = parse(&doc).unwrap();
    let mut live: Vec<Tool> = manifest
        .tools
        .iter()
        .map(|t| {
            let read = t.access == ToolAccess::Read;
            let mut tool = Tool::new(
                t.id.clone(),
                "test",
                Arc::new(json!({"type":"object"}).as_object().unwrap().clone()),
            );
            tool.annotations = Some(ToolAnnotations::new().read_only(read).destructive(!read));
            tool
        })
        .collect();
    let (_, probes) = validate_catalog_against_manifest(&live, &manifest).unwrap();
    assert_eq!(probes.len(), 2);
    assert!(probes.iter().all(|p| p.access == ToolAccess::Read));
    live[2].input_schema = Arc::new(Map::new());
    assert!(validate_catalog_against_manifest(&live, &manifest).is_err());
    live[2].input_schema = live[0].input_schema.clone();
    live[2].annotations = Some(ToolAnnotations::new().read_only(false).destructive(false));
    assert!(validate_catalog_against_manifest(&live, &manifest).is_err());
    doc["tools"][2]
        .as_object_mut()
        .unwrap()
        .remove("input_schema");
    assert!(parse(&doc).is_err());
}
#[cfg(unix)]
#[test]
fn cleanup_rejects_redirected_runs() {
    let tmp = TempDir::new().unwrap();
    let out = TempDir::new().unwrap();
    let run = "run-0123456789abcdef";
    fs::create_dir(out.path().join(run)).unwrap();
    std::os::unix::fs::symlink(out.path(), tmp.path().join("runs")).unwrap();
    assert!(cleanup_run_staging(tmp.path(), run).is_some());
    assert!(out.path().join(run).is_dir());
}
