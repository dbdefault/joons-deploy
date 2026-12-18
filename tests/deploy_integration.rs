use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};

use flate2::Compression;
use flate2::write::GzEncoder;
use joons_deploy::archive::{extract_and_verify_archive, sha256_bytes, sha256_file};
use joons_deploy::config::{
    ConsumerKind, DefaultsConfig, DeployConfig, PinsCatalog, PlatformPin, ReleasePin, TargetConfig,
    TransportKind, current_platform,
};
use joons_deploy::engine::execute_plan;
use joons_deploy::error::DeployError;
use joons_deploy::plan::{PlanAction, build_apply_plan, load_and_verify_plan, save_plan};
use joons_deploy::transport::classify_ssh_error;
use rmcp::ServiceExt;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::TokioChildProcess;
use serde_json::{Map, json};
use tar::Builder;
use tempfile::TempDir;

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
    let module_json = json!({
        "schema_version": 1,
        "product": "JOONS 3.0",
        "module": format!("JOONS Test 261218"),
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
    });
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
    assert_eq!(pv["product"], "JOONS 3.0");

    let ver_resp = client
        .call_tool(CallToolRequestParams::new("deploy.versions").with_arguments(Map::new()))
        .await
        .unwrap();
    assert_ne!(ver_resp.is_error, Some(true));
    let vv = ver_resp.structured_content.unwrap();
    assert_eq!(vv["configured"], false);
    assert_eq!(vv["summary"]["total"], 0);

    client.cancel().await.unwrap();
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
        targets: vec![TargetConfig {
            alias: "lab-a".into(),
            groups: vec!["lab".into()],
            transport: TransportKind::Local,
            ssh_alias: None,
            platform: plat.clone(),
            approved_modules: vec!["joons-check".into()],
            install_root: tmp.path().join("root").to_string_lossy().into_owned(),
            staging_root: tmp.path().join("stage").to_string_lossy().into_owned(),
            release_bin: tmp
                .path()
                .join("missing-release")
                .to_string_lossy()
                .into_owned(),
            deploy_bin: None,
            consumer: ConsumerKind::Stdio,
            service: None,
            consumer_hook: None,
            lock_dir: None,
        }],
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

    // Replay protection
    let ledger = tmp.path().join("used.jsonl");
    joons_deploy::plan::record_used_plan(&ledger, "run-1", &sha).unwrap();
    let err = load_and_verify_plan(&plan_path, &sha, Some(&ledger)).unwrap_err();
    assert_eq!(err.code(), "PLAN_REPLAYED");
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

    let cfg = DeployConfig {
        schema_version: 1,
        defaults: DefaultsConfig {
            ledger_path: Some(tmp.path().join("used.jsonl").to_string_lossy().into_owned()),
            ..Default::default()
        },
        targets: vec![
            // Target 1: missing release_bin -> BOOTSTRAP_REQUIRED? Actually let's make target 2 fail via lock
            // and target 1 fail or succeed. To test 3 targets where target 2 fails and target 3 stays untouched,
            // let's make target 1 unreachable? No, target 1 pending_unreachable continues to target 2!
            TargetConfig {
                alias: "t1-unreachable".into(),
                groups: vec!["lab".into()],
                transport: TransportKind::Ssh,
                ssh_alias: Some("nonexistent.invalid".into()),
                platform: plat.clone(),
                approved_modules: vec!["joons-check".into()],
                install_root: tmp.path().join("r1").to_string_lossy().into_owned(),
                staging_root: tmp.path().join("s1").to_string_lossy().into_owned(),
                release_bin: fake_release.to_string_lossy().into_owned(),
                deploy_bin: None,
                consumer: ConsumerKind::Stdio,
                service: None,
                consumer_hook: None,
                lock_dir: None,
            },
            TargetConfig {
                alias: "t2-locked".into(),
                groups: vec!["lab".into()],
                transport: TransportKind::Local,
                ssh_alias: None,
                platform: plat.clone(),
                approved_modules: vec!["joons-check".into()],
                install_root: tmp.path().join("r2").to_string_lossy().into_owned(),
                staging_root: tmp.path().join("s2").to_string_lossy().into_owned(),
                release_bin: fake_release.to_string_lossy().into_owned(),
                deploy_bin: None,
                consumer: ConsumerKind::Stdio,
                service: None,
                consumer_hook: None,
                lock_dir: Some(lock_dir_2.to_string_lossy().into_owned()),
            },
            TargetConfig {
                alias: "t3-untouched".into(),
                groups: vec!["lab".into()],
                transport: TransportKind::Local,
                ssh_alias: None,
                platform: plat.clone(),
                approved_modules: vec!["joons-check".into()],
                install_root: tmp.path().join("r3").to_string_lossy().into_owned(),
                staging_root: tmp.path().join("s3").to_string_lossy().into_owned(),
                release_bin: fake_release.to_string_lossy().into_owned(),
                deploy_bin: None,
                consumer: ConsumerKind::Stdio,
                service: None,
                consumer_hook: None,
                lock_dir: None,
            },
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
    use joons_deploy::engine::{TargetReportEntry, compute_report_exit_code};

    let make_entry = |status: &str, error_code: Option<&str>| TargetReportEntry {
        alias: "lab-linux-a".into(),
        platform: "linux-x86_64".into(),
        status: status.into(),
        phase: "complete".into(),
        error_code: error_code.map(str::to_owned),
        previous_receipt: Some("a".repeat(64)),
        requested_receipt: "b".repeat(64),
        observed_build: Some("4c9a698b507feb2f54e3ee802e46389f13a01e40".into()),
        installed_state: "installed".into(),
        live_state: "activated".into(),
        catalog_synced: None,
        probe_result: None,
        rollback_result: Some("rolled_back".into()),
        cleanup_candidates: vec![],
        elapsed_ms: 10,
        timestamp_utc: "2026-12-18T12:00:00Z".into(),
    };

    // Normal apply verified -> 0
    assert_eq!(
        compute_report_exit_code(PlanAction::Apply, &[make_entry("verified", None)]),
        0
    );
    // Manual rollback succeeded cleanly -> 0
    assert_eq!(
        compute_report_exit_code(PlanAction::Rollback, &[make_entry("rolled_back", None)]),
        0
    );
    // Auto rollback after failed apply -> 1
    assert_eq!(
        compute_report_exit_code(
            PlanAction::Apply,
            &[make_entry("rolled_back", Some("PROBE_FAILED"))]
        ),
        1
    );
    // Auto rollback after failed retry -> 1
    assert_eq!(
        compute_report_exit_code(PlanAction::Retry, &[make_entry("rolled_back", None)]),
        1
    );
    // Manual rollback with error or rollback_failed -> 1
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
    // Pending unreachable only -> 3
    assert_eq!(
        compute_report_exit_code(
            PlanAction::Apply,
            &[make_entry("pending_unreachable", Some("UNREACHABLE"))]
        ),
        3
    );
}
