use std::io::{self, Read};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use serde_json::json;

use joons_deploy::config::TargetConfig;
use joons_deploy::config::{load_config, load_pins};
use joons_deploy::engine::{
    DeployReport, collect_previous_receipt_observations, collect_previous_receipts, execute_plan,
    query_target_version, query_targets_versions, resolve_verified_previous_receipts,
};
use joons_deploy::error::{DeployError, DeployResult};
use joons_deploy::mcp::serve_stdio;
use joons_deploy::plan::{
    PlanAction, build_apply_plan, build_rollback_plan, default_ledger_path, load_and_verify_plan,
    save_plan,
};
use joons_deploy::target::{TargetRequest, execute_target_request};
use joons_deploy::transport::check_prerequisites;
use joons_deploy::{BUILD_COMMIT, MODULE, PRODUCT, REVISION, SCHEMA_VERSION};

#[derive(Parser)]
#[command(name = "joons-deploy", version = REVISION, about = "JOONS 3.0 deployment coordinator")]
struct Cli {
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    #[arg(long, global = true)]
    pins: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the read-only MCP stdio server (deploy.plan, deploy.versions).
    Serve,

    /// Generate a reviewable deployment plan bound to exact SHA-256 digests.
    Plan {
        #[arg(long)]
        module: String,
        #[arg(long)]
        tag: String,
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        group: Option<String>,
        /// Compatibility flag. All targets are selected unless host or group narrows the selection.
        #[arg(long)]
        all: bool,
        #[arg(long)]
        archive: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        probe_remote: bool,
    },

    /// Inspect installed versions across configured targets.
    Versions {
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        group: Option<String>,
        /// Compatibility flag. All targets are selected unless host or group narrows the selection.
        #[arg(long)]
        all: bool,
        /// Compatibility flag. Versions always prints JSON.
        #[arg(long)]
        json: bool,
        #[arg(long)]
        probe_remote: bool,
    },

    /// Execute an operator-approved deployment plan.
    Apply {
        #[arg(long)]
        plan: PathBuf,
        #[arg(long)]
        confirm: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Create or execute a fresh retry plan for pending/failed targets from a prior report.
    Retry {
        #[arg(long)]
        report: PathBuf,
        #[arg(long)]
        pending: bool,
        #[arg(long)]
        failed: bool,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        plan: Option<PathBuf>,
        #[arg(long)]
        confirm: Option<String>,
        #[arg(long)]
        report_out: Option<PathBuf>,
        #[arg(long)]
        probe_remote: bool,
    },

    /// Create or execute a fresh rollback plan to a verified previous receipt slot.
    Rollback {
        #[arg(long)]
        host: String,
        #[arg(long)]
        module: String,
        #[arg(long)]
        receipt: String,
        #[arg(long)]
        repository: Option<String>,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        plan: Option<PathBuf>,
        #[arg(long)]
        confirm: Option<String>,
        #[arg(long)]
        report_out: Option<PathBuf>,
        #[arg(long)]
        probe_remote: bool,
    },

    /// Internal on-target execution endpoint reading a validated JSON request from stdin.
    #[command(hide = true, name = "target-exec")]
    TargetExec,
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(io::stderr)
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();
    match run(cli).await {
        Ok(code) => ExitCode::from(code as u8),
        Err(err) => {
            let payload = json!({
                "ok": false,
                "error_code": err.code(),
                "message": err.to_string(),
            });
            println!("{payload}");
            ExitCode::from(err.exit_code() as u8)
        }
    }
}

async fn run(cli: Cli) -> DeployResult<i32> {
    match cli.command {
        Commands::Serve => {
            serve_stdio(cli.config, cli.pins)
                .await
                .map_err(|e| DeployError::ExternalTool(e.to_string()))?;
            Ok(0)
        }
        Commands::TargetExec => {
            const MAX_TARGET_EXEC_BYTES: u64 = 1024 * 1024;
            let mut buf = Vec::new();
            io::stdin()
                .take(MAX_TARGET_EXEC_BYTES + 1)
                .read_to_end(&mut buf)?;
            if buf.len() as u64 > MAX_TARGET_EXEC_BYTES {
                return Err(DeployError::Input(
                    "target-exec JSON exceeds 1 MiB limit".to_string(),
                ));
            }
            let req: TargetRequest = serde_json::from_slice(&buf)
                .map_err(|e| DeployError::Input(format!("invalid target-exec JSON: {e}")))?;
            let resp = execute_target_request(req).await;
            println!(
                "{}",
                serde_json::to_string(&resp).map_err(|e| DeployError::Input(e.to_string()))?
            );
            Ok(0)
        }
        Commands::Versions {
            host,
            group,
            all: _,
            json: _,
            probe_remote,
        } => {
            let cfg = load_config(cli.config.as_deref())?
                .ok_or_else(|| DeployError::Config("no joons-deploy.toml found".into()))?;
            let selected = cfg.select_targets(host.as_deref(), group.as_deref())?;
            let mut rows = Vec::with_capacity(selected.len());
            let probed = query_targets_versions(&cfg, &selected, probe_remote).await;
            for (t, (receipt, commit, state)) in selected.into_iter().zip(probed) {
                rows.push(json!({
                    "alias": t.alias,
                    "platform": t.platform,
                    "groups": t.groups,
                    "consumer": t.consumer,
                    "active_receipt": receipt,
                    "active_commit": commit,
                    "state": state,
                }));
            }
            let configured = !rows.is_empty();
            let out = json!({
                "schema_version": SCHEMA_VERSION,
                "product": PRODUCT,
                "module": MODULE,
                "revision": REVISION,
                "build_commit": BUILD_COMMIT,
                "configured": configured,
                "status": if configured { "configured" } else { "not_configured" },
                "targets": rows,
            });
            println!("{}", serde_json::to_string_pretty(&out).unwrap());
            Ok(0)
        }
        Commands::Plan {
            module,
            tag,
            host,
            group,
            all: _,
            archive,
            out,
            probe_remote,
        } => {
            let cfg = load_config(cli.config.as_deref())?
                .ok_or_else(|| DeployError::Config("no joons-deploy.toml found".into()))?;
            let pins = load_pins(cli.pins.as_deref())?
                .ok_or_else(|| DeployError::Config("no trusted pins.toml found".into()))?;
            let selected = cfg.select_targets(host.as_deref(), group.as_deref())?;
            let prev = collect_previous_receipts(&cfg, &selected, probe_remote).await;
            let plan = build_apply_plan(
                &cfg,
                &pins,
                &module,
                &tag,
                &selected,
                &prev,
                archive.as_deref(),
                PlanAction::Apply,
            )?;
            let plan_sha256 = save_plan(&out, &plan)?;
            let summary = json!({
                "ok": true,
                "run_id": plan.run_id,
                "plan_path": out,
                "plan_sha256": plan_sha256,
                "expires_at_utc": plan.expires_at_utc,
                "targets": plan.targets.iter().map(|t| &t.alias).collect::<Vec<_>>(),
                "prerequisites": check_prerequisites(),
            });
            println!("{}", serde_json::to_string_pretty(&summary).unwrap());
            Ok(0)
        }
        Commands::Apply { plan, confirm, out } => {
            let cfg = load_config(cli.config.as_deref())?
                .ok_or_else(|| DeployError::Config("no joons-deploy.toml found".into()))?;
            let pins = load_pins(cli.pins.as_deref())?;
            let ledger = default_ledger_path(&cfg);
            let (loaded, sha) = load_and_verify_plan(&plan, &confirm, ledger.as_deref())?;
            let report = execute_plan(&cfg, pins.as_ref(), &loaded, &sha).await?;
            finalize_and_print_report(report, out.as_deref())
        }
        Commands::Retry {
            report,
            pending,
            failed,
            out,
            plan,
            confirm,
            report_out,
            probe_remote,
        } => {
            let cfg = load_config(cli.config.as_deref())?
                .ok_or_else(|| DeployError::Config("no joons-deploy.toml found".into()))?;
            let pins = load_pins(cli.pins.as_deref())?
                .ok_or_else(|| DeployError::Config("no trusted pins.toml found".into()))?;

            if let (Some(plan_path), Some(confirm_sha)) = (plan, confirm) {
                let ledger = default_ledger_path(&cfg);
                let (loaded, sha) =
                    load_and_verify_plan(&plan_path, &confirm_sha, ledger.as_deref())?;
                if loaded.action != PlanAction::Retry {
                    return Err(DeployError::Input(
                        "supplied plan is not a retry plan".into(),
                    ));
                }
                let rep = execute_plan(&cfg, Some(&pins), &loaded, &sha).await?;
                return finalize_and_print_report(rep, report_out.as_deref());
            }

            let prior: DeployReport = serde_json::from_slice(&std::fs::read(&report)?)
                .map_err(|_| DeployError::Input("invalid prior report JSON".into()))?;
            let include_pending = pending || !failed;
            let include_failed = failed || !pending;
            let retry_aliases: Vec<&str> = prior
                .results
                .iter()
                .filter(|r| {
                    let rollback_ok = prior.action == PlanAction::Rollback
                        && r.status == "rolled_back"
                        && r.error_code.is_none();
                    (include_pending && r.status == "pending_unreachable")
                        || (include_failed
                            && !rollback_ok
                            && !matches!(
                                r.status.as_str(),
                                "verified" | "unchanged" | "pending_unreachable"
                            ))
                })
                .map(|r| r.alias.as_str())
                .collect();

            if retry_aliases.is_empty() {
                return Err(DeployError::Input(
                    "no matching targets to retry in report".into(),
                ));
            }
            let (selected, missing_aliases) = resolve_retry_targets(&cfg.targets, &retry_aliases)?;
            let observations =
                collect_previous_receipt_observations(&cfg, &selected, probe_remote).await;
            let prev = resolve_verified_previous_receipts(&selected, &observations)?;
            let retry_plan = build_apply_plan(
                &cfg,
                &pins,
                &prior.target_module,
                &prior.tag,
                &selected,
                &prev,
                None,
                PlanAction::Retry,
            )?;
            let out_path = out.ok_or_else(|| {
                DeployError::Input(
                    "retry requires --out <new-plan.json> to produce a reviewable plan first"
                        .into(),
                )
            })?;
            let sha = save_plan(&out_path, &retry_plan)?;
            let prior_receipts: std::collections::HashMap<&str, &str> = prior
                .results
                .iter()
                .map(|r| (r.alias.as_str(), r.requested_receipt.as_str()))
                .collect();
            let changed_targets: Vec<&str> = retry_plan
                .targets
                .iter()
                .filter(|t| {
                    prior_receipts.get(t.alias.as_str()) != Some(&t.receipt_sha256.as_str())
                })
                .map(|t| t.alias.as_str())
                .collect();
            let mut summary = json!({
                "ok": true,
                "action": "retry",
                "retry_status": if changed_targets.is_empty() { "same_target_retry" } else { "new_target_plan" },
                "retry_receipt_match": changed_targets.is_empty(),
                "run_id": retry_plan.run_id,
                "plan_path": out_path,
                "plan_sha256": sha,
                "targets": retry_plan.targets.iter().map(|t| &t.alias).collect::<Vec<_>>(),
            });
            if !changed_targets.is_empty() {
                let warn_msg = format!(
                    "target receipt changed for retry target(s) (treat as new target plan/approval): {}",
                    changed_targets.join(", ")
                );
                eprintln!("warning: {warn_msg}");
                summary["changed_targets"] = json!(changed_targets);
                summary["warning"] = json!(warn_msg);
            }
            if !missing_aliases.is_empty() {
                let warn_msg = format!(
                    "some prior retry target(s) were not found in current inventory and were omitted: {}",
                    missing_aliases.join(", ")
                );
                eprintln!("warning: {warn_msg}");
                summary["missing_targets"] = json!(missing_aliases);
                summary["warning"] = json!(warn_msg);
            }
            println!("{}", serde_json::to_string_pretty(&summary).unwrap());
            Ok(0)
        }
        Commands::Rollback {
            host,
            module,
            receipt,
            repository,
            out,
            plan,
            confirm,
            report_out,
            probe_remote,
        } => {
            let cfg = load_config(cli.config.as_deref())?
                .ok_or_else(|| DeployError::Config("no joons-deploy.toml found".into()))?;

            if let (Some(plan_path), Some(confirm_sha)) = (plan, confirm) {
                let ledger = default_ledger_path(&cfg);
                let (loaded, sha) =
                    load_and_verify_plan(&plan_path, &confirm_sha, ledger.as_deref())?;
                if loaded.action != PlanAction::Rollback {
                    return Err(DeployError::Input(
                        "supplied plan is not a rollback plan".into(),
                    ));
                }
                if let Some(pt) = loaded.targets.first()
                    && (pt.alias != host || loaded.module != module || pt.receipt_sha256 != receipt)
                {
                    return Err(DeployError::Input(format!(
                        "rollback CLI arguments (host={host}, module={module}, receipt={receipt}) do not match approved plan (host={}, module={}, receipt={})",
                        pt.alias, loaded.module, pt.receipt_sha256
                    )));
                }
                let rep = execute_plan(&cfg, None, &loaded, &sha).await?;
                return finalize_and_print_report(rep, report_out.as_deref());
            }

            let target = cfg
                .targets
                .iter()
                .find(|t| t.alias == host)
                .ok_or_else(|| DeployError::Input(format!("unknown target alias '{host}'")))?;
            let (current_receipt, _, _) = query_target_version(&cfg, target, probe_remote).await;
            let repo = repository.unwrap_or_else(|| format!("dbdefault/{module}"));
            let rb_plan =
                build_rollback_plan(&cfg, target, &module, &repo, &receipt, current_receipt)?;
            let out_path = out.ok_or_else(|| {
                DeployError::Input(
                    "rollback requires --out <rollback-plan.json> to produce a reviewable plan first"
                        .into(),
                )
            })?;
            let sha = save_plan(&out_path, &rb_plan)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "action": "rollback",
                    "run_id": rb_plan.run_id,
                    "plan_path": out_path,
                    "plan_sha256": sha,
                    "target": host,
                    "target_receipt": receipt,
                }))
                .unwrap()
            );
            Ok(0)
        }
    }
}

fn finalize_report_output(
    mut report: DeployReport,
    out: Option<&std::path::Path>,
) -> DeployResult<(String, i32)> {
    let mut exit_code = report.exit_code;
    if let Some(out_path) = out {
        let json_bytes =
            serde_json::to_vec_pretty(&report).map_err(|e| DeployError::Input(e.to_string()))?;
        if let Err(io_err) = std::fs::write(out_path, &json_bytes) {
            let msg = format!(
                "failed to save report to '{}': {io_err} (execution already completed; inspect execution results instead of blindly re-running deploy)",
                out_path.display()
            );
            eprintln!("warning: {msg}");
            report.report_saved = Some(false);
            report.report_write_error = Some(msg);
            if exit_code == 0 {
                exit_code = 1;
            }
        }
    }
    let final_json =
        serde_json::to_string_pretty(&report).map_err(|e| DeployError::Input(e.to_string()))?;
    Ok((final_json, exit_code))
}

fn finalize_and_print_report(
    report: DeployReport,
    out: Option<&std::path::Path>,
) -> DeployResult<i32> {
    let (final_json, exit_code) = finalize_report_output(report, out)?;
    println!("{final_json}");
    Ok(exit_code)
}

#[test]
fn compatibility_flags_never_widen_a_selection() {
    let cfg: joons_deploy::config::DeployConfig =
        toml::from_str(include_str!("../fixtures/joons-deploy.toml")).unwrap();
    for command in ["versions", "plan"] {
        for compatibility in [false, true] {
            for (selection, count) in [
                (&[][..], 2),
                (&["--host", "lab-linux-a"][..], 1),
                (&["--group", "windows"][..], 1),
                (&["--host", "lab-linux-a", "--group", "linux"][..], 1),
            ] {
                let mut args = vec!["joons-deploy", command];
                if command == "plan" {
                    args.extend(["--module", "test", "--tag", "test", "--out", "test.json"]);
                } else if compatibility {
                    args.push("--json");
                }
                if compatibility {
                    args.push("--all");
                }
                args.extend_from_slice(selection);
                let (host, group) = match Cli::try_parse_from(args).unwrap().command {
                    Commands::Plan { host, group, .. } | Commands::Versions { host, group, .. } => {
                        (host, group)
                    }
                    _ => unreachable!(),
                };
                let selected = cfg
                    .select_targets(host.as_deref(), group.as_deref())
                    .unwrap();
                assert_eq!(selected.len(), count);
                if let Some(alias) = host {
                    assert_eq!(selected[0].alias, alias);
                }
            }
        }
    }
    assert!(
        cfg.select_targets(Some("lab-linux-a"), Some("windows"))
            .is_err()
    );
}

#[cfg(test)]
mod report_output_tests {
    use super::*;
    use joons_deploy::engine::TargetReportEntry;
    use joons_deploy::plan::PlanAction;

    #[test]
    fn report_includes_source_ref_archive_hash_and_revision_semantics() {
        let rep = sample_report();
        let val = serde_json::to_value(&rep).unwrap();
        assert_eq!(
            val["target_source_ref"],
            "dbdefault/joons-check@0123456789abcdef0123456789abcdef01234567"
        );
        assert!(
            val["revision_note"]
                .as_str()
                .unwrap_or("")
                .contains("repo@source_sha")
        );
        assert_eq!(val["results"][0]["archive_sha256"], "b".repeat(64));
    }

    fn sample_report() -> DeployReport {
        DeployReport {
            schema_version: 1,
            product: "JOONS 3.0".into(),
            module: "JOONS Deploy".into(),
            revision: "261218".into(),
            build_commit: "test".into(),
            run_id: "run-report-save-test".into(),
            plan_sha256: "0".repeat(64),
            action: PlanAction::Apply,
            target_module: "joons-check".into(),
            target_repository: Some("dbdefault/joons-check".into()),
            target_source_commit: Some("0123456789abcdef0123456789abcdef01234567".into()),
            target_source_ref: Some("dbdefault/joons-check@0123456789abcdef0123456789abcdef01234567".into()),
            revision_note: Some("revision is the static module series label; source provenance is bound by target_source_ref (repo@source_sha), requested_receipt, archive_sha256, and observed_build.".into()),
            tag: "261221-test".into(),
            timestamp_utc: "2026-12-21T00:00:00Z".into(),
            exit_code: 0,
            results: vec![TargetReportEntry {
                alias: "seattle-check".into(),
                platform: "linux-x86_64".into(),
                status: "verified".into(),
                phase: "complete".into(),
                error_code: None,
                detail: None,
                previous_receipt: None,
                requested_receipt: "a".repeat(64),
                archive_sha256: Some("b".repeat(64)),
                observed_build: Some("abc1234".into()),
                installed_state: "installed".into(),
                live_state: "activated".into(),
                catalog_synced: None,
                probe_result: None,
                rollback_result: None,
                cleanup_candidates: Vec::new(),
                cleanup_error: None,
                elapsed_ms: 12,
                timestamp_utc: "2026-12-21T00:00:00Z".into(),
            }],
            report_saved: None,
            report_write_error: None,
            ledger_finalized: None,
            ledger_error: None,
        }
    }

    #[test]
    fn report_write_failure_preserves_execution_results() {
        let dir = tempfile::tempdir().unwrap();
        let bad_path = dir.path().join("missing_parent_dir").join("report.json");
        let (out_json, code) = finalize_report_output(sample_report(), Some(&bad_path)).unwrap();
        assert_eq!(code, 1, "write failure should surface non-zero exit code");
        let parsed: serde_json::Value = serde_json::from_str(&out_json).unwrap();
        assert_eq!(parsed["run_id"], "run-report-save-test");
        assert_eq!(parsed["results"][0]["alias"], "seattle-check");
        assert_eq!(parsed["results"][0]["status"], "verified");
        assert_eq!(parsed["report_saved"], false);
        assert!(
            parsed["report_write_error"]
                .as_str()
                .unwrap()
                .contains("execution already completed")
        );
    }

    #[test]
    fn report_write_success_keeps_clean_exit_and_writes_file() {
        let dir = tempfile::tempdir().unwrap();
        let ok_path = dir.path().join("report.json");
        let (out_json, code) = finalize_report_output(sample_report(), Some(&ok_path)).unwrap();
        assert_eq!(code, 0);
        assert!(ok_path.is_file());
        let parsed: serde_json::Value = serde_json::from_str(&out_json).unwrap();
        assert!(parsed.get("report_saved").is_none());
        assert!(parsed.get("report_write_error").is_none());
    }
}

fn resolve_retry_targets<'a>(
    inventory: &'a [TargetConfig],
    retry_aliases: &[&str],
) -> DeployResult<(Vec<&'a TargetConfig>, Vec<String>)> {
    let selected: Vec<&'a TargetConfig> = inventory
        .iter()
        .filter(|t| retry_aliases.contains(&t.alias.as_str()))
        .collect();
    let mut missing = Vec::new();
    for alias in retry_aliases {
        if !inventory.iter().any(|t| t.alias == *alias) && !missing.iter().any(|m| m == alias) {
            missing.push((*alias).to_owned());
        }
    }
    if selected.is_empty() {
        return Err(DeployError::Input(format!(
            "no retry targets remain in current inventory (missing from config: {})",
            missing.join(", ")
        )));
    }
    Ok((selected, missing))
}

#[cfg(test)]
mod retry_target_tests {
    use super::*;
    use joons_deploy::config::{ConsumerKind, TransportKind};

    fn make_target(alias: &str) -> TargetConfig {
        TargetConfig {
            alias: alias.into(),
            platform: "linux-x86_64".into(),
            transport: TransportKind::Local,
            groups: vec![],
            ssh_alias: None,
            ssh_host: None,
            ssh_user: None,
            ssh_port: None,
            ssh_host_key: None,
            ssh_known_hosts: None,
            install_root: "/tmp/slots".into(),
            staging_root: "/tmp/stage".into(),
            release_bin: "/usr/local/bin/joons-release".into(),
            deploy_bin: None,
            launcher_dir: None,
            lock_dir: None,
            approved_modules: vec!["joons-deploy".into()],
            consumer: ConsumerKind::Stdio,
            service: None,
            consumer_hook: None,
            direct_sha256: None,
        }
    }

    #[test]
    fn retry_errors_when_all_prior_targets_missing_from_inventory() {
        let inv = vec![make_target("renamed-node")];
        let err = resolve_retry_targets(&inv, &["old-node-a", "old-node-b"])
            .expect_err("empty intersection must not succeed");
        assert!(matches!(err, DeployError::Input(_)));
        assert!(err.to_string().contains("old-node-a"));
        assert!(err.to_string().contains("old-node-b"));
    }

    #[test]
    fn retry_reports_partial_missing_targets_alongside_remaining() {
        let inv = vec![make_target("node-a"), make_target("node-c")];
        let (selected, missing) =
            resolve_retry_targets(&inv, &["node-a", "gone-node"]).expect("partial match ok");
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].alias, "node-a");
        assert_eq!(missing, vec!["gone-node".to_owned()]);
    }
}
