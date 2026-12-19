use std::io::{self, Read};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use serde_json::json;

use joons_deploy::config::{load_config, load_pins};
use joons_deploy::engine::{
    DeployReport, collect_previous_receipts, execute_plan, query_target_version,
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
        #[arg(long)]
        all: bool,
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
            let mut buf = Vec::new();
            io::stdin().read_to_end(&mut buf)?;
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
            all,
            json: _,
            probe_remote,
        } => {
            let cfg = load_config(cli.config.as_deref())?
                .ok_or_else(|| DeployError::Config("no joons-deploy.toml found".into()))?;
            let selected = cfg.select_targets(host.as_deref(), group.as_deref(), all)?;
            let mut rows = Vec::with_capacity(selected.len());
            for t in selected {
                let (receipt, commit, state) = query_target_version(&cfg, t, probe_remote).await;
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
            all,
            archive,
            out,
            probe_remote,
        } => {
            let cfg = load_config(cli.config.as_deref())?
                .ok_or_else(|| DeployError::Config("no joons-deploy.toml found".into()))?;
            let pins = load_pins(cli.pins.as_deref())?
                .ok_or_else(|| DeployError::Config("no trusted pins.toml found".into()))?;
            let selected = cfg.select_targets(host.as_deref(), group.as_deref(), all)?;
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
            let json_bytes = serde_json::to_vec_pretty(&report)
                .map_err(|e| DeployError::Input(e.to_string()))?;
            if let Some(out_path) = out {
                std::fs::write(&out_path, &json_bytes)?;
            }
            println!("{}", String::from_utf8_lossy(&json_bytes));
            Ok(report.exit_code)
        }
        Commands::Retry {
            report,
            pending,
            failed,
            out,
            plan,
            confirm,
            report_out,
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
                let bytes = serde_json::to_vec_pretty(&rep).unwrap();
                if let Some(ro) = report_out {
                    std::fs::write(&ro, &bytes)?;
                }
                println!("{}", String::from_utf8_lossy(&bytes));
                return Ok(rep.exit_code);
            }

            let prior: DeployReport = serde_json::from_slice(&std::fs::read(&report)?)
                .map_err(|_| DeployError::Input("invalid prior report JSON".into()))?;
            let include_pending = pending || !failed;
            let include_failed = failed || !pending;
            let retry_aliases: Vec<&str> = prior
                .results
                .iter()
                .filter(|r| {
                    (include_pending && r.status == "pending_unreachable")
                        || (include_failed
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
            let selected: Vec<_> = cfg
                .targets
                .iter()
                .filter(|t| retry_aliases.contains(&t.alias.as_str()))
                .collect();
            let prev = collect_previous_receipts(&cfg, &selected, false).await;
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
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "action": "retry",
                    "run_id": retry_plan.run_id,
                    "plan_path": out_path,
                    "plan_sha256": sha,
                    "targets": retry_plan.targets.iter().map(|t| &t.alias).collect::<Vec<_>>(),
                }))
                .unwrap()
            );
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
                let rep = execute_plan(&cfg, None, &loaded, &sha).await?;
                let bytes = serde_json::to_vec_pretty(&rep).unwrap();
                if let Some(ro) = report_out {
                    std::fs::write(&ro, &bytes)?;
                }
                println!("{}", String::from_utf8_lossy(&bytes));
                return Ok(rep.exit_code);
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
