# JOONS Deploy maintainer manual

This manual covers source revision 261218 and schema version 1. Read [AGENTS.md](AGENTS.md) and [README.md](README.md). Commands are examples, not evidence of an executed deployment. Do not place real hosts, addresses, credentials or private inventories in tracked documentation or fixtures.

## Architecture and ownership

[src/main.rs](src/main.rs) defines CLI arguments and JSON error handling; [src/config.rs](src/config.rs) loads inventory and independent pins; [src/plan.rs](src/plan.rs) builds and verifies plans; [src/engine.rs](src/engine.rs) coordinates execution and reports. [src/archive.rs](src/archive.rs) handles archive verification, [src/transport.rs](src/transport.rs) transport, [src/target.rs](src/target.rs) target requests, [src/probe.rs](src/probe.rs) MCP probes, and [src/mcp.rs](src/mcp.rs) the read-only surface.

Developer owns detailed MCP contracts; Release owns local CI, receipts, slots, pointers, locking and launcher generation. Deploy coordinates one target at a time and delegates local verify/apply/start to a trusted target-side Release. It does not publish or replace Release's slot management. The [module manifest](module.json) and [contract suite](deploy.contract.json) describe this module's own surface.

## Setup and input/output

Build prerequisites are Rust edition 2024, Cargo and a native linker. Controller operations use `ssh` and `scp`/`sftp`; `gh` is needed for GitHub downloads and `minisign` for signed releases. Remote targets need OpenSSH Server and independently bootstrapped trusted Deploy and Release binaries. Current published Linux packages require glibc 2.39 or newer. SSH uses batch mode, strict host-key checking and no agent forwarding. Inventory and independently trusted pins belong outside public repositories; [synthetic inventory](fixtures/joons-deploy.toml) and [synthetic pins](fixtures/pins.toml) show version 1 structures, not real deployment credentials.

`--config PATH` and `--pins PATH` are global options. `plan` takes module, tag, target selection (`--host`, `--group` or `--all`) and `--out`; it can take `--archive` and `--probe-remote`. It creates a reviewable plan bound to archive and receipt pins. `versions` supports target selection and optional `--probe-remote`. Errors print JSON with `ok: false`, `error_code` and `message`. Exit 0 means the command completed (`versions` can contain unqueried rows and `plan` only creates a plan). Check per-target verification results and receipts before reporting a successful deployment; 1 means hard/verification/rollback failure or unknown post-switch state; 2 means input or configuration error; 3 means only pre-change `pending_unreachable` targets remain.

`serve` runs a stdio MCP server. `deploy.plan` and `deploy.versions` accept `{}` and provide sanitized local previews without remote calls or writes. No targets configured yields `configured: false`, `status: "not_configured"`, warning and empty list; this is not evidence that no targets exist elsewhere. The CLI's optional remote probes are distinct from these MCP calls.

## Safe synthetic walkthrough

Read the two fixture files and inspect their aliases, target platforms, approved module list and independent per-platform pins. They are synthetic examples, not proof of reachable hosts or valid current releases. With a previously built trusted binary, start `joons-deploy serve` under an MCP client using an unconfigured environment and call `deploy.plan` and `deploy.versions` with `{}`; inspect the unconfigured result above. Do not enable remote probing or run apply against fixture hostnames. This exercises only local read-only MCP behavior, not archive validation or deployment.

For an authorized operator workflow, review actual private configuration and pins, then examples from the README are:

```sh
joons-deploy plan --module joons-check --tag 261218-4c9a698 --group lab --out plan.json
joons-deploy versions --group lab --json
joons-deploy apply --plan plan.json --confirm <plan-sha256> --out report.json
```

The names and tag are examples, not instructions to contact a real host. Plan creation writes an output file; `apply` mutates targets and requires the exact approved plan digest. Do not confuse the plan digest with an archive or receipt pin.

## Failure matrix

| Symptom | Investigation |
|---|---|
| `not_configured` | Inspect the intended config location and selected inventory; do not interpret an empty list as a global inventory. |
| Exit 2 | Inspect structured error, config/pins schema version, required flags, target selection and approved module. |
| Signature or digest failure | Verify independent trusted pins, archive and signature/key configuration; required signatures never downgrade to unsigned. |
| Unreachable before change, exit 3 | Inspect target transport and host-key setup; preserve report for a fresh pending retry plan. |
| Exit 1 or unknown post-switch state | Stop rollout, inspect per-target report and Release history/current state; do not assume rollback succeeded. |
| Live probe fails | Compare actual target catalog, annotations, server configuration and Release activation; isolated contract results are not live verification. |
| Claim rejected or destination changed | Claims are single-use even after failure; regenerate a plan after destination, host identity, install path or consumer changes. |

## Upgrade, rollback and verification

Apply, retry and rollback are operator-only CLI operations, each execution bound to an exact plan digest. Retry first creates a fresh plan from a report (`retry --report report.json --pending --out retry-plan.json`), then executes with that plan and its confirmation. Rollback similarly creates a plan for a verified previous receipt and executes it with the digest; see the exact two-stage examples in the README. Keep the trusted previous receipt and compatible slot available. Cleanup is limited to the current staging run and refuses linked directories. An interrupted or failed rollout needs target-specific evidence, not an assumption that every host is on the same version.

The shared version 1 mixed manifest supports metadata-only mutation entries; unknown version 1 modules need an explicit probe allowlist. The earlier version 2 parser remains available. Use compatible Developer and Release builds: older checkers reject the extended manifest. `JOONS_CONTRACT_PROBE=1` is an isolated probe, not certification of live OAuth.

For an actual source repair, reproduce and trace the error first. [AGENTS.md](AGENTS.md) specifies formatting, Clippy, locked release tests and build, a Developer contract check and Release CI; the latter also packages and tests activation locally. Execute these only when authorized, and report exact commands, revision, target, outcomes and live checks not performed.

## Complete CLI reference

The parser is `Cli`/`Commands` in [src/main.rs](src/main.rs). Global `--config PATH` and `--pins PATH` select files. Square brackets mean optional; placeholders are not real hosts, artifacts or approvals.

```text
joons-deploy [--config PATH] [--pins PATH] serve
joons-deploy [--config PATH] [--pins PATH] plan --module NAME --tag TAG [--host ALIAS] [--group GROUP] [--all] [--archive PATH] --out PATH [--probe-remote]
joons-deploy [--config PATH] [--pins PATH] versions [--host ALIAS] [--group GROUP] [--all] [--json] [--probe-remote]
joons-deploy [--config PATH] [--pins PATH] apply --plan PATH --confirm PLAN_SHA256 [--out REPORT]
joons-deploy [--config PATH] [--pins PATH] retry --report REPORT [--pending] [--failed] [--out NEW_PLAN] [--plan PLAN] [--confirm PLAN_SHA256] [--report-out REPORT]
joons-deploy [--config PATH] [--pins PATH] rollback --host ALIAS --module NAME --receipt PREVIOUS_RECEIPT [--repository OWNER/REPO] [--out NEW_PLAN] [--plan PLAN] [--confirm PLAN_SHA256] [--report-out REPORT] [--probe-remote]
```

`target-exec` is a hidden internal endpoint reading a validated JSON request from stdin, not an operator shortcut. For retry and rollback the code enters execution only when both `--plan` and `--confirm` are present; otherwise it creates a plan and requires `--out`. Retry defaults to selecting both pending and failed if neither flag is specified; `--pending` and `--failed` restrict selection, and no matches returns an input error. Retry execution checks that the supplied plan is a retry plan; rollback execution likewise requires a rollback plan. Rollback plan creation defaults the repository to `dbdefault/<module>` if omitted.

`versions --json` is accepted, but current code prints JSON regardless of that flag. Without `--probe-remote`, SSH targets show `remote_unprobed`; an absent value is not a verified remote state. In `plan`, `--probe-remote` permits collecting prior remote receipts, whereas plan creation itself writes `--out` and prints `ok`, `run_id`, `plan_path`, `plan_sha256`, `expires_at_utc`, target aliases and prerequisite summary. A plan is not an activation.

## Complete MCP contract and synthetic examples

[src/mcp.rs](src/mcp.rs) defines exactly two read-only tools, with input and output schemas under [schema](schema):

| ID | Accepted optional properties | Result |
|---|---|---|
| `deploy.plan` | `module`, `tag`, `group`, `host` strings | Sanitized preview: requested module/tag, selected target aliases, platform, groups, consumer, pin/eligibility/reason, prerequisite summary and warnings. |
| `deploy.versions` | `group`, `host`, `module` strings | Target summaries, active receipt/commit when locally inspectable, state, counts and warnings. SSH targets are `remote_unprobed`; no remote call. |

Both reject unknown fields. MCP calls are structured tool calls, not CLI commands; in particular the preview does not write an approved plan file or authorize apply.

Worked unconfigured case: start the trusted server with no discovered inventory and call `deploy.versions` with `{}`. The expected structured response contains these fields (this is a subset; identity/build fields and warning text are also present):

```json
{"schema_version":1,"configured":false,"status":"not_configured","targets":[],"summary":{"total":0,"installed":0,"uninstalled":0,"unknown":0}}
```

The warning says the empty list does not mean zero targets exist. Calling `deploy.plan` with `{}` in the same situation yields `configured:false`, `status:"not_configured"`, `action:"preview"`, `requested_module:null`, `requested_tag:null`, `targets:[]`, prerequisite results and a warning. Actual build commit and prerequisite booleans vary. These are source-derived expectations, not a recorded run.

Another synthetic case: using the checked-in inventory and pins with an MCP client, request `deploy.plan` with `{"module":"joons-check","tag":"261218-4c9a698","host":"lab-linux-a"}`. For those fixture files, the selected target is approved and has a Linux pin, so its preview contains `alias:"lab-linux-a"`, `platform:"linux-x86_64"`, `pinned:true`, `eligible:true`, and `reason:null`. This is a local preview only; fixture hashes and aliases do not establish a real package or reachable host. No remote connection is necessary.

## Evidence → source → fix → regression

| Evidence | Affected symbol and cause | Repair and authorized regression |
|---|---|---|
| `CONFIG_ERROR` and unsupported schema | `load_config` / validation in [src/config.rs](src/config.rs); only schema 1 accepted. | Correct the intended private config after review. Use a synthetic schema-1 fixture and assert unsupported versions still fail. |
| `PIN_MISMATCH` or `SIGNATURE_INVALID` | Plan pin checks in [src/plan.rs](src/plan.rs), archive validation in [src/archive.rs](src/archive.rs). | Recover the expected artifact and independent trusted pin/key; never turn off required signatures to pass. Verify good and tampered synthetic artifacts. |
| `PLAN_MODIFIED`, `PLAN_EXPIRED`, `PLAN_REPLAYED` | `load_and_verify_plan`, claim functions in [src/plan.rs](src/plan.rs). | Inspect plan bytes, expiry and single-use ledger; generate and approve a fresh plan when needed. Confirm a changed digest and reused claim remain rejected. |
| `TARGET_CHANGED` or `STALE_TARGET_STATE` | Target bindings in `execute_plan` / [src/plan.rs](src/plan.rs), target execution in [src/target.rs](src/target.rs). | Compare approved target identity, paths and actual prior state. Regenerate and review a plan; check changed bindings still fail before effects. |
| `SSH_HOST_KEY_FAILED` or `SSH_AUTH_FAILED` | [src/transport.rs](src/transport.rs), `DeployError` in [src/error.rs](src/error.rs). | Diagnose trusted host identity or authorized noninteractive authentication; do not relax strict checking. Repeat a safe transport check only after approved correction. |
| `BOOTSTRAP_REQUIRED`, `RELEASE_VERIFY_FAILED`, `RELEASE_APPLY_FAILED` | [src/target.rs](src/target.rs) delegates to target-side Release. | Inspect independently trusted target binaries, package, receipt and Release error; repair the responsible component. Recheck with isolated synthetic target before an approved live operation. |
| `PROBE_FAILED`, `ROLLBACK_FAILED`, `DISCONNECT_AFTER_SWITCH` | Target/live probe path in [src/target.rs](src/target.rs) and [src/probe.rs](src/probe.rs). | Stop rollout and determine actual active receipt and client state. Do not claim rollback based on a requested rollback; verify a restored slot and live tool calls. |
| `pending_unreachable`, exit 3 | `execute_plan` and `compute_report_exit_code` in [src/engine.rs](src/engine.rs). | Diagnose pre-change reachability; create a fresh pending retry plan from the report. Regression: synthetic unreachable target must remain pending, not falsely verified. |

## Rollout, retry and rollback cases

`execute_plan` validates pins and bound target configuration before atomically claiming a plan. A claim is single-use even after failure. Targets run sequentially. An unreachable pre-change target is recorded as `pending_unreachable` and does not by itself halt later targets; a hard failure halts later targets as `skipped_after_failure`. Examine each result's `status`, `phase`, `error_code`, previous/requested receipts, installed/live states, probe and rollback results. A report exit 0 means verified/unchanged, or a successful explicit rollback; exit 3 means pending without a harder failure; other statuses cause exit 1.

Worked operator-only recovery, using synthetic names and placeholders:

```sh
joons-deploy retry --report report.json --pending --out retry-plan.json
joons-deploy retry --report report.json --pending --plan retry-plan.json --confirm <retry-plan-sha256> --report-out retry-report.json
joons-deploy rollback --host lab-linux-a --module joons-check --receipt <previous-receipt> --out rollback-plan.json
joons-deploy rollback --host lab-linux-a --module joons-check --receipt <previous-receipt> --plan rollback-plan.json --confirm <rollback-plan-sha256> --report-out rollback-report.json
```

Review each newly generated plan and approve its exact digest before executing; these examples are not approvals. If a connection drops after activation, installed state can be unknown: inspect the target and Release pointer/receipt and live consumer before planning any recovery. If rollback fails, or its report says unknown, stop and preserve evidence rather than retrying the same claimed plan. Release is responsible for slot-level restore; Deploy's report and live probe determine the coordinator's observed outcome. Reconnect consumers and compare the intended receipt and actual live MCP behavior before proceeding to the next host.

## Dependencies and repair handoff

[Cargo.toml](Cargo.toml) pins `rmcp` 3.16.0 and lists `clap`, `serde`, `tokio`, `toml`, `jsonschema`, `sha2`, `tar`, `zip`, `flate2`, `tempfile`, `time`, `tracing` and `thiserror`. OpenSSH and optional GitHub CLI/Minisign are external; target Release and Deploy are separately bootstrapped. `systemd` or WinSW may restart an existing persistent service when configured; Deploy does not install one. Strict host-key checks and required signature verification are boundaries, not repair obstacles to disable.

When the defect is a module response, hand off to that module and its Developer contract. If receipt, slot, launcher or local activation fails, inspect Release. If the coordinator's plan, target binding, transport or reporting is wrong, repair Deploy. After an approved repair, [tests/deploy_integration.rs](tests/deploy_integration.rs), the Developer suite, Release CI and finally an explicitly authorized live target check cover different layers; none alone proves all layers healthy.

## GitHub branch, review, evidence and revert

For an authorized change, create a separate GitHub branch from the intended base, edit the scoped files, review the diff and commit with `[skip ci]` as [AGENTS.md](AGENTS.md) specifies. Open a pull request against that base and explain any changes to plans, target identity, pins or operator boundaries. Obtain the required review and authorization before merge; a source PR does not authorize deployment.

Inspect the PR Checks and conversation for the actual checked commit, names, logs and conclusions. This source snapshot contains no GitHub workflow; `[skip ci]` may skip hosted checks, and missing or skipped checks are not passing results. GitHub-only editing cannot establish the native format, Clippy, locked release tests/build, Developer contract and Release CI evidence in AGENTS. Obtain actual commands, platform, exit statuses and tested commit from an authorized native runner, or explicitly report them unverified; a live MCP probe is a separate authorized target operation.

For an authorized source revert, use the merged PR's GitHub **Revert** button when available, inspect the resulting revert PR and evidence, and merge only with approval. If unavailable, request a maintainer-prepared revert branch and PR; do not rewrite shared history. Reverting coordinator source does not reverse a rollout: use a fresh operator-approved rollback plan and its exact digest, then verify each target and live consumer.

### Evidence after activation

A verified deployment means that the installed launcher passed the MCP
contract probe. Probe-aware tools can return synthetic responses. The local
prerequisite checks cover executable availability and help or version output.
Neither step establishes live service access, valid OAuth or normal end-to-end
operation. Obtain approval for a separate functional check when needed.
