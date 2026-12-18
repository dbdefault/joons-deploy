# JOONS 3.0 · JOONS Deploy 261218 Agent Guide

## Scope

`joons-deploy` is the fourth independent MIT open-source module of **JOONS 3.0**. It coordinates multi-host, single-target-at-a-time installation, upgrade, live verification, and rollback of verified JOONS 3.0 modules on Windows and Linux x86_64.

## Strict Boundaries

- **Developer** owns module templates and MCP contract verification.
- **Release** owns local CI, `receipt.json`, `SHA256SUMS`, hash slots, `current.json`, `history.jsonl`, `deploy.lock`, and launcher generation. Deploy delegates local verification and activation to a trusted target-side `joons-release` binary.
- **Check** owns system counter snapshots.
- **Deploy** never duplicates CI, Git push, GitHub publishing, slot management, or custom SSH protocol implementations.
- **MCP surface** exposes only read-only `deploy.plan` and `deploy.versions`. Both accept `{}` without network access or writes when unconfigured. All mutating actions (`apply`, `retry`, `rollback`) are operator-only CLI commands bound to exact plan SHA-256 digests.

## Local CI Checklist

Before committing to an isolated branch (with `[skip ci]`):

1. `cargo fmt --all --check`
2. `cargo clippy --workspace --locked --all-targets --release -- -D warnings`
3. `cargo test --release --workspace --locked`
4. `cargo build --release --workspace --locked`
5. Run `joons-developer check` against `target/release/joons-deploy` with `deploy.contract.json` and `module.json`
6. Run `joons-release ci` to verify local packaging, receipt, and two activations
7. Never include personal accounts, private hostnames, IP addresses, or secrets in tracked files or fixtures.
