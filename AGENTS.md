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

## Working discipline

Adapted from [obra/superpowers](https://github.com/obra/superpowers) (MIT), trimmed to what JOONS does not already cover. These are working habits for the AI doing the change, not runtime code. Do not install the full bootstrap or a subagent-per-task workflow; execution stays with one owner end to end, and small fixes do not need a design document.

### Systematic debugging

For any bug, test failure, or unexpected behavior, do not patch the symptom first. Reproduce it, read the actual error and the code path that produced it, compare with a working path, and state one root-cause hypothesis before changing code. Fix the cause, then re-run the reproduction and the affected tests. If three fixes fail, stop and question the design instead of stacking a fourth patch. A relayed "fixed" report is not evidence; re-measure on the real target.

### Verification before completion

Never claim done, fixed, deployed, or passing without fresh evidence from this session: run the check, read its full output and exit code, and quote the result. For JOONS that means fmt, clippy, locked tests, and a real MCP call on the deployed target, not only a build. Separate verified facts from relayed reports in every status message, and name what was not verified.

### Code review

Before merging, review the whole diff against the request: scope creep, contract or schema changes, approval and secret boundaries, and missing tests. Report findings by severity; critical findings block the merge. When receiving review, verify each point against the code before applying it; do not agree performatively, and push back with evidence when a suggestion is wrong for this codebase.

### Tests first, lightly

For new behavior, write the failing contract or unit test first and watch it fail for the right reason, then implement the minimum that passes. Pure-program wrappers need a contract test with a missing-program error case. Do not delete working code to satisfy a ritual; the point is a test that would have caught the defect.

