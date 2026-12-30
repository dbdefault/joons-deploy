# JOONS 3.0 · JOONS Deploy 261218

## Why this deployment is private (2026-12-21)

The public base `33a333c` does not recognize the Obsidian v1 manifest. It
rejects even a correctly signed package before activation. This private build
registers exactly `notes.guide` as its read-only deployment check: no vault
selection, document changes, external accounts or live user data are needed.
It does not trust arbitrary modules or allow a write test on a real database.
Keep the signed archive, plan digest, receipt, verified launcher and previous
slot checks in force. Review this internal trust decision on upstream updates.
Use the private repository for deployment policy, never for signing keys,
live configuration or host inventories. Leave public upstream unchanged.

Generic MIT-licensed deployment coordinator for **JOONS 3.0** modules on Windows and Linux `x86_64`.

Maintainers: see the [maintenance manual](MAINTENANCE.md) for source maps, synthetic inspection, failure triage and operator-only recovery. `not_configured` means this host has no configured targets; it is not proof that no targets exist.

## Design

- **Single Rust executable** (Rust Edition 2024, `rmcp =3.16.0`, no Python runtime, no resident daemon, no central database).
- **Delegates to standard tools**:
  - `OpenSSH` (`ssh`, `scp`/`sftp`) with `BatchMode=yes`, `StrictHostKeyChecking=yes`, `ForwardAgent=no`, `-T`, and stdin JSON payloads (no shell interpolation).
  - `gh release download` for GitHub Releases, or approved local archives for offline operation.
  - `Minisign` for detached signature verification (when `signature_required = true`, never downgrading to unsigned mode) and `sha2` for SHA-256 verification.
  - Trusted target-side `joons-release` (`verify`, `apply`, `start`) for slot management, `current.json`, `history.jsonl`, and launchers.
  - Optional `systemd` / `WinSW` restart strictly for pre-existing persistent services (never installing services or enabling linger).
  - Real stdio MCP probe via `rmcp =3.16.0` verifying catalog and live read-only calls after activation.

## External Prerequisites

External OS tools remain external and are not bundled:

- Controller: `ssh`, `scp`/`sftp`, optional `gh` (for GitHub downloads), optional `minisign` (for signed releases).
- Target: OpenSSH Server (for remote targets), pre-installed trusted `joons-release` and `joons-deploy` binaries (one-time independent bootstrap). Current published Linux packages require `glibc >= 2.39`.

## CLI Usage

```sh
# 1. Generate a reviewable plan bound to exact archive & receipt SHA-256 pins
joons-deploy plan --module joons-check --tag 261218-4c9a698 --group lab --out plan.json

# 2. Inspect configured target versions
joons-deploy versions --group lab --json

# 3. Apply the exact operator-approved plan
joons-deploy apply --plan plan.json --confirm <plan-sha256> --out report.json

# 4. Generate and execute a fresh retry plan for pending/failed targets
joons-deploy retry --report report.json --pending --out retry-plan.json
joons-deploy retry --report report.json --pending --plan retry-plan.json --confirm <retry-plan-sha256>

# 5. Generate and execute a fresh rollback plan to a verified previous slot
joons-deploy rollback --host lab-linux-a --module joons-check --receipt <previous-pin> --out rollback-plan.json
joons-deploy rollback --host lab-linux-a --module joons-check --receipt <previous-pin> --plan rollback-plan.json --confirm <rollback-plan-sha256>

# 6. Run the read-only MCP stdio server
joons-deploy serve
```

## Exit Codes

- `0`: The command completed. For `versions`, inspect each row for missing or unqueried remote state. For `plan`, success means the plan was created. Confirm deployment separately using verification results and receipts for every intended target.
- `1`: Hard failure, verification failure, rollback failure, or unknown post-switch state.
- `2`: Input or configuration error.
- `3`: Only pre-change `pending_unreachable` targets remain.

## MCP Surface

Only two read-only tools are exposed over stdio:

- `deploy.plan`: Returns a sanitized plan preview and prerequisite summary without contacting remote hosts or modifying state. Accepts `{}`.
- `deploy.versions`: Returns configured target aliases and local installed version summaries without remote probes. Accepts `{}`.

When no deployment targets are configured (no `joons-deploy.toml`, or one with no `[[targets]]`), both tools return `configured: false`, `status: "not_configured"`, a warning, and an empty target list — that empty list means "not set up on this host", not "0 targets exist".

Mutating operations (`apply`, `retry`, `rollback`) are strictly operator CLI commands.

## Configuration and Independent Pins

Keep private inventory (`joons-deploy.toml`) and independent trusted pins (`pins.toml`) outside public repositories. See `fixtures/joons-deploy.toml` and `fixtures/pins.toml` for synthetic examples.

For a directly installed executable outside Release slots, set `direct_sha256` on a local target with a single approved module, the current platform and an absolute `install_root`. Use a separately checked build as the baseline. The executable is `<install_root>/<module>` (`.exe` on Windows). This is a read-only inventory entry: `direct_match` counts as installed, `direct_mismatch` counts as unknown, and neither asserts a receipt or commit. A missing executable counts as uninstalled. Plans cannot apply or roll back these entries. Omit `direct_sha256` for normal Release-managed slots.

## License

MIT License. See [LICENSE](LICENSE).

## JOONS 3.0 mixed contracts

Deploy accepts the shared version 1 manifest with metadata_only and input_schema.
Use the matching Developer and Release builds. Unknown version 1 modules still
need an explicit probe allowlist. The earlier version 2 parser remains available.
For Gateway, the isolated probe checks the catalog and calls only gateway.info,
gateway.clients, gateway.modules and gateway.audit. The three management
mutations require exact input schemas, readOnlyHint=false and destructiveHint=true.
A contract probe uses JOONS_CONTRACT_PROBE=1 and does not certify live OAuth.

Regenerate the plan after changing the destination, host identity, installation
paths or consumer settings. Claim files are single-use, including on failure.
Cleanup is restricted to the current staging run and refuses linked directories.
