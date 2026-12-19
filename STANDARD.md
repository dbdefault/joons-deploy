# JOONS 3.0 · Module standard 1

The product name is exactly **JOONS 3.0**. Use a stable joons- prefixed repository and executable basename. Display the module name and six-digit YYMMDD revision separately. Resolve releases by immutable commit and artifact SHA-256. The revision alone cannot identify a build.

Use [module.json](module.json) and the [manifest schema](schema/module.schema.json). Keep unique tool IDs, English one-line descriptions and categories in the manifest. Validate the exact MCP tool set, input and output schemas, read-only annotations and a real safe call. Compare fixed examples exactly and validate live values by type, range and invariants. The [legacy schema](schema/legacy-module.schema.json) describes the original Developer and Release manifests. They omit version, repository and target fields. Never infer publishing authorization from a manifest.

Use Rust edition 2024, rmcp pinned to =3.16.0 for this baseline, Cargo.lock, MIT licensing and English documentation. Use upstream libraries and programs. Launch the verified executable with serve over stdio. Reserve stdout for MCP and send tracing to stderr. Use explicit process arguments and a minimal trusted environment. Keep execution approvals, secrets and publishing authority outside read-only tools. No arbitrary commands in a contract.

Keep [Developer](https://github.com/dbdefault/joons-developer) and [Release](https://github.com/dbdefault/joons-release) as independent sources. Developer checks modules. Release verifies and activates builds. Check reports system counters. The combined DevKit is archived. The original Developer probe and Release packaging still require generalization before they can certify this module.

For changes use isolated worktrees and synthetic fixtures. Keep contracts stable across parallel work. Review incompatible changes under a new schema version. Run local fmt, clippy, locked tests and build, secret and dependency checks. Record commit, tree, toolchain, target, receipt and hashes. Verify the same commit and downloaded assets on Windows and Linux x86_64. Publish checksums for both archives. Test one target at a time with an actual MCP call and retain rollback slots. Keep private inventories and credentials outside release assets.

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

