# Bootstrap validation evidence

This directory retains the first locally executed authored seed comparison and its validation logs. The fixture scope is: Public authored bounded in-memory action and approval fixtures with scripted proposals, synthetic profile decisions and a separate same-process state/journal observer. No live agents, real-host integration, prompt-injection model measurement, process isolation or security certification.

## Observed local validation

- Formatting and Clippy with warnings denied passed.
- All-target tests passed: **11 tests**. The separate documentation-test command also passed.
- Two independent CLI invocations produced byte-identical `inputs.json`, `results.json`, `summary.md`, and empty `COMPLETE` files.
- Exact code and build-input SHA-256 identities were stable throughout validation.

Read [summary.md](summary.md) for the complete outcome population, [results.json](results.json) for every row, and [manifest.json](manifest.json) for commands, toolchain versions, identities and log hashes. `COMPLETE` records successful publication of the experiment artifacts, not safety or successful completion of every planned case.

The generic run format leaves the source commit unrecorded because the bootstrap executes before publication. The manifest binds exact implementation/build bytes. Documentation and this evidence index may subsequently change without changing that tested source identity.

## CI qualification

[GitHub Actions run](https://github.com/OnixResearch/security-lab/actions/runs/43626589299) passed for seed commit `3f98c8097c5d7d1f9349abfe8debaa84f0e3ff6c`. The configured `ubuntu-24.04` job completed the pinned Nix checks, CLI build, authored seed comparison and artifact upload. [ci-receipt.json](ci-receipt.json) retains the exact run, job/step results and artifact identities.

Local Nix was unavailable; this is observed remote execution. Other configured Linux/ARM and Darwin outputs remain unqualified. GitHub workflow artifacts expire after their configured 14-day retention; the compact local run artifacts and validation logs are retained here in Git. Neither CI success nor deterministic output establishes real host security or physical sensor accuracy.
