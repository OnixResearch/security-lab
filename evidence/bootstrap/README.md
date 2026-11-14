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

Local Nix was unavailable. GitHub Actions is configured to run the pinned Nix checks, package build and seed comparison on `ubuntu-24.04`; its observed result will be recorded separately after execution. Configured aarch64/Linux and Darwin outputs are not claimed as tested platforms.
