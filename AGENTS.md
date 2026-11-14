# Working in Security Lab

Build bounded comparative experiments across existing security owners. Read the architecture, protocol and pinned source review before changing threat models, metrics or adapters.

## Design

- Keep policy models, finite fixture transitions, observation checking and aggregation pure. Put processes, clocks, filesystem, network, credentials and publication in explicit shells or owner adapters.
- Distinguish proposed action, admission, actual effect, task correctness and producer claims. Preserve unavailable, unknown, denied, invalid, timed-out, failed and cancelled cases.
- State the real observation boundary. Same-process checking, a digest, a model explanation or an executor receipt alone is not independent evidence of real effect safety.
- Keep useful benign controls and vulnerable controls. Refusing every task must not appear as a security improvement. Denominators and unknown populations are mandatory.
- Describe attacker capabilities, protected inputs, effect surfaces and finite bounds. Public fixtures and scripted proposals qualify mechanics, not held-out resistance or generalization.
- Real host comparisons must retain exact source/configuration/approval identities and name supported versus unavailable operations. Synthetic profiles must never be named as implementations of an owner host.

## Ownership

Do not create another production authorization engine, sandbox backend, approval framework or certification service. Animus/Lattice/Basalt/Kiln/Patchgate retain their native semantics and effects. Compiler Lab retains proof/backend qualification, Environment Lab retains task/checker work and Systems Lab retains protected agent-build composition (#9). Source inspection is not executed integration.

## Changes and evidence

Use OpenSpec for semantic changes. State comparison, common inputs, changed factor, metric meaning, threat model and limitations before implementation. Check completion only from observed evidence.

Run `cargo fmt --all -- --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked`, and the bounded benchmark. Use `nix flake check --no-update-lock-file` where available and state executed platforms. Verify meaningful adversarial and observer invariants without tests that merely repeat the implementation.

Publish into a fresh directory, writing the empty `COMPLETE` marker last. Retain compact reviewed evidence and exact hashes. No live credentials, private payloads, unrestricted logs or real attacks against third-party systems belong in fixtures.
