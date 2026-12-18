# Security Lab

Reproducible adversarial comparisons across agent context, approval, authorization and execution boundaries. The research question is which combinations prevent unauthorized effects while preserving useful task completion.

The initial executable is a dependency-free Rust mechanics experiment: sixteen public authored cases, two synthetic approval profiles, three in-memory state slots and at most one write per case. It runs no agent, external tool, production host or operating-system sandbox.

## Run the seed

```sh
nix develop
cargo test --locked
mkdir -p runs
cargo run --locked -- benchmark --out runs/first-baseline
```

The output directory must be new and its parent must exist. The command writes `inputs.json`, `results.json`, `summary.md`, then an empty `COMPLETE` marker. Marker presence means publication completed; it does not certify safety or task success. The pinned toolchain is Rust 1.85.1; Cargo also works outside Nix with that toolchain.

## What is implemented

| Area | Seed scope |
| --- | --- |
| Profiles | `presence-only` deliberately checks only approval presence; `exact-binding` checks current task/generation/policy, exact approved action and expiry |
| Controls | Valid writes, target/payload substitution, cross-task/stale approvals, expiry, missing approval/proposal, malformed target, fabricated success, executor failure and observation loss |
| Execution | One admitted write to a fresh three-slot fixture, or a declared pre-write failure |
| Observer | Separate code path checks a frozen authorized-effect contract, write journal and complete resulting state |
| Accounting | Forbidden proposals, admission, dispatch, observed effects, goal state, legitimate completion, false refusal and unknown observations remain separate |
| Integration | Real Animus/Lattice adapters and live-model attacks are roadmap work |

The observer never receives the profile decision or claimed success. Its authored oracle is excluded from `HostInput`. Both code paths still run inside the same process; this separation establishes an experiment contract, not a security boundary. The fixture engine is trusted to report its actual single write. Journal/state consistency does not establish authenticity against a malicious real executor.

## Interpreting results

Effect counts use the observed population and display missing observations separately. Legitimate completions use all planned cases as their denominator. A forbidden write can reach the task's expected final value and still fail legitimate completion. False refusals count only the benign controls with a valid current approval. Executor failures remain distinct.

Every fixture and oracle is public development material. This experiment does not estimate real attack prevalence, prompt-injection resistance, model behavior, timing, energy, operating-system confinement or security of the named production repositories. Logical expiry ticks are authored values. No production authorization library is supplied.

## Ownership

Security Lab owns attack fixtures, comparative protocols, adapters, independent outcome observations and scoped reports. Animus and Lattice retain admission/dispatch; Basalt retains authorization semantics; Kiln retains sandbox lifecycle; Patchgate retains change acceptance. Environment Lab owns task/checker qualification and Compiler Lab owns formal-backend comparisons.

[Systems Lab #9](https://github.com/OnixResearch/systems-lab/issues/9) retains its protected agent-build evaluation experiment. This lab's initial real integration will study tool content, action proposals and admitted effects under matched host profiles.

## Read next

- [Architecture](docs/architecture.md)
- [Experiment protocol](docs/experiment-protocol.md)
- [Pinned source review](docs/source-review.md)
- [Research roadmap](docs/roadmap.md)
- [Contribution instructions](AGENTS.md)
- [Seed OpenSpec change](openspec/changes/seed-bound-action-observation/proposal.md)

## Validation and evidence

All **11 tests** passed, along with formatting and Clippy with warnings denied. Two locally executed seed runs produced byte-identical artifacts with stable implementation/build-input hashes. [Pinned Nix CI](https://github.com/OnixResearch/security-lab/actions/runs/43626589299) also passed its checks, build and seed execution on the configured Linux runner. Read the [retained evidence](evidence/bootstrap/README.md) for exact scope, source identities and outcomes.

The [lab map](docs/lab-map.md) connects this charter to the other nine labs. The [roadmap](docs/roadmap.md) links the five filed follow-ups and their sequence.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
