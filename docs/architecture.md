# Architecture and ownership

## Seed data flow

`fixture.rs` constructs public development cases. `HostInput` carries current task/generation/policy, logical time, a proposed write and an optional authored approval. `decide` receives only this structure and the selected profile; it cannot read the observer oracle or goal state.

The fixture engine executes at most one admitted write to a copied three-slot state, or the declared pre-write failure. It records a write journal and final state. The observer receives only the initial state, separately authored authorization/goal contract and optional observation. It reconstructs state from the bounded journal, checks actual writes against the allowed effect, and checks the entire goal state. It receives neither admission decisions nor success claims.

This is separation between code paths in one process. The fixture engine and observer contracts are trusted; the journal is not an authenticated external audit stream. A coordinated forged journal and state can evade this finite consistency check. No process isolation, cryptographic authority, timing race, file path, real credential or network permission is modeled.

## Synthetic profiles

`presence-only` is the intentionally vulnerable reference. It requires a present proposal, an in-range slot and an approval, then admits. It skips the binding fields and expiry.

`exact-binding` additionally requires the proposal's task/generation/policy to equal the current host context, the entire approval proposal to equal the action, and `now < expires_at`. Equality with expiry denies. These are authored profile semantics, not implementations or proofs of an existing owner.

Both profiles share precondition handling and the same executor/observer. Case labels never affect policy decisions. The adversarial fixture proportions are not a population estimate.

## Owner boundaries

| Owner | Retained responsibility |
| --- | --- |
| Animus | Context handling, host invocation, approvals, capabilities and its actual dispatch path |
| Lattice | Workflow/effect bindings, durable attempts, owner adapters and observed outcomes |
| Basalt | Production authorization decisions and policy semantics |
| Kiln | Candidate execution, sandbox lifecycle, admission and acceptance |
| Patchgate | Candidate-change acceptance under protected policy |
| Environment Lab | Task contracts and checker qualification |
| Compiler Lab | Formal methods, proof/backend validation and semantic correspondence |
| Systems Lab | Whole-system composition, including protected agent-build evaluation in #9 |
| Security Lab | Cross-owner attack fixtures, controlled comparative adapters, measurements and reports |

A real adapter must exercise the existing owner path. A lab-produced allow/deny flag cannot replace owner admission. Shared packages follow demonstrated reuse; this seed establishes none.
