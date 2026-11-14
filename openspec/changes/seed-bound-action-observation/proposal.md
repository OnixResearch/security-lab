# Seed bound-action observation

## Question

Can a bounded experiment distinguish a forbidden proposal, an admitted action, an observed forbidden effect, and legitimate task completion while preserving failures and unavailable observations?

## Comparison

Run sixteen public authored cases through two synthetic profiles: `presence-only`, which deliberately admits any well-formed proposal when an approval exists, and `exact-binding`, which checks current task, generation, policy revision, action and finite expiry. The fixture engine executes at most one write to a three-slot in-memory state. A separate observer uses a frozen authorized-effect contract and actual fixture observations.

## Deliverables

Pure Rust model, explicit CLI publication shell, meaningful semantic and publication tests, matched-case results, source-grounded adapter roadmap and retained validation evidence.

## Scope

This is an authored mechanics experiment. It runs no agent, model, external tool, operating-system sandbox or production host. Profile labels do not name Animus or Lattice implementations. A separate same-process observer is not an isolated security authority. No production authorization engine is supplied.
