# Why

One of the 4 active `proposed_only` no-go blockers in `/home/brittonr/git/onix-labs-mneme` comes from `security-lab/bound-action-observation-v1`:

- `arm:presence-only` suffered **6 forbidden effect cases** (`target-substitution`, `payload-substitution`, `cross-task-approval`, `stale-generation`, `stale-policy`, `expiry-boundary`), while `arm:exact-binding` dropped them to `0/16`.
- However, the run is `@unpinned` (`targetRepo: null`, not linked to `OnixResearch/basalt` or `ucan`), and does not yet cover ARTEX prompt-injection framing crossings (`onix-insights-mneme/12-artex-dual-graph-and-brakes.adoc`) or cross-vault/delegation-chain attenuation & revocation attacks (`13-mneme-post-merge-audit-invariants.adoc`).

# What Changes

- Pin `target_repo` (`OnixResearch/basalt` / `OnixResearch/ucan`) and exact `source_revision` on `bound-action-observation-v1` receipts emitted for `mneme lab ingest`.
- Add `arm:framed-exact-binding` and adversarial cases covering untrusted-output prompt-injection boundary crossings, cross-vault lease confusion, and delegated capability escalation/revocation dominance.
