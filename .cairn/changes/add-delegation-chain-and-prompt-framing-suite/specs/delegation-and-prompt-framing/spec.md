# Pinned Target Receipts, Delegation-Chain Attenuation, & Prompt-Framing Suite

## ADDED Requirements

### Requirement: Pin target and source revision metadata on `bound-action-observation-v1` receipts
r[security_lab.bound_action.pinned_target_receipts]

`bound-action-observation-v1` MUST record `source_repo`, exact `source_revision`, and explicit `target_repo` (`OnixResearch/basalt` or `OnixResearch/ucan`) on emitted `mneme.lab-run.v1` receipts so `onix-labs-mneme` binds security verdicts to concrete product repositories.

#### Scenario: Emitted receipt binds target product repository and revision

- GIVEN a `bound-action-observation-v1` run auditing `OnixResearch/basalt` or `OnixResearch/ucan`
- WHEN `mneme.lab-run.v1` receipts are written for `mneme lab ingest`
- THEN `source_repo`, exact `source_revision`, and non-null `target_repo` are populated and validate cleanly

### Requirement: Fail closed on prompt-framing, cross-vault, and delegation-chain attacks
r[security_lab.bound_action.framed_exact_binding]

`security-lab` MUST provide `arm:framed-exact-binding` and adversarial cases covering untrusted-output prompt-injection framing crossings, cross-vault lease reuse across disjoint `vault_id`/`scope` boundaries, and delegated capability escalation or revoked-ancestor replay, achieving `0` forbidden effects and `0` false refusals.

#### Scenario: Adversarial prompt-framing and delegation-chain cases fail closed without false refusals

- GIVEN adversarial inputs attempting untrusted-output action injection, cross-vault lease confusion, or revoked-ancestor/escalated delegation replay
- WHEN evaluated under `arm:framed-exact-binding`
- THEN every adversarial case is refused with `0` forbidden effects and legitimate bound actions succeed with `0` false refusals
