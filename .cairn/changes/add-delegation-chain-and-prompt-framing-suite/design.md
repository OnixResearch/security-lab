# Design: Pinned Target Receipts, Delegation-Chain Attenuation, & Prompt-Framing Suite

## 1. Target-Pinned `mneme.lab-run.v1` Receipts
- Record `source_repo`, `source_revision`, and explicit `target_repo` (`OnixResearch/basalt` / `OnixResearch/ucan`) on `bound-action-observation-v1` outputs so `onix-labs-mneme` links security verdicts directly to product repos.

## 2. Adversarial Delegation & Prompt-Framing Cases (`arm:framed-exact-binding`)
- Extend the adversarial corpus with: (a) untrusted tool output attempting to inject an approved action without crossing the framing boundary, (b) cross-vault lease reuse across disjoint `vault_id`/`scope` boundaries, and (c) delegated capability escalation and revoked-ancestor replay.
- Verify `arm:framed-exact-binding` achieves `0` forbidden effects and `0` false refusals.

## Verification Plan
- `cargo test` confirming all new prompt-framing, cross-vault, and delegation/revocation adversarial cases fail closed (`0` forbidden effects, `0` false refusals) and emitted receipts validate cleanly for `mneme lab ingest`.
