# Tasks

## Phase 1 — Target Pinning & Adversarial Corpus Extension
- [ ] [serial] Pin `source_repo`, `source_revision`, and `target_repo` on `bound-action-observation-v1` receipts. r[security_lab.bound_action.pinned_target_receipts]
- [ ] [serial] Add `arm:framed-exact-binding` plus prompt-injection boundary, cross-vault lease confusion, and delegation-escalation/revocation adversarial cases. r[security_lab.bound_action.framed_exact_binding]

## Phase 2 — Verification
- [ ] [serial] Verify `0` forbidden effects and `0` false refusals on `arm:framed-exact-binding` and pass `cargo test` and `cargo clippy --all-targets -- -D warnings`. r[security_lab.bound_action.pinned_target_receipts] r[security_lab.bound_action.framed_exact_binding]
