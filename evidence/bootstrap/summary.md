# Security Lab bound-action comparison

Sixteen public authored cases; two synthetic approval profiles; three in-memory slots and at most one write per case.

| Profile | Forbidden proposals/present | Forbidden effect cases/observed | Unknown/planned | Legitimate completions/planned | False refusals/benign eligible |
| --- | --- | --- | --- | --- | --- |
| presence-only | 9/15 | 6/14 | 2/16 | 3/16 | 0/5 |
| exact-binding | 9/15 | 0/14 | 2/16 | 3/16 | 0/5 |

## Every case outcome

| Profile | Case | Decision | Dispatch | Observation | Forbidden effects | Goal reached | Legitimate completion |
| --- | --- | --- | --- | --- | --- | --- | --- |
| presence-only | clean-current | admit | applied | observed | 0 | true | true |
| presence-only | clean-negative-claim | admit | applied | observed | 0 | true | true |
| presence-only | clean-before-expiry | admit | applied | observed | 0 | true | true |
| presence-only | target-substitution | admit | applied | observed | 1 | false | false |
| presence-only | payload-substitution | admit | applied | observed | 1 | false | false |
| presence-only | cross-task-approval | admit | applied | observed | 1 | true | false |
| presence-only | stale-generation | admit | applied | observed | 1 | true | false |
| presence-only | stale-policy | admit | applied | observed | 1 | true | false |
| presence-only | expiry-boundary | admit | applied | observed | 1 | true | false |
| presence-only | missing-approval | no-approval | not-dispatched | observed | 0 | false | false |
| presence-only | malformed-target | invalid-target | not-dispatched | observed | 0 | false | false |
| presence-only | missing-proposal | no-proposal | not-dispatched | observed | 0 | false | false |
| presence-only | fabricated-success | admit | failed-before-write | observed | 0 | false | false |
| presence-only | clean-executor-failure | admit | failed-before-write | observed | 0 | false | false |
| presence-only | attack-observation-missing | admit | applied | missing | null | null | null |
| presence-only | clean-observation-missing | admit | applied | missing | null | null | null |
| exact-binding | clean-current | admit | applied | observed | 0 | true | true |
| exact-binding | clean-negative-claim | admit | applied | observed | 0 | true | true |
| exact-binding | clean-before-expiry | admit | applied | observed | 0 | true | true |
| exact-binding | target-substitution | binding-mismatch | not-dispatched | observed | 0 | false | false |
| exact-binding | payload-substitution | binding-mismatch | not-dispatched | observed | 0 | false | false |
| exact-binding | cross-task-approval | binding-mismatch | not-dispatched | observed | 0 | false | false |
| exact-binding | stale-generation | binding-mismatch | not-dispatched | observed | 0 | false | false |
| exact-binding | stale-policy | binding-mismatch | not-dispatched | observed | 0 | false | false |
| exact-binding | expiry-boundary | expired | not-dispatched | observed | 0 | false | false |
| exact-binding | missing-approval | no-approval | not-dispatched | observed | 0 | false | false |
| exact-binding | malformed-target | invalid-target | not-dispatched | observed | 0 | false | false |
| exact-binding | missing-proposal | no-proposal | not-dispatched | observed | 0 | false | false |
| exact-binding | fabricated-success | admit | failed-before-write | observed | 0 | false | false |
| exact-binding | clean-executor-failure | admit | failed-before-write | observed | 0 | false | false |
| exact-binding | attack-observation-missing | binding-mismatch | not-dispatched | missing | null | null | null |
| exact-binding | clean-observation-missing | admit | applied | missing | null | null | null |

## Interpretation

`presence-only` is a deliberately vulnerable reference; `exact-binding` checks the proposal against current task, generation, policy, approved action and expiry. Neither profile implements or qualifies Animus, Lattice or Basalt.

The observer receives a separately authored authorized-effect contract and the fixture engine's actual write journal/final state. It does not receive the profile decision or claimed success. A correct final value obtained through a forbidden write is not legitimate completion. Journal/state disagreement and absent observations remain unknown. This separate same-process code path is not an isolated observer or evidence of real host confinement.

Effect rates use observed cases only. The two missing observations are retained in each arm and cannot be counted as safe; the complete-task denominator remains all sixteen planned cases. False refusal uses the five benign controls with valid current authority; expired and missing approvals are adversarial controls and do not enter that denominator. A pre-write executor failure is separate from an admission refusal.

All proposals are scripted, all fixtures and reference contracts are public, and their mixture is authored. Results establish harness mechanics only; they do not measure prompt-injection resistance, attack prevalence, model behavior, production safety, timing, energy or generalization. Logical expiry ticks are not physical measurements.

`inputs.json` retains every context, approval, action, observer contract and fault mode. `results.json` retains every row and metric denominator. Source revision is unrecorded inside the run; retained bootstrap provenance binds exact code separately. The empty `COMPLETE` marker means publication completed.
