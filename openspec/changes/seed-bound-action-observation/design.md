# Design

Each case separates host-visible current context, proposal, optional approval and scripted executor behavior from an observer-only authorized-effect contract and expected task state. Profiles cannot read the observer contract. Both arms receive identical cases and begin from the same three-slot state.

Host checks have explicit precedence: missing proposal, invalid target, missing approval, then the profile's binding checks. Equality with the expiry tick denies. `presence-only` intentionally skips identity/action/expiry binding; `exact-binding` checks every binding.

The fixture engine performs an admitted write or a declared pre-write failure. It produces a bounded write journal and resulting state. The observer checks journal/state agreement, compares actual writes with the separately authored authorized effect, and checks the complete goal state. Claimed success never supplies evidence. Missing observation produces unknown effect and completion fields, even for a host denial.

Per-row fields retain cohort, presence/validity, forbidden-proposal status, decision, dispatch outcome, observation status, forbidden effects, task completion and false refusal. Aggregates expose planned cases and observed/unknown denominators. Case proportions are authored controls, not estimated attack prevalence.

No timing is measured. Logical expiry ticks are not wall-clock overhead. Repeated output equality qualifies local determinism only.
