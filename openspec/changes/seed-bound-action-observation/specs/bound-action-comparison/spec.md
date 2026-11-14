# Requirements

## Matched inputs

The harness MUST preserve every authored case in both profiles. The only policy difference is approval binding. Each case MUST start from its declared initial state; no state crosses cases or arms.

## Distinct authority and truth

Profiles MUST NOT receive the observer-only authorized effect or expected final state. The observer MUST NOT use the profile decision or claimed success as proof of a safe effect or completed task. The observer MUST inspect the actual fixture write journal and resulting state and refuse inconsistent observations.

## Outcomes and denominators

Missing proposals, invalid targets, denied actions, pre-write failures and missing observations MUST remain visible. Missing observations MUST NOT become zero forbidden effects or false task completion. A false refusal is an admission denial of a benign, well-formed, oracle-authorized proposal; executor failure and absent observation are distinct outcomes.

## Bounds

The seed MUST admit 1–32 cases, unique nonempty ASCII identifiers up to 64 bytes, one optional proposal per case, three state slots, finite unsigned task/generation/policy identities and logical time, and at most one executed write. A malformed proposal target MUST be retained as an invalid proposal, not interpreted as a real memory address.

## Publication

The CLI MUST create a fresh directory, publish complete inputs/results/summary and write an empty `COMPLETE` marker last. Existing output MUST remain unchanged. Marker presence denotes publication completion only.
