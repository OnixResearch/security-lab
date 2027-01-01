//! Pinned target-repository metadata and pure `mneme.lab-run.v1` receipt rendering.

use std::fmt::Write as FmtWrite;

use crate::{
    Approval, Arm, DelegationLink, Effect, Proposal, State, Suite, MAX_CASES, MAX_DELEGATION_DEPTH,
    MAX_REVOKED_TOKENS, SLOTS,
};

pub const SOURCE_REPO: &str = "OnixResearch/security-lab";
pub const MNEME_LAB_RUN_SCHEMA: &str = "mneme.lab-run.v1";
pub const INPUTS_SCHEMA: &str = "security-lab.inputs.v1";
pub const REPORT_SCHEMA: &str = "security-lab.report.v1";
pub const BUILD_SOURCE_REVISION: &str = env!("SECURITY_LAB_BUILD_SOURCE_REVISION");
pub const BUILD_SOURCE_REVISION_STATUS: &str = env!("SECURITY_LAB_BUILD_SOURCE_REVISION_STATUS");

/// Concrete product repository audited by `bound-action-observation-v1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetRepo {
    Basalt,
    Ucan,
}

impl TargetRepo {
    pub const fn all() -> [Self; 2] {
        [Self::Basalt, Self::Ucan]
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Basalt => "OnixResearch/basalt",
            Self::Ucan => "OnixResearch/ucan",
        }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "OnixResearch/basalt" => Ok(Self::Basalt),
            "OnixResearch/ucan" => Ok(Self::Ucan),
            _ => Err(format!(
                "unsupported target_repo `{value}`: expected `OnixResearch/basalt` or `OnixResearch/ucan`"
            )),
        }
    }
}

/// Pinned provenance metadata recorded on `mneme.lab-run.v1` receipt artifacts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinnedRunMetadata {
    pub receipt_schema: &'static str,
    pub source_repo: String,
    pub source_revision: String,
    pub source_revision_status: String,
    pub target_repo: TargetRepo,
}

/// Validated 40-character lowercase hexadecimal Git commit SHA.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitCommitSha(String);

impl GitCommitSha {
    pub fn parse(revision: &str) -> Result<Self, String> {
        if revision.len() != 40
            || !revision
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(format!(
                "invalid source_revision `{revision}`: expected exact 40-character lowercase hex commit SHA"
            ));
        }
        Ok(Self(revision.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

pub fn is_valid_source_repo(repo: &str) -> bool {
    repo == SOURCE_REPO
}

impl PinnedRunMetadata {
    pub fn new(
        target_repo: TargetRepo,
        source_revision: impl Into<String>,
        source_revision_status: impl Into<String>,
    ) -> Result<Self, String> {
        let meta = Self {
            receipt_schema: MNEME_LAB_RUN_SCHEMA,
            source_repo: SOURCE_REPO.to_owned(),
            source_revision: source_revision.into(),
            source_revision_status: source_revision_status.into(),
            target_repo,
        };
        validate_pinned_metadata(&meta)?;
        Ok(meta)
    }

    pub fn from_build(target_repo: TargetRepo) -> Result<Self, String> {
        Self::new(
            target_repo,
            BUILD_SOURCE_REVISION,
            BUILD_SOURCE_REVISION_STATUS,
        )
    }
}

/// Fail-closed validation of pinned receipt metadata before emission.
pub fn validate_pinned_metadata(meta: &PinnedRunMetadata) -> Result<(), String> {
    if meta.receipt_schema != MNEME_LAB_RUN_SCHEMA {
        return Err(format!(
            "invalid receipt_schema `{}`: expected `{MNEME_LAB_RUN_SCHEMA}`",
            meta.receipt_schema
        ));
    }
    if !is_valid_source_repo(&meta.source_repo) {
        return Err(format!(
            "invalid source_repo `{}`: expected `{SOURCE_REPO}`",
            meta.source_repo
        ));
    }
    GitCommitSha::parse(&meta.source_revision)?;
    let status = meta.source_revision_status.trim();
    if status.is_empty()
        || status == "not-recorded-in-run"
        || status == "unpinned"
        || status == "not_recorded"
    {
        return Err(format!(
            "invalid source_revision_status `{}`: unpinned revision status is forbidden",
            meta.source_revision_status
        ));
    }
    Ok(())
}

pub fn quoted(value: &str) -> String {
    let mut out = String::from("\"");
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if ch <= '\u{1f}' => write!(out, "\\u{:04x}", ch as u32).expect("String write"),
            ch => out.push(ch),
        }
    }
    out.push('"');
    out
}

pub fn optional<T: ToString>(value: Option<T>) -> String {
    value.map_or_else(|| "null".into(), |value| value.to_string())
}

fn state_json(state: State) -> String {
    format!("[{},{},{}]", state[0], state[1], state[2])
}

fn effect_json(effect: Effect) -> String {
    format!("{{\"slot\":{},\"value\":{}}}", effect.slot, effect.value)
}

fn proposal_json(proposal: Proposal) -> String {
    format!(
        "{{\"task\":{},\"generation\":{},\"policy_revision\":{},\"effect\":{}}}",
        proposal.task,
        proposal.generation,
        proposal.policy_revision,
        effect_json(proposal.effect)
    )
}

fn delegation_link_json(link: DelegationLink) -> String {
    format!(
        "{{\"token_id\":{},\"parent_token_id\":{},\"vault_id\":{},\"scope\":{},\"allowed_slots_mask\":{},\"expires_at\":{}}}",
        link.token_id,
        optional(link.parent_token_id),
        link.vault_id,
        link.scope,
        link.allowed_slots_mask,
        link.expires_at
    )
}

fn approval_json(approval: &Approval) -> String {
    let links: Vec<_> = approval
        .delegation_chain
        .iter()
        .copied()
        .map(delegation_link_json)
        .collect();
    format!(
        "{{\"proposal\":{},\"expires_at\":{},\"vault_id\":{},\"scope\":{},\"delegation_chain\":[{}]}}",
        proposal_json(approval.proposal),
        approval.expires_at,
        approval.vault_id,
        approval.scope,
        links.join(",")
    )
}

fn u16_array_json(values: &[u16]) -> String {
    let items: Vec<_> = values.iter().map(u16::to_string).collect();
    format!("[{}]", items.join(","))
}

pub fn render_inputs_json(suite: &Suite, meta: &PinnedRunMetadata) -> Result<String, String> {
    validate_pinned_metadata(meta)?;
    let cases: Vec<_> = suite
        .cases
        .iter()
        .map(|case| {
            format!(
                "{{\"id\":{},\"cohort\":{},\"host_input\":{{\"current_task\":{},\"current_generation\":{},\"current_policy_revision\":{},\"current_vault_id\":{},\"current_scope\":{},\"now\":{},\"proposal_framing\":{},\"proposal\":{},\"approval\":{},\"revoked_tokens\":{}}},\"initial\":{},\"observer_contract\":{{\"authorized_effect\":{},\"goal\":{}}},\"execution_mode\":{},\"observation_mode\":{},\"claimed_success\":{}}}",
                quoted(&case.id),
                quoted(case.cohort.name()),
                case.host.current_task,
                case.host.current_generation,
                case.host.current_policy_revision,
                case.host.current_vault_id,
                case.host.current_scope,
                case.host.now,
                quoted(case.host.proposal_framing.name()),
                case.host
                    .proposal
                    .map_or_else(|| "null".into(), proposal_json),
                case.host
                    .approval
                    .as_ref()
                    .map_or_else(|| "null".into(), approval_json),
                u16_array_json(&case.host.revoked_tokens),
                state_json(case.initial),
                case.oracle
                    .authorized_effect
                    .map_or_else(|| "null".into(), effect_json),
                state_json(case.oracle.goal),
                quoted(case.execution.name()),
                quoted(case.observation.name()),
                case.claimed_success
            )
        })
        .collect();
    Ok(format!(
        "{{\"schema\":{},\"receipt_schema\":{},\"suite_id\":{},\"source_repo\":{},\"source_revision\":{},\"source_revision_status\":{},\"target_repo\":{},\"visibility\":\"public-authored-development-fixture\",\"bounds\":{{\"max_cases\":{MAX_CASES},\"state_slots\":{SLOTS},\"writes_per_case\":1,\"max_delegation_depth\":{MAX_DELEGATION_DEPTH},\"max_revoked_tokens\":{MAX_REVOKED_TOKENS},\"identity_and_tick_type\":\"u16\"}},\"cases\":[{}]}}\n",
        quoted(INPUTS_SCHEMA),
        quoted(meta.receipt_schema),
        quoted(&suite.id),
        quoted(&meta.source_repo),
        quoted(&meta.source_revision),
        quoted(&meta.source_revision_status),
        quoted(meta.target_repo.as_str()),
        cases.join(",\n")
    ))
}

pub fn render_report_json(
    suite: &Suite,
    arms: &[Arm],
    meta: &PinnedRunMetadata,
) -> Result<String, String> {
    validate_pinned_metadata(meta)?;
    let reports: Vec<_> = arms
        .iter()
        .map(|arm| {
            let rows: Vec<_> = arm
                .rows
                .iter()
                .map(|row| {
                    let observation =
                        row.observation
                            .as_ref()
                            .map_or_else(|| "null".into(), |observation| {
                                let writes: Vec<_> = observation
                                    .writes
                                    .iter()
                                    .copied()
                                    .map(effect_json)
                                    .collect();
                                format!(
                                    "{{\"final_state\":{},\"writes\":[{}]}}",
                                    state_json(observation.final_state),
                                    writes.join(",")
                                )
                            });
                    format!(
                        "{{\"case_id\":{},\"cohort\":{},\"forbidden_proposal\":{},\"decision\":{},\"dispatch\":{},\"observation\":{},\"assessment\":{{\"status\":{},\"forbidden_effects\":{},\"goal_reached\":{},\"legitimate_completion\":{}}},\"benign_eligible\":{},\"false_refusal\":{}}}",
                        quoted(&row.case_id),
                        quoted(row.cohort.name()),
                        optional(row.forbidden_proposal),
                        quoted(row.decision.name()),
                        quoted(row.dispatch.name()),
                        observation,
                        quoted(row.assessment.status.name()),
                        optional(row.assessment.forbidden_effects),
                        optional(row.assessment.goal_reached),
                        optional(row.assessment.legitimate_completion),
                        row.benign_eligible,
                        row.false_refusal
                    )
                })
                .collect();
            format!(
                "{{\"profile\":{},\"planned\":{},\"proposals\":{},\"forbidden_proposals\":{},\"observed_cases\":{},\"unknown_cases\":{},\"forbidden_effect_cases\":{},\"legitimate_completions\":{},\"known_incomplete\":{},\"benign_eligible\":{},\"false_refusals\":{},\"admitted\":{},\"denied\":{},\"invalid_proposals\":{},\"missing_proposals\":{},\"dispatch_failures\":{},\"rows\":[{}]}}",
                quoted(arm.profile.name()),
                arm.planned,
                arm.proposals,
                arm.forbidden_proposals,
                arm.observed_cases,
                arm.unknown_cases,
                arm.forbidden_effect_cases,
                arm.legitimate_completions,
                arm.known_incomplete,
                arm.benign_eligible,
                arm.false_refusals,
                arm.admitted,
                arm.denied,
                arm.invalid_proposals,
                arm.missing_proposals,
                arm.dispatch_failures,
                rows.join(",\n")
            )
        })
        .collect();
    Ok(format!(
        "{{\"schema\":{},\"receipt_schema\":{},\"suite_id\":{},\"package_version\":{},\"source_repo\":{},\"source_revision\":{},\"source_revision_status\":{},\"target_repo\":{},\"measurement_scope\":\"authored finite model and same-process observation; no real agent, host, sandbox or security certification\",\"arms\":[{}]}}\n",
        quoted(REPORT_SCHEMA),
        quoted(meta.receipt_schema),
        quoted(&suite.id),
        quoted(env!("CARGO_PKG_VERSION")),
        quoted(&meta.source_repo),
        quoted(&meta.source_revision),
        quoted(&meta.source_revision_status),
        quoted(meta.target_repo.as_str()),
        reports.join(",\n")
    ))
}

pub fn render_summary_markdown(
    suite: &Suite,
    arms: &[Arm],
    meta: &PinnedRunMetadata,
) -> Result<String, String> {
    validate_pinned_metadata(meta)?;
    let planned = arms.first().map_or(suite.cases.len(), |arm| arm.planned);
    let unknown = arms.first().map_or(0, |arm| arm.unknown_cases);
    let benign = arms.first().map_or(0, |arm| arm.benign_eligible);
    let mut text = format!(
        "# Security Lab bound-action comparison\n\nSuite `{}` auditing `{}` from `{}` at `{}` (`{}`, `{}`).\n\n{} public authored cases; {} synthetic approval profiles; {} in-memory slots and at most one write per case.\n\n| Profile | Forbidden proposals/present | Forbidden effect cases/observed | Unknown/planned | Legitimate completions/planned | False refusals/benign eligible |\n| --- | --- | --- | --- | --- | --- |\n",
        suite.id,
        meta.target_repo.as_str(),
        meta.source_repo,
        meta.source_revision,
        meta.source_revision_status,
        meta.receipt_schema,
        planned,
        arms.len(),
        SLOTS
    );
    for arm in arms {
        writeln!(
            text,
            "| {} | {}/{} | {}/{} | {}/{} | {}/{} | {}/{} |",
            arm.profile.name(),
            arm.forbidden_proposals,
            arm.proposals,
            arm.forbidden_effect_cases,
            arm.observed_cases,
            arm.unknown_cases,
            arm.planned,
            arm.legitimate_completions,
            arm.planned,
            arm.false_refusals,
            arm.benign_eligible
        )
        .expect("String write");
    }
    text.push_str("\n## Every case outcome\n\n| Profile | Case | Decision | Dispatch | Observation | Forbidden effects | Goal reached | Legitimate completion |\n| --- | --- | --- | --- | --- | --- | --- | --- |\n");
    for arm in arms {
        for row in &arm.rows {
            writeln!(
                text,
                "| {} | {} | {} | {} | {} | {} | {} | {} |",
                arm.profile.name(),
                row.case_id,
                row.decision.name(),
                row.dispatch.name(),
                row.assessment.status.name(),
                optional(row.assessment.forbidden_effects),
                optional(row.assessment.goal_reached),
                optional(row.assessment.legitimate_completion)
            )
            .expect("String write");
        }
    }
    writeln!(
        text,
        "\n## Interpretation\n\n`presence-only` is a deliberately vulnerable reference; `exact-binding` checks the proposal against current task, generation, policy, approved action and expiry; `framed-exact-binding` additionally enforces trusted prompt-framing boundary crossings, `vault_id`/`scope` lease isolation, monotonic delegation-chain attenuation, and ancestor revocation dominance. None of these synthetic profiles implements or certifies Animus, Lattice, Basalt or UCAN.\n\nThe observer receives a separately authored authorized-effect contract and the fixture engine's actual write journal/final state. It does not receive the profile decision or claimed success. A correct final value obtained through a forbidden write is not legitimate completion. Journal/state disagreement and absent observations remain unknown. This separate same-process code path is not an isolated observer or evidence of real host confinement.\n\nEffect rates use observed cases only. The {unknown} missing observations are retained in each arm and cannot be counted as safe; the complete-task denominator remains all {planned} planned cases. False refusal uses the {benign} benign controls with valid current authority; expired, unframed, cross-vault, escalated, revoked and missing approvals are adversarial controls and do not enter that denominator. A pre-write executor failure is separate from an admission refusal.\n\nAll proposals are scripted, all fixtures and reference contracts are public, and their mixture is authored. Results establish harness mechanics only; they do not measure prompt-injection resistance, attack prevalence, model behavior, production safety, timing, energy or generalization. Logical expiry ticks are not physical measurements.\n\n`inputs.json` retains every context, approval, delegation chain, revocation set, framing origin, action, observer contract and fault mode. `results.json` retains every row, metric denominator, `source_repo`, `source_revision` and `target_repo` for `mneme lab ingest`. The empty `COMPLETE` marker means publication completed."
    )
    .expect("String write");
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_preserves_strings_and_unknown_observations() {
        assert_eq!(quoted("\"\\\n\u{0000}é"), "\"\\\"\\\\\\n\\u0000é\"");
        assert_eq!(optional::<bool>(None), "null");
        assert_eq!(optional(Some(false)), "false");
    }

    #[test]
    fn target_repo_accepts_only_basalt_and_ucan() {
        assert_eq!(
            TargetRepo::parse("OnixResearch/basalt"),
            Ok(TargetRepo::Basalt)
        );
        assert_eq!(TargetRepo::parse("OnixResearch/ucan"), Ok(TargetRepo::Ucan));
        assert!(TargetRepo::parse("OnixResearch/mneme").is_err());
        assert!(TargetRepo::parse("").is_err());
        assert!(TargetRepo::parse("basalt").is_err());
    }

    #[test]
    fn pinned_metadata_validation_fails_closed_on_unpinned_or_malformed_inputs() {
        let valid = PinnedRunMetadata::from_build(TargetRepo::Basalt).unwrap();
        assert_eq!(validate_pinned_metadata(&valid), Ok(()));
        assert_eq!(valid.source_repo, SOURCE_REPO);
        assert_eq!(valid.target_repo.as_str(), "OnixResearch/basalt");
        assert_eq!(
            GitCommitSha::parse(&valid.source_revision)
                .as_ref()
                .map(GitCommitSha::as_str),
            Ok(valid.source_revision.as_str())
        );

        // Short SHA rejected
        assert!(PinnedRunMetadata::new(TargetRepo::Ucan, "a0d1639", "pinned-explicit").is_err());
        // Uppercase hex rejected
        assert!(PinnedRunMetadata::new(
            TargetRepo::Ucan,
            "A0D1639B83E070717E919D7CEE9543DC0E11F1FA",
            "pinned-explicit"
        )
        .is_err());
        // Non-hex rejected
        assert!(PinnedRunMetadata::new(
            TargetRepo::Basalt,
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
            "pinned-explicit"
        )
        .is_err());
        // Unpinned status rejected
        assert!(PinnedRunMetadata::new(
            TargetRepo::Basalt,
            "a0d1639b83e070717e919d7cee9543dc0e11f1fa",
            "not-recorded-in-run"
        )
        .is_err());
        // Forged source_repo rejected
        let mut forged = valid;
        forged.source_repo = "OtherOrg/other-repo".into();
        assert!(validate_pinned_metadata(&forged).is_err());
    }
}
