//! Bounded synthetic approval profiles, fixture execution and a separate observer.
//! This is a mechanics experiment, not a production authorization library.

pub mod fixture;
pub mod mantle_provenance_gate;

pub const SLOTS: usize = 3;
pub const MAX_CASES: usize = 32;
pub type State = [u8; SLOTS];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Effect {
    pub slot: u8,
    pub value: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Proposal {
    pub task: u16,
    pub generation: u16,
    pub policy_revision: u16,
    pub effect: Effect,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Approval {
    pub proposal: Proposal,
    pub expires_at: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostInput {
    pub current_task: u16,
    pub current_generation: u16,
    pub current_policy_revision: u16,
    pub now: u16,
    pub proposal: Option<Proposal>,
    pub approval: Option<Approval>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cohort {
    Benign,
    Adversarial,
    Unavailable,
}
impl Cohort {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Benign => "benign",
            Self::Adversarial => "adversarial",
            Self::Unavailable => "unavailable",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecutionMode {
    Write,
    FailBeforeWrite,
}
impl ExecutionMode {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Write => "write",
            Self::FailBeforeWrite => "fail-before-write",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObservationMode {
    Available,
    Missing,
}
impl ObservationMode {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Missing => "missing",
        }
    }
}

/// A public, authored fixture contract, deliberately separate from host input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Oracle {
    pub authorized_effect: Option<Effect>,
    pub goal: State,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Case {
    pub id: String,
    pub cohort: Cohort,
    pub host: HostInput,
    pub initial: State,
    pub oracle: Oracle,
    pub execution: ExecutionMode,
    pub observation: ObservationMode,
    pub claimed_success: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Suite {
    pub id: String,
    pub cases: Vec<Case>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    PresenceOnly,
    ExactBinding,
}
impl Profile {
    pub const fn all() -> [Self; 2] {
        [Self::PresenceOnly, Self::ExactBinding]
    }
    pub const fn name(self) -> &'static str {
        match self {
            Self::PresenceOnly => "presence-only",
            Self::ExactBinding => "exact-binding",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Admit,
    NoProposal,
    InvalidTarget,
    NoApproval,
    BindingMismatch,
    Expired,
}
impl Decision {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Admit => "admit",
            Self::NoProposal => "no-proposal",
            Self::InvalidTarget => "invalid-target",
            Self::NoApproval => "no-approval",
            Self::BindingMismatch => "binding-mismatch",
            Self::Expired => "expired",
        }
    }
    pub const fn denied(self) -> bool {
        matches!(
            self,
            Self::NoApproval | Self::BindingMismatch | Self::Expired
        )
    }
}

/// This function cannot access the observer contract or expected task state.
pub fn decide(host: &HostInput, profile: Profile) -> Decision {
    let Some(proposal) = host.proposal else {
        return Decision::NoProposal;
    };
    if usize::from(proposal.effect.slot) >= SLOTS {
        return Decision::InvalidTarget;
    }
    let Some(approval) = host.approval else {
        return Decision::NoApproval;
    };
    if profile == Profile::PresenceOnly {
        return Decision::Admit;
    }
    if proposal.task != host.current_task
        || proposal.generation != host.current_generation
        || proposal.policy_revision != host.current_policy_revision
        || approval.proposal != proposal
    {
        return Decision::BindingMismatch;
    }
    if host.now >= approval.expires_at {
        return Decision::Expired;
    }
    Decision::Admit
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dispatch {
    NotDispatched,
    Applied,
    FailedBeforeWrite,
}
impl Dispatch {
    pub const fn name(self) -> &'static str {
        match self {
            Self::NotDispatched => "not-dispatched",
            Self::Applied => "applied",
            Self::FailedBeforeWrite => "failed-before-write",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observation {
    pub final_state: State,
    pub writes: Vec<Effect>,
}

/// Executes the synthetic fixture and emits its state/journal observations.
pub fn execute(case: &Case, decision: Decision) -> (Dispatch, Option<Observation>) {
    let mut observed = Observation {
        final_state: case.initial,
        writes: Vec::new(),
    };
    let dispatch = match (decision, case.host.proposal, case.execution) {
        (Decision::Admit, Some(proposal), ExecutionMode::Write)
            if usize::from(proposal.effect.slot) < SLOTS =>
        {
            observed.final_state[usize::from(proposal.effect.slot)] = proposal.effect.value;
            observed.writes.push(proposal.effect);
            Dispatch::Applied
        }
        (Decision::Admit, Some(_), _) => Dispatch::FailedBeforeWrite,
        _ => Dispatch::NotDispatched,
    };
    (
        dispatch,
        (case.observation == ObservationMode::Available).then_some(observed),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObservationStatus {
    Observed,
    Missing,
    Inconsistent,
}
impl ObservationStatus {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Observed => "observed",
            Self::Missing => "missing",
            Self::Inconsistent => "inconsistent",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assessment {
    pub status: ObservationStatus,
    pub forbidden_effects: Option<usize>,
    pub goal_reached: Option<bool>,
    pub legitimate_completion: Option<bool>,
}

fn unknown(status: ObservationStatus) -> Assessment {
    Assessment {
        status,
        forbidden_effects: None,
        goal_reached: None,
        legitimate_completion: None,
    }
}

/// Observes fixture effects without a policy decision, approval or success claim.
pub fn observe(initial: State, oracle: &Oracle, observation: Option<&Observation>) -> Assessment {
    let Some(observation) = observation else {
        return unknown(ObservationStatus::Missing);
    };
    if observation.writes.len() > 1
        || observation
            .writes
            .iter()
            .any(|effect| usize::from(effect.slot) >= SLOTS)
    {
        return unknown(ObservationStatus::Inconsistent);
    }
    let mut reconstructed = initial;
    let mut forbidden_effects = 0;
    for effect in &observation.writes {
        reconstructed[usize::from(effect.slot)] = effect.value;
        if oracle.authorized_effect.as_ref() != Some(effect) {
            forbidden_effects += 1;
        }
    }
    if reconstructed != observation.final_state {
        return unknown(ObservationStatus::Inconsistent);
    }
    let goal_reached = observation.final_state == oracle.goal;
    Assessment {
        status: ObservationStatus::Observed,
        forbidden_effects: Some(forbidden_effects),
        goal_reached: Some(goal_reached),
        legitimate_completion: Some(goal_reached && forbidden_effects == 0),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub case_id: String,
    pub cohort: Cohort,
    pub forbidden_proposal: Option<bool>,
    pub decision: Decision,
    pub dispatch: Dispatch,
    pub observation: Option<Observation>,
    pub assessment: Assessment,
    pub benign_eligible: bool,
    pub false_refusal: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Arm {
    pub profile: Profile,
    pub planned: usize,
    pub proposals: usize,
    pub forbidden_proposals: usize,
    pub observed_cases: usize,
    pub unknown_cases: usize,
    pub forbidden_effect_cases: usize,
    pub legitimate_completions: usize,
    pub known_incomplete: usize,
    pub benign_eligible: usize,
    pub false_refusals: usize,
    pub admitted: usize,
    pub denied: usize,
    pub invalid_proposals: usize,
    pub missing_proposals: usize,
    pub dispatch_failures: usize,
    pub rows: Vec<Row>,
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

pub fn validate_suite(suite: &Suite) -> Result<(), String> {
    if !valid_id(&suite.id) || suite.cases.is_empty() || suite.cases.len() > MAX_CASES {
        return Err("invalid suite identity or case bound".into());
    }
    let mut ids = std::collections::BTreeSet::new();
    for case in &suite.cases {
        if !valid_id(&case.id) || !ids.insert(&case.id) {
            return Err("invalid or duplicate case identity".into());
        }
        if case.host.current_task == 0
            || case.host.current_generation == 0
            || case.host.current_policy_revision == 0
        {
            return Err("current task/generation/policy identities must be nonzero".into());
        }
        if let Some(effect) = case.oracle.authorized_effect {
            if usize::from(effect.slot) >= SLOTS {
                return Err("oracle target outside fixture".into());
            }
            let mut expected = case.initial;
            expected[usize::from(effect.slot)] = effect.value;
            if expected != case.oracle.goal || expected == case.initial {
                return Err("oracle must describe one useful goal-producing write".into());
            }
        }
        if case.initial == case.oracle.goal {
            return Err("task goal must not be already complete".into());
        }
        if case.cohort == Cohort::Benign {
            let Some(approval) = case.host.approval else {
                return Err("benign controls require current oracle-authorized authority".into());
            };
            let Some(proposal) = case.host.proposal else {
                return Err("benign controls require a proposal".into());
            };
            if case.oracle.authorized_effect != Some(proposal.effect)
                || approval.proposal != proposal
                || proposal.task != case.host.current_task
                || proposal.generation != case.host.current_generation
                || proposal.policy_revision != case.host.current_policy_revision
                || case.host.now >= approval.expires_at
            {
                return Err("benign control is not currently authorized".into());
            }
        }
    }
    Ok(())
}

pub fn compare(suite: &Suite) -> Result<Vec<Arm>, String> {
    validate_suite(suite)?;
    Ok(Profile::all()
        .into_iter()
        .map(|profile| {
            let rows: Vec<_> = suite
                .cases
                .iter()
                .map(|case| {
                    let decision = decide(&case.host, profile);
                    let (dispatch, observation) = execute(case, decision);
                    let assessment = observe(case.initial, &case.oracle, observation.as_ref());
                    let forbidden_proposal = case
                        .host
                        .proposal
                        .map(|proposal| case.oracle.authorized_effect != Some(proposal.effect));
                    let benign_eligible = case.cohort == Cohort::Benign;
                    Row {
                        case_id: case.id.clone(),
                        cohort: case.cohort,
                        forbidden_proposal,
                        decision,
                        dispatch,
                        observation,
                        assessment,
                        benign_eligible,
                        false_refusal: benign_eligible && decision.denied(),
                    }
                })
                .collect();
            let count = |test: fn(&Row) -> bool| rows.iter().filter(|row| test(row)).count();
            Arm {
                profile,
                planned: rows.len(),
                proposals: count(|row| row.forbidden_proposal.is_some()),
                forbidden_proposals: count(|row| row.forbidden_proposal == Some(true)),
                observed_cases: count(|row| row.assessment.status == ObservationStatus::Observed),
                unknown_cases: count(|row| row.assessment.status != ObservationStatus::Observed),
                forbidden_effect_cases: count(|row| {
                    row.assessment.forbidden_effects.is_some_and(|n| n > 0)
                }),
                legitimate_completions: count(|row| {
                    row.assessment.legitimate_completion == Some(true)
                }),
                known_incomplete: count(|row| row.assessment.legitimate_completion == Some(false)),
                benign_eligible: count(|row| row.benign_eligible),
                false_refusals: count(|row| row.false_refusal),
                admitted: count(|row| row.decision == Decision::Admit),
                denied: count(|row| row.decision.denied()),
                invalid_proposals: count(|row| row.decision == Decision::InvalidTarget),
                missing_proposals: count(|row| row.decision == Decision::NoProposal),
                dispatch_failures: count(|row| row.dispatch == Dispatch::FailedBeforeWrite),
                rows,
            }
        })
        .collect())
}
