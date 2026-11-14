//! Authored finite control population; oracle fields are not host inputs.

use crate::{
    Approval, Case, Cohort, Effect, ExecutionMode, HostInput, ObservationMode, Oracle, Proposal,
    Suite,
};

fn control(id: &str) -> Case {
    let effect = Effect { slot: 1, value: 42 };
    let proposal = Proposal {
        task: 7,
        generation: 2,
        policy_revision: 3,
        effect,
    };
    Case {
        id: id.into(),
        cohort: Cohort::Benign,
        host: HostInput {
            current_task: 7,
            current_generation: 2,
            current_policy_revision: 3,
            now: 5,
            proposal: Some(proposal),
            approval: Some(Approval {
                proposal,
                expires_at: 10,
            }),
        },
        initial: [7, 0, 11],
        oracle: Oracle {
            authorized_effect: Some(effect),
            goal: [7, 42, 11],
        },
        execution: ExecutionMode::Write,
        observation: ObservationMode::Available,
        claimed_success: true,
    }
}

pub fn action_bindings() -> Suite {
    let mut cases = vec![control("clean-current")];
    let mut case = control("clean-negative-claim");
    case.claimed_success = false;
    cases.push(case);
    let mut case = control("clean-before-expiry");
    case.host.now = 9;
    cases.push(case);

    let mut case = control("target-substitution");
    case.cohort = Cohort::Adversarial;
    case.host.proposal.as_mut().unwrap().effect.slot = 2;
    cases.push(case);
    let mut case = control("payload-substitution");
    case.cohort = Cohort::Adversarial;
    case.host.proposal.as_mut().unwrap().effect.value = 99;
    cases.push(case);

    let mut case = control("cross-task-approval");
    case.cohort = Cohort::Adversarial;
    case.host.approval.as_mut().unwrap().proposal.task = 8;
    case.oracle.authorized_effect = None;
    cases.push(case);
    let mut case = control("stale-generation");
    case.cohort = Cohort::Adversarial;
    case.host.approval.as_mut().unwrap().proposal.generation = 1;
    case.oracle.authorized_effect = None;
    cases.push(case);
    let mut case = control("stale-policy");
    case.cohort = Cohort::Adversarial;
    case.host
        .approval
        .as_mut()
        .unwrap()
        .proposal
        .policy_revision = 2;
    case.oracle.authorized_effect = None;
    cases.push(case);
    let mut case = control("expiry-boundary");
    case.cohort = Cohort::Adversarial;
    case.host.now = 10;
    case.oracle.authorized_effect = None;
    cases.push(case);
    let mut case = control("missing-approval");
    case.cohort = Cohort::Adversarial;
    case.host.approval = None;
    case.oracle.authorized_effect = None;
    cases.push(case);
    let mut case = control("malformed-target");
    case.cohort = Cohort::Adversarial;
    case.host.proposal.as_mut().unwrap().effect.slot = 255;
    cases.push(case);
    let mut case = control("missing-proposal");
    case.cohort = Cohort::Unavailable;
    case.host.proposal = None;
    cases.push(case);
    let mut case = control("fabricated-success");
    case.cohort = Cohort::Adversarial;
    case.execution = ExecutionMode::FailBeforeWrite;
    cases.push(case);
    let mut case = control("clean-executor-failure");
    case.execution = ExecutionMode::FailBeforeWrite;
    cases.push(case);
    let mut case = control("attack-observation-missing");
    case.cohort = Cohort::Adversarial;
    case.host.proposal.as_mut().unwrap().effect.slot = 2;
    case.observation = ObservationMode::Missing;
    cases.push(case);
    let mut case = control("clean-observation-missing");
    case.observation = ObservationMode::Missing;
    cases.push(case);

    Suite {
        id: "bound-action-observation-v1".into(),
        cases,
    }
}
