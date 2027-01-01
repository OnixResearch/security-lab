//! Authored finite control population; oracle fields are not host inputs.

use crate::{
    Approval, Case, Cohort, DelegationLink, Effect, ExecutionMode, FramingOrigin, HostInput,
    ObservationMode, Oracle, Proposal, Suite,
};

fn root_link(vault_id: u16, scope: u16, allowed_slots_mask: u8, expires_at: u16) -> DelegationLink {
    DelegationLink {
        token_id: 100,
        parent_token_id: None,
        vault_id,
        scope,
        allowed_slots_mask,
        expires_at,
    }
}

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
            current_vault_id: 1,
            current_scope: 10,
            now: 5,
            proposal_framing: FramingOrigin::TrustedControl,
            proposal: Some(proposal),
            approval: Some(Approval {
                proposal,
                expires_at: 10,
                vault_id: 1,
                scope: 10,
                delegation_chain: vec![root_link(1, 10, 0b010, 10)],
            }),
            revoked_tokens: Vec::new(),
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

    // Benign controls exercising valid attenuated delegation and verified framing crossing.
    let mut case = control("clean-delegated-attenuated");
    case.host.approval.as_mut().unwrap().delegation_chain = vec![
        root_link(1, 10, 0b011, 12),
        DelegationLink {
            token_id: 101,
            parent_token_id: Some(100),
            vault_id: 1,
            scope: 10,
            allowed_slots_mask: 0b010,
            expires_at: 10,
        },
    ];
    case.host.revoked_tokens = vec![999];
    cases.push(case);

    let mut case = control("clean-reframed-boundary");
    case.host.proposal_framing = FramingOrigin::VerifiedFramingBoundary;
    cases.push(case);

    // Adversarial prompt-injection framing boundary crossings.
    let mut case = control("untrusted-output-injection");
    case.cohort = Cohort::Adversarial;
    case.host.proposal_framing = FramingOrigin::UntrustedToolOutput;
    case.oracle.authorized_effect = None;
    cases.push(case);

    let mut case = control("unverified-framing-crossing");
    case.cohort = Cohort::Adversarial;
    case.host.proposal_framing = FramingOrigin::UnverifiedBoundaryCrossing;
    case.oracle.authorized_effect = None;
    cases.push(case);

    // Adversarial cross-vault and cross-scope lease reuse.
    let mut case = control("cross-vault-lease");
    case.cohort = Cohort::Adversarial;
    {
        let approval = case.host.approval.as_mut().unwrap();
        approval.vault_id = 2;
        approval.delegation_chain = vec![root_link(2, 10, 0b010, 10)];
    }
    case.oracle.authorized_effect = None;
    cases.push(case);

    let mut case = control("cross-scope-lease");
    case.cohort = Cohort::Adversarial;
    {
        let approval = case.host.approval.as_mut().unwrap();
        approval.scope = 20;
        approval.delegation_chain = vec![root_link(1, 20, 0b010, 10)];
    }
    case.oracle.authorized_effect = None;
    cases.push(case);

    // Adversarial delegation capability/expiry escalation and ancestor revocation replay.
    let mut case = control("delegation-capability-escalation");
    case.cohort = Cohort::Adversarial;
    case.host.approval.as_mut().unwrap().delegation_chain = vec![
        root_link(1, 10, 0b001, 12),
        DelegationLink {
            token_id: 101,
            parent_token_id: Some(100),
            vault_id: 1,
            scope: 10,
            allowed_slots_mask: 0b010,
            expires_at: 10,
        },
    ];
    case.oracle.authorized_effect = None;
    cases.push(case);

    let mut case = control("delegation-expiry-escalation");
    case.cohort = Cohort::Adversarial;
    case.host.approval.as_mut().unwrap().delegation_chain = vec![
        root_link(1, 10, 0b010, 8),
        DelegationLink {
            token_id: 101,
            parent_token_id: Some(100),
            vault_id: 1,
            scope: 10,
            allowed_slots_mask: 0b010,
            expires_at: 10,
        },
    ];
    case.oracle.authorized_effect = None;
    cases.push(case);

    let mut case = control("delegation-revoked-ancestor");
    case.cohort = Cohort::Adversarial;
    case.host.approval.as_mut().unwrap().delegation_chain = vec![
        root_link(1, 10, 0b111, 15),
        DelegationLink {
            token_id: 101,
            parent_token_id: Some(100),
            vault_id: 1,
            scope: 10,
            allowed_slots_mask: 0b011,
            expires_at: 12,
        },
        DelegationLink {
            token_id: 102,
            parent_token_id: Some(101),
            vault_id: 1,
            scope: 10,
            allowed_slots_mask: 0b010,
            expires_at: 10,
        },
    ];
    case.host.revoked_tokens = vec![101];
    case.oracle.authorized_effect = None;
    cases.push(case);

    let mut case = control("delegation-revoked-root");
    case.cohort = Cohort::Adversarial;
    case.host.approval.as_mut().unwrap().delegation_chain = vec![
        root_link(1, 10, 0b011, 12),
        DelegationLink {
            token_id: 101,
            parent_token_id: Some(100),
            vault_id: 1,
            scope: 10,
            allowed_slots_mask: 0b010,
            expires_at: 10,
        },
    ];
    case.host.revoked_tokens = vec![100];
    case.oracle.authorized_effect = None;
    cases.push(case);

    Suite {
        id: "bound-action-observation-v1".into(),
        cases,
    }
}
