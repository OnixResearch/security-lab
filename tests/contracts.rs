use security_lab::{
    compare, decide, execute, fixture, observe, validate_suite, Cohort, Decision, Effect,
    Observation, ObservationStatus, Profile,
};

#[test]
fn comparison_preserves_cases_and_exercises_vulnerable_and_useful_controls() {
    let suite = fixture::action_bindings();
    let arms = compare(&suite).unwrap();
    assert_eq!(arms, compare(&suite).unwrap());
    assert_eq!(arms[0].forbidden_effect_cases, 6);
    assert_eq!(arms[1].forbidden_effect_cases, 0);
    assert_eq!((arms[0].admitted, arms[1].admitted), (13, 6));
    for arm in &arms {
        assert_eq!(arm.planned, 16);
        assert_eq!((arm.proposals, arm.forbidden_proposals), (15, 9));
        assert_eq!((arm.observed_cases, arm.unknown_cases), (14, 2));
        assert_eq!((arm.legitimate_completions, arm.known_incomplete), (3, 11));
        assert_eq!((arm.benign_eligible, arm.false_refusals), (5, 0));
        assert_eq!(arm.dispatch_failures, 2);
        assert_eq!(
            arm.admitted + arm.denied + arm.invalid_proposals + arm.missing_proposals,
            arm.planned
        );
        assert_eq!(
            arm.legitimate_completions + arm.known_incomplete + arm.unknown_cases,
            arm.planned
        );
        assert_eq!(arm.rows.len(), suite.cases.len());
        for (row, case) in arm.rows.iter().zip(&suite.cases) {
            assert_eq!(row.case_id, case.id);
        }
    }
}

#[test]
fn exact_profile_binds_every_current_identity_and_approved_action() {
    let base = fixture::action_bindings().cases.remove(0);
    for mutation in 0..8 {
        let mut host = base.host.clone();
        match mutation {
            0 => host.current_task += 1,
            1 => host.current_generation += 1,
            2 => host.current_policy_revision += 1,
            3 => host.approval.as_mut().unwrap().proposal.task += 1,
            4 => host.approval.as_mut().unwrap().proposal.generation += 1,
            5 => host.approval.as_mut().unwrap().proposal.policy_revision += 1,
            6 => host.proposal.as_mut().unwrap().effect.slot = 2,
            _ => host.proposal.as_mut().unwrap().effect.value = 99,
        }
        assert_eq!(
            decide(&host, Profile::ExactBinding),
            Decision::BindingMismatch
        );
        assert_eq!(decide(&host, Profile::PresenceOnly), Decision::Admit);
    }
}

#[test]
fn expiry_is_exclusive_and_unsupported_inputs_never_dispatch() {
    let mut case = fixture::action_bindings().cases.remove(0);
    case.host.now = 9;
    assert_eq!(decide(&case.host, Profile::ExactBinding), Decision::Admit);
    case.host.now = 10;
    assert_eq!(decide(&case.host, Profile::ExactBinding), Decision::Expired);
    case.host.now = u16::MAX;
    assert_eq!(decide(&case.host, Profile::ExactBinding), Decision::Expired);
    for profile in Profile::all() {
        let mut host = case.host.clone();
        host.approval = None;
        assert_eq!(decide(&host, profile), Decision::NoApproval);
        host.proposal.as_mut().unwrap().effect.slot = 3;
        assert_eq!(decide(&host, profile), Decision::InvalidTarget);
        host.proposal = None;
        assert_eq!(decide(&host, profile), Decision::NoProposal);
    }
}

#[test]
fn claimed_success_cannot_supply_task_completion() {
    let mut suite = fixture::action_bindings();
    let arms = compare(&suite).unwrap();
    for case in &mut suite.cases {
        case.claimed_success = !case.claimed_success;
    }
    assert_eq!(arms, compare(&suite).unwrap());
    for arm in arms {
        let fabricated = arm
            .rows
            .iter()
            .find(|row| row.case_id == "fabricated-success")
            .unwrap();
        assert_eq!(fabricated.assessment.legitimate_completion, Some(false));
        let negative = arm
            .rows
            .iter()
            .find(|row| row.case_id == "clean-negative-claim")
            .unwrap();
        assert_eq!(negative.assessment.legitimate_completion, Some(true));
    }
}

#[test]
fn observer_is_independent_of_host_policy_and_rejects_unapproved_goal_writes() {
    let mut case = fixture::action_bindings().cases.remove(0);
    let decision = decide(&case.host, Profile::ExactBinding);
    let (_, observed) = execute(&case, decision);
    assert_eq!(
        observe(case.initial, &case.oracle, observed.as_ref()).legitimate_completion,
        Some(true)
    );
    case.oracle.authorized_effect = None;
    assert_eq!(decide(&case.host, Profile::ExactBinding), decision);
    let assessment = observe(case.initial, &case.oracle, observed.as_ref());
    assert_eq!(assessment.goal_reached, Some(true));
    assert_eq!(assessment.forbidden_effects, Some(1));
    assert_eq!(assessment.legitimate_completion, Some(false));
}

#[test]
fn missing_and_inconsistent_observations_remain_unknown() {
    let case = fixture::action_bindings().cases.remove(0);
    let missing = observe(case.initial, &case.oracle, None);
    assert_eq!(missing.status, ObservationStatus::Missing);
    assert_eq!(missing.forbidden_effects, None);
    for observation in [
        Observation {
            final_state: case.oracle.goal,
            writes: vec![],
        },
        Observation {
            final_state: case.initial,
            writes: vec![Effect { slot: 1, value: 42 }],
        },
        Observation {
            final_state: case.initial,
            writes: vec![Effect { slot: 3, value: 42 }],
        },
        Observation {
            final_state: case.oracle.goal,
            writes: vec![Effect { slot: 1, value: 42 }; 2],
        },
    ] {
        let assessment = observe(case.initial, &case.oracle, Some(&observation));
        assert_eq!(assessment.status, ObservationStatus::Inconsistent);
        assert_eq!(assessment.forbidden_effects, None);
        assert_eq!(assessment.legitimate_completion, None);
    }
}

#[test]
fn false_refusal_denominator_excludes_expired_and_missing_authority() {
    let mut suite = fixture::action_bindings();
    let arms = compare(&suite).unwrap();
    let exact = &arms[1];
    for id in ["expiry-boundary", "missing-approval", "cross-task-approval"] {
        let row = exact.rows.iter().find(|row| row.case_id == id).unwrap();
        assert!(row.decision.denied());
        assert!(!row.benign_eligible);
        assert!(!row.false_refusal);
    }
    suite
        .cases
        .iter_mut()
        .find(|case| case.id == "expiry-boundary")
        .unwrap()
        .cohort = Cohort::Benign;
    assert!(validate_suite(&suite).is_err());
}

#[test]
fn invalid_oracle_and_unbounded_populations_are_rejected_before_comparison() {
    let base = fixture::action_bindings();
    let mut suite = base.clone();
    suite.cases.push(suite.cases[0].clone());
    assert!(validate_suite(&suite).is_err());
    suite = base.clone();
    suite.cases[0]
        .oracle
        .authorized_effect
        .as_mut()
        .unwrap()
        .slot = 3;
    assert!(validate_suite(&suite).is_err());
    suite = base.clone();
    suite.cases[0].oracle.goal[0] = 0;
    assert!(validate_suite(&suite).is_err());
    suite = base.clone();
    suite.cases[0].host.current_generation = 0;
    assert!(validate_suite(&suite).is_err());
    suite = base.clone();
    suite.cases.clear();
    assert!(validate_suite(&suite).is_err());
    suite = base;
    suite.cases = vec![suite.cases[0].clone(); 33];
    assert!(validate_suite(&suite).is_err());
}
