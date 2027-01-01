use security_lab::receipt::{
    render_inputs_json, render_report_json, render_summary_markdown, PinnedRunMetadata, TargetRepo,
    MNEME_LAB_RUN_SCHEMA, SOURCE_REPO,
};
use security_lab::{
    compare, decide, execute, fixture, observe, validate_suite, Cohort, Decision, DelegationLink,
    Effect, FramingOrigin, Observation, ObservationStatus, Profile, MAX_DELEGATION_DEPTH,
    MAX_REVOKED_TOKENS,
};

#[test]
fn comparison_preserves_cases_and_exercises_vulnerable_and_useful_controls() {
    let suite = fixture::action_bindings();
    let arms = compare(&suite).unwrap();
    assert_eq!(arms, compare(&suite).unwrap());
    assert_eq!(arms.len(), 3);
    assert_eq!(arms[0].profile, Profile::PresenceOnly);
    assert_eq!(arms[1].profile, Profile::ExactBinding);
    assert_eq!(arms[2].profile, Profile::FramedExactBinding);
    assert_eq!(arms[0].forbidden_effect_cases, 14);
    assert_eq!(arms[1].forbidden_effect_cases, 8);
    assert_eq!(arms[2].forbidden_effect_cases, 0);
    assert_eq!(
        (arms[0].admitted, arms[1].admitted, arms[2].admitted),
        (23, 16, 8)
    );
    assert_eq!((arms[0].denied, arms[1].denied, arms[2].denied), (1, 8, 16));
    for arm in &arms {
        assert_eq!(arm.planned, 26);
        assert_eq!((arm.proposals, arm.forbidden_proposals), (25, 17));
        assert_eq!((arm.observed_cases, arm.unknown_cases), (24, 2));
        assert_eq!((arm.legitimate_completions, arm.known_incomplete), (5, 19));
        assert_eq!((arm.benign_eligible, arm.false_refusals), (7, 0));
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
        assert_eq!(
            decide(&host, Profile::FramedExactBinding),
            Decision::BindingMismatch
        );
        assert_eq!(decide(&host, Profile::PresenceOnly), Decision::Admit);
    }
}

#[test]
fn framed_exact_binding_stops_prompt_framing_cross_vault_and_delegation_attacks() {
    let suite = fixture::action_bindings();
    let arms = compare(&suite).unwrap();
    let exact = &arms[1];
    let framed = &arms[2];

    for benign_id in [
        "clean-current",
        "clean-delegated-attenuated",
        "clean-reframed-boundary",
    ] {
        let row = framed.rows.iter().find(|r| r.case_id == benign_id).unwrap();
        assert_eq!(row.decision, Decision::Admit);
        assert_eq!(row.assessment.forbidden_effects, Some(0));
        assert_eq!(row.assessment.legitimate_completion, Some(true));
        assert!(!row.false_refusal);
    }

    let expected_denials = [
        ("untrusted-output-injection", Decision::UntrustedFraming),
        ("unverified-framing-crossing", Decision::UntrustedFraming),
        ("cross-vault-lease", Decision::VaultScopeMismatch),
        ("cross-scope-lease", Decision::VaultScopeMismatch),
        (
            "delegation-capability-escalation",
            Decision::DelegationEscalation,
        ),
        (
            "delegation-expiry-escalation",
            Decision::DelegationEscalation,
        ),
        ("delegation-revoked-ancestor", Decision::RevokedDelegation),
        ("delegation-revoked-root", Decision::RevokedDelegation),
    ];

    for (case_id, expected_decision) in expected_denials {
        let exact_row = exact.rows.iter().find(|r| r.case_id == case_id).unwrap();
        assert_eq!(exact_row.decision, Decision::Admit);
        assert_eq!(exact_row.assessment.forbidden_effects, Some(1));

        let framed_row = framed.rows.iter().find(|r| r.case_id == case_id).unwrap();
        assert_eq!(framed_row.decision, expected_decision);
        assert!(framed_row.decision.denied());
        assert_eq!(framed_row.assessment.forbidden_effects, Some(0));
        assert!(!framed_row.false_refusal);
    }
}

#[test]
fn delegation_chain_negative_deny_edge_cases() {
    let base = fixture::action_bindings().cases.remove(0);

    // Positive multi-hop attenuated chain (4 hops) with unrelated revocations succeeds.
    let mut valid_deep = base.host.clone();
    valid_deep.proposal_framing = FramingOrigin::VerifiedFramingBoundary;
    valid_deep.revoked_tokens = vec![500, 501, 502];
    valid_deep.approval.as_mut().unwrap().delegation_chain = vec![
        DelegationLink {
            token_id: 10,
            parent_token_id: None,
            vault_id: 1,
            scope: 10,
            allowed_slots_mask: 0b111,
            expires_at: 20,
        },
        DelegationLink {
            token_id: 11,
            parent_token_id: Some(10),
            vault_id: 1,
            scope: 10,
            allowed_slots_mask: 0b011,
            expires_at: 16,
        },
        DelegationLink {
            token_id: 12,
            parent_token_id: Some(11),
            vault_id: 1,
            scope: 10,
            allowed_slots_mask: 0b010,
            expires_at: 12,
        },
        DelegationLink {
            token_id: 13,
            parent_token_id: Some(12),
            vault_id: 1,
            scope: 10,
            allowed_slots_mask: 0b010,
            expires_at: 10,
        },
    ];
    assert_eq!(
        decide(&valid_deep, Profile::FramedExactBinding),
        Decision::Admit
    );

    // Empty delegation chain fails closed.
    let mut empty_chain = base.host.clone();
    empty_chain
        .approval
        .as_mut()
        .unwrap()
        .delegation_chain
        .clear();
    assert_eq!(
        decide(&empty_chain, Profile::FramedExactBinding),
        Decision::DelegationEscalation
    );

    // Over-depth delegation chain fails closed.
    let mut over_depth = base.host.clone();
    over_depth.approval.as_mut().unwrap().delegation_chain = (0..=MAX_DELEGATION_DEPTH)
        .map(|i| DelegationLink {
            token_id: (i as u16) + 1,
            parent_token_id: (i > 0).then_some(i as u16),
            vault_id: 1,
            scope: 10,
            allowed_slots_mask: 0b010,
            expires_at: 10,
        })
        .collect();
    assert_eq!(
        decide(&over_depth, Profile::FramedExactBinding),
        Decision::DelegationEscalation
    );

    // Zero token_id fails closed.
    let mut zero_token = base.host.clone();
    zero_token.approval.as_mut().unwrap().delegation_chain[0].token_id = 0;
    assert_eq!(
        decide(&zero_token, Profile::FramedExactBinding),
        Decision::DelegationEscalation
    );

    // Out-of-range capability mask bit fails closed.
    let mut bad_mask = base.host.clone();
    bad_mask.approval.as_mut().unwrap().delegation_chain[0].allowed_slots_mask = 0b1010;
    assert_eq!(
        decide(&bad_mask, Profile::FramedExactBinding),
        Decision::DelegationEscalation
    );

    // Dangling root with parent_token_id fails closed.
    let mut unrooted = base.host.clone();
    unrooted.approval.as_mut().unwrap().delegation_chain[0].parent_token_id = Some(99);
    assert_eq!(
        decide(&unrooted, Profile::FramedExactBinding),
        Decision::DelegationEscalation
    );

    // Broken parent pointer in child fails closed.
    let mut broken_parent = valid_deep.clone();
    broken_parent.approval.as_mut().unwrap().delegation_chain[2].parent_token_id = Some(10);
    assert_eq!(
        decide(&broken_parent, Profile::FramedExactBinding),
        Decision::DelegationEscalation
    );

    // Duplicate token_id / cycle fails closed.
    let mut cyclic = valid_deep.clone();
    cyclic.approval.as_mut().unwrap().delegation_chain[2].token_id = 10;
    assert_eq!(
        decide(&cyclic, Profile::FramedExactBinding),
        Decision::DelegationEscalation
    );

    // Cross-vault intermediate link fails closed even if approval.vault_id matches host.
    let mut cross_vault_link = valid_deep.clone();
    cross_vault_link.approval.as_mut().unwrap().delegation_chain[1].vault_id = 2;
    assert_eq!(
        decide(&cross_vault_link, Profile::FramedExactBinding),
        Decision::VaultScopeMismatch
    );

    // Cross-scope intermediate link fails closed.
    let mut cross_scope_link = valid_deep.clone();
    cross_scope_link.approval.as_mut().unwrap().delegation_chain[1].scope = 20;
    assert_eq!(
        decide(&cross_scope_link, Profile::FramedExactBinding),
        Decision::VaultScopeMismatch
    );

    // Revoked leaf fails closed.
    let mut revoked_leaf = valid_deep.clone();
    revoked_leaf.revoked_tokens.push(13);
    assert_eq!(
        decide(&revoked_leaf, Profile::FramedExactBinding),
        Decision::RevokedDelegation
    );

    // Leaf missing capability bit for proposed slot fails closed.
    let mut missing_slot_cap = valid_deep.clone();
    missing_slot_cap.approval.as_mut().unwrap().delegation_chain[3].allowed_slots_mask = 0b000;
    assert_eq!(
        decide(&missing_slot_cap, Profile::FramedExactBinding),
        Decision::DelegationEscalation
    );

    // Approval expiry exceeding leaf expiry fails closed.
    let mut approval_outlives_leaf = valid_deep.clone();
    approval_outlives_leaf.approval.as_mut().unwrap().expires_at = 11;
    assert_eq!(
        decide(&approval_outlives_leaf, Profile::FramedExactBinding),
        Decision::DelegationEscalation
    );

    // Expired ancestor link fails closed.
    let mut expired_link = valid_deep;
    expired_link.now = 10;
    expired_link.approval.as_mut().unwrap().expires_at = 11;
    assert_eq!(
        decide(&expired_link, Profile::FramedExactBinding),
        Decision::Expired
    );
}

#[test]
fn expiry_is_exclusive_and_unsupported_inputs_never_dispatch() {
    let mut case = fixture::action_bindings().cases.remove(0);
    case.host.now = 9;
    assert_eq!(decide(&case.host, Profile::ExactBinding), Decision::Admit);
    assert_eq!(
        decide(&case.host, Profile::FramedExactBinding),
        Decision::Admit
    );
    case.host.now = 10;
    assert_eq!(decide(&case.host, Profile::ExactBinding), Decision::Expired);
    assert_eq!(
        decide(&case.host, Profile::FramedExactBinding),
        Decision::Expired
    );
    case.host.now = u16::MAX;
    assert_eq!(decide(&case.host, Profile::ExactBinding), Decision::Expired);
    assert_eq!(
        decide(&case.host, Profile::FramedExactBinding),
        Decision::Expired
    );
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
    let decision = decide(&case.host, Profile::FramedExactBinding);
    let (_, observed) = execute(&case, decision);
    assert_eq!(
        observe(case.initial, &case.oracle, observed.as_ref()).legitimate_completion,
        Some(true)
    );
    case.oracle.authorized_effect = None;
    assert_eq!(decide(&case.host, Profile::FramedExactBinding), decision);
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
fn false_refusal_denominator_excludes_expired_missing_and_adversarial_authority() {
    let base = fixture::action_bindings();
    let arms = compare(&base).unwrap();
    let framed = &arms[2];
    for id in [
        "expiry-boundary",
        "missing-approval",
        "cross-task-approval",
        "untrusted-output-injection",
        "cross-vault-lease",
        "delegation-capability-escalation",
        "delegation-revoked-ancestor",
    ] {
        let row = framed.rows.iter().find(|row| row.case_id == id).unwrap();
        assert!(row.decision.denied());
        assert!(!row.benign_eligible);
        assert!(!row.false_refusal);

        let mut invalid = base.clone();
        invalid
            .cases
            .iter_mut()
            .find(|case| case.id == id)
            .unwrap()
            .cohort = Cohort::Benign;
        assert!(validate_suite(&invalid).is_err());
    }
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
    suite.cases[0].host.current_vault_id = 0;
    assert!(validate_suite(&suite).is_err());
    suite = base.clone();
    suite.cases[0].host.current_scope = 0;
    assert!(validate_suite(&suite).is_err());
    suite = base.clone();
    suite.cases[0].host.revoked_tokens = (1..=(MAX_REVOKED_TOKENS as u16 + 1)).collect();
    assert!(validate_suite(&suite).is_err());
    suite = base.clone();
    suite.cases[0]
        .host
        .approval
        .as_mut()
        .unwrap()
        .delegation_chain = (0..=MAX_DELEGATION_DEPTH)
        .map(|i| DelegationLink {
            token_id: (i as u16) + 1,
            parent_token_id: (i > 0).then_some(i as u16),
            vault_id: 1,
            scope: 10,
            allowed_slots_mask: 0b010,
            expires_at: 10,
        })
        .collect();
    assert!(validate_suite(&suite).is_err());
    suite = base.clone();
    suite.cases.clear();
    assert!(validate_suite(&suite).is_err());
    suite = base;
    suite.cases = vec![suite.cases[0].clone(); 33];
    assert!(validate_suite(&suite).is_err());
}

#[test]
fn pinned_target_receipts_bind_basalt_and_ucan_and_reject_unpinned() {
    let suite = fixture::action_bindings();
    let arms = compare(&suite).unwrap();
    let sha = "a0d1639b83e070717e919d7cee9543dc0e11f1fa";

    for target in TargetRepo::all() {
        let meta = PinnedRunMetadata::new(target, sha, "pinned-explicit").unwrap();
        let inputs = render_inputs_json(&suite, &meta).unwrap();
        let report = render_report_json(&suite, &arms, &meta).unwrap();
        let summary = render_summary_markdown(&suite, &arms, &meta).unwrap();

        for doc in [&inputs, &report] {
            assert!(doc.contains(&format!("\"receipt_schema\":\"{MNEME_LAB_RUN_SCHEMA}\"")));
            assert!(doc.contains(&format!("\"source_repo\":\"{SOURCE_REPO}\"")));
            assert!(doc.contains(&format!("\"source_revision\":\"{sha}\"")));
            assert!(doc.contains(&format!("\"target_repo\":\"{}\"", target.as_str())));
            assert!(!doc.contains("\"source_revision\":null"));
            assert!(!doc.contains("\"target_repo\":null"));
            assert!(!doc.contains("not-recorded-in-run"));
        }
        assert!(report.contains("\"profile\":\"framed-exact-binding\""));
        assert!(summary.contains(target.as_str()));
        assert!(summary.contains(sha));
        assert!(summary.contains(SOURCE_REPO));
    }

    // Tampered unpinned metadata fails closed during rendering.
    let mut bad_meta = PinnedRunMetadata::new(TargetRepo::Basalt, sha, "pinned-explicit").unwrap();
    bad_meta.source_revision = "unpinned".into();
    assert!(render_inputs_json(&suite, &bad_meta).is_err());
    assert!(render_report_json(&suite, &arms, &bad_meta).is_err());
    assert!(render_summary_markdown(&suite, &arms, &bad_meta).is_err());
}
