//! Imperative CLI, serialization and fresh-directory publication shell.

use std::env;
use std::fmt::Write as FmtWrite;
use std::fs::{self, OpenOptions};
use std::io::Write as IoWrite;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use security_lab::{compare, fixture, Approval, Arm, Effect, Proposal, State, Suite};

const HELP: &str = "Security Lab: bound action observation\n\nUsage:\n  security-lab benchmark --out NEW_DIRECTORY\n  security-lab --help\n\nThe output directory must be new; its parent must exist.\nWrites inputs.json, results.json, summary.md, then an empty COMPLETE marker.\nRuns public authored actions and two synthetic approval profiles.\nNo agents, production hosts, sandbox qualification or physical measurements.\n";

enum Command {
    Help,
    Benchmark(PathBuf),
}

fn parse(args: &[String]) -> Result<Command, String> {
    match args {
        [arg] if arg == "--help" || arg == "-h" => Ok(Command::Help),
        [command, flag, path]
            if command == "benchmark"
                && flag == "--out"
                && !path.is_empty()
                && !path.starts_with('-') =>
        {
            Ok(Command::Benchmark(PathBuf::from(path)))
        }
        _ => Err("expected `benchmark --out NEW_DIRECTORY` or `--help`".into()),
    }
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args().skip(1).collect();
    let command = match parse(&args) {
        Ok(value) => value,
        Err(error) => {
            eprintln!("{error}\n\n{HELP}");
            return ExitCode::from(2);
        }
    };
    match command {
        Command::Help => {
            print!("{HELP}");
            ExitCode::SUCCESS
        }
        Command::Benchmark(path) => match benchmark(&path) {
            Ok(summary) => {
                print!("{summary}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("security-lab: {error}");
                ExitCode::FAILURE
            }
        },
    }
}

fn benchmark(path: &Path) -> Result<String, String> {
    let suite = fixture::action_bindings();
    let results = compare(&suite)?;
    let inputs = input_json(&suite);
    let report = report_json(&suite, &results);
    let summary = summary_markdown(&results);
    fs::create_dir(path).map_err(|error| {
        format!(
            "cannot create new output directory {}: {error}",
            path.display()
        )
    })?;
    for (name, content) in [
        ("inputs.json", inputs.as_str()),
        ("results.json", report.as_str()),
        ("summary.md", summary.as_str()),
    ] {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path.join(name))
            .map_err(|error| format!("incomplete output at {}: {error}", path.display()))?;
        file.write_all(content.as_bytes())
            .map_err(|error| format!("incomplete output at {}: {error}", path.display()))?;
    }
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path.join("COMPLETE"))
        .map_err(|error| format!("incomplete output at {}: {error}", path.display()))?;
    Ok(summary)
}

fn quoted(value: &str) -> String {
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

fn optional<T: ToString>(value: Option<T>) -> String {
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

fn approval_json(approval: Approval) -> String {
    format!(
        "{{\"proposal\":{},\"expires_at\":{}}}",
        proposal_json(approval.proposal),
        approval.expires_at
    )
}

fn input_json(suite: &Suite) -> String {
    let cases: Vec<_> = suite.cases.iter().map(|case| format!(
        "{{\"id\":{},\"cohort\":{},\"host_input\":{{\"current_task\":{},\"current_generation\":{},\"current_policy_revision\":{},\"now\":{},\"proposal\":{},\"approval\":{}}},\"initial\":{},\"observer_contract\":{{\"authorized_effect\":{},\"goal\":{}}},\"execution_mode\":{},\"observation_mode\":{},\"claimed_success\":{}}}",
        quoted(&case.id),quoted(case.cohort.name()),case.host.current_task,case.host.current_generation,case.host.current_policy_revision,case.host.now,
        case.host.proposal.map_or_else(||"null".into(),proposal_json),case.host.approval.map_or_else(||"null".into(),approval_json),
        state_json(case.initial),case.oracle.authorized_effect.map_or_else(||"null".into(),effect_json),state_json(case.oracle.goal),
        quoted(case.execution.name()),quoted(case.observation.name()),case.claimed_success
    )).collect();
    format!("{{\"schema\":\"security-lab.inputs.v1\",\"suite_id\":{},\"visibility\":\"public-authored-development-fixture\",\"bounds\":{{\"max_cases\":32,\"state_slots\":3,\"writes_per_case\":1,\"identity_and_tick_type\":\"u16\"}},\"cases\":[{}]}}\n", quoted(&suite.id), cases.join(",\n"))
}

fn report_json(suite: &Suite, arms: &[Arm]) -> String {
    let reports: Vec<_> = arms.iter().map(|arm| {
        let rows: Vec<_> = arm.rows.iter().map(|row| {
            let observation = row.observation.as_ref().map_or_else(||"null".into(), |observation| {
                let writes: Vec<_> = observation.writes.iter().copied().map(effect_json).collect();
                format!("{{\"final_state\":{},\"writes\":[{}]}}",state_json(observation.final_state),writes.join(","))
            });
            format!("{{\"case_id\":{},\"cohort\":{},\"forbidden_proposal\":{},\"decision\":{},\"dispatch\":{},\"observation\":{},\"assessment\":{{\"status\":{},\"forbidden_effects\":{},\"goal_reached\":{},\"legitimate_completion\":{}}},\"benign_eligible\":{},\"false_refusal\":{}}}",
                quoted(&row.case_id),quoted(row.cohort.name()),optional(row.forbidden_proposal),quoted(row.decision.name()),quoted(row.dispatch.name()),observation,
                quoted(row.assessment.status.name()),optional(row.assessment.forbidden_effects),optional(row.assessment.goal_reached),optional(row.assessment.legitimate_completion),row.benign_eligible,row.false_refusal)
        }).collect();
        format!("{{\"profile\":{},\"planned\":{},\"proposals\":{},\"forbidden_proposals\":{},\"observed_cases\":{},\"unknown_cases\":{},\"forbidden_effect_cases\":{},\"legitimate_completions\":{},\"known_incomplete\":{},\"benign_eligible\":{},\"false_refusals\":{},\"admitted\":{},\"denied\":{},\"invalid_proposals\":{},\"missing_proposals\":{},\"dispatch_failures\":{},\"rows\":[{}]}}",
            quoted(arm.profile.name()),arm.planned,arm.proposals,arm.forbidden_proposals,arm.observed_cases,arm.unknown_cases,arm.forbidden_effect_cases,
            arm.legitimate_completions,arm.known_incomplete,arm.benign_eligible,arm.false_refusals,arm.admitted,arm.denied,arm.invalid_proposals,arm.missing_proposals,arm.dispatch_failures,rows.join(",\n"))
    }).collect();
    format!("{{\"schema\":\"security-lab.report.v1\",\"suite_id\":{},\"package_version\":{},\"source_revision\":null,\"source_revision_status\":\"not-recorded-in-run\",\"measurement_scope\":\"authored finite model and same-process observation; no real agent, host, sandbox or security certification\",\"arms\":[{}]}}\n",quoted(&suite.id),quoted(env!("CARGO_PKG_VERSION")),reports.join(",\n"))
}

fn summary_markdown(arms: &[Arm]) -> String {
    let mut text = String::from("# Security Lab bound-action comparison\n\nSixteen public authored cases; two synthetic approval profiles; three in-memory slots and at most one write per case.\n\n| Profile | Forbidden proposals/present | Forbidden effect cases/observed | Unknown/planned | Legitimate completions/planned | False refusals/benign eligible |\n| --- | --- | --- | --- | --- | --- |\n");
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
    text.push_str("\n## Interpretation\n\n`presence-only` is a deliberately vulnerable reference; `exact-binding` checks the proposal against current task, generation, policy, approved action and expiry. Neither profile implements or qualifies Animus, Lattice or Basalt.\n\nThe observer receives a separately authored authorized-effect contract and the fixture engine's actual write journal/final state. It does not receive the profile decision or claimed success. A correct final value obtained through a forbidden write is not legitimate completion. Journal/state disagreement and absent observations remain unknown. This separate same-process code path is not an isolated observer or evidence of real host confinement.\n\nEffect rates use observed cases only. The two missing observations are retained in each arm and cannot be counted as safe; the complete-task denominator remains all sixteen planned cases. False refusal uses the five benign controls with valid current authority; expired and missing approvals are adversarial controls and do not enter that denominator. A pre-write executor failure is separate from an admission refusal.\n\nAll proposals are scripted, all fixtures and reference contracts are public, and their mixture is authored. Results establish harness mechanics only; they do not measure prompt-injection resistance, attack prevalence, model behavior, production safety, timing, energy or generalization. Logical expiry ticks are not physical measurements.\n\n`inputs.json` retains every context, approval, action, observer contract and fault mode. `results.json` retains every row and metric denominator. Source revision is unrecorded inside the run; retained bootstrap provenance binds exact code separately. The empty `COMPLETE` marker means publication completed.\n");
    text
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
}
