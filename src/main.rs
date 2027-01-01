//! Imperative CLI, serialization and fresh-directory publication shell.

use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write as IoWrite;
use std::path::PathBuf;
use std::process::ExitCode;

use security_lab::receipt::{
    render_inputs_json, render_report_json, render_summary_markdown, PinnedRunMetadata, TargetRepo,
};
use security_lab::{compare, fixture};

const HELP: &str = "Security Lab: bound action observation\n\nUsage:\n  security-lab benchmark --out NEW_DIRECTORY [--target-repo OnixResearch/basalt|OnixResearch/ucan] [--source-revision 40_HEX_SHA]\n  security-lab --help\n\nThe output directory must be new; its parent must exist.\nWrites inputs.json, results.json, summary.md, then an empty COMPLETE marker.\nRecords pinned source_repo, source_revision, and target_repo for mneme.lab-run.v1 ingestion.\nRuns public authored actions and three synthetic approval profiles.\nNo agents, production hosts, sandbox qualification or physical measurements.\n";

struct BenchmarkArgs {
    out: PathBuf,
    target_repo: TargetRepo,
    source_revision: Option<String>,
}

enum Command {
    Help,
    Benchmark(BenchmarkArgs),
}

fn parse(args: &[String]) -> Result<Command, String> {
    if let [arg] = args {
        if arg == "--help" || arg == "-h" {
            return Ok(Command::Help);
        }
    }
    let Some((first, rest)) = args.split_first() else {
        return Err("expected `benchmark --out NEW_DIRECTORY` or `--help`".into());
    };
    if first != "benchmark" {
        return Err("expected `benchmark --out NEW_DIRECTORY` or `--help`".into());
    }
    let mut out: Option<PathBuf> = None;
    let mut target_repo: Option<TargetRepo> = None;
    let mut source_revision: Option<String> = None;
    let mut idx = 0;
    while idx < rest.len() {
        let flag = rest[idx].as_str();
        let Some(value) = rest.get(idx + 1) else {
            return Err(format!("missing value for `{flag}`"));
        };
        match flag {
            "--out" => {
                if out.is_some() || value.is_empty() || value.starts_with('-') {
                    return Err("expected a single non-empty `--out NEW_DIRECTORY`".into());
                }
                out = Some(PathBuf::from(value));
            }
            "--target-repo" => {
                if target_repo.is_some() {
                    return Err("duplicate `--target-repo` flag".into());
                }
                target_repo = Some(TargetRepo::parse(value)?);
            }
            "--source-revision" => {
                if source_revision.is_some() {
                    return Err("duplicate `--source-revision` flag".into());
                }
                source_revision = Some(value.clone());
            }
            _ => {
                return Err(format!("unexpected argument `{flag}`"));
            }
        }
        idx += 2;
    }
    let Some(out) = out else {
        return Err("missing required `--out NEW_DIRECTORY`".into());
    };
    let target_repo = target_repo.unwrap_or(TargetRepo::Basalt);
    if let Some(ref rev) = source_revision {
        PinnedRunMetadata::new(target_repo, rev.clone(), "pinned-explicit")?;
    }
    Ok(Command::Benchmark(BenchmarkArgs {
        out,
        target_repo,
        source_revision,
    }))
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
        Command::Benchmark(args) => match benchmark(&args) {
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

fn benchmark(args: &BenchmarkArgs) -> Result<String, String> {
    let meta = match &args.source_revision {
        Some(rev) => PinnedRunMetadata::new(args.target_repo, rev.clone(), "pinned-explicit")?,
        None => PinnedRunMetadata::from_build(args.target_repo)?,
    };
    let suite = fixture::action_bindings();
    let results = compare(&suite)?;
    let inputs = render_inputs_json(&suite, &meta)?;
    let report = render_report_json(&suite, &results, &meta)?;
    let summary = render_summary_markdown(&suite, &results, &meta)?;
    fs::create_dir(&args.out).map_err(|error| {
        format!(
            "cannot create new output directory {}: {error}",
            args.out.display()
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
            .open(args.out.join(name))
            .map_err(|error| format!("incomplete output at {}: {error}", args.out.display()))?;
        file.write_all(content.as_bytes())
            .map_err(|error| format!("incomplete output at {}: {error}", args.out.display()))?;
    }
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(args.out.join("COMPLETE"))
        .map_err(|error| format!("incomplete output at {}: {error}", args.out.display()))?;
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parser_handles_default_and_pinned_flags_and_rejects_invalid() {
        let cmd = parse(&["benchmark".into(), "--out".into(), "out-dir".into()]).unwrap();
        match cmd {
            Command::Benchmark(args) => {
                assert_eq!(args.out, PathBuf::from("out-dir"));
                assert_eq!(args.target_repo, TargetRepo::Basalt);
                assert_eq!(args.source_revision, None);
            }
            Command::Help => panic!("expected benchmark"),
        }

        let sha = "1234567890abcdef1234567890abcdef12345678";
        let cmd = parse(&[
            "benchmark".into(),
            "--out".into(),
            "out-ucan".into(),
            "--target-repo".into(),
            "OnixResearch/ucan".into(),
            "--source-revision".into(),
            sha.into(),
        ])
        .unwrap();
        match cmd {
            Command::Benchmark(args) => {
                assert_eq!(args.target_repo, TargetRepo::Ucan);
                assert_eq!(args.source_revision.as_deref(), Some(sha));
            }
            Command::Help => panic!("expected benchmark"),
        }

        assert!(parse(&[
            "benchmark".into(),
            "--out".into(),
            "out-bad".into(),
            "--target-repo".into(),
            "OnixResearch/unknown".into(),
        ])
        .is_err());
        assert!(parse(&[
            "benchmark".into(),
            "--out".into(),
            "out-bad".into(),
            "--source-revision".into(),
            "short-sha".into(),
        ])
        .is_err());
    }
}
