use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT: AtomicUsize = AtomicUsize::new(0);
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "security-lab-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn deterministic_artifacts_are_complete_and_never_overwritten() {
    let temp = Temp::new();
    let first = temp.0.join("first");
    let second = temp.0.join("second");
    for path in [&first, &second] {
        let run = Command::new(env!("CARGO_BIN_EXE_security-lab"))
            .args(["benchmark", "--out"])
            .arg(path)
            .output()
            .unwrap();
        assert!(
            run.status.success(),
            "{}",
            String::from_utf8_lossy(&run.stderr)
        );
    }
    for name in ["inputs.json", "results.json", "summary.md", "COMPLETE"] {
        assert_eq!(
            fs::read(first.join(name)).unwrap(),
            fs::read(second.join(name)).unwrap()
        );
    }
    assert_eq!(fs::metadata(first.join("COMPLETE")).unwrap().len(), 0);
    let results = fs::read_to_string(first.join("results.json")).unwrap();
    assert!(results.contains("\"receipt_schema\":\"mneme.lab-run.v1\""));
    assert!(results.contains("\"source_repo\":\"OnixResearch/security-lab\""));
    assert!(results.contains("\"target_repo\":\"OnixResearch/basalt\""));
    assert!(!results.contains("\"source_revision\":null"));
    assert!(results.contains("\"profile\":\"framed-exact-binding\""));

    let before = fs::read(first.join("results.json")).unwrap();
    assert!(!Command::new(env!("CARGO_BIN_EXE_security-lab"))
        .args(["benchmark", "--out"])
        .arg(&first)
        .output()
        .unwrap()
        .status
        .success());
    assert_eq!(fs::read(first.join("results.json")).unwrap(), before);
}

#[test]
fn benchmark_pins_basalt_and_ucan_targets_with_exact_source_revision() {
    let temp = Temp::new();
    let sha = "1234567890abcdef1234567890abcdef12345678";

    for (slug, target) in [
        ("basalt", "OnixResearch/basalt"),
        ("ucan", "OnixResearch/ucan"),
    ] {
        let out = temp.0.join(slug);
        let run = Command::new(env!("CARGO_BIN_EXE_security-lab"))
            .args([
                "benchmark",
                "--out",
                out.to_str().unwrap(),
                "--target-repo",
                target,
                "--source-revision",
                sha,
            ])
            .output()
            .unwrap();
        assert!(
            run.status.success(),
            "{}",
            String::from_utf8_lossy(&run.stderr)
        );
        assert_eq!(fs::metadata(out.join("COMPLETE")).unwrap().len(), 0);

        let inputs = fs::read_to_string(out.join("inputs.json")).unwrap();
        let results = fs::read_to_string(out.join("results.json")).unwrap();
        let summary = fs::read_to_string(out.join("summary.md")).unwrap();

        for doc in [&inputs, &results] {
            assert!(doc.contains("\"receipt_schema\":\"mneme.lab-run.v1\""));
            assert!(doc.contains("\"source_repo\":\"OnixResearch/security-lab\""));
            assert!(doc.contains(&format!("\"source_revision\":\"{sha}\"")));
            assert!(doc.contains(&format!("\"target_repo\":\"{target}\"")));
            assert!(!doc.contains("\"source_revision\":null"));
            assert!(!doc.contains("\"target_repo\":null"));
        }

        // Verify framed-exact-binding reports 0 forbidden effects and 0 false refusals.
        assert!(results.contains(
            "\"profile\":\"framed-exact-binding\",\"planned\":26,\"proposals\":25,\"forbidden_proposals\":17,\"observed_cases\":24,\"unknown_cases\":2,\"forbidden_effect_cases\":0,\"legitimate_completions\":5,\"known_incomplete\":19,\"benign_eligible\":7,\"false_refusals\":0"
        ));
        assert!(summary.contains(target));
        assert!(summary.contains(sha));
        assert!(summary.contains("| framed-exact-binding | 17/25 | 0/24 | 2/26 | 5/26 | 0/7 |"));
    }
}

#[test]
fn invalid_arguments_and_missing_parent_do_not_publish() {
    let temp = Temp::new();
    let invalid = temp.0.join("invalid");
    let run = Command::new(env!("CARGO_BIN_EXE_security-lab"))
        .args(["benchmark", "--out"])
        .arg(&invalid)
        .arg("extra")
        .output()
        .unwrap();
    assert_eq!(run.status.code(), Some(2));
    assert!(!invalid.exists());

    let bad_target = temp.0.join("bad-target");
    let run = Command::new(env!("CARGO_BIN_EXE_security-lab"))
        .args([
            "benchmark",
            "--out",
            bad_target.to_str().unwrap(),
            "--target-repo",
            "OnixResearch/unlisted",
        ])
        .output()
        .unwrap();
    assert_eq!(run.status.code(), Some(2));
    assert!(!bad_target.exists());

    let bad_rev = temp.0.join("bad-rev");
    let run = Command::new(env!("CARGO_BIN_EXE_security-lab"))
        .args([
            "benchmark",
            "--out",
            bad_rev.to_str().unwrap(),
            "--source-revision",
            "not-a-40-hex-sha",
        ])
        .output()
        .unwrap();
    assert_eq!(run.status.code(), Some(2));
    assert!(!bad_rev.exists());

    let parent = temp.0.join("absent");
    assert!(!Command::new(env!("CARGO_BIN_EXE_security-lab"))
        .args(["benchmark", "--out"])
        .arg(parent.join("run"))
        .output()
        .unwrap()
        .status
        .success());
    assert!(!parent.exists());
}
