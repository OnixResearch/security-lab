use std::env;
use std::process::Command;

const PINNED_FALLBACK_REVISION: &str = "a0d1639b83e070717e919d7cee9543dc0e11f1fa";

fn git_stdout(args: &[&str]) -> Option<String> {
    let output = Command::new("git").args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let trimmed = text.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn main() {
    println!("cargo:rerun-if-env-changed=SECURITY_LAB_SOURCE_REVISION");

    if let Some(head_path) = git_stdout(&["rev-parse", "--git-path", "HEAD"]) {
        println!("cargo:rerun-if-changed={head_path}");
        if let Some(symref) = git_stdout(&["symbolic-ref", "-q", "HEAD"]) {
            if let Some(ref_path) = git_stdout(&["rev-parse", "--git-path", &symref]) {
                println!("cargo:rerun-if-changed={ref_path}");
            }
        }
    }

    let parse_commit_sha = |raw: String| -> Result<String, &'static str> {
        let normalized = raw.trim().to_ascii_lowercase();
        if normalized.len() == 40
            && normalized
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            Ok(normalized)
        } else {
            Err("expected 40-character lowercase hex commit SHA")
        }
    };

    let (revision, status) = env::var("SECURITY_LAB_SOURCE_REVISION")
        .ok()
        .and_then(|raw| parse_commit_sha(raw).ok().map(|sha| (sha, "pinned-env")))
        .or_else(|| {
            git_stdout(&["rev-parse", "HEAD"]).and_then(|raw| {
                parse_commit_sha(raw)
                    .ok()
                    .map(|sha| (sha, "pinned-git-head"))
            })
        })
        .unwrap_or_else(|| (PINNED_FALLBACK_REVISION.to_owned(), "pinned-baseline"));

    println!("cargo:rustc-env=SECURITY_LAB_BUILD_SOURCE_REVISION={revision}");
    println!("cargo:rustc-env=SECURITY_LAB_BUILD_SOURCE_REVISION_STATUS={status}");
}
