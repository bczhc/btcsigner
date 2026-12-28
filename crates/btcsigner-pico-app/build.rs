use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8(out.stdout).ok()?;
    let trimmed = s.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn main() {
    println!("cargo:rerun-if-env-changed=BTCSIGNER_GIT_HASH");

    // Watch git HEAD, current branch ref, packed-refs, and index so Cargo rebuilds
    // automatically whenever a commit is made or branch changes.
    if let Some(git_dir_str) = git(&["rev-parse", "--git-dir"]) {
        let git_dir = PathBuf::from(git_dir_str);
        let head = git_dir.join("HEAD");
        println!("cargo:rerun-if-changed={}", head.display());
        if let Ok(head_contents) = fs::read_to_string(&head) {
            if let Some(rel_ref) = head_contents.trim().strip_prefix("ref:") {
                let ref_path = git_dir.join(rel_ref.trim());
                if ref_path.exists() {
                    println!("cargo:rerun-if-changed={}", ref_path.display());
                }
            }
        }
        let packed_refs = git_dir.join("packed-refs");
        if packed_refs.exists() {
            println!("cargo:rerun-if-changed={}", packed_refs.display());
        }
        let index = git_dir.join("index");
        if index.exists() {
            println!("cargo:rerun-if-changed={}", index.display());
        }
    }

    let hash = std::env::var("BTCSIGNER_GIT_HASH")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            let rev = git(&["rev-parse", "--short=10", "HEAD"])?;
            let dirty = Command::new("git")
                .args(["diff-index", "--quiet", "HEAD", "--"])
                .status()
                .map(|s| !s.success())
                .unwrap_or(false);
            Some(if dirty {
                format!("{rev}-dirty")
            } else {
                rev
            })
        })
        .unwrap_or_else(|| "unknown".to_string());

    println!("cargo:rustc-env=BTCSIGNER_GIT_HASH={hash}");
}
