use std::process::Command;

fn is_valid_commit(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn git_head() -> Option<String> {
    let output = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let sha = String::from_utf8(output.stdout)
        .ok()?
        .trim()
        .to_ascii_lowercase();
    is_valid_commit(&sha).then_some(sha)
}

fn main() {
    println!("cargo:rerun-if-env-changed=JOONS_BUILD_SHA");
    println!("cargo:rerun-if-changed=.git/HEAD");

    let commit = std::env::var("JOONS_BUILD_SHA")
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| is_valid_commit(s))
        .or_else(git_head)
        .unwrap_or_else(|| "0000000000000000000000000000000000000000".to_string());

    println!("cargo:rustc-env=JOONS_BUILD_COMMIT={commit}");
}
