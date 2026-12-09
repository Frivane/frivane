use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=AEGIS_BUILD_GIT_SHA");
    // Git resolves both a regular checkout and a linked worktree.
    for name in ["HEAD", "refs", "packed-refs"] {
        if let Ok(output) = Command::new("git")
            .args(["rev-parse", "--git-path", name])
            .output()
        {
            let path = String::from_utf8_lossy(&output.stdout);
            if output.status.success() && std::path::Path::new(path.trim()).exists() {
                println!("cargo:rerun-if-changed={}", path.trim());
            }
        }
    }
    let sha = std::env::var("AEGIS_BUILD_GIT_SHA")
        .ok()
        .or_else(|| {
            let output = Command::new("git")
                .args(["rev-parse", "HEAD"])
                .output()
                .ok()?;
            output
                .status
                .success()
                .then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned())
        })
        .unwrap_or_else(|| "unknown".into());
    assert!(
        sha == "unknown" || (sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit())),
        "invalid Android source commit"
    );
    println!("cargo:rustc-env=AEGIS_BUILD_GIT_SHA={sha}");
}
