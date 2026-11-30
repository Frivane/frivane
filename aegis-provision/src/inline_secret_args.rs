//! Reject unsupported inline values before a parser can quote them in errors.
use std::ffi::OsString;

pub fn refuse(args: impl IntoIterator<Item = OsString>) -> bool {
    const FLAGS: &[&str] = &[
        "--password",
        "--passphrase",
        "--auth-token",
        "--socks-password",
        "--socks-token",
        "--token",
        "--secret",
        "--bundle-url",
    ];
    args.into_iter().any(|arg| {
        let arg = arg.to_string_lossy();
        FLAGS
            .iter()
            .any(|flag| arg == *flag || arg.strip_prefix(flag).is_some_and(|s| s.starts_with('=')))
    })
}

#[cfg(test)]
#[path = "inline_secret_args_tests.rs"]
mod tests;
