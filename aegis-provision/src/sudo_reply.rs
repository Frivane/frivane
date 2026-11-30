//! What a refused `sudo` said, for classic sudo and for sudo-rs.
//!
//! Ubuntu 26.04 ships sudo-rs as `sudo`. Its texts are its own, and one of
//! them collides: classic sudo says "Sorry, try again." for a wrong password,
//! sudo-rs says "I'm sorry ... I'm afraid I can't do that" for a user sudoers
//! does not allow. Only the verdict leaves this module, never the text.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SudoRefusal {
    /// sudoers does not allow this user.
    Forbidden,
    /// No password, or not the right one.
    Password,
}

const FORBIDDEN: &[&str] = &[
    "not in the sudoers",
    "not allowed",
    // sudo-rs
    "i'm afraid i can't do that",
];

const PASSWORD: &[&str] = &[
    "sorry",
    "sudo: no password was provided",
    // sudo-rs
    "sudo: authentication failed",
    "sudo: authentication required",
    "incorrect authentication attempt",
];

/// The refusal of the password probe, which runs `true` and nothing else.
pub(crate) fn probe_refusal(stderr: &[u8]) -> Option<SudoRefusal> {
    let text = String::from_utf8_lossy(stderr).to_ascii_lowercase();
    let says = |known: &[&str]| known.iter().any(|known| text.contains(known));
    if says(FORBIDDEN) {
        return Some(SudoRefusal::Forbidden);
    }
    says(PASSWORD).then_some(SudoRefusal::Password)
}

/// The refusal of a privileged command. The command's own stderr may be mixed
/// in, so "not allowed" in it proves nothing here.
pub(crate) fn command_refusal(stderr: &[u8]) -> Option<SudoRefusal> {
    let text = String::from_utf8_lossy(stderr).to_ascii_lowercase();
    if text.contains("sudo: i'm sorry") && text.contains("i'm afraid i can't do that")
        || text.contains("sorry, user ") && text.contains(" is not allowed to ")
    {
        return Some(SudoRefusal::Forbidden);
    }
    PASSWORD
        .iter()
        .any(|known| text.contains(known))
        .then_some(SudoRefusal::Password)
}
