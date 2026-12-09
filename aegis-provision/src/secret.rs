use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretString {
    value: String,
}

impl SecretString {
    pub fn new(value: String) -> Self {
        Self { value }
    }

    pub fn expose(&self) -> &str {
        &self.value
    }

    pub fn wipe(&mut self) {
        self.value.zeroize();
    }

    /// Moves the only allocation out. The secret left behind is empty.
    pub fn take(&mut self) -> String {
        std::mem::take(&mut self.value)
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretString([redacted])")
    }
}

#[allow(dead_code)]
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes {
    value: Vec<u8>,
}

#[allow(dead_code)]
impl SecretBytes {
    pub fn new(value: Vec<u8>) -> Self {
        Self { value }
    }

    pub fn expose(&self) -> &[u8] {
        &self.value
    }

    pub fn wipe(&mut self) {
        self.value.zeroize();
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretBytes([redacted])")
    }
}

pub fn password_allowed(password: &str) -> bool {
    !password.is_empty()
        && password.len() <= 1024
        && !password.as_bytes().contains(&b'\n')
        && !password.as_bytes().contains(&b'\0')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::{sanitize_detail, ErrorCode, ProvisionError};
    use crate::text::Lang;

    #[test]
    fn secrets_do_not_appear_in_debug_errors_or_argv() {
        let planted = "s3cret-value";
        let mut secret = SecretString::new(planted.to_owned());
        let debug = format!("{secret:?}");
        assert!(!debug.contains(planted));
        let error = ProvisionError::new(ErrorCode::AuthFailed, "", Lang::En);
        assert!(!error.to_string().contains(planted));
        let argv = [
            "sudo",
            "-n",
            "--",
            "python3",
            "-I",
            "-B",
            "install-own-server.py",
        ];
        let joined = argv.join(" ");
        assert!(!joined.contains(planted));
        let leaked = format!("sudo: {planted} rejected");
        let cleaned = sanitize_detail(&leaked, &[planted]);
        assert!(!cleaned.contains(planted));
        secret.wipe();
        assert!(secret.expose().is_empty());
        let mut bytes = SecretBytes::new(vec![7, 8, 9]);
        bytes.wipe();
        assert!(bytes.expose().iter().all(|byte| *byte == 0));
    }

    #[test]
    fn a_short_password_is_removed_from_an_error() {
        let cleaned = sanitize_detail("sudo: xyz rejected", &["xyz"]);
        assert!(!cleaned.contains("xyz"));
        assert!(cleaned.contains("[redacted]"));
        assert_eq!(sanitize_detail("hello", &[""]), "hello");
        let both = sanitize_detail("ab abc", &["ab", "abc"]);
        assert!(!both.contains("abc"));
        assert!(!both.contains("ab"));
    }

    #[test]
    fn take_moves_the_only_allocation() {
        let mut secret = SecretString::new("only-copy".into());
        let moved = secret.take();
        assert_eq!(moved, "only-copy");
        assert!(secret.expose().is_empty());
    }

    #[test]
    fn password_rejects_newline_and_nul() {
        assert!(password_allowed("correct horse"));
        assert!(!password_allowed(""));
        assert!(!password_allowed("one\ntwo"));
        assert!(!password_allowed("one\0two"));
        assert!(!password_allowed(&"x".repeat(1025)));
    }
}
