#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Accept,
    Rejected,
    Mismatch,
    Certificate,
    NeedsConfirm,
}

pub fn normalize_fingerprint(value: &str) -> Option<String> {
    let trimmed = value.trim();
    let body = match trimmed.get(..7) {
        Some(prefix) if prefix.eq_ignore_ascii_case("SHA256:") => trimmed[7..].trim(),
        _ => trimmed,
    };
    let body = body.trim_end_matches('=');
    let alphabet_ok = body
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'));
    if body.len() == 43 && alphabet_ok {
        Some(format!("SHA256:{body}"))
    } else {
        None
    }
}

/// A stored pin is either absent or a full SHA-256 fingerprint. A value that
/// was saved and then damaged must not fall through to a fresh confirmation.
pub fn pinned_host_key(
    stored: Option<&str>,
    lang: crate::text::Lang,
) -> Result<Option<String>, crate::error::ProvisionError> {
    match stored {
        None => Ok(None),
        Some(value) => normalize_fingerprint(value).map(Some).ok_or_else(|| {
            crate::error::ProvisionError::new(
                crate::error::ErrorCode::HostKeyRejected,
                "fingerprint",
                lang,
            )
        }),
    }
}

/// Once a key has been accepted, later checks in the same session compare
/// against it. A mismatch must not replace the pin.
pub fn remember(pinned: Option<String>, presented: &str, decision: Decision) -> Option<String> {
    if decision == Decision::Accept {
        Some(presented.to_owned())
    } else {
        pinned
    }
}

pub fn decide(pinned: Option<&str>, presented: &str, certificate: bool) -> Decision {
    if certificate {
        return Decision::Certificate;
    }
    match pinned {
        Some(pinned) if pinned == presented => Decision::Accept,
        Some(_) => Decision::Mismatch,
        None => Decision::NeedsConfirm,
    }
}

#[allow(dead_code)]
pub fn confirm_decision(
    pinned: Option<&str>,
    presented: &str,
    certificate: bool,
    mut confirm: impl FnMut(&str) -> bool,
) -> Decision {
    match decide(pinned, presented, certificate) {
        Decision::NeedsConfirm => {
            if confirm(presented) {
                Decision::Accept
            } else {
                Decision::Rejected
            }
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mismatch_never_asks_again() {
        let mut asked = false;
        let decision = confirm_decision(Some("SHA256:known"), "SHA256:other", false, |_| {
            asked = true;
            true
        });
        assert_eq!(decision, Decision::Mismatch);
        assert!(!asked);
    }

    #[test]
    fn first_sight_waits_and_a_certificate_is_refused() {
        let mut seen = String::new();
        let accepted = confirm_decision(None, "SHA256:abc", false, |value| {
            seen = value.to_owned();
            true
        });
        assert_eq!(accepted, Decision::Accept);
        assert_eq!(seen, "SHA256:abc");
        let refused = confirm_decision(None, "SHA256:abc", false, |_| false);
        assert_eq!(refused, Decision::Rejected);
        let certificate = confirm_decision(None, "SHA256:abc", true, |_| true);
        assert_eq!(certificate, Decision::Certificate);
    }

    #[test]
    fn a_pasted_openssh_fingerprint_matches_the_presented_key() {
        let body = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let presented = format!("SHA256:{body}");
        let stored = normalize_fingerprint(&format!("sha256:{body}="));
        assert_eq!(stored.as_deref(), Some(presented.as_str()));
        assert_eq!(
            decide(stored.as_deref(), &presented, false),
            Decision::Accept
        );
        let rejected = pinned_host_key(Some("SHA256:short"), crate::text::Lang::En).unwrap_err();
        assert_eq!(rejected.code, crate::error::ErrorCode::HostKeyRejected);
        assert!(pinned_host_key(None, crate::text::Lang::En)
            .unwrap()
            .is_none());
    }

    #[test]
    fn an_accepted_key_stays_pinned_when_a_later_key_is_offered() {
        let first = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let second = "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
        let mut asked = 0;
        let decision = confirm_decision(None, first, false, |_| {
            asked += 1;
            true
        });
        assert_eq!(decision, Decision::Accept);
        let pin = remember(None, first, decision);
        let later = confirm_decision(pin.as_deref(), second, false, |_| {
            asked += 1;
            true
        });
        assert_eq!(later, Decision::Mismatch);
        assert_eq!(asked, 1);
        assert_eq!(remember(pin, second, later).as_deref(), Some(first));
    }

    #[test]
    fn saved_match_skips_confirmation() {
        let mut asked = false;
        let decision = confirm_decision(Some("SHA256:same"), "SHA256:same", false, |_| {
            asked = true;
            false
        });
        assert_eq!(decision, Decision::Accept);
        assert!(!asked);
    }
}
