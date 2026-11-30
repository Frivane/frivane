//! Keep the WebRTC library tied to the measured Chrome catalog entry.
//!
//! This library-local check does not cover broker or TLS connections made by
//! callers before they enter this crate, nor does it prove every ICE/RTP source
//! byte against an independently captured wire trace.

use crate::{Error, Result};

// Only identities with their own independently accepted D6 capture belong in
// this roster. A transport-catalog entry alone never enables ICE/DTLS/RTP.
// The current fixtures belong to Chrome for Testing 157.0.8103.38.
const LEGACY_D6_CAPTURE_PROFILE_ID: &str =
    "chrome-157.0.8103.38-65346153a95738beffbae2032c42ee63c7c316e8c6df85cf3021a08ed914c9f9";
const D6_CAPTURE_PROFILE_IDS: &[&str] = &[LEGACY_D6_CAPTURE_PROFILE_ID];

fn ensure_chrome_capture_id(candidate: &str) -> Result<()> {
    ensure_chrome_capture_id_in(candidate, D6_CAPTURE_PROFILE_IDS)
}

fn ensure_chrome_capture_id_in(candidate: &str, captured_ids: &[&str]) -> Result<()> {
    if !captured_ids.contains(&candidate) {
        return Err(Error::Configuration);
    }
    Ok(())
}

/// The caller must invoke this before broker or TLS I/O. An explicit ID is
/// accepted only when it is in the authenticated catalog and has its own D6
/// capture. The existing Chrome 157 capture is the only admitted D6 ID.
pub fn admit_d6_profile_selection(selected_id: Option<&str>) -> Result<()> {
    aegis_chrome_profile::profile_for_selection(selected_id).map_err(|_| Error::Configuration)?;
    ensure_chrome_capture_id(
        selected_id.unwrap_or(aegis_chrome_profile::active_browser_profile_id()),
    )
}

/// Construct a broker dial only after the selected D6 identity is admitted.
/// The closure can return a future; its first side effect must remain inside
/// that future, which callers poll only after this function returns `Ok`.
pub fn with_admitted_d6_profile<T>(
    selected_id: Option<&str>,
    connect: impl FnOnce() -> T,
) -> Result<T> {
    admit_d6_profile_selection(selected_id)?;
    Ok(connect())
}

#[cfg(any(feature = "sfu-media-vp8", test))]
pub(crate) fn append_admitted_d6_websocket_headers(
    out: &mut Vec<u8>,
    host: &str,
    key: &str,
    selected_id: Option<&str>,
) -> Result<()> {
    admit_d6_profile_selection(selected_id)?;
    crate::append_chrome_websocket_headers_for_selection(out, host, key, selected_id)
        .map_err(|_| Error::Configuration)
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    #[test]
    fn selected_capture_can_be_a_second_id_without_changing_legacy_anchor() {
        let legacy = aegis_chrome_profile::active_browser_profile_id();
        let second =
            "chrome-158.0.8127.18-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert!(super::ensure_chrome_capture_id_in(legacy, &[legacy, second]).is_ok());
        assert!(super::ensure_chrome_capture_id_in(second, &[legacy, second]).is_ok());
        assert!(super::ensure_chrome_capture_id_in(second, &[legacy]).is_err());
        assert!(super::admit_d6_profile_selection(Some(second)).is_err());
        assert!(
            super::ensure_chrome_capture_id_in("chrome-158-unqualified", &[legacy, second])
                .is_err()
        );
    }

    #[test]
    fn a_new_chrome_version_refuses_before_webrtc_activation() {
        assert!(super::admit_d6_profile_selection(None).is_ok());
        let measured = include_str!("../../aegis-chrome-profile/chrome-stable.toml");
        let same_version_new_wire = measured.replacen("grease = true", "grease = false", 1);
        assert_ne!(same_version_new_wire, measured);
        let changed_id =
            aegis_chrome_profile::browser_profile_content_id(&same_version_new_wire).unwrap();
        assert!(changed_id.starts_with("chrome-157.0.8103.38-"));
        assert!(super::ensure_chrome_capture_id(&changed_id).is_err());

        let next_version = measured.replacen("157.0.8103.38", "157.0.8103.39", 1);
        let next_id = aegis_chrome_profile::browser_profile_content_id(&next_version).unwrap();
        assert!(super::ensure_chrome_capture_id(&next_id).is_err());
    }

    #[test]
    fn checked_in_d6_capture_fixtures_keep_their_exact_bytes() {
        let dtls = include_bytes!("../fixtures/chrome-157-dtls-clienthello.bin");
        let livekit = include_bytes!("../fixtures/livekit-1.13.9-protocol15.json");
        assert_eq!(
            hex::encode(Sha256::digest(dtls)),
            "4ed0e543a1981299da89e7bc602de3c5cd5c89fa11b6cc69a7a43a7e72fad39b"
        );
        assert_eq!(
            hex::encode(Sha256::digest(livekit)),
            "fa0f0677e3271ec25d862a01f7bb6ff1d28ad23d3cd2b88fcdaaeb5e8d36e5c2"
        );
    }

    #[test]
    fn selected_sfu_header_refuses_future_id_before_any_output() {
        super::admit_d6_profile_selection(None).unwrap();
        super::admit_d6_profile_selection(Some(aegis_chrome_profile::active_browser_profile_id()))
            .unwrap();
        let mut legacy = Vec::new();
        super::append_admitted_d6_websocket_headers(
            &mut legacy,
            "sfu.local.test:7881",
            "abc=",
            None,
        )
        .unwrap();
        assert!(String::from_utf8(legacy)
            .unwrap()
            .contains(aegis_chrome_profile::user_agent()));

        let mut refused = Vec::new();
        assert!(super::append_admitted_d6_websocket_headers(
            &mut refused,
            "sfu.local.test:7881",
            "abc=",
            Some("chrome-158-unqualified"),
        )
        .is_err());
        assert!(refused.is_empty());
    }

    #[test]
    fn future_d6_profile_refuses_before_broker_dial_closure() {
        let mut dialed = false;
        assert!(
            super::with_admitted_d6_profile(Some("chrome-158-unqualified"), || {
                dialed = true;
                7
            },)
            .is_err()
        );
        assert!(!dialed);
        assert_eq!(
            super::with_admitted_d6_profile(None, || {
                dialed = true;
                7
            })
            .unwrap(),
            7
        );
        assert!(dialed);
    }
}
