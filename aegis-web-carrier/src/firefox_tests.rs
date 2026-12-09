use super::*;
use aegis_browser_profile::{FamilyRules, RequestKind};
use aegis_family_firefox::{FirefoxRules, FIREFOX_160_TOML};
use tokio::io::AsyncReadExt;

fn fixture() -> Vec<u8> {
    let line =
        include_str!("../../aegis-family-firefox/fixtures/firefox-160.0-h2-client-streams.hex")
            .lines()
            .find(|line| !line.starts_with('#') && !line.trim().is_empty())
            .unwrap();
    (0..line.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
        .collect()
}

#[tokio::test]
async fn firefox_applied_h2_preface_and_request_match_capture() {
    let p = aegis_browser_profile::parse_profile(FIREFOX_160_TOML).unwrap();
    let plan = FirefoxRules::h2_plan(&p, RequestKind::Navigation);
    let (client, mut peer) = tokio::io::duplex(8192);
    let (send, connection) = firefox_h2_handshake(client, &plan).await.unwrap();
    let driver = tokio::spawn(connection);
    let mut preface = [0; 70];
    peer.read_exact(&mut preface).await.unwrap();
    assert_eq!(&preface, &fixture()[..70]);
    let mut request = http::Request::builder()
        .uri("https://example.invalid/")
        .body(())
        .unwrap();
    aegis_family_firefox::apply::h2_request(&plan, &mut request).unwrap();
    let mut send = send.ready().await.unwrap();
    let (_response, _stream) = send.send_request(request, true).unwrap();
    let mut header = [0; 9];
    peer.read_exact(&mut header).await.unwrap();
    assert_eq!(header[3], 1);
    assert_ne!(header[4] & 0x20, 0);
    assert_eq!(&header[5..9], &3u32.to_be_bytes());
    let len =
        usize::from(header[0]) * 65536 + usize::from(header[1]) * 256 + usize::from(header[2]);
    let mut body = vec![0; len];
    peer.read_exact(&mut body).await.unwrap();
    assert_eq!(&body[..5], &[0, 0, 0, 0, 41]);
    assert_eq!(
        &body[5..7],
        &[0x82, 0x84],
        "method and path precede authority"
    );
    assert_eq!(body.last(), Some(&0x87), "scheme is last");
    let mut update = [0; 13];
    peer.read_exact(&mut update).await.unwrap();
    assert_eq!(&update[..9], &[0, 0, 4, 8, 0, 0, 0, 0, 3]);
    assert_eq!(&update[9..], &12451840u32.to_be_bytes());
    driver.abort();
    let _ = driver.await;
}

#[test]
fn firefox_unknown_h2_capability_is_refused() {
    let p = aegis_browser_profile::parse_profile(FIREFOX_160_TOML).unwrap();
    let mut plan = FirefoxRules::h2_plan(&p, RequestKind::Navigation);
    plan.required_stack_patches
        .push("AEGIS-PATCH:unknown/capability".into());
    assert!(firefox_profile_h2_builder(&plan).is_err());
}

#[test]
fn firefox_request_orders_regular_headers_and_refuses_unknown_names() {
    let p = aegis_browser_profile::parse_profile(FIREFOX_160_TOML).unwrap();
    let plan = FirefoxRules::h2_plan(&p, RequestKind::FetchPost);
    let mut request = http::Request::builder()
        .header("te", "trailers")
        .header("accept", "*/*")
        .header("user-agent", "test-agent")
        .body(())
        .unwrap();
    aegis_family_firefox::apply::h2_request(&plan, &mut request).unwrap();
    assert_eq!(
        request
            .headers()
            .keys()
            .map(|name| name.as_str())
            .collect::<Vec<_>>(),
        ["user-agent", "accept", "te"]
    );
    let priority = request
        .extensions()
        .get::<h2::client::RequestPriority>()
        .unwrap();
    assert_eq!(
        (priority.dependency, priority.weight, priority.exclusive),
        (0, 21, false)
    );
    request
        .headers_mut()
        .insert("unmeasured-field", http::HeaderValue::from_static("value"));
    assert!(aegis_family_firefox::apply::h2_request(&plan, &mut request).is_err());
}
