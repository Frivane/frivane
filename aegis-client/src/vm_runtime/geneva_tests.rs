use super::*;

fn syn(mss: u16) -> Vec<u8> {
    let mut frame = vec![0; 58];
    frame[14] = 0x45;
    frame[46] = 6 << 4;
    frame[47] = 2;
    frame[54..].copy_from_slice(&[2, 4, (mss >> 8) as u8, mss as u8]);
    frame
}

#[test]
fn signed_recipe_cannot_inflate_outbound_syn_mss_or_emit_oversized_batch() {
    let safe = syn(super::super::tcp::GUEST_MSS as u16);
    let inflated = syn(1460);
    assert!(validate(std::slice::from_ref(&safe), true).is_ok());
    assert!(validate(&[safe, inflated.clone()], true).is_err());
    // The peer's advertisement is not our advertisement; TCP negotiates min.
    assert!(validate(std::slice::from_ref(&inflated), false).is_ok());
    let mut large = syn(1160);
    large.resize(1295, 0);
    assert!(validate(&[large], false).is_err());
    assert!(validate(&[], true).is_ok());
}

#[test]
fn malformed_syn_options_refuse_without_rewriting() {
    let mut frame = syn(1160);
    frame[55] = 1;
    let original = frame.clone();
    assert!(validate(std::slice::from_ref(&frame), true).is_err());
    assert_eq!(frame, original);
}

#[test]
fn a_short_noninitial_fragment_needs_no_tcp_header() {
    let mut fragment = vec![0; 35];
    fragment[14] = 0x45;
    fragment[21] = 1;
    assert!(validate(std::slice::from_ref(&fragment), true).is_ok());
    fragment.truncate(33);
    assert!(validate(&[fragment], true).is_err());
}

#[tokio::test]
async fn selected_socket_hook_caps_both_peers_before_connect() {
    use std::os::fd::AsRawFd;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    GuestPath.prepare_socket(&socket).unwrap();
    let client = socket
        .connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (server, _) = listener.accept().await.unwrap();
    for stream in [client, server] {
        let mut mss: libc::c_int = 0;
        let mut len = std::mem::size_of_val(&mss) as libc::socklen_t;
        // SAFETY: live socket and initialized output buffers of the exact size.
        assert_eq!(
            unsafe {
                libc::getsockopt(
                    stream.as_raw_fd(),
                    libc::IPPROTO_TCP,
                    libc::TCP_MAXSEG,
                    (&mut mss as *mut libc::c_int).cast(),
                    &mut len,
                )
            },
            0
        );
        assert!(mss > 0 && mss <= super::super::tcp::GUEST_MSS);
    }
}

#[test]
fn only_guest_assessment_installs_a_path_policy() {
    use aegis_vm_detect::{assess, Facts};
    assert!(policy_for(&assess(Facts::default())).is_none());
    let vm = assess(Facts {
        systemd_vm: Some("kvm".into()),
        ..Facts::default()
    });
    let policy = policy_for(&vm).unwrap();
    assert!(policy.validate_batch(&[syn(1460)], true).is_err());
    assert!(policy.validate_batch(&[syn(1160)], true).is_ok());
}
