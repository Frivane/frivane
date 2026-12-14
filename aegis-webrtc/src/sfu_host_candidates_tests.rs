//! Explicit laboratory probe of the product media peer on an owned interface.
//! It gathers publisher candidates only; it does not qualify a LiveKit call.
use crate::{
    sfu_media::{MediaIssuer, Role},
    sfu_peer::{SfuMediaPeer, SfuPath},
};
use std::{
    net::IpAddr,
    time::{Duration, Instant},
};

#[tokio::test]
#[ignore = "requires an owned non-loopback interface in an isolated laboratory"]
async fn media_publisher_gathers_host_candidates_on_owned_interface() {
    let address: IpAddr = std::env::var("AEGIS_ICE_LOCAL_IP")
        .expect("laboratory bind address is required")
        .parse()
        .expect("laboratory bind must be numeric");
    assert!(
        !address.is_loopback() && !address.is_unspecified() && !address.is_multicast(),
        "laboratory bind must name a non-loopback interface"
    );
    let (role, label, claim) = match std::env::var("AEGIS_ICE_ROLE").as_deref() {
        Ok("client") => (Role::Client, "client", None),
        Ok("intermediary") => (Role::Intermediary, "intermediary", Some([2; 16])),
        _ => panic!("laboratory role must be client or intermediary"),
    };
    let issuer = MediaIssuer::new(1).unwrap();
    issuer
        .reserve(
            [1; 16],
            [2; 16],
            "candidate_lab".into(),
            "client".into(),
            "intermediary".into(),
            Instant::now() + Duration::from_secs(20),
        )
        .unwrap();
    let descriptor = issuer.take(role, [1; 16], claim).unwrap();
    let path = SfuPath {
        bind: (address, 0).into(),
        // No remote peer is contacted by this gathering-only probe.
        allowed_sfu_ips: vec![address],
    };
    let mut peer = SfuMediaPeer::new(descriptor, path).await.unwrap();
    let offer = peer.publisher_offer().await.unwrap();
    let mut count = 0;
    for line in offer
        .lines()
        .filter(|line| line.starts_with("a=candidate:"))
    {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        assert!(fields.len() >= 8, "candidate is incomplete");
        assert!(
            fields[2].eq_ignore_ascii_case("udp"),
            "candidate is not UDP"
        );
        assert!(
            fields[4].parse::<IpAddr>().ok() == Some(address),
            "unexpected bind"
        );
        assert!(
            fields[6] == "typ" && fields[7] == "host",
            "unexpected candidate type"
        );
        count += 1;
    }
    assert!(count > 0, "media publisher gathered no host candidates");
    println!("ICE_GATHER role={label} host_candidates={count} media_qualified=false");
}
