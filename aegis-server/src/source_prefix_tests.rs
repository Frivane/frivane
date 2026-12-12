use super::*;

#[test]
fn ipv6_sources_are_a_slash_64_and_mapped_ipv4_is_the_ipv4_address() {
    let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
    let b: IpAddr = "2001:db8:1:2:ffff::9".parse().unwrap();
    let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
    assert_eq!(Source::of(a), Source::of(b));
    assert_ne!(Source::of(a), Source::of(c));
    let mapped: IpAddr = "::ffff:198.51.100.7".parse().unwrap();
    assert_eq!(
        Source::of(mapped),
        Source::of(IpAddr::from([198, 51, 100, 7]))
    );
    assert_ne!(
        Source::of(IpAddr::from([198, 51, 100, 7])),
        Source::of(IpAddr::from([198, 51, 100, 8]))
    );
}
