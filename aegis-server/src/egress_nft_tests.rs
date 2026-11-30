use super::*;

#[test]
fn enrollment_forward_gets_only_one_explicit_private_tcp_destination() {
    let policy = Policy {
        enrollment: Some("127.0.0.1:9445".parse().unwrap()),
        ..Default::default()
    };
    let text = render(1001, &policy, &[]).unwrap();
    assert!(text.contains("ip daddr 127.0.0.1 tcp dport 9445 accept"));
    assert!(text.contains("fib daddr type local drop"));
    let invalid = Policy {
        enrollment: Some("192.0.2.1:9445".parse().unwrap()),
        ..Default::default()
    };
    assert!(render(1001, &invalid, &[]).is_err());
}

#[test]
fn default_guard_is_uid_scoped_atomic_and_shares_the_address_deny_owner() {
    let policy = Policy {
        blocked: vec!["8.8.8.8".parse().unwrap()],
        ..Default::default()
    };
    let text = render(1001, &policy, &["127.0.0.53".parse().unwrap()]).unwrap();
    for required in [
        "add table inet aegis_own_egress",
        "flush table inet aegis_own_egress",
        "type filter hook output priority 0",
        "meta skuid != 1001 return",
        "ct direction reply accept",
        "th dport 25 drop",
        "fib daddr type local drop",
        "168.63.129.16/32",
        "ip6 daddr != 2000::/3 drop",
        "8.8.8.8 drop",
        "127.0.0.53",
        "th dport 53 accept",
    ] {
        assert!(
            text.contains(required),
            "missing kernel backstop: {required}"
        );
    }
    assert!(!text.contains("flush ruleset"));
    assert!(
        text.find("th dport 53 accept").unwrap() < text.find("fib daddr type local drop").unwrap()
    );
}

#[test]
fn only_explicit_policy_opts_out_and_uid_zero_is_refused() {
    assert!(render(0, &Policy::default(), &[]).is_err());
    let policy = Policy {
        local: true,
        smtp: true,
        blocked: Vec::new(),
        enrollment: None,
    };
    let text = render(1001, &policy, &[]).unwrap();
    assert!(!text.contains("dport 25"));
    assert!(!text.contains("fib daddr"));
    assert!(!text.contains("ip6 daddr"));
}
