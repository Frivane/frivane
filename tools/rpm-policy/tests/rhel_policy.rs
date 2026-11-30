mod support;
use aegis_rpm_policy::{
    boot::{self, cpio},
    nft_filter,
    rpm_header::Header,
    signature, Error,
};
use support::archive;

const FPR: &str = "BF18AC2876178908D6E71267D36CB86CB86B3716";

#[test]
fn official_headers_are_bounded_immutable_and_have_exact_identity() {
    for (name, bytes) in [
        (
            "dracut",
            include_bytes!("fixtures/alma98/dracut.header").as_slice(),
        ),
        (
            "dracut-network",
            include_bytes!("fixtures/alma98/dracut-network.header").as_slice(),
        ),
        (
            "firewalld",
            include_bytes!("fixtures/alma98/firewalld.header").as_slice(),
        ),
    ] {
        let (header, length) = Header::parse(bytes, 63).unwrap();
        assert_eq!(length, bytes.len());
        assert_eq!(header.string(1000).unwrap(), name);
        assert_eq!(header.optional_integer(5011, 0).unwrap(), 8);
        assert!(
            aegis_rpm_policy::package::file_table(&header)
                .unwrap()
                .len()
                > 90
        );
        for length in [0, 8, 15, bytes.len() / 2, bytes.len() - 1] {
            assert!(Header::parse(&bytes[..length], 63).is_err());
        }
        let mut changed = bytes.to_vec();
        changed[19] ^= 1;
        assert!(Header::parse(&changed, 63).is_err());
    }
}

#[test]
fn official_gpg_status_requires_full_primary_and_rejects_failure_mix() {
    let good = include_bytes!("fixtures/alma98/dracut.status");
    assert!(signature::status_proof(good, FPR)
        .unwrap()
        .binary_signature());
    for bad in ["1111111111111111111111111111111111111111", "B86B3716", ""] {
        assert!(signature::status_proof(good, bad).is_err());
    }
    for prefix in [
        "[GNUPG:] BADSIG x\n",
        "[GNUPG:] EXPKEYSIG x\n",
        "[GNUPG:] REVKEYSIG x\n",
        "[GNUPG:] UNKNOWN x\n",
    ] {
        let mixed = [prefix.as_bytes(), good].concat();
        assert!(signature::status_proof(&mixed, FPR).is_err());
    }
    assert!(signature::status_proof(&[good.as_slice(), good.as_slice()].concat(), FPR).is_err());
}

#[test]
fn signed_subkey_is_bound_to_primary_not_short_id() {
    let status =
        String::from_utf8(include_bytes!("fixtures/alma98/dracut.status").to_vec()).unwrap();
    let subkey = "C96ED6211012570AB3836457B7BB94F0C9BA6CAA";
    let split = status.replacen(FPR, subkey, 1);
    assert_eq!(
        signature::status_proof(split.as_bytes(), FPR)
            .unwrap()
            .signing(),
        subkey.to_ascii_lowercase()
    );
    assert!(signature::status_proof(split.as_bytes(), subkey).is_err());
}

#[test]
fn local_root_cmdline_denies_early_network_and_security_disabling() {
    let normal="root=UUID=11111111-2222-3333-4444-555555555555 ro console=ttyS0,115200 selinux=1 enforcing=1";
    boot::local_cmdline(normal).unwrap();
    boot::local_cmdline(&support::host().cmdline).unwrap();
    for suffix in [
        "ip=dhcp",
        "rd.neednet=1",
        "rd.break",
        "init=/bin/sh",
        "selinux=0",
        "enforcing=0",
        "root=/dev/nfs",
        "rd.luks.key=http://example.invalid",
        "ro=1",
        "rd.shell",
    ] {
        assert!(
            boot::local_cmdline(&format!("{normal} {suffix}")).is_err(),
            "{suffix}"
        );
    }
    assert!(boot::local_cmdline("root=/dev/nfs ro").is_err());
    assert!(boot::local_cmdline("root=UUID=11111111-2222-3333-4444-555555555555 ro rw").is_err());
}

#[test]
fn cpio_never_extracts_and_rejects_traversal_duplicates_devices_and_truncation() {
    let good = archive(&[("usr/lib/example", b"data", 0o100644)]);
    assert_eq!(cpio::parse(&good).unwrap()[0].data, b"data");
    for name in ["../escape", "/absolute", "usr/./x", "usr//x"] {
        assert!(
            cpio::parse(&archive(&[(name, b"data", 0o100644)])).is_err(),
            "{name}"
        );
    }
    assert!(cpio::parse(&archive(&[
        ("usr/x", b"a", 0o100644),
        ("usr/x", b"b", 0o100644)
    ]))
    .is_err());
    assert!(cpio::parse(&archive(&[("dev/mem", b"", 0o020600)])).is_err());
    assert!(cpio::parse(&good[..good.len() - 3]).is_err());
    let mut no_trailer = good.clone();
    no_trailer.truncate(128);
    assert!(cpio::parse(&no_trailer).is_err());
}

#[test]
fn nft_filter_uses_closed_json_grammar_and_ignores_only_counters() {
    let plain = r#"[{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":"tcp"}},{"accept":null}]"#;
    assert!(nft_filter::rule(plain, &["input"]).is_ok());
    let counted = r#"[{"counter":{"packets":7,"bytes":40}},{"drop":null}]"#;
    assert_eq!(
        nft_filter::rule(counted, &[]).unwrap(),
        r#"[{"drop":null}]"#
    );
    for expression in [
        r#"[{"snat":{"addr":"192.0.2.1"}}]"#,
        r#"[{"mangle":{"key":"mark","value":1}}]"#,
        r#"[{"jump":{"target":"unknown"}}]"#,
        r#"[{"flow":{"table":"hidden"}}]"#,
        r#"[{"accept":null},{"drop":null}]"#,
        r#"[{"drop":null,"drop":null}]"#,
        r#"[{"match":{"op":"==","op":"!=","left":{"meta":{"key":"mark"}},"right":0}},{"accept":null}]"#,
    ] {
        assert_eq!(
            nft_filter::rule(expression, &["input"]),
            Err(Error::Firewall)
        );
    }
}
