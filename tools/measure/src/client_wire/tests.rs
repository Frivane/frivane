use super::{common::*, plan::*, quic, tls};
use serde_json::{json, Value};

fn fixture() -> (Value, Target, Build, Go) {
    let h = "a".repeat(64);
    let source = "b".repeat(40);
    let pin = json!({"path":"/private/input","sha256":h});
    let p = json!({"schema":"aegis_client_wire_plan_v1","run_id":"lab-one","observed":"aegis-client",
        "source_commit":source,"job_root":"/private/job","lock":"/private/lease","apparmor_label":"chrome (unconfined)",
        "foreign_d6_active":false,"qemu_count":0,
        "wrapper":pin,"adapter":pin,"provenance":pin,"source_archive":pin,"observer":pin,"client":pin,
        "build":pin,"target":pin,"reference_tcp":pin,"reference_quic":pin,"reference_receipt":pin,"reference_report":pin});
    let target = Target {
        schema: "aegis_client_wire_target_v1".into(),
        observed: "aegis-client".into(),
        reference_version: "157.0.8103.78".into(),
        actor: Actor::QuicEnrolled,
        sni: "127.0.0.1".into(),
        reference_report_sha256: "845f241d60dd9ee113c3af459c41c9de329967a7973c898578c9c659325a5821"
            .into(),
    };
    let build = Build {
        schema: "aegis_client_wire_build_v1".into(),
        source_commit: source,
        source_archive_sha256: h.clone(),
        client_sha256: h.clone(),
        observer_sha256: h.clone(),
        target: "x86_64-unknown-linux-gnu".into(),
        features: vec!["chrome-like-tls".into(), "chrome-like-quic".into()],
        artifact_kind: "client-test-elf".into(),
    };
    let go = Go {
        schema: "aegis_client_wire_go_v1".into(),
        decision: "GO_CLIENT_CHARACTERIZATION_ONLY".into(),
        run_id: "lab-one".into(),
        plan_sha256: h.clone(),
        not_before: 100,
        not_after: 200,
        review_receipt_sha256: h,
    };
    (p, target, build, go)
}

#[test]
fn client_wire_plan_and_go_are_not_chrome_or_installed_authorization() {
    let (value, target, build, mut go) = fixture();
    let plan: Plan = serde_json::from_value(value.clone()).unwrap();
    validate(&plan, &target, &build, &go, &"a".repeat(64), 150).unwrap();
    for bad in ["GO_CHARACTERIZATION_ONLY", "GO_INSTALLED", "GO"] {
        go.decision = bad.into();
        assert!(validate(&plan, &target, &build, &go, &"a".repeat(64), 150).is_err());
    }
    for (key, bad) in [
        ("observed", json!("chrome")),
        ("source_commit", json!("short")),
    ] {
        let mut changed = value.clone();
        changed[key] = bad;
        let changed: Plan = serde_json::from_value(changed).unwrap();
        assert!(validate(
            &changed,
            &target,
            &build,
            &fixture().3,
            &"a".repeat(64),
            150
        )
        .is_err());
    }
    let mut extra = value;
    extra["argv"] = json!(["/bin/sh", "-c", "true"]);
    assert!(serde_json::from_value::<Plan>(extra).is_err());
}

#[test]
fn client_wire_origin_source_feature_binary_and_clock_mismatch_refuse() {
    let (value, mut target, mut build, mut go) = fixture();
    let plan: Plan = serde_json::from_value(value).unwrap();
    build.source_commit = "f".repeat(40);
    assert!(validate(&plan, &target, &build, &go, &go.plan_sha256, 150).is_err());
    build = fixture().2;
    build.client_sha256 = "f".repeat(64);
    assert!(validate(&plan, &target, &build, &go, &go.plan_sha256, 150).is_err());
    build = fixture().2;
    build.features.clear();
    assert!(validate(&plan, &target, &build, &go, &go.plan_sha256, 150).is_err());
    build = fixture().2;
    target.reference_version = "157.0.8103.38".into();
    assert!(validate(&plan, &target, &build, &go, &go.plan_sha256, 150).is_err());
    target = fixture().1;
    go.not_after = 150;
    assert!(validate(&plan, &target, &build, &go, &go.plan_sha256, 150).is_err());
    go = fixture().3;
    go.not_after = 4000;
    assert!(validate(&plan, &target, &build, &go, &go.plan_sha256, 150).is_err());
}

#[test]
fn client_wire_actor_argv_is_closed_and_context_bound() {
    let (_, mut target, build, go) = fixture();
    let plan: Plan = serde_json::from_value(fixture().0).unwrap();
    for actor in [
        Actor::QuicEnrolled,
        Actor::QuicMasque,
        Actor::QuicSignedMasque,
        Actor::QuicHeld,
        Actor::TcpIp,
        Actor::TcpDns,
    ] {
        assert!(actor.test().ends_with(if actor.is_tcp() {
            "capture_client_tcp_probe"
        } else {
            "capture_client_initial_probe"
        }));
        assert!(["enrolled", "masque", "signed-masque"].contains(&actor.carrier()));
        target.actor = actor;
        target.sni = if actor == Actor::TcpDns {
            "aegis-profile-capture.invalid"
        } else {
            "127.0.0.1"
        }
        .into();
        validate(&plan, &target, &build, &go, &go.plan_sha256, 150).unwrap();
        target.sni = "external.invalid".into();
        assert!(validate(&plan, &target, &build, &go, &go.plan_sha256, 150).is_err());
    }
}

fn tcp_fixture() -> Vec<u8> {
    let text =
        include_str!("../../../../aegis-chrome-profile/fixtures/chrome-157-tcp-clienthellos.hex");
    let line = text
        .lines()
        .find(|l| !l.starts_with('#') && !l.trim().is_empty())
        .unwrap();
    hex::decode(line.trim()).unwrap()
}

#[test]
fn client_wire_tls_checks_stable_bytes_but_masks_connection_random() {
    let raw = tcp_fixture();
    tls::compare(&raw, &raw).unwrap();
    let mut random = raw.clone();
    random[12] ^= 42;
    tls::compare(&raw, &random).unwrap();
    let mut cipher = raw.clone();
    let at = 44 + usize::from(raw[43]) + 2;
    cipher[at + 3] ^= 1;
    assert!(tls::compare(&raw, &cipher).is_err());
    for len in 0..raw.len() {
        assert!(tls::canonical(&raw[..len]).is_err());
    }
}

#[test]
fn client_wire_core_hello_comparison_is_not_literal_random_equality() {
    let raw = tcp_fixture();
    let mut changed = raw.clone();
    changed[12] ^= 1;
    quic::hello_family(&raw[5..], &changed[5..]).unwrap();
    let at = 44 + usize::from(raw[43]) + 2;
    changed[at + 3] ^= 1;
    assert!(quic::hello_family(&raw[5..], &changed[5..]).is_err());
}

fn packets() -> Vec<quic::Packet> {
    let mut hello = vec![7; 1903];
    hello[..4].copy_from_slice(&[1, 0, 7, 107]);
    let header = 1 + 2 + 2;
    let m = header;
    let first_data = (1903usize + m).div_ceil(2) - m;
    let tail = 1903 - (first_data - 64);
    let chunks = [
        vec![
            (0, hello[..32].to_vec()),
            (32, hello[32..64].to_vec()),
            (tail, hello[tail..tail + 400].to_vec()),
            (tail + 400, hello[tail + 400..].to_vec()),
        ],
        vec![
            (64, hello[64..364].to_vec()),
            (364, hello[364..664].to_vec()),
            (664, hello[664..tail].to_vec()),
        ],
    ];
    chunks
        .into_iter()
        .enumerate()
        .map(|(n, crypto)| {
            let plain = 1250 - 16 - 18 - (n + 1);
            let used = crypto
                .iter()
                .map(|(off, b)| {
                    b.len() + 1 + if *off < 64 { 1 } else { 2 } + if b.len() < 64 { 1 } else { 2 }
                })
                .sum::<usize>();
            quic::Packet {
                number: (n + 1) as u64,
                dcid: vec![3; 8],
                scid: vec![],
                width: n + 1,
                size: 1250,
                plain,
                crypto,
                pings: 2,
                padding: plain - used - 2,
                close: false,
            }
        })
        .collect()
}

#[test]
fn client_wire_quic_model_covers_head_tail_middle_and_public_headers() {
    let good = packets();
    quic::shape(&good).unwrap();
    for case in 0..6 {
        let mut bad = good.clone();
        match case {
            0 => bad[0].size = 1200,
            1 => bad[0].number = 0,
            2 => bad[0].dcid.push(1),
            3 => bad[0].crypto[0].0 = 1,
            4 => bad[0].padding += 1,
            _ => bad[0].pings = 0,
        }
        assert!(quic::shape(&bad).is_err(), "case {case}");
    }
    let mut bad = good;
    bad[1].crypto[0].0 -= 1;
    assert!(quic::shape(&bad).is_err());
}

#[test]
fn client_wire_probe_windows_fail_closed_and_close_is_not_an_extra_probe() {
    let mut ps = packets();
    for pn in [4, 6, 8] {
        let mut p = ps[0].clone();
        p.number = pn;
        ps.push(p);
    }
    quic::timing(&ps, &[0, 1, 300, 900, 2100], 4100).unwrap();
    for times in [
        [0, 1, 1000, 1900, 3900],
        [0, 1, 300, 900, 5000],
        [0, 1, 300, 900, 800],
    ] {
        assert!(quic::timing(&ps, &times, 4100).is_err());
    }
    assert!(quic::timing(&ps, &[0, 1, 300, 900, 2100], 6000).is_err());
    ps.push(ps[0].clone());
    assert!(quic::timing(&ps, &[0, 1, 300, 900, 2100, 4000], 4100).is_err());
}

#[test]
fn client_wire_truncated_framing_and_unauthenticated_initial_refuse() {
    for bytes in [vec![], vec![0], vec![0, 9, 0], vec![0; 1250]] {
        assert!(quic::framed(&bytes).is_err());
    }
    for n in 0..1300 {
        assert!(quic::decode(&vec![0; n]).is_err());
    }
}

fn encode(p: &quic::Packet) -> Vec<u8> {
    use aegis_quic_boring::crypto::{header::aes_hp_mask, initial::client_initial};
    use ring::aead;
    fn var(n: usize) -> Vec<u8> {
        if n < 64 {
            vec![n as u8]
        } else {
            ((n as u16) | 0x4000).to_be_bytes().to_vec()
        }
    }
    let mut header = vec![0xc0 | (p.width as u8 - 1), 0, 0, 0, 1, 8];
    header.extend(&p.dcid);
    header.extend([0, 0]);
    header.extend(var(1250 - 18));
    let pn_at = header.len();
    header.extend_from_slice(&p.number.to_be_bytes()[8 - p.width..]);
    let mut body = Vec::new();
    for (off, data) in &p.crypto {
        body.push(6);
        body.extend(var(*off));
        body.extend(var(data.len()));
        body.extend(data);
    }
    body.extend(std::iter::repeat_n(1, p.pings));
    body.resize(body.len() + p.padding, 0);
    assert_eq!(body.len(), p.plain);
    let keys = client_initial(&p.dcid);
    let mut iv = keys.iv;
    for (dst, src) in iv[4..].iter_mut().zip(p.number.to_be_bytes()) {
        *dst ^= src;
    }
    let key = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_128_GCM, &keys.key).unwrap());
    key.seal_in_place_append_tag(
        aead::Nonce::assume_unique_for_key(iv),
        aead::Aad::from(&header),
        &mut body,
    )
    .unwrap();
    header.extend(body);
    let mut sample = [0; 16];
    sample.copy_from_slice(&header[pn_at + 4..pn_at + 20]);
    let mask = aes_hp_mask(&keys.hp, &sample);
    header[0] ^= mask[0] & 15;
    for n in 0..p.width {
        header[pn_at + n] ^= mask[n + 1];
    }
    header
}

#[test]
fn client_wire_real_aead_frame_decode_and_tag_mutation() {
    let raws = packets().iter().map(encode).collect::<Vec<_>>();
    let decoded = raws
        .iter()
        .map(|b| quic::decode(b).unwrap())
        .collect::<Vec<_>>();
    quic::shape(&decoded).unwrap();
    let mut bad = raws[0].clone();
    let n = bad.len() - 1;
    bad[n] ^= 1;
    assert_eq!(quic::decode(&bad).unwrap_err().to_string(), "initial_aead");
    let mut framed = Vec::new();
    for raw in &raws {
        framed.extend((raw.len() as u16).to_be_bytes());
        framed.extend(raw);
    }
    assert_eq!(quic::framed(&framed).unwrap(), raws);
}

#[test]
#[cfg(unix)]
fn client_wire_private_output_is_exclusive_and_pin_detects_changed_file() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let path = root.join("evidence");
    write(&path, b"original").unwrap();
    assert!(write(&path, b"overwrite").is_err());
    let pin = Pin {
        path: path.clone(),
        sha256: sha(b"original"),
    };
    assert_eq!(pin.bytes(32).unwrap(), b"original");
    std::fs::write(&path, b"changed").unwrap();
    assert!(pin.bytes(32).is_err());
    assert!(json::<Go>(br#"{"schema":"a","schema":"b"}"#).is_err());
}

#[test]
#[cfg(unix)]
fn client_wire_reference_requires_actual_receipt_and_report_files() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let report = root.join("report.md");
    write(&report, b"synthetic not a Chrome report").unwrap();
    let receipt = root.join("reference.json");
    let bytes=serde_json::to_vec(&json!({"schema":"aegis_chrome15778_reference_v1","version":"157.0.8103.78",
        "report_sha256":"845f241d60dd9ee113c3af459c41c9de329967a7973c898578c9c659325a5821",
        "tcp_sha256":"a".repeat(64),"quic_sha256":"a".repeat(64),"controller_seal_sha256":"a".repeat(64),
        "capture_source_manifest_sha256":"138a57d3044e94a9785050f2da50452d1dc335c985d45dbec4a40935ad4b93fa"})).unwrap();
    write(&receipt, &bytes).unwrap();
    let mut value = fixture().0;
    value["reference_receipt"] = serde_json::to_value(Pin {
        path: receipt.clone(),
        sha256: sha(&bytes),
    })
    .unwrap();
    value["reference_report"] = serde_json::to_value(Pin {
        path: report.clone(),
        sha256: sha(b"synthetic not a Chrome report"),
    })
    .unwrap();
    let plan: Plan = serde_json::from_value(value).unwrap();
    assert_eq!(
        reference(&plan).unwrap_err().to_string(),
        "reference_receipt"
    );
    std::fs::remove_file(&report).unwrap();
    assert_eq!(
        reference(&plan).unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
    std::fs::remove_file(&receipt).unwrap();
    assert_eq!(
        reference(&plan).unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
}
