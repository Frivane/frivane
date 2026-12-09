use aegis_geneva::actions::tls_record_split::{
    SplitError, SplitPlan, MAX_INPUT_BYTES, MAX_RECORDS,
};
use aegis_geneva::engine::run;
use aegis_geneva::live::program::Program;
use aegis_geneva::packet::model::Packet;
use aegis_geneva::syntax::action::Action;
use aegis_geneva::Strategy;
use rand::{rngs::StdRng, SeedableRng};

fn record(payload: &[u8]) -> Vec<u8> {
    let mut out = vec![22, 3, 1];
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

// Полный синтетический ClientHello с SNI, без адресов полевого стенда.
fn client_hello() -> (Vec<u8>, usize) {
    let name = b"split.example";
    let mut body = vec![3, 3];
    body.extend_from_slice(&[0x42; 32]);
    body.extend_from_slice(&[0, 0, 2, 0x13, 1, 1, 0]);
    body.extend_from_slice(&((name.len() + 9) as u16).to_be_bytes());
    body.extend_from_slice(&[0, 0]); // Тип расширения server_name.
    body.extend_from_slice(&((name.len() + 5) as u16).to_be_bytes());
    body.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
    body.push(0);
    body.extend_from_slice(&(name.len() as u16).to_be_bytes());
    let sni_start = 4 + body.len(); // Смещение в handshake, без заголовка записи.
    body.extend_from_slice(name);
    let mut handshake = vec![1, 0];
    handshake.extend_from_slice(&(body.len() as u16).to_be_bytes());
    handshake.extend_from_slice(&body);
    (record(&handshake), sni_start)
}

fn reassemble(wire: &[u8], count: usize) -> (Vec<u8>, usize, Vec<usize>) {
    let mut pos = 0;
    let mut payload = Vec::new();
    let mut lengths = Vec::new();
    for _ in 0..count {
        assert_eq!(&wire[pos..pos + 3], &[22, 3, 1]);
        let len = usize::from(u16::from_be_bytes([wire[pos + 3], wire[pos + 4]]));
        assert!(len > 0);
        lengths.push(len);
        payload.extend_from_slice(&wire[pos + 5..pos + 5 + len]);
        pos += 5 + len;
    }
    (record(&payload), pos, lengths)
}

#[test]
fn cuts_inside_sni_preserve_every_handshake_byte_and_suffix() {
    let (hello, sni) = client_hello();
    let mut input = hello.clone();
    let tail = [20, 3, 3, 0, 1, 1, 23, 3, 3, 0];
    input.extend_from_slice(&tail);
    let plan = SplitPlan::new(vec![2, sni + 3, sni + 8]).unwrap();
    let out = plan.split(&input).unwrap();
    let (joined, end, lengths) = reassemble(&out, 4);
    assert_eq!(joined, hello);
    assert_eq!(lengths, vec![2, sni + 1, 5, hello.len() - 5 - sni - 8]);
    assert_eq!(&out[end..], &tail);
    assert_eq!(out.len(), input.len() + 15);
}

#[test]
fn every_single_cut_including_the_handshake_header_round_trips() {
    let (hello, _) = client_hello();
    for boundary in 1..hello.len() - 5 {
        let out = SplitPlan::new(vec![boundary])
            .unwrap()
            .split(&hello)
            .unwrap();
        let (joined, end, lengths) = reassemble(&out, 2);
        assert_eq!(joined, hello, "граница {boundary}");
        assert_eq!(end, out.len());
        assert_eq!(lengths[0], boundary);
    }
}

#[test]
fn one_record_is_identity_but_still_checks_input() {
    let plan = SplitPlan::new(vec![]).unwrap();
    let (hello, _) = client_hello();
    assert_eq!(plan.record_count(), 1);
    assert_eq!(plan.split(&hello).unwrap(), hello);
    assert_eq!(plan.split(&[]), Err(SplitError::Truncated));
}

#[test]
fn preserves_legacy_version_and_accepts_the_maximum_plaintext_record() {
    let mut payload = vec![0x42; 16384];
    payload[..4].copy_from_slice(&[1, 0, 0x3f, 0xfc]);
    let mut hello = record(&payload);
    for version in 1..=3 {
        hello[2] = version;
        let out = SplitPlan::new(vec![1, 16383])
            .unwrap()
            .split(&hello)
            .unwrap();
        assert_eq!(&out[..3], &[22, 3, version]);
        assert_eq!(&out[6..9], &[22, 3, version]);
        assert_eq!(&out[out.len() - 6..out.len() - 3], &[22, 3, version]);
        assert_eq!(
            SplitPlan::new(vec![]).unwrap().split(&hello).unwrap(),
            hello
        );
    }
}

#[test]
fn boundaries_are_strict_interior_offsets_and_expansion_is_bounded() {
    assert_eq!(SplitPlan::new(vec![0]), Err(SplitError::Boundaries));
    assert_eq!(SplitPlan::new(vec![3, 3]), Err(SplitError::Boundaries));
    assert_eq!(SplitPlan::new(vec![4, 2]), Err(SplitError::Boundaries));
    assert_eq!(
        SplitPlan::new(vec![usize::MAX]),
        Err(SplitError::Boundaries)
    );
    assert_eq!(
        SplitPlan::new((1..=MAX_RECORDS).collect()),
        Err(SplitError::TooManyRecords)
    );
    let (hello, _) = client_hello();
    for boundary in [hello.len() - 5, hello.len(), 16383] {
        assert_eq!(
            SplitPlan::new(vec![boundary]).unwrap().split(&hello),
            Err(SplitError::Boundaries)
        );
    }
    let plan = SplitPlan::new((1..MAX_RECORDS).collect()).unwrap();
    assert_eq!(
        reassemble(&plan.split(&hello).unwrap(), MAX_RECORDS).0,
        hello
    );
}

#[test]
fn malformed_framing_has_clear_errors_without_panics() {
    let plan = SplitPlan::new(vec![2]).unwrap();
    let (hello, _) = client_hello();
    for len in 0..hello.len() {
        assert!(plan.split(&hello[..len]).is_err());
    }
    for (index, value) in [(0, 23), (1, 2), (2, 4), (5, 2), (6, 1), (8, 0)] {
        let mut bad = hello.clone();
        bad[index] = value;
        assert!(plan.split(&bad).is_err(), "поле {index}");
    }
    assert_eq!(plan.split(&record(&[1, 0, 0])), Err(SplitError::Handshake));
    assert_eq!(
        plan.split(&[22, 3, 1, 0x40, 1]),
        Err(SplitError::RecordLength)
    );
    assert_eq!(
        plan.split(&vec![0; MAX_INPUT_BYTES + 1]),
        Err(SplitError::InputTooLarge)
    );
}

#[test]
fn arbitrary_bytes_do_not_panic() {
    let plan = SplitPlan::new(vec![1, 2]).unwrap();
    for len in 0..128 {
        for value in [0, 1, 3, 22, 0x40, 0xff] {
            let _ = plan.split(&vec![value; len]);
        }
    }
}

#[test]
fn dsl_executes_one_payload_transform_and_preserves_packet_headers() {
    let text = "[TCP:flags:PA]-tls_record_split{2:9}(tamper{IP:ttl:replace:7}())-| \\/";
    let strategy = Strategy::parse(text).unwrap();
    assert_eq!(Strategy::parse(&strategy.to_string()).unwrap(), strategy);
    let action = &strategy.outbound[0].action;
    assert_eq!(
        (action.depth(), action.size(), action.subtrees().len()),
        (3, 3, 3)
    );
    let mut changed = action.clone();
    assert!(changed.replace_subtree(1, Action::Drop));
    assert!(changed.to_string().ends_with("(drop)"));
    let (hello, _) = client_hello();
    let mut expected = Packet::tcp_data(&hello);
    expected.payload = SplitPlan::new(vec![2, 9]).unwrap().split(&hello).unwrap();
    expected.ip.ttl = 7;
    let out = run(
        &strategy,
        vec![Packet::tcp_data(&hello)],
        &mut StdRng::seed_from_u64(1),
    );
    assert_eq!(out, vec![expected]);
}

#[test]
fn dsl_identity_and_refusals_are_explicit() {
    let text = "[TCP:flags:PA]-tls_record_split{}()-| \\/";
    let strategy = Strategy::parse(text).unwrap();
    let (hello, _) = client_hello();
    let input = vec![Packet::tcp_data(&hello)];
    assert_eq!(
        run(&strategy, input.clone(), &mut StdRng::seed_from_u64(1)),
        input
    );
    for body in ["0", "3:3", "9:2", "-1", "wat", "1:", "16384"] {
        assert!(
            Strategy::parse(&format!("[TCP:flags:PA]-tls_record_split{{{body}}}()-|")).is_err()
        );
    }
    let invalid = Strategy::parse("[TCP:flags:PA]-tls_record_split{999}()-|").unwrap();
    let mut rng = StdRng::seed_from_u64(1);
    assert!(run(&invalid, input, &mut rng).is_empty());
    assert!(run(&strategy, vec![Packet::tcp_data(b"broken")], &mut rng).is_empty());
    let mut no_tcp = Packet::tcp_data(&hello);
    no_tcp.tcp = None;
    let any = Strategy::parse("[IP:ttl:64]-tls_record_split{2}()-|").unwrap();
    assert!(run(&any, vec![no_tcp], &mut rng).is_empty());
    let mut fragment = Packet::tcp_data(&hello);
    fragment.ip.frag_offset = 1;
    assert!(run(&any, vec![fragment], &mut rng).is_empty());
}

#[test]
fn live_bridge_refuses_tls_stream_length_changes_at_parse_time() {
    for text in [
        "[TCP:flags:PA]-tls_record_split{2}()-| \\/",
        "[TCP:flags:PA]-duplicate(,tls_record_split{}())-| \\/",
    ] {
        assert!(Program::parse(text).is_err());
    }
}
