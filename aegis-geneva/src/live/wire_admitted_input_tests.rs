//! Finding 58: a malformed frame that the caller already admitted is
//! discarded and counted on its own, apart from trusted-program and action
//! refusals and from transmit ownership. Both stay atomic: nothing of the
//! batch is emitted and no rule counter changes.
use super::*;
use crate::live::program::{Accounting, Disposition, Program};
use rand::{rngs::StdRng, SeedableRng};

fn rng() -> StdRng {
    StdRng::seed_from_u64(58)
}

/// `WireError` is not `Copy`; tests compare a fresh value.
fn same(error: &WireError) -> WireError {
    match error {
        WireError::Frame => WireError::Frame,
        WireError::Unrepresentable => WireError::Unrepresentable,
        WireError::Budget => WireError::Budget,
    }
}

fn ipv4(protocol: u8, transport: &[u8], direction: Direction) -> Vec<u8> {
    let mut frame = vec![0; 34];
    frame[12..14].copy_from_slice(&[8, 0]);
    frame[14] = 0x45;
    put16(&mut frame, 16, (20 + transport.len()) as u16);
    frame[22] = 64;
    frame[23] = protocol;
    let (src, dst) = if direction == Direction::Outbound {
        ([192, 0, 2, 2], [192, 0, 2, 3])
    } else {
        ([192, 0, 2, 3], [192, 0, 2, 2])
    };
    frame[26..30].copy_from_slice(&src);
    frame[30..34].copy_from_slice(&dst);
    let ip_checksum = checksum(&frame[14..34]);
    put16(&mut frame, 24, ip_checksum);
    frame.extend_from_slice(transport);
    frame
}

fn ports(direction: Direction) -> (u16, u16) {
    if direction == Direction::Outbound {
        (1234, 53)
    } else {
        (53, 1234)
    }
}

fn tcp53(payload: &[u8], flags: u8, direction: Direction) -> Vec<u8> {
    let mut tcp = vec![0; 20];
    let (sport, dport) = ports(direction);
    put16(&mut tcp, 0, sport);
    put16(&mut tcp, 2, dport);
    tcp[12] = 0x50;
    tcp[13] = flags;
    put16(&mut tcp, 14, 4096);
    tcp.extend_from_slice(payload);
    ipv4(6, &tcp, direction)
}

fn udp53(payload: &[u8], direction: Direction) -> Vec<u8> {
    let mut udp = vec![0; 8];
    let (sport, dport) = ports(direction);
    put16(&mut udp, 0, sport);
    put16(&mut udp, 2, dport);
    put16(&mut udp, 4, (8 + payload.len()) as u16);
    udp.extend_from_slice(payload);
    ipv4(17, &udp, direction)
}

fn dns_message() -> Vec<u8> {
    let mut dns = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    dns.extend_from_slice(b"\x03www\x07example\x03com\x00\x00\x01\x00\x01");
    dns
}

fn framed(dns: &[u8]) -> Vec<u8> {
    let mut payload = (dns.len() as u16).to_be_bytes().to_vec();
    payload.extend_from_slice(dns);
    payload
}

fn cyclic_dns() -> Vec<u8> {
    let mut cyclic = dns_message();
    cyclic[12..14].copy_from_slice(&[0xc0, 12]);
    cyclic
}

fn excessive_chain_dns() -> Vec<u8> {
    let mut chain = vec![0; 12];
    put16(&mut chain, 4, 1);
    for index in 0..129 {
        chain.extend_from_slice(&(0xc000u16 | (14 + index * 2) as u16).to_be_bytes());
    }
    chain.push(0);
    chain
}

/// Admitted frames whose own bytes fail decoding or trigger evaluation, with
/// the error the strict atomic entrypoint has always returned for them.
fn malformed_inputs() -> Vec<(&'static str, Vec<u8>, Direction, WireError)> {
    let valid = tcp53(&framed(&dns_message()), 0x18, Direction::Outbound);
    let mut bad_ihl = valid.clone();
    bad_ihl[14] = 0x44;
    let mut bad_offset = valid.clone();
    bad_offset[46] = 0x40;
    let mut ipv6 = valid.clone();
    ipv6[12..14].copy_from_slice(&[0x86, 0xdd]);
    let mut arp = vec![0; 42];
    arp[12..14].copy_from_slice(&[8, 6]);
    arp[14..16].copy_from_slice(&[0, 2]);
    vec![
        ("empty", Vec::new(), Direction::Inbound, WireError::Frame),
        (
            "runt",
            valid[..33].to_vec(),
            Direction::Outbound,
            WireError::Frame,
        ),
        ("ihl", bad_ihl, Direction::Outbound, WireError::Frame),
        (
            "data-offset",
            bad_offset,
            Direction::Outbound,
            WireError::Frame,
        ),
        ("ipv6", ipv6, Direction::Inbound, WireError::Frame),
        ("arp", arp, Direction::Inbound, WireError::Frame),
        (
            "oversized",
            vec![0; MAX_FRAME + 1],
            Direction::Inbound,
            WireError::Frame,
        ),
        (
            "udp53-short-dns",
            udp53(&[0x12, 0x34, 1, 0], Direction::Inbound),
            Direction::Inbound,
            WireError::Frame,
        ),
        (
            "tcp53-pointer-cycle",
            tcp53(&framed(&cyclic_dns()), 0x18, Direction::Outbound),
            Direction::Outbound,
            WireError::Frame,
        ),
        (
            "tcp53-pointer-chain",
            tcp53(&framed(&excessive_chain_dns()), 0x18, Direction::Inbound),
            Direction::Inbound,
            WireError::Budget,
        ),
    ]
}

const DNS_TRIGGER: &str = "[DNSQR:qname:example*]-drop-| \\/ [DNSQR:qname:example*]-drop-|";
const DNS_ACTION_ON_SYN: &str = "[IP:ttl:64]--| [TCP:dport:53]-tamper{DNS:id:replace:7}()-|";

#[test]
fn malformed_admitted_inputs_are_discarded_and_counted_apart_from_program_refusals() {
    let mut program = Program::parse(DNS_TRIGGER).unwrap();
    let mut strict = Program::parse(DNS_TRIGGER).unwrap();
    let cases = malformed_inputs();
    for (name, frame, direction, error) in &cases {
        // Atomic refusal is unchanged on the strict entrypoint.
        assert_eq!(
            strict.execute(frame, *direction, &mut rng()),
            Err(same(error)),
            "{name}"
        );
        assert_eq!(
            program.execute_admitted(frame, *direction, &mut rng()),
            Ok(Disposition::Discard(same(error))),
            "{name}"
        );
    }
    let outbound = cases
        .iter()
        .filter(|(_, _, direction, _)| *direction == Direction::Outbound)
        .count() as u64;
    let malformed = Accounting {
        admitted: cases.len() as u64,
        batches: 0,
        malformed_outbound: outbound,
        malformed_inbound: cases.len() as u64 - outbound,
        program_refusals: 0,
    };
    assert_eq!(program.accounting(), malformed);
    assert_eq!(strict.accounting(), Accounting::default());

    // The session continues: a complete DNS message still reaches the rule.
    let valid = tcp53(&framed(&dns_message()), 0x18, Direction::Outbound);
    assert_eq!(
        program.execute_admitted(&valid, Direction::Outbound, &mut rng()),
        Ok(Disposition::Emit(Vec::new()))
    );

    // A trusted-program action that cannot apply to a well-formed frame is a
    // returned refusal, counted on its own and never as malformed input.
    let mut action = Program::parse(DNS_ACTION_ON_SYN).unwrap();
    let syn = tcp53(&[], 0x02, Direction::Outbound);
    assert_eq!(
        action.execute(&syn, Direction::Outbound, &mut rng()),
        Err(WireError::Frame)
    );
    assert_eq!(
        action.execute_admitted(&syn, Direction::Outbound, &mut rng()),
        Err(WireError::Frame)
    );
    assert_eq!(
        action.accounting(),
        Accounting {
            admitted: 1,
            program_refusals: 1,
            ..Accounting::default()
        }
    );
    // The same strict error value is no longer the caller's only signal.
    assert_eq!(
        program.execute_admitted(&cases[8].1, Direction::Outbound, &mut rng()),
        Ok(Disposition::Discard(WireError::Frame))
    );
    assert_eq!(
        program.accounting(),
        Accounting {
            admitted: malformed.admitted + 2,
            batches: 1,
            malformed_outbound: malformed.malformed_outbound + 1,
            ..malformed
        }
    );
}

#[test]
fn discarded_input_leaves_rule_counters_for_the_next_admitted_frame() {
    let mut program = Program::parse("[DNSQR:qname:example*:1]-drop-|").unwrap();
    let valid = tcp53(&framed(&dns_message()), 0x18, Direction::Outbound);
    for malformed in [
        tcp53(&framed(&cyclic_dns()), 0x18, Direction::Outbound),
        tcp53(&framed(&excessive_chain_dns()), 0x18, Direction::Outbound),
        udp53(&[0; 4], Direction::Outbound),
    ] {
        assert!(matches!(
            program.execute_admitted(&malformed, Direction::Outbound, &mut rng()),
            Ok(Disposition::Discard(_))
        ));
    }
    // The single-use rule still fires once, then passes later frames through.
    assert_eq!(
        program.execute_admitted(&valid, Direction::Outbound, &mut rng()),
        Ok(Disposition::Emit(Vec::new()))
    );
    assert_eq!(
        program.execute_admitted(&valid, Direction::Outbound, &mut rng()),
        Ok(Disposition::Emit(vec![valid.clone()]))
    );
    assert_eq!(
        program.accounting(),
        Accounting {
            admitted: 5,
            batches: 2,
            malformed_outbound: 3,
            ..Accounting::default()
        }
    );
}

#[test]
fn tcp53_garbage_stays_a_trigger_nonmatch_not_malformed_input() {
    let mut program = Program::parse(DNS_TRIGGER).unwrap();
    for payload in [
        &[][..],
        &b"ordinary encrypted TCP bytes"[..],
        &[0, 2, 0x12, 0x34][..],
    ] {
        let frame = tcp53(payload, 0x18, Direction::Inbound);
        assert_eq!(
            program.execute_admitted(&frame, Direction::Inbound, &mut rng()),
            Ok(Disposition::Emit(vec![frame]))
        );
    }
    assert_eq!(
        program.accounting(),
        Accounting {
            admitted: 3,
            batches: 3,
            ..Accounting::default()
        }
    );
}
