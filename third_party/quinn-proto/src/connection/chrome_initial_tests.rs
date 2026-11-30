use super::*;
use rand::{rngs::StdRng, SeedableRng};
use std::collections::BTreeMap;

#[test]
fn quic_first_flight_default_transport_is_not_changed() {
    let original = Arc::new(TransportConfig::default());
    assert!(Arc::ptr_eq(&original, &transport(original.clone(), false)));
    let chrome = transport(original.clone(), true);
    assert_eq!(original.initial_mtu, 1200);
    assert_eq!(original.initial_rtt, Duration::from_millis(333));
    assert_eq!(chrome.initial_mtu, 1250);
    assert_eq!(chrome.min_mtu, 1250);
    assert_eq!(chrome.initial_rtt, Duration::from_millis(100));
    assert_eq!(original.max_idle_timeout, chrome.max_idle_timeout);
    assert_eq!(original.receive_window, chrome.receive_window);
}

#[test]
fn quic_first_flight_planner_preserves_every_crypto_byte_across_64_seeds() {
    for seed in 0..64 {
        let size = 1903 + 32 * (seed % 4) as usize;
        let mut data = vec![0x5a; size];
        data[..4].copy_from_slice(&[1, 0, ((size - 4) >> 8) as u8, (size - 4) as u8]);
        let original = Bytes::from(data);
        let mut queue = VecDeque::from([frame::Crypto {
            offset: 0,
            data: original.clone(),
        }]);
        let mut rng = StdRng::from_seed([seed; 32]);
        let mut flight = Flight::default();
        let mut seen = BTreeMap::new();
        for cap in [1215, 1214] {
            let packet = flight.write(&mut queue, cap, &mut rng).unwrap();
            assert_eq!(packet.bytes.len(), cap);
            assert!((2..=10).contains(&packet.pings));
            assert!(packet.crypto.len() <= 12);
            for fragment in packet.crypto {
                for (index, byte) in fragment.data.iter().enumerate() {
                    assert!(
                        seen.insert(fragment.offset as usize + index, *byte)
                            .is_none(),
                        "overlapping CRYPTO"
                    );
                }
            }
        }
        assert!(queue.is_empty());
        assert_eq!(seen.len(), size);
        assert_eq!(
            (0..size).map(|n| seen[&n]).collect::<Vec<_>>(),
            original.as_ref()
        );
    }
}

#[test]
fn quic_first_flight_bad_budget_and_malformed_hello_refuse() {
    let mut rng = StdRng::from_seed([7; 32]);
    for cap in [0, 31, 1200, 1214, 1216] {
        let mut q = VecDeque::from([frame::Crypto {
            offset: 0,
            data: Bytes::from_static(b"not a ClientHello"),
        }]);
        assert!(Flight::default().write(&mut q, cap, &mut rng).is_err());
    }
    let mut q = VecDeque::from([frame::Crypto {
        offset: 0,
        data: Bytes::from_static(b"not a ClientHello"),
    }]);
    assert!(Flight::default().write(&mut q, 1215, &mut rng).is_err());
}

#[test]
fn quic_first_flight_frame_order_is_permuted_across_seeds() {
    // Without the permutation every packet starts with a CRYPTO frame (type 0x06)
    // and ends in PADDING; Chrome interleaves PING/PADDING among CRYPTO pieces.
    let mut leading = BTreeMap::<u8, usize>::new();
    for seed in 0..64u8 {
        let size = 1903 + 32 * (seed % 4) as usize;
        let mut data = vec![0x5a; size];
        data[..4].copy_from_slice(&[1, 0, ((size - 4) >> 8) as u8, (size - 4) as u8]);
        let mut queue = VecDeque::from([frame::Crypto {
            offset: 0,
            data: Bytes::from(data),
        }]);
        let mut rng = StdRng::from_seed([seed; 32]);
        let mut flight = Flight::default();
        for cap in [1215, 1214] {
            let packet = flight.write(&mut queue, cap, &mut rng).unwrap();
            *leading.entry(packet.bytes[0]).or_default() += 1;
        }
    }
    assert!(
        leading.keys().any(|&t| t != 0x06),
        "frame order is not permuted: {leading:?}"
    );
    assert!(leading.len() >= 2, "single leading frame type: {leading:?}");
}

/// Walk an encoded Initial payload: (CRYPTO frames, PING frames, visible PADDING runs).
fn frame_counts(bytes: &[u8]) -> (usize, usize, usize) {
    fn varint(b: &[u8], i: &mut usize) -> usize {
        let len = 1 << (b[*i] >> 6);
        let mut v = usize::from(b[*i] & 0x3f);
        for k in 1..len {
            v = (v << 8) | usize::from(b[*i + k]);
        }
        *i += len;
        v
    }
    let (mut crypto, mut ping, mut runs, mut i) = (0, 0, 0, 0);
    while i < bytes.len() {
        match bytes[i] {
            0x00 => {
                runs += 1;
                while i < bytes.len() && bytes[i] == 0 {
                    i += 1;
                }
            }
            0x01 => {
                ping += 1;
                i += 1;
            }
            0x06 => {
                crypto += 1;
                i += 1;
                varint(bytes, &mut i);
                let n = varint(bytes, &mut i);
                i += n;
            }
            t => panic!("unexpected frame type {t:#x}"),
        }
    }
    (crypto, ping, runs)
}

#[test]
fn quic_first_flight_split_and_padding_counts_are_not_constant_across_200_flights() {
    // Model (not measured): extra CRYPTO frames drawn per packet from 2..=10,
    // limited by the padding budget; padding cut into a random number of runs.
    // The capture shows one draw (11+3+4 and 5+7+3), so only spread is asserted.
    let mut splits = [BTreeMap::<usize, usize>::new(), BTreeMap::new()];
    let mut runs = BTreeMap::<usize, usize>::new();
    for seed in 0..200u32 {
        let size = 1903 + 32 * (seed % 4) as usize;
        let mut data = vec![0x5a; size];
        data[..4].copy_from_slice(&[1, 0, ((size - 4) >> 8) as u8, (size - 4) as u8]);
        let mut queue = VecDeque::from([frame::Crypto {
            offset: 0,
            data: Bytes::from(data),
        }]);
        let mut key = [0u8; 32];
        key[..4].copy_from_slice(&seed.to_le_bytes());
        key[31] = 0xa5;
        let mut rng = StdRng::from_seed(key);
        let mut flight = Flight::default();
        for (n, (cap, base)) in [(1215, 2), (1214, 1)].into_iter().enumerate() {
            let packet = flight.write(&mut queue, cap, &mut rng).unwrap();
            let (crypto, ping, padding_runs) = frame_counts(&packet.bytes);
            assert_eq!(crypto, packet.crypto.len());
            assert_eq!(ping, packet.pings);
            let extra = crypto - base;
            assert!(extra <= 10);
            *splits[n].entry(extra).or_default() += 1;
            *runs.entry(padding_runs).or_default() += 1;
        }
    }
    for histogram in &splits {
        let at_max = histogram.get(&10).copied().unwrap_or(0);
        assert!(
            histogram.len() >= 5,
            "split counts degenerate: {histogram:?}"
        );
        assert!(
            at_max * 100 <= 200 * 30,
            "split counts pile at 10: {histogram:?}"
        );
        assert!(
            histogram.keys().any(|&k| k <= 4),
            "no low split counts: {histogram:?}"
        );
    }
    assert!(
        runs.keys().any(|&k| k >= 5),
        "PADDING runs capped: {runs:?}"
    );
    assert!(runs.len() >= 4, "PADDING run count degenerate: {runs:?}");
}

#[test]
fn quic_first_flight_retransmit_fragments_are_rejoined() {
    let hello = Bytes::from((0..40u8).collect::<Vec<_>>());
    let piece = |a: usize, b: usize| frame::Crypto {
        offset: a as u64,
        data: hello.slice(a..b),
    };
    let mut queue = VecDeque::from([
        piece(25, 35),
        piece(0, 10),
        piece(20, 30),
        piece(10, 11),
        piece(21, 22),
    ]);
    coalesce(&mut queue);
    let got = queue
        .iter()
        .map(|f| (f.offset, f.data.to_vec()))
        .collect::<Vec<_>>();
    assert_eq!(
        got,
        vec![(0, hello[..11].to_vec()), (20, hello[20..35].to_vec())]
    );
}
