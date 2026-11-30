use super::{
    CarrierExchange, FrameKind, PixelGrid, ProvisionedSession, ReceiveCodec, ReceivedFrame, Role,
    SendCodec, FRAME_WIDTH, LUMA_BYTES, MAX_PLAIN, SEND_WINDOW, WIRE,
};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

fn pair() -> (SendCodec, ReceiveCodec) {
    let expires = Instant::now() + Duration::from_secs(20);
    let (send, _) = ProvisionedSession::from_owned_broker(
        Role::Client,
        [7; 16],
        "aegis_fixture".into(),
        "client_track".into(),
        "server_track".into(),
        Zeroizing::new([3; 32]),
        expires,
    )
    .unwrap()
    .split()
    .unwrap();
    let (_, recv) = ProvisionedSession::from_owned_broker(
        Role::Intermediary,
        [7; 16],
        "aegis_fixture".into(),
        "client_track".into(),
        "server_track".into(),
        Zeroizing::new([3; 32]),
        expires,
    )
    .unwrap()
    .split()
    .unwrap();
    (send, recv)
}

fn exercise(
    send: &mut SendCodec,
    recv: &mut ReceiveCodec,
    exchange: &mut CarrierExchange,
    wire: &[u8; WIRE],
    plain: &[u8],
) {
    let started = Instant::now();
    if plain.len() <= MAX_PLAIN {
        if let Ok(sealed) = send.seal_next(FrameKind::Data, plain) {
            if let Ok(ReceivedFrame::Fresh(frame)) = recv.open(&sealed) {
                let _ = exchange.observe(frame);
            }
        }
    }
    let _ = recv.open(wire);
    // A truncated plane is refused before any cell is read.
    assert!(PixelGrid::read(&wire[..], FRAME_WIDTH).is_err());
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(exchange.buffered_len() <= SEND_WINDOW);
    let delivered = exchange.take_deliver();
    assert!(delivered.len() <= SEND_WINDOW * MAX_PLAIN);
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config {
        cases: 32,
        failure_persistence: Some(Box::new(proptest::test_runner::FileFailurePersistence::Off)),
        ..proptest::test_runner::Config::default()
    })]
    #[test]
    fn d6_window_bytes_stay_bounded(
        noise in proptest::collection::vec(proptest::prelude::any::<u8>(), WIRE..=WIRE),
        plain in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..64),
    ) {
        let (mut send, mut recv) = pair();
        let mut exchange = CarrierExchange::new();
        let wire: [u8; WIRE] = noise.try_into().unwrap();
        exercise(&mut send, &mut recv, &mut exchange, &wire, &plain);
    }
}

struct Xor(u64);
impl Xor {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

#[test]
#[ignore = "ten-minute untrusted-input campaign"]
fn untrusted_d6_window_campaign() {
    let seconds: u64 = std::env::var("AEGIS_FUZZ_SECONDS")
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|value| *value > 0)
        .unwrap_or(600);
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let mut rng = Xor(0x0D6_0000_0000_0001);
    let (mut send, mut recv) = pair();
    let mut exchange = CarrierExchange::new();
    let mut born = Instant::now();
    let mut luma = vec![0u8; LUMA_BYTES];
    let mut cases = 0u64;
    let mut slow = 0u64;
    let mut max_us = 0u128;
    while Instant::now() < deadline {
        if born.elapsed() > Duration::from_secs(240) {
            let fresh = pair();
            send = fresh.0;
            recv = fresh.1;
            exchange = CarrierExchange::new();
            born = Instant::now();
        }
        let mut wire = [0u8; WIRE];
        for byte in &mut wire {
            *byte = (rng.next() & 0xff) as u8;
        }
        let plain_len = (rng.next() as usize) % 64;
        let mut plain = vec![0u8; plain_len];
        for byte in &mut plain {
            *byte = (rng.next() & 0xff) as u8;
        }
        let started = Instant::now();
        exercise(&mut send, &mut recv, &mut exchange, &wire, &plain);
        if rng.next().is_multiple_of(64) {
            for byte in luma.iter_mut() {
                *byte = (rng.next() & 0xff) as u8;
            }
            if let Ok(read) = PixelGrid::read(&luma, FRAME_WIDTH) {
                // A grid that passes its CRC is still only a candidate wire.
                assert!(!matches!(recv.open(&read), Ok(ReceivedFrame::Fresh(_))));
            }
        }
        let us = started.elapsed().as_micros();
        max_us = max_us.max(us);
        if us > 5_000_000 {
            slow += 1;
            break;
        }
        cases += 1;
    }
    let line =
        format!("target=d6-window seconds={seconds} cases={cases} max_us={max_us} slow={slow}\n");
    print!("{line}");
    // Optional campaign record; nothing is written unless asked for.
    if let Some(dir) = std::env::var_os("AEGIS_FUZZ_EVIDENCE_DIR") {
        let dir = std::path::Path::new(&dir);
        if std::fs::create_dir_all(dir).is_ok() {
            let _ = std::fs::write(dir.join("fuzz-d6-window.txt"), &line);
        }
    }
    assert_eq!(slow, 0, "d6 window had a call slower than 5s");
}
