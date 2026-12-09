use std::{
    io::Write,
    sync::{Arc, Mutex},
};
#[derive(Clone)]
struct Capture(Arc<Mutex<Vec<u8>>>);
impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
fn capture(f: impl FnOnce()) -> String {
    let output = Arc::new(Mutex::new(Vec::new()));
    let writer = Capture(output.clone());
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, f);
    let bytes = output.lock().unwrap().clone();
    String::from_utf8(bytes).unwrap()
}

#[test]
fn explain_actual_wire_rule_and_nonmatch_without_packet_addresses_or_payload() {
    std::env::set_var("RUST_LOG", "aegis::explain=info");
    use aegis_geneva::{
        live::program::{Disposition, Program},
        packet::model::Direction,
    };
    use rand::{rngs::StdRng, SeedableRng};
    let mut frame = vec![0u8; 54];
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    frame[14] = 0x45;
    frame[16..18].copy_from_slice(&40u16.to_be_bytes());
    frame[22] = 64;
    frame[23] = 6;
    frame[26..34].copy_from_slice(&[192, 0, 2, 19, 192, 0, 2, 20]);
    frame[34..38].copy_from_slice(&[0x30, 0x39, 1, 0xbb]);
    frame[46] = 0x50;
    frame[47] = 2;
    let output = capture(|| {
        let mut program = Program::parse("[IP:ttl:64]-duplicate(,)-|").unwrap();
        let mut rng = StdRng::seed_from_u64(7);
        let Disposition::Emit(batch) = program
            .execute_admitted(&frame, Direction::Outbound, &mut rng)
            .unwrap()
        else {
            panic!("valid frame")
        };
        assert_eq!(batch.len(), 2);
        frame[22] = 63;
        let Disposition::Emit(batch) = program
            .execute_admitted(&frame, Direction::Outbound, &mut rng)
            .unwrap()
        else {
            panic!("valid frame")
        };
        assert_eq!(batch.len(), 1);
    });
    assert_eq!(output.lines().count(), 2, "{output}");
    assert!(output.contains("trigger_matched"), "{output}");
    assert!(output.contains("trigger_miss"), "{output}");
    assert!(!output.contains("192.0.2."));
    assert!(!output.contains("[IP:ttl"));
}
