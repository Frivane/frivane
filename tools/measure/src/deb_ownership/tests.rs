use super::*;

#[test]
fn decoded_limit_counts_hidden_metadata_and_tail() {
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut stream = BoundedReader::new(&b"metadata"[..], 4, deadline);
    let mut output = vec![];
    assert!(stream
        .read_to_end(&mut output)
        .unwrap_err()
        .to_string()
        .contains("decoded tar stream exceeds"));
}

#[test]
fn decoded_limit_accepts_exact_boundary() {
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut stream = BoundedReader::new(&b"tail"[..], 4, deadline);
    assert_eq!(io::copy(&mut stream, &mut io::sink()).unwrap(), 4);
}

#[test]
fn verification_deadline_refuses_before_read() {
    let mut stream = BoundedReader::new(io::empty(), 4, Instant::now());
    assert_eq!(
        stream.read(&mut [0]).unwrap_err().to_string(),
        "verification deadline exceeded"
    );
}
