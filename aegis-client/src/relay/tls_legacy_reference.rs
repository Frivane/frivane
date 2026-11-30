//! Explicit test-only legacy difference, never normalize the observed hello.
pub(super) fn without_anchor_hint(mut record: Vec<u8>) -> Vec<u8> {
    let be16 = |raw: &[u8], at: usize| usize::from(u16::from_be_bytes([raw[at], raw[at + 1]]));
    let mut at = 44 + usize::from(record[43]);
    at += 2 + be16(&record, at);
    at += 1 + usize::from(record[at]);
    let length_at = at;
    let ext_len = be16(&record, at);
    at += 2;
    let end = at + ext_len;
    assert_eq!(end, record.len());
    let mut found = false;
    while at < end {
        let size = 4 + be16(&record, at + 2);
        assert!(at + size <= end);
        if be16(&record, at) == 0xca34 {
            record.drain(at..at + size);
            record[length_at..length_at + 2]
                .copy_from_slice(&((ext_len - size) as u16).to_be_bytes());
            let length = record.len();
            record[3..5].copy_from_slice(&((length - 5) as u16).to_be_bytes());
            record[6..9].copy_from_slice(&((length - 9) as u32).to_be_bytes()[1..]);
            found = true;
            break;
        }
        at += size;
    }
    assert!(found, "reference must actually contain the omitted hint");
    record
}
