use aegis_rpm_policy::{rpm_header::Header, Error};

fn dictionary(tag: u32, kind: u32, n: u32) -> Vec<u8> {
    let data_size = if kind == 4 { n * 4 } else { n };
    let mut bytes = b"\x8e\xad\xe8\x01\0\0\0\0".to_vec();
    for v in [2, data_size + 16, 63, 7, data_size, 16, tag, kind, 0, n] {
        bytes.extend_from_slice(&v.to_be_bytes());
    }
    bytes.resize(bytes.len() + data_size as usize, 0);
    for v in [63u32, 7, (-32i32) as u32, 16] {
        bytes.extend_from_slice(&v.to_be_bytes());
    }
    bytes
}

#[test]
fn alma_kernel_dependency_dictionary_has_a_separate_bounded_integer_budget() {
    for n in [24070, 32768] {
        let b = dictionary(1145, 4, n);
        let (h, size) = Header::parse(&b, 63).unwrap();
        assert_eq!(size, b.len());
        assert_eq!(h.integers(1145, 4).unwrap().len(), n as usize);
    }
}

#[test]
fn larger_dictionary_other_tags_and_string_arrays_remain_limited() {
    for b in [
        dictionary(1145, 4, 32769),
        dictionary(1144, 4, 24070),
        dictionary(1145, 8, 24070),
    ] {
        assert_eq!(Header::parse(&b, 63).unwrap_err(), Error::Limit);
    }
}
