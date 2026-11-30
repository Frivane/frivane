use super::*;

#[test]
fn native_static_and_closed_system_dynamic_layouts_are_supported() {
    let fixture = Fixture::new();
    for dynamic in [false, true] {
        let file = fixture.source(&elf_raw(dynamic));
        assert_eq!(elf::inspect(&file).unwrap(), elf::Abi::host().unwrap());
    }
}

/// A linked glibc program, not a fixture: it names its own loader in NEEDED.
#[test]
fn linked_glibc_executable_is_supported() {
    let file = std::fs::File::open(std::env::current_exe().unwrap()).unwrap();
    assert_eq!(elf::inspect(&file).unwrap(), elf::Abi::host().unwrap());
}

#[test]
fn malformed_header_abi_entry_and_program_table_refuse() {
    let fixture = Fixture::new();
    let valid = elf_raw(false);
    for (offset, bytes) in [
        (0, b"bad!".to_vec()),
        (4, vec![1]),
        (5, vec![2]),
        (7, vec![9]),
        (16, 1u16.to_le_bytes().to_vec()),
        (18, 99u16.to_le_bytes().to_vec()),
        (24, 0u64.to_le_bytes().to_vec()),
        (32, u64::MAX.to_le_bytes().to_vec()),
        (54, 55u16.to_le_bytes().to_vec()),
        (56, 129u16.to_le_bytes().to_vec()),
        (64 + 4, 4u32.to_le_bytes().to_vec()),
        (64 + 40, 1u64.to_le_bytes().to_vec()),
    ] {
        let mut raw = valid.clone();
        raw[offset..offset + bytes.len()].copy_from_slice(&bytes);
        assert!(
            elf::inspect(&fixture.source(&raw)).is_err(),
            "offset {offset}"
        );
    }
    for raw in [&valid[..0], &valid[..63], &valid[..100]] {
        assert!(elf::inspect(&fixture.source(raw)).is_err());
    }
}

#[test]
fn private_interpreter_private_libraries_and_loader_overrides_refuse() {
    let fixture = Fixture::new();
    let valid = elf_raw(true);
    let mut wrong_loader = valid.clone();
    wrong_loader[320] = b'X';
    assert!(elf::inspect(&fixture.source(&wrong_loader)).is_err());
    for library in [b"libx.so.6\0".as_slice(), b"/tmp/x.so\0", b"libc.so.6X"] {
        let mut raw = valid.clone();
        raw[2048..2058].copy_from_slice(library);
        assert!(elf::inspect(&fixture.source(&raw)).is_err());
    }
    for tag in [15u64, 29, 0x6ffffefb, 0x6ffffefc, 0x7ffffffd, 0x7fffffff] {
        let mut raw = valid.clone();
        raw[560..568].copy_from_slice(&tag.to_le_bytes());
        assert!(elf::inspect(&fixture.source(&raw)).is_err(), "tag {tag}");
    }
}

#[test]
fn duplicate_and_out_of_range_dynamic_fields_refuse() {
    let fixture = Fixture::new();
    let valid = elf_raw(true);
    for (offset, value) in [
        (560, 5u64),
        (560, 10),
        (552, 64),
        (520, u64::MAX),
        (536, 1 << 21),
    ] {
        let mut raw = valid.clone();
        raw[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        assert!(
            elf::inspect(&fixture.source(&raw)).is_err(),
            "{offset} {value}"
        );
    }
    let mut raw = valid;
    segment(&mut raw, 1, 0x6474e551, 7, 0, 0, 0, 0);
    assert!(elf::inspect(&fixture.source(&raw)).is_err());
}
