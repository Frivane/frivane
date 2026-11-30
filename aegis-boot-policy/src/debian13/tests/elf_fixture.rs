//! Deliberately synthetic ELF64 data. No distributor executable is stored here.
pub fn elf(needed: &[&str], soname: Option<&str>, search: Option<&str>) -> Vec<u8> {
    let mut raw = vec![0; 1024];
    raw[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    for (offset, value) in [(16, 3u16), (18, 62), (52, 64), (54, 56), (56, 3)] {
        raw[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }
    raw[32..40].copy_from_slice(&64u64.to_le_bytes());
    let interpreter = b"/lib64/ld-linux-x86-64.so.2\0";
    raw[232..232 + interpreter.len()].copy_from_slice(interpreter);
    for (index, kind, start, size) in [
        (0, 1u32, 0u64, 1024u64),
        (1, 2, 272, 128),
        (2, 3, 232, interpreter.len() as u64),
    ] {
        let offset = 64 + index * 56;
        raw[offset..offset + 4].copy_from_slice(&kind.to_le_bytes());
        for (field, value) in [(8, start), (16, start), (32, size)] {
            raw[offset + field..offset + field + 8].copy_from_slice(&value.to_le_bytes());
        }
    }
    let mut strings = vec![0];
    let mut dynamic = vec![(5u64, 512u64)];
    for (tag, value) in needed
        .iter()
        .map(|name| (1, *name))
        .chain(soname.map(|name| (14, name)))
        .chain(search.map(|name| (29, name)))
    {
        dynamic.push((tag, strings.len() as u64));
        strings.extend_from_slice(value.as_bytes());
        strings.push(0);
    }
    dynamic.push((10, strings.len() as u64));
    dynamic.push((0, 0));
    assert!(dynamic.len() <= 8 && strings.len() <= 512);
    for (index, (tag, value)) in dynamic.into_iter().enumerate() {
        let offset = 272 + index * 16;
        raw[offset..offset + 8].copy_from_slice(&tag.to_le_bytes());
        raw[offset + 8..offset + 16].copy_from_slice(&value.to_le_bytes());
    }
    raw[512..512 + strings.len()].copy_from_slice(&strings);
    raw
}
