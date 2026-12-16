//! Windows resources of aegis-tray.exe as a COFF object: the Frivane icon,
//! the version block and the application manifest. Windows takes the program's
//! name, its icon, the current look of controls and per-monitor scaling from
//! them. The object is written here, so GNU and MSVC builds need no resource
//! compiler. Plain data in, bytes out: tested on every platform.

const RT_ICON: u32 = 3;
const RT_GROUP_ICON: u32 = 14;
const RT_VERSION: u32 = 16;
const RT_MANIFEST: u32 = 24;
const LANG_EN_US: u32 = 0x0409;
/// UTF-16, the code page of the version strings.
const CODE_PAGE_UNICODE: u16 = 1200;

/// What the program says about itself.
pub(crate) struct About<'a> {
    /// `major.minor.patch`.
    pub(crate) version: &'a str,
    pub(crate) name: &'a str,
    pub(crate) file_name: &'a str,
}

struct Resource {
    kind: u32,
    id: u32,
    data: Vec<u8>,
}

/// COFF machine and its image-relative relocation type.
pub(crate) fn machine(arch: &str) -> Option<(u16, u16)> {
    match arch {
        "x86_64" => Some((0x8664, 3)),
        "aarch64" => Some((0xaa64, 2)),
        "x86" => Some((0x014c, 7)),
        _ => None,
    }
}

/// The object file for `arch`, or the reason there is none.
pub(crate) fn object(
    arch: &str,
    ico: &[u8],
    manifest: &str,
    about: &About<'_>,
) -> Result<Vec<u8>, &'static str> {
    let target = machine(arch).ok_or("unsupported architecture")?;
    let mut resources = icons(ico)?;
    resources.push(Resource {
        kind: RT_VERSION,
        id: 1,
        data: version(about)?,
    });
    resources.push(Resource {
        kind: RT_MANIFEST,
        id: 1,
        data: manifest.as_bytes().to_vec(),
    });
    Ok(coff(target, &resources))
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

/// Every image as `RT_ICON` 1..n and the group that lists them.
fn icons(ico: &[u8]) -> Result<Vec<Resource>, &'static str> {
    const BAD: &str = "bad icon file";
    if u16_at(ico, 0) != Some(0) || u16_at(ico, 2) != Some(1) {
        return Err(BAD);
    }
    let count = u16_at(ico, 4).ok_or(BAD)?;
    let mut group = ico.get(..6).ok_or(BAD)?.to_vec();
    let mut out = Vec::new();
    for index in 0..count {
        let at = 6 + 16 * usize::from(index);
        let length = u32_at(ico, at + 8).ok_or(BAD)? as usize;
        let offset = u32_at(ico, at + 12).ok_or(BAD)? as usize;
        let end = offset.checked_add(length).ok_or(BAD)?;
        // GRPICONDIRENTRY: the file entry with a resource id for the offset.
        group.extend(ico.get(at..at + 12).ok_or(BAD)?);
        group.extend((index + 1).to_le_bytes());
        out.push(Resource {
            kind: RT_ICON,
            id: u32::from(index) + 1,
            data: ico.get(offset..end).ok_or(BAD)?.to_vec(),
        });
    }
    out.push(Resource {
        kind: RT_GROUP_ICON,
        id: 1,
        data: group,
    });
    Ok(out)
}

fn utf16z(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain(Some(0))
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn pad4(out: &mut Vec<u8>) {
    out.resize(out.len().next_multiple_of(4), 0);
}

/// One node of the version tree: length, value length, type, key, value,
/// children; each part on a four-byte boundary.
fn node(key: &str, value: &[u8], value_units: usize, text: bool, children: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![0u8; 2];
    out.extend((value_units as u16).to_le_bytes());
    out.extend(u16::from(text).to_le_bytes());
    out.extend(utf16z(key));
    pad4(&mut out);
    out.extend(value);
    for child in children {
        pad4(&mut out);
        out.extend(child);
    }
    let length = out.len() as u16;
    out[..2].copy_from_slice(&length.to_le_bytes());
    out
}

fn version(about: &About<'_>) -> Result<Vec<u8>, &'static str> {
    let numbers: Vec<u16> = about
        .version
        .split('.')
        .map(str::parse)
        .collect::<Result<_, _>>()
        .map_err(|_| "bad version")?;
    let [major, minor, patch] = numbers[..] else {
        return Err("bad version");
    };
    let high = u32::from(major) << 16 | u32::from(minor);
    let low = u32::from(patch) << 16;
    // VS_FIXEDFILEINFO: signature, structure version, file and product
    // version, flag mask and flags, NT, application, no subtype, no date.
    let fixed: Vec<u8> = [
        0xfeef_04bd,
        0x0001_0000,
        high,
        low,
        high,
        low,
        0x3f,
        0,
        0x0004_0004,
        1,
        0,
        0,
        0,
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect();
    let strings: Vec<Vec<u8>> = [
        ("FileDescription", about.name),
        ("FileVersion", about.version),
        ("InternalName", about.file_name),
        ("OriginalFilename", about.file_name),
        ("ProductName", about.name),
        ("ProductVersion", about.version),
    ]
    .into_iter()
    .map(|(key, value)| {
        let units = value.encode_utf16().count() + 1;
        node(key, &utf16z(value), units, true, &[])
    })
    .collect();
    let table = node("040904b0", &[], 0, true, &strings);
    let translation = [LANG_EN_US as u16, CODE_PAGE_UNICODE]
        .map(u16::to_le_bytes)
        .concat();
    let children = [
        node("StringFileInfo", &[], 0, true, &[table]),
        node(
            "VarFileInfo",
            &[],
            0,
            true,
            &[node(
                "Translation",
                &translation,
                translation.len(),
                false,
                &[],
            )],
        ),
    ];
    Ok(node(
        "VS_VERSION_INFO",
        &fixed,
        fixed.len(),
        false,
        &children,
    ))
}

fn put32(out: &mut Vec<u8>, values: &[u32]) {
    out.extend(values.iter().flat_map(|value| value.to_le_bytes()));
}

/// IMAGE_RESOURCE_DIRECTORY with `count` numbered entries.
fn directory(out: &mut Vec<u8>, count: usize) {
    put32(out, &[0, 0, 0, (count as u32) << 16]);
}

/// `.rsrc$01`: the three-level tree (type, id, language) and the data
/// entries. Returns the bytes and where each data entry's address stands.
fn tree(resources: &[Resource], offsets: &[u32]) -> (Vec<u8>, Vec<u32>) {
    const SUBDIRECTORY: u32 = 0x8000_0000;
    let mut kinds: Vec<u32> = resources.iter().map(|resource| resource.kind).collect();
    kinds.dedup();
    let root = 16 + 8 * kinds.len();
    let by_kind = 16 * kinds.len() + 8 * resources.len();
    let languages = root + by_kind;
    let entries = languages + 24 * resources.len();
    let mut out = Vec::new();
    directory(&mut out, kinds.len());
    let mut at = root;
    for kind in &kinds {
        put32(&mut out, &[*kind, SUBDIRECTORY | at as u32]);
        at += 16 + 8 * resources.iter().filter(|r| r.kind == *kind).count();
    }
    let mut index = 0;
    for kind in &kinds {
        let members: Vec<_> = resources.iter().filter(|r| r.kind == *kind).collect();
        directory(&mut out, members.len());
        for member in members {
            let language = (languages + 24 * index) as u32;
            put32(&mut out, &[member.id, SUBDIRECTORY | language]);
            index += 1;
        }
    }
    for index in 0..resources.len() {
        directory(&mut out, 1);
        put32(&mut out, &[LANG_EN_US, (entries + 16 * index) as u32]);
    }
    let mut fixups = Vec::new();
    for (resource, offset) in resources.iter().zip(offsets) {
        fixups.push(out.len() as u32);
        put32(&mut out, &[*offset, resource.data.len() as u32, 0, 0]);
    }
    (out, fixups)
}

/// The object: `.rsrc$01` with the tree, `.rsrc$02` with the data and one
/// image-relative relocation per data entry. `resources` are in type order.
fn coff((machine, relocation): (u16, u16), resources: &[Resource]) -> Vec<u8> {
    const READ_DATA: u32 = 0x4000_0040;
    const ALIGN_4: u32 = 0x0030_0000;
    const ALIGN_8: u32 = 0x0040_0000;
    const HEADERS: usize = 20 + 2 * 40;
    let mut data = Vec::new();
    let mut offsets = Vec::new();
    for resource in resources {
        data.resize(data.len().next_multiple_of(8), 0);
        offsets.push(data.len() as u32);
        data.extend(&resource.data);
    }
    pad4(&mut data);
    let (tree, fixups) = tree(resources, &offsets);
    let relocations = HEADERS + tree.len();
    let data_at = relocations + 10 * fixups.len();
    let symbols = data_at + data.len();

    let mut out = Vec::with_capacity(symbols + 4 * 18 + 4);
    out.extend(machine.to_le_bytes());
    out.extend(2u16.to_le_bytes());
    put32(&mut out, &[0, symbols as u32, 4, 0]);
    let sections = [
        (
            b".rsrc$01",
            tree.len(),
            HEADERS,
            relocations,
            fixups.len(),
            ALIGN_4,
        ),
        (b".rsrc$02", data.len(), data_at, 0, 0, ALIGN_8),
    ];
    for (name, size, at, fixups_at, fixups, align) in sections {
        out.extend(name);
        put32(
            &mut out,
            &[0, 0, size as u32, at as u32, fixups_at as u32, 0],
        );
        put32(&mut out, &[fixups as u32, READ_DATA | align]);
    }
    out.extend(&tree);
    for at in &fixups {
        // Symbol 2 is `.rsrc$02`; the offset inside it stands in the field.
        put32(&mut out, &[*at, 2]);
        out.extend(relocation.to_le_bytes());
    }
    out.extend(&data);
    for (number, (name, size, _, _, fixups, _)) in (1u16..).zip(sections) {
        // A static section symbol and its auxiliary section record.
        out.extend(name);
        put32(&mut out, &[0, u32::from(number)]);
        out.extend([3, 1]);
        put32(&mut out, &[size as u32, fixups as u32, 0, 0]);
        out.extend([0, 0]);
    }
    // An empty string table: only its own size.
    put32(&mut out, &[4]);
    out
}
