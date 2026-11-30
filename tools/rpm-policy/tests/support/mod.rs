use aegis_rpm_policy::boot::HostFacts;
pub fn archive(files: &[(&str, &[u8], u32)]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for (index, (name, data, mode)) in files
        .iter()
        .copied()
        .chain(std::iter::once(("TRAILER!!!", &[][..], 0o100644)))
        .enumerate()
    {
        let fields = [
            index as u32 + 1,
            mode,
            0,
            0,
            1,
            0,
            data.len() as u32,
            0,
            0,
            0,
            0,
            name.len() as u32 + 1,
            0,
        ];
        bytes.extend_from_slice(b"070701");
        for n in fields {
            bytes.extend_from_slice(format!("{n:08x}").as_bytes());
        }
        bytes.extend_from_slice(name.as_bytes());
        bytes.push(0);
        while bytes.len() % 4 != 0 {
            bytes.push(0);
        }
        bytes.extend_from_slice(data);
        while bytes.len() % 4 != 0 {
            bytes.push(0);
        }
    }
    bytes
}

pub fn host() -> HostFacts {
    HostFacts {
        os_id: "almalinux".into(),
        version_id: "9.8".into(),
        arch: "x86_64".into(),
        kernel: "5.14.0-fixture.el9.x86_64".into(),
        cmdline: "root=UUID=11111111-2222-3333-4444-555555555555 ro".into(),
        root_fstype: "xfs".into(),
        root_source: "/dev/mapper/almalinux-root".into(),
        cloud_indicators: vec![],
        active_cloud_units: vec![],
        boot_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".into(),
    }
}
