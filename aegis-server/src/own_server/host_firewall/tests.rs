use super::*;

const SEQ: u32 = 7;

fn message(kind: u16, flags: u16, sequence: u32, body: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&((HEADER + body.len()) as u32).to_ne_bytes());
    bytes.extend_from_slice(&kind.to_ne_bytes());
    bytes.extend_from_slice(&flags.to_ne_bytes());
    bytes.extend_from_slice(&sequence.to_ne_bytes());
    bytes.extend_from_slice(&[0; 4]);
    bytes.extend_from_slice(body);
    while bytes.len() % 4 != 0 {
        bytes.push(0);
    }
    bytes
}

fn done() -> Vec<u8> {
    message(DONE, 2, SEQ, &0u32.to_ne_bytes())
}

#[test]
fn ownserver_host_firewall_counts_every_native_table_of_any_family() {
    assert_eq!(tables_in(&done(), SEQ).unwrap(), (0, true));
    let mut two = message(NEW_TABLE, 2, SEQ, b"\x01\0\0\0inet host_guard");
    two.extend(message(NEW_TABLE, 2, SEQ, b"\x0a\0\0\0"));
    assert_eq!(tables_in(&two, SEQ).unwrap(), (2, false));
    two.extend(done());
    assert_eq!(tables_in(&two, SEQ).unwrap(), (2, true));
}

#[test]
fn ownserver_host_firewall_refuses_every_unproven_answer() {
    let failed = message(DONE, 2, SEQ, &(-1i32).to_ne_bytes());
    let mut cut = message(NEW_TABLE, 2, SEQ, b"inet t");
    cut.truncate(cut.len() - 6);
    let mut long = done();
    long[0] = 200;
    let mut after_table = done();
    after_table.extend(message(NEW_TABLE, 2, SEQ, b"\x01\0\0\0"));
    let mut after_error = done();
    after_error.extend(message(ERROR, 0, SEQ, &(-1i32).to_ne_bytes()));
    let mut trailing = done();
    trailing.extend([0; 3]);
    for bytes in [
        Vec::new(),
        vec![0; 8],
        failed,
        cut,
        long,
        after_table,
        after_error,
        trailing,
        message(DONE, 2, SEQ, b""),
        message(DONE, 2, SEQ, b"\0"),
        message(DONE, 0, SEQ, &0u32.to_ne_bytes()),
        message(NEW_TABLE, 2, SEQ, b""),
        message(NEW_TABLE, 0, SEQ, b"\x01\0\0\0"),
        message(DONE, 2, SEQ + 1, &0u32.to_ne_bytes()),
        message(ERROR, 2, SEQ, &(-22i32).to_ne_bytes()),
        message(ERROR, 2, SEQ, &0u32.to_ne_bytes()),
        message(NEW_TABLE, 2 | INTERRUPTED, SEQ, b"\x01\0\0\0"),
        message(DONE, 2 | INTERRUPTED, SEQ, &0u32.to_ne_bytes()),
        message(NEW_TABLE + 3, 2, SEQ, b"\x01\0\0\0"),
    ] {
        assert!(tables_in(&bytes, SEQ).is_err(), "{bytes:?}");
    }
}

#[test]
fn ownserver_host_firewall_sees_legacy_modules_without_any_tool() {
    let dir = tempfile::tempdir().unwrap();
    let (proc, lib) = (dir.path().join("proc"), dir.path().join("modules"));
    let builtin = lib.join("6.12-cloud/modules.builtin");
    fs::create_dir_all(proc.join("net")).unwrap();
    fs::create_dir_all(proc.join("sys/kernel")).unwrap();
    fs::create_dir_all(lib.join("6.12-cloud")).unwrap();
    let count = || legacy_tables(&proc, &lib);
    assert!(count().is_err(), "nothing readable, no proof");
    fs::write(proc.join("sys/kernel/osrelease"), "6.12-cloud\n").unwrap();
    fs::write(
        proc.join("modules"),
        "nf_tables 372736 0 - Live 0x0\nebtables 1 0\n",
    )
    .unwrap();
    assert!(count().is_err(), "no built-in list, no proof");
    fs::write(&builtin, "\n").unwrap();
    assert!(count().is_err(), "an empty built-in list is no proof");
    fs::write(
        &builtin,
        "kernel/fs/ext4/ext4.ko\nkernel/net/bridge/br_netfilter.ko\n",
    )
    .unwrap();
    assert_eq!(count().unwrap(), 0);
    fs::write(proc.join("net/ip6_tables_names"), "filter\nnat\n").unwrap();
    assert_eq!(count().unwrap(), 2);
    fs::write(proc.join("modules"), "ebtable_filter 1 0\n").unwrap();
    assert_eq!(count().unwrap(), 3);
    fs::write(&builtin, "kernel/net/bridge/netfilter/ebtable_broute.ko\n").unwrap();
    assert_eq!(count().unwrap(), 4);
    fs::write(proc.join("sys/kernel/osrelease"), "../x\n").unwrap();
    assert!(count().is_err());
    fs::write(proc.join("sys/kernel/osrelease"), "6.12-cloud\n").unwrap();
    fs::create_dir(proc.join("net/arp_tables_names")).unwrap();
    assert!(count().is_err());
}
