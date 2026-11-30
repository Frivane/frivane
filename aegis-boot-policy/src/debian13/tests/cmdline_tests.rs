use super::*;
#[test]
fn local_grammar_accepts_only_closed_root_forms() {
    for root in [
        "/dev/vda1",
        "/dev/mapper/root",
        "UUID=0123abcd-4567",
        "PARTUUID=1234-abcd",
    ] {
        verify(format!("root={root} ro console=ttyS0,115200 rootfstype=ext4 quiet").as_bytes())
            .unwrap();
    }
    for value in [
        "",
        "root=/dev/vda1 root=/dev/vdb1",
        "root=/dev/",
        "root=/dev/nfs",
        "root=/dev/nbd0",
        "root=/dev/rbd0",
        "root=server:/path",
        "root=/dev/vda1 rootfstype=nfs",
        "root=/dev/vda1 rootflags=addr=server",
        "root=/dev/vda1 unknown=1",
        "root=/dev/vda1 console=$(true)",
        "root=/dev/vda1 consoleblank=x",
        "root=/dev/vda1 earlyprintk=efi,keep",
        "root=/dev/vda1 earlyprintk=ttyS0;sh",
    ] {
        assert!(verify(value.as_bytes()).is_err(), "{value}");
    }
    assert!(verify(&vec![b'a'; 8193]).is_err());
    assert!(verify(b"root=/dev/vda1\0").is_err());
}
#[test]
fn every_network_escape_and_loader_override_refuses() {
    for key in NETWORK
        .iter()
        .chain(ESCAPE)
        .chain(ENVIRONMENT)
        .copied()
        .chain(["LD_PRELOAD", "LD_AUDIT", "LD_ANYTHING", "BASH_FUNC_x%%"])
    {
        for suffix in ["", "=value"] {
            let line = format!("root=/dev/vda1 {key}{suffix}");
            assert!(verify(line.as_bytes()).is_err(), "{key}{suffix}");
        }
    }
}

/// Штатная строка облачного образа Debian 13 amd64.
#[test]
fn stock_cloud_image_command_line_is_local() {
    verify(
        b"BOOT_IMAGE=/boot/vmlinuz-6.12.117+deb13-cloud-amd64 root=PARTUUID=c22cbf12-3ed0-418c-bdd9-35c3c3173b96 ro console=tty0 console=ttyS0,115200 earlyprintk=ttyS0,115200 consoleblank=0\n",
    )
    .unwrap();
}
