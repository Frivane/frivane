use super::*;
#[test]
fn root_mount_must_be_unique_and_local() {
    let local = b"20 1 8:1 / /root ro - ext4 /dev/vda1 ro\n";
    mounted_root(local).unwrap();
    for raw in [
        b"20 1 0:1 / /root ro - nfs source ro\n".as_slice(),
        b"20 1 8:1 / /other ro - ext4 /dev/vda1 ro\n",
        b"20 1 0:1 / /root ro - ext4 /dev/vda1 ro\n",
        b"malformed\n",
    ] {
        assert!(mounted_root(raw).is_err());
    }
    assert!(mounted_root(&[local.as_slice(), local.as_slice()].concat()).is_err());
}
