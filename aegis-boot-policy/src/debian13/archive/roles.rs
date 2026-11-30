//! Конечные роли локального образа. Издательский хеш не разрешает лишнюю роль.
use super::super::publisher;

pub(crate) const APPLETS: &str = "[ [[ acpid arch ascii ash awk base32 basename blkid blockdev busybox cat chmod chroot chvt clear cmp cp cpio crc32 cut date dd deallocvt deluser devmem df dirname dmesg du dumpkmap echo egrep env expr false fbset fgrep find fold fstrim fstype grep gunzip gzip halt hostname hwclock i2ctransfer insmod kill ln loadfont loadkmap losetup ls lzop minips mkdir mkfifo mknod mkswap mktemp modinfo more mount mv nuke openvt pidof pivot_root poweroff printf ps pwd readlink reboot reset resume rm rmdir run-init sed seq setkeycodes sh sleep sort stat static-sh stty switch_root sync tail tee test touch tr true ts tty umount uname uniq wc which yes";
const EXECUTABLES: &str = "bash dash kmod udevadm blkid dumpe2fs e2fsck fsck fsck.ext2 fsck.ext3 fsck.ext4 find cpio sha256sum sha512sum head stat readlink sleep busybox logsave dmsetup growpart sfdisk mawk flock grep sed";
const LIBRARIES: &str = "libacl libattr libaudit libblkid libc libcap libcap-ng libcom_err libcrypto libcrypt libcryptsetup libdevmapper libdl libe2p libext2fs libfdisk libreadline libgcc_s libgcrypt libgpg-error libip4tc libkmod liblz4 liblzma libm libmount libnss_dns libnss_files libpam libpcre2-8 libpthread libresolv librt libseccomp libselinux libsmartcols libtinfo libudev libuuid libxxhash libz libzstd";
const UDEV: &str = "50-firmware.rules 50-udev-default.rules 60-block.rules 55-dm.rules 60-persistent-storage.rules 60-persistent-storage-dm.rules 61-persistent-storage-android.rules 71-seat.rules 80-drivers.rules 95-dm-notify.rules";

fn member(set: &str, name: &str) -> bool {
    set.split_ascii_whitespace().any(|item| item == name)
}

pub(crate) fn network(name: &str) -> bool {
    name == "scripts/nfs"
        || name.starts_with("scripts/nfs-")
        || name.starts_with("etc/network/")
        || name.starts_with("etc/NetworkManager/")
        || name.starts_with("usr/lib/NetworkManager/")
        || name.starts_with("usr/lib/systemd/network/")
        || matches!(
            name,
            "usr/lib/udev/rules.d/73-special-net-names.rules"
                | "usr/lib/udev/rules.d/75-net-description.rules"
                | "usr/lib/udev/rules.d/80-net-setup-link.rules"
        )
        || name.contains("cloud-init")
        || name.contains("dropbear")
        || matches!(
            name.rsplit('/').next().unwrap_or(""),
            "ip" | "ipconfig"
                | "nfsmount"
                | "dhclient"
                | "dhcpcd"
                | "udhcpc"
                | "networkctl"
                | "systemd-networkd"
                | "wget"
                | "curl"
                | "ssh"
        )
}

pub(crate) fn script(name: &str) -> bool {
    matches!(
        name,
        "scripts/functions"
            | "scripts/local"
            | "scripts/init-top/all_generic_ide"
            | "scripts/init-top/blacklist"
            | "scripts/init-top/udev"
            | "scripts/init-top/keymap"
            | "scripts/local-bottom/growroot"
            | "scripts/init-bottom/udev"
            | "scripts/local-premount/resume"
            | "scripts/local-premount/fixrtc"
    )
}

pub(crate) fn regular(name: &str) -> bool {
    let base = name.rsplit('/').next().unwrap_or("");
    if name.starts_with("usr/bin/") && !name[8..].contains('/') {
        return member(APPLETS, base)
            || member(EXECUTABLES, base)
            || matches!(base, "gnustat" | "gnureadlink" | "gnusha256sum");
    }
    if matches!(
        name,
        "usr/lib/udev/ata_id"
            | "usr/lib/udev/scsi_id"
            | "usr/lib/systemd/systemd-udevd"
            | "usr/sbin/wait-for-root"
            | "usr/lib/initramfs-tools/bin/gcc_s1-stub"
            | "usr/sbin/modprobe"
            | "usr/sbin/rmmod"
    ) {
        return true;
    }
    if name.starts_with("usr/sbin/") && !name[9..].contains('/') {
        return member(EXECUTABLES, base);
    }
    if name.starts_with("usr/lib/x86_64-linux-gnu/")
        || name.starts_with("usr/lib64/")
        || name.starts_with("usr/lib/klibc-")
    {
        return member(LIBRARIES, base.split(".so").next().unwrap_or(""))
            || base == "ld-linux-x86-64.so.2"
            || base.starts_with("libsystemd-shared-") && base.ends_with(".so")
            || name.starts_with("usr/lib/klibc-") && base.ends_with(".so");
    }
    if name.starts_with("usr/lib/udev/rules.d/") {
        return member(UDEV, base);
    }
    if name.starts_with("usr/lib/modprobe.d/") || name.starts_with("etc/modprobe.d/") {
        return matches!(
            base,
            "aliases.conf"
                | "fbdev-blacklist.conf"
                | "systemd.conf"
                | "blacklist.conf"
                | "blacklist-ath_pci.conf"
                | "blacklist-firewire.conf"
                | "blacklist-framebuffer.conf"
                | "blacklist-rare-network.conf"
                | "disable-algif_aead.conf"
        );
    }
    matches!(
        name,
        "etc/udev/udev.conf"
            | "etc/ld.so.conf"
            | "etc/ld.so.conf.d/libc.conf"
            | "etc/ld.so.conf.d/x86_64-linux-gnu.conf"
    )
}

pub(crate) fn candidates(name: &str) -> Vec<String> {
    let mut paths = vec![format!("/{name}")];
    if script(name) {
        paths.insert(0, format!("/usr/share/initramfs-tools/{name}"));
    }
    if name == "usr/bin/awk" {
        paths.push("/usr/bin/mawk".into());
    }
    if name == "usr/sbin/growpart" {
        paths.push("/usr/bin/growpart".into());
    }
    if name == "usr/sbin/udevadm" {
        paths.push("/usr/bin/udevadm".into());
    }
    if name == "usr/sbin/wait-for-root" {
        paths.push("/usr/lib/initramfs-tools/bin/wait-for-root".into());
    }
    let base = name.rsplit('/').next().unwrap_or("");
    if name.starts_with("usr/bin/") && member(APPLETS, base) {
        paths.extend([
            "/usr/bin/busybox".into(),
            "/usr/lib/initramfs-tools/bin/busybox".into(),
            format!("/usr/lib/klibc/bin/{base}"),
        ]);
        if matches!(base, "sh" | "ash" | "static-sh") {
            paths.push("/usr/bin/dash".into());
        }
    }
    for (alias, source) in [
        ("gnustat", "stat"),
        ("gnureadlink", "readlink"),
        ("gnusha256sum", "sha256sum"),
    ] {
        if base == alias {
            paths.push(format!("/usr/bin/{source}"));
        }
    }
    paths
}

pub(crate) fn generated_link(name: &str, target: &str) -> bool {
    let roots = [
        ("bin", "usr/bin"),
        ("sbin", "usr/sbin"),
        ("lib", "usr/lib"),
        ("lib64", "usr/lib64"),
        ("etc/mtab", "/proc/mounts"),
    ];
    if roots.contains(&(name, target)) {
        return true;
    }
    let Ok(resolved) = publisher::link_target(&format!("/{name}"), target) else {
        return false;
    };
    if name == "usr/bin/awk" && resolved == "/usr/bin/mawk" {
        return true;
    }
    if name.starts_with("usr/bin/") && member(APPLETS, &name[8..]) {
        return resolved == "/usr/bin/busybox"
            || name == "usr/bin/sh" && resolved == "/usr/bin/dash";
    }
    if matches!(name, "usr/sbin/modprobe" | "usr/sbin/rmmod") {
        return resolved == "/usr/bin/kmod";
    }
    name == "usr/lib/systemd/systemd-udevd" && resolved == "/usr/bin/udevadm"
}
