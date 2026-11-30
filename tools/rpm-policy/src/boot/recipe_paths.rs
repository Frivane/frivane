//! Fixed dracut-057 relocations and activation names for the first local-root profile.
pub(crate) const MODULES:&str="bash\nsystemd\nsystemd-initrd\nkernel-modules\nqemu\nrootfs-block\nudev-rules\ndracut-systemd\nbase\nfs-lib\nshutdown\n";

pub(crate) fn source(path: &str) -> Option<String> {
    let relative = match path {
        "/shutdown" => "99shutdown/shutdown.sh",
        "/usr/lib/dracut-lib.sh" => "99base/dracut-lib.sh",
        "/usr/lib/dracut-dev-lib.sh" => "99base/dracut-dev-lib.sh",
        "/usr/lib/fs-lib.sh" => "99fs-lib/fs-lib.sh",
        "/usr/lib/dracut/hooks/initqueue/timeout/99-rootfallback.sh" => {
            "95rootfs-block/rootfallback.sh"
        }
        "/usr/lib/systemd/system-generators/dracut-rootfs-generator" => {
            "98dracut-systemd/rootfs-generator.sh"
        }
        "/usr/lib/tmpfiles.d/dracut-tmpfiles.conf" => "98dracut-systemd/dracut-tmpfiles.conf",
        "/usr/sbin/initqueue" => "99base/initqueue.sh",
        "/usr/sbin/insmodpost.sh" => "90kernel-modules/insmodpost.sh",
        "/usr/sbin/loginit" => "99base/loginit.sh",
        "/usr/sbin/rdsosreport" => "99base/rdsosreport.sh",
        "/etc/udev/rules.d/59-persistent-storage.rules" => {
            "95udev-rules/59-persistent-storage.rules"
        }
        "/etc/udev/rules.d/61-persistent-storage.rules" => {
            "95udev-rules/61-persistent-storage.rules"
        }
        "/usr/lib/systemd/system/emergency.service" | "/usr/lib/systemd/system/rescue.service" => {
            "98dracut-systemd/emergency.service"
        }
        "/usr/lib/initrd-release" => return Some("/usr/lib/os-release".into()),
        "/usr/bin/dracut-util" => return Some("/usr/lib/dracut/dracut-util".into()),
        _ => return dynamic_source(path),
    };
    Some(format!("/usr/lib/dracut/modules.d/{relative}"))
}

fn dynamic_source(path: &str) -> Option<String> {
    let scripts = [
        "cmdline",
        "cmdline-ask",
        "emergency",
        "initqueue",
        "mount",
        "pre-mount",
        "pre-pivot",
        "pre-trigger",
        "pre-udev",
    ];
    if let Some(n) = path.strip_prefix("/usr/bin/dracut-") {
        if scripts.contains(&n) {
            return Some(format!(
                "/usr/lib/dracut/modules.d/98dracut-systemd/dracut-{n}.sh"
            ));
        }
    }
    if let Some(n) = path
        .strip_prefix("/usr/lib/systemd/system/dracut-")
        .and_then(|s| s.strip_suffix(".service"))
    {
        if scripts.contains(&n) {
            return Some(format!(
                "/usr/lib/dracut/modules.d/98dracut-systemd/dracut-{n}.service"
            ));
        }
    }
    None
}

pub(crate) fn drop_path(path: &str) -> bool {
    matches!(
        path,
        "/etc/hostname"
            | "/etc/hosts"
            | "/etc/locale.conf"
            | "/etc/vconsole.conf"
            | "/etc/ld.so.cache"
            | "/etc/systemd/system.conf"
            | "/etc/sysctl.conf"
            | "/etc/sysctl.d/99-sysctl.conf"
            | "/etc/udev/rules.d/70-persistent-net.rules"
            | "/usr/lib/dracut/build-parameter.txt"
            | "/usr/lib/dracut/hostonly-files"
            | "/usr/lib/systemd/system-generators/systemd-debug-generator"
            | "/usr/lib/systemd/system/debug-shell.service"
    ) || path.starts_with("/etc/modprobe.d/")
        || path.starts_with("/usr/lib/modprobe.d/")
        || path.starts_with("/etc/depmod.d/")
        || path.starts_with("/usr/lib/depmod.d/")
        || path.starts_with("/usr/lib/dracut/dracut-057-")
        || path
            .strip_prefix("/usr/lib/systemd/system/")
            .is_some_and(|n| {
                n.starts_with("network") || n.starts_with("remote-") || n == "rpcbind.target"
            })
}

pub(crate) fn unit(name: &str) -> bool {
    matches!(
        name,
        "basic.target"
            | "cryptsetup-pre.target"
            | "cryptsetup.target"
            | "ctrl-alt-del.target"
            | "default.target"
            | "dracut-cmdline-ask.service"
            | "dracut-cmdline.service"
            | "dracut-emergency.service"
            | "dracut-initqueue.service"
            | "dracut-mount.service"
            | "dracut-pre-mount.service"
            | "dracut-pre-pivot.service"
            | "dracut-pre-trigger.service"
            | "dracut-pre-udev.service"
            | "emergency.service"
            | "emergency.target"
            | "final.target"
            | "halt.target"
            | "initrd-cleanup.service"
            | "initrd-fs.target"
            | "initrd-parse-etc.service"
            | "initrd-root-device.target"
            | "initrd-root-fs.target"
            | "initrd-switch-root.service"
            | "initrd-switch-root.target"
            | "initrd-udevadm-cleanup-db.service"
            | "initrd-usr-fs.target"
            | "initrd.target"
            | "kexec.target"
            | "kmod-static-nodes.service"
            | "local-fs-pre.target"
            | "local-fs.target"
            | "modprobe@.service"
            | "multi-user.target"
            | "nss-lookup.target"
            | "nss-user-lookup.target"
            | "paths.target"
            | "poweroff.target"
            | "reboot.target"
            | "rescue.service"
            | "rescue.target"
            | "shutdown.target"
            | "sigpwr.target"
            | "slices.target"
            | "sockets.target"
            | "swap.target"
            | "sys-kernel-config.mount"
            | "sysinit.target"
            | "syslog.socket"
            | "systemd-ask-password-console.path"
            | "systemd-ask-password-console.service"
            | "systemd-fsck@.service"
            | "systemd-halt.service"
            | "systemd-journald-audit.socket"
            | "systemd-journald-dev-log.socket"
            | "systemd-journald.service"
            | "systemd-journald.socket"
            | "systemd-kexec.service"
            | "systemd-modules-load.service"
            | "systemd-poweroff.service"
            | "systemd-random-seed.service"
            | "systemd-reboot.service"
            | "systemd-sysctl.service"
            | "systemd-tmpfiles-setup-dev.service"
            | "systemd-tmpfiles-setup.service"
            | "systemd-udev-settle.service"
            | "systemd-udev-trigger.service"
            | "systemd-udevd-control.socket"
            | "systemd-udevd-kernel.socket"
            | "systemd-udevd.service"
            | "systemd-vconsole-setup.service"
            | "systemd-volatile-root.service"
            | "timers.target"
            | "umount.target"
    )
}

pub(crate) fn activation_path(path: &str) -> bool {
    if let Some(s) = path.strip_prefix("/usr/lib/systemd/system/") {
        if !s.contains('/') {
            return unit(s) || s.ends_with(".wants") && unit(s.trim_end_matches(".wants"));
        }
        if let Some((target, leaf)) = s.split_once('/') {
            return target.strip_suffix(".wants").is_some_and(unit) && unit(leaf);
        }
        return false;
    }
    if let Some(s) = path.strip_prefix("/etc/systemd/system/") {
        if s == "default.target" {
            return true;
        }
        if s.ends_with(".wants") {
            return matches!(
                s,
                "initrd.target.wants"
                    | "emergency.target.wants"
                    | "rescue.target.wants"
                    | "systemd-ask-password-console.service.wants"
            );
        }
        if let Some((target, leaf)) = s.split_once('/') {
            return match target {
                "initrd.target.wants" => matches!(
                    leaf,
                    "dracut-cmdline-ask.service"
                        | "dracut-cmdline.service"
                        | "dracut-initqueue.service"
                        | "dracut-mount.service"
                        | "dracut-pre-mount.service"
                        | "dracut-pre-pivot.service"
                        | "dracut-pre-trigger.service"
                        | "dracut-pre-udev.service"
                ),
                "emergency.target.wants"
                | "rescue.target.wants"
                | "systemd-ask-password-console.service.wants" => {
                    leaf == "systemd-vconsole-setup.service"
                }
                _ => false,
            };
        }
        return false;
    }
    true
}
