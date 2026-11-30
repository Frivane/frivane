use super::pack::Node;
use crate::{Error, Result};

pub(crate) fn generated(path: &str) -> bool {
    matches!(
        path,
        "/etc/conf.d/systemd.conf"
            | "/etc/fstab.empty"
            | "/etc/group"
            | "/etc/passwd"
            | "/etc/nsswitch.conf"
            | "/etc/machine-id"
            | "/etc/systemd/journald.conf"
            | "/etc/udev/udev.conf"
            | "/etc/cmdline.d/95root-dev.conf"
            | "/usr/lib/dracut/modules.txt"
    )
}

pub(crate) fn nodes(cmdline: &str) -> Result<Vec<Node>> {
    let root = cmdline
        .split_whitespace()
        .find(|s| s.starts_with("root="))
        .ok_or(Error::Boot)?;
    super::local_cmdline(root)?;
    let values=[
        ("/etc/conf.d/systemd.conf","systemdutildir=\"/usr/lib/systemd\"\nsystemdsystemunitdir=\"/usr/lib/systemd/system\"\nsystemdsystemconfdir=\"/etc/systemd/system\"\n".into()),
        ("/etc/fstab.empty",String::new()),
        ("/etc/group","root:x:0:\nnobody:x:65534:\nsystemd-journal:x:190:\n".into()),
        ("/etc/passwd","root:x:0:0:root:/root:/usr/sbin/nologin\nnobody:x:65534:65534:Nobody:/:/usr/sbin/nologin\n".into()),
        ("/etc/nsswitch.conf","passwd: files\ngroup: files\nshadow: files\nhosts: files\n".into()),
        ("/etc/machine-id",String::new()),
        ("/etc/systemd/journald.conf","[Journal]\nStorage=volatile\nForwardToWall=no\n".into()),
        ("/etc/udev/udev.conf",String::new()),
        ("/etc/cmdline.d/95root-dev.conf",format!("{root}\n")),
        ("/usr/lib/dracut/modules.txt",super::recipe_paths::MODULES.into()),
    ];
    Ok(values
        .into_iter()
        .map(|(path, data): (&str, String)| Node {
            path: path.into(),
            mode: 0o100644,
            data: data.into_bytes(),
        })
        .collect())
}
