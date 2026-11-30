//! Units owned only by the barrier.

pub(crate) const BARRIER: &str = "aegis-removal-barrier.service";
pub(crate) const WATCH: &str = "aegis-removal-barrier-watch.service";
pub(crate) const BARRIER_PATH: &str = "/etc/systemd/system/aegis-removal-barrier.service";
pub(crate) const WATCH_PATH: &str = "/etc/systemd/system/aegis-removal-barrier-watch.service";
pub(crate) const BARRIER_LINK: &str =
    "/etc/systemd/system/sysinit.target.wants/aegis-removal-barrier.service";
pub(crate) const WATCH_LINK: &str =
    "/etc/systemd/system/multi-user.target.wants/aegis-removal-barrier-watch.service";
const DROPIN: &str = "30-aegis-removal-barrier.conf";

pub(crate) struct UnitFile {
    pub(crate) directory: &'static str,
    pub(crate) name: &'static str,
    pub(crate) text: String,
}

impl UnitFile {
    pub(crate) fn path(&self) -> String {
        format!("{}/{}", self.directory, self.name)
    }
}

/// A generic dracut image leaves this DHCP default in /run. The manager of the
/// real root applies it to any link that its own files do not name yet, and its
/// DHCP client sends through a packet socket that no inet hook sees.
pub(crate) const EARLY: &str = "/run/systemd/network/zzzz-dracut-default.network";
pub(crate) const EARLY_HELD: &str =
    "/run/systemd/network/zzzz-dracut-default.network.aegis-removal-barrier";

/// The network manager waits for the whole unit, so it never reads the default.
fn hold_early() -> String {
    format!("ExecStartPost=-/usr/bin/mv -f -- {EARLY} {EARLY_HELD}\n")
}

const BARRIER_TEXT: &str = "[Unit]
Description=AEGIS removal barrier: network closed until the removal is finished
DefaultDependencies=no
RequiresMountsFor=/var/lib/aegis-removal-barrier
After=local-fs.target systemd-modules-load.service ufw.service nftables.service
Before=network-pre.target
Wants=network-pre.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /var/lib/aegis-removal-barrier/barrier.nft
TimeoutStartSec=60
";

const BARRIER_INSTALL: &str = "[Install]
WantedBy=sysinit.target
";

const WATCH_TEXT: &str = "[Unit]
Description=AEGIS removal barrier supervision
After=local-fs.target
StartLimitIntervalSec=60
StartLimitBurst=30
[Service]
Type=exec
ExecStart=/usr/local/sbin/aegis-removal-barrier profile removal-barrier watch
Restart=on-failure
RestartSec=1
UMask=0077
[Install]
WantedBy=multi-user.target
";

const DROPIN_TEXT: &str = "[Unit]
Requires=aegis-removal-barrier.service
After=aegis-removal-barrier.service
";

pub(crate) const MANAGERS: [&str; 3] = [
    "NetworkManager.service",
    "systemd-networkd.service",
    "networking.service",
];

pub(crate) fn dropins() -> [UnitFile; 3] {
    [
        "/etc/systemd/system/NetworkManager.service.d",
        "/etc/systemd/system/systemd-networkd.service.d",
        "/etc/systemd/system/networking.service.d",
    ]
    .map(|directory| UnitFile {
        directory,
        name: DROPIN,
        text: DROPIN_TEXT.to_owned(),
    })
}

/// The requirement follows the required unit, so a reload never sees it alone.
pub(crate) fn files(hold: bool) -> Vec<UnitFile> {
    let directory = "/etc/systemd/system";
    let early = if hold { hold_early() } else { String::new() };
    let mut files = vec![
        UnitFile {
            directory,
            name: BARRIER,
            text: format!("{BARRIER_TEXT}{early}{BARRIER_INSTALL}"),
        },
        UnitFile {
            directory,
            name: WATCH,
            text: WATCH_TEXT.to_owned(),
        },
    ];
    files.extend(dropins());
    files
}
