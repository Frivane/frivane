use serde::{Deserialize, Serialize};

use crate::error::{ErrorCode, ProvisionError};
use crate::os_support::supported_os;
use crate::profile::Carriers;
use crate::text::Lang;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthKind {
    Password,
    Key,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SudoMode {
    Root,
    Passwordless,
    NeedsPassword,
    No,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExistingKind {
    Own {
        #[serde(default)]
        binary_sha256: String,
        #[serde(default)]
        profile_sha256: String,
        #[serde(default)]
        product_mode: String,
        /// The installed profile offers enrolled QUIC. A server installed
        /// before QUIC, or by an older installer, does not say: TCP only.
        #[serde(default)]
        quic: bool,
        /// The installed profile carries the macOS packet section. A server
        /// installed before it, or by an older installer, does not say.
        #[serde(default)]
        macos_packet: bool,
        /// The installed relay port, which is also its QUIC UDP port. An
        /// older installer does not say.
        #[serde(default)]
        relay_port: Option<u16>,
    },
    Partial,
    Foreign {
        #[serde(default)]
        units: Vec<String>,
    },
    /// The SSH user could not look inside the state directory (an install
    /// from before it became 0751). Only the facts rerun under sudo decide.
    NeedsPrivilegedProbe,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Facts {
    pub arch: String,
    pub existing: Option<ExistingKind>,
    pub free_bytes: u64,
    pub iptables: bool,
    pub listening_tcp: Vec<u16>,
    /// Every local UDP port any socket holds (an older installer does not
    /// report it).
    #[serde(default)]
    pub listening_udp: Vec<u16>,
    pub nft: bool,
    pub openssl: bool,
    pub os_id: String,
    pub os_version: String,
    pub python3: bool,
    pub sudo: SudoMode,
    /// A journal from a run that did not finish. An update must roll it
    /// back before writing, or the next `arm` would replay its steps.
    #[serde(default)]
    pub open_journal: bool,
    pub systemd: bool,
    pub uid: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExistingIntent {
    Ask,
    Update,
    Reuse,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Choice {
    Update,
    Reuse,
    Cancel,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Plan {
    Install,
    Update,
    Reuse,
    RollbackThenInstall,
}

#[derive(Clone, Copy, Debug)]
pub struct Want {
    pub arch: &'static str,
    pub relay_port: u16,
    pub enroll_port: u16,
    pub auth: AuthKind,
    pub has_password: bool,
    pub required_free: u64,
    pub lang: Lang,
}

pub fn required_free(package_len: u64) -> u64 {
    const GIB: u64 = 1024 * 1024 * 1024;
    package_len
        .saturating_mul(3)
        .saturating_add(256 * 1024 * 1024)
        .max(GIB)
}

pub fn admit(
    facts: &Facts,
    want: Want,
    intent: ExistingIntent,
    mut choose: impl FnMut(&ExistingKind) -> Choice,
) -> Result<Plan, ProvisionError> {
    let lang = want.lang;
    if !supported_os(&facts.os_id, &facts.os_version) {
        return Err(ProvisionError::new(
            ErrorCode::OsUnsupported,
            format!("{} {}", facts.os_id, facts.os_version),
            lang,
        ));
    }
    if facts.arch != want.arch || !matches!(facts.arch.as_str(), "x86_64" | "aarch64") {
        return Err(ProvisionError::new(
            ErrorCode::ArchUnsupported,
            facts.arch.clone(),
            lang,
        ));
    }
    if !facts.systemd {
        return Err(ProvisionError::new(ErrorCode::SystemdRequired, "", lang));
    }
    if !facts.openssl || !facts.python3 {
        return Err(ProvisionError::new(ErrorCode::ToolMissing, "openssl", lang));
    }
    // Debian genericcloud may ship no firewall tools. That gap is not
    // a refusal: after this read-only check the installer asks the VPS's own
    // apt for nftables. An apt failure is packages_unavailable, before the
    // server binary is uploaded. nft is required for the UID egress backstop
    // even when another ingress firewall is already installed.
    if facts.free_bytes < want.required_free {
        return Err(ProvisionError::new(
            ErrorCode::DiskFull,
            facts.free_bytes.to_string(),
            lang,
        ));
    }
    // An existing own-server already holds its ports. A partial install is
    // rolled back before the second admission, which is where a stranger
    // still occupying the port is refused.
    if facts.existing.is_none() {
        for port in [want.relay_port, want.enroll_port] {
            if facts.listening_tcp.contains(&port) {
                return Err(ProvisionError::new(
                    ErrorCode::PortBusy,
                    port.to_string(),
                    lang,
                ));
            }
        }
    }
    match facts.sudo {
        SudoMode::Root | SudoMode::Passwordless => {}
        SudoMode::NeedsPassword if want.has_password => {}
        SudoMode::NeedsPassword => {
            return Err(ProvisionError::new(
                ErrorCode::SudoPasswordRequired,
                "",
                lang,
            ));
        }
        SudoMode::No => return Err(ProvisionError::new(ErrorCode::SudoRequired, "", lang)),
    }
    let _ = want.auth;
    match &facts.existing {
        None => Ok(Plan::Install),
        Some(ExistingKind::Partial) => Ok(Plan::RollbackThenInstall),
        Some(ExistingKind::Foreign { units }) => Err(ProvisionError::new(
            ErrorCode::UnmanagedInstall,
            units.join(","),
            lang,
        )),
        // `drive` reruns the facts under sudo first; planning on this would
        // install over a server nobody looked at.
        Some(ExistingKind::NeedsPrivilegedProbe) => Err(ProvisionError::new(
            ErrorCode::RemoteFailed,
            "privileged facts",
            lang,
        )),
        Some(existing @ ExistingKind::Own { .. }) => match intent {
            ExistingIntent::Update => Ok(Plan::Update),
            ExistingIntent::Reuse => Ok(Plan::Reuse),
            ExistingIntent::Ask => match choose(existing) {
                Choice::Update => Ok(Plan::Update),
                Choice::Reuse => Ok(Plan::Reuse),
                Choice::Cancel => Err(ProvisionError::new(ErrorCode::ExistingCancelled, "", lang)),
            },
        },
    }
}

/// Enrolled QUIC needs the relay port on UDP for the relay. A socket that
/// already holds it (another QUIC or HTTP/3 server) would leave the new
/// relay serving TCP only until that socket goes away; say so before
/// anything is written, and name the way out: a TCP-only server. The relay of
/// an own server that already offers QUIC holds its own relay port itself,
/// but only that port: an update that moves the relay to another port must
/// find the new UDP port free like a new install.
pub fn require_quic_port_free(
    facts: &Facts,
    relay_port: u16,
    carriers: Carriers,
    lang: Lang,
) -> Result<(), ProvisionError> {
    let held_by_own_relay = matches!(
        facts.existing,
        Some(ExistingKind::Own { quic: true, relay_port: Some(own), .. }) if own == relay_port
    );
    if carriers == Carriers::Quic && !held_by_own_relay && facts.listening_udp.contains(&relay_port)
    {
        return Err(ProvisionError::new(
            ErrorCode::UdpPortBusy,
            relay_port.to_string(),
            lang,
        ));
    }
    Ok(())
}

#[cfg(test)]
#[path = "preflight_os_tests.rs"]
mod os_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn facts() -> Facts {
        Facts {
            arch: "x86_64".into(),
            existing: None,
            free_bytes: 4 * 1024 * 1024 * 1024,
            iptables: false,
            listening_tcp: vec![22],
            listening_udp: vec![53, 68],
            nft: true,
            openssl: true,
            os_id: "ubuntu".into(),
            os_version: "24.04".into(),
            python3: true,
            open_journal: false,
            sudo: SudoMode::Root,
            systemd: true,
            uid: 0,
        }
    }

    fn want() -> Want {
        Want {
            arch: "x86_64",
            relay_port: 443,
            enroll_port: 9445,
            auth: AuthKind::Password,
            has_password: true,
            required_free: required_free(1024),
            lang: Lang::En,
        }
    }

    #[test]
    fn accepts_ubuntu_and_debian_and_refuses_the_rest() {
        let mut sample = facts();
        assert_eq!(
            admit(&sample, want(), ExistingIntent::Ask, |_| Choice::Cancel).unwrap(),
            Plan::Install
        );
        sample.os_version = "22.04".into();
        assert!(admit(&sample, want(), ExistingIntent::Ask, |_| Choice::Cancel).is_ok());
        sample.os_id = "debian".into();
        sample.os_version = "12".into();
        assert!(admit(&sample, want(), ExistingIntent::Ask, |_| Choice::Cancel).is_ok());
        for (id, version) in [("fedora", "40"), ("ubuntu", "20.04"), ("linuxmint", "22")] {
            sample.os_id = id.into();
            sample.os_version = version.into();
            let error =
                admit(&sample, want(), ExistingIntent::Ask, |_| Choice::Cancel).unwrap_err();
            assert_eq!(error.code, ErrorCode::OsUnsupported);
        }
    }

    #[test]
    fn missing_firewall_is_admitted_so_apt_can_install_it() {
        let mut sample = facts();
        sample.nft = false;
        sample.iptables = false;
        sample.os_id = "debian".into();
        sample.os_version = "12".into();
        assert_eq!(
            admit(&sample, want(), ExistingIntent::Ask, |_| Choice::Cancel).unwrap(),
            Plan::Install
        );
        sample.openssl = false;
        assert_eq!(
            admit(&sample, want(), ExistingIntent::Ask, |_| Choice::Cancel)
                .unwrap_err()
                .code,
            ErrorCode::ToolMissing
        );
    }

    #[test]
    fn refusals_keep_their_codes() {
        let mut sample = facts();
        sample.systemd = false;
        assert_eq!(
            admit(&sample, want(), ExistingIntent::Ask, |_| Choice::Cancel)
                .unwrap_err()
                .code,
            ErrorCode::SystemdRequired
        );
        sample = facts();
        sample.listening_tcp = vec![22, 443];
        assert_eq!(
            admit(&sample, want(), ExistingIntent::Ask, |_| Choice::Cancel)
                .unwrap_err()
                .code,
            ErrorCode::PortBusy
        );
        sample = facts();
        sample.free_bytes = 10;
        assert_eq!(
            admit(&sample, want(), ExistingIntent::Ask, |_| Choice::Cancel)
                .unwrap_err()
                .code,
            ErrorCode::DiskFull
        );
        sample = facts();
        sample.sudo = SudoMode::No;
        assert_eq!(
            admit(&sample, want(), ExistingIntent::Ask, |_| Choice::Cancel)
                .unwrap_err()
                .code,
            ErrorCode::SudoRequired
        );
        sample.sudo = SudoMode::NeedsPassword;
        let mut key = want();
        key.auth = AuthKind::Key;
        key.has_password = false;
        assert_eq!(
            admit(&sample, key, ExistingIntent::Ask, |_| Choice::Cancel)
                .unwrap_err()
                .code,
            ErrorCode::SudoPasswordRequired
        );
        sample.arch = "i686".into();
        sample.sudo = SudoMode::Root;
        assert_eq!(
            admit(&sample, want(), ExistingIntent::Ask, |_| Choice::Cancel)
                .unwrap_err()
                .code,
            ErrorCode::ArchUnsupported
        );
    }

    #[test]
    fn an_unreadable_state_dir_is_never_planned_on() {
        let parsed: Facts = serde_json::from_value(serde_json::json!({
            "arch": "x86_64", "existing": {"kind": "needs_privileged_probe"}, "free_bytes": 1u64 << 32,
            "iptables": false, "listening_tcp": [22], "nft": true, "openssl": true,
            "os_id": "ubuntu", "os_version": "22.04", "python3": true, "sudo": "passwordless",
            "open_journal": false, "systemd": true, "uid": 1000
        }))
        .unwrap();
        assert_eq!(parsed.existing, Some(ExistingKind::NeedsPrivilegedProbe));
        for intent in [
            ExistingIntent::Ask,
            ExistingIntent::Update,
            ExistingIntent::Reuse,
        ] {
            assert_eq!(
                admit(&parsed, want(), intent, |_| Choice::Update)
                    .unwrap_err()
                    .code,
                ErrorCode::RemoteFailed
            );
        }
    }

    #[test]
    fn existing_install_asks_and_foreign_is_untouched() {
        let mut sample = facts();
        sample.existing = Some(ExistingKind::Partial);
        assert_eq!(
            admit(&sample, want(), ExistingIntent::Ask, |_| Choice::Cancel).unwrap(),
            Plan::RollbackThenInstall
        );
        sample.existing = Some(ExistingKind::Own {
            binary_sha256: "aa".into(),
            profile_sha256: "bb".into(),
            product_mode: "socks-only".into(),
            quic: false,
            macos_packet: false,
            relay_port: Some(443),
        });
        assert_eq!(
            admit(&sample, want(), ExistingIntent::Ask, |_| Choice::Update).unwrap(),
            Plan::Update
        );
        assert_eq!(
            admit(&sample, want(), ExistingIntent::Reuse, |_| Choice::Cancel).unwrap(),
            Plan::Reuse
        );
        assert_eq!(
            admit(&sample, want(), ExistingIntent::Ask, |_| Choice::Cancel)
                .unwrap_err()
                .code,
            ErrorCode::ExistingCancelled
        );
        sample.listening_tcp = vec![22, 443, 9445];
        assert_eq!(
            admit(&sample, want(), ExistingIntent::Reuse, |_| Choice::Cancel).unwrap(),
            Plan::Reuse
        );
        sample.existing = Some(ExistingKind::Partial);
        assert_eq!(
            admit(&sample, want(), ExistingIntent::Ask, |_| Choice::Cancel).unwrap(),
            Plan::RollbackThenInstall
        );
        sample.existing = Some(ExistingKind::Foreign {
            units: vec!["aegis-server.service".into()],
        });
        assert_eq!(
            admit(&sample, want(), ExistingIntent::Update, |_| Choice::Update)
                .unwrap_err()
                .code,
            ErrorCode::UnmanagedInstall
        );
    }

    #[test]
    fn a_quic_profile_needs_its_udp_port_free_and_tcp_only_does_not() {
        let mut sample = facts();
        sample.listening_udp = vec![53, 443, 5353];
        let busy = require_quic_port_free(&sample, 443, Carriers::Quic, Lang::Ru).unwrap_err();
        assert_eq!(busy.code, ErrorCode::UdpPortBusy);
        assert_eq!(busy.detail, "443");
        // The Russian text names the cause and the way out.
        let text = busy.to_string();
        assert!(
            text.contains("UDP") && text.contains("Только TCP"),
            "{text}"
        );
        assert!(require_quic_port_free(&sample, 443, Carriers::TcpOnly, Lang::Ru).is_ok());
        // Another relay port: only that UDP port matters.
        assert!(require_quic_port_free(&sample, 8443, Carriers::Quic, Lang::Ru).is_ok());
        sample.listening_udp = vec![53, 8443];
        assert_eq!(
            require_quic_port_free(&sample, 8443, Carriers::Quic, Lang::En)
                .unwrap_err()
                .code,
            ErrorCode::UdpPortBusy
        );
        // An own server that already offers QUIC holds the port itself.
        sample.listening_udp = vec![443];
        let own = |quic, relay_port| ExistingKind::Own {
            binary_sha256: "aa".into(),
            profile_sha256: "bb".into(),
            product_mode: "full-wide-tun".into(),
            quic,
            macos_packet: true,
            relay_port,
        };
        sample.existing = Some(own(true, Some(443)));
        assert!(require_quic_port_free(&sample, 443, Carriers::Quic, Lang::En).is_ok());
        // One that offers TCP only does not: QUIC on 443 is someone else.
        sample.existing = Some(own(false, Some(443)));
        assert_eq!(
            require_quic_port_free(&sample, 443, Carriers::Quic, Lang::En)
                .unwrap_err()
                .code,
            ErrorCode::UdpPortBusy
        );
        // An update that moves the relay: the own relay holds only its old
        // port, so a stranger on the new UDP port is found before writing.
        sample.listening_udp = vec![443, 8443];
        sample.existing = Some(own(true, Some(443)));
        assert_eq!(
            require_quic_port_free(&sample, 8443, Carriers::Quic, Lang::En)
                .unwrap_err()
                .code,
            ErrorCode::UdpPortBusy
        );
        sample.listening_udp = vec![443];
        assert!(require_quic_port_free(&sample, 8443, Carriers::Quic, Lang::En).is_ok());
        // Facts that do not name the installed port prove nothing about it.
        sample.listening_udp = vec![443];
        sample.existing = Some(own(true, None));
        assert_eq!(
            require_quic_port_free(&sample, 443, Carriers::Quic, Lang::En)
                .unwrap_err()
                .code,
            ErrorCode::UdpPortBusy
        );
        let english =
            require_quic_port_free(&facts_with_udp(&[443]), 443, Carriers::Quic, Lang::En)
                .unwrap_err()
                .to_string();
        assert!(
            english.contains("UDP") && english.contains("TCP only"),
            "{english}"
        );
    }

    /// Review int2 finding 5: the facts of an own QUIC server on 443, read as
    /// the installer reports them. An update to 8443 must find a stranger on
    /// UDP 8443 before writing, not when the new relay starts.
    #[test]
    fn an_update_that_moves_the_relay_port_checks_the_new_udp_port() {
        let facts: Facts = serde_json::from_value(serde_json::json!({
            "arch": "x86_64", "existing": {"kind": "own", "binary_sha256": "ab",
            "profile_sha256": "cd", "product_mode": "full-wide-tun", "quic": true,
            "macos_packet": true, "relay_port": 443},
            "free_bytes": 1u64 << 32, "iptables": false, "listening_tcp": [22, 443, 9445],
            "listening_udp": [443, 8443], "nft": true, "openssl": true, "os_id": "ubuntu",
            "os_version": "24.04", "python3": true, "sudo": "root", "open_journal": false,
            "systemd": true, "uid": 0
        }))
        .unwrap();
        assert!(require_quic_port_free(&facts, 443, Carriers::Quic, Lang::En).is_ok());
        let moved = require_quic_port_free(&facts, 8443, Carriers::Quic, Lang::En).unwrap_err();
        assert_eq!(moved.code, ErrorCode::UdpPortBusy);
        assert_eq!(moved.detail, "8443");
    }

    fn facts_with_udp(ports: &[u16]) -> Facts {
        let mut sample = facts();
        sample.listening_udp = ports.to_vec();
        sample
    }

    #[test]
    fn facts_of_an_older_installer_parse_without_udp_ports_or_the_macos_flag() {
        let parsed: Facts = serde_json::from_value(serde_json::json!({
            "arch": "x86_64", "existing": {"kind": "own", "binary_sha256": "ab",
            "profile_sha256": "cd", "product_mode": "full-wide-tun", "quic": true},
            "free_bytes": 1u64 << 32, "iptables": false, "listening_tcp": [22, 443, 9445],
            "nft": true, "openssl": true, "os_id": "ubuntu", "os_version": "24.04",
            "python3": true, "sudo": "root", "open_journal": false, "systemd": true, "uid": 0
        }))
        .unwrap();
        assert!(parsed.listening_udp.is_empty());
        assert!(matches!(
            parsed.existing,
            Some(ExistingKind::Own {
                quic: true,
                macos_packet: false,
                ..
            })
        ));
        assert!(matches!(
            parsed.existing,
            Some(ExistingKind::Own {
                relay_port: None,
                ..
            })
        ));
        let current: Facts = serde_json::from_value(serde_json::json!({
            "arch": "x86_64", "existing": {"kind": "own", "binary_sha256": "ab",
            "profile_sha256": "cd", "product_mode": "full-wide-tun", "quic": false,
            "macos_packet": true, "relay_port": 8443},
            "free_bytes": 1u64 << 32, "iptables": false, "listening_tcp": [22],
            "listening_udp": [53, 443], "nft": true, "openssl": true, "os_id": "ubuntu",
            "os_version": "24.04", "python3": true, "sudo": "root", "open_journal": false,
            "systemd": true, "uid": 0
        }))
        .unwrap();
        assert_eq!(current.listening_udp, vec![53, 443]);
        assert!(matches!(
            current.existing,
            Some(ExistingKind::Own {
                macos_packet: true,
                relay_port: Some(8443),
                ..
            })
        ));
    }
}
