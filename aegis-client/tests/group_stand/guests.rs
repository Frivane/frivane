//! The same group on real guests, installed from scratch over SSH by
//! `aegis-provision group install` (scripts: guests.sh on linux-builder).
//!
//! Runs only with AEGIS_GROUP_GUESTS set:
//!   AEGIS_GROUP_GUESTS   the install's --out directory
//!   AEGIS_GROUP_OWNER    the owner key directory, AEGIS_GROUP_ID its group
//!   AEGIS_GROUP_SSH      guests.sh; AEGIS_GROUP_HOSTS e.g. "g1 g2 g3"
//!   AEGIS_GROUP_LAN      the host address the guests reach (echo target)
//! The guests' server.toml has `allow_local_network = true` (set by the
//! harness) so the echo target on the LAN is allowed; nothing else differs
//! from the installer's configuration.
use super::carrier::*;
use super::scenario::eventually;
use super::*;
use aegis_client::group_enrollment::{enroll, GroupInvitation};
use aegis_core::group_devices::{neighbors_of, promote, read_bindings, verify, verify_server_list};
use std::io::Write as _;

const STATE: &str = "/etc/aegis-group/state";

struct Guests {
    script: String,
    hosts: Vec<String>,
}

impl Guests {
    fn run(&self, guest: &str, command: &str, stdin: &[u8]) -> Result<String> {
        let mut child = std::process::Command::new("bash")
            .args([&self.script, "ssh", guest, "sudo", "-n", "sh", "-c"])
            .arg(format!("'{command}'"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        child.stdin.take().context("stdin")?.write_all(stdin)?;
        let out = child.wait_with_output()?;
        ensure!(
            out.status.success(),
            "{guest}: {command}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        Ok(String::from_utf8(out.stdout)?)
    }

    /// The last guest: with two guests it is also the one given revision 2.
    fn last(&self) -> &str {
        self.hosts.last().map(String::as_str).unwrap_or_default()
    }

    fn floor(&self, guest: &str) -> Result<u64> {
        Ok(self
            .run(guest, &format!("cat {STATE}/device-list.floor"), b"")?
            .trim()
            .parse()?)
    }

    fn publish(&self, guest: &str, signed: &[u8]) -> Result<()> {
        self.run(
            guest,
            &format!(
                "cat > {STATE}/.incoming.tmp && chown aegis-group:aegis-group {STATE}/.incoming.tmp && chmod 600 {STATE}/.incoming.tmp && mv {STATE}/.incoming.tmp {STATE}/incoming/device-list.json"
            ),
            signed,
        )
        .map(|_| ())
    }

    fn service(&self, guest: &str, verb: &str) -> Result<()> {
        self.run(guest, &format!("systemctl {verb} aegis-group.service"), b"")
            .map(|_| ())
    }

    async fn floors(&self, revision: u64, bound: Duration) -> Result<()> {
        for guest in &self.hosts {
            eventually(
                &format!("revision {revision} on {guest}"),
                bound,
                || async {
                    ensure!(self.floor(guest)? == revision);
                    Ok(())
                },
            )
            .await?;
        }
        Ok(())
    }
}

fn env(name: &str) -> Result<String> {
    std::env::var(name).with_context(|| format!("{name} unset"))
}

async fn revoked(device: &Device, node: &NeighborSettings, lan: &str, port: u16) -> Result<()> {
    let error = Flow::open_to(device, node, lan, port)
        .await
        .err()
        .context("still admitted")?;
    ensure!(
        device_refusal(&error) == Some(DeviceRefusal::Revoked),
        "{error:#}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the guests made by guests.sh and aegis-provision group install"]
async fn group_guests_installed_over_ssh() -> Result<()> {
    let Ok(out) = std::env::var("AEGIS_GROUP_GUESTS") else {
        eprintln!("group_guests: AEGIS_GROUP_GUESTS unset, skipped");
        return Ok(());
    };
    let out = PathBuf::from(out);
    let guests = Guests {
        script: env("AEGIS_GROUP_SSH")?,
        hosts: env("AEGIS_GROUP_HOSTS")?
            .split_whitespace()
            .map(String::from)
            .collect(),
    };
    let lan = env("AEGIS_GROUP_LAN")?;
    let store = PrivateFileStore::new(Path::new(&env("AEGIS_GROUP_OWNER")?))?;
    let center = OwnerCenter::open(&store, &GroupId::parse(&env("AEGIS_GROUP_ID")?)?)?;
    let (group, owner, _) = center.record()?.public()?;
    let report: serde_json::Value =
        serde_json::from_slice(&std::fs::read(out.join("report.json"))?)?;
    let installed = report["hosts"]
        .as_array()
        .map(|hosts| hosts.iter().filter(|h| h["state"] == "installed").count());
    ensure!(
        installed == Some(guests.hosts.len()),
        "not every guest got the lists: {report}"
    );
    let first = verify(&std::fs::read(out.join("device-list.json"))?, &owner)?;
    let invite: GroupInvitation =
        serde_json::from_slice(&std::fs::read(out.join("invitation-laptop.json"))?)?;
    guests.floors(1, Duration::from_secs(60)).await?;

    // Device side: the servers as the signed server list names them.
    let base = std::env::temp_dir().join(format!("group-guests-{}", std::process::id()));
    private_dir(&base)?;
    let ca_dir = base.join("ca");
    private_dir(&ca_dir)?;
    for pem in &invite.ca_pems {
        let der = CertificateDer::from_pem_slice(pem.as_bytes())?;
        private_file(
            &ca_dir.join(format!("fleet-ca-{}.pem", sha256_hex(der.as_ref()))),
            pem.as_bytes(),
        )?;
    }
    let fleet = verify_server_list(invite.server_list.as_bytes(), &group, &owner, now(), None)?;
    let settings = neighbors_of(&fleet, "", &ca_dir)?;
    ensure!(
        settings.len() == guests.hosts.len() && settings.len() >= 2,
        "server list"
    );
    let (port, accepted) = echo_on(&lan).await?;

    // A stranger key: closed on every guest, not refused.
    let stranger = Device::new("stranger");
    for node in &settings {
        let error = Flow::open_to(&stranger, node, &lan, port)
            .await
            .err()
            .context("stranger admitted")?;
        ensure!(
            device_refusal(&error).is_none(),
            "stranger refused: {error:#}"
        );
    }
    eprintln!("group_guests: installed over SSH; revision 1 on all {}; a stranger key is concealed everywhere", guests.hosts.len());

    // The invitation: the laptop's own key, bound once, admitted everywhere.
    let dir = base.join("laptop");
    let enrolled = enroll(&invite, &dir, now()).await?;
    let laptop = Device {
        key: KeyPair::from_pem(&std::fs::read_to_string(dir.join("device.key"))?)?,
        cert: CertificateDer::from_pem_file(dir.join("device.pem"))?,
    };
    for guest in &guests.hosts {
        eventually(
            &format!("binding on {guest}"),
            Duration::from_secs(150),
            || async {
                let slots = guests.run(guest, &format!("cat {STATE}/device-slots.json"), b"")?;
                let bindings = read_bindings(slots.as_bytes())?;
                ensure!(bindings.iter().any(|b| b.device_id == "laptop"));
                Ok(())
            },
        )
        .await?;
    }
    for node in &settings {
        Flow::open_to(&laptop, node, &lan, port)
            .await?
            .ping("laptop")
            .await?;
    }
    eprintln!(
        "group_guests: laptop's slot bound on {}; the binding reached every guest; the laptop works through all of them",
        enrolled.server_id
    );

    // Failover: the first guest's service stops, the others carry the laptop.
    guests.service(&guests.hosts[0], "stop")?;
    ensure!(
        Flow::open_to(&laptop, &settings[0], &lan, port)
            .await
            .is_err(),
        "stopped server answered"
    );
    for node in &settings[1..] {
        Flow::open_to(&laptop, node, &lan, port)
            .await?
            .ping("failover")
            .await?;
    }
    // The owner moves the binding into revision 2, delivered to one guest
    // while the first is off; the rest take it from neighbors.
    let slots = guests.run(
        guests.last(),
        &format!("cat {STATE}/device-slots.json"),
        b"",
    )?;
    let (second, moved) = promote(
        first.list(),
        &read_bindings(slots.as_bytes())?,
        now(),
        center.policy(),
    )?;
    ensure!(moved == ["laptop"], "promoted {moved:?}");
    guests.publish(&guests.hosts[1], &sign(&center, &second)?)?;
    eventually(
        "revision 2 by exchange",
        Duration::from_secs(150),
        || async {
            ensure!(guests.floor(guests.last())? == 2);
            Ok(())
        },
    )
    .await?;
    guests.service(&guests.hosts[0], "start")?;
    guests.floors(2, Duration::from_secs(150)).await?;
    for node in &settings {
        eventually(
            "laptop after promotion",
            Duration::from_secs(30),
            || async {
                Flow::open_to(&laptop, node, &lan, port)
                    .await?
                    .ping("promoted")
                    .await
            },
        )
        .await?;
    }
    eprintln!("group_guests: failover to the other guests; revision 2 (binding promoted) delivered to one guest while the first was off; all took it; the laptop works everywhere");

    // Revocation: revision 3 to one guest; every guest refuses the laptop.
    let mut third = second.clone();
    third.revision = 3;
    third.issued_at = now();
    third
        .devices
        .iter_mut()
        .filter(|entry| entry.device_id == "laptop")
        .for_each(|entry| entry.revoked = true);
    let third_signed = sign(&center, &third)?;
    guests.publish(guests.last(), &third_signed)?;
    // The owner's program keeps its latest revision next to the lists.
    std::fs::write(out.join("device-list.json"), &third_signed)?;
    guests.floors(3, Duration::from_secs(150)).await?;
    for node in &settings {
        revoked(&laptop, node, &lan, port).await?;
    }
    eprintln!(
        "group_guests: revision 3 delivered to one guest; every guest answers certificate_revoked; echo accepted {} flows",
        accepted.lock().unwrap()
    );
    Ok(())
}

#[path = "added.rs"]
mod added;
