//! A server added to an installed group (`aegis-provision group add`) carries
//! devices like the first ones. Runs only with AEGIS_GROUP_ADDED set:
//!   AEGIS_GROUP_ADDED     the add's --out directory (lists after the add)
//!   AEGIS_GROUP_ADDED_ID  the added server's id
//! and the variables of the guest stand (its install --out directory gives
//! the owner record and the group's device CA).
//! The owner opens a slot in the next revision and hands it to the added
//! server only; the first server must take it from its neighbor. The first
//! server is then stopped, so the device binds on the added server, and the
//! device works through both.
use super::*;
use aegis_core::group_devices::{slot_code_sha256, SlotEntry, FIRST_SLOT_SECS};

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the guests made by guests.sh and aegis-provision group add"]
async fn group_guests_added_server_carries_devices() -> Result<()> {
    let Ok(added) = std::env::var("AEGIS_GROUP_ADDED") else {
        eprintln!("group_added: AEGIS_GROUP_ADDED unset, skipped");
        return Ok(());
    };
    let added = PathBuf::from(added);
    let added_id = env("AEGIS_GROUP_ADDED_ID")?;
    let out = PathBuf::from(env("AEGIS_GROUP_GUESTS")?);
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
        serde_json::from_slice(&std::fs::read(added.join("report.json"))?)?;
    let states: Vec<(String, String)> = report["hosts"]
        .as_array()
        .context("report")?
        .iter()
        .map(|h| (h["server_id"].to_string(), h["state"].to_string()))
        .collect();
    ensure!(
        states.iter().all(|(id, state)| {
            *state
                == if id.trim_matches('"') == added_id {
                    "\"installed\""
                } else {
                    "\"received_lists\""
                }
        }),
        "add report: {report}"
    );

    // The lists after the add: the added server is in them.
    let server_list = std::fs::read_to_string(added.join("server-list.json"))?;
    let fleet = verify_server_list(server_list.as_bytes(), &group, &owner, now(), None)?;
    ensure!(
        fleet.servers().iter().any(|s| s.id == added_id)
            && fleet.servers().len() == guests.hosts.len(),
        "server list after the add"
    );
    let pins: Vec<String> = fleet
        .servers()
        .iter()
        .flat_map(|s| [s.outer_ca_sha256.clone(), s.inner_ca_sha256.clone()])
        .collect();
    let base = std::env::temp_dir().join(format!("group-added-{}", std::process::id()));
    private_dir(&base)?;
    let ca_dir = base.join("ca");
    private_dir(&ca_dir)?;
    let mut ca_pems = Vec::new();
    for entry in std::fs::read_dir(added.join("ca"))? {
        let pem = std::fs::read_to_string(entry?.path())?;
        let der = CertificateDer::from_pem_slice(pem.as_bytes())?;
        let pin = sha256_hex(der.as_ref());
        // The removed server's CA files stay in the owner's set; not listed.
        if pins.contains(&pin) {
            private_file(&ca_dir.join(format!("fleet-ca-{pin}.pem")), pem.as_bytes())?;
            ca_pems.push(pem);
        }
    }
    let settings = neighbors_of(&fleet, "", &ca_dir)?;
    let added_at = fleet
        .servers()
        .iter()
        .position(|s| s.id == added_id)
        .context("added server")?;
    let (port, accepted) = echo_on(&lan).await?;

    // The next revision with a slot, to the added server only.
    let current = verify(&std::fs::read(added.join("device-list.json"))?, &owner)?;
    let mut next = current.list().clone();
    next.revision += 1;
    next.issued_at = now();
    let code: [u8; 32] = rand::random();
    next.slots.push(SlotEntry {
        device_id: "phone".into(),
        code_sha256: hex::encode(slot_code_sha256(&code)),
        expires_at: (now() + FIRST_SLOT_SECS).min(next.expires_at),
    });
    let signed = sign(&center, &next)?;
    let added_guest = guests.last();
    guests.publish(added_guest, &signed)?;
    std::fs::write(added.join("device-list.json"), &signed)?;
    guests
        .floors(next.revision, Duration::from_secs(150))
        .await?;
    eprintln!(
        "group_added: revision {} handed to the added server {added_id} only; every guest took it",
        next.revision
    );

    // The first server off: the phone binds on the added one.
    let first: GroupInvitation =
        serde_json::from_slice(&std::fs::read(out.join("invitation-laptop.json"))?)?;
    let invite = GroupInvitation {
        server_list,
        ca_pems,
        device_id: "phone".into(),
        code: hex::encode(code).into(),
        ..first
    };
    guests.service(&guests.hosts[0], "stop")?;
    let dir = base.join("phone");
    let enrolled = enroll(&invite, &dir, now()).await;
    guests.service(&guests.hosts[0], "start")?;
    let enrolled = enrolled?;
    ensure!(
        enrolled.server_id == added_id,
        "bound on {} instead of the added server",
        enrolled.server_id
    );
    let phone = Device {
        key: KeyPair::from_pem(&std::fs::read_to_string(dir.join("device.key"))?)?,
        cert: CertificateDer::from_pem_file(dir.join("device.pem"))?,
    };
    for guest in &guests.hosts {
        eventually(
            &format!("binding on {guest}"),
            Duration::from_secs(150),
            || async {
                let slots = guests.run(guest, &format!("cat {STATE}/device-slots.json"), b"")?;
                ensure!(read_bindings(slots.as_bytes())?
                    .iter()
                    .any(|b| b.device_id == "phone"));
                Ok(())
            },
        )
        .await?;
    }
    for node in &settings {
        eventually(
            "phone through every server",
            Duration::from_secs(30),
            || async {
                Flow::open_to(&phone, node, &lan, port)
                    .await?
                    .ping("phone")
                    .await
            },
        )
        .await?;
    }
    eprintln!(
        "group_added: phone bound on the added server {added_id} (server {} of {}) while the first was off; the binding reached every guest; the phone works through all of them; echo accepted {} flows",
        added_at + 1,
        settings.len(),
        accepted.lock().unwrap()
    );
    Ok(())
}
