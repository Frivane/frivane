//! A new device by the installer's invitation: the slot in a signed revision, the
//! device's own key bound on one server and admitted on all three, the
//! own-fleet state it left usable, and the owner moving the binding into the
//! next revision under the owner's signature.
use super::carrier::*;
use super::scenario::eventually;
use super::*;
use aegis_client::group_enrollment::{enroll, GroupInvitation};
use aegis_core::group_devices::{plan, promote, read_bindings, verify_server_list, ServerFacts};

pub(super) struct Invited {
    pub(super) device: Device,
    /// The device list with the promoted entry; later revisions build on it.
    pub(super) list: DeviceList,
}

/// `list`: the published revision holding the invitation's slot.
#[allow(clippy::too_many_arguments)]
pub(super) async fn invitation(
    center: &OwnerCenter,
    nodes: &[Node],
    settings: &[NeighborSettings],
    list: &DeviceList,
    invite: &GroupInvitation,
    facts: &[ServerFacts],
    base: &Path,
    target: u16,
) -> Result<Invited> {
    for node in nodes {
        eventually(
            "slot revision everywhere",
            Duration::from_secs(20),
            || async {
                ensure!(node.floor()? == list.revision);
                Ok(())
            },
        )
        .await?;
    }
    // A list signed by anyone but the group's owner is refused before any
    // key or file is made.
    let other = owner_center()?;
    let mut forged = invite.clone();
    forged.server_list = String::from_utf8(plan(&other, facts, &[], 1, now())?.server_list)?;
    let refused = base.join("forged");
    ensure!(
        enroll(&forged, &refused, now()).await.is_err(),
        "forged list accepted"
    );
    ensure!(
        !refused.join("device.key").exists(),
        "forged list left a key"
    );
    let dir = base.join("laptop");
    let enrolled = enroll(invite, &dir, now()).await?;
    eprintln!("group_stand: laptop's slot bound on {}", enrolled.server_id);
    let device = Device {
        key: KeyPair::from_pem(&std::fs::read_to_string(dir.join("device.key"))?)?,
        cert: CertificateDer::from_pem_file(dir.join("device.pem"))?,
    };
    ensure!(device.spki() == enrolled.spki_sha256, "stored key differs");
    // 3. The binding reaches the neighbors: the laptop works on all three.
    for n in settings {
        eventually("laptop admitted", Duration::from_secs(30), || async {
            Flow::open(&device, n, target).await?.ping("laptop").await
        })
        .await?;
    }
    // 4. The directory is ordinary own-fleet state: it loads and projects.
    let relay = aegis_core::RelaySettings {
        server: settings[2].address.clone(),
        server_name: settings[2].outer_server_name.clone(),
        ca_cert: Some(dir.join("device-ca.pem")),
        inner_tls: Some(secure_channel::ClientSettings {
            kx_floor: None,
            server_name: settings[2].inner_server_name.clone(),
            server_ca: dir.join("device-ca.pem"),
            cert: dir.join("device.pem"),
            key: dir.join("device.key"),
        }),
        transport_priority: vec![aegis_core::TunnelTransportFamily::GrpcStream],
        udp_transport_priority: Some(Vec::new()),
        ..Default::default()
    };
    let state = aegis_client::own_fleet::load(&relay, now())?.context("own-fleet state")?;
    ensure!(
        state.checkpoint.revision == 1 && state.binding.fleet_id == center.group_id().as_str(),
        "own-fleet state"
    );
    let (group, owner, _) = center.record()?.public()?;
    let fleet = verify_server_list(invite.server_list.as_bytes(), &group, &owner, now(), None)?;
    let projected = aegis_client::own_fleet::project(&relay, &fleet.servers()[2])?;
    ensure!(projected.server == settings[2].address, "projected server");
    eprintln!(
        "group_stand: invitation — laptop made its key, one server bound the slot, all three admit it; its directory loads as own-fleet state"
    );
    // 5. The owner takes the binding from any server into revision 3.
    let slots = std::fs::read(nodes[2].dir.join("state/device-slots.json"))?;
    let (next, moved) = promote(list, &read_bindings(&slots)?, now(), center.policy())?;
    ensure!(moved == ["laptop"], "promoted {moved:?}");
    nodes[1].publish(&sign(center, &next)?)?;
    for node in nodes {
        eventually("revision 3 everywhere", Duration::from_secs(20), || async {
            ensure!(node.floor()? == 3);
            Ok(())
        })
        .await?;
    }
    Flow::open(&device, &settings[0], target)
        .await?
        .ping("laptop listed")
        .await?;
    eprintln!("group_stand: the owner moved the binding into revision 3; the slot is gone, the laptop is a listed device");
    Ok(Invited { device, list: next })
}
