//! Clean servers: installed from scratch and bound to the owner's record,
//! but without the owner's signed lists they admit nobody, bind no slot and
//! refuse to start with another owner's record.
use super::carrier::{inner_config, Flow};
use super::*;
use aegis_core::group_devices::{write_claim, ClaimReply, InstallPlan};

pub(super) async fn clean_servers(
    nodes: &mut [Node],
    settings: &[NeighborSettings],
    plan: &InstallPlan,
    phone: &Device,
    target: u16,
) -> Result<()> {
    for n in settings {
        let refused = Flow::open(phone, n, target).await;
        let error = refused.err().context("a clean server admitted a device")?;
        ensure!(
            device_refusal(&error).is_none(),
            "a clean server told a refusal"
        );
    }
    // The invitation's right code: no list, so no slot to bind.
    let invitation = plan.invitations.first().context("no invitation")?;
    let code: [u8; 32] = hex::decode(&invitation.code)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("code length"))?;
    let device = Device::new(&invitation.device_id);
    let mut stream = dial_neighbor(&settings[0], inner_config(&device, &settings[0])?).await?;
    ensure!(
        write_claim(&mut stream, &invitation.device_id, &code).await? == ClaimReply::NotBound,
        "a clean server bound a slot"
    );
    for node in nodes.iter() {
        ensure!(
            !node.dir.join("state/device-list.json").exists(),
            "{} holds a list before the owner sent one",
            node.id
        );
    }
    // Another owner's record in place of the installed one: no start.
    let other = serde_json::to_vec(&owner_center()?.record()?)?;
    let record = nodes[2].dir.join("owner.json");
    let installed = std::fs::read(&record)?;
    nodes[2].stop().await?;
    std::fs::write(&record, &other)?;
    ensure!(
        nodes[2].start().await.is_err(),
        "relay-c started with another owner's record"
    );
    nodes[2].stop().await.ok();
    std::fs::write(&record, &installed)?;
    nodes[2].start().await?;
    eprintln!(
        "group_stand: installed from scratch by installer-group prepare (no CA key left on any server); before the owner's lists every server conceals a device, refuses the invitation's right code, and relay-c will not start with another owner's record"
    );
    Ok(())
}
