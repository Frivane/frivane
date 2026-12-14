//! The stand scenario: failover, a revocation reaching a server that was off,
//! foreign servers on one and on every address.
use super::carrier::*;
use super::*;

pub(super) async fn eventually<F, Fut>(what: &str, bound: Duration, mut attempt: F) -> Result<()>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<()>>,
{
    let deadline = tokio::time::Instant::now() + bound;
    loop {
        match attempt().await {
            Ok(()) => return Ok(()),
            Err(error) if tokio::time::Instant::now() >= deadline => {
                return Err(error.context(format!("{what} within {bound:?}")))
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(200)).await,
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "lab stand: three aegis-server processes, needs AEGIS_SERVER_BIN"]
async fn group_stand_failover_revocation_and_foreign_servers() -> Result<()> {
    // Kept for the logs; the run's TMPDIR is removed by the caller.
    let base = std::env::temp_dir().join(format!("group-stand-{}", std::process::id()));
    private_dir(&base)?;
    let device_ca_key = KeyPair::generate_for(&rcgen::PKCS_ED25519)?;
    let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let device_ca = ca_params.self_signed(&device_ca_key)?;
    let center = owner_center()?;
    let record = base.join("owner.json");
    private_file(&record, &serde_json::to_vec(&center.record()?)?)?;
    // Installed from scratch: each server by the real installer-group prepare.
    let mut nodes = IDS
        .iter()
        .map(|id| Node::install(&base, id, &record))
        .collect::<Result<Vec<_>>>()?;
    let settings: Vec<NeighborSettings> = nodes.iter().map(Node::neighbor).collect();
    let facts: Vec<ServerFacts> = nodes.iter().map(|node| node.facts.clone()).collect();
    // The owner's program: both lists and the first invitation, signed here.
    let installed = plan(&center, &facts, &["laptop"], 1, now())?;
    let (phone, tablet, stranger) = (
        Device::new("phone"),
        Device::new("tablet"),
        Device::new("phone"),
    );
    for node in &mut nodes {
        node.configure(false)?;
        node.start().await?;
    }
    let (target, accepted) = echo_target().await?;
    super::clean::clean_servers(&mut nodes, &settings, &installed, &phone, target).await?;
    for node in &nodes {
        node.distribute(&installed)?;
    }
    // Revision 2: the phone and the tablet on top of the installed servers
    // and the laptop's slot.
    let mut listed = installed.list.clone();
    listed.revision = 2;
    listed.issued_at = now();
    for (id, device) in [("phone", &phone), ("tablet", &tablet)] {
        listed.devices.push(DeviceEntry {
            device_id: id.into(),
            spki_sha256: device.spki(),
            role: Role::Device,
            revoked: false,
        });
    }
    let first = sign(&center, &listed)?;
    for node in &nodes {
        node.publish(&first)?;
    }
    for n in &settings {
        eventually("phone admitted", Duration::from_secs(30), || async {
            Flow::open(&phone, n, target).await?.ping("hello").await
        })
        .await?;
    }
    // A key outside the list is not told anything: no device refusal.
    let concealed = Flow::open(&stranger, &settings[0], target).await;
    ensure!(concealed.is_err(), "stranger admitted");
    ensure!(
        device_refusal(concealed.as_ref().err().unwrap()).is_none(),
        "stranger told a refusal"
    );
    eprintln!("group_stand: three servers admit the listed phone; a stranger key is concealed");
    // A new device by the installer's invitation; the owner promotes it in revision 3.
    let invited = super::invite::invitation(
        &center,
        &nodes,
        &settings,
        &listed,
        &installed.invitations[0],
        &facts,
        &base,
        target,
    )
    .await?;
    let laptop = &invited.device;
    // Enrolled QUIC: the same list decides in the outer QUIC handshake and
    // before the CONNECT answer; others get the page every prober gets.
    for n in &settings {
        Flow::open_quic(Some(&phone), n, target)
            .await?
            .ping("hello over quic")
            .await?;
    }
    // A stranger key and no key take one path: the page every prober gets,
    // or a close right after it (the close can overtake the page).
    let outcome = |result: Result<Flow>| -> Result<String> {
        match result.as_ref().err().and_then(quic::refusal) {
            Some(quic::QuicRefusal::Page(status)) if *status != 200 => Ok(format!("page {status}")),
            Some(quic::QuicRefusal::Closed) => Ok("closed".into()),
            _ => anyhow::bail!("expected the page, got {:?}", result.err()),
        }
    };
    let stranger_quic = outcome(Flow::open_quic(Some(&stranger), &settings[0], target).await)?;
    let anonymous_quic = outcome(Flow::open_quic(None, &settings[0], target).await)?;
    eprintln!("group_stand: enrolled QUIC admits the phone on all three; a stranger key gets {stranger_quic}, no key gets {anonymous_quic}, neither a refusal");

    let fleet = fleet(&nodes, &device_ca)?;
    let by_id = |list: &[NeighborSettings]| -> HashMap<String, NeighborSettings> {
        list.iter().map(|n| (n.id.clone(), n.clone())).collect()
    };
    let servers: Vec<String> = settings.iter().map(|n| n.address.clone()).collect();

    // 1. The current server goes away: the cycle moves on.
    let mut opener = StandOpener {
        device: &phone,
        nodes: by_id(&settings),
        target,
        dialed: vec![],
    };
    let opened = open(&fleet, Some("relay-a"), &mut opener, now)
        .await
        .map_err(|_| anyhow::anyhow!("cycle"))?;
    ensure!(opened.server_id == "relay-a");
    let before = *accepted.lock().unwrap();
    nodes[0].stop().await?;
    let mut opened = open(&fleet, Some("relay-a"), &mut opener, now)
        .await
        .map_err(|_| anyhow::anyhow!("failover"))?;
    opened.value.ping("after failover").await?;
    ensure!(opened.server_id == "relay-b" && opened.foreign.is_empty());
    ensure!(
        opener.dialed.iter().all(|a| servers.contains(a)),
        "device dialed outside the servers"
    );
    ensure!(
        *accepted.lock().unwrap() == before + 1,
        "target saw an extra connection"
    );
    eprintln!(
        "group_stand: failover relay-a -> relay-b; device opened TCP only to server addresses ({} dials); target saw only the tunnelled flow",
        opener.dialed.len()
    );
    drop(opened);

    // 2. A revocation published while relay-a is off reaches it at startup.
    let mut revoke = invited.list.clone();
    revoke.revision = 4;
    for entry in &mut revoke.devices {
        entry.revoked |= entry.device_id == "phone";
    }
    let second = sign(&center, &revoke)?;
    let mut live = Flow::open_quic(Some(&phone), &settings[2], target).await?;
    live.ping("before revocation").await?;
    nodes[1].publish(&second)?;
    eventually(
        "relay-c has revision 4",
        Duration::from_secs(20),
        || async {
            ensure!(nodes[2].floor()? == 4);
            Ok(())
        },
    )
    .await?;
    let ended = tokio::time::timeout(Duration::from_secs(10), async {
        while live.ping("after revocation").await.is_ok() {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await;
    ensure!(
        ended.is_ok(),
        "the open QUIC session on relay-c survived revision 4"
    );
    eprintln!("group_stand: revision 4 ended the phone's open QUIC session on relay-c");
    nodes[0].start().await?;
    // The first attempt lands in the startup exchange. The handshake still
    // ran on the old list, so it may close without an alert, but no session
    // is ever opened; the next attempt carries certificate_revoked.
    let first = Flow::open(&phone, &settings[0], target).await;
    ensure!(
        first.is_err(),
        "revoked phone opened a session after restart"
    );
    eventually(
        "relay-a refuses the revoked phone",
        Duration::from_secs(20),
        || revoked_once(&phone, &settings[0], target),
    )
    .await?;
    ensure!(nodes[0].floor()? == 4, "relay-a floor");
    let quic = Flow::open_quic(Some(&phone), &settings[0], target).await;
    ensure!(
        quic.as_ref().err().and_then(quic::refusal) == Some(&quic::QuicRefusal::Revoked),
        "revoked phone over QUIC: {:?}",
        quic.err()
    );
    Flow::open(&tablet, &settings[0], target)
        .await?
        .ping("tablet")
        .await?;
    Flow::open(laptop, &settings[0], target)
        .await?
        .ping("laptop after revocation")
        .await?;
    eprintln!("group_stand: revision 4 published to relay-b while relay-a was off; relay-a took it at startup and answers certificate_revoked over TCP and QUIC; the invited laptop still works; floor 4");

    // A slot cannot be guessed, and a wrong code looks like any stranger.
    super::probe::slot_probes(&center, &mut nodes, &settings, &revoke, laptop, target).await?;

    // 3. A foreign server at relay-a's address: skipped, it saw only the hello.
    nodes[0].stop().await?;
    let foreign_a = foreign_server(nodes[0].address, "relay-a.outer.test").await?;
    let foreign_quic = quic::foreign_endpoint(nodes[0].address).await?;
    let quic_attempt = Flow::open_quic(Some(&tablet), &settings[0], target).await;
    ensure!(
        quic_attempt.as_ref().err().is_some_and(is_foreign_server),
        "foreign QUIC server not recognised: {:?}",
        quic_attempt.err()
    );
    ensure!(
        *foreign_quic.lock().unwrap() >= 1,
        "foreign QUIC server saw nothing"
    );
    eprintln!("group_stand: a foreign QUIC server at relay-a is recognised as foreign by the certificate alert");
    let mut opener = StandOpener {
        device: &tablet,
        nodes: by_id(&settings),
        target,
        dialed: vec![],
    };
    let mut opened = open(&fleet, Some("relay-a"), &mut opener, now)
        .await
        .map_err(|_| anyhow::anyhow!("past foreign"))?;
    opened.value.ping("past a foreign server").await?;
    ensure!(opened.server_id == "relay-b" && opened.foreign == ["relay-a"]);
    let bytes = foreign_a.lock().unwrap().clone();
    ensure!(
        only_outer_hello(&bytes),
        "foreign server saw {:?}",
        records(&bytes)
    );
    eprintln!(
        "group_stand: foreign server at relay-a skipped; it received only {:?}",
        records(&bytes)
    );
    drop(opened);

    // 4. Foreign servers on every address: their own error.
    nodes[1].stop().await?;
    nodes[2].stop().await?;
    let foreign_b = foreign_server(nodes[1].address, "relay-b.outer.test").await?;
    let foreign_c = foreign_server(nodes[2].address, "relay-c.outer.test").await?;
    foreign_a.lock().unwrap().clear();
    let result = open(&fleet, Some("relay-b"), &mut opener, now).await;
    match result {
        Err(OpenError::AllForeign(ids)) => {
            ensure!(ids == ["relay-b", "relay-c", "relay-a"], "{ids:?}")
        }
        Err(_) => anyhow::bail!("cycle did not end with all-foreign"),
        Ok(_) => anyhow::bail!("opened through a foreign server"),
    }
    for log in [&foreign_a, &foreign_b, &foreign_c] {
        let bytes = log.lock().unwrap().clone();
        ensure!(
            only_outer_hello(&bytes),
            "foreign server saw {:?}",
            records(&bytes)
        );
    }
    eprintln!(
        "group_stand: foreign servers on all three addresses end the cycle with {}",
        aegis_client::foreign_server::ForeignServersEverywhere::CODE
    );
    Ok(())
}

async fn revoked_once(phone: &Device, node: &NeighborSettings, target: u16) -> Result<()> {
    let error = Flow::open(phone, node, target)
        .await
        .err()
        .context("phone still admitted")?;
    ensure!(
        device_refusal(&error) == Some(DeviceRefusal::Revoked),
        "{error:#}"
    );
    Ok(())
}
