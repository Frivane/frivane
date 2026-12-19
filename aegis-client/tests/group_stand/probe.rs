//! A slot is not guessable, and a claim with a wrong code looks like any
//! stranger: the same close, no byte back, the same time. relay-b runs with
//! the per-address limit (3 failures per 300 s); each probe comes from its own
//! loopback address so one probe does not ban the next.
use super::carrier::{inner_config, Flow};
use super::scenario::eventually;
use super::*;
use aegis_core::group_devices::{
    dial_over, slot_code_sha256, write_claim, ClaimReply, SlotEntry, CLAIM_MAGIC, CONCEAL_QUANTUM,
    SLOT_MAX_FAILURES,
};
use std::net::{IpAddr, Ipv4Addr};

#[derive(Debug, PartialEq, Eq)]
enum Seen {
    /// The server answered "bound".
    Bound,
    /// Closed without a byte back.
    Closed,
    /// No inner session at all (a banned address is dropped early).
    Dropped,
}

enum Probe<'a> {
    /// The frame length of a claim, random bytes.
    Stranger,
    Claim(&'a str, [u8; 32]),
}

async fn probe(source: u8, node: &NeighborSettings, what: Probe<'_>) -> Result<(Seen, Duration)> {
    let socket = tokio::net::TcpSocket::new_v4()?;
    socket.bind(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, source)),
        0,
    ))?;
    let started = tokio::time::Instant::now();
    let tcp = socket.connect(node.address.parse()?).await?;
    let device = Device::new("probe");
    let Ok(mut stream) =
        dial_over(node, inner_config(&device, node)?, tcp, &Default::default()).await
    else {
        return Ok((Seen::Dropped, started.elapsed()));
    };
    let seen = match what {
        Probe::Claim(device_id, code) => match write_claim(&mut stream, device_id, &code).await {
            Ok(ClaimReply::Bound) => Seen::Bound,
            Ok(ClaimReply::NotBound) | Err(_) => Seen::Closed,
        },
        Probe::Stranger => {
            let mut frame = vec![0u8; CLAIM_MAGIC.len() + 1 + "spare".len() + 32];
            rand::Rng::fill(&mut rand::thread_rng(), &mut frame[..]);
            let _ = stream.write_all(&frame).await;
            let _ = stream.flush().await;
            let mut back = Vec::new();
            match tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut back)).await
            {
                Ok(_) if back.is_empty() => Seen::Closed,
                Ok(_) => Seen::Bound,
                Err(_) => anyhow::bail!("stranger probe was never closed"),
            }
        }
    };
    Ok((seen, started.elapsed()))
}

fn median(mut times: Vec<Duration>) -> Duration {
    times.sort();
    times[times.len() / 2]
}

pub(super) async fn slot_probes(
    center: &OwnerCenter,
    nodes: &mut [Node],
    settings: &[NeighborSettings],
    list: &DeviceList,
    listed: &Device,
    target: u16,
) -> Result<()> {
    nodes[1].stop().await?;
    nodes[1].configure(true)?;
    nodes[1].start().await?;
    // Past the startup exchange: a listed device from 127.0.0.1 gets through.
    eventually("relay-b ready", Duration::from_secs(30), || async {
        Flow::open(listed, &settings[1], target)
            .await?
            .ping("ready")
            .await
    })
    .await?;
    let code: [u8; 32] = rand::random();
    let mut next = list.clone();
    next.revision = list.revision + 1;
    next.slots.push(SlotEntry {
        device_id: "spare".into(),
        code_sha256: hex::encode(slot_code_sha256(&code)),
        expires_at: now() + 86_400,
    });
    nodes[1].publish(&sign(center, &next)?)?;
    for node in nodes.iter() {
        eventually(
            "slot revision everywhere",
            Duration::from_secs(20),
            || async {
                ensure!(node.floor()? == next.revision);
                Ok(())
            },
        )
        .await?;
    }
    let b = &settings[1];
    // 1. The same answer and time: strangers, claims on an unknown slot,
    //    wrong codes on a live slot (one short of the burn).
    let wrong = || {
        let mut other: [u8; 32] = rand::random();
        other[0] ^= 1;
        if other == code {
            other[1] ^= 1;
        }
        other
    };
    let (mut strangers, mut unknown, mut guesses) = (Vec::new(), Vec::new(), Vec::new());
    for i in 0..8u8 {
        let (seen, time) = probe(10 + i, b, Probe::Stranger).await?;
        ensure!(seen == Seen::Closed, "stranger: {seen:?}");
        strangers.push(time);
        let (seen, time) = probe(30 + i, b, Probe::Claim("nobody", rand::random())).await?;
        ensure!(seen == Seen::Closed, "unknown slot: {seen:?}");
        unknown.push(time);
    }
    for i in 0..SLOT_MAX_FAILURES - 1 {
        let (seen, time) = probe(50 + i, b, Probe::Claim("spare", wrong())).await?;
        ensure!(seen == Seen::Closed, "wrong code: {seen:?}");
        guesses.push(time);
    }
    let (s, u, g) = (median(strangers), median(unknown), median(guesses));
    let apart = |x: Duration, y: Duration| x.abs_diff(y) <= CONCEAL_QUANTUM;
    ensure!(
        apart(s, u) && apart(s, g),
        "medians differ: stranger {s:?}, unknown slot {u:?}, wrong code {g:?}"
    );
    eprintln!(
        "group_stand: a wrong slot code looks like a stranger — all closed without a byte; median close stranger {:.1} ms, unknown slot {:.1} ms, wrong code {:.1} ms (quantum {} ms)",
        s.as_secs_f64() * 1e3,
        u.as_secs_f64() * 1e3,
        g.as_secs_f64() * 1e3,
        CONCEAL_QUANTUM.as_millis()
    );
    // 2. Per address: after 3 failures the address is dropped, even with the
    //    right code (claims on an unknown slot do not touch "spare").
    for _ in 0..3 {
        let (seen, _) = probe(70, b, Probe::Claim("nobody", rand::random())).await?;
        ensure!(seen == Seen::Closed, "before the ban: {seen:?}");
    }
    let (seen, _) = probe(70, b, Probe::Claim("spare", code)).await?;
    ensure!(seen != Seen::Bound, "a banned address bound the slot");
    eprintln!("group_stand: after 3 failed handshakes the address is dropped ({seen:?}), even with the right code");
    // 3. Per slot: the fifth wrong code burns it; the right code is then
    //    refused here and, after the exchange, on relay-c.
    let (seen, _) = probe(80, b, Probe::Claim("spare", wrong())).await?;
    ensure!(seen == Seen::Closed, "fifth wrong code: {seen:?}");
    let (seen, _) = probe(81, b, Probe::Claim("spare", code)).await?;
    ensure!(seen == Seen::Closed, "burned slot on relay-b: {seen:?}");
    let slots = nodes[2].dir.join("state/device-slots.json");
    eventually(
        "relay-c knows the burn",
        Duration::from_secs(30),
        || async {
            let book: serde_json::Value = serde_json::from_slice(&std::fs::read(&slots)?)?;
            ensure!(book["burned"]
                .as_array()
                .is_some_and(|b| b.iter().any(|id| id == "spare")));
            Ok(())
        },
    )
    .await?;
    let (seen, _) = probe(82, &settings[2], Probe::Claim("spare", code)).await?;
    ensure!(seen == Seen::Closed, "burned slot on relay-c: {seen:?}");
    eprintln!(
        "group_stand: the {SLOT_MAX_FAILURES}th wrong code burned the slot; the right code is refused on relay-b and, after the exchange, on relay-c"
    );
    Ok(())
}
