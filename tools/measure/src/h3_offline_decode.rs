//! CHG88 QA-only, bounded offline decoder for CHG81 held H3 evidence.
//! This executable is excluded from ordinary builds by `qa-h3-offline` and
//! can only emit an unqualified, digest-only claim.

#[cfg(any(target_os = "linux", test))]
use aegis_quic_boring::crypto::suite::Suite;
#[cfg(any(target_os = "linux", test))]
use aegis_quic_boring::fingerprint::clienthello;
#[cfg(any(target_os = "linux", test))]
use aegis_quic_boring::fingerprint::initial_packet::{
    decode_coalesced_client_initials, decode_server_initial, CryptoStream, InitialPacket,
};
#[cfg(any(target_os = "linux", test))]
use aegis_quic_boring::fingerprint::one_rtt_packet::{
    client_hello_random, final_short_packet, selected_h3_frame_witness, selected_keylog_secrets,
    stream_fragments, PacketDirection, SelectedOneRttFlow, SelectedUdpTuple, StreamReassembly,
};
#[cfg(any(target_os = "linux", test))]
use serde_json::{json, Value};
#[cfg(any(target_os = "linux", test))]
use sha2::{Digest, Sha256};
#[cfg(any(target_os = "linux", test))]
use std::collections::BTreeMap;
#[cfg(any(target_os = "linux", test))]
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
#[cfg(target_os = "linux")]
use zeroize::Zeroizing;

#[cfg(any(target_os = "linux", test))]
const MAX_PCAP: usize = 32 * 1024 * 1024;
#[cfg(any(target_os = "linux", test))]
const MAX_KEYLOG: usize = 64 * 1024;
#[cfg(any(target_os = "linux", test))]
const MAX_POST: usize = 8192;
#[cfg(any(target_os = "linux", test))]
const MAX_RECORDS: usize = 10_000;
#[cfg(any(target_os = "linux", test))]
const RELAY_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);

#[cfg(any(target_os = "linux", test))]
fn sha(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[cfg(any(target_os = "linux", test))]
#[derive(Clone)]
#[cfg(any(target_os = "linux", test))]
struct Datagram {
    source: SocketAddr,
    destination: SocketAddr,
    payload: Vec<u8>,
}

#[cfg(any(target_os = "linux", test))]
fn be16(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}

#[cfg(any(target_os = "linux", test))]
fn le32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

#[cfg(any(target_os = "linux", test))]
fn parse_pcap(pcap: &[u8]) -> Result<Vec<Datagram>, String> {
    if !(25..=MAX_PCAP).contains(&pcap.len())
        || pcap.get(..24)
            != Some(
                &[
                    0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0,
                    1, 0, 0, 0,
                ][..],
            )
    {
        return Err("H3 pcap classic Ethernet header refused".into());
    }
    let mut cursor = 24usize;
    let mut previous_time = None;
    let mut datagrams = Vec::new();
    let mut count = 0usize;
    while cursor < pcap.len() {
        count += 1;
        if count > MAX_RECORDS || pcap.len() - cursor < 16 {
            return Err("H3 pcap record count/header refused".into());
        }
        let header = &pcap[cursor..cursor + 16];
        let seconds = u64::from(le32(&header[..4]));
        let micros = u64::from(le32(&header[4..8]));
        let captured = le32(&header[8..12]) as usize;
        let original = le32(&header[12..16]) as usize;
        let timestamp = seconds
            .checked_mul(1_000_000)
            .and_then(|value| value.checked_add(micros))
            .ok_or("H3 pcap timestamp overflow")?;
        if micros >= 1_000_000
            || previous_time.is_some_and(|previous| timestamp < previous)
            || captured != original
            || !(14..=65_535).contains(&captured)
        {
            return Err("H3 pcap timestamp/frame length refused".into());
        }
        previous_time = Some(timestamp);
        cursor += 16;
        let end = cursor
            .checked_add(captured)
            .filter(|end| *end <= pcap.len())
            .ok_or("H3 pcap frame truncated")?;
        let frame = &pcap[cursor..end];
        cursor = end;
        if frame[12..14] != [0x08, 0x00] {
            continue;
        }
        if frame.len() < 14 + 20 + 8 {
            return Err("H3 IPv4/UDP frame truncated".into());
        }
        let ip = &frame[14..];
        if ip[0] >> 4 != 4 || ip[9] != 17 {
            continue;
        }
        let ihl = usize::from(ip[0] & 0x0f) * 4;
        let total = usize::from(be16(&ip[2..4]));
        if ihl < 20 || total < ihl + 8 || total > ip.len() || ip[6] & 0x3f != 0 || ip[7] != 0 {
            return Err("H3 selected IPv4 length/fragment refused".into());
        }
        let source_ip = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
        let destination_ip = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
        if source_ip != RELAY_IP || destination_ip != RELAY_IP {
            continue;
        }
        let udp = &ip[ihl..total];
        let udp_len = usize::from(be16(&udp[4..6]));
        if udp_len < 8 || udp_len > udp.len() {
            return Err("H3 selected UDP length refused".into());
        }
        datagrams.push(Datagram {
            source: SocketAddr::new(IpAddr::V4(source_ip), be16(&udp[..2])),
            destination: SocketAddr::new(IpAddr::V4(destination_ip), be16(&udp[2..4])),
            payload: udp[8..udp_len].to_vec(),
        });
    }
    if datagrams.is_empty() {
        return Err("H3 selected UDP datagrams absent".into());
    }
    Ok(datagrams)
}

#[cfg(any(target_os = "linux", test))]
struct SelectedPost {
    peer_port: u16,
    dcid: Vec<u8>,
}

#[cfg(any(target_os = "linux", test))]
fn parse_post(post: &[u8]) -> Result<SelectedPost, String> {
    if post.is_empty() || post.len() > MAX_POST {
        return Err("H3 POST log size refused".into());
    }
    let row: Value = serde_json::from_slice(post).map_err(|_| "H3 POST log JSON refused")?;
    if row["method"] != "POST"
        || row["path"] != "/short"
        || row["alpn"] != "h3"
        || row["response_finished"] != true
        || row["real_network_claim"] != false
        || row["request_bytes"] != 32
    {
        return Err("H3 selected POST/FIN log refused".into());
    }
    let peer_port = row["peer_port"]
        .as_u64()
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port != 0)
        .ok_or("H3 selected peer port refused")?;
    let hex_dcid = row["dcid"]
        .as_str()
        .filter(|dcid| (2..=40).contains(&dcid.len()) && dcid.len() % 2 == 0)
        .ok_or("H3 selected DCID shape refused")?;
    let dcid = hex::decode(hex_dcid).map_err(|_| "H3 selected DCID hex refused")?;
    if dcid.is_empty() || dcid.len() > 20 {
        return Err("H3 selected DCID length refused".into());
    }
    Ok(SelectedPost { peer_port, dcid })
}

#[cfg(any(target_os = "linux", test))]
fn take<'a>(bytes: &'a [u8], cursor: &mut usize, length: usize) -> Result<&'a [u8], String> {
    let end = cursor
        .checked_add(length)
        .filter(|end| *end <= bytes.len())
        .ok_or("H3 ClientHello truncated")?;
    let part = &bytes[*cursor..end];
    *cursor = end;
    Ok(part)
}

#[cfg(any(target_os = "linux", test))]
fn unique_tp_body(hello: &[u8]) -> Result<&[u8], String> {
    if hello.len() > 64 * 1024 || hello.first() != Some(&1) || hello.len() < 4 {
        return Err("H3 ClientHello length/type refused".into());
    }
    let length =
        (usize::from(hello[1]) << 16) | (usize::from(hello[2]) << 8) | usize::from(hello[3]);
    if length + 4 != hello.len() {
        return Err("H3 ClientHello declared length refused".into());
    }
    let mut cursor = 4usize;
    take(hello, &mut cursor, 2 + 32)?;
    let session_len = usize::from(take(hello, &mut cursor, 1)?[0]);
    take(hello, &mut cursor, session_len)?;
    let cipher_len = usize::from(be16(take(hello, &mut cursor, 2)?));
    take(hello, &mut cursor, cipher_len)?;
    let compression_len = usize::from(take(hello, &mut cursor, 1)?[0]);
    take(hello, &mut cursor, compression_len)?;
    let extension_len = usize::from(be16(take(hello, &mut cursor, 2)?));
    let extensions_end = cursor
        .checked_add(extension_len)
        .filter(|end| *end == hello.len())
        .ok_or("H3 ClientHello extension length refused")?;
    let mut tp = None;
    while cursor < extensions_end {
        let kind = be16(take(hello, &mut cursor, 2)?);
        let body_len = usize::from(be16(take(hello, &mut cursor, 2)?));
        let body = take(hello, &mut cursor, body_len)?;
        if kind == 57 && tp.replace(body).is_some() {
            return Err("H3 ClientHello duplicate transport parameters refused".into());
        }
    }
    tp.ok_or_else(|| "H3 ClientHello transport parameters missing".into())
}

#[cfg(any(target_os = "linux", test))]
fn selected_initials(
    datagrams: &[Datagram],
    post: &SelectedPost,
    relay_port: u16,
) -> Result<(InitialPacket, InitialPacket, Vec<u8>), String> {
    let client = SocketAddr::new(IpAddr::V4(RELAY_IP), post.peer_port);
    let server = SocketAddr::new(IpAddr::V4(RELAY_IP), relay_port);
    let mut selected_client = None;
    let mut crypto = CryptoStream::new();
    let mut crypto_bytes = BTreeMap::new();
    for datagram in datagrams
        .iter()
        .filter(|packet| packet.source == client && packet.destination == server)
    {
        let Ok(initials) = decode_coalesced_client_initials(&datagram.payload) else {
            continue;
        };
        for initial in initials {
            if initial.dcid != post.dcid {
                continue;
            }
            if selected_client
                .as_ref()
                .is_some_and(|prior: &InitialPacket| prior.scid != initial.scid)
            {
                return Err("H3 selected client Initial source CID ambiguous".into());
            }
            for fragment in &initial.crypto_fragments {
                if fragment
                    .offset
                    .checked_add(fragment.data.len())
                    .is_none_or(|end| end > 64 * 1024)
                {
                    return Err("H3 selected ClientHello CRYPTO bound refused".into());
                }
                for (offset, byte) in fragment.data.iter().enumerate() {
                    if let Some(previous) = crypto_bytes.insert(fragment.offset + offset, *byte) {
                        if previous != *byte {
                            return Err("H3 selected ClientHello CRYPTO overlap ambiguous".into());
                        }
                    }
                }
            }
            crypto.push_packet(&initial);
            selected_client.get_or_insert(initial);
        }
    }
    let client_initial = selected_client.ok_or("H3 POST-bound client Initial missing")?;
    let hello = crypto
        .complete_message()
        .ok_or("H3 selected ClientHello CRYPTO stream incomplete")?
        .to_vec();
    let parsed = clienthello::parse(&hello).map_err(|_| "H3 ClientHello grammar refused")?;
    if !parsed.alpn.iter().any(|alpn| alpn == b"h3") {
        return Err("H3 selected ClientHello ALPN missing".into());
    }
    let mut selected_server = None;
    for datagram in datagrams
        .iter()
        .filter(|packet| packet.source == server && packet.destination == client)
    {
        let Ok(initial) =
            decode_server_initial(&datagram.payload, &post.dcid, &client_initial.scid)
        else {
            continue;
        };
        if selected_server
            .as_ref()
            .is_some_and(|prior: &InitialPacket| prior.scid != initial.scid)
        {
            return Err("H3 selected server Initial source CID ambiguous".into());
        }
        selected_server.get_or_insert(initial);
    }
    let server_initial = selected_server.ok_or("H3 authenticated server Initial missing")?;
    Ok((client_initial, server_initial, hello))
}

#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Copy)]
#[cfg(any(target_os = "linux", test))]
struct SuiteInput<'a> {
    datagrams: &'a [Datagram],
    post: &'a SelectedPost,
    relay_port: u16,
    client_initial: &'a InitialPacket,
    server_initial: &'a InitialPacket,
    hello: &'a [u8],
    keylog: &'a [u8],
    pcap: &'a [u8],
    post_bytes: &'a [u8],
    decoder_sha: &'a str,
}

#[cfg(any(target_os = "linux", test))]
fn try_suite(input: SuiteInput<'_>, suite: Suite) -> Result<Value, String> {
    let SuiteInput {
        datagrams,
        post,
        relay_port,
        client_initial,
        server_initial,
        hello,
        keylog,
        pcap,
        post_bytes,
        decoder_sha,
    } = input;
    let random = client_hello_random(hello).map_err(|_| "H3 selected random refused")?;
    let secrets = selected_keylog_secrets(keylog, &random, suite)
        .map_err(|_| "H3 selected traffic secrets refused")?;
    let client = SocketAddr::new(IpAddr::V4(RELAY_IP), post.peer_port);
    let server = SocketAddr::new(IpAddr::V4(RELAY_IP), relay_port);
    let mut flow = SelectedOneRttFlow::from_authenticated_initials(
        client_initial,
        server_initial,
        SelectedUdpTuple { client, server },
    )
    .map_err(|_| "H3 Initial CID/tuple binding refused")?;
    let mut client_streams = StreamReassembly::default();
    let mut server_streams = StreamReassembly::default();
    let mut client_packets = 0usize;
    let mut server_packets = 0usize;
    for packet in datagrams {
        let direction = if (packet.source, packet.destination) == (client, server) {
            PacketDirection::ClientToServer
        } else if (packet.source, packet.destination) == (server, client) {
            PacketDirection::ServerToClient
        } else {
            continue;
        };
        let Some(short) = final_short_packet(&packet.payload)
            .map_err(|_| "H3 selected QUIC datagram framing refused")?
        else {
            continue;
        };
        let secret = match direction {
            PacketDirection::ClientToServer => &secrets.client,
            PacketDirection::ServerToClient => &secrets.server,
        };
        let decoded = flow
            .decode(
                direction,
                packet.source,
                packet.destination,
                short,
                suite,
                secret,
            )
            .map_err(|_| "H3 selected 1-RTT AEAD/CID/tuple refused")?;
        let target = match direction {
            PacketDirection::ClientToServer => {
                client_packets += 1;
                &mut client_streams
            }
            PacketDirection::ServerToClient => {
                server_packets += 1;
                &mut server_streams
            }
        };
        for fragment in stream_fragments(&decoded.plaintext)
            .map_err(|_| "H3 authenticated STREAM grammar refused")?
        {
            target
                .push(&fragment)
                .map_err(|_| "H3 authenticated STREAM reassembly refused")?;
        }
    }
    if client_packets == 0 || server_packets == 0 {
        return Err("H3 selected bidirectional 1-RTT packets missing".into());
    }
    let witness = selected_h3_frame_witness(&client_streams, &server_streams, 32)
        .map_err(|_| "H3 selected POST/response FIN or control/QPACK missing")?;
    witness
        .verify_selected_post("/short")
        .map_err(|_| "H3 selected QPACK POST/status refused")?;
    if witness.request().body.as_slice() != [0; 32]
        || witness.response().body.as_slice() != [0x11; 32]
    {
        return Err("H3 selected lab body bytes refused".into());
    }
    let transport = unique_tp_body(hello)?;
    let settings = aegis_quic_boring::fingerprint::one_rtt_packet::h3_client_settings(
        witness.client_settings(),
    )
    .map_err(|_| "H3 client SETTINGS refused")?;
    Ok(json!({
        "schema": "aegis_h3_decoded_claim_v1",
        "qualified": false,
        "independently_verified": false,
        "capture_sha256": sha(pcap),
        "exchange_sha256": sha(post_bytes),
        "client_hello_sha256": sha(hello),
        "transport_parameters_sha256": sha(transport),
        "peer_port": post.peer_port,
        "dcid": hex::encode(&post.dcid),
        "decoder_artifact_sha256": decoder_sha,
        "tls_keylog_sha256": sha(keylog),
        "control_stream_sha256": sha(witness.client_settings()),
        "settings_frame_sha256": sha(settings),
        "qpack_encoder_stream_sha256": sha(witness.client_qpack_encoder()),
        "qpack_decoder_stream_sha256": sha(witness.client_qpack_decoder()),
    }))
}

#[cfg(any(target_os = "linux", test))]
fn decode_selected(
    pcap: &[u8],
    keylog: &[u8],
    post_bytes: &[u8],
    relay_port: u16,
    decoder_sha: &str,
) -> Result<Value, String> {
    if keylog.is_empty()
        || keylog.len() > MAX_KEYLOG
        || !(25..=MAX_PCAP).contains(&pcap.len())
        || relay_port == 0
        || decoder_sha.len() != 64
        || !decoder_sha.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err("H3 private input size or decoder identity refused".into());
    }
    let post = parse_post(post_bytes)?;
    if post.peer_port == relay_port {
        return Err("H3 selected peer/relay port collision".into());
    }
    let datagrams = parse_pcap(pcap)?;
    let (client, server, hello) = selected_initials(&datagrams, &post, relay_port)?;
    let mut accepted = None;
    for suite in [Suite::Aes128Gcm, Suite::Aes256Gcm, Suite::ChaCha20Poly1305] {
        if let Ok(claim) = try_suite(
            SuiteInput {
                datagrams: &datagrams,
                post: &post,
                relay_port,
                client_initial: &client,
                server_initial: &server,
                hello: &hello,
                keylog,
                pcap,
                post_bytes,
                decoder_sha,
            },
            suite,
        ) {
            if accepted.replace(claim).is_some() {
                return Err("H3 selected AEAD suite ambiguous".into());
            }
        }
    }
    accepted.ok_or_else(|| "H3 selected authenticated POST evidence incomplete".into())
}

#[cfg(target_os = "linux")]
mod custody {
    use super::*;
    use std::ffi::CString;
    use std::fs::{self, File};
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::{Component, Path};

    fn harden_secret_process() -> Result<(), String> {
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) } != 0 {
            return Err("H3 secret process core-limit refusal".into());
        }
        if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0
            || unsafe { libc::prctl(libc::PR_GET_DUMPABLE) } != 0
        {
            return Err("H3 secret process dumpability refusal".into());
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn test_secret_process_hardening() {
        harden_secret_process().unwrap();
        let mut limit = libc::rlimit {
            rlim_cur: 1,
            rlim_max: 1,
        };
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) }, 0);
        assert_eq!(limit.rlim_cur, 0);
        assert_eq!(limit.rlim_max, 0);
        assert_eq!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE) }, 0);
    }

    fn child(directory: &File, name: &str, flags: i32) -> Result<File, String> {
        let name = CString::new(name).map_err(|_| "H3 evidence filename refused")?;
        let fd = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                name.as_ptr(),
                flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err("H3 evidence nofollow open refused".into());
        }
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    fn root_directory(path: &Path) -> Result<File, String> {
        if !path.is_absolute() {
            return Err("H3 evidence path must be absolute".into());
        }
        let mut current = File::open("/").map_err(|_| "H3 evidence root unavailable")?;
        for component in path.components() {
            match component {
                Component::RootDir => continue,
                Component::Normal(name) => {
                    let name = name.to_str().ok_or("H3 evidence path encoding refused")?;
                    current = child(&current, name, libc::O_RDONLY | libc::O_DIRECTORY)?;
                    let meta = current
                        .metadata()
                        .map_err(|_| "H3 evidence ancestor metadata unavailable")?;
                    if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
                        return Err("H3 evidence ancestor owner/mode refused".into());
                    }
                }
                _ => return Err("H3 evidence path component refused".into()),
            }
        }
        Ok(current)
    }

    fn matched_file(
        directory: &File,
        name: &str,
        owner: u32,
        max: usize,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        let mut file = child(directory, name, libc::O_RDONLY | libc::O_NONBLOCK)?;
        let before = file
            .metadata()
            .map_err(|_| "H3 evidence metadata unavailable")?;
        if !before.is_file()
            || before.uid() != owner
            || before.mode() & 0o777 != 0o600
            || before.nlink() != 1
            || before.len() == 0
            || before.len() > max as u64
        {
            return Err("H3 evidence file custody refused".into());
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(before.len() as usize));
        (&mut file)
            .take(max as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| "H3 evidence read refused")?;
        let after = file
            .metadata()
            .map_err(|_| "H3 evidence metadata changed")?;
        let named = child(directory, name, libc::O_RDONLY | libc::O_NONBLOCK)?
            .metadata()
            .map_err(|_| "H3 evidence name changed")?;
        if bytes.len() as u64 != before.len()
            || before.dev() != after.dev()
            || before.ino() != after.ino()
            || before.mtime_nsec() != after.mtime_nsec()
            || before.mtime() != after.mtime()
            || before.dev() != named.dev()
            || before.ino() != named.ino()
            || after.len() != before.len()
            || after.uid() != owner
            || named.uid() != owner
            || after.mode() & 0o777 != 0o600
            || named.mode() & 0o777 != 0o600
            || after.nlink() != 1
            || named.nlink() != 1
        {
            return Err("H3 evidence held inode or snapshot changed".into());
        }
        Ok(bytes)
    }

    fn number(value: Option<&String>, label: &'static str) -> Result<u16, String> {
        value
            .and_then(|v| v.parse::<u16>().ok())
            .filter(|v| *v != 0)
            .ok_or_else(|| format!("H3 {label} refused"))
    }

    pub(super) fn run() -> Result<(), String> {
        if unsafe { libc::geteuid() } != 0 {
            return Err("H3 offline decoder requires root-held evidence".into());
        }
        harden_secret_process()?;
        let args: Vec<String> = std::env::args().collect();
        if args.len() != 7
            || args[1] != "--attempt-dir"
            || args[3] != "--server-uid"
            || args[5] != "--relay-port"
        {
            return Err("usage: aegis-h3-offline-decode --attempt-dir ABSOLUTE --server-uid UID --relay-port PORT".into());
        }
        let server_uid = args[4]
            .parse::<u32>()
            .ok()
            .filter(|uid| *uid >= 10000 && *uid != 0)
            .ok_or("H3 server UID refused")?;
        let relay_port = number(args.get(6), "relay port")?;
        let attempt = root_directory(Path::new(&args[2]))?;
        if attempt
            .metadata()
            .map_err(|_| "H3 attempt metadata unavailable")?
            .permissions()
            .mode()
            & 0o777
            != 0o711
        {
            return Err("H3 attempt directory mode refused".into());
        }
        let final_bytes = matched_file(&attempt, "final.json", 0, 16 * 1024)?;
        let final_row: Value =
            serde_json::from_slice(&final_bytes).map_err(|_| "H3 final receipt JSON refused")?;
        if final_row["status"] != "native_reference_observed"
            || final_row["qualified"] != false
            || final_row["release_gate"] != "H3CollectorNotQualified"
            || final_row["relay_port"].as_u64() != Some(u64::from(relay_port))
            || final_row["pcap_sha256"].as_str().is_none()
            || final_row["keylog_sha256"].as_str().is_none()
            || final_row.get("cleanup_failure").is_some()
            || final_row.get("watchdog_failure").is_some()
            || final_row.get("evidence_failure").is_some()
        {
            return Err("H3 final receipt does not attest drained unqualified attempt".into());
        }
        let server = child(&attempt, "server", libc::O_RDONLY | libc::O_DIRECTORY)?;
        let meta = server
            .metadata()
            .map_err(|_| "H3 server evidence directory unavailable")?;
        if !meta.is_dir() || meta.uid() != server_uid || meta.mode() & 0o777 != 0o700 {
            return Err("H3 server evidence directory custody refused".into());
        }
        let peer_port = final_row["server_post"]["peer_port"]
            .as_u64()
            .and_then(|v| u16::try_from(v).ok())
            .filter(|v| *v != 0)
            .ok_or("H3 final selected peer port refused")?;
        let selected_dcid = final_row["server_post"]["dcid"]
            .as_str()
            .filter(|dcid| {
                (2..=40).contains(&dcid.len())
                    && dcid.len() % 2 == 0
                    && dcid.bytes().all(|byte| byte.is_ascii_hexdigit())
            })
            .ok_or("H3 final selected DCID refused")?;
        let post_name = format!("h3-{selected_dcid}.json");
        let pcap = matched_file(&attempt, "capture.pcap", 0, MAX_PCAP)?;
        let keylog = matched_file(&server, "h3-keys.log", server_uid, MAX_KEYLOG)?;
        let post = matched_file(&server, &post_name, server_uid, MAX_POST)?;
        if final_row["pcap_sha256"].as_str() != Some(sha(&pcap).as_str())
            || final_row["keylog_sha256"].as_str() != Some(sha(&keylog).as_str())
            || !selected_dcid.eq_ignore_ascii_case(&hex::encode(parse_post(&post)?.dcid))
            || parse_post(&post)?.peer_port != peer_port
        {
            return Err("H3 held evidence differs from final receipt".into());
        }
        let executable =
            fs::read("/proc/self/exe").map_err(|_| "H3 decoder executable snapshot refused")?;
        let decoder_sha = sha(&executable);
        let claim = decode_selected(&pcap, &keylog, &post, relay_port, &decoder_sha)?;
        let body =
            serde_json::to_vec(&claim).map_err(|_| "H3 digest claim serialization refused")?;
        if body.len() > 8192 {
            return Err("H3 digest claim exceeds cap".into());
        }
        let mut output = child(
            &attempt,
            "decoded-h3-unqualified.json",
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        )?;
        output
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|_| "H3 output mode refused")?;
        output
            .write_all(&body)
            .and_then(|_| output.write_all(b"\n"))
            .and_then(|_| output.sync_all())
            .map_err(|_| "H3 private output write refused")?;
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn main() {
    if let Err(error) = custody::run() {
        eprintln!("{error}");
        std::process::exit(2);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("H3 offline decoder is Linux QA-only");
    std::process::exit(2);
}

#[cfg(test)]
#[path = "h3_offline_decode_tests.rs"]
mod tests;
