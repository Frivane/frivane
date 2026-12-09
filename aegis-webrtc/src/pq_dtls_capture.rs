//! Capture only public DTLS key-exchange identifiers on owned UDP sockets.
use crate::*;
use std::sync::{Arc, Mutex};
use tokio::{net::UdpSocket, time::Instant};

struct SignalingProxy {
    broker: OwnedBroker,
    port: u16,
}

#[async_trait::async_trait]
impl Signaling for SignalingProxy {
    async fn exchange(
        &self,
        request: SignalingRequest,
        deadline: Instant,
    ) -> Result<SignalingReply> {
        let mut reply = self.broker.exchange(request, deadline).await?;
        let signal = match &mut reply {
            SignalingReply::Offer { signal, .. } | SignalingReply::Answer(signal) => Some(signal),
            _ => None,
        };
        if let Some(signal) = signal {
            let mut sdp = String::new();
            for line in signal.sdp.lines() {
                if line.starts_with("a=candidate:") {
                    let mut fields: Vec<String> =
                        line.split_whitespace().map(str::to_owned).collect();
                    assert!(fields.len() >= 8);
                    fields[5] = self.port.to_string();
                    sdp.push_str(&fields.join(" "));
                } else {
                    sdp.push_str(line);
                }
                sdp.push_str("\r\n");
            }
            signal.sdp = sdp;
        }
        Ok(reply)
    }
}

pub(super) struct Capture {
    groups: Arc<Mutex<Vec<u16>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Capture {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn u24(bytes: &[u8]) -> usize {
    (usize::from(bytes[0]) << 16) | (usize::from(bytes[1]) << 8) | usize::from(bytes[2])
}

fn server_groups(mut packet: &[u8]) -> Vec<u16> {
    let mut groups = Vec::new();
    while packet.len() >= 13 {
        let len = usize::from(u16::from_be_bytes([packet[11], packet[12]]));
        let Some(record) = packet.get(13..13 + len) else {
            break;
        };
        if packet[0] == 22 && packet[3..5] == [0, 0] {
            let mut handshake = record;
            while handshake.len() >= 12 {
                let fragment = u24(&handshake[9..12]);
                let Some(body) = handshake.get(12..12 + fragment) else {
                    break;
                };
                if handshake[0] == 12 && handshake[6..9] == [0, 0, 0] && body.len() >= 3 {
                    assert_eq!(body[0], 3, "named_curve ServerKeyExchange");
                    groups.push(u16::from_be_bytes([body[1], body[2]]));
                }
                handshake = &handshake[12 + fragment..];
            }
        }
        packet = &packet[13 + len..];
    }
    groups
}

impl Capture {
    pub(super) fn server_key_exchange_groups(&self) -> Vec<u16> {
        let mut groups = self.groups.lock().unwrap().clone();
        // DTLS may retransmit its public flight.
        groups.sort_unstable();
        groups.dedup();
        groups
    }
}

pub(super) async fn pair() -> (WebRtcStream, WebRtcStream, Capture) {
    let proxy = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = proxy.local_addr().unwrap().port();
    let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (client_addr, server_addr) = (c.local_addr().unwrap(), s.local_addr().unwrap());
    drop((c, s));
    let mut client = CarrierConfig::loopback();
    let mut server = CarrierConfig::loopback();
    client.bind = client_addr;
    server.bind = server_addr;
    let groups = Arc::new(Mutex::new(Vec::new()));
    let observed = groups.clone();
    let task = tokio::spawn(async move {
        let mut packet = vec![0; 65535];
        while let Ok((len, from)) = proxy.recv_from(&mut packet).await {
            let to = if from == client_addr {
                server_addr
            } else {
                assert_eq!(from, server_addr);
                client_addr
            };
            observed
                .lock()
                .unwrap()
                .extend(server_groups(&packet[..len]));
            proxy.send_to(&packet[..len], to).await.unwrap();
        }
    });
    let capture = Capture { groups, task };
    let client_key = AdmissionKey::from_bytes([1; 32]).unwrap();
    let server_key = AdmissionKey::from_bytes([2; 32]).unwrap();
    let signaling = Arc::new(SignalingProxy {
        broker: OwnedBroker::new(
            client_key.clone(),
            server_key.clone(),
            BrokerLimits::default(),
        )
        .unwrap(),
        port,
    });
    let (client, server) = tokio::join!(
        connect(client, signaling.clone(), client_key, Cancellation::new()),
        accept(server, signaling, server_key, Cancellation::new())
    );
    (client.unwrap(), server.unwrap(), capture)
}
