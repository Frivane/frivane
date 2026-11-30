//! Controlled, application-owned loopback fixtures, never an installed VPN test.
//! The response is qualified by an exact echo, not by TCP connect or send.
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Debug)]
pub struct Sample {
    pub response: bool,
    pub elapsed_us: u64,
    pub delivered_bytes: u64,
}

/// A fresh private listener per dial avoids port-reuse races on outage trials.
/// Unavailable means accept-and-close without an application response. Every
/// socket belongs to this fixture; there is no arbitrary target or native egress.
pub async fn probe(respond: bool) -> Result<Sample, std::io::Error> {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let address = listener.local_addr()?;
    let start = Instant::now();
    let exchange = async {
        let client = async {
            let mut socket = TcpStream::connect(address).await?;
            socket.write_all(&[0x5a; 256]).await?;
            let mut reply = [0; 256];
            socket.read_exact(&mut reply).await?;
            Ok::<bool, std::io::Error>(reply == [0x5a; 256])
        };
        let server = async {
            let (mut socket, _) = listener.accept().await?;
            if respond {
                let mut bytes = [0; 256];
                socket.read_exact(&mut bytes).await?;
                socket.write_all(&bytes).await?;
            }
            Ok::<(), std::io::Error>(())
        };
        let (client, server) = tokio::join!(client, server);
        server?;
        Ok::<bool, std::io::Error>(client.unwrap_or(false))
    };
    // Dropping the timed-out future closes both ends; no detached workers.
    let response = tokio::time::timeout(Duration::from_millis(250), exchange)
        .await
        .unwrap_or(Ok(false))?;
    Ok(Sample {
        response,
        elapsed_us: start.elapsed().as_micros().max(1) as u64,
        delivered_bytes: if response { 256 } else { 0 },
    })
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn connect_without_response_is_not_delivery_and_listener_recovers() {
        let failed = super::probe(false).await.unwrap();
        assert!(!failed.response);
        assert_eq!(failed.delivered_bytes, 0);
        let recovered = super::probe(true).await.unwrap();
        assert!(recovered.response);
        assert_eq!(recovered.delivered_bytes, 256);
    }
}
