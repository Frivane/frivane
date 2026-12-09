//! One-shot signed-list reply. The request uses fleet_servers version 1;
//! authorization is identical, the old 1 KiB ACK response stays unchanged.
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub async fn read<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<Vec<u8>> {
    let length = stream.read_u32().await? as usize;
    if !(1..=super::MAX_DOCUMENT_BYTES).contains(&length) {
        return Err(io::Error::other("fleet reply exceeds bound"));
    }
    let mut bytes = vec![0; length];
    stream.read_exact(&mut bytes).await?;
    Ok(bytes)
}

pub async fn write<S: AsyncWrite + Unpin>(stream: &mut S, bytes: &[u8]) -> io::Result<()> {
    if bytes.is_empty() || bytes.len() > super::MAX_DOCUMENT_BYTES {
        return Err(io::Error::other("fleet reply exceeds bound"));
    }
    stream.write_u32(bytes.len() as u32).await?;
    stream.write_all(bytes).await?;
    stream.flush().await
}

#[cfg(test)]
#[path = "wire_tests.rs"]
mod tests;
