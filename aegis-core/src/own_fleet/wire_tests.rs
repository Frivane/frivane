use super::*;
use crate::secure_channel::policy_ack::{self, ChannelRequest, PolicyAckRequest};
use tokio::io::AsyncWriteExt;

#[tokio::test]
async fn fleet_request_is_targetless_and_old_ack_is_unchanged() {
    let mut bytes = Vec::new();
    policy_ack::write_request(&mut bytes, &PolicyAckRequest::fleet())
        .await
        .unwrap();
    let ChannelRequest::PolicyAck(request) = policy_ack::read_request(&mut bytes.as_slice())
        .await
        .unwrap()
    else {
        panic!("fleet request must have no target");
    };
    assert!(request.requests_fleet());
    assert!(!request.refreshes());
    assert!(!PolicyAckRequest::new().requests_fleet());
    assert!(!PolicyAckRequest::refresh_stream().requests_fleet());
}

#[tokio::test]
async fn fleet_reply_is_exact_and_bounded_before_allocation() {
    let mut bytes = Vec::new();
    write(&mut bytes, b"synthetic signed envelope")
        .await
        .unwrap();
    assert_eq!(
        read(&mut bytes.as_slice()).await.unwrap(),
        b"synthetic signed envelope"
    );
    let mut oversized = Vec::new();
    oversized
        .write_u32((crate::own_fleet::MAX_DOCUMENT_BYTES + 1) as u32)
        .await
        .unwrap();
    assert!(read(&mut oversized.as_slice()).await.is_err());
    assert!(write(&mut Vec::new(), &[]).await.is_err());
    assert!(write(
        &mut Vec::new(),
        &vec![0; crate::own_fleet::MAX_DOCUMENT_BYTES + 1]
    )
    .await
    .is_err());
    let mut truncated = &bytes[..bytes.len() - 1];
    assert!(read(&mut truncated).await.is_err());
}
