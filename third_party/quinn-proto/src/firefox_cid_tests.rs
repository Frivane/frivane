//! Explicit client CID capacity, including the implicit initial CID.
use super::{
    tests::{cid, initial_cid},
    *,
};

#[test]
fn firefox_cid_boundaries() {
    for (enabled, limit) in [(false, 5), (true, 8)] {
        let mut q = CidQueue::new_client(initial_cid(), enabled);
        for seq in 1..limit {
            assert_eq!(q.insert(cid(seq, 0)), Ok(None));
        }
        assert_eq!(q.insert(cid(limit, 0)), Err(InsertError::ExceedsLimit));
        assert_eq!(q.iter().count(), limit as usize);
        for seq in 1..limit {
            assert_eq!(q.next().unwrap().1, seq - 1..seq);
        }
        assert!(q.next().is_none());
    }
}

#[test]
fn firefox_cid_wrap_and_retire() {
    for (enabled, limit) in [(false, 5), (true, 8)] {
        let mut q = CidQueue::new_client(initial_cid(), enabled);
        for seq in 1..limit {
            q.insert(cid(seq, 0)).unwrap();
        }
        q.next().unwrap();
        assert_eq!(q.insert(cid(limit, 0)), Ok(None));
        assert_eq!(q.insert(cid(limit + 1, 0)), Err(InsertError::ExceedsLimit));
        assert_eq!(
            q.insert(cid(1_000_000, 1_000_000)).unwrap().unwrap().0,
            1..1 + limit
        );
        assert_eq!(q.active_seq(), 1_000_000);
        assert_eq!(q.insert(cid(0, 0)), Err(InsertError::Retired));
        assert!(q.next().is_none());
    }
}

#[test]
fn firefox_cid_default_memory() {
    let q = CidQueue::new_client(initial_cid(), false);
    assert_eq!(q.buffer.len(), 5);
    assert!(matches!(&q.buffer, CidBuffer::Inline(_)));
    // Even when the optional code is compiled, the inline default retains
    // the upstream queue's object size. Only an explicit opt-in allocates.
    #[allow(dead_code)]
    struct UpstreamQueue {
        buffer: [Option<CidData>; 5],
        cursor: usize,
        offset: u64,
    }
    assert_eq!(
        std::mem::size_of::<CidQueue>(),
        std::mem::size_of::<UpstreamQueue>()
    );
}

#[test]
fn firefox_cid_advertised_limit_and_server_inertness() {
    use crate::cid_generator::RandomConnectionIdGenerator;
    use crate::transport_parameters::TransportParameters;
    use crate::{EndpointConfig, ServerConfig, TransportConfig};
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let server = ServerConfig::with_single_cert(
        vec![cert.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
    )
    .unwrap();
    for enabled in [false, true] {
        let mut config = TransportConfig::default();
        config.firefox_active_connection_id_limit(enabled);
        for server_config in [None, Some(&server)] {
            for cid_len in [0, 3] {
                let params = TransportParameters::new(
                    &config,
                    &EndpointConfig::default(),
                    &RandomConnectionIdGenerator::new(cid_len),
                    initial_cid(),
                    server_config,
                    &mut rand::rng(),
                );
                let limit = if cid_len == 0 {
                    2
                } else if enabled && server_config.is_none() {
                    8
                } else {
                    5
                };
                assert_eq!(params.active_connection_id_limit.into_inner(), limit);
            }
        }
    }
}
