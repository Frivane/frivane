//! Immutable UDP views share held credentials, never reopen identity paths and
//! never change the selected carrier or loss ticket of existing TCP sessions.
use super::*;

impl PreparedCryptoInputs {
    pub(crate) fn udp_routing_enabled(&self) -> bool {
        self.policy
            .settings()
            .relay
            .carrier_program
            .as_ref()
            .is_some_and(|p| {
                p.routes
                    .iter()
                    .any(|r| r.channel == CarrierChannel::MasqueQuic)
            })
    }

    pub(crate) fn udp_view(&self, index: usize) -> io::Result<Arc<Self>> {
        if !matches!(
            self.channel_for(index)?,
            CarrierChannel::MasqueQuic | CarrierChannel::DirectH2 | CarrierChannel::OwnHttpsBridge
        ) {
            return Err(refused());
        }
        Ok(Arc::new(Self {
            policy: self.policy.clone(),
            fleet_evidence: self.fleet_evidence.clone(),
            inner: self.inner.clone(),
            carriers: self.carriers.clone(),
            endpoint_identity: self.endpoint_identity,
            pre_auth_fault: AtomicBool::new(false),
            udp_only: true,
            selected: index,
            ticket: None,
            shaping: Mutex::new(
                self.shaping
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone(),
            ),
            bridge: self.bridge.clone(),
            web_credential: self.web_credential.clone(),
            quic: self.quic.clone(),
            #[cfg(feature = "enrolled-quic")]
            refreshes: Default::default(),
            #[cfg(feature = "sfu-media-vp8")]
            sfu_media: self.sfu_media.clone(),
        }))
    }

    pub(crate) fn udp_channel(&self, index: usize) -> io::Result<CarrierChannel> {
        self.channel_for(index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        app_group::CapturedAppGroupInputs, bound_relay_policy::BoundRelayPolicy,
        test_fixture::ReadyTree,
    };

    #[test]
    fn udp_carrier_fault_cannot_reselect_or_mark_the_tcp_owner_lost() {
        let tree = ReadyTree::pooled_amended(
            "127.0.0.1:443".parse().unwrap(),
            &["127.0.0.1:444".parse().unwrap()],
            |profile| {
                profile["carrier_program"] = serde_json::json!({"routes":[
                    {"channel":"masque_quic","endpoint_index":1},
                    {"channel":"direct_h2","endpoint_index":0}
                ]});
            },
        );
        let mut captured = CapturedAppGroupInputs::capture_test_root(tree.root()).unwrap();
        let policy = BoundRelayPolicy::capture(&mut captured).unwrap();
        let payload = captured.captured_crypto_payload().unwrap();
        let mut tcp = PreparedCryptoInputs::from_snapshot(policy, payload).unwrap();
        let plan = tcp.carrier_plan(crate::carrier_network::current()).unwrap();
        // Held indexes follow signed route order: QUIC at 0, H2 at 1.
        let ticket = plan.ticket(1).unwrap();
        ticket.opened();
        tcp.select_carrier(1, Some(ticket.clone())).unwrap();
        let udp = tcp.udp_view(0).unwrap();
        assert_eq!(tcp.selected_channel().unwrap(), CarrierChannel::DirectH2);
        assert_eq!(udp.selected_channel().unwrap(), CarrierChannel::MasqueQuic);
        udp.carrier_fault(crate::carrier_failover::dial_signal(true));
        udp.carrier_fault(crate::carrier_failover::dial_signal(true));
        assert!(udp.pre_auth_fault());
        assert!(PreparedCryptoInputs::udp_retryable_error(
            &udp.dial_refusal(true)
        ));
        assert!(!PreparedCryptoInputs::udp_retryable_error(
            &udp.dial_refusal(false)
        ));
        let cert = anyhow::Error::new(tokio_rustls::rustls::Error::InvalidCertificate(
            tokio_rustls::rustls::CertificateError::UnknownIssuer,
        ));
        assert!(!PreparedCryptoInputs::udp_retryable_error(
            &udp.outer_dial_refusal(&cert)
        ));

        assert!(!tcp.carrier_failed());
        assert!(!ticket.lost());
        assert_eq!(tcp.selected_channel().unwrap(), CarrierChannel::DirectH2);
        assert_eq!(udp.selected_channel().unwrap(), CarrierChannel::MasqueQuic);
        assert!(Arc::ptr_eq(&tcp.policy, &udp.policy));
        assert!(Arc::ptr_eq(&tcp.carriers, &udp.carriers));
        let fallback = tcp.udp_view(1).unwrap();
        assert_eq!(
            fallback.selected_channel().unwrap(),
            CarrierChannel::DirectH2
        );
    }

    #[test]
    fn udp_view_shares_the_fleet_authentication_latch() {
        let tree = ReadyTree::pooled_amended(
            "127.0.0.1:443".parse().unwrap(),
            &["127.0.0.1:444".parse().unwrap()],
            |profile| {
                profile["carrier_program"] = serde_json::json!({"routes":[
                    {"channel":"masque_quic","endpoint_index":1},
                    {"channel":"direct_h2","endpoint_index":0}
                ]});
            },
        );
        let mut captured = CapturedAppGroupInputs::capture_test_root(tree.root()).unwrap();
        let policy = BoundRelayPolicy::capture(&mut captured).unwrap();
        let payload = captured.captured_crypto_payload().unwrap();
        let mut prepared = PreparedCryptoInputs::from_snapshot(policy, payload).unwrap();
        let evidence = Arc::new(crate::own_fleet::AttemptEvidence::default());
        prepared.fleet_evidence = Some(evidence.clone());
        let udp = prepared.udp_view(0).unwrap();
        let held = udp.fleet_evidence.as_ref().unwrap();
        assert!(Arc::ptr_eq(&evidence, held));
        assert!(!evidence.authenticated());
        held.mark_authenticated();
        assert!(prepared.fleet_evidence.as_ref().unwrap().authenticated());
    }
}
