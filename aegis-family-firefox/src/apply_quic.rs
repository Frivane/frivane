//! Firefox transport settings and serialization over the actual Quinn state.
//! Flow-control and ACK values must already agree; only representation,
//! reserved versions and passive extension bytes are supplied here.
use aegis_browser_profile::{stack_patches_satisfied, Param, QuicPlan, VersionSlot};
use quinn_proto::{EndpointConfig, RandomConnectionIdGenerator, TransportConfig, VarInt};

#[derive(Clone, Debug)]
pub struct AppliedQuic(QuicPlan);

impl AppliedQuic {
    pub fn new(plan: QuicPlan) -> Result<Self, &'static str> {
        crate::quic::validate(&plan.transport, &plan.initial)
            .map_err(|_| "invalid Firefox QUIC plan")?;
        let mut required = plan.required_stack_patches.clone();
        required.retain(|name| name != "AEGIS-PATCH:quinn-proto/firefox-initial");
        let tls = aegis_browser_profile::TlsPlan {
            hello: plan.hello.clone(),
            transport: aegis_browser_profile::Transport::Quic,
            carrier_alpn_h2: Vec::new(),
            carrier_alpn_http11: Vec::new(),
            required_stack_patches: required,
        };
        crate::apply::AppliedTls::new(tls)?;
        if !stack_patches_satisfied(
            &plan.required_stack_patches,
            &[
                "AEGIS-PATCH:aws-lc/ech-grease-params",
                "AEGIS-PATCH:aws-lc/delegated-credentials",
                "AEGIS-PATCH:aws-lc/extension-order",
                "AEGIS-PATCH:aws-lc/key-share-groups",
                "AEGIS-PATCH:quinn-proto/firefox-initial",
            ],
        ) {
            return Err("linked QUIC stack lacks required Firefox capability");
        }
        let t = &plan.transport;
        if t.extra.len() != 1
            || t.extra[0].0 != 0x1d
            || !t.extra[0].1.is_empty()
            || t.version_information
                .as_ref()
                .map(|v| v.available.as_slice())
                != Some(&[VersionSlot::Grease, VersionSlot::V2, VersionSlot::V1])
            || !matches!(t.max_idle_timeout_ms, Param::Value(30000))
            || t.initial_max_data != 25165824
            || [
                t.initial_max_stream_data_bidi_local,
                t.initial_max_stream_data_bidi_remote,
                t.initial_max_stream_data_uni,
            ] != [12582912, 1048576, 1048576]
            || !matches!(t.initial_max_streams_bidi, Param::Value(100))
            || !matches!(t.initial_max_streams_uni, Param::Value(100))
            || !matches!(&t.min_ack_delay, Param::Value(m) if m.micros == 1000)
        {
            return Err("unsupported Firefox QUIC transport recipe");
        }
        let this = Self(plan);
        this.transport_config()?;
        Ok(this)
    }

    pub fn plan(&self) -> &QuicPlan {
        &self.0
    }

    pub fn transport_config(&self) -> Result<TransportConfig, &'static str> {
        let t = &self.0.transport;
        let v = |n| VarInt::from_u64(n).map_err(|_| "Firefox QUIC integer out of range");
        let value = |p: &Param<u64>| match p {
            Param::Value(n) => Ok(*n),
            _ => Err("missing Firefox QUIC parameter"),
        };
        let mut config = TransportConfig::default();
        config.receive_window(v(t.initial_max_data)?);
        config.max_concurrent_bidi_streams(v(value(&t.initial_max_streams_bidi)?)?);
        config.max_concurrent_uni_streams(v(value(&t.initial_max_streams_uni)?)?);
        config.max_idle_timeout(Some(v(value(&t.max_idle_timeout_ms)?)?.into()));
        config.firefox_receive_limits(
            20,
            [
                v(t.initial_max_stream_data_bidi_local)?,
                v(t.initial_max_stream_data_bidi_remote)?,
                v(t.initial_max_stream_data_uni)?,
            ],
        )?;
        config.firefox_active_connection_id_limit(true);
        config.datagram_receive_buffer_size(Some(65535));
        config.initial_mtu(1252);
        Ok(config)
    }

    pub fn endpoint_config(&self) -> EndpointConfig {
        let mut endpoint = EndpointConfig::default();
        // Omission of max_udp_payload_size promises QUIC's implicit 65527,
        // so the receive buffer must support that ceiling as well.
        endpoint
            .max_udp_payload_size(65527)
            .expect("QUIC default packet ceiling");
        endpoint.grease_quic_bit(false);
        endpoint.cid_generator(|| Box::new(RandomConnectionIdGenerator::new(3)));
        endpoint
    }

    /// Refuse a stock or overridden configuration before its ClientHello is
    /// emitted. The source CID is preserved, rather than replayed from a capture.
    pub fn parameters(&self, encoded: &[u8]) -> Result<Vec<u8>, &'static str> {
        let mut params = super::quic_parameters::parse(encoded)?;
        let t = &self.0.transport;
        for (id, expected) in [
            (1, value(&t.max_idle_timeout_ms)?),
            (4, t.initial_max_data),
            (5, t.initial_max_stream_data_bidi_local),
            (6, t.initial_max_stream_data_bidi_remote),
            (7, t.initial_max_stream_data_uni),
            (8, value(&t.initial_max_streams_bidi)?),
            (9, value(&t.initial_max_streams_uni)?),
            (11, 20),
            (14, 8),
            (32, 65535),
            (0xff04de1b, 1000),
        ] {
            let raw = params
                .remove(&id)
                .ok_or("required Quinn parameter absent")?;
            if super::quic_parameters::integer(&raw)? != expected {
                return Err("Quinn state contradicts Firefox plan");
            }
        }
        let cid = params
            .remove(&15)
            .filter(|cid| cid.len() == 3)
            .ok_or("Firefox source CID must be three bytes")?;
        // Omission and an explicit protocol-default ceiling are equivalent.
        if params
            .remove(&3)
            .as_deref()
            .map(super::quic_parameters::integer)
            .transpose()?
            .unwrap_or(65527)
            != 65527
        {
            return Err("Quinn receive packet ceiling contradicts Firefox omission");
        }
        // Reserved parameters have no negotiated semantics.
        params.retain(|id, _| *id % 31 != 27);
        if !params.is_empty() {
            return Err("unexpected Quinn transport parameter");
        }
        let grease = crate::bindings::random_version()?;
        let mut version = 1u32.to_be_bytes().to_vec();
        for n in [grease, 0x6b3343cf, 1] {
            version.extend(n.to_be_bytes());
        }
        let mut out = Vec::new();
        for (id, n) in [
            (1, value(&t.max_idle_timeout_ms)?),
            (4, t.initial_max_data),
            (5, t.initial_max_stream_data_bidi_local),
            (6, t.initial_max_stream_data_bidi_remote),
            (7, t.initial_max_stream_data_uni),
            (8, value(&t.initial_max_streams_bidi)?),
            (9, value(&t.initial_max_streams_uni)?),
            (11, 20),
            (14, 8),
        ] {
            super::quic_parameters::append(&mut out, id, &super::quic_parameters::varint(n));
        }
        for (id, raw) in [
            (15, cid),
            (17, version),
            (29, Vec::new()),
            (0xff02de1a, super::quic_parameters::varint(1000)),
            (32, super::quic_parameters::varint(65535)),
        ] {
            super::quic_parameters::append(&mut out, id, &raw);
        }
        Ok(out)
    }
}

fn value(p: &Param<u64>) -> Result<u64, &'static str> {
    match p {
        Param::Value(n) => Ok(*n),
        _ => Err("missing Firefox QUIC parameter"),
    }
}
