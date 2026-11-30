//! Picture-loss feedback for the publisher.
//!
//! Inbound RTCP stops at the end of the interceptor chain unless a packet is
//! marked for the application. NACK is answered by the responder already in
//! the default chain. PLI and FIR are not: only the encoder can answer them,
//! by repeating the dependency structure on the next keyframe.

use rtc::interceptor::{Attribute, Interceptor, Packet, StreamInfo, TaggedPacket};
use rtc::rtcp::payload_feedbacks::full_intra_request::FullIntraRequest;
use rtc::rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication;
use rtc::sansio::Protocol;
use rtc::shared::error::Error;
use std::collections::VecDeque;
use std::time::Instant;

/// Last in the chain, after the NACK responder has seen the same compound
/// packet. Keyframe requests are marked for [`crate::sfu_peer::SfuMediaPeer`];
/// every other inbound RTCP packet stops here.
#[derive(Default)]
pub(crate) struct PictureLossForwarder {
    read_queue: VecDeque<TaggedPacket>,
    write_queue: VecDeque<TaggedPacket>,
}

fn is_keyframe_request(packet: &dyn rtc::rtcp::Packet) -> bool {
    let payload = packet.as_any();
    payload.is::<PictureLossIndication>() || payload.is::<FullIntraRequest>()
}

impl Protocol<TaggedPacket, TaggedPacket, ()> for PictureLossForwarder {
    type Rout = TaggedPacket;
    type Wout = TaggedPacket;
    type Eout = ();
    type Error = Error;
    type Time = Instant;

    fn handle_read(&mut self, mut msg: TaggedPacket) -> Result<(), Self::Error> {
        if let Packet::Rtcp(packets) = &msg.message.packet {
            let requests: Vec<Box<dyn rtc::rtcp::Packet>> = packets
                .iter()
                .filter(|packet| is_keyframe_request(packet.as_ref()))
                .cloned()
                .collect();
            if requests.is_empty() {
                return Ok(());
            }
            msg.message.packet = Packet::Rtcp(requests);
            msg.message.add(Attribute::DeliverToApplication);
        }
        self.read_queue.push_back(msg);
        Ok(())
    }

    fn poll_read(&mut self) -> Option<Self::Rout> {
        self.read_queue.pop_front()
    }

    fn handle_write(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
        self.write_queue.push_back(msg);
        Ok(())
    }

    fn poll_write(&mut self) -> Option<Self::Wout> {
        self.write_queue.pop_front()
    }
}

impl Interceptor for PictureLossForwarder {
    fn bind_local_stream(&mut self, _info: &StreamInfo) {}
    fn unbind_local_stream(&mut self, _info: &StreamInfo) {}
    fn bind_remote_stream(&mut self, _info: &StreamInfo) {}
    fn unbind_remote_stream(&mut self, _info: &StreamInfo) {}
}

/// Which PLI and FIR packets still need a keyframe from `ssrc`.
///
/// A FIR retransmission keeps its sequence number (RFC 5104). A new request
/// changes it. PLI has no sequence, so each one counts.
#[derive(Debug)]
pub(crate) struct PictureLossState {
    ssrc: u32,
    last_fir: Option<u8>,
}

impl PictureLossState {
    pub(crate) fn new(ssrc: u32) -> Self {
        Self {
            ssrc,
            last_fir: None,
        }
    }

    pub(crate) fn observe(&mut self, packets: &[Box<dyn rtc::rtcp::Packet>]) -> bool {
        let mut refresh = false;
        for packet in packets {
            if let Some(pli) = packet.as_any().downcast_ref::<PictureLossIndication>() {
                if self.addresses(pli.media_ssrc) {
                    refresh = true;
                }
            }
            if let Some(fir) = packet.as_any().downcast_ref::<FullIntraRequest>() {
                for entry in &fir.fir {
                    if self.addresses(entry.ssrc) && self.fir_is_new(entry.sequence_number) {
                        refresh = true;
                    }
                }
            }
        }
        refresh
    }

    fn addresses(&self, ssrc: u32) -> bool {
        ssrc == 0 || ssrc == self.ssrc
    }

    fn fir_is_new(&mut self, sequence: u8) -> bool {
        if self.last_fir == Some(sequence) {
            return false;
        }
        self.last_fir = Some(sequence);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtc::interceptor::{AttributedPacket, Registry, Slot};
    use rtc::rtcp::payload_feedbacks::full_intra_request::FirEntry;
    use rtc::rtcp::receiver_report::ReceiverReport;
    use rtc::shared::TransportContext;

    fn tagged(packets: Vec<Box<dyn rtc::rtcp::Packet>>) -> TaggedPacket {
        TaggedPacket {
            now: Instant::now(),
            transport: TransportContext::default(),
            message: AttributedPacket::new(Packet::Rtcp(packets)),
        }
    }

    #[test]
    fn forwarder_delivers_pli_and_fir_and_stops_other_rtcp() {
        let mut chain = Registry::new()
            .with(Slot::from(14_000), PictureLossForwarder::default())
            .build();
        chain
            .handle_read(tagged(vec![Box::new(ReceiverReport::default())]))
            .unwrap();
        assert!(chain.poll_read().is_none());

        chain
            .handle_read(tagged(vec![
                Box::new(ReceiverReport::default()),
                Box::new(PictureLossIndication {
                    sender_ssrc: 1,
                    media_ssrc: 9,
                }),
            ]))
            .unwrap();
        let delivered = chain.poll_read().expect("pli");
        let Packet::Rtcp(packets) = &delivered.message.packet else {
            panic!("rtcp");
        };
        assert_eq!(packets.len(), 1);
        assert!(packets[0].as_any().is::<PictureLossIndication>());
        assert!(delivered.message.has(&Attribute::DeliverToApplication));
        assert!(chain.poll_read().is_none());

        chain
            .handle_read(tagged(vec![Box::new(FullIntraRequest {
                sender_ssrc: 1,
                media_ssrc: 9,
                fir: vec![FirEntry {
                    ssrc: 9,
                    sequence_number: 3,
                }],
            })]))
            .unwrap();
        let delivered = chain.poll_read().expect("fir");
        let Packet::Rtcp(packets) = &delivered.message.packet else {
            panic!("rtcp");
        };
        assert!(packets[0].as_any().is::<FullIntraRequest>());
    }

    #[test]
    fn picture_loss_state_honors_pli_and_a_new_fir_sequence() {
        let mut state = PictureLossState::new(9);
        assert!(state.observe(&[Box::new(PictureLossIndication {
            sender_ssrc: 1,
            media_ssrc: 9,
        })]));
        assert!(!state.observe(&[Box::new(PictureLossIndication {
            sender_ssrc: 1,
            media_ssrc: 4,
        })]));
        let fir = |sequence| {
            Box::new(FullIntraRequest {
                sender_ssrc: 1,
                media_ssrc: 9,
                fir: vec![FirEntry {
                    ssrc: 9,
                    sequence_number: sequence,
                }],
            }) as Box<dyn rtc::rtcp::Packet>
        };
        assert!(state.observe(&[fir(1)]));
        assert!(
            !state.observe(&[fir(1)]),
            "a retransmitted FIR is the same request"
        );
        assert!(state.observe(&[fir(2)]));
    }
}
