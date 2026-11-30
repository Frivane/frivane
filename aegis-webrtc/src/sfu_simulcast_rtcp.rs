//! Структурный publisher RTCP helper, без I/O и без captured timing targets.
//! CNAME задаёт caller явно: пустой CNAME в t33 — inference, не decrypted truth.
use crate::{Error, Result};
use std::time::Duration;

#[derive(Clone, Copy, Default)]
struct Counts {
    packets: u32,
    octets: u32,
    sent: bool,
}

#[derive(Clone, Copy)]
struct Rrtr {
    lrr: u32,
    received: Duration,
    pending: [bool; 3],
}

pub struct CandidatePublisherRtcp {
    primary: [u32; 3],
    rrtr_sender: u32,
    counts: [Counts; 3],
    rrtr: Option<Rrtr>,
}

impl CandidatePublisherRtcp {
    pub fn new(primary: [u32; 3], rrtr_sender: u32) -> Result<Self> {
        if primary.contains(&0)
            || rrtr_sender == 0
            || primary.contains(&rrtr_sender)
            || primary[0] == primary[1]
            || primary[0] == primary[2]
            || primary[1] == primary[2]
        {
            return Err(Error::Configuration);
        }
        Ok(Self {
            primary,
            rrtr_sender,
            counts: [Counts::default(); 3],
            rrtr: None,
        })
    }

    pub fn note_primary(&mut self, ssrc: u32, payload_octets: usize) -> Result<()> {
        let i = self
            .primary
            .iter()
            .position(|value| *value == ssrc)
            .ok_or(Error::Channel)?;
        if !(1..=1200).contains(&payload_octets) {
            return Err(Error::Channel);
        }
        self.counts[i].packets = self.counts[i].packets.wrapping_add(1);
        self.counts[i].octets = self.counts[i].octets.wrapping_add(payload_octets as u32);
        self.counts[i].sent = true;
        Ok(())
    }

    /// Только authenticated plaintext single XR RRTR. В t33 sender=rtx.f,
    /// но числовой SSRC — session allocation, не копия захваченного значения.
    pub fn observe_rrtr(&mut self, raw: &[u8], now: Duration) -> Result<()> {
        if raw.len() != 20
            || raw[..4] != [0x80, 207, 0, 4]
            || raw[8..12] != [4, 0, 0, 2]
            || u32::from_be_bytes(raw[4..8].try_into().map_err(|_| Error::Channel)?)
                != self.rrtr_sender
        {
            return Err(Error::Channel);
        }
        let ntp = u64::from_be_bytes(raw[12..20].try_into().map_err(|_| Error::Channel)?);
        self.rrtr = Some(Rrtr {
            lrr: (ntp >> 16) as u32,
            received: now,
            pending: [true; 3],
        });
        Ok(())
    }

    /// NTP/RTP correlation и момент отправки принадлежат actual capture clock
    /// caller-а. Не подставляет last RTP timestamp как timestamp текущего NTP.
    /// Один ответ DLRR на новый RRTR для каждого primary; ratio/interval не target.
    pub fn compound_report(
        &mut self,
        ssrc: u32,
        ntp: u64,
        rtp_at_ntp: u32,
        now: Duration,
        explicit_cname: &str,
    ) -> Result<Vec<u8>> {
        let i = self
            .primary
            .iter()
            .position(|value| *value == ssrc)
            .ok_or(Error::Channel)?;
        if !self.counts[i].sent || explicit_cname.len() > 255 {
            return Err(Error::Channel);
        }
        let mut out = vec![0x80, 200, 0, 6];
        out.extend_from_slice(&ssrc.to_be_bytes());
        out.extend_from_slice(&ntp.to_be_bytes());
        out.extend_from_slice(&rtp_at_ntp.to_be_bytes());
        out.extend_from_slice(&self.counts[i].packets.to_be_bytes());
        out.extend_from_slice(&self.counts[i].octets.to_be_bytes());
        let mut sdes = vec![0x81, 202, 0, 0];
        sdes.extend_from_slice(&ssrc.to_be_bytes());
        sdes.push(1);
        sdes.push(explicit_cname.len() as u8);
        sdes.extend_from_slice(explicit_cname.as_bytes());
        sdes.push(0);
        while !sdes.len().is_multiple_of(4) {
            sdes.push(0);
        }
        let words = (sdes.len() / 4 - 1) as u16;
        sdes[2..4].copy_from_slice(&words.to_be_bytes());
        out.extend_from_slice(&sdes);
        if let Some(rrtr) = self.rrtr.as_mut().filter(|row| row.pending[i]) {
            let elapsed = now.checked_sub(rrtr.received).ok_or(Error::Channel)?;
            let units = elapsed
                .as_nanos()
                .checked_mul(65536)
                .ok_or(Error::Channel)?
                / 1_000_000_000;
            let delay = u32::try_from(units).map_err(|_| Error::Channel)?;
            out.extend_from_slice(&[0x80, 207, 0, 5]);
            out.extend_from_slice(&ssrc.to_be_bytes());
            out.extend_from_slice(&[5, 0, 0, 3]);
            out.extend_from_slice(&self.rrtr_sender.to_be_bytes());
            out.extend_from_slice(&rrtr.lrr.to_be_bytes());
            out.extend_from_slice(&delay.to_be_bytes());
            rrtr.pending[i] = false;
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t33_sr_sdes_and_conditional_dlrr_shape_with_real_payload_counters() {
        let mut state = CandidatePublisherRtcp::new([11, 22, 33], 66).unwrap();
        assert!(state.compound_report(11, 1, 0, Duration::ZERO, "").is_err());
        state.note_primary(11, 100).unwrap();
        state.note_primary(11, 200).unwrap();
        assert!(state.note_primary(66, 100).is_err()); // RTX не primary SR counters.
        let report = state
            .compound_report(11, 0x123456789abcdef0, 9000, Duration::from_secs(2), "")
            .unwrap();
        assert_eq!(report.len(), 40);
        assert_eq!(&report[..4], &[0x80, 200, 0, 6]);
        assert_eq!(&report[20..28], &[0, 0, 0, 2, 0, 0, 1, 44]);
        assert_eq!(&report[28..32], &[0x81, 202, 0, 2]);
        assert_eq!(&report[36..40], &[1, 0, 0, 0]);
        let mut rrtr = vec![0x80, 207, 0, 4];
        rrtr.extend_from_slice(&66u32.to_be_bytes());
        rrtr.extend_from_slice(&[4, 0, 0, 2]);
        rrtr.extend_from_slice(&0x123456789abcdef0u64.to_be_bytes());
        state.observe_rrtr(&rrtr, Duration::from_secs(1)).unwrap();
        let reply = state
            .compound_report(11, 2, 18000, Duration::from_secs(2), "")
            .unwrap();
        assert_eq!(reply.len(), 64);
        assert_eq!(&reply[40..44], &[0x80, 207, 0, 5]);
        assert_eq!(
            &reply[52..64],
            &[0, 0, 0, 66, 0x56, 0x78, 0x9a, 0xbc, 0, 1, 0, 0]
        );
        assert_eq!(
            state
                .compound_report(11, 3, 27000, Duration::from_secs(3), "")
                .unwrap()
                .len(),
            40
        );
    }

    #[test]
    fn t33_rtcp_refuses_foreign_or_truncated_rrtr_and_nonmonotonic_delay() {
        let mut state = CandidatePublisherRtcp::new([11, 22, 33], 66).unwrap();
        for data in [&[][..], &[0x80, 207, 0, 4][..], &[0u8; 20][..]] {
            assert!(state.observe_rrtr(data, Duration::ZERO).is_err());
        }
        let mut rrtr = vec![0x80, 207, 0, 4];
        rrtr.extend_from_slice(&66u32.to_be_bytes());
        rrtr.extend_from_slice(&[4, 0, 0, 2]);
        rrtr.extend_from_slice(&[0; 8]);
        state.observe_rrtr(&rrtr, Duration::from_secs(2)).unwrap();
        state.note_primary(11, 1).unwrap();
        assert!(state
            .compound_report(11, 1, 0, Duration::from_secs(1), "")
            .is_err());
        assert!(state
            .compound_report(11, 1, 0, Duration::from_secs(3), &"x".repeat(256))
            .is_err());
        assert_eq!(
            state
                .compound_report(11, 1, 0, Duration::from_secs(3), "")
                .unwrap()
                .len(),
            64
        );
    }
}
