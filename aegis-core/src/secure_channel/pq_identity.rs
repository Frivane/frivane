//! Experimental second authentication step on a fresh inner mTLS stream.
//! Pass ownership before application I/O. Any failure drops the stream.
//! Keep the existing authorization lease and deadline around this exchange.
use crate::group_devices::{spki_sha256, Role};
use crate::mldsa65::{self, Domain, Mldsa65KeyPair, PUBLIC_KEY_LEN, SIGNATURE_LEN};
use crate::owner_center::{OwnerCenter, OwnerPublic, OwnerSignature, ED25519_SIGNATURE_LEN};
use rustls::{CommonState, HandshakeKind, ProtocolVersion};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_rustls::{client, server};

const LABEL: &[u8] = b"EXPORTER-AEGIS-INNER-IDENTITY-V1";
const ED: &[u8] = b"AEGIS-INNER-BINDING-ED25519-V1\0";
const PQ: &[u8] = b"AEGIS-INNER-BINDING-MLDSA65-V1\0";
const PROOF: &[u8] = b"AEGIS-INNER-PROOF-MLDSA65-V1\0";
const ED_END: usize = PUBLIC_KEY_LEN + ED25519_SIGNATURE_LEN;
const CERT_END: usize = ED_END + SIGNATURE_LEN;
const FRAME: usize = CERT_END + SIGNATURE_LEN;
const ACCEPTED: u8 = 1;

fn refused() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "inner identity proof rejected",
    )
}

fn domain(value: &'static [u8]) -> io::Result<Domain<'static>> {
    Domain::new(value).map_err(|_| refused())
}

fn binding(role: Role, spki: &[u8; 32], public: &[u8]) -> Vec<u8> {
    let code = match role {
        Role::Device => 1,
        Role::Server => 2,
    };
    [&[code][..], spki, public].concat()
}

/// Issue offline after validating the approved role, classical SPKI and
/// endpoint-generated public key. The group authority never needs the secret.
pub fn issue(
    center: &OwnerCenter,
    role: Role,
    spki: &[u8; 32],
    public: &[u8; PUBLIC_KEY_LEN],
) -> io::Result<OwnerSignature> {
    center
        .sign(domain(ED)?, domain(PQ)?, &binding(role, spki, public))
        .map_err(|_| refused())
}

/// Local key and detached certificate. The authority is pinned independently.
pub struct Identity {
    pub key: Mldsa65KeyPair,
    pub certificate: OwnerSignature,
    pub authority: OwnerPublic,
}

fn peer_spki(state: &CommonState) -> io::Result<[u8; 32]> {
    super::kx_floor_gate::Gate::default().check(state)?;
    if state.protocol_version() != Some(ProtocolVersion::TLSv1_3)
        || !matches!(
            state.handshake_kind(),
            Some(HandshakeKind::Full | HandshakeKind::FullWithHelloRetryRequest)
        )
    {
        return Err(refused());
    }
    let leaf = state
        .peer_certificates()
        .and_then(|chain| chain.first())
        .ok_or_else(refused)?;
    spki_sha256(leaf).map_err(|_| refused())
}

impl Identity {
    fn frame(&self, channel: &[u8; 32], initiator: bool) -> io::Result<Vec<u8>> {
        let mut frame = Vec::with_capacity(FRAME);
        frame.extend_from_slice(&self.key.public_key().map_err(|_| refused())?);
        frame.extend_from_slice(&self.certificate.ed25519);
        frame.extend_from_slice(self.certificate.mldsa65.as_slice());
        let message = [&[u8::from(initiator)][..], channel, &frame].concat();
        let signature = self
            .key
            .sign(domain(PROOF)?, &message)
            .map_err(|_| refused())?;
        frame.extend_from_slice(&signature);
        Ok(frame)
    }

    fn verify(
        &self,
        frame: &[u8],
        channel: &[u8; 32],
        initiator: bool,
        role: Role,
        spki: &[u8; 32],
    ) -> io::Result<()> {
        if frame.len() != FRAME {
            return Err(refused());
        }
        let public = &frame[..PUBLIC_KEY_LEN];
        let certificate = OwnerSignature {
            ed25519: frame[PUBLIC_KEY_LEN..ED_END]
                .try_into()
                .map_err(|_| refused())?,
            mldsa65: Box::new(frame[ED_END..CERT_END].try_into().map_err(|_| refused())?),
        };
        certificate
            .verify(
                &self.authority,
                domain(ED)?,
                domain(PQ)?,
                &binding(role, spki, public),
            )
            .map_err(|_| refused())?;
        let message = [&[u8::from(initiator)][..], channel, &frame[..CERT_END]].concat();
        mldsa65::verify(public, domain(PROOF)?, &message, &frame[CERT_END..]).map_err(|_| refused())
    }

    /// The responder proves its server identity before the initiator discloses its proof.
    pub async fn connect<S>(
        &self,
        mut tls: client::TlsStream<S>,
    ) -> io::Result<client::TlsStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let state = tls.get_ref().1;
        let peer = peer_spki(state)?;
        let channel = state
            .export_keying_material([0; 32], LABEL, Some(b""))
            .map_err(|_| refused())?;
        let mut frame = vec![0; FRAME];
        tls.read_exact(&mut frame).await?;
        self.verify(&frame, &channel, false, Role::Server, &peer)?;
        tls.write_all(&self.frame(&channel, true)?).await?;
        tls.flush().await?;
        if tls.read_u8().await? != ACCEPTED {
            return Err(refused());
        }
        Ok(tls)
    }

    /// Choose the peer role from local policy, never from the wire.
    pub async fn accept<S>(
        &self,
        mut tls: server::TlsStream<S>,
        role: Role,
    ) -> io::Result<server::TlsStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let state = tls.get_ref().1;
        let peer = peer_spki(state)?;
        let channel = state
            .export_keying_material([0; 32], LABEL, Some(b""))
            .map_err(|_| refused())?;
        tls.write_all(&self.frame(&channel, false)?).await?;
        tls.flush().await?;
        let mut frame = vec![0; FRAME];
        tls.read_exact(&mut frame).await?;
        self.verify(&frame, &channel, true, role, &peer)?;
        tls.write_u8(ACCEPTED).await?;
        tls.flush().await?;
        Ok(tls)
    }
}

#[cfg(test)]
#[path = "pq_identity_tests.rs"]
mod tests;
