//! The diagnostic v2 handshake uses its own authenticated version information.
//! It does not advertise compatible switching or change the v1 Chrome recipe.
pub(super) fn transport_parameters(encoded: &[u8]) -> Result<Vec<u8>, crate::Error> {
    let mut params = super::chrome_transport::parse(encoded)
        .ok_or(crate::Error::Ssl("malformed QUIC transport parameters"))?;
    let mut information = Vec::with_capacity(8);
    information.extend_from_slice(&quinn_proto::version::V2.to_be_bytes());
    information.extend_from_slice(&quinn_proto::version::V2.to_be_bytes());
    let entry = params
        .iter_mut()
        .find(|(id, _)| *id == 0x11)
        .ok_or(crate::Error::Ssl("missing QUIC version information"))?;
    entry.1 = information;
    Ok(super::chrome_transport::encode(&params))
}
