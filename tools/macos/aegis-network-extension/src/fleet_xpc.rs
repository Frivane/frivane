//! Bounded authenticated fleet mutations, using the existing identity approval.
use super::*;
const KEY: &CStr = c"fleet";

pub(super) fn payload(message: XpcObject) -> Result<Vec<u8>, &'static str> {
    if unsafe { xpc_dictionary_get_count(message) } != 3 {
        return Err("envelope_shape");
    }
    let (bytes, length) = data_value(message, KEY).ok_or("fleet_payload_missing")?;
    if length == 0 || length > crate::own_fleet::exchange::MAX_REQUEST {
        return Err("fleet_payload_oversized");
    }
    // SAFETY: data_value returned a live XPC data buffer of length bytes.
    let bytes = unsafe { std::slice::from_raw_parts(bytes, length) }.to_vec();
    crate::own_fleet::exchange::decode(&bytes).map_err(|_| "fleet_request_refused")?;
    Ok(bytes)
}

pub fn query_provider_fleet(
    payload: &[u8],
    approval: IdentityApproval,
) -> Result<Value, &'static str> {
    crate::own_fleet::exchange::decode(payload).map_err(|_| "fleet_request_refused")?;
    let connection = client_connection()?;
    let endpoint = NativeConnection(connection.as_ptr());
    if endpoint.require_peer(PROVIDER_PEER_REQUIREMENT) != 0 {
        return Err(refuse(&endpoint));
    }
    endpoint.set_handler(false);
    endpoint.resume();
    let frame = encode_request(Verb::Fleet);
    let reply = endpoint
        .exchange_entries(&[
            (FRAME_KEY, &frame),
            (AUTHORIZATION_KEY, approval.external_form()),
            (KEY, payload),
        ])
        .and_then(|bytes| decode_reply(&bytes, Verb::Fleet));
    endpoint.cancel();
    approval.spend();
    match reply? {
        Reply::Fleet(report) => Ok(report),
        Reply::Refused(_) => Err("fleet_provider_refused"),
        _ => Err("reply_verb_mismatch"),
    }
}

pub(super) fn phase_idle(phase: Option<SessionPhase>) -> bool {
    matches!(phase, None | Some(SessionPhase::Joined))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn an_unjoined_or_unwound_session_never_permits_a_fleet_mutation() {
        for phase in [
            SessionPhase::Constructing,
            SessionPhase::Ready,
            SessionPhase::Sealed,
        ] {
            assert!(!phase_idle(Some(phase)));
        }
        assert!(phase_idle(None));
        assert!(phase_idle(Some(SessionPhase::Joined)));
    }
}
