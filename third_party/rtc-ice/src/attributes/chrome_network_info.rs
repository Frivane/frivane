//! Chrome's `GOOG-NETWORK-INFO` STUN attribute (`0xC057`).
//!
//! Chrome 157 puts it on every Binding request, immediately after `USERNAME`.
//! The captured value is network id 1 and cost 0.

use crypto::RTCCrypto;
use shared::error::*;
use stun::attributes::{ATTR_USERNAME, AttrType};
use stun::fingerprint::FINGERPRINT;
use stun::integrity::MessageIntegrity;
use stun::message::*;
use stun::textattrs::*;

use super::control::{AttrControlled, AttrControlling};
use super::priority::PriorityAttr;
use super::use_candidate::UseCandidateAttr;

/// Chrome's attribute type for `GOOG-NETWORK-INFO`.
pub(crate) const GOOG_NETWORK_INFO: AttrType = AttrType(0xC057);
const NETWORK_INFO: [u8; 4] = [0x00, 0x01, 0x00, 0x00];

struct GoogNetworkInfo;

impl Setter for GoogNetworkInfo {
    fn add_to(&self, message: &mut Message) -> Result<()> {
        message.add(GOOG_NETWORK_INFO, &NETWORK_INFO);
        Ok(())
    }
}

/// Binding request in Chrome's attribute order.
///
/// Controlling checks include `USE-CANDIDATE` after `ICE-CONTROLLING`
/// (aggressive nomination). Controlled checks omit it.
pub(crate) fn chrome_binding_request(
    username: String,
    tie_breaker: u64,
    controlling: bool,
    use_candidate: bool,
    priority: u32,
    password: String,
    crypto: &dyn RTCCrypto,
) -> Result<Message> {
    let mut message = Message::new();
    let mut setters: Vec<Box<dyn Setter>> = vec![
        Box::new(BINDING_REQUEST),
        Box::new(TransactionId::new()),
        Box::new(Username::new(ATTR_USERNAME, username)),
        Box::new(GoogNetworkInfo),
    ];
    if controlling {
        setters.push(Box::new(AttrControlling(tie_breaker)));
        if use_candidate {
            setters.push(Box::<UseCandidateAttr>::default());
        }
    } else {
        setters.push(Box::new(AttrControlled(tie_breaker)));
    }
    setters.push(Box::new(PriorityAttr(priority)));
    setters.push(Box::new(
        MessageIntegrity::new_short_term_integrity_with_provider(password, crypto),
    ));
    setters.push(Box::new(FINGERPRINT));
    message.build(&setters)?;
    Ok(message)
}

/// Attribute types in wire order, excluding the message header.
pub(crate) fn attribute_types(message: &Message) -> Vec<u16> {
    let raw = message.raw.as_slice();
    let mut types = Vec::new();
    let mut index = 20;
    let end = 20 + message.length as usize;
    while index + 4 <= end && index + 4 <= raw.len() {
        let attr = u16::from_be_bytes([raw[index], raw[index + 1]]);
        let len = u16::from_be_bytes([raw[index + 2], raw[index + 3]]) as usize;
        types.push(attr);
        index += 4 + ((len + 3) & !3);
    }
    types
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn chrome_binding_attribute_order_and_network_info() {
        let provider = crypto::default_provider().expect("provider");
        let controlling = chrome_binding_request(
            "abcd:wxyz".into(),
            0x1122_3344_5566_7788,
            true,
            true,
            1_853_824_767,
            "password-is-twenty-four".into(),
            provider.crypto(),
        )
        .expect("controlling");
        assert_eq!(
            attribute_types(&controlling),
            vec![0x0006, 0xC057, 0x802A, 0x0025, 0x0024, 0x0008, 0x8028]
        );
        let controlled = chrome_binding_request(
            "abcd:wxyz".into(),
            1,
            false,
            false,
            1,
            "password-is-twenty-four".into(),
            provider.crypto(),
        )
        .expect("controlled");
        assert_eq!(
            attribute_types(&controlled),
            vec![0x0006, 0xC057, 0x8029, 0x0024, 0x0008, 0x8028]
        );
    }
}
