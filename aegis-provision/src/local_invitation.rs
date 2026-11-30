//! No bearer invitation is sent to or returned by the management SSH channel.
use crate::error::{ErrorCode, ProvisionError};
use crate::secret::SecretString;
use crate::text::Lang;
use ring::rand::SecureRandom;
use sha2::{Digest, Sha256};

pub(super) struct LocalInvitation {
    token: SecretString,
    digest: String,
}

impl LocalInvitation {
    pub fn new(lang: Lang) -> Result<Self, ProvisionError> {
        let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
        ring::rand::SystemRandom::new()
            .fill(&mut bytes[..])
            .map_err(|_| ProvisionError::new(ErrorCode::Internal, "invitation randomness", lang))?;
        let token = SecretString::new(hex::encode(&bytes[..]));
        let digest = hex::encode(Sha256::digest(token.expose().as_bytes()));
        Ok(Self { token, digest })
    }

    pub fn attach(&self, body: &mut serde_json::Value) {
        body["invitation_sha256"] = self.digest.clone().into();
    }

    /// Receipt used when the server stored this hash and then reported the
    /// registry timer, without copying any other remote text.
    pub(super) fn registered_ack(&self) -> serde_json::Value {
        serde_json::json!({"ok": true, "invitation_sha256": self.digest})
    }

    pub fn finish(
        self,
        response: &serde_json::Value,
        lang: Lang,
    ) -> Result<SecretString, ProvisionError> {
        if response.get("invitation").is_some()
            || response["invitation_sha256"].as_str() != Some(self.digest.as_str())
        {
            return Err(ProvisionError::new(
                ErrorCode::RemoteFailed,
                "hash-only invitation acknowledgement required",
                lang,
            ));
        }
        Ok(self.token)
    }
}

#[cfg(test)]
#[path = "local_invitation_tests.rs"]
mod tests;
