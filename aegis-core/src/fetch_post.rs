//! Signed, finite browser-fetch POST envelope. This is not an authorization
//! capability: callers must admit the signed route before reading a credential
//! or opening a socket. Inner device TLS remains the authorization owner.
use serde::{Deserialize, Serialize};
use std::io;

pub const FETCH_HEADER_NAMES: [&str; 13] = [
    "sec-ch-ua-platform",
    "user-agent",
    "sec-ch-ua",
    "content-type",
    "sec-ch-ua-mobile",
    "accept",
    "origin",
    "sec-fetch-site",
    "sec-fetch-mode",
    "sec-fetch-dest",
    "accept-encoding",
    "accept-language",
    "priority",
];
pub const MAX_FETCH_BODY: usize = 64 * 1024;

/// Public values from an independently reviewed Chrome capture. No fabricated
/// defaults; the complete template and its measurement digest are signed in
/// the public carrier declaration. Unknown versions fail before any effect.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FetchPostContract {
    pub version: u8,
    pub browser_profile_id: String,
    pub measurement_sha256: String,
    pub headers: Vec<(String, String)>,
}

fn refused() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "fetch POST contract refused")
}

impl FetchPostContract {
    pub fn validate(&self) -> io::Result<()> {
        let digest = |s: &str| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        };
        if self.version != 1
            || !digest(&self.measurement_sha256)
            || self.browser_profile_id.len() > 160
            || !self.browser_profile_id.starts_with("chrome-")
            || !self
                .browser_profile_id
                .rsplit_once('-')
                .is_some_and(|(_, d)| digest(d))
            || self.headers.len() != FETCH_HEADER_NAMES.len()
        {
            return Err(refused());
        }
        let mut total = 0usize;
        for ((name, value), expected) in self.headers.iter().zip(FETCH_HEADER_NAMES) {
            total = total.saturating_add(value.len());
            if name != expected
                || value.len() > 1024
                || total > 8192
                || http::HeaderValue::from_str(value).is_err()
            {
                return Err(refused());
            }
        }
        if self.value("content-type") != Some("text/plain")
            || self.value("sec-ch-ua-mobile") != Some("?0")
            || self.value("sec-fetch-mode") != Some("cors")
            || self.value("sec-fetch-dest") != Some("empty")
        {
            return Err(refused());
        }
        Ok(())
    }

    pub fn value(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    pub fn request(
        &self,
        authority: &str,
        path: &str,
        body_len: usize,
    ) -> io::Result<http::Request<()>> {
        self.validate()?;
        if !crate::https_bridge::valid_authority(authority)
            || !crate::https_bridge::valid_path(path)
            || body_len > MAX_FETCH_BODY
        {
            return Err(refused());
        }
        let mut request = http::Request::builder()
            .method("POST")
            .uri(format!("https://{authority}{path}"))
            .header("content-length", body_len);
        for (name, value) in &self.headers {
            request = request.header(name.as_str(), value.as_str());
        }
        request.body(()).map_err(|_| refused())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> FetchPostContract {
        let values = [
            "\"Linux\"",
            "Mozilla/5.0 fixture",
            "\"Chromium\";v=\"157\"",
            "text/plain",
            "?0",
            "*/*",
            "null",
            "cross-site",
            "cors",
            "empty",
            "gzip, deflate, br, zstd",
            "en-US,en;q=0.9",
            "u=1, i",
        ];
        FetchPostContract {
            version: 1,
            browser_profile_id: format!("chrome-157.0.8103.38-{}", "a".repeat(64)),
            measurement_sha256: "b".repeat(64),
            headers: FETCH_HEADER_NAMES
                .iter()
                .zip(values)
                .map(|(n, v)| (n.to_string(), v.to_string()))
                .collect(),
        }
    }

    #[test]
    fn finite_fetch_has_exact_order_length_and_no_grpc_headers() {
        let contract = fixture();
        let request = contract.request("localhost", "/fetch", 121).unwrap();
        assert_eq!(request.method(), http::Method::POST);
        assert_eq!(request.uri().to_string(), "https://localhost/fetch");
        assert_eq!(request.headers()["content-length"], "121");
        assert_eq!(request.headers()["content-type"], "text/plain");
        assert!(!request.headers().contains_key("te"));
        let actual: Vec<_> = request.headers().keys().map(|n| n.as_str()).collect();
        let expected: Vec<_> = std::iter::once("content-length")
            .chain(FETCH_HEADER_NAMES)
            .collect();
        assert_eq!(actual, expected);
    }

    #[test]
    fn unknown_or_partial_contract_refuses_before_request() {
        let mut contract = fixture();
        contract.version = 2;
        assert!(contract.validate().is_err());
        let mut contract = fixture();
        contract.headers.pop();
        assert!(contract.validate().is_err());
        let mut contract = fixture();
        contract.headers[3].1 = "application/grpc".into();
        assert!(contract.validate().is_err());
    }
}
