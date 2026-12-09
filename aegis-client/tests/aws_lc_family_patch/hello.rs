//! Raw AWS-LC endpoints over memory BIOs and a small ClientHello reader.

use aws_lc_sys as ssl;
use std::ffi::{c_int, CString};

const SSL_ERROR_WANT_READ: c_int = 2;
const TLS1_2_VERSION: u16 = 0x0303;
const TLS1_3_VERSION: u16 = 0x0304;
/// `EVP_PKEY_EC` (`NID_X9_62_id_ecPublicKey`).
const EVP_PKEY_EC: c_int = 408;
pub(super) const SSL_R_WRONG_CURVE: c_int = 243;

#[allow(non_snake_case)]
extern "C" {
    /// AEGIS-PATCH-5 (`encrypted_client_hello.cc`).
    pub(super) fn AEGIS_SSL_set_ech_grease_params(
        ssl: *mut ssl::SSL,
        aead_mode: c_int,
        payload_len: usize,
    ) -> c_int;
    /// Firefox A2 (`extensions.cc`).
    pub(super) fn AEGIS_SSL_set_delegated_credential_schemes(
        ssl: *mut ssl::SSL,
        schemes: *const u16,
        count: usize,
    ) -> c_int;
    /// Firefox A3 (`extensions.cc`).
    pub(super) fn AEGIS_SSL_set_extension_order(
        ssl: *mut ssl::SSL,
        mode: c_int,
        types: *const u16,
        count: usize,
    ) -> c_int;
    /// Firefox A4 (`extensions.cc`, `ssl_key_share.cc`, `tls13_client.cc`).
    pub(super) fn AEGIS_SSL_set_key_share_groups(
        ssl: *mut ssl::SSL,
        groups: *const u16,
        count: usize,
        share_x25519: c_int,
    ) -> c_int;
}

/// Client context switches. `Default` is a plain TLS 1.2-1.3 client with
/// GREASE, permutation and ECH GREASE off and AWS-LC's default groups.
#[derive(Clone, Default)]
pub(super) struct Client {
    pub(super) grease: bool,
    pub(super) permute: bool,
    pub(super) ech_grease: bool,
    pub(super) max_tls12: bool,
    pub(super) groups: Option<&'static str>,
    pub(super) sni: Option<&'static str>,
}

/// Server switches: the groups it accepts, TLS 1.2 only instead of TLS 1.3
/// only, and a fixed (DER certificate, PKCS#8 key) identity instead of a
/// fresh one.
pub(super) struct Server<'a> {
    pub(super) groups: &'a str,
    pub(super) max_tls12: bool,
    pub(super) identity: Option<(&'a [u8], &'a [u8])>,
}

impl<'a> Server<'a> {
    pub(super) fn new(groups: &'a str) -> Self {
        Self {
            groups,
            max_tls12: false,
            identity: None,
        }
    }
}

/// One SSL with its context and both memory BIOs; freed on drop.
pub(super) struct Endpoint {
    ctx: *mut ssl::SSL_CTX,
    pub(super) ssl: *mut ssl::SSL,
    input: *mut ssl::BIO,
    output: *mut ssl::BIO,
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        // SAFETY: both were allocated by this endpoint; SSL_free also frees
        // the BIOs it owns, and the context outlives its SSL.
        unsafe {
            ssl::SSL_free(self.ssl);
            ssl::SSL_CTX_free(self.ctx);
        }
    }
}

/// What one `SSL_do_handshake` call left behind.
pub(super) struct Step {
    pub(super) output: Vec<u8>,
    /// `Ok(true)` handshake done, `Ok(false)` wants input, `Err` the
    /// library reason codes of a failure.
    pub(super) result: Result<bool, Vec<c_int>>,
}

fn new_context(client: Option<&Client>) -> *mut ssl::SSL_CTX {
    ssl::init();
    // SAFETY: a fresh context; every setter takes a valid pointer.
    unsafe {
        let ctx = ssl::SSL_CTX_new(ssl::TLS_method());
        assert!(!ctx.is_null(), "SSL_CTX_new");
        let tls12 = client.is_some_and(|client| client.max_tls12);
        let min = if client.is_some() {
            TLS1_2_VERSION
        } else {
            TLS1_3_VERSION
        };
        let max = if tls12 {
            TLS1_2_VERSION
        } else {
            TLS1_3_VERSION
        };
        assert_eq!(ssl::SSL_CTX_set_min_proto_version(ctx, min), 1);
        assert_eq!(ssl::SSL_CTX_set_max_proto_version(ctx, max), 1);
        if let Some(client) = client {
            ssl::SSL_CTX_set_grease_enabled(ctx, c_int::from(client.grease));
            ssl::SSL_CTX_set_permute_extensions(ctx, c_int::from(client.permute));
            if let Some(groups) = client.groups {
                set_groups(ctx, groups);
            }
        }
        ctx
    }
}

fn set_groups(ctx: *mut ssl::SSL_CTX, groups: &str) {
    let list = CString::new(groups).unwrap();
    // SAFETY: a live context and a NUL-terminated list.
    let set = unsafe { ssl::SSL_CTX_set1_groups_list(ctx, list.as_ptr()) };
    assert_eq!(set, 1, "groups {groups}");
}

impl Endpoint {
    fn attach(ctx: *mut ssl::SSL_CTX) -> Self {
        // SAFETY: `ctx` is live; the BIOs are handed to the SSL, which then
        // owns them, and this endpoint keeps only borrowed pointers.
        unsafe {
            let ssl = ssl::SSL_new(ctx);
            assert!(!ssl.is_null(), "SSL_new");
            let input = ssl::BIO_new(ssl::BIO_s_mem());
            let output = ssl::BIO_new(ssl::BIO_s_mem());
            assert!(!input.is_null() && !output.is_null(), "memory BIOs");
            // An empty input BIO is "retry later", never EOF.
            ssl::BIO_ctrl(
                input,
                ssl::BIO_C_SET_BUF_MEM_EOF_RETURN,
                -1,
                std::ptr::null_mut(),
            );
            ssl::SSL_set_bio(ssl, input, output);
            Self {
                ctx,
                ssl,
                input,
                output,
            }
        }
    }

    /// A client; `setup` runs on the SSL before its first ClientHello.
    pub(super) fn client(client: &Client, setup: impl FnOnce(*mut ssl::SSL)) -> Self {
        let endpoint = Self::attach(new_context(Some(client)));
        // SAFETY: the SSL is live; the name is NUL-terminated.
        unsafe {
            if client.ech_grease {
                ssl::SSL_set_enable_ech_grease(endpoint.ssl, 1);
            }
            if let Some(name) = client.sni {
                let host = CString::new(name).unwrap();
                assert_eq!(
                    ssl::SSL_set_tlsext_host_name(endpoint.ssl, host.as_ptr()),
                    1
                );
            }
        }
        setup(endpoint.ssl);
        // SAFETY: the SSL is live.
        unsafe { ssl::SSL_set_connect_state(endpoint.ssl) };
        endpoint
    }

    /// A TLS 1.3-only server with a fresh self-signed ECDSA P-256 identity
    /// that accepts only `groups`.
    pub(super) fn server(groups: &str) -> Self {
        Self::server_with(&Server::new(groups), |_| {}, |_| {})
    }

    /// A server per `spec`; `ctx_setup` runs on its context before the SSL
    /// exists, `ssl_setup` on the SSL before the first read.
    pub(super) fn server_with(
        spec: &Server,
        ctx_setup: impl FnOnce(*mut ssl::SSL_CTX),
        ssl_setup: impl FnOnce(*mut ssl::SSL),
    ) -> Self {
        let (cert, key) = match spec.identity {
            Some((cert, key)) => (cert.to_vec(), key.to_vec()),
            None => {
                let certified =
                    rcgen::generate_simple_self_signed(vec!["relay.test".into()]).unwrap();
                (
                    certified.cert.der().to_vec(),
                    certified.key_pair.serialize_der(),
                )
            }
        };
        let ctx = new_context(None);
        set_groups(ctx, spec.groups);
        if spec.max_tls12 {
            // SAFETY: a live context.
            unsafe {
                assert_eq!(ssl::SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION), 1);
                assert_eq!(ssl::SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION), 1);
            }
        }
        // SAFETY: a live context and DER buffers that outlive the calls.
        unsafe {
            assert_eq!(
                ssl::SSL_CTX_use_certificate_ASN1(ctx, cert.len(), cert.as_ptr()),
                1
            );
            assert_eq!(
                ssl::SSL_CTX_use_PrivateKey_ASN1(EVP_PKEY_EC, ctx, key.as_ptr(), key.len()),
                1
            );
        }
        ctx_setup(ctx);
        let endpoint = Self::attach(ctx);
        ssl_setup(endpoint.ssl);
        // SAFETY: the SSL is live.
        unsafe { ssl::SSL_set_accept_state(endpoint.ssl) };
        endpoint
    }

    pub(super) fn feed(&self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        // SAFETY: the input BIO is owned by the live SSL.
        let written =
            unsafe { ssl::BIO_write(self.input, bytes.as_ptr().cast(), bytes.len() as c_int) };
        assert_eq!(written as usize, bytes.len(), "memory BIO write");
    }

    fn drain(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            // SAFETY: the output BIO is owned by the live SSL.
            let read = unsafe {
                ssl::BIO_read(self.output, chunk.as_mut_ptr().cast(), chunk.len() as c_int)
            };
            if read <= 0 {
                return out;
            }
            out.extend_from_slice(&chunk[..read as usize]);
        }
    }

    pub(super) fn step(&self) -> Step {
        // SAFETY: the SSL is live; the error queue is this thread's.
        let result = unsafe {
            ssl::ERR_clear_error();
            let rc = ssl::SSL_do_handshake(self.ssl);
            if rc == 1 {
                Ok(true)
            } else if ssl::SSL_get_error(self.ssl, rc) == SSL_ERROR_WANT_READ {
                Ok(false)
            } else {
                let mut reasons = Vec::new();
                loop {
                    let packed = ssl::ERR_get_error();
                    if packed == 0 {
                        break;
                    }
                    reasons.push(ssl::ERR_GET_REASON(packed as u32));
                }
                Err(reasons)
            }
        };
        Step {
            output: self.drain(),
            result,
        }
    }
}

/// The first flight of a fresh client: one ClientHello.
pub(super) fn first_hello(client: &Client, setup: impl FnOnce(*mut ssl::SSL)) -> Hello {
    let endpoint = Endpoint::client(client, setup);
    let step = endpoint.step();
    assert_eq!(step.result, Ok(false), "the client waits for the server");
    Hello::find(&step.output).expect("a ClientHello")
}

/// The negotiated group and whether a HelloRetryRequest was used, or the
/// client's failure reasons.
pub(super) struct Outcome {
    pub(super) group: u16,
    pub(super) hello_retry: bool,
    pub(super) hellos: Vec<Hello>,
}

/// A full handshake between a raw client and an AWS-LC server that accepts
/// only `server_groups`.
pub(super) fn handshake(
    client: &Client,
    setup: impl FnOnce(*mut ssl::SSL),
    server_groups: &str,
) -> Result<Outcome, Vec<c_int>> {
    let client = Endpoint::client(client, setup);
    let server = Endpoint::server(server_groups);
    let exchange = exchange(&client, &server);
    if let (true, Err(reasons)) = (exchange.server_failed_first, &exchange.server) {
        panic!("server failed: {reasons:?}");
    }
    exchange.client?;
    // SAFETY: the SSL is live.
    let (group, retry) = unsafe {
        (
            ssl::SSL_get_group_id(client.ssl),
            ssl::SSL_used_hello_retry_request(client.ssl) == 1,
        )
    };
    Ok(Outcome {
        group,
        hello_retry: retry,
        hellos: exchange.hellos,
    })
}

/// How both sides of one handshake ended, and the client's plaintext hellos.
pub(super) struct Exchange {
    pub(super) client: Result<(), Vec<c_int>>,
    pub(super) server: Result<(), Vec<c_int>>,
    /// The server failed before the client did (or the client never did).
    pub(super) server_failed_first: bool,
    pub(super) hellos: Vec<Hello>,
}

/// Runs both endpoints until each has finished or failed. The output of a
/// failing step (its alert) still reaches the peer, so the peer's reasons
/// show what it was told.
pub(super) fn exchange(client: &Endpoint, server: &Endpoint) -> Exchange {
    let mut hellos = Vec::new();
    let (mut client_end, mut server_end) = (None, None);
    let mut server_failed_first = false;
    for _ in 0..16 {
        if client_end.is_none() {
            let step = client.step();
            hellos.extend(Hello::find(&step.output));
            server.feed(&step.output);
            client_end = finished(step.result);
        }
        if server_end.is_none() {
            let step = server.step();
            client.feed(&step.output);
            server_end = finished(step.result);
            if matches!(server_end, Some(Err(_))) && !matches!(client_end, Some(Err(_))) {
                server_failed_first = true;
            }
        }
        if client_end.is_some() && server_end.is_some() {
            break;
        }
        // A side that failed sends nothing more; one more round lets the
        // other read the alert, then it is stuck waiting.
        if matches!(client_end, Some(Err(_))) && server_end.is_none() {
            server_end = finished(server.step().result).or(Some(Err(Vec::new())));
        }
        if matches!(server_end, Some(Err(_))) && client_end.is_none() {
            client_end = finished(client.step().result).or(Some(Err(Vec::new())));
        }
    }
    Exchange {
        client: client_end.expect("client finished in 16 rounds"),
        server: server_end.expect("server finished in 16 rounds"),
        server_failed_first,
        hellos,
    }
}

fn finished(result: Result<bool, Vec<c_int>>) -> Option<Result<(), Vec<c_int>>> {
    match result {
        Ok(true) => Some(Ok(())),
        Ok(false) => None,
        Err(reasons) => Some(Err(reasons)),
    }
}

fn be16(bytes: &[u8], at: usize) -> usize {
    u16::from_be_bytes([bytes[at], bytes[at + 1]]) as usize
}

/// A plaintext ClientHello: session id and extensions in wire order.
#[derive(Clone, Debug)]
pub(super) struct Hello {
    pub(super) session_id: Vec<u8>,
    pub(super) extensions: Vec<(u16, Vec<u8>)>,
}

impl Hello {
    /// The ClientHello among plaintext handshake records of one flight, if
    /// any (a second flight may start with ChangeCipherSpec).
    pub(super) fn find(flight: &[u8]) -> Option<Self> {
        let mut handshake = Vec::new();
        let mut at = 0;
        while at + 5 <= flight.len() {
            let length = be16(flight, at + 3);
            if flight[at] == 22 {
                handshake.extend_from_slice(&flight[at + 5..at + 5 + length]);
            }
            at += 5 + length;
        }
        (handshake.first() == Some(&1)).then(|| Self::parse(&handshake))
    }

    fn parse(message: &[u8]) -> Self {
        let length = u32::from_be_bytes([0, message[1], message[2], message[3]]) as usize;
        let body = &message[4..4 + length];
        let mut at = 34;
        let session_id = body[at + 1..at + 1 + body[at] as usize].to_vec();
        at += 1 + body[at] as usize;
        at += 2 + be16(body, at);
        at += 1 + body[at] as usize;
        let end = at + 2 + be16(body, at);
        assert_eq!(end, body.len(), "extensions end the ClientHello");
        at += 2;
        let mut extensions = Vec::new();
        while at < end {
            let kind = be16(body, at) as u16;
            let size = be16(body, at + 2);
            extensions.push((kind, body[at + 4..at + 4 + size].to_vec()));
            at += 4 + size;
        }
        Self {
            session_id,
            extensions,
        }
    }

    pub(super) fn types(&self) -> Vec<u16> {
        self.extensions.iter().map(|(kind, _)| *kind).collect()
    }

    pub(super) fn body(&self, kind: u16) -> Option<&[u8]> {
        self.extensions
            .iter()
            .find(|(id, _)| *id == kind)
            .map(|(_, body)| body.as_slice())
    }

    /// `key_share` entries: (group, key exchange).
    pub(super) fn key_shares(&self) -> Vec<(u16, Vec<u8>)> {
        let body = self.body(0x0033).expect("key_share");
        assert_eq!(2 + be16(body, 0), body.len(), "key_share length");
        let mut at = 2;
        let mut out = Vec::new();
        while at < body.len() {
            let size = be16(body, at + 2);
            out.push((be16(body, at) as u16, body[at + 4..at + 4 + size].to_vec()));
            at += 4 + size;
        }
        out
    }

    /// GREASE ECH: (AEAD id, payload length).
    pub(super) fn ech(&self) -> (u16, usize) {
        let body = self.body(0xfe0d).expect("encrypted_client_hello");
        assert_eq!(body[0], 0, "outer ECH");
        let enc = be16(body, 6);
        let payload = be16(body, 8 + enc);
        assert_eq!(10 + enc + payload, body.len(), "ECH length");
        (be16(body, 3) as u16, payload)
    }
}

/// A plaintext HelloRetryRequest naming `group`, echoing `hello`'s session id
/// and selecting TLS_AES_128_GCM_SHA256: what a server may send, crafted so a
/// test can name a group no AWS-LC server would choose.
pub(super) fn hello_retry_request(hello: &Hello, group: u16) -> Vec<u8> {
    const HRR_RANDOM: [u8; 32] = [
        0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8,
        0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8,
        0x33, 0x9c,
    ];
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&HRR_RANDOM);
    body.push(hello.session_id.len() as u8);
    body.extend_from_slice(&hello.session_id);
    body.extend_from_slice(&[0x13, 0x01, 0x00]);
    let [hi, lo] = group.to_be_bytes();
    let extensions = [
        0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 0x02, hi, lo,
    ];
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);
    let mut message = vec![2];
    message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    message.extend(body);
    let mut record = vec![0x16, 0x03, 0x03];
    record.extend_from_slice(&(message.len() as u16).to_be_bytes());
    record.extend(message);
    record
}
