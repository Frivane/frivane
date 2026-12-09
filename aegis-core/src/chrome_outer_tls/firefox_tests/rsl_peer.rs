//! Minimal test-only TLS 1.3 peer: X25519, ChaCha20-Poly1305 and a signed
//! certificate flight. It controls plaintext record boundaries and padding;
//! no production server or vendored TLS implementation is changed.
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

pub fn vector(width: usize, bytes: &[u8]) -> Vec<u8> {
    let mut result = (bytes.len() as u32).to_be_bytes()[4 - width..].to_vec();
    result.extend(bytes);
    result
}
fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut result = vec![kind];
    result.extend(vector(3, body));
    result
}
fn extension(kind: u16, body: &[u8]) -> Vec<u8> {
    let mut result = kind.to_be_bytes().to_vec();
    result.extend(vector(2, body));
    result
}
fn expand(secret: &[u8], label: &[u8], context: &[u8], len: usize) -> Vec<u8> {
    let mut info = (len as u16).to_be_bytes().to_vec();
    info.extend(vector(1, &[b"tls13 ".as_slice(), label].concat()));
    info.extend(vector(1, context));
    let mut out = vec![0; len];
    Hkdf::<Sha256>::from_prk(secret)
        .unwrap()
        .expand(&info, &mut out)
        .unwrap();
    out
}
fn derive(secret: &[u8], label: &[u8], transcript: &[u8]) -> Vec<u8> {
    expand(secret, label, &Sha256::digest(transcript), 32)
}
fn finished(secret: &[u8], transcript: &[u8]) -> Vec<u8> {
    let key = expand(secret, b"finished", &[], 32);
    // HKDF-Extract is HMAC-SHA256(salt, input), without an expansion step.
    Hkdf::<Sha256>::extract(Some(&key), &Sha256::digest(transcript))
        .0
        .to_vec()
}

pub struct RecordKeys {
    cipher: ChaCha20Poly1305,
    iv: Vec<u8>,
    sequence: u64,
}
impl RecordKeys {
    fn new(secret: &[u8]) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new_from_slice(&expand(secret, b"key", &[], 32)).unwrap(),
            iv: expand(secret, b"iv", &[], 12),
            sequence: 0,
        }
    }
    fn nonce(&mut self) -> Vec<u8> {
        let mut nonce = self.iv.clone();
        for (byte, seq) in nonce[4..].iter_mut().zip(self.sequence.to_be_bytes()) {
            *byte ^= seq;
        }
        self.sequence += 1;
        nonce
    }
    pub fn seal(&mut self, kind: u8, content: &[u8], size: usize) -> Vec<u8> {
        let mut plain = content.to_vec();
        plain.push(kind);
        assert!(size >= plain.len());
        plain.resize(size, 0);
        let header = [vec![23, 3, 3], ((size + 16) as u16).to_be_bytes().to_vec()].concat();
        let nonce = self.nonce();
        let encrypted = self
            .cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &plain,
                    aad: &header,
                },
            )
            .unwrap();
        [header, encrypted].concat()
    }
    pub fn open(&mut self, wire: &[u8]) -> (u8, Vec<u8>, usize) {
        let nonce = self.nonce();
        let plain = self
            .cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &wire[5..],
                    aad: &wire[..5],
                },
            )
            .unwrap();
        let size = plain.len();
        let at = plain.iter().rposition(|b| *b != 0).unwrap();
        (plain[at], plain[..at].to_vec(), size)
    }
}

pub async fn read_record(io: &mut DuplexStream) -> Vec<u8> {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut header = [0; 5];
        io.read_exact(&mut header).await.unwrap();
        let mut wire = header.to_vec();
        wire.resize(5 + u16::from_be_bytes([header[3], header[4]]) as usize, 0);
        io.read_exact(&mut wire[5..]).await.unwrap();
        wire
    })
    .await
    .expect("bounded peer record read")
}

pub struct Identity {
    pub cert: rustls::pki_types::CertificateDer<'static>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
}
impl Identity {
    pub fn new() -> Self {
        let cert = rcgen::generate_simple_self_signed(vec!["outer.invalid".into()]).unwrap();
        Self {
            cert: cert.cert.der().clone(),
            key: rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into(),
        }
    }
}

pub struct Flight {
    pub wire: Vec<u8>,
    pub server_application: RecordKeys,
    pub client_application: RecordKeys,
    client_handshake: RecordKeys,
    client_secret: Vec<u8>,
    transcript: Vec<u8>,
}

// Deliberately small decoder for the ClientHello emitted by the real driver.
fn hello_fields(hello: &[u8]) -> (&[u8], &[u8], Option<&[u8]>) {
    assert_eq!(hello[0], 1);
    let sid_len = hello[38] as usize;
    let sid = &hello[39..39 + sid_len];
    let mut at = 39 + sid_len;
    at += 2 + u16::from_be_bytes([hello[at], hello[at + 1]]) as usize;
    at += 1 + hello[at] as usize;
    at += 2;
    let mut key = None;
    let mut rsl = None;
    while at < hello.len() {
        let kind = u16::from_be_bytes([hello[at], hello[at + 1]]);
        let len = u16::from_be_bytes([hello[at + 2], hello[at + 3]]) as usize;
        let body = &hello[at + 4..at + 4 + len];
        if kind == 51 {
            let mut k = 2;
            while k < body.len() {
                let size = u16::from_be_bytes([body[k + 2], body[k + 3]]) as usize;
                if body[k..k + 2] == [0, 29] {
                    key = Some(&body[k + 4..k + 4 + size]);
                }
                k += 4 + size;
            }
        }
        if kind == 28 {
            rsl = Some(body);
        }
        at += 4 + len;
    }
    (sid, key.unwrap(), rsl)
}

fn server_hello(sid: &[u8], public: &[u8]) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend([0x42; 32]);
    body.extend(vector(1, sid));
    body.extend([0x13, 0x03, 0]); // TLS_CHACHA20_POLY1305_SHA256, no compression
    let key = [vec![0, 29], vector(2, public)].concat();
    body.extend(vector(
        2,
        &[extension(43, &[3, 4]), extension(51, &key)].concat(),
    ));
    message(2, &body)
}
fn authenticated_flight(
    identity: &Identity,
    rsl: Option<&[u8]>,
    transcript: &mut Vec<u8>,
    secret: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let mut extensions = extension(16, &[0, 3, 2, b'h', b'2']);
    if let Some(value) = rsl {
        extensions.extend(extension(28, value));
    }
    let ee = message(8, &vector(2, &extensions));
    transcript.extend(&ee);
    let entry = [vector(3, identity.cert.as_ref()), vec![0, 0]].concat();
    let certificate = message(11, &[vec![0], vector(3, &entry)].concat());
    transcript.extend(&certificate);
    let signing_key = rustls::crypto::ring::sign::any_supported_type(&identity.key).unwrap();
    let signer = signing_key
        .choose_scheme(&[rustls::SignatureScheme::ECDSA_NISTP256_SHA256])
        .unwrap();
    let signed = [
        vec![0x20; 64],
        b"TLS 1.3, server CertificateVerify\0".to_vec(),
        Sha256::digest(&*transcript).to_vec(),
    ]
    .concat();
    let signature = signer.sign(&signed).unwrap();
    let verify = message(15, &[vec![4, 3], vector(2, &signature)].concat());
    transcript.extend(&verify);
    let finish = message(20, &finished(secret, transcript));
    transcript.extend(&finish);
    (ee, [certificate, verify, finish].concat())
}

impl Flight {
    /// first_size pads the first protected record. coalesce places EE and
    /// Certificate in that record; otherwise EE has its own record. All
    /// later handshake fragments obey the client's advertised limit.
    pub async fn new(
        io: &mut DuplexStream,
        identity: &Identity,
        rsl: Option<&[u8]>,
        offered: u16,
        first_size: usize,
        coalesce: bool,
    ) -> Self {
        let hello = read_record(io).await;
        assert_eq!(hello[0], 22);
        let hello = &hello[5..];
        let (sid, public, announced) = hello_fields(hello);
        let offered_bytes = offered.to_be_bytes();
        assert_eq!(
            announced,
            if offered == 0 {
                None
            } else {
                Some(offered_bytes.as_slice())
            }
        );
        let exchange = rustls::crypto::ring::kx_group::X25519.start().unwrap();
        let sh = server_hello(sid, exchange.pub_key());
        let shared = exchange.complete(public).unwrap();
        let early = Hkdf::<Sha256>::extract(Some(&[0; 32]), &[0; 32]).0;
        let salt = derive(&early, b"derived", &[]);
        let handshake = Hkdf::<Sha256>::extract(Some(&salt), shared.secret_bytes()).0;
        let mut transcript = [hello, &sh].concat();
        let server_secret = derive(&handshake, b"s hs traffic", &transcript);
        let client_secret = derive(&handshake, b"c hs traffic", &transcript);
        let mut server_handshake = RecordKeys::new(&server_secret);
        let (ee, rest) = authenticated_flight(identity, rsl, &mut transcript, &server_secret);
        let mut wire = [vec![22, 3, 3], vector(2, &sh)].concat();
        let first = if coalesce {
            [&ee[..], &rest[..]].concat()
        } else {
            ee
        };
        wire.extend(server_handshake.seal(22, &first, first_size.max(first.len() + 1)));
        if !coalesce {
            let max = if offered == 0 {
                16384
            } else {
                usize::from(offered) - 1
            };
            for fragment in rest.chunks(max) {
                wire.extend(server_handshake.seal(22, fragment, fragment.len() + 1));
            }
        }
        let salt = derive(&handshake, b"derived", &[]);
        let master = Hkdf::<Sha256>::extract(Some(&salt), &[0; 32]).0;
        Self {
            wire,
            server_application: RecordKeys::new(&derive(&master, b"s ap traffic", &transcript)),
            client_application: RecordKeys::new(&derive(&master, b"c ap traffic", &transcript)),
            client_handshake: RecordKeys::new(&client_secret),
            client_secret,
            transcript,
        }
    }
    pub async fn send(&self, io: &mut DuplexStream) {
        io.write_all(&self.wire).await.unwrap();
    }
    pub async fn verify_client_finished(&mut self, io: &mut DuplexStream) {
        let mut wire = read_record(io).await;
        if wire[0] == 20 {
            // compatibility CCS is not protected
            assert_eq!(&wire[5..], &[1]);
            wire = read_record(io).await;
        }
        let (kind, body, _) = self.client_handshake.open(&wire);
        assert_eq!(kind, 22);
        assert_eq!(
            body,
            message(20, &finished(&self.client_secret, &self.transcript))
        );
    }
}

impl Flight {
    pub async fn handshake_alert(&mut self, io: &mut DuplexStream) -> u8 {
        let mut wire = read_record(io).await;
        if wire[0] == 20 {
            wire = read_record(io).await;
        }
        let (kind, body, _) = self.client_handshake.open(&wire);
        assert_eq!(kind, 21);
        assert_eq!(body[0], 2); // fatal
        assert_eq!(body.len(), 2);
        body[1]
    }
}
