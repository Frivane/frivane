use std::borrow::Cow;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use russh::client::{self, Handler};
use russh::keys::{Algorithm, EcdsaCurve, HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{ChannelMsg, Disconnect, Preferred};
use tokio::time::timeout;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{sanitize_detail, ErrorCode, ProvisionError};
use crate::hostkey::{self, Decision};
use crate::preflight::SudoMode;
use crate::text::Lang;

pub type ConfirmHostKey = Arc<dyn Fn(&str) -> bool + Send + Sync>;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// One small command. The session itself may be slow to open on a small or
/// busy server; 15 s ended a working install on a fresh Ubuntu 26.04.
pub(crate) const SHORT_COMMAND: Duration = Duration::from_secs(60);
const CONFIRM_TIMEOUT: Duration = Duration::from_secs(180);
const STDOUT_LIMIT: usize = 8 * 1024 * 1024;
const STDERR_LIMIT: usize = 64 * 1024;

const KEX_ALGORITHMS: &[russh::kex::Name] = &[
    russh::kex::MLKEM768X25519_SHA256,
    russh::kex::CURVE25519,
    russh::kex::CURVE25519_PRE_RFC_8731,
    russh::kex::ECDH_SHA2_NISTP256,
    russh::kex::ECDH_SHA2_NISTP384,
    russh::kex::ECDH_SHA2_NISTP521,
    russh::kex::DH_G16_SHA512,
    russh::kex::DH_G14_SHA256,
    russh::kex::EXTENSION_SUPPORT_AS_CLIENT,
    russh::kex::EXTENSION_SUPPORT_AS_SERVER,
    russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
    russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
];

const HOST_KEY_ALGORITHMS: &[Algorithm] = &[
    Algorithm::Ed25519,
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP256,
    },
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP384,
    },
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP521,
    },
    Algorithm::Rsa {
        hash: Some(HashAlg::Sha512),
    },
    Algorithm::Rsa {
        hash: Some(HashAlg::Sha256),
    },
];

const CIPHER_ALGORITHMS: &[russh::cipher::Name] = &[
    russh::cipher::AES_256_GCM,
    russh::cipher::AES_128_GCM,
    russh::cipher::AES_256_CTR,
    russh::cipher::AES_128_CTR,
];

const MAC_ALGORITHMS: &[russh::mac::Name] = &[
    russh::mac::HMAC_SHA512_ETM,
    russh::mac::HMAC_SHA256_ETM,
    russh::mac::HMAC_SHA512,
    russh::mac::HMAC_SHA256,
];

const COMPRESSION_ALGORITHMS: &[russh::compression::Name] = &[russh::compression::NONE];

/// Runs from the SSH command, not from the uploaded file. It opens that file
/// without following a link, checks the signed digest, and executes those
/// bytes from a memfd so a same-user process cannot swap the script first.
const INSTALLER_VERIFIER: &str = r#"import os, sys, hashlib, stat
fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW)
try:
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):
        sys.exit(2)
    chunks = []
    while True:
        chunk = os.read(fd, 1048576)
        if not chunk:
            break
        chunks.append(chunk)
    data = b"".join(chunks)
finally:
    os.close(fd)
if hashlib.sha256(data).hexdigest() != sys.argv[2]:
    sys.exit(3)
mem = os.memfd_create("a", 0)
view = memoryview(data)
offset = 0
while offset < len(view):
    wrote = os.write(mem, view[offset:])
    if wrote <= 0:
        sys.exit(3)
    offset += wrote
os.lseek(mem, 0, os.SEEK_SET)
os.execv(sys.executable, [sys.executable, "-I", "-B", "/proc/self/fd/" + str(mem), *sys.argv[3:]])
"#;

fn client_config() -> client::Config {
    client::Config {
        nodelay: true,
        keepalive_interval: Some(Duration::from_secs(30)),
        preferred: Preferred {
            kex: Cow::Borrowed(KEX_ALGORITHMS),
            key: Cow::Borrowed(HOST_KEY_ALGORITHMS),
            host_key_certificates: Cow::Borrowed(&[]),
            cipher: Cow::Borrowed(CIPHER_ALGORITHMS),
            mac: Cow::Borrowed(MAC_ALGORITHMS),
            compression: Cow::Borrowed(COMPRESSION_ALGORITHMS),
        },
        ..Default::default()
    }
}

pub(crate) fn connect_budget(has_pin: bool, will_ask: bool) -> Duration {
    if !has_pin && will_ask {
        CONFIRM_TIMEOUT
    } else {
        CONNECT_TIMEOUT
    }
}

fn verifier_launcher() -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(INSTALLER_VERIFIER);
    format!(r#"exec(__import__("base64").b64decode("{encoded}"))"#)
}

#[derive(Clone, Debug)]
struct Gate {
    pinned: Option<String>,
    fingerprint: String,
    decision: Decision,
}

struct ClientHandler {
    gate: Arc<Mutex<Gate>>,
    confirm: Option<ConfirmHostKey>,
}

impl Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let certificate = matches!(server_public_key, PublicKeyOrCertificate::Certificate(_));
        let fingerprint = server_public_key
            .public_key()
            .fingerprint(HashAlg::Sha256)
            .to_string();
        let pinned = self
            .gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pinned
            .clone();
        let confirm = self.confirm.clone();
        let decision = match hostkey::decide(pinned.as_deref(), &fingerprint, certificate) {
            Decision::NeedsConfirm => {
                let shown = fingerprint.clone();
                let accepted = if let Some(confirm) = confirm {
                    tokio::task::spawn_blocking(move || confirm(&shown))
                        .await
                        .unwrap_or(false)
                } else {
                    false
                };
                if accepted {
                    Decision::Accept
                } else {
                    Decision::Rejected
                }
            }
            other => other,
        };
        let accept = decision == Decision::Accept;
        let mut gate = self
            .gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let pinned = hostkey::remember(gate.pinned.clone(), &fingerprint, decision);
        gate.fingerprint = fingerprint;
        gate.decision = decision;
        gate.pinned = pinned;
        Ok(accept)
    }
}

pub struct Session {
    handle: client::Handle<ClientHandler>,
    gate: Arc<Mutex<Gate>>,
    lang: Lang,
}

pub struct ExecOut {
    pub status: u32,
    pub stdout: Zeroizing<Vec<u8>>,
    pub stderr: Zeroizing<Vec<u8>>,
}

pub struct PreparedCommand {
    pub command: String,
    pub stdin: Zeroizing<Vec<u8>>,
}

impl Session {
    pub async fn connect(
        host: &str,
        port: u16,
        pinned: Option<String>,
        confirm: Option<ConfirmHostKey>,
        lang: Lang,
    ) -> Result<Self, ProvisionError> {
        let has_pin = pinned.is_some();
        let will_ask = confirm.is_some();
        let gate = Arc::new(Mutex::new(Gate {
            pinned,
            fingerprint: String::new(),
            decision: Decision::NeedsConfirm,
        }));
        let handler = ClientHandler {
            gate: Arc::clone(&gate),
            confirm,
        };
        let config = Arc::new(client_config());
        let address = (host, port);
        let budget = connect_budget(has_pin, will_ask);
        let connected = timeout(budget, client::connect(config, address, handler)).await;
        let handle = match connected {
            Ok(Ok(handle)) => handle,
            Ok(Err(russh::Error::UnknownKey)) => {
                return Err(gate_error(&gate, lang));
            }
            Ok(Err(_)) | Err(_) => {
                return Err(ProvisionError::new(ErrorCode::ConnectFailed, "", lang));
            }
        };
        Ok(Self { handle, gate, lang })
    }

    pub fn fingerprint(&self) -> String {
        self.gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .fingerprint
            .clone()
    }

    pub async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<(), ProvisionError> {
        let result = timeout(
            CONNECT_TIMEOUT,
            self.handle.authenticate_password(user, password),
        )
        .await
        .map_err(|_| ProvisionError::new(ErrorCode::AuthFailed, "", self.lang))?
        .map_err(|_| ProvisionError::new(ErrorCode::AuthFailed, "", self.lang))?;
        if result.success() {
            Ok(())
        } else {
            Err(ProvisionError::new(ErrorCode::AuthFailed, "", self.lang))
        }
    }

    pub async fn auth_key(
        &mut self,
        user: &str,
        key: russh::keys::PrivateKey,
    ) -> Result<(), ProvisionError> {
        let hash = timeout(CONNECT_TIMEOUT, self.handle.best_supported_rsa_hash())
            .await
            .map_err(|_| ProvisionError::new(ErrorCode::AuthFailed, "", self.lang))?
            .map_err(|_| ProvisionError::new(ErrorCode::AuthFailed, "", self.lang))?
            .flatten();
        let result = timeout(
            CONNECT_TIMEOUT,
            self.handle
                .authenticate_publickey(user, PrivateKeyWithHashAlg::new(Arc::new(key), hash)),
        )
        .await
        .map_err(|_| ProvisionError::new(ErrorCode::AuthFailed, "", self.lang))?
        .map_err(|_| ProvisionError::new(ErrorCode::AuthFailed, "", self.lang))?;
        if result.success() {
            Ok(())
        } else {
            Err(ProvisionError::new(ErrorCode::AuthFailed, "", self.lang))
        }
    }

    pub async fn exec(
        &mut self,
        command: &str,
        stdin: &[u8],
        limit: Duration,
    ) -> Result<ExecOut, ProvisionError> {
        timeout(limit, self.exec_inner(command, stdin))
            .await
            .map_err(|_| ProvisionError::new(ErrorCode::RemoteFailed, "timeout", self.lang))?
    }

    async fn exec_inner(&mut self, command: &str, stdin: &[u8]) -> Result<ExecOut, ProvisionError> {
        let mut channel = self
            .handle
            .channel_open_session()
            .await
            .map_err(|_| ProvisionError::new(ErrorCode::RemoteFailed, "channel", self.lang))?;
        channel
            .exec(true, command.as_bytes())
            .await
            .map_err(|_| ProvisionError::new(ErrorCode::RemoteFailed, "exec", self.lang))?;
        if !stdin.is_empty() {
            channel
                .data_bytes(wiping_bytes(stdin))
                .await
                .map_err(|_| ProvisionError::new(ErrorCode::RemoteFailed, "stdin", self.lang))?;
        }
        channel
            .eof()
            .await
            .map_err(|_| ProvisionError::new(ErrorCode::RemoteFailed, "eof", self.lang))?;
        let mut stdout = Zeroizing::new(Vec::new());
        let mut stderr = Zeroizing::new(Vec::new());
        let mut status = None;
        loop {
            let Some(message) = channel.wait().await else {
                break;
            };
            match message {
                ChannelMsg::Data { data } => {
                    if stdout.len() + data.len() > STDOUT_LIMIT {
                        return Err(ProvisionError::new(
                            ErrorCode::RemoteFailed,
                            "stdout",
                            self.lang,
                        ));
                    }
                    stdout.extend_from_slice(&data);
                }
                ChannelMsg::ExtendedData { data, ext: 1 } => {
                    if stderr.len() < STDERR_LIMIT {
                        let room = STDERR_LIMIT - stderr.len();
                        stderr.extend_from_slice(&data[..room.min(data.len())]);
                    }
                }
                ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
                // A reported signal is a completed failure, not a lost SSH
                // termination reply. Do not expose its remote diagnostic text.
                ChannelMsg::ExitSignal { .. } => status = Some(255),
                _ => {}
            }
        }
        Ok(ExecOut {
            status: status.ok_or_else(|| {
                ProvisionError::new(ErrorCode::RemoteFailed, "disconnect", self.lang)
            })?,
            stdout,
            stderr,
        })
    }

    pub async fn upload(
        &mut self,
        path: &str,
        mode: &str,
        bytes: &[u8],
    ) -> Result<(), ProvisionError> {
        let parent = parent_dir(path)?;
        let mkdir = format!(
            "umask 077 && mkdir -p {} && test -d {}",
            shell_quote(parent)?,
            shell_quote(parent)?
        );
        let made = self.exec(&mkdir, &[], SHORT_COMMAND).await?;
        if made.status != 0 {
            return Err(ProvisionError::new(
                ErrorCode::RemoteFailed,
                "mkdir",
                self.lang,
            ));
        }
        if self.scp_available().await? && self.upload_scp(path, mode, bytes).await.is_ok() {
            return Ok(());
        }
        self.upload_cat(path, mode, bytes).await
    }

    async fn scp_available(&mut self) -> Result<bool, ProvisionError> {
        let out = self
            .exec("command -v scp >/dev/null 2>&1", &[], SHORT_COMMAND)
            .await?;
        Ok(out.status == 0)
    }

    async fn upload_scp(
        &mut self,
        path: &str,
        mode: &str,
        bytes: &[u8],
    ) -> Result<(), ProvisionError> {
        let name = path.rsplit('/').next().unwrap_or(path);
        let command = format!("scp -t {}", shell_quote(path)?);
        let seconds = 120 + (bytes.len() as u64 / (1024 * 1024));
        let mut channel = self
            .handle
            .channel_open_session()
            .await
            .map_err(|_| ProvisionError::new(ErrorCode::RemoteFailed, "channel", self.lang))?;
        channel
            .exec(true, command.into_bytes())
            .await
            .map_err(|_| ProvisionError::new(ErrorCode::RemoteFailed, "scp", self.lang))?;
        read_scp_ack(&mut channel, self.lang).await?;
        let header = format!("C{mode} {} {name}\n", bytes.len());
        channel
            .data_bytes(bytes::Bytes::from(header.into_bytes()))
            .await
            .map_err(|_| ProvisionError::new(ErrorCode::RemoteFailed, "scp", self.lang))?;
        read_scp_ack(&mut channel, self.lang).await?;
        channel
            .data_bytes(bytes::Bytes::copy_from_slice(bytes))
            .await
            .map_err(|_| ProvisionError::new(ErrorCode::RemoteFailed, "scp", self.lang))?;
        channel
            .data_bytes(bytes::Bytes::from_static(&[0]))
            .await
            .map_err(|_| ProvisionError::new(ErrorCode::RemoteFailed, "scp", self.lang))?;
        channel
            .eof()
            .await
            .map_err(|_| ProvisionError::new(ErrorCode::RemoteFailed, "scp", self.lang))?;
        read_scp_ack(&mut channel, self.lang).await?;
        let _ = timeout(Duration::from_secs(seconds), channel.wait()).await;
        Ok(())
    }

    async fn upload_cat(
        &mut self,
        path: &str,
        mode: &str,
        bytes: &[u8],
    ) -> Result<(), ProvisionError> {
        let command = format!(
            "umask 077 && cat > {} && chmod {} {}",
            shell_quote(path)?,
            shell_quote(mode)?,
            shell_quote(path)?
        );
        let seconds = 120 + (bytes.len() as u64 / (1024 * 1024));
        let out = self
            .exec(&command, bytes, Duration::from_secs(seconds))
            .await?;
        if out.status == 0 {
            Ok(())
        } else {
            Err(ProvisionError::new(
                ErrorCode::RemoteFailed,
                "upload",
                self.lang,
            ))
        }
    }

    pub async fn close(self) {
        let _ = self
            .handle
            .disconnect(Disconnect::ByApplication, "", "")
            .await;
    }
}

async fn read_scp_ack(
    channel: &mut russh::Channel<russh::client::Msg>,
    lang: Lang,
) -> Result<(), ProvisionError> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(ProvisionError::new(
                ErrorCode::RemoteFailed,
                "scp-ack",
                lang,
            ));
        }
        let message = timeout(remaining, channel.wait())
            .await
            .map_err(|_| ProvisionError::new(ErrorCode::RemoteFailed, "scp-ack", lang))?
            .ok_or_else(|| ProvisionError::new(ErrorCode::RemoteFailed, "scp-ack", lang))?;
        match message {
            ChannelMsg::Data { data } if data.first() == Some(&0) => return Ok(()),
            ChannelMsg::Data { data } => {
                return Err(ProvisionError::new(
                    ErrorCode::RemoteFailed,
                    sanitize_detail(&String::from_utf8_lossy(&data), &[] as &[&str]),
                    lang,
                ));
            }
            ChannelMsg::ExitStatus { .. } | ChannelMsg::Eof | ChannelMsg::Close => {
                return Err(ProvisionError::new(
                    ErrorCode::RemoteFailed,
                    "scp-ack",
                    lang,
                ));
            }
            _ => {}
        }
    }
}

fn gate_error(gate: &Mutex<Gate>, lang: Lang) -> ProvisionError {
    let gate = gate.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let code = match gate.decision {
        Decision::Mismatch => ErrorCode::HostKeyMismatch,
        Decision::Certificate => ErrorCode::HostKeyCertificate,
        Decision::Rejected | Decision::NeedsConfirm => ErrorCode::HostKeyUnconfirmed,
        Decision::Accept => ErrorCode::HostKeyRejected,
    };
    ProvisionError::new(code, gate.fingerprint.clone(), lang)
}

/// The stdin of one remote command as russh takes it. russh splits it into
/// channel packets and drops them later; the owner zeroes the one buffer
/// when the last packet is gone, so a sudo password in it is not left in
/// freed memory. `to_vec` allocates exactly once.
fn wiping_bytes(data: &[u8]) -> bytes::Bytes {
    bytes::Bytes::from_owner(WipeOnDrop(data.to_vec()))
}

struct WipeOnDrop(Vec<u8>);

impl AsRef<[u8]> for WipeOnDrop {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for WipeOnDrop {
    fn drop(&mut self) {
        self.0.zeroize();
        #[cfg(test)]
        WIPED.with(|count| count.set(count.get() + 1));
    }
}

#[cfg(test)]
thread_local! {
    static WIPED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub fn shell_quote(value: &str) -> Result<String, ProvisionError> {
    if value
        .chars()
        .any(|ch| ch == '\'' || ch.is_control() || ch.is_whitespace())
    {
        return Err(ProvisionError::new(ErrorCode::Internal, "quote", Lang::En));
    }
    Ok(format!("'{value}'"))
}

fn parent_dir(path: &str) -> Result<&str, ProvisionError> {
    path.rsplit_once('/')
        .map(|(parent, _)| parent)
        .filter(|parent| !parent.is_empty())
        .ok_or_else(|| ProvisionError::new(ErrorCode::Internal, "path", Lang::En))
}

pub fn sudo_probe(password: &str) -> Result<PreparedCommand, ProvisionError> {
    let command = ["sudo", "-k", "-S", "-p", "", "--", "true"]
        .into_iter()
        .map(shell_quote)
        .collect::<Result<Vec<_>, _>>()?
        .join(" ");
    // One exact allocation: a Vec that grows frees its old buffer unwiped.
    let mut stdin = Zeroizing::new(Vec::with_capacity(password.len() + 1));
    stdin.extend_from_slice(password.as_bytes());
    stdin.push(b'\n');
    Ok(PreparedCommand { command, stdin })
}

pub fn privileged(
    mode: SudoMode,
    script: &str,
    installer_sha256: &str,
    args: &[String],
    password: Option<&str>,
    payload: &[u8],
    lab: bool,
) -> Result<PreparedCommand, ProvisionError> {
    let digest = installer_sha256.to_ascii_lowercase();
    if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ProvisionError::new(ErrorCode::Internal, "digest", Lang::En));
    }
    let launcher = verifier_launcher();
    if launcher
        .chars()
        .any(|ch| ch == '\'' || ch == '\0' || ch.is_control() || ch.is_whitespace())
    {
        return Err(ProvisionError::new(
            ErrorCode::Internal,
            "verifier",
            Lang::En,
        ));
    }
    let mut parts = Vec::new();
    match mode {
        SudoMode::Root => {}
        SudoMode::Passwordless => parts.extend(["sudo", "-n", "--"].map(str::to_owned)),
        SudoMode::NeedsPassword => {
            parts.extend(["sudo", "-k", "-S", "-p", "", "--"].map(str::to_owned))
        }
        SudoMode::No => {
            return Err(ProvisionError::new(ErrorCode::SudoRequired, "", Lang::En));
        }
    }
    // The verified installer executes a private update candidate. /tmp may be noexec.
    if matches!(args, [op, ..] if op == "materials")
        || matches!(args, [op, sub, ..] if op == "preflight" && sub == "admit")
    {
        parts.extend(["env", "TMPDIR=/root"].map(str::to_owned));
    } else if lab {
        parts.push("env".to_owned());
    }
    if lab {
        parts.push("AEGIS_OWN_LAB=1".to_owned());
    }
    parts.extend(["python3", "-I", "-B", "-c"].map(str::to_owned));
    parts.extend([launcher, script.to_owned(), digest]);
    parts.extend(args.iter().cloned());
    let command = parts
        .iter()
        .map(|part| shell_quote(part))
        .collect::<Result<Vec<_>, _>>()?
        .join(" ");
    let password = match (mode, password) {
        (SudoMode::NeedsPassword, Some(password)) => Some(password),
        (SudoMode::NeedsPassword, None) => {
            return Err(ProvisionError::new(
                ErrorCode::SudoPasswordRequired,
                "",
                Lang::En,
            ));
        }
        _ => None,
    };
    // One exact allocation: a Vec that grows frees its old buffer unwiped.
    let size = password.map_or(0, |password| password.len() + 1) + payload.len();
    let mut stdin = Zeroizing::new(Vec::with_capacity(size));
    if let Some(password) = password {
        stdin.extend_from_slice(password.as_bytes());
        stdin.push(b'\n');
    }
    stdin.extend_from_slice(payload);
    Ok(PreparedCommand { command, stdin })
}

#[cfg(test)]
#[path = "ssh_sudo_framing_tests.rs"]
mod sudo_framing_tests;

#[cfg(test)]
#[path = "ssh_pq_audit_tests.rs"]
mod pq_audit_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_digest() -> String {
        "ab".repeat(32)
    }

    fn decoded_verifier(command: &str) -> String {
        let marker = "b64decode(\"";
        let start = command.find(marker).expect("launcher") + marker.len();
        let end = command[start..].find('"').expect("launcher end") + start;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(&command[start..end])
            .expect("launcher base64");
        String::from_utf8(bytes).expect("launcher text")
    }

    #[test]
    fn sudo_stdin_is_allocated_once_so_no_password_copy_is_freed_unwiped() {
        // A Vec that grows frees its old buffer as it is, password included.
        let password = "a-password-of-twenty-five";
        let probe = sudo_probe(password).unwrap();
        assert_eq!(probe.stdin.capacity(), probe.stdin.len());
        let prepared = privileged(
            SudoMode::NeedsPassword,
            "/tmp/aegis-own-stage-aa/install-own-server.py",
            &sample_digest(),
            &["commit".to_owned()],
            Some(password),
            br#"{"ok":true}"#,
            false,
        )
        .unwrap();
        assert_eq!(prepared.stdin.capacity(), prepared.stdin.len());
        assert!(prepared.stdin.starts_with(password.as_bytes()));
    }

    #[test]
    fn stdin_handed_to_russh_is_zeroed_when_its_last_piece_drops() {
        // russh splits the stdin Bytes into channel packets and drops them
        // later; the sudo password is in that buffer.
        let before = WIPED.with(std::cell::Cell::get);
        let whole = wiping_bytes(b"secret-stdin");
        let piece = whole.slice(0..6);
        drop(whole);
        assert_eq!(&piece[..], b"secret");
        assert_eq!(WIPED.with(std::cell::Cell::get), before);
        drop(piece);
        assert_eq!(WIPED.with(std::cell::Cell::get), before + 1);
    }

    #[test]
    fn sudo_argv_never_contains_the_password() {
        let password = "s3cret-value";
        let digest = sample_digest();
        let prepared = privileged(
            SudoMode::NeedsPassword,
            "/tmp/aegis-own-stage-aa/install-own-server.py",
            &digest,
            &["commit".to_owned()],
            Some(password),
            br#"{"ok":true}"#,
            false,
        )
        .unwrap();
        assert!(!prepared.command.contains("AEGIS_OWN_LAB"));
        assert!(!prepared.command.contains(password));
        assert!(prepared.command.contains("sudo"));
        assert!(prepared.command.contains("-S"));
        assert!(prepared.command.contains(&digest));
        let verifier = decoded_verifier(&prepared.command);
        assert!(verifier.contains("memfd_create"));
        assert!(verifier.contains("O_NOFOLLOW"));
        assert!(!verifier.contains(password));
        assert!(!prepared.command.contains("install-own-server.py -"));
        assert!(prepared.stdin.starts_with(password.as_bytes()));
        assert_eq!(prepared.stdin[password.len()], b'\n');
        let passwordless = privileged(
            SudoMode::Passwordless,
            "/tmp/aegis-own-stage-aa/install-own-server.py",
            &digest,
            &["preflight".to_owned()],
            Some(password),
            b"",
            false,
        )
        .unwrap();
        assert!(!passwordless.command.contains(password));
        assert!(passwordless.stdin.is_empty());
        assert!(passwordless.command.contains("-n"));
        let lab = privileged(
            SudoMode::Root,
            "/tmp/aegis-own-stage-aa/install-own-server.py",
            &digest,
            &["commit".to_owned()],
            Some(password),
            br#"{"lab_fault":"after-units"}"#,
            true,
        )
        .unwrap();
        assert!(lab.command.contains("env"));
        assert!(lab.command.contains("AEGIS_OWN_LAB=1"));
        assert!(!lab.command.contains(password));
        assert!(privileged(
            SudoMode::Root,
            "/tmp/aegis-own-stage-aa/install-own-server.py",
            "not-a-digest",
            &[],
            None,
            b"",
            false,
        )
        .is_err());
    }

    #[test]
    fn negotiation_refuses_sha1_host_keys_group_exchange_and_chacha() {
        let config = client_config();
        let kex = config
            .preferred
            .kex
            .iter()
            .map(|name| name.as_ref().to_owned())
            .collect::<Vec<_>>();
        let keys = config
            .preferred
            .key
            .iter()
            .map(|name| name.to_string())
            .collect::<Vec<_>>();
        let ciphers = config
            .preferred
            .cipher
            .iter()
            .map(|name| name.as_ref().to_owned())
            .collect::<Vec<_>>();
        let macs = config
            .preferred
            .mac
            .iter()
            .map(|name| name.as_ref().to_owned())
            .collect::<Vec<_>>();
        let compression = config
            .preferred
            .compression
            .iter()
            .map(|name| name.as_ref().to_owned())
            .collect::<Vec<_>>();
        for weak in [
            "diffie-hellman-group1-sha1",
            "diffie-hellman-group14-sha1",
            "diffie-hellman-group-exchange-sha1",
            "diffie-hellman-group-exchange-sha256",
            "none",
        ] {
            assert!(!kex.iter().any(|name| name == weak), "{weak}");
        }
        assert!(kex.iter().any(|name| name == "curve25519-sha256"));
        assert!(kex
            .iter()
            .any(|name| name == "kex-strict-c-v00@openssh.com"));
        assert!(!keys.iter().any(|name| name == "ssh-rsa"));
        assert!(keys.iter().any(|name| name == "ssh-ed25519"));
        assert!(keys.iter().any(|name| name == "rsa-sha2-256"));
        assert!(config.preferred.host_key_certificates.is_empty());
        for weak in [
            "chacha20-poly1305@openssh.com",
            "3des-cbc",
            "aes128-cbc",
            "aes256-cbc",
            "none",
        ] {
            assert!(!ciphers.iter().any(|name| name == weak), "{weak}");
        }
        assert!(ciphers.iter().any(|name| name == "aes256-gcm@openssh.com"));
        for weak in ["hmac-sha1", "hmac-sha1-etm@openssh.com", "none"] {
            assert!(!macs.iter().any(|name| name == weak), "{weak}");
        }
        assert_eq!(compression, vec!["none".to_owned()]);
    }

    #[test]
    fn the_first_fingerprint_can_be_read_before_the_connect_budget_ends() {
        assert_eq!(connect_budget(false, true), Duration::from_secs(180));
        assert_eq!(connect_budget(true, true), Duration::from_secs(20));
        assert_eq!(connect_budget(false, false), Duration::from_secs(20));
    }
}
