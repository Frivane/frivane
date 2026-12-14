//! Fresh private-CA IP site material. No synthetic DNS name is put on the wire.
//! This is NOT a publicly trusted website certificate or a TLS camouflage proof.
//! The installer must establish custody of the directory before calling init.
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::path::Path;
use std::process::{Command, Stdio};

#[path = "own_server_cert_readback.rs"]
mod cert_readback;

pub struct Material {
    address: Ipv4Addr,
    secure_path: String,
    enrollment_path: String,
}

impl Material {
    pub fn public_json(&self) -> String {
        // Both fields are generated from a parsed IPv4 and a URL-safe alphabet.
        format!("{{\"version\":1,\"server_names\":[\"{0}\",\"{0}\",\"{0}\"],\"secure_grpc_path\":\"{1}\",\"enrollment_grpc_path\":\"{2}\"}}", self.address, self.secure_path, self.enrollment_path)
    }
}

fn openssl(args: &[&str], dir: &Path) -> io::Result<Vec<u8>> {
    let mut child = Command::new("openssl")
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {}
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error);
            }
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "certificate tool timed out",
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(io::Error::other("certificate tool refused"));
    }
    Ok(output.stdout)
}

fn entropy(dir: &Path) -> io::Result<Vec<u8>> {
    let bytes = openssl(&["rand", "128"], dir)?;
    if bytes.len() != 128 {
        return Err(io::Error::other("entropy unavailable"));
    }
    Ok(bytes)
}

fn create(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Files openssl wrote into `dir`. openssl does not fsync its output.
pub(crate) const WRITTEN: [&str; 5] = [
    "ca-key.pem",
    "server-key.pem",
    "ca.pem",
    "server.pem",
    "wire.json",
];

/// A power cut right after install must not leave an empty key: fsync each
/// file's bytes, then the directory that names them.
fn persist(dir: &Path) -> io::Result<()> {
    for name in WRITTEN {
        fs::File::open(dir.join(name))?.sync_all()?;
    }
    // Standard library only: this module is also compiled alone by the wire contract test.
    fs::File::open(dir)?.sync_all()
}

fn serial(bytes: &[u8]) -> String {
    let length = 12 + usize::from(bytes[0] % 9);
    let mut value = bytes[1..=length].to_vec();
    value[0] = (value[0] & 0x7f).max(1);
    format!(
        "0x{}",
        value.iter().map(|b| format!("{b:02x}")).collect::<String>()
    )
}

fn issue(dir: &Path, address: Ipv4Addr, random: &[u8]) -> io::Result<()> {
    let subject = format!("/CN={address}");
    let ca_days = (730 + u16::from_be_bytes([random[0], random[1]]) % 1096).to_string();
    let days = (90 + u16::from_be_bytes([random[2], random[3]]) % 111).to_string();
    let ca_serial = serial(&random[4..26]);
    let leaf_serial = serial(&random[26..48]);
    for name in [
        "ca-key.pem",
        "server-key.pem",
        "ca.pem",
        "server.pem",
        "server.csr",
    ] {
        create(&dir.join(name), &[])?;
    }
    for key in ["ca-key.pem", "server-key.pem"] {
        openssl(
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-out",
                key,
            ],
            dir,
        )?;
    }
    issue_ca(dir, &subject, &ca_days, &ca_serial)?;
    issue_leaf(dir, address, &subject, &days, &leaf_serial)
}

fn issue_ca(dir: &Path, subject: &str, ca_days: &str, ca_serial: &str) -> io::Result<()> {
    openssl(
        &[
            "req",
            "-new",
            "-x509",
            "-sha256",
            "-key",
            "ca-key.pem",
            "-out",
            "ca.pem",
            "-days",
            ca_days,
            "-subj",
            subject,
            "-set_serial",
            ca_serial,
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
        dir,
    )?;
    Ok(())
}

fn issue_leaf(
    dir: &Path,
    address: Ipv4Addr,
    subject: &str,
    days: &str,
    leaf_serial: &str,
) -> io::Result<()> {
    openssl(
        &[
            "req",
            "-new",
            "-sha256",
            "-key",
            "server-key.pem",
            "-out",
            "server.csr",
            "-subj",
            subject,
        ],
        dir,
    )?;
    let extensions = format!("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:{address}\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n");
    create(&dir.join("server.ext"), extensions.as_bytes())?;
    openssl(
        &[
            "x509",
            "-req",
            "-sha256",
            "-in",
            "server.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca-key.pem",
            "-set_serial",
            leaf_serial,
            "-out",
            "server.pem",
            "-days",
            days,
            "-extfile",
            "server.ext",
        ],
        dir,
    )?;
    fs::remove_file(dir.join("server.csr"))?;
    fs::remove_file(dir.join("server.ext"))
}

pub fn init(dir: &Path, address: Ipv4Addr) -> io::Result<Material> {
    if !dir.is_absolute()
        || dir.canonicalize()? != dir
        || address.is_unspecified()
        || address.is_multicast()
    {
        return Err(io::Error::other("invalid certificate destination"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if dir.metadata()?.permissions().mode() & 0o022 != 0 {
            return Err(io::Error::other("certificate directory is writable"));
        }
    }
    for _ in 0..4 {
        let random = entropy(dir)?;
        let alphabet = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";
        let length = 24 + usize::from(random[48] % 33);
        let path: String = random[49..49 + length]
            .iter()
            .map(|b| alphabet[usize::from(*b % 64)] as char)
            .collect();
        if path.to_ascii_lowercase().contains("aegis") {
            continue;
        }
        let enrollment_random = entropy(dir)?;
        let length = 24 + usize::from(enrollment_random[48] % 33);
        let enrollment: String = enrollment_random[49..49 + length]
            .iter()
            .map(|b| alphabet[usize::from(*b % 64)] as char)
            .collect();
        if enrollment == path || enrollment.to_ascii_lowercase().contains("aegis") {
            continue;
        }
        let material = Material {
            address,
            secure_path: format!("/{path}"),
            enrollment_path: format!("/{enrollment}"),
        };
        issue(dir, address, &random)?;
        cert_readback::verify(dir)?;
        create(&dir.join("wire.json"), material.public_json().as_bytes())?;
        persist(dir)?;
        return Ok(material);
    }
    Err(io::Error::other("no neutral mount generated"))
}

#[cfg(test)]
#[path = "own_server_wire_tests.rs"]
mod tests;
