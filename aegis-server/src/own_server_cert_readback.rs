//! Post-generation certificate admission, before publishing wire.json.
use std::io;
use std::path::Path;

fn refused() -> io::Error {
    io::Error::other("generated certificate policy refused")
}

// OpenSSL decodes the actual certificate, not its generation arguments. Read
// only fields inside their structural sections: a CA:TRUE subject is not a CA.
fn section<'a>(text: &'a str, header: &str) -> io::Result<Vec<&'a str>> {
    let lines: Vec<_> = text.lines().collect();
    let positions: Vec<_> = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| line.trim_start().starts_with(header))
        .map(|(index, _)| index)
        .collect();
    if positions.len() != 1 {
        return Err(refused());
    }
    let index = positions[0];
    let indent = lines[index].len() - lines[index].trim_start().len();
    Ok(lines[index + 1..]
        .iter()
        .take_while(|line| line.trim().is_empty() || line.len() - line.trim_start().len() > indent)
        .map(|line| line.trim())
        .filter(|line| !line.is_empty())
        .collect())
}

pub(super) fn verify(dir: &Path) -> io::Result<()> {
    for (name, constraints) in [("ca.pem", "CA:TRUE"), ("server.pem", "CA:FALSE")] {
        let decoded = super::openssl(&["x509", "-in", name, "-noout", "-text"], dir)
            .map_err(|_| refused())?;
        let text = String::from_utf8(decoded).map_err(|_| refused())?;
        let key = section(&text, "Subject Public Key Info:")?;
        if !key.contains(&"Public Key Algorithm: id-ecPublicKey")
            || !(key.contains(&"ASN1 OID: prime256v1") || key.contains(&"ASN1 OID: secp256r1"))
            || section(&text, "X509v3 Basic Constraints:")? != [constraints]
        {
            return Err(refused());
        }
    }
    Ok(())
}
