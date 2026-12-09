//! Reject public leaves which also advertise private or alternative identities.
use anyhow::{ensure, Result};
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

pub(crate) fn validate(der: &[u8], public_name: &str) -> Result<()> {
    let (rest, cert) = X509Certificate::from_der(der)
        .map_err(|_| anyhow::anyhow!("invalid ECH public certificate"))?;
    ensure!(rest.is_empty(), "invalid ECH public certificate");
    let san = cert
        .subject_alternative_name()
        .map_err(|_| anyhow::anyhow!("invalid ECH public certificate SAN"))?
        .ok_or_else(|| anyhow::anyhow!("ECH public certificate requires public_name SAN"))?;
    ensure!(
        !san.value.general_names.is_empty() && san.value.general_names.iter().all(|name| {
            matches!(name, GeneralName::DNSName(value) if value.eq_ignore_ascii_case(public_name))
        }),
        "ECH public certificate SAN must contain only public_name"
    );
    for cn in cert.subject().iter_common_name() {
        ensure!(
            cn.as_str()
                .is_ok_and(|value| value.eq_ignore_ascii_case(public_name)),
            "ECH public certificate common name must be public_name or absent"
        );
    }
    Ok(())
}
