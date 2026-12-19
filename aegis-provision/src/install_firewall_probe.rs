//! Before apt on a server without nft: the package's signed Rust binary asks
//! the kernel whether any packet filter exists. Absent tools prove nothing.
use super::*;

const SCHEMA: &str = "aegis.own-server.host-firewall.v1";

/// `apt-get update` (180s), install (300s) and the purge of a failed install
/// (180s), each bounded on the server.
pub(super) const ENSURE_FIREWALL_SECONDS: u64 = 720;

fn is_empty(status: u32, stdout: &[u8]) -> bool {
    let Ok(reply) = serde_json::from_slice::<serde_json::Value>(stdout) else {
        return false;
    };
    status == 0
        && reply["schema"] == SCHEMA
        && reply["empty"] == true
        && reply["native_tables"] == 0
        && reply["legacy_tables"] == 0
}

/// An error unless this kernel holds no packet filter at all.
pub(super) async fn require_empty_kernel(
    session: &mut Session,
    mode: SudoMode,
    package: &Package,
    binary: &str,
    secrets: &Secrets,
    lang: Lang,
) -> Result<(), ProvisionError> {
    package::release::require_install_identity(package)?;
    session.upload(binary, "0700", &package.server).await?;
    let (prefix, input) = package_guard::privilege(mode, secrets, lang)?;
    let command = probe_command(binary, &package.manifest.server_sha256)?;
    let command = format!("{prefix} {command}");
    let output = session.exec(&command, &input, ssh::SHORT_COMMAND).await?;
    crate::verified_server::check(&output, lang)?;
    if is_empty(output.status, &output.stdout) {
        return Ok(());
    }
    Err(ProvisionError::new(
        ErrorCode::PackagesUnavailable,
        "nftables; existing firewall kept",
        lang,
    ))
}

pub(super) fn probe_command(binary: &str, expected: &str) -> Result<String, ProvisionError> {
    crate::verified_server::command(binary, expected, &["own-server", "host-firewall"])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_complete_empty_answer_lets_apt_run() {
        let reply = |native: u64, legacy: u64, empty: bool, schema: &str| {
            serde_json::to_vec(
                &serde_json::json!({"schema": schema, "native_tables": native,
                "legacy_tables": legacy, "empty": empty}),
            )
            .unwrap()
        };
        assert!(is_empty(0, &reply(0, 0, true, SCHEMA)));
        assert!(!is_empty(1, &reply(0, 0, true, SCHEMA)));
        assert!(!is_empty(0, &reply(1, 0, true, SCHEMA)));
        assert!(!is_empty(0, &reply(0, 1, true, SCHEMA)));
        assert!(!is_empty(0, &reply(0, 0, false, SCHEMA)));
        assert!(!is_empty(0, &reply(0, 0, true, "other")));
        for bytes in [&b""[..], b"{}", b"null", b"[]", b"{\"empty\":true}"] {
            assert!(!is_empty(0, bytes));
        }
    }

    #[test]
    fn the_package_limit_covers_every_apt_step() {
        let body = &INSTALLER_SOURCE[INSTALLER_SOURCE.find("\ndef ensure_firewall(").unwrap()..];
        let body = &body[..body.find("\ndef ufw_status_text").unwrap()];
        let sum: u64 = body
            .split("timeout=")
            .skip(1)
            .map(|rest| rest.split(',').next().unwrap().parse::<u64>().unwrap())
            .sum();
        assert_eq!(sum, 180 + 300 + 180);
        assert!(ENSURE_FIREWALL_SECONDS >= sum + 60);
        // The server refuses apt without the kernel's answer.
        assert!(body.contains("not kernel_empty"));
    }
}
