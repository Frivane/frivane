//! Unix-only application of the owned UID guard; no network listener or CA key.
use crate::egress_nft::{self, Policy};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

#[derive(Debug, clap::Args)]
pub struct Args {
    #[arg(long)]
    config: std::path::PathBuf,
    #[arg(long)]
    print_rules: bool,
    /// Only the installer records persistent custody; boot hooks stay read-only.
    #[arg(long, conflicts_with = "print_rules")]
    record_install: bool,
}

pub async fn run(args: Args) -> anyhow::Result<()> {
    if args.print_rules {
        print!("{}", rules(&args.config)?);
        Ok(())
    } else {
        apply(&args.config, args.record_install).await
    }
}

fn bounded_text(path: &str) -> anyhow::Result<String> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(65_537)
        .read_to_end(&mut bytes)?;
    anyhow::ensure!(bytes.len() <= 65_536, "system configuration bound exceeded");
    String::from_utf8(bytes).map_err(|_| anyhow::anyhow!("system configuration encoding rejected"))
}

fn relay_uid() -> anyhow::Result<u32> {
    let text = bounded_text("/etc/passwd")?;
    let uid = text
        .lines()
        .find_map(|line| {
            let mut fields = line.split(':');
            if fields.next()? != "aegis-own-relay" {
                return None;
            }
            fields.next()?;
            fields.next()?.parse::<u32>().ok()
        })
        .ok_or_else(|| anyhow::anyhow!("dedicated local relay UID missing"))?;
    anyhow::ensure!(uid != 0, "relay must not run as root");
    Ok(uid)
}

fn resolvers() -> anyhow::Result<Vec<IpAddr>> {
    let text = match bounded_text("/etc/resolv.conf") {
        Ok(text) => text,
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
        {
            // At early boot systemd-resolved's symlink target can be absent.
            // Only standard loopback DNS sockets are granted, never metadata HTTP.
            return Ok(["127.0.0.1", "127.0.0.53", "127.0.0.54", "::1"]
                .iter()
                .map(|s| s.parse().expect("static IP"))
                .collect());
        }
        Err(error) => return Err(error),
    };
    let mut result = Vec::new();
    for line in text.lines() {
        let mut fields = line
            .split(['#', ';'])
            .next()
            .unwrap_or("")
            .split_whitespace();
        if fields.next() != Some("nameserver") {
            continue;
        }
        let ip = fields
            .next()
            .ok_or_else(|| anyhow::anyhow!("resolver address missing"))?
            .parse::<IpAddr>()
            .map_err(|_| anyhow::anyhow!("resolver address rejected"))?
            .to_canonical();
        if !result.contains(&ip) {
            result.push(ip);
        }
    }
    Ok(result)
}

pub fn rules(config: &Path) -> anyhow::Result<String> {
    aegis_core::secret_file::trusted_parent(config)?;
    let config = crate::config::load(config)?;
    let policy = Policy {
        local: config.target_policy.profile == crate::config::TargetPolicyProfile::FullVpnEgress
            && config.target_policy.allow_local_network,
        smtp: config.target_policy.allowed_ports.contains(&25),
        blocked: config.target_policy.blocked_addresses.clone(),
        enrollment: config
            .transport
            .own_enrollment
            .as_ref()
            .map(|settings| settings.upstream.authority_address),
    };
    egress_nft::render(relay_uid()?, &policy, &resolvers()?).map_err(Into::into)
}

pub async fn apply(config: &Path, record_install: bool) -> anyhow::Result<()> {
    let parent = aegis_core::secret_file::trusted_parent(config)?;
    let script = rules(config)?;
    // Distro firewall units commonly mount /etc read-only. Their helper/nft
    // child share the private temporary namespace; no persistent write is needed.
    let mut file = tempfile::NamedTempFile::new()?;
    file.write_all(script.as_bytes())?;
    file.as_file().sync_all()?;
    let mut command = tokio::process::Command::new("nft");
    command
        .arg("-f")
        .arg(file.path())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let status = tokio::time::timeout(Duration::from_secs(10), command.status())
        .await
        .map_err(|_| anyhow::anyhow!("owned egress guard timed out"))??;
    anyhow::ensure!(
        status.success(),
        "owned egress guard failed; relay startup must refuse"
    );
    if record_install {
        let mut marker = tempfile::NamedTempFile::new_in(&parent)?;
        marker.write_all(b"owned-egress-v1\n")?;
        marker.as_file().sync_all()?;
        marker
            .persist(parent.join("egress.enabled"))
            .map_err(|_| anyhow::anyhow!("owned egress receipt failed"))?;
        aegis_core::secret_file::sync_directory(&parent)?;
    }
    Ok(())
}
