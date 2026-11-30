//! Hash-only enrollment: the caller retains the CSPRNG bearer token locally.
use super::*;
use std::io::Read;

#[derive(Debug, Args)]
pub struct RegisterArgs {
    #[arg(long)]
    device_id: String,
    #[arg(long, default_value_t = 86400)]
    ttl_secs: u64,
}

pub(super) enum Delivery<'a> {
    File(&'a Path),
    Hash(&'a str),
}

pub(super) fn run(path: &Path, args: RegisterArgs) -> Result<()> {
    let mut input = Vec::new();
    std::io::stdin().take(66).read_to_end(&mut input)?;
    let digest = std::str::from_utf8(&input)
        .unwrap_or("")
        .trim_end_matches('\n');
    anyhow::ensure!(
        digest.len() == 64 && digest.bytes().all(|c| c.is_ascii_hexdigit()),
        "expected one SHA-256 invitation digest on stdin"
    );
    let now = registry::unix_now()?;
    register_hash_retrying(
        || {
            invite_with_purpose(
                path,
                &args.device_id,
                Delivery::Hash(digest),
                args.ttl_secs,
                now,
                false,
                InvitationProfile::Manual(None),
            )
        },
        || std::thread::sleep(std::time::Duration::from_secs(1)),
    )?;
    println!("hash-only invitation registered");
    Ok(())
}

fn transient_registry(error: &anyhow::Error) -> bool {
    const MARKERS: [&str; 2] = [
        "device registry transaction busy",
        "registry rollback or same-generation equivocation rejected",
    ];
    error.chain().any(|item| {
        let text = item.to_string();
        MARKERS.contains(&text.as_str())
    })
}

fn register_hash_retrying(
    mut attempt: impl FnMut() -> Result<()>,
    mut pause: impl FnMut(),
) -> Result<()> {
    match attempt() {
        Ok(()) => Ok(()),
        Err(error) if transient_registry(&error) => {
            pause();
            attempt()
        }
        Err(error) => Err(error),
    }
}

pub(super) fn prepare(delivery: &Delivery<'_>) -> (Option<zeroize::Zeroizing<String>>, String) {
    match delivery {
        Delivery::File(_) => {
            let token = enrollment::new_invitation_token();
            let digest = hex::encode(Sha256::digest(token.as_bytes()));
            (Some(token), digest)
        }
        Delivery::Hash(digest) => (None, digest.to_ascii_lowercase()),
    }
}

#[cfg(test)]
#[path = "invitation_hash_tests.rs"]
mod tests;
