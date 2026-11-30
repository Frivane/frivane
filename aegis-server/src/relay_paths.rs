//! Per-install neutral mounts for the legacy shared-token carrier (audit
//! finding 8).
//!
//! The shared default catalog is public source, so a prober can enumerate
//! it. An installed relay therefore accepts one random WebSocket mount and
//! one random gRPC mount chosen at installation, and issued client bundles
//! carry exactly that pair. Mounts of previously issued profiles stay only
//! where the installer migrated an existing configuration whose credential
//! is kept; they are explicit compatibility pool entries, never defaults.
//! A path is not a credential and grants no authentication. MASQUE/QUIC
//! mounts and the device-enrolled carrier paths are outside this policy.

use crate::config::TransportConfig;
use aegis_core::config_types::{
    is_branded_relay_path, DEFAULT_GRPC_PATH, DEFAULT_GRPC_PATH_POOL, DEFAULT_WEBSOCKET_PATH,
    DEFAULT_WEBSOCKET_PATH_POOL, LEGACY_BRANDED_GRPC_PATH, LEGACY_BRANDED_WEBSOCKET_PATH,
};
use anyhow::Context;
use rand::{CryptoRng, RngCore};
use std::{io, path::Path};

/// Upper bound for an issued mount; generated mounts are much shorter.
pub const MAX_PATH_BYTES: usize = 128;
const WEBSOCKET_PREFIXES: [&str; 6] = ["ws", "socket", "live", "events", "stream", "realtime"];
const GRPC_SERVICES: [&str; 5] = ["Session", "Stream", "Channel", "Sync", "Events"];
const GRPC_METHODS: [&str; 4] = ["Open", "Connect", "Attach", "Subscribe"];
/// 96 random bits in each mount; the words carry no secrecy.
const RANDOM_BYTES: usize = 12;

/// The exact mounts an installer writes for one relay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallPaths {
    pub websocket_path: String,
    pub grpc_path: String,
    /// Explicit migration entries; empty for a fresh installation.
    pub websocket_path_pool: Vec<String>,
    pub grpc_path_pool: Vec<String>,
}

impl InstallPaths {
    /// `key=value` lines for the installer shell. Pools are TOML inline
    /// arrays; every value is single-line by construction.
    pub fn to_protocol_lines(&self) -> String {
        format!(
            "websocket_path={}\ngrpc_path={}\nwebsocket_path_pool={}\ngrpc_path_pool={}\n",
            self.websocket_path,
            self.grpc_path,
            toml_array(&self.websocket_path_pool),
            toml_array(&self.grpc_path_pool)
        )
    }
}

fn toml_array(values: &[String]) -> String {
    toml::Value::Array(values.iter().cloned().map(toml::Value::String).collect()).to_string()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A fresh neutral pair from the supplied cryptographic generator.
pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> io::Result<InstallPaths> {
    let mut bytes = [0u8; 2 * RANDOM_BYTES + 3];
    rng.try_fill_bytes(&mut bytes)
        .map_err(|_| io::Error::other("installer path entropy unavailable"))?;
    let (websocket, rest) = bytes.split_at(RANDOM_BYTES);
    let (grpc, words) = rest.split_at(RANDOM_BYTES);
    let paths = InstallPaths {
        websocket_path: format!(
            "/{}/{}",
            WEBSOCKET_PREFIXES[usize::from(words[0]) % WEBSOCKET_PREFIXES.len()],
            hex(websocket)
        ),
        // A gRPC package segment must start with a letter.
        grpc_path: format!(
            "/n{}.v1.{}/{}",
            hex(grpc),
            GRPC_SERVICES[usize::from(words[1]) % GRPC_SERVICES.len()],
            GRPC_METHODS[usize::from(words[2]) % GRPC_METHODS.len()]
        ),
        websocket_path_pool: Vec::new(),
        grpc_path_pool: Vec::new(),
    };
    debug_assert!(is_per_install_websocket_path(&paths.websocket_path));
    debug_assert!(is_per_install_grpc_path(&paths.grpc_path));
    Ok(paths)
}

fn path_shape(path: &str) -> bool {
    (2..=MAX_PATH_BYTES).contains(&path.len())
        && path.starts_with('/')
        && !path.ends_with('/')
        && !path.contains("//")
        && path
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/._-".contains(&byte))
        && !path
            .split('/')
            .any(|segment| segment == "." || segment == "..")
}

fn identifier(value: &str) -> bool {
    value
        .chars()
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic())
        && value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '_')
}

/// A mount that may be issued for the legacy WebSocket carrier.
pub fn is_neutral_websocket_path(path: &str) -> bool {
    path_shape(path)
        && !is_branded_relay_path(path)
        && path != aegis_core::carrier_program::SECURE_WS_PATH
}

/// A `/package.Service/Method` mount that may be issued for legacy gRPC.
pub fn is_neutral_grpc_path(path: &str) -> bool {
    path_shape(path)
        && !is_branded_relay_path(path)
        && path != aegis_core::secure_channel::GRPC_PATH
        && path != aegis_core::secure_channel::enrollment_tls::GRPC_PATH
        && path[1..].split_once('/').is_some_and(|(service, method)| {
            service.contains('.') && service.split('.').all(identifier) && identifier(method)
        })
}

fn shared_catalog(path: &str) -> bool {
    [DEFAULT_WEBSOCKET_PATH, DEFAULT_GRPC_PATH]
        .into_iter()
        .chain(DEFAULT_WEBSOCKET_PATH_POOL)
        .chain(DEFAULT_GRPC_PATH_POOL)
        .chain([LEGACY_BRANDED_WEBSOCKET_PATH, LEGACY_BRANDED_GRPC_PATH])
        .any(|shared| shared == path)
}

/// Neutral and absent from every public catalog.
pub fn is_per_install_websocket_path(path: &str) -> bool {
    is_neutral_websocket_path(path) && !shared_catalog(path)
}

/// Neutral and absent from every public catalog.
pub fn is_per_install_grpc_path(path: &str) -> bool {
    is_neutral_grpc_path(path) && !shared_catalog(path)
}

/// The exact pair to issue in a client bundle for this relay: its primary
/// when neutral, otherwise its first neutral accepted compatibility mount.
/// A relay that accepts no neutral mount in a family is refused, so a branded
/// mount is never published in a new bundle.
pub fn issued(transport: &TransportConfig) -> anyhow::Result<(String, String)> {
    let websocket = std::iter::once(&transport.websocket_path)
        .chain(&transport.websocket_path_pool)
        .find(|path| is_neutral_websocket_path(path) && transport.accepts_websocket_path(path))
        .ok_or_else(|| anyhow::anyhow!("relay accepts no neutral WebSocket mount to issue"))?;
    let grpc = std::iter::once(&transport.grpc_path)
        .chain(&transport.grpc_path_pool)
        .find(|path| is_neutral_grpc_path(path) && transport.accepts_grpc_path(path))
        .ok_or_else(|| anyhow::anyhow!("relay accepts no neutral gRPC mount to issue"))?;
    Ok((websocket.clone(), grpc.clone()))
}

fn migrated_pool(primary: &str, previous: &str, pool: &[String]) -> Vec<String> {
    let mut kept = Vec::new();
    for path in std::iter::once(previous).chain(pool.iter().map(String::as_str)) {
        if path != primary && !path.trim().is_empty() && !kept.iter().any(|kept| kept == path) {
            kept.push(path.to_owned());
        }
    }
    kept
}

/// Rewrite an existing relay's mounts while keeping every mount its issued
/// profiles may use. Existing per-install primaries are kept, so repeating a
/// migration is stable; shared or branded primaries are replaced by a fresh
/// pair and remain only as explicit compatibility entries.
pub fn migrate<R: RngCore + CryptoRng>(
    transport: &TransportConfig,
    rng: &mut R,
) -> io::Result<InstallPaths> {
    let fresh = generate(rng)?;
    let websocket_path = if is_per_install_websocket_path(&transport.websocket_path) {
        transport.websocket_path.clone()
    } else {
        fresh.websocket_path
    };
    let grpc_path = if is_per_install_grpc_path(&transport.grpc_path) {
        transport.grpc_path.clone()
    } else {
        fresh.grpc_path
    };
    Ok(InstallPaths {
        websocket_path_pool: migrated_pool(
            &websocket_path,
            &transport.websocket_path,
            &transport.websocket_path_pool,
        ),
        grpc_path_pool: migrated_pool(&grpc_path, &transport.grpc_path, &transport.grpc_path_pool),
        websocket_path,
        grpc_path,
    })
}

/// How a (re)install chose its mounts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanMode {
    /// No issued profile can use the previous mounts: a fresh pair.
    Fresh,
    /// The relay credential is kept: every previously accepted mount stays.
    Migrate,
}

impl PlanMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::Migrate => "migrate",
        }
    }
}

/// Mounts for a relay configuration about to be written with `credential`.
/// Without an existing configuration the relay gets a fresh pair. An existing
/// one must load through the real loader, otherwise this fails closed: an
/// unreadable configuration cannot show which profiles were issued, and a
/// fresh pair would strand them. The same primary credential migrates every
/// accepted mount; a different credential cannot authenticate old profiles,
/// so it gets a fresh pair.
pub fn plan<R: RngCore + CryptoRng>(
    config_path: &Path,
    credential: &str,
    rng: &mut R,
) -> anyhow::Result<(PlanMode, InstallPaths)> {
    match std::fs::symlink_metadata(config_path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok((PlanMode::Fresh, generate(rng)?));
        }
        Err(error) => {
            return Err(error).context("existing relay configuration cannot be inspected");
        }
        Ok(_) => {}
    }
    let cfg = crate::config::load(config_path)
        .context("existing relay configuration cannot be loaded")?;
    if !credential.is_empty() && cfg.auth_token == credential {
        Ok((PlanMode::Migrate, migrate(&cfg.transport, rng)?))
    } else {
        Ok((PlanMode::Fresh, generate(rng)?))
    }
}

/// The credential of a relay configuration an upgrade keeps unchanged, read
/// by the real loader (any valid TOML spelling; a duplicate key is invalid
/// TOML and refused). Refuses an unloadable configuration, one without a
/// shared credential, a supplied credential that differs (a bundle with
/// another credential would not match the unchanged relay), and one that
/// accepts no neutral mount to issue (a relay from before neutral primaries
/// that only names branded mounts). Such a relay is not rewritten without
/// `--force`; `--force` with the kept credential migrates it instead.
pub fn kept_credential(
    config_path: &Path,
    supplied: Option<&str>,
) -> anyhow::Result<zeroize::Zeroizing<String>> {
    let cfg = crate::config::load(config_path)
        .context("existing relay configuration cannot be loaded")?;
    anyhow::ensure!(
        !cfg.auth_token.is_empty(),
        "existing relay configuration has no shared relay credential"
    );
    if let Some(supplied) = supplied {
        anyhow::ensure!(
            supplied == cfg.auth_token,
            "supplied relay credential differs from the unchanged relay configuration; rerun with --force to rewrite the configuration with it"
        );
    }
    // The same resolution the bundle renderer applies later, so its refusal
    // cannot come after the installer has changed anything.
    issued(&cfg.transport).context(
        "unchanged relay configuration accepts no neutral mount to issue; rerun with --force and the current credential to migrate it",
    )?;
    Ok(zeroize::Zeroizing::new(cfg.auth_token.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{rngs::StdRng, SeedableRng};

    #[test]
    fn plan_migrates_kept_credential_and_fails_closed_on_unloadable_config() {
        let dir = tempfile::tempdir().unwrap();
        let token = "0123456789abcdef".repeat(4);
        let write = |name: &str, text: String| {
            let path = dir.path().join(name);
            aegis_core::secret_file::write_private_new(&path, text.as_bytes()).unwrap();
            path
        };
        let head = |quote: char| {
            format!(
                "listen = \"127.0.0.1:8443\"\ncert = \"c.pem\"\nkey = \"k.pem\"\nauth_token = {quote}{token}{quote}\n\n[transport]\nwebsocket_path_pool = [\"/aegis/ws\"]\n"
            )
        };
        let mut rng = StdRng::seed_from_u64(36);
        for quote in ['"', '\''] {
            let config = write(&format!("q{}.toml", u32::from(quote)), head(quote));
            let (mode, paths) = plan(&config, &token, &mut rng).unwrap();
            assert_eq!(mode, PlanMode::Migrate);
            assert_eq!(paths.websocket_path_pool, ["/socket", "/aegis/ws"]);
            let (mode, paths) = plan(&config, &"fedcba9876543210".repeat(4), &mut rng).unwrap();
            assert_eq!(mode, PlanMode::Fresh);
            assert!(paths.websocket_path_pool.is_empty());
        }
        let absent = dir.path().join("absent.toml");
        assert_eq!(plan(&absent, &token, &mut rng).unwrap().0, PlanMode::Fresh);
        let broken = write(
            "broken.toml",
            head('"').replace("[transport]", "[transport"),
        );
        assert!(plan(&broken, &token, &mut rng).is_err());
        let duplicate = write(
            "duplicate.toml",
            head('"').replace(
                "\n\n[transport]",
                &format!("\nauth_token = \"{token}\"\n\n[transport]"),
            ),
        );
        assert!(plan(&duplicate, &token, &mut rng).is_err());
        // An unchanged configuration keeps exactly its own credential.
        let kept = write("kept.toml", head('\''));
        assert_eq!(kept_credential(&kept, None).unwrap().as_str(), token);
        assert_eq!(
            kept_credential(&kept, Some(&token)).unwrap().as_str(),
            token
        );
        assert!(kept_credential(&kept, Some(&"fedcba9876543210".repeat(4))).is_err());
        assert!(kept_credential(&broken, None).is_err());
        assert!(kept_credential(&duplicate, None).is_err());
        assert!(kept_credential(&absent, Some(&token)).is_err());
        // Unchanged, a branded-only relay has no neutral pair to issue.
        let branded = write(
            "branded.toml",
            head('"').replace(
                "websocket_path_pool = [\"/aegis/ws\"]",
                "websocket_path = \"/aegis/ws\"\nwebsocket_path_pool = []\ngrpc_path = \"/aegis.tunnel.v1.TunnelService/Open\"\ngrpc_path_pool = []",
            ),
        );
        assert!(kept_credential(&branded, None).is_err());
        assert!(kept_credential(&branded, Some(&token)).is_err());
        // --force with the kept credential migrates it instead.
        let (mode, paths) = plan(&branded, &token, &mut rng).unwrap();
        assert_eq!(mode, PlanMode::Migrate);
        assert_eq!(paths.websocket_path_pool, ["/aegis/ws"]);
    }

    struct Broken;
    impl RngCore for Broken {
        fn next_u32(&mut self) -> u32 {
            unreachable!()
        }
        fn next_u64(&mut self) -> u64 {
            unreachable!()
        }
        fn fill_bytes(&mut self, _: &mut [u8]) {
            unreachable!()
        }
        fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), rand::Error> {
            Err(rand::Error::new(io::Error::other(
                "controlled entropy failure",
            )))
        }
    }
    impl CryptoRng for Broken {}

    #[test]
    fn generated_pairs_are_neutral_distinct_and_refuse_without_entropy() {
        let mut rng = StdRng::seed_from_u64(8);
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..256 {
            let paths = generate(&mut rng).unwrap();
            assert!(is_per_install_websocket_path(&paths.websocket_path));
            assert!(is_per_install_grpc_path(&paths.grpc_path));
            assert!(paths.websocket_path_pool.is_empty() && paths.grpc_path_pool.is_empty());
            assert!(seen.insert(paths.websocket_path));
            assert!(seen.insert(paths.grpc_path));
        }
        assert!(generate(&mut Broken).is_err());
    }

    #[test]
    fn neutral_validators_refuse_branded_reserved_and_malformed_mounts() {
        for path in [
            LEGACY_BRANDED_WEBSOCKET_PATH,
            "/Aegis/ws",
            "ws",
            "/",
            "/ws/",
            "//ws",
            "/ws/../x",
            "/ws?x=1",
            "/ws\"",
            aegis_core::carrier_program::SECURE_WS_PATH,
        ] {
            assert!(!is_neutral_websocket_path(path), "{path}");
        }
        for path in [
            LEGACY_BRANDED_GRPC_PATH,
            "/AEGIS.v1.S/Open",
            "/Service/Open",
            "/pkg.Service",
            "/pkg.Service/Open/x",
            "/1pkg.Service/Open",
            "/pkg.Service/Op-en",
            aegis_core::secure_channel::GRPC_PATH,
            aegis_core::secure_channel::enrollment_tls::GRPC_PATH,
        ] {
            assert!(!is_neutral_grpc_path(path), "{path}");
        }
        assert!(is_neutral_websocket_path(DEFAULT_WEBSOCKET_PATH));
        assert!(!is_per_install_websocket_path(DEFAULT_WEBSOCKET_PATH));
        assert!(is_neutral_grpc_path(DEFAULT_GRPC_PATH));
        assert!(!is_per_install_grpc_path(DEFAULT_GRPC_PATH));
    }

    #[test]
    fn protocol_lines_quote_pools_as_toml() {
        let lines = InstallPaths {
            websocket_path: "/live/00".into(),
            grpc_path: "/n00.v1.Stream/Open".into(),
            websocket_path_pool: vec!["/ws".into(), "/odd\"quote".into()],
            grpc_path_pool: Vec::new(),
        }
        .to_protocol_lines();
        assert_eq!(lines.lines().count(), 4);
        let pool = lines.lines().nth(2).unwrap().split_once('=').unwrap().1;
        let parsed: toml::Value = toml::from_str(&format!("v = {pool}")).unwrap();
        assert_eq!(parsed["v"][1].as_str(), Some("/odd\"quote"));
        assert!(lines.ends_with("grpc_path_pool=[]\n"));
    }
}
