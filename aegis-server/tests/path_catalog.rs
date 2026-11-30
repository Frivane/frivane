//! Shared catalog/configuration admission contract and the per-install
//! neutral path policy (audit finding 8); no TLS/authentication/egress claim.

use aegis_core::{RelaySettings, Settings};
use aegis_server::config::{ServerConfig, TransportConfig};
use std::collections::{BTreeMap, BTreeSet};

fn paths(primary: &str, pool: &[String]) -> BTreeSet<String> {
    std::iter::once(primary.to_owned())
        .chain(pool.iter().cloned())
        .collect()
}

fn client_paths(client: &RelaySettings) -> [BTreeSet<String>; 3] {
    [
        paths(&client.websocket_path, &client.websocket_path_pool),
        paths(&client.grpc_path, &client.grpc_path_pool),
        paths(&client.masque_path, &client.masque_path_pool),
    ]
}

/// Legacy product-branded mounts. They are accepted only where a server
/// configuration names them explicitly (migration of previously issued
/// profiles); no default or freshly issued profile selects them.
const LEGACY_WEBSOCKET: &str = "/aegis/ws";
const LEGACY_GRPC: &str = "/aegis.tunnel.v1.TunnelService/Open";

fn expected_paths() -> [BTreeSet<String>; 3] {
    [
        ["/socket", "/ws", "/realtime/connect"]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        [
            "/rpc.Tunnel/Open",
            "/cdn.tunnel.v1.Session/Open",
            "/grpc.gateway.v1.Proxy/Connect",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect(),
        [
            "/.well-known/masque/udp",
            "/.well-known/masque/connect-udp",
            "/masque/v1/udp",
            "/relay/datagram",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect(),
    ]
}

fn refused(client: &RelaySettings, server: &TransportConfig) -> Vec<(usize, String)> {
    let families = client_paths(client);
    let masque: BTreeSet<_> = server.accepted_masque_paths().map(str::to_owned).collect();
    families
        .into_iter()
        .enumerate()
        .flat_map(|(family, paths)| {
            let masque = &masque;
            paths.into_iter().filter_map(move |path| {
                let accepted = match family {
                    0 => server.accepts_websocket_path(&path),
                    1 => server.accepts_grpc_path(&path),
                    2 => masque.contains(&path),
                    _ => unreachable!(),
                };
                (!accepted).then_some((family, path))
            })
        })
        .collect()
}

fn branded(path: &str) -> bool {
    path.to_ascii_lowercase().contains("aegis")
}

#[test]
fn shipped_server_example_accepts_every_default_client_catalog_path() {
    let defaults = RelaySettings::default();
    let client: Settings = toml::from_str(include_str!("../../config.example.toml"))
        .expect("actual shipped client example parses");
    let server: ServerConfig = toml::from_str(include_str!("../../aegis-server.toml.example"))
        .expect("actual shipped server example parses");
    assert_eq!(
        client_paths(&defaults),
        expected_paths(),
        "neutral three-family default catalog"
    );
    assert_eq!(
        client_paths(&client.relay),
        expected_paths(),
        "actual shipped client preserves catalog"
    );
    assert!(
        refused(&defaults, &TransportConfig::default()).is_empty(),
        "runtime server default accepts all ten paths"
    );
    assert_eq!(
        server.transport.websocket_path, "/socket",
        "neutral server primary"
    );
    assert_eq!(
        server.transport.grpc_path, "/rpc.Tunnel/Open",
        "neutral server primary"
    );
    assert!(!server.transport.accepts_websocket_path("/unconfigured"));
    assert!(!server.transport.accepts_grpc_path("/unconfigured"));
    let missing = refused(&defaults, &server.transport);
    eprintln!("catalog_validity default_client=10 shipped_client=10 runtime_server=10 shipped_server_refused={}", missing.len());
    assert!(
        missing.is_empty(),
        "shipped server refuses default client catalog entries: {missing:?}"
    );
    // Neither the runtime default nor the shipped example answers a legacy
    // branded mount differently from any other unknown path.
    for transport in [&TransportConfig::default(), &server.transport] {
        assert!(!transport.accepts_websocket_path(LEGACY_WEBSOCKET));
        assert!(!transport.accepts_grpc_path(LEGACY_GRPC));
    }
    for family in client_paths(&defaults)
        .iter()
        .chain(&client_paths(&client.relay))
    {
        assert!(!family.iter().any(|path| branded(path)), "{family:?}");
    }
}

#[test]
fn explicit_legacy_mounts_keep_previously_issued_profiles_working() {
    // Exact [transport] sections written by the installer before and after
    // 3db7f7f8. Explicit configuration is the migration authority.
    for legacy in [
        r#"
websocket_path = "/aegis/ws"
grpc_path = "/aegis.tunnel.v1.TunnelService/Open"
masque_path = "/.well-known/masque/udp"
websocket_path_pool = ["/ws", "/socket", "/realtime/connect"]
grpc_path_pool = ["/rpc.Tunnel/Open", "/cdn.tunnel.v1.Session/Open", "/grpc.gateway.v1.Proxy/Connect"]
masque_path_pool = ["/.well-known/masque/connect-udp", "/masque/v1/udp", "/relay/datagram"]
"#,
        r#"
websocket_path = "/socket"
grpc_path = "/rpc.Tunnel/Open"
masque_path = "/.well-known/masque/udp"
websocket_path_pool = ["/ws", "/realtime/connect", "/aegis/ws"]
grpc_path_pool = ["/cdn.tunnel.v1.Session/Open", "/grpc.gateway.v1.Proxy/Connect", "/aegis.tunnel.v1.TunnelService/Open"]
masque_path_pool = ["/.well-known/masque/connect-udp", "/masque/v1/udp", "/relay/datagram"]
"#,
    ] {
        let transport: TransportConfig = toml::from_str(legacy).expect("legacy section parses");
        assert!(transport.accepts_websocket_path(LEGACY_WEBSOCKET));
        assert!(transport.accepts_grpc_path(LEGACY_GRPC));
        assert!(refused(&RelaySettings::default(), &transport).is_empty());
    }
}

#[test]
fn explicit_server_mounts_preserve_exact_operator_acceptance() {
    let transport: TransportConfig = toml::from_str(
        r#"
websocket_path = "/operator/socket"
websocket_path_pool = []
grpc_path = "/operator.Service/Open"
grpc_path_pool = []
masque_path = "/operator/udp"
masque_path_pool = []
"#,
    )
    .expect("explicit paths parse");
    assert!(transport.accepts_websocket_path("/operator/socket"));
    assert!(transport.accepts_grpc_path("/operator.Service/Open"));
    assert_eq!(
        transport.accepted_masque_paths().collect::<Vec<_>>(),
        vec!["/operator/udp"]
    );
    assert_eq!(refused(&RelaySettings::default(), &transport).len(), 10);
    for unknown in [
        "/operator/socket/",
        "/operator/socket-extra",
        "/Operator/socket",
        "/operator.Service/Open",
        "/unconfigured",
    ] {
        assert!(!transport.accepts_websocket_path(unknown));
    }
    for unknown in [
        "/operator.Service/Open/",
        "/operator.Service/Open-extra",
        "/Operator.Service/Open",
        "/operator/socket",
        "/unconfigured",
    ] {
        assert!(!transport.accepts_grpc_path(unknown));
    }
}

/// The actual server binary's private installer path protocol.
fn installer_paths(
    config: Option<&std::path::Path>,
    action: &str,
) -> Option<BTreeMap<String, String>> {
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_aegis-server"));
    if let Some(config) = config {
        command.arg("--config").arg(config);
    }
    let output = command
        .args(["installer-paths", action])
        .stdin(std::process::Stdio::null())
        .output()
        .expect("actual server binary executes");
    if !output.status.success() {
        assert!(output.stdout.is_empty(), "refusal prints no partial pair");
        return None;
    }
    let text = String::from_utf8(output.stdout).expect("ASCII path protocol");
    let mut fields = BTreeMap::new();
    for line in text.lines() {
        let (key, value) = line.split_once('=').expect("key=value line");
        assert!(fields.insert(key.to_owned(), value.to_owned()).is_none());
    }
    Some(fields)
}

/// A private relay configuration the real loader admits (owner-only file,
/// accepted-format synthetic credential).
fn write_relay_config(path: &std::path::Path, transport: &str) {
    let token = "0123456789abcdef".repeat(4); // Synthetic accepted-format input.
    aegis_core::secret_file::write_private_new(
        path,
        format!(
            "listen = \"127.0.0.1:8443\"\ncert = \"c.pem\"\nkey = \"k.pem\"\nauth_token = \"{token}\"\n\n[transport]\n{transport}"
        )
        .as_bytes(),
    )
    .expect("private relay configuration");
}

fn shared_or_legacy(path: &str) -> bool {
    let [ws, grpc, _] = expected_paths();
    ws.contains(path) || grpc.contains(path) || path == LEGACY_WEBSOCKET || path == LEGACY_GRPC
}

fn assert_per_install_pair(fields: &BTreeMap<String, String>) {
    let ws = &fields["websocket_path"];
    let grpc = &fields["grpc_path"];
    for path in [ws, grpc] {
        assert!(path.starts_with('/') && path.len() <= 128, "{path}");
        assert!(
            path.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b)),
            "{path}"
        );
        assert!(!branded(path), "per-install path is branded: {path}");
        assert!(
            !shared_or_legacy(path),
            "per-install path is shared: {path}"
        );
        assert!(!path.contains("//") && !path.ends_with('/'), "{path}");
    }
    // gRPC shape: /package.Service/Method.
    let (service, method) = grpc[1..].split_once('/').expect("service/method");
    assert!(service.contains('.') && !method.is_empty() && !method.contains('/'));
    assert!(service
        .split('.')
        .chain(std::iter::once(method))
        .all(|ident| ident
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
            && ident.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')));
    assert_ne!(grpc, aegis_core::secure_channel::GRPC_PATH);
    assert_ne!(ws, aegis_core::carrier_program::SECURE_WS_PATH);
}

#[test]
fn installer_paths_generate_fresh_unbranded_per_install_pairs() {
    let first = installer_paths(None, "generate").expect("generator succeeds");
    let second = installer_paths(None, "generate").expect("generator succeeds");
    for fields in [&first, &second] {
        assert_eq!(
            fields.keys().map(String::as_str).collect::<Vec<_>>(),
            [
                "grpc_path",
                "grpc_path_pool",
                "websocket_path",
                "websocket_path_pool"
            ]
        );
        assert_per_install_pair(fields);
        assert_eq!(fields["websocket_path_pool"], "[]");
        assert_eq!(fields["grpc_path_pool"], "[]");
    }
    assert_ne!(first["websocket_path"], second["websocket_path"]);
    assert_ne!(first["grpc_path"], second["grpc_path"]);
}

#[test]
fn installer_paths_issue_one_neutral_accepted_pair_or_refuse() {
    let dir = tempfile::tempdir().expect("owned temporary directory");
    let write = |name: &str, transport: &str| {
        let path = dir.path().join(name);
        write_relay_config(&path, transport);
        path
    };
    let fresh = installer_paths(None, "generate").unwrap();
    let per_install = write(
        "per-install.toml",
        &format!(
            "websocket_path = \"{}\"\ngrpc_path = \"{}\"\nwebsocket_path_pool = []\ngrpc_path_pool = []\n",
            fresh["websocket_path"], fresh["grpc_path"]
        ),
    );
    let issued = installer_paths(Some(&per_install), "issued").expect("exact pair");
    assert_eq!(issued.len(), 2);
    assert_eq!(issued["websocket_path"], fresh["websocket_path"]);
    assert_eq!(issued["grpc_path"], fresh["grpc_path"]);
    // A pre-3db7f7f8 installation: the issued bundle uses an accepted
    // neutral mount, never the branded primary.
    let old = write(
        "old.toml",
        "websocket_path = \"/aegis/ws\"\ngrpc_path = \"/aegis.tunnel.v1.TunnelService/Open\"\nwebsocket_path_pool = [\"/ws\", \"/socket\", \"/realtime/connect\"]\ngrpc_path_pool = [\"/rpc.Tunnel/Open\", \"/cdn.tunnel.v1.Session/Open\"]\n",
    );
    let issued = installer_paths(Some(&old), "issued").expect("neutral accepted pair");
    assert_eq!(issued["websocket_path"], "/ws");
    assert_eq!(issued["grpc_path"], "/rpc.Tunnel/Open");
    for (index, branded_only) in [
        "websocket_path = \"/aegis/ws\"\nwebsocket_path_pool = []\ngrpc_path = \"/x.v1.S/Open\"\ngrpc_path_pool = []\n",
        "websocket_path = \"/ws\"\nwebsocket_path_pool = []\ngrpc_path = \"/aegis.tunnel.v1.TunnelService/Open\"\ngrpc_path_pool = [\"/AEGIS.v1.S/Open\"]\n",
    ]
    .into_iter()
    .enumerate()
    {
        let config = write(&format!("branded-{index}.toml"), branded_only);
        assert!(installer_paths(Some(&config), "issued").is_none());
    }
    let absent = dir.path().join("absent.toml");
    assert!(installer_paths(Some(&absent), "issued").is_none());
}

#[test]
fn installer_paths_migrate_keeps_every_previously_accepted_mount() {
    let dir = tempfile::tempdir().expect("owned temporary directory");
    let old = dir.path().join("old.toml");
    write_relay_config(
        &old,
        "websocket_path = \"/socket\"\ngrpc_path = \"/rpc.Tunnel/Open\"\nwebsocket_path_pool = [\"/ws\", \"/realtime/connect\", \"/aegis/ws\"]\ngrpc_path_pool = [\"/cdn.tunnel.v1.Session/Open\", \"/grpc.gateway.v1.Proxy/Connect\", \"/aegis.tunnel.v1.TunnelService/Open\"]\n",
    );
    let migrated = installer_paths(Some(&old), "migrate").expect("migration pair");
    assert_per_install_pair(&migrated);
    let pool = |key: &str| -> Vec<String> {
        let value: toml::Value = toml::from_str(&format!("v = {}", migrated[key])).unwrap();
        value["v"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(
        pool("websocket_path_pool"),
        ["/socket", "/ws", "/realtime/connect", "/aegis/ws"]
    );
    assert_eq!(
        pool("grpc_path_pool"),
        [
            "/rpc.Tunnel/Open",
            "/cdn.tunnel.v1.Session/Open",
            "/grpc.gateway.v1.Proxy/Connect",
            "/aegis.tunnel.v1.TunnelService/Open"
        ]
    );
    // A second migration keeps the per-install primaries and the pools.
    let again = dir.path().join("again.toml");
    write_relay_config(
        &again,
        &format!(
            "websocket_path = \"{}\"\ngrpc_path = \"{}\"\nwebsocket_path_pool = {}\ngrpc_path_pool = {}\n",
            migrated["websocket_path"],
            migrated["grpc_path"],
            migrated["websocket_path_pool"],
            migrated["grpc_path_pool"]
        ),
    );
    assert_eq!(installer_paths(Some(&again), "migrate").unwrap(), migrated);
}

// Actual shell producers require /bin/bash. All portable parser/admission
// assertions above remain enabled on every platform. Run this integration case
// under the parent-owned bounded process-group supervisor; it installs nothing.
#[cfg(unix)]
#[test]
fn actual_installer_and_renderer_issue_the_exact_per_install_pair() {
    use std::{
        fs,
        process::{Command, Stdio},
    };
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap();
    let dir = tempfile::tempdir().expect("owned temporary directory");
    let server_path = dir.path().join("server.toml");
    let installer = include_str!("../../install.sh");
    let start = installer
        .find("\nwrite_server_config() {\n")
        .expect("actual producer start");
    let end = installer[start..]
        .find("\ninstall_text_file() {\n")
        .expect("actual producer end")
        + start;
    let script_path = dir.path().join("actual-writer.sh");
    let script = format!("set -euo pipefail\numask 077\n{}\nwrite_server_config \"$1\" cert.pem key.pem \"$2\" 127.0.0.1:8443 \"${{@:3}}\"\n", &installer[start..end]);
    aegis_core::secret_file::write_private_new(&script_path, script.as_bytes())
        .expect("private actual writer");
    let token = "0123456789abcdef".repeat(4); // Synthetic accepted-format test input.
    let run_writer = |output: &std::path::Path, pair: &[&str]| {
        Command::new("/bin/bash")
            .arg(&script_path)
            .arg(output)
            .arg(&token)
            .args(pair)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("actual writer executes")
    };
    // An absent or malformed pair is refused before any configuration exists.
    for pair in [
        &[][..],
        &["/socket", "/rpc.Tunnel/Open", "[]"][..],
        &["/aegis/ws", "/x1.v1.Session/Open", "[]", "[]"][..],
        &[
            "/live/0a1b",
            "/aegis.tunnel.v1.TunnelService/Open",
            "[]",
            "[]",
        ][..],
        &["relative", "/x1.v1.Session/Open", "[]", "[]"][..],
    ] {
        let refused_path = dir.path().join("refused.toml");
        assert!(!run_writer(&refused_path, pair).success(), "{pair:?}");
        assert!(!refused_path.exists(), "{pair:?}");
    }
    let generated = installer_paths(None, "generate").expect("generator succeeds");
    let pair = [
        generated["websocket_path"].as_str(),
        generated["grpc_path"].as_str(),
        generated["websocket_path_pool"].as_str(),
        generated["grpc_path_pool"].as_str(),
    ];
    assert!(
        run_writer(&server_path, &pair).success(),
        "actual writer must succeed before catalog assertion"
    );
    let server: ServerConfig =
        toml::from_str(&fs::read_to_string(&server_path).expect("actual generated server config"))
            .expect("actual generated server parses");
    assert_eq!(server.auth_token, token, "actual producer positive");
    assert_eq!(server.transport.websocket_path, generated["websocket_path"]);
    assert_eq!(server.transport.grpc_path, generated["grpc_path"]);
    assert!(server.transport.websocket_path_pool.is_empty());
    assert!(server.transport.grpc_path_pool.is_empty());
    let [shared_ws, shared_grpc, masque] = expected_paths();
    for path in shared_ws
        .iter()
        .map(String::as_str)
        .chain([LEGACY_WEBSOCKET])
    {
        assert!(!server.transport.accepts_websocket_path(path), "{path}");
    }
    for path in shared_grpc.iter().map(String::as_str).chain([LEGACY_GRPC]) {
        assert!(!server.transport.accepts_grpc_path(path), "{path}");
    }
    assert_eq!(
        server
            .transport
            .accepted_masque_paths()
            .map(str::to_owned)
            .collect::<BTreeSet<_>>(),
        masque,
        "MASQUE/QUIC mounts are unchanged"
    );
    let ca = dir.path().join("ca.pem");
    aegis_core::secret_file::write_private_new(&ca, b"synthetic fixture CA\n")
        .expect("private temporary CA");
    let auth = dir.path().join("auth");
    aegis_core::secret_file::write_private_new(&auth, token.as_bytes())
        .expect("private synthetic token");
    let render = |bundle: &std::path::Path, server_config: Option<&std::path::Path>| {
        let mut command = Command::new("/bin/bash");
        command
            .arg(root.join("scripts/render-client-bundle.sh"))
            .arg(bundle)
            .arg("192.0.2.9:443")
            .arg("fixture.example")
            .arg("--auth-token-stdin")
            .arg(&ca)
            .arg(env!("CARGO_BIN_EXE_aegis-server"))
            .env_remove("AEGIS_BUNDLE_SERVER_CONFIG")
            .stdin(Stdio::from(
                fs::File::open(&auth).expect("owned token stdin"),
            ))
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(server_config) = server_config {
            command.env("AEGIS_BUNDLE_SERVER_CONFIG", server_config);
        }
        command.status().expect("actual complete renderer executes")
    };
    let bundle = dir.path().join("bundle");
    assert!(
        render(&bundle, Some(&server_path)).success(),
        "actual verified Rust reader/renderer must succeed before catalog assertion"
    );
    for name in ["aegis-client.toml", "aegis-client-privileged-dns.toml"] {
        let client: Settings = toml::from_str(
            &fs::read_to_string(bundle.join(name)).expect("actual rendered profile"),
        )
        .expect("actual rendered profile parses");
        assert_eq!(client.relay.auth_token, token, "actual renderer positive");
        assert_eq!(client.relay.server, "192.0.2.9:443");
        assert_eq!(client.relay.websocket_path, generated["websocket_path"]);
        assert_eq!(client.relay.grpc_path, generated["grpc_path"]);
        assert!(client.relay.websocket_path_pool.is_empty(), "exact pair");
        assert!(client.relay.grpc_path_pool.is_empty(), "exact pair");
        assert_eq!(client.relay.masque_path, "/.well-known/masque/udp");
        assert!(
            refused(&client.relay, &server.transport).is_empty(),
            "actual installed pair supports each rendered path"
        );
    }
    // A server configuration without a neutral accepted pair is refused
    // before any client profile is published.
    let branded_server = dir.path().join("branded.toml");
    aegis_core::secret_file::write_private_new(
        &branded_server,
        fs::read_to_string(&server_path)
            .unwrap()
            .replace(&generated["websocket_path"], LEGACY_WEBSOCKET)
            .as_bytes(),
    )
    .unwrap();
    let refused_bundle = dir.path().join("refused-bundle");
    assert!(!render(&refused_bundle, Some(&branded_server)).success());
    assert!(!refused_bundle.join("aegis-client.toml").exists());
    // Callers that pass no server configuration keep the shared neutral
    // primaries and inherit the neutral default catalog.
    let shared = dir.path().join("shared-bundle");
    assert!(render(&shared, None).success());
    let client: Settings = toml::from_str(
        &fs::read_to_string(shared.join("aegis-client.toml")).expect("shared profile"),
    )
    .expect("shared profile parses");
    for (emitted, canonical) in client_paths(&client.relay)
        .into_iter()
        .zip(expected_paths())
    {
        assert!(!emitted.is_empty());
        assert!(emitted.is_subset(&canonical), "{emitted:?}");
    }
}

/// The `[transport]` section an installer wrote before per-install mounts.
#[cfg(unix)]
const PREVIOUS_TRANSPORT: &str = "websocket_path = \"/socket\"\ngrpc_path = \"/rpc.Tunnel/Open\"\nwebsocket_path_pool = [\"/ws\", \"/realtime/connect\", \"/aegis/ws\"]\ngrpc_path_pool = [\"/cdn.tunnel.v1.Session/Open\", \"/grpc.gateway.v1.Proxy/Connect\", \"/aegis.tunnel.v1.TunnelService/Open\"]\n";

#[cfg(unix)]
fn installer_section<'a>(installer: &'a str, start: &str, end: &str) -> &'a str {
    let first = installer
        .find(start)
        .expect("actual installer section start");
    let last = installer[first..]
        .find(end)
        .expect("actual installer section end")
        + first;
    &installer[first..last]
}

/// The actual installer functions behind a forced reinstall's path choice,
/// run by `/bin/bash` with the actual server binary. Synthetic input only.
#[cfg(unix)]
struct ChoiceFixture {
    dir: tempfile::TempDir,
    script: std::path::PathBuf,
}

#[cfg(unix)]
const KEPT_TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[cfg(unix)]
impl ChoiceFixture {
    fn new() -> Self {
        let installer = include_str!("../../install.sh");
        let functions = installer_section(
            installer,
            "\nwrite_server_config() {\n",
            "\ninstall_text_file() {\n",
        );
        let dir = tempfile::tempdir().expect("owned temporary directory");
        let script = dir.path().join("actual-choice.sh");
        aegis_core::secret_file::write_private_new(
            &script,
            format!(
                "set -euo pipefail\n{functions}\ncase \"$1\" in\n  choose) shift; choose_server_install_paths \"$@\" ;;\nesac\n"
            )
            .as_bytes(),
        )
        .expect("private actual installer functions");
        Self { dir, script }
    }

    fn config(&self, name: &str, head: &str, transport: &str) -> std::path::PathBuf {
        let path = self.dir.path().join(name);
        aegis_core::secret_file::write_private_new(
            &path,
            format!(
                "listen = \"127.0.0.1:8443\"\ncert = \"c.pem\"\nkey = \"k.pem\"\n{head}\n\n[transport]\n{transport}"
            )
            .as_bytes(),
        )
        .expect("private relay configuration");
        path
    }

    fn run(&self, args: &[&str]) -> (bool, String) {
        let output = std::process::Command::new("/bin/bash")
            .arg(&self.script)
            .args(args)
            .stdin(std::process::Stdio::null())
            .output()
            .expect("actual installer functions execute");
        (
            output.status.success(),
            String::from_utf8(output.stdout).expect("ASCII protocol"),
        )
    }

    fn choose(
        &self,
        config: &std::path::Path,
        token: &str,
        extra: &[&str],
    ) -> (bool, String, BTreeMap<String, String>) {
        let mut args = vec![
            "choose",
            env!("CARGO_BIN_EXE_aegis-server"),
            config.to_str().unwrap(),
            token,
        ];
        args.extend_from_slice(extra);
        let (ok, text) = self.run(&args);
        let fields = text
            .lines()
            .filter_map(|line| line.split_once('='))
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
            .collect();
        (ok, text, fields)
    }
}

#[cfg(unix)]
fn toml_pool(fields: &BTreeMap<String, String>, key: &str) -> Vec<String> {
    let value: toml::Value = toml::from_str(&format!("v = {}", fields[key])).unwrap();
    value["v"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect()
}

/// An upgrade that keeps the relay configuration reads its credential only
/// through the real loader: every valid TOML spelling, never a line match.
#[cfg(unix)]
#[test]
fn unchanged_configuration_credential_is_read_by_the_real_loader() {
    let fixture = ChoiceFixture::new();
    for (name, line) in [
        ("double.toml", format!("auth_token = \"{KEPT_TOKEN}\"")),
        ("single.toml", format!("auth_token = '{KEPT_TOKEN}'")),
        ("tight.toml", format!("auth_token='{KEPT_TOKEN}'")),
        (
            "comment.toml",
            format!("auth_token =  \"{KEPT_TOKEN}\"  # kept"),
        ),
        (
            "quoted-key.toml",
            format!("\"auth_token\" = '''{KEPT_TOKEN}'''"),
        ),
    ] {
        let path = fixture.config(name, &line, PREVIOUS_TRANSPORT);
        for supplied in ["", KEPT_TOKEN] {
            let (ok, text, fields) = fixture.choose(&path, supplied, &["keep"]);
            assert!(ok, "{name}: {text}");
            assert_eq!(
                fields.get("mode").map(String::as_str),
                Some("keep"),
                "{name}"
            );
            assert_eq!(
                fields.get("credential").map(String::as_str),
                Some(KEPT_TOKEN),
                "{name}"
            );
        }
    }
    // A different supplied credential, a duplicate key or a malformed file
    // would make the bundle diverge from the unchanged relay: refuse.
    let double = fixture.config(
        "different.toml",
        &format!("auth_token = \"{KEPT_TOKEN}\""),
        PREVIOUS_TRANSPORT,
    );
    let other = "fedcba9876543210".repeat(4);
    let duplicate = fixture.config(
        "duplicate.toml",
        &format!("auth_token = \"{KEPT_TOKEN}\"\nauth_token = \"{other}\""),
        PREVIOUS_TRANSPORT,
    );
    let broken = fixture.config(
        "broken.toml",
        &format!("auth_token = \"{KEPT_TOKEN}\""),
        "[transport\n",
    );
    // A valid relay that accepts only branded mounts has no neutral pair to
    // issue while it stays unchanged.
    let branded = fixture.config(
        "branded.toml",
        &format!("auth_token = \"{KEPT_TOKEN}\""),
        "websocket_path = \"/aegis/ws\"\ngrpc_path = \"/aegis.tunnel.v1.TunnelService/Open\"\nwebsocket_path_pool = []\ngrpc_path_pool = []\n",
    );
    for (path, supplied) in [
        (&double, other.as_str()),
        (&duplicate, ""),
        (&broken, ""),
        (&branded, ""),
        (&branded, KEPT_TOKEN),
    ] {
        let (ok, text, _) = fixture.choose(path, supplied, &["keep"]);
        assert!(!ok, "must refuse: {}", path.display());
        assert!(text.is_empty(), "no partial answer: {text}");
    }
}

/// A forced reinstall that keeps the relay credential keeps every previously
/// accepted mount, whatever valid TOML quoting the configuration uses.
#[cfg(unix)]
#[test]
fn forced_reinstall_with_kept_credential_migrates_in_both_quote_styles() {
    let fixture = ChoiceFixture::new();
    for (name, line) in [
        ("double.toml", format!("auth_token = \"{KEPT_TOKEN}\"")),
        ("single.toml", format!("auth_token = '{KEPT_TOKEN}'")),
    ] {
        let path = fixture.config(name, &line, PREVIOUS_TRANSPORT);
        let (ok, text, fields) = fixture.choose(&path, KEPT_TOKEN, &[]);
        assert!(ok, "kept credential must migrate: {name}");
        assert_per_install_pair(&fields);
        assert_eq!(
            toml_pool(&fields, "websocket_path_pool"),
            ["/socket", "/ws", "/realtime/connect", "/aegis/ws"],
            "{name}: {text}"
        );
        assert_eq!(
            toml_pool(&fields, "grpc_path_pool"),
            [
                "/rpc.Tunnel/Open",
                "/cdn.tunnel.v1.Session/Open",
                "/grpc.gateway.v1.Proxy/Connect",
                LEGACY_GRPC
            ],
            "{name}"
        );
    }
}

/// A configuration the real loader refuses cannot prove which profiles were
/// issued: refuse, print nothing, never invent a fresh pair.
#[cfg(unix)]
#[test]
fn unloadable_configuration_with_kept_credential_fails_closed() {
    let fixture = ChoiceFixture::new();
    for (name, head, transport) in [
        (
            "broken.toml",
            format!("auth_token = \"{KEPT_TOKEN}\""),
            "[transport\nwebsocket_path = \"/socket\"\n",
        ),
        (
            "unknown.toml",
            format!("auth_token = \"{KEPT_TOKEN}\"\nunexpected_field = 1"),
            PREVIOUS_TRANSPORT,
        ),
        (
            "single-broken.toml",
            format!("auth_token = '{KEPT_TOKEN}'"),
            "websocket_path = /socket\n",
        ),
    ] {
        let broken = fixture.config(name, &head, transport);
        let (ok, text, _) = fixture.choose(&broken, KEPT_TOKEN, &[]);
        assert!(!ok, "must fail closed: {name}: {text}");
        assert!(text.is_empty(), "no partial pair: {name}: {text}");
    }
}

/// Old profiles cannot authenticate with a different or freshly generated
/// credential, so those reinstalls get a fresh pair without compatibility
/// pools, even over an unreadable configuration.
#[cfg(unix)]
#[test]
fn rotated_or_absent_credential_gets_a_fresh_pair() {
    let fixture = ChoiceFixture::new();
    let other = "fedcba9876543210".repeat(4);
    let double = fixture.config(
        "double.toml",
        &format!("auth_token = \"{KEPT_TOKEN}\""),
        PREVIOUS_TRANSPORT,
    );
    let broken = fixture.config(
        "broken.toml",
        &format!("auth_token = \"{KEPT_TOKEN}\""),
        "[transport\n",
    );
    for (config, token, extra) in [
        (double.clone(), other.as_str(), &[][..]),
        (fixture.dir.path().join("absent.toml"), KEPT_TOKEN, &[][..]),
        (broken, other.as_str(), &["rotated"][..]),
    ] {
        let (ok, text, fields) = fixture.choose(&config, token, extra);
        assert!(ok, "{}: {text}", config.display());
        assert_per_install_pair(&fields);
        assert_eq!(fields["websocket_path_pool"], "[]");
        assert_eq!(fields["grpc_path_pool"], "[]");
    }
}

/// The path choice, and so any refusal, precedes every installation change.
#[test]
fn relay_path_choice_precedes_every_installation_change() {
    let installer = include_str!("../../install.sh");
    let start = installer
        .find("\ninstall_server_role() {\n")
        .expect("server role");
    let end = installer[start..].find("\n}\n").expect("role end") + start;
    let role = &installer[start..end];
    let choice = role
        .find("choose_server_install_paths")
        .expect("server role chooses relay paths");
    for change in [
        "\n  apply_existing_install_choice \"server\"",
        "install_atomic_write \"${install_manifest_path}\"",
        "install_binary \"aegis-server\" \"aegis-server\" \"${bin_dir}\"\n",
        "ensure_dir \"${config_root}\"",
        "generate-relay-materials.sh",
        "write_server_config \\",
    ] {
        let at = role
            .find(change)
            .unwrap_or_else(|| panic!("role step {change}"));
        assert!(choice < at, "relay paths are chosen after {change}");
    }
}
