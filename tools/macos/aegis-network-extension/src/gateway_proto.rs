//! B-06 macOS LAN gateway, G0 prototype support: the product renderer and
//! strict verifier as two read-only commands of `aegis-gateway-helper`, so
//! the mac-builder prototype (design §10.2 P2) loads exactly the rules the
//! helper would and checks the kernel's read-back with the helper's own
//! verifier. Neither needs root, opens `/dev/pf` or changes anything:
//!
//! ```text
//! aegis-gateway-helper --render BRIDGE ADDRESS/PREFIX CIDR[,CIDR] [UTUN INDEX MTU]
//! aegis-gateway-helper --verify-readback DIR BRIDGE ADDRESS/PREFIX CIDR[,CIDR] [UTUN INDEX MTU]
//! ```
//!
//! `--render` prints the CLOSED anchor (no utun) or the ADMITTED one.
//! `--verify-readback` reads `DIR/rules.txt` (`pfctl -a A -sr`),
//! `DIR/nat.txt` (`-sn`), `DIR/tables.txt` (`-s Tables`) and
//! `DIR/table-<name>.txt` (`-t <name> -T show`) and prints `verified` or
//! the first mismatch code; exit 0 or 1.
use crate::gateway_pf::{render, verify, Readback, Rendered, TunnelIdentity, TABLES};
use crate::gateway_scope::{Ipv4Net, LanGeneration};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProtoCommand {
    Render(Rendered),
    Verify(PathBuf, Rendered),
}

fn rendered(args: &[&str]) -> Result<Rendered, &'static str> {
    let (bridge, address, cidrs, tunnel) = match args {
        [bridge, address, cidrs] => (*bridge, *address, *cidrs, None),
        [bridge, address, cidrs, utun, index, mtu] => {
            let tunnel = TunnelIdentity::parse_key(&format!("{utun}:{index}:{mtu}"))?;
            (*bridge, *address, *cidrs, Some(tunnel))
        }
        _ => return Err("proto_operands"),
    };
    // Index 1 stands in for the bridge index, which no rule names.
    let lan = LanGeneration::parse_key(&format!("{bridge}:1:{address}"))?;
    let clients = cidrs
        .split(',')
        .map(Ipv4Net::parse)
        .collect::<Result<Vec<_>, _>>()?;
    render(&lan, &clients, tunnel.as_ref())
}

/// `None` when `args` (after the program name) is not a prototype command.
pub fn parse(args: &[&str]) -> Option<Result<ProtoCommand, &'static str>> {
    match args {
        ["--render", rest @ ..] => Some(rendered(rest).map(ProtoCommand::Render)),
        ["--verify-readback", dir, rest @ ..] => {
            Some(rendered(rest).map(|r| ProtoCommand::Verify(PathBuf::from(dir), r)))
        }
        _ => None,
    }
}

/// The read-back files of one capture directory.
pub fn read_readback(dir: &Path) -> std::io::Result<Readback> {
    let read = |name: &str| std::fs::read_to_string(dir.join(name));
    let table_names = read("tables.txt")?;
    let mut tables = Vec::new();
    for name in TABLES {
        if let Ok(text) = read(&format!("table-{name}.txt")) {
            tables.push((name.to_owned(), text));
        }
    }
    Ok(Readback {
        rules: read("rules.txt")?,
        nat: read("nat.txt")?,
        table_names,
        tables,
    })
}

/// Run one prototype command; the process exit code.
pub fn run(command: ProtoCommand) -> i32 {
    match command {
        ProtoCommand::Render(rendered) => {
            print!("{}", rendered.text);
            0
        }
        ProtoCommand::Verify(dir, rendered) => match read_readback(&dir) {
            Err(error) => {
                eprintln!("readback unreadable: {error}");
                2
            }
            Ok(readback) => match verify(&rendered, &readback) {
                Ok(()) => {
                    println!("verified");
                    0
                }
                Err(mismatch) => {
                    println!("{} line:{}", mismatch.code, mismatch.index);
                    1
                }
            },
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_proto_renders_the_product_anchor() {
        let Some(Ok(ProtoCommand::Render(closed))) = parse(&[
            "--render",
            "bridge100",
            "192.168.64.1/24",
            "192.168.64.0/24",
        ]) else {
            panic!("closed");
        };
        assert!(closed
            .text
            .ends_with("block drop in quick on bridge100 all\n"));
        assert!(!closed.text.contains("route-to"));
        let Some(Ok(ProtoCommand::Render(admitted))) = parse(&[
            "--render",
            "bridge100",
            "192.168.64.1/24",
            "192.168.64.0/24",
            "utun6",
            "31",
            "1280",
        ]) else {
            panic!("admitted");
        };
        assert!(admitted.text.contains("route-to utun6"));
        for bad in [
            &["--render", "bridge100"][..],
            &["--render", "en0", "192.168.64.1/24", "192.168.64.0/24"],
            &[
                "--render",
                "bridge100",
                "192.168.64.1/24",
                "192.168.65.0/24",
            ],
            &[
                "--render",
                "bridge100",
                "192.168.64.1/24",
                "192.168.64.0/24",
                "en0",
                "3",
                "1500",
            ],
        ] {
            assert!(matches!(parse(bad), Some(Err(_))), "{bad:?}");
        }
        assert_eq!(parse(&["--status"]), None);
    }

    #[test]
    fn gateway_proto_verifies_a_captured_readback_directory() {
        let dir = std::env::temp_dir().join(format!("aegis-gw-proto-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let args = [
            "bridge100",
            "192.168.64.1/24",
            "192.168.64.0/24",
            "utun6",
            "31",
            "1280",
        ];
        let Some(Ok(ProtoCommand::Render(rendered))) =
            parse(&[&["--render"][..], &args[..]].concat())
        else {
            panic!("render");
        };
        let lines = |list: &[String]| list.iter().map(|l| format!("{l}\n")).collect::<String>();
        std::fs::write(dir.join("rules.txt"), lines(&rendered.rules)).unwrap();
        std::fs::write(dir.join("nat.txt"), lines(&rendered.nat)).unwrap();
        std::fs::write(dir.join("tables.txt"), "gw_clients\ngw_local\ngw_self\n").unwrap();
        for (name, entries) in &rendered.tables {
            let text: String = entries.iter().map(|e| format!("   {e}\n")).collect();
            std::fs::write(dir.join(format!("table-{name}.txt")), text).unwrap();
        }
        let dir_text = dir.to_str().unwrap();
        let verify_args = [&["--verify-readback", dir_text][..], &args[..]].concat();
        let Some(Ok(command)) = parse(&verify_args) else {
            panic!("verify");
        };
        assert_eq!(run(command.clone()), 0);
        std::fs::write(dir.join("rules.txt"), lines(&rendered.rules[1..])).unwrap();
        assert_eq!(run(command), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
