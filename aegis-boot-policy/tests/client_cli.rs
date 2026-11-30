//! Compile the actual client CLI adapter without building the transport stack.
use clap::Parser;

#[path = "../../aegis-client/src/profile_boot_policy_removal.rs"]
mod adapter;

#[derive(Parser)]
struct Command {
    #[command(flatten)]
    args: adapter::Args,
}

#[test]
fn inherited_install_fd_is_explicit_and_invalid_custody_refuses() {
    let command = Command::try_parse_from([
        "removal",
        "admit-bound",
        "--channel-fd=-1",
        "--inherited-install-fd=-1",
    ])
    .unwrap();
    assert!(adapter::run(&command.args).is_err());
    for arguments in [
        vec!["removal", "admit-bound", "--inherited-install-fd=9"],
        vec![
            "removal",
            "admit",
            "--channel-fd=3",
            "--inherited-install-fd=9",
        ],
        vec![
            "removal",
            "admit-bound",
            "--channel-fd=3",
            "--inherited-install-fd=bad",
        ],
    ] {
        assert!(Command::try_parse_from(arguments).is_err());
    }
}

#[test]
fn native_writer_wait_requires_an_explicit_descriptor_and_refuses_invalid_custody() {
    let command =
        Command::try_parse_from(["removal", "wait-native-writer", "--guard-fd=-1"]).unwrap();
    assert!(adapter::run(&command.args).is_err());
    assert!(Command::try_parse_from(["removal", "wait-native-writer"]).is_err());
}
