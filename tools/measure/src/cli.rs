use clap::Parser;

mod command;

pub use command::Command;

#[derive(Debug, Parser)]
#[command(version, about = "AEGIS measurement artifact helpers")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn chrome_baseline_gate_is_explicitly_opt_in() {
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(|| {
                let args = [
                    "aegis-measure",
                    "privacy-release-gate",
                    "--input-json",
                    "in.json",
                    "--binary-file",
                    "binary",
                    "--output-json",
                    "out.json",
                ];
                assert!(matches!(
                    Cli::try_parse_from(args).unwrap().command,
                    Command::PrivacyReleaseGate {
                        chrome_baseline_plan_sha256: None,
                        ..
                    }
                ));
                let mut enabled = args.to_vec();
                enabled.extend(["--chrome-baseline-plan-sha256", "independent-pin"]);
                assert!(Cli::try_parse_from(&enabled).is_err());
                enabled.extend([
                    "--chrome-baseline-plan-file",
                    "plan.json",
                    "--chrome-baseline-repo",
                    ".",
                    "--chrome-baseline-commit",
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                ]);
                assert!(matches!(
                    Cli::try_parse_from(enabled).unwrap().command,
                    Command::PrivacyReleaseGate {
                        chrome_baseline_plan_sha256: Some(_),
                        ..
                    }
                ));
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn installed_eleven_cli_requires_explicit_journal_hash_and_paths() {
        // Clap's generated definition for the full command catalogue exceeds
        // libtest's default worker stack. Keep the production parser unchanged.
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(check_installed_eleven_arguments)
            .unwrap()
            .join()
            .unwrap();
    }

    fn check_installed_eleven_arguments() {
        let args = [
            "aegis-measure",
            "installed-eleven",
            "--input-json",
            "manifest.json",
            "--journal-file",
            "journal.json",
            "--journal-sha256",
            "expected-hash",
            "--output-dir",
            "new-output",
        ];
        let matches = Cli::command().try_get_matches_from(args).unwrap();
        let sub = matches.subcommand_matches("installed-eleven").unwrap();
        assert_eq!(
            sub.get_one::<String>("journal_sha256").unwrap(),
            "expected-hash"
        );
        assert!(matches!(
            Cli::try_parse_from(args).unwrap().command,
            Command::InstalledEleven { .. }
        ));
        for missing in [
            "--input-json",
            "--journal-file",
            "--journal-sha256",
            "--output-dir",
        ] {
            let index = args.iter().position(|arg| *arg == missing).unwrap();
            let incomplete: Vec<_> = args
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != index && *i != index + 1)
                .map(|(_, arg)| *arg)
                .collect();
            assert!(
                Cli::command().try_get_matches_from(incomplete).is_err(),
                "{missing}"
            );
        }
    }
}
