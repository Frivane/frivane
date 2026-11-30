use aegis_rpm_policy::{lab_observe, lab_payload, Error, Result};
use std::fs;
use std::path::Path;

fn run(args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        Some("candidate-check") if args.len() == 4 => println!(
            "{}",
            aegis_rpm_policy::lab_guest::candidate_check(
                Path::new(&args[1]),
                Path::new(&args[2]),
                Path::new(&args[3])
            )?
        ),
        Some("guest-check") if args.len() == 3 => println!(
            "{}",
            aegis_rpm_policy::lab_guest::check(Path::new(&args[1]), Path::new(&args[2]))?
        ),
        Some("lease-check") if args.len() == 1 => {
            println!("{}", aegis_rpm_policy::lab_guest::lease()?)
        }
        Some("stage-client") if args.len() == 10 && args[8] == "--license-file" => {
            let files = lab_payload::stage(
                Path::new(&args[1]),
                Path::new(&args[2]),
                Path::new(&args[3]),
            )?;
            let license = fs::read_to_string(&args[9])?;
            let spec = lab_payload::spec(
                &files,
                &args[6],
                &args[5],
                "x86_64",
                Path::new(&args[3]),
                &args[7],
                license.trim(),
            )?;
            fs::write(&args[4], spec)?;
            println!(
                "{}",
                serde_json::json!({"schema":"aegis_lab_payload_v1","files":files.len(),"source":args[7],"variant":args[5],"lab_only":true})
            );
        }
        Some("collect") if args.len() == 3 => {
            let value = lab_observe::collect(args[1].parse().map_err(|_| Error::Format)?)?;
            fs::write(
                &args[2],
                serde_json::to_vec_pretty(&value).map_err(|_| Error::Format)?,
            )?;
        }
        Some("transaction") if args.len() == 2 => {
            fs::write(
                &args[1],
                serde_json::to_vec_pretty(&lab_observe::transaction()?)
                    .map_err(|_| Error::Format)?,
            )?;
        }
        Some("verify-rpm" | "verify-installed") if args.len() == 5 => {
            println!(
                "{}",
                if args[0] == "verify-rpm" {
                    lab_observe::verify_archive
                } else {
                    lab_observe::verify_installed
                }(
                    Path::new(&args[1]),
                    Path::new(&args[2]),
                    &args[3],
                    Path::new(&args[4])
                )?
            );
        }
        _ => return Err(Error::Format),
    }
    Ok(())
}
fn main() {
    if let Err(error) = run(&std::env::args().skip(1).collect::<Vec<_>>()) {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
