//! Узкий read-only вход и gate initramfs; транзакции остаются у общего runtime.
use std::io::Write;

/// Происхождение сборки выпуска; вне сборки выпуска поля равны unknown.
fn provenance() -> String {
    format!(
        "aegis-debian13 {} (git {}, built {}, target {}, features {}, cargo-lock {})\n",
        env!("CARGO_PKG_VERSION"),
        option_env!("AEGIS_BUILD_GIT_SHA").unwrap_or("unknown"),
        option_env!("AEGIS_BUILD_TIMESTAMP").unwrap_or("unknown"),
        option_env!("AEGIS_BUILD_TARGET").unwrap_or("unknown"),
        option_env!("AEGIS_BUILD_FEATURES").unwrap_or("unknown"),
        option_env!("AEGIS_CARGO_LOCK_SHA256").unwrap_or("unknown"),
    )
}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if arguments == ["--version"] {
        if std::io::stdout()
            .lock()
            .write_all(provenance().as_bytes())
            .is_err()
        {
            std::process::exit(74);
        }
        return;
    }
    match aegis_boot_policy::debian13::command::run(&arguments) {
        Ok(output) => {
            if std::io::stdout().lock().write_all(&output.bytes).is_err() {
                std::process::exit(74);
            }
        }
        Err(error) => {
            if let Ok(raw) = serde_json::to_string(&error) {
                eprintln!("{raw}");
            }
            std::process::exit(if error.code == "arguments" { 64 } else { 78 });
        }
    }
}
