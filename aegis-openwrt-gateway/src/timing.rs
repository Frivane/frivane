//! Отладочный замер частей apply для стенда. Включён, только если стенд (root) создал
//! обычный файл [`FLAG`]; строки дописываются в него же. В штатный журнал ничего не пишется.
//! Метки — программа и первые аргументы (без адресов и имён устройств).
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::time::Instant;

pub const FLAG: &str = "/var/run/aegis/apply-timing";

pub fn enabled() -> bool {
    std::fs::symlink_metadata(FLAG).is_ok_and(|m| m.file_type().is_file() && m.uid() == 0)
}

/// Метка внешней команды: не больше трёх первых аргументов, без значений из конфигурации.
pub fn label(program: &str, args: &[&str]) -> String {
    let mut parts = vec![program];
    parts.extend(args.iter().take(3).copied());
    parts.join(" ")
}

pub fn record(label: &str, started: Instant, ok: bool) {
    if !enabled() {
        return;
    }
    let uptime = std::fs::read_to_string("/proc/uptime").unwrap_or_default();
    let at = uptime.split_whitespace().next().unwrap_or("?");
    let line = format!(
        "{at} {} {} {} {}\n",
        std::process::id(),
        started.elapsed().as_millis(),
        if ok { "ok" } else { "err" },
        label
    );
    if let Ok(mut file) = OpenOptions::new()
        .append(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(FLAG)
    {
        let _ = file.write_all(line.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn label_keeps_only_leading_arguments() {
        assert_eq!(
            label("ip", &["-4", "rule", "add", "uidrange", "1000-1000"]),
            "ip -4 rule add"
        );
        assert_eq!(label("nft", &["-j", "-f", "-"]), "nft -j -f -");
    }

    #[test]
    fn disabled_without_flag_file() {
        // На машине сборки флага нет: замер ничего не пишет и не падает.
        if !enabled() {
            record("test", Instant::now(), true);
        }
    }
}
