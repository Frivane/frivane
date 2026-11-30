//! Фабрика только родительского init. Не создаёт и не допускает архив initrd.
use super::{sources, Refusal, Result};

const INIT: &str = "/usr/share/initramfs-tools/init";
const FUNCTIONS: &str = "/usr/share/initramfs-tools/scripts/functions";
const EARLY: &str = "\nmount -t proc -o nodev,noexec,nosuid proc /proc\n";
const BOTTOM: &str = "\nrun_scripts /scripts/init-bottom\n";
const NFS_SOURCE: &str = "\n. /scripts/nfs\n";
const NFS_BOTTOM: &str = "\nnfs_bottom\n";

const HOLD: &str = r#"aegis_debian13_hold() {
    printf '%s\n' '{"schema":"aegis_debian13_boot_v1","status":"refused","code":"initrd_early_network_unverified"}' >&2
    while :; do /bin/sleep 3600 || :; done
}
"#;

// Здесь нет путей или команд из входных данных. Перед исполнением оболочки
// установленный механизм обязан закрепить также bash, sleep и оба gate.
const LOADER_ENVIRONMENT: [&str; 33] = [
    "BASHOPTS",
    "BASH_ENV",
    "CDPATH",
    "ENV",
    "GCONV_PATH",
    "GLIBC_TUNABLES",
    "GLOBIGNORE",
    "LOCPATH",
    "NLSPATH",
    "SHELLOPTS",
    "LD_ASSUME_KERNEL",
    "LD_AUDIT",
    "LD_BIND_NOT",
    "LD_BIND_NOW",
    "LD_CONFIG_FILE",
    "LD_DEBUG",
    "LD_DEBUG_OUTPUT",
    "LD_DYNAMIC_WEAK",
    "LD_HWCAP_MASK",
    "LD_LIBRARY_PATH",
    "LD_ORIGIN_PATH",
    "LD_POINTER_GUARD",
    "LD_PREFER_MAP_32BIT_EXEC",
    "LD_PRELOAD",
    "LD_PROFILE",
    "LD_PROFILE_OUTPUT",
    "LD_SHOW_AUXV",
    "LD_TRACE_LOADED_OBJECTS",
    "LD_USE_LOAD_BIAS",
    "LD_VERBOSE",
    "LD_WARN",
    "LD_LIBRARY_PATH_32",
    "LD_LIBRARY_PATH_64",
];

const EARLY_GATE: &str = r#"if ! /usr/bin/bash -p /usr/lib/aegis/initrd-cmdline-classic.sh; then
    aegis_debian13_hold
fi
"#;

const LOCAL_ONLY: &str = r#"
nfs_mount_root() { aegis_debian13_hold; }
nfs_mount_fs() { aegis_debian13_hold; }
[ "${BOOT}" = local ] || aegis_debian13_hold
"#;

const LATE_GATE: &str = r#"if [ "${rootmnt}" != /root ] || ! /usr/bin/bash -p /usr/lib/aegis/initrd-cloud-classic.sh; then
    aegis_debian13_hold
fi
"#;

/// Полученный текст требует проверки всех ролей архива и root-приёмки.
/// Наличие результата не разрешает публикацию или отключение сетевой защиты.
#[derive(Debug, PartialEq, Eq)]
pub struct PreparedInit {
    pub bytes: Vec<u8>,
    pub source_sha256: String,
    pub functions_sha256: String,
    pub generation: String,
}

fn one(source: &str, anchor: &str) -> Result<usize> {
    if source.matches(anchor).count() != 1 {
        return Err(Refusal::BootControlFlow);
    }
    source.find(anchor).ok_or(Refusal::BootControlFlow)
}

pub fn prepare_init(init: &[u8], functions: &[u8], generation: &str) -> Result<PreparedInit> {
    sources::pinned_bytes(INIT, init)?;
    sources::pinned_bytes(FUNCTIONS, functions)?;
    if generation.len() != 64
        || !generation
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Refusal::BootIdentity);
    }
    let source = std::str::from_utf8(init).map_err(|_| Refusal::BootControlFlow)?;
    let early = one(source, EARLY)?;
    let bottom = one(source, BOTTOM)?;
    let nfs_source = one(source, NFS_SOURCE)?;
    let nfs_bottom = one(source, NFS_BOTTOM)?;
    let switch_root = one(source, "exec run-init ")?;
    if !(early < nfs_source
        && nfs_source < nfs_bottom
        && nfs_bottom < bottom
        && bottom < switch_root)
    {
        return Err(Refusal::BootControlFlow);
    }
    let sanitize = format!("unset {} || exit 78\n", LOADER_ENVIRONMENT.join(" "));
    let early_insert = format!("{EARLY}{sanitize}{HOLD}{EARLY_GATE}# generation={generation}\n");
    let late_insert = format!("{BOTTOM}{sanitize}{EARLY_GATE}{LATE_GATE}");
    let changed = source
        .replacen(EARLY, &early_insert, 1)
        .replacen(NFS_SOURCE, LOCAL_ONLY, 1)
        .replacen(NFS_BOTTOM, "\n", 1)
        .replacen(BOTTOM, &late_insert, 1);
    Ok(PreparedInit {
        bytes: changed.into_bytes(),
        source_sha256: sources::digest(init),
        functions_sha256: sources::digest(functions),
        generation: generation.to_owned(),
    })
}

/// Штатный panic открывает shell. В закрытом архиве все его вызовы удерживаются,
/// в том числе из дочерних стадий, которые заново source scripts/functions.
pub fn prepare_functions(functions: &[u8]) -> Result<Vec<u8>> {
    sources::pinned_bytes(FUNCTIONS, functions)?;
    let text = std::str::from_utf8(functions).map_err(|_| Refusal::BootControlFlow)?;
    let start = one(text, "\npanic()\n{\n")?;
    let end = one(text, "\nmaybe_break()\n{\n")?;
    if start >= end {
        return Err(Refusal::BootControlFlow);
    }
    let panic = HOLD.replacen("aegis_debian13_hold()", "panic()", 1);
    Ok(format!("{}\n{panic}{}", &text[..start], &text[end..]).into_bytes())
}
