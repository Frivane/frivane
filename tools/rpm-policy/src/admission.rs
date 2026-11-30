//! Проект оценки происхождения RPM. Сам не собирает привилегированные факты,
//! не открывает окно обновления и не заменяет действующий допуск DEB.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity<'a> {
    pub name: &'a str,
    pub epoch: u32,
    pub version: &'a str,
    pub release: &'a str,
    pub arch: &'a str,
}

#[derive(Debug, Clone)]
pub struct Signature<'a> {
    pub crypto_valid: bool,
    pub fingerprint: &'a str,
    pub artifact_sha256: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Process<'a> {
    pub pid: u32,
    pub start_ticks: u64,
    pub boot_id: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lock<'a> {
    pub process: Process<'a>,
    pub device: (u32, u32),
    pub inode: u64,
    pub path: &'a str,
    pub root_owned_regular: bool,
    pub writable_by_others: bool,
    pub posix_write_whole_file: bool,
}

#[derive(Debug, Clone)]
pub struct OwnedFile<'a> {
    pub path: &'a str,
    pub owners: Vec<Identity<'a>>,
    pub verify_clean: bool,
    pub root_owned_regular: bool,
    pub mode: u32,
    pub sha256: &'a str,
    pub expected_sha256: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Identity,
    Signature,
    Lock,
    DatabaseChanged,
    Ownership,
    Files,
    Handoff,
}

/// Два снимка, снятые под одной транзакционной блокировкой RPM.
/// Сборщик обязан держать её до завершения действия, а не до вызова assess.
#[derive(Debug, Clone)]
pub struct Evidence<'a> {
    pub expected: Identity<'a>,
    pub installed: Identity<'a>,
    pub signed_manifest_sha256: &'a str,
    pub signature: Signature<'a>,
    pub pinned_fingerprint: &'a str,
    pub transaction: Process<'a>,
    pub lock_before: Lock<'a>,
    pub lock_after: Lock<'a>,
    pub reviewed_lock_path: &'a str,
    pub rpmdb_cookie_before: &'a str,
    pub rpmdb_cookie_after: &'a str,
    pub required_files: Vec<&'a str>,
    pub files: Vec<OwnedFile<'a>>,
    // Квитанция преемника: подписанное намерение, старый владелец, новый
    // digest и сериал. Это результат отдельного верификатора, не флаг CLI.
    pub protected_predecessor: bool,
    pub predecessor_handoff_verified: bool,
}

fn hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn identity_ok(identity: &Identity<'_>) -> bool {
    identity.name == "aegis-client"
        && matches!(identity.arch, "x86_64" | "aarch64")
        && [&identity.version, &identity.release].iter().all(|s| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._+~".contains(&b))
        })
}

fn lock_ok(e: &Evidence<'_>) -> bool {
    let lock = &e.lock_before;
    lock == &e.lock_after
        && lock.process == e.transaction
        && lock.process.pid > 0
        && lock.process.start_ticks > 0
        && !lock.process.boot_id.is_empty()
        && lock.path == e.reviewed_lock_path
        && lock.path.starts_with('/')
        && lock.inode > 0
        && lock.root_owned_regular
        && !lock.writable_by_others
        && lock.posix_write_whole_file
}

pub fn assess(e: &Evidence<'_>) -> Result<(), Refusal> {
    if !identity_ok(&e.expected) || e.installed != e.expected {
        return Err(Refusal::Identity);
    }
    if !e.signature.crypto_valid
        || !hex(e.pinned_fingerprint, 40)
        || e.signature.fingerprint != e.pinned_fingerprint
        || !hex(e.signed_manifest_sha256, 64)
        || e.signature.artifact_sha256 != e.signed_manifest_sha256
    {
        return Err(Refusal::Signature);
    }
    if !lock_ok(e) {
        return Err(Refusal::Lock);
    }
    if e.rpmdb_cookie_before.is_empty() || e.rpmdb_cookie_before != e.rpmdb_cookie_after {
        return Err(Refusal::DatabaseChanged);
    }
    assess_files(e)?;
    if e.protected_predecessor && !e.predecessor_handoff_verified {
        return Err(Refusal::Handoff);
    }
    Ok(())
}

fn assess_files(e: &Evidence<'_>) -> Result<(), Refusal> {
    use std::collections::BTreeSet;
    let required: BTreeSet<_> = e.required_files.iter().copied().collect();
    let actual: BTreeSet<_> = e.files.iter().map(|f| f.path).collect();
    if required.is_empty()
        || required.len() != e.required_files.len()
        || required != actual
        || actual.len() != e.files.len()
    {
        return Err(Refusal::Files);
    }
    for file in &e.files {
        if file.owners.as_slice() != std::slice::from_ref(&e.expected) {
            return Err(Refusal::Ownership);
        }
        if !file.path.starts_with('/')
            || file.path.split('/').any(|p| matches!(p, "." | ".."))
            || !file.verify_clean
            || !file.root_owned_regular
            || file.mode & 0o7022 != 0
            || !hex(file.expected_sha256, 64)
            || file.sha256 != file.expected_sha256
        {
            return Err(Refusal::Files);
        }
    }
    Ok(())
}

/// Разбирает одну строку /proc/locks. Путь, inode и starttime собираются
/// отдельно через открытый fd и /proc/<pid>/stat; строка сама допуск не даёт.
pub fn matching_proc_lock(line: &str, pid: u32, device: (u32, u32), inode: u64) -> bool {
    let fields: Vec<_> = line.split_whitespace().collect();
    if fields.len() != 8
        || fields[1..4] != ["POSIX", "ADVISORY", "WRITE"]
        || fields[4].parse::<u32>() != Ok(pid)
        || fields[6..8] != ["0", "EOF"]
    {
        return false;
    }
    let key: Vec<_> = fields[5].split(':').collect();
    key.len() == 3
        && u32::from_str_radix(key[0], 16) == Ok(device.0)
        && u32::from_str_radix(key[1], 16) == Ok(device.1)
        && key[2].parse::<u64>() == Ok(inode)
}
