use super::backup::{self, testing};
use super::{BackupPassword, Error, KdfParams, MAX_BACKUP_BYTES};

const SECRET: &[u8] = b"owner secret material for the backup format tests";

fn password() -> BackupPassword {
    BackupPassword::new("correct horse battery".into()).unwrap()
}

fn sealed() -> Vec<u8> {
    backup::seal_with(SECRET, &password(), testing::FLOOR).unwrap()
}

/// Изменить поле заголовка и пересчитать контрольную сумму, как сделал бы
/// злоумышленник, знающий формат.
fn with_header_number(mut bytes: Vec<u8>, index: usize, value: u32) -> Vec<u8> {
    let at = testing::MAGIC_LEN + 2 + 4 * index;
    bytes[at..at + 4].copy_from_slice(&value.to_be_bytes());
    testing::reseal_checksum(&mut bytes);
    bytes
}

#[test]
fn round_trip_at_the_accepted_floor() {
    let bytes = sealed();
    assert_eq!(testing::params(&bytes), testing::FLOOR);
    assert_eq!(
        backup::open(&bytes, &password()).unwrap().as_slice(),
        SECRET
    );
}

#[test]
fn new_backups_use_256_mib_three_passes_one_lane() {
    assert_eq!(KdfParams::DEFAULT.memory_kib(), 256 * 1024);
    assert_eq!(KdfParams::DEFAULT.iterations(), 3);
    assert_eq!(KdfParams::DEFAULT.parallelism(), 1);
    let bytes = backup::seal(SECRET, &password()).unwrap();
    assert_eq!(testing::params(&bytes), KdfParams::DEFAULT);
    assert_eq!(
        backup::open(&bytes, &password()).unwrap().as_slice(),
        SECRET
    );
    assert!(bytes.len() <= MAX_BACKUP_BYTES);
}

#[test]
fn each_backup_has_fresh_salt_and_nonce() {
    assert_ne!(sealed(), sealed());
}

#[test]
fn wrong_password_is_reported_as_such() {
    let other = BackupPassword::new("correct horse battery!".into()).unwrap();
    assert_eq!(
        backup::open(&sealed(), &other).err(),
        Some(Error::WrongPassword)
    );
}

#[test]
fn truncated_or_flipped_file_is_damaged() {
    let bytes = sealed();
    for cut in [1, 16, bytes.len() / 2, bytes.len() - testing::MAGIC_LEN - 1] {
        let short = &bytes[..bytes.len() - cut];
        assert_eq!(
            backup::open(short, &password()).err(),
            Some(Error::Damaged),
            "{cut}"
        );
    }
    let mut flipped = bytes.clone();
    flipped[testing::HEADER + 3] ^= 0x40;
    assert_eq!(
        backup::open(&flipped, &password()).err(),
        Some(Error::Damaged)
    );
    let mut longer = bytes.clone();
    longer.push(0);
    assert_eq!(
        backup::open(&longer, &password()).err(),
        Some(Error::Damaged)
    );
}

#[test]
fn modified_ciphertext_with_valid_checksum_fails_authentication() {
    let mut bytes = sealed();
    bytes[testing::HEADER + 3] ^= 0x40;
    testing::reseal_checksum(&mut bytes);
    assert_eq!(
        backup::open(&bytes, &password()).err(),
        Some(Error::WrongPassword)
    );
}

#[test]
fn header_is_authenticated_by_the_cipher() {
    // Другие допустимые параметры: Argon2 даёт другой ключ, и AAD уже не тот.
    let bytes = with_header_number(sealed(), 1, KdfParams::MIN_ITERATIONS + 1);
    assert_eq!(
        backup::open(&bytes, &password()).err(),
        Some(Error::WrongPassword)
    );
    let mut salt = sealed();
    salt[testing::MAGIC_LEN + 2 + 12] ^= 1;
    testing::reseal_checksum(&mut salt);
    assert_eq!(
        backup::open(&salt, &password()).err(),
        Some(Error::WrongPassword)
    );
}

#[test]
fn weak_or_excessive_parameters_are_refused_before_derivation() {
    let cases = [
        (0, KdfParams::MIN_MEMORY_KIB - 1),
        (0, 32 * 1024),
        (0, KdfParams::MAX_MEMORY_KIB + 1),
        (1, KdfParams::MIN_ITERATIONS - 1),
        (1, KdfParams::MAX_ITERATIONS + 1),
        (2, 0),
        (2, KdfParams::MAX_PARALLELISM + 1),
    ];
    for (index, value) in cases {
        let bytes = with_header_number(sealed(), index, value);
        assert_eq!(
            backup::open(&bytes, &password()).err(),
            Some(Error::KdfParams),
            "{index}={value}"
        );
    }
}

#[test]
fn weak_parameters_cannot_seal_either() {
    for params in [
        testing::with(32 * 1024, 3, 1),
        testing::with(256 * 1024, 1, 1),
        testing::with(256 * 1024, 3, 0),
    ] {
        assert_eq!(
            backup::seal_with(SECRET, &password(), params).err(),
            Some(Error::KdfParams)
        );
    }
}

#[test]
fn foreign_files_and_unknown_versions_are_not_backups() {
    assert_eq!(backup::open(b"", &password()).err(), Some(Error::Format));
    assert_eq!(
        backup::open(&[0; 200], &password()).err(),
        Some(Error::Format)
    );
    let mut version = sealed();
    version[testing::MAGIC_LEN] = 2;
    testing::reseal_checksum(&mut version);
    assert_eq!(
        backup::open(&version, &password()).err(),
        Some(Error::Format)
    );
    let mut kdf = sealed();
    kdf[testing::MAGIC_LEN + 1] = 2;
    testing::reseal_checksum(&mut kdf);
    assert_eq!(backup::open(&kdf, &password()).err(), Some(Error::Format));
}

#[test]
fn ciphertext_length_field_must_match() {
    let bytes = sealed();
    let length = (bytes.len() - testing::HEADER - 32) as u32;
    let wrong = with_header_number(bytes, 3 + (16 + 24) / 4, length + 1);
    assert_eq!(
        backup::open(&wrong, &password()).err(),
        Some(Error::Damaged)
    );
}

#[test]
fn password_rules_and_redaction() {
    assert_eq!(
        BackupPassword::new("short-11-ch".into()).err().map(|_| ()),
        Some(())
    );
    // 12 символов кириллицей — это 12 символов, не байт.
    BackupPassword::new("пароль-12345".into()).unwrap();
    assert!(BackupPassword::new("x".repeat(1025)).is_err());
    let secret = "a very secret phrase";
    let text = format!("{:?}", BackupPassword::new(secret.into()).unwrap());
    assert!(!text.contains(secret));
}

#[test]
fn password_is_normalized_to_nfc_before_kdf_and_length() {
    // «ёлка-café-2026»: ё и é готовыми знаками (NFC) и разложенными (NFD).
    let composed = "\u{0451}лка-caf\u{00e9}-2026";
    let decomposed = "\u{0435}\u{0308}лка-cafe\u{0301}-2026";
    assert_ne!(composed.as_bytes(), decomposed.as_bytes());
    let sealed = backup::seal_with(
        SECRET,
        &BackupPassword::new(composed.into()).unwrap(),
        testing::FLOOR,
    )
    .unwrap();
    assert_eq!(
        backup::open(&sealed, &BackupPassword::new(decomposed.into()).unwrap())
            .unwrap()
            .as_slice(),
        SECRET
    );
    // И наоборот: копия под NFD-вводом открывается NFC-вводом.
    let sealed = backup::seal_with(
        SECRET,
        &BackupPassword::new(decomposed.into()).unwrap(),
        testing::FLOOR,
    )
    .unwrap();
    assert_eq!(
        backup::open(&sealed, &BackupPassword::new(composed.into()).unwrap())
            .unwrap()
            .as_slice(),
        SECRET
    );
    // Длина считается после NFC: 11 «ё» в NFD — это 22 кодовые точки, но 11 знаков.
    let short = "\u{0435}\u{0308}".repeat(11);
    assert_eq!(short.chars().count(), 22);
    assert_eq!(BackupPassword::new(short).err(), Some(Error::WeakPassword));
}
