//! Update, uninstall and change of profile from the menu: what the person is
//! asked and told, and which kit may be started as administrator.
use super::command::{normalize_sha256, Trust};
use super::l10n::tr;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

const MANIFEST_MAX: u64 = 65536;
const WINCTL: &str = "aegis-winctl.exe";

/// A new kit that may be installed over this one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Kit {
    pub(crate) dir: PathBuf,
    pub(crate) trust: Trust,
    /// The kit's own winctl, once its bytes are the vouched ones. With a
    /// signature the installed copy runs instead: it holds the publisher key.
    pub(crate) winctl: Option<PathBuf>,
    /// The open file those bytes were read from; see [`Hold`].
    pub(crate) hold: Option<Hold>,
}

/// The kit's winctl, open from the hash check until the elevated run ends.
/// On Windows it is opened with read sharing only, so while it is held the
/// file cannot be written, replaced, renamed or deleted: what runs as
/// administrator is the file whose bytes matched. Review 0354: the check
/// and the start were apart by the question to the person, and the file
/// could be swapped in between.
#[derive(Clone, Debug)]
pub(crate) struct Hold(std::sync::Arc<std::fs::File>);

impl PartialEq for Hold {
    fn eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for Hold {}

/// Open `path` held (see [`Hold`]) and read at most `limit` bytes from it.
fn hold(path: &Path, limit: u64) -> Option<(Hold, Vec<u8>)> {
    use std::io::Read;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_SHARE_READ only: no writer, no rename, no delete.
        options.share_mode(0x0000_0001);
    }
    let file = options.open(path).ok()?;
    let mut bytes = Vec::new();
    (&file).take(limit + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 <= limit).then_some((Hold(std::sync::Arc::new(file)), bytes))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    Unreadable,
    /// Not the manifest of a complete Windows kit.
    NotAKit,
    NoHash,
    WrongHash,
    /// aegis-winctl.exe is not the one the manifest names.
    Changed,
}

impl Refusal {
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::Unreadable => "kit_unreadable",
            Self::NotAKit => "kit_incomplete",
            Self::NoHash => "kit_hash_missing",
            Self::WrongHash => "kit_hash_differs",
            Self::Changed => "kit_changed",
        }
    }

    pub(crate) fn text(self) -> &'static str {
        match self {
            Self::Unreadable => tr(
                "The file cannot be read.",
                "Файл не читается.",
            ),
            Self::NotAKit => tr(
                "This is not a complete Frivane kit. Unpack the whole archive and choose manifest.json in it.",
                "Это не полный комплект Frivane. Распакуйте архив целиком и выберите в нём manifest.json.",
            ),
            Self::NoHash => tr(
                "Copy the SHA-256 line you received with the new kit, then choose Update again. Frivane takes it from the clipboard and compares it with the kit.",
                "Скопируйте строку SHA-256, которую вам прислали вместе с новым комплектом, и снова выберите «Обновить…». Frivane возьмёт её из буфера обмена и сверит с комплектом.",
            ),
            Self::WrongHash => tr(
                "The SHA-256 in the clipboard does not match this kit. Nothing was changed. Check that you copied the line for this kit, or get the kit again.",
                "SHA-256 из буфера обмена не совпадает с этим комплектом. Ничего не изменено. Проверьте, та ли строка скопирована, или скачайте комплект заново.",
            ),
            Self::Changed => tr(
                "A file of this kit was changed. Nothing was changed on this PC. Get the kit again.",
                "Файл этого комплекта изменён. На компьютере ничего не изменено. Скачайте комплект заново.",
            ),
        }
    }
}

fn read(path: &Path, limit: u64) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    let file = std::fs::File::open(path).ok()?;
    file.take(limit + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 <= limit).then_some(bytes)
}

/// Judge the kit beside `manifest`. `clipboard` is what the person copied.
pub(crate) fn kit(manifest: &Path, clipboard: Option<&str>) -> Result<Kit, Refusal> {
    let dir = manifest.parent().ok_or(Refusal::Unreadable)?;
    let raw = read(manifest, MANIFEST_MAX).ok_or(Refusal::Unreadable)?;
    let named = serde_json::from_slice::<serde_json::Value>(&raw)
        .ok()
        .and_then(|value| value["files"][WINCTL].as_str().map(str::to_owned))
        .ok_or(Refusal::NotAKit)?;
    let winctl = dir.join(WINCTL);
    if !winctl.is_file() {
        return Err(Refusal::NotAKit);
    }
    let kit = |trust, winctl, hold| Kit {
        dir: dir.to_owned(),
        trust,
        winctl,
        hold,
    };
    let signature = dir.join("manifest.json.sig");
    if signature.is_file() {
        return Ok(kit(Trust::Signature(signature), None, None));
    }
    let wanted = clipboard
        .and_then(normalize_sha256)
        .ok_or(Refusal::NoHash)?;
    if hex(&raw) != wanted {
        return Err(Refusal::WrongHash);
    }
    // This file is about to run as administrator; it stays held until then.
    let (held, program) = hold(&winctl, 256 * 1024 * 1024).ok_or(Refusal::Unreadable)?;
    if hex(&program) != named {
        return Err(Refusal::Changed);
    }
    Ok(kit(Trust::Sha256(wanted), Some(winctl), Some(held)))
}

fn hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

pub(crate) fn update_question() -> &'static str {
    tr(
        "Install the new version now? Frivane reconnects; until then the network stays closed. If the new version does not start, the old one comes back.",
        "Поставить новую версию сейчас? Frivane переподключится, до этого сеть останется закрытой. Если новая версия не запустится, вернётся старая.",
    )
}

pub(crate) fn remove_question() -> &'static str {
    tr(
        "Uninstall Frivane from this PC? The service stops and the leak protection is removed: the internet then works directly, without Frivane. The profile files stay on the disk.",
        "Удалить Frivane с этого компьютера? Служба остановится, защита от утечек снимется: интернет дальше пойдёт напрямую, без Frivane. Файлы профиля останутся на диске.",
    )
}

/// Whether the installed version at `root` runs Frivane's own driver.
pub(crate) fn has_own_driver(root: &Path) -> bool {
    root.join("driver").join("aegis-tun.cat").is_file()
}

pub(crate) fn certificate_question() -> &'static str {
    tr(
        "Also remove the \"Frivane test-mode driver\" certificate from the trusted ones? Say yes if you no longer use Frivane's own driver. Test mode and Secure Boot are switched back by you, as the guide describes.",
        "Убрать и сертификат «Frivane test-mode driver» из доверенных? Соглашайтесь, если больше не пользуетесь своим драйвером Frivane. Тестовый режим и Secure Boot вы возвращаете сами, как написано в руководстве.",
    )
}

/// After an install or update that left Frivane's own driver in place: the
/// certificate is needed only while Windows takes the driver package.
pub(crate) fn certificate_reminder() -> &'static str {
    tr(
        "If you added the \"Frivane test-mode driver\" certificate to the trusted ones for this, remove it now: guide, \"Own driver (test mode)\", step 7.",
        "Если вы добавляли для этого сертификат «Frivane test-mode driver» в доверенные, уберите его сейчас: руководство, «Свой драйвер (тестовый режим)», шаг 7.",
    )
}

pub(crate) fn change_question() -> &'static str {
    tr(
        "Change the profile? You need a file with a new invitation. Frivane removes the current profile from the service first: from then until you join again, the internet works directly, without Frivane.",
        "Сменить профиль? Нужен файл с новым приглашением. Сначала Frivane уберёт текущий профиль из службы: с этого момента и до конца нового присоединения интернет пойдёт напрямую, без Frivane.",
    )
}

pub(crate) fn removed_text() -> &'static str {
    tr(
        "Frivane is uninstalled. The internet now works directly, without Frivane.",
        "Frivane удалён. Интернет теперь работает напрямую, без Frivane.",
    )
}

pub(crate) fn updated_text() -> &'static str {
    tr(
        "The new version is installed. The icon shows when the server confirms this PC.",
        "Новая версия установлена. Значок покажет, когда сервер подтвердит этот компьютер.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kit_dir() -> (tempfile::TempDir, PathBuf, String) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(WINCTL), b"program").unwrap();
        let manifest = dir.path().join("manifest.json");
        let body = format!("{{\"files\":{{\"{WINCTL}\":\"{}\"}}}}", hex(b"program"));
        std::fs::write(&manifest, &body).unwrap();
        (dir, manifest, hex(body.as_bytes()))
    }

    #[test]
    fn a_kit_runs_as_administrator_only_with_the_hash_the_person_brought() {
        let (dir, manifest, hash) = kit_dir();
        let pasted = format!(" {}\r\n", hash.to_uppercase());
        let good = kit(&manifest, Some(&pasted)).unwrap();
        assert_eq!(good.trust, Trust::Sha256(hash.clone()));
        assert_eq!(good.winctl, Some(dir.path().join(WINCTL)));
        assert!(good.hold.is_some(), "the checked file stays held");
        drop(good);
        assert_eq!(kit(&manifest, None), Err(Refusal::NoHash));
        assert_eq!(kit(&manifest, Some("hello")), Err(Refusal::NoHash));
        let other = "0".repeat(64);
        assert_eq!(kit(&manifest, Some(&other)), Err(Refusal::WrongHash));
        std::fs::write(dir.path().join(WINCTL), b"another program").unwrap();
        assert_eq!(kit(&manifest, Some(&hash)), Err(Refusal::Changed));
        std::fs::remove_file(dir.path().join(WINCTL)).unwrap();
        assert_eq!(kit(&manifest, Some(&hash)), Err(Refusal::NotAKit));
    }

    #[test]
    fn a_signed_kit_is_judged_by_the_installed_winctl() {
        let (dir, manifest, _) = kit_dir();
        let signature = dir.path().join("manifest.json.sig");
        std::fs::write(&signature, [0; 64]).unwrap();
        let signed = kit(&manifest, None).unwrap();
        assert_eq!(signed.trust, Trust::Signature(signature));
        assert_eq!(signed.winctl, None, "the new kit must not judge itself");
        assert_eq!(signed.hold, None);
    }

    /// Review 0354: between the hash check and the elevated start the
    /// checked winctl cannot be replaced, renamed or deleted.
    #[cfg(windows)]
    #[test]
    fn the_checked_winctl_cannot_be_swapped_while_held() {
        let (dir, manifest, hash) = kit_dir();
        let winctl = dir.path().join(WINCTL);
        let held = kit(&manifest, Some(&hash)).unwrap();
        assert!(std::fs::write(&winctl, b"another program").is_err());
        assert!(std::fs::rename(&winctl, dir.path().join("moved.exe")).is_err());
        assert!(std::fs::remove_file(&winctl).is_err());
        assert_eq!(
            std::fs::read(&winctl).unwrap(),
            b"program",
            "reading stays open"
        );
        drop(held);
        std::fs::write(&winctl, b"another program").expect("released after the run");
    }

    #[test]
    fn the_certificate_question_names_the_certificate_and_leaves_boot_settings_to_the_user() {
        use super::super::l10n::{with, Lang};
        for lang in [Lang::En, Lang::Ru, Lang::Es] {
            with(lang, || {
                let text = certificate_question();
                assert!(text.contains("Frivane test-mode driver"), "{text}");
                assert!(text.contains("Secure Boot"), "{text}");
            });
        }
    }

    #[test]
    fn the_certificate_reminder_names_the_certificate_and_the_guide_step() {
        use super::super::l10n::{with, Lang};
        for lang in [Lang::En, Lang::Ru, Lang::Es] {
            with(lang, || {
                let text = certificate_reminder();
                assert!(text.contains("Frivane test-mode driver"), "{text}");
                assert!(text.contains('7'), "{text}");
            });
        }
    }

    #[test]
    fn every_question_says_what_happens_to_the_internet() {
        use super::super::l10n::{with, Lang};
        for lang in [Lang::En, Lang::Ru, Lang::Es] {
            with(lang, || {
                for text in [remove_question(), change_question(), removed_text()] {
                    let text = text.to_lowercase();
                    assert!(
                        ["directly", "напрямую", "directamente"]
                            .iter()
                            .any(|word| text.contains(word)),
                        "{text}"
                    );
                }
            });
        }
    }
}
