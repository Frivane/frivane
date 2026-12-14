use crate::{invitation, quiet, secure::Directory, Result, CLIENT, ROOT};
use std::io::{BufRead, IsTerminal};
use std::os::fd::AsRawFd;
use std::path::Path;
use zeroize::Zeroizing;

const BUNDLE: &str = "/etc/aegis/bundle";
const IDENTITY: &str = "/etc/aegis/identity";
const CONFIG: &str = "/etc/aegis/config";

struct Echo(libc::termios);

impl Echo {
    fn off() -> Result<Option<Self>> {
        let input = std::io::stdin();
        if !input.is_terminal() {
            return Ok(None);
        }
        let fd = input.as_raw_fd();
        // SAFETY: termios инициализируется tcgetattr перед чтением.
        let mut saved = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(fd, &mut saved) } != 0 {
            return Err(
                "Could not turn off terminal echo.\nНе удалось выключить эхо терминала.".into(),
            );
        }
        let mut hidden = saved;
        // Не оставляем приглашение в очереди терминала после SIGINT/SIGTSTP.
        hidden.c_lflag &= !(libc::ECHO | libc::ECHONL | libc::ISIG | libc::ICANON);
        hidden.c_cc[libc::VMIN] = 1;
        hidden.c_cc[libc::VTIME] = 0;
        if unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &hidden) } != 0 {
            return Err(
                "Could not turn off terminal echo.\nНе удалось выключить эхо терминала.".into(),
            );
        }
        Ok(Some(Self(saved)))
    }
}

impl Drop for Echo {
    fn drop(&mut self) {
        // SAFETY: сохранённые параметры stdin; ошибку восстановления не скрываем.
        if unsafe { libc::tcsetattr(0, libc::TCSAFLUSH, &self.0) } != 0 {
            eprintln!("Restore the terminal with the command stty sane.\nВосстановите терминал командой stty sane.");
        }
    }
}

fn read_invitation() -> Result<Zeroizing<Vec<u8>>> {
    eprintln!("Paste the invitation as one line and press Enter. The input is not displayed.\nВставьте приглашение одной строкой и нажмите Enter. Ввод не отображается.");
    let echo = Echo::off()?;
    let mut bytes = Zeroizing::new(Vec::new());
    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    loop {
        let chunk = input.fill_buf()?;
        if chunk.is_empty() {
            break;
        }
        let n = chunk
            .iter()
            .position(|b| *b == b'\n')
            .map_or(chunk.len(), |i| i + 1);
        if bytes.len() + n > invitation::MAX_BYTES || chunk[..n].contains(&3) {
            return Err("Input was cancelled or exceeds the allowed size.\nВвод отменён или превышает допустимый размер.".into());
        }
        bytes.extend_from_slice(&chunk[..n]);
        input.consume(n);
        if bytes.last() == Some(&b'\n') {
            break;
        }
    }
    drop(echo);
    eprintln!();
    Ok(bytes)
}

fn started(root: &Directory) -> bool {
    Path::new(IDENTITY).symlink_metadata().is_ok()
        || root.file("invitation", false).is_ok()
        || Path::new(BUNDLE).symlink_metadata().is_ok()
}

/// Что уже сделано на роутере; секретов в ответе нет.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Setup {
    None,
    Pending,
    Ready,
}

pub fn setup() -> Result<Setup> {
    let root = Directory::open(Path::new(ROOT), 0, false)?;
    if !started(&root) {
        return Ok(Setup::None);
    }
    let complete = root.file("client.toml", false).is_ok()
        && root.file("gateway-egress.json", false).is_ok()
        && root.file("invitation", false).is_err();
    Ok(if complete {
        Setup::Ready
    } else {
        Setup::Pending
    })
}

/// Проверяет и сохраняет приглашение. Сеть и служба не меняются.
pub fn accept(raw: &[u8]) -> Result<()> {
    let root = Directory::open(Path::new(ROOT), 0, true)?;
    let _lock = root.lock()?;
    store(&root, raw)
}

fn store(root: &Directory, raw: &[u8]) -> Result<()> {
    if started(root) {
        return Err("Setup has already started. Run aegis-openwrt-control resume.\nНастройка уже начата. Выполните aegis-openwrt-control resume.".into());
    }
    // Тот же разбор, что в Linux-приложении; ошибок с содержимым ввода нет.
    invitation::parse(raw)?;
    root.write("invitation", raw)
}

pub fn run(resume: bool) -> Result<()> {
    let root = Directory::open(Path::new(ROOT), 0, true)?;
    let _lock = root.lock()?;
    if !resume {
        if started(&root) {
            return Err("Setup has already started. Run aegis-openwrt-control resume.\nНастройка уже начата. Выполните aegis-openwrt-control resume.".into());
        }
        store(&root, &read_invitation()?)?;
    }
    let raw = Zeroizing::new(root.read("invitation", invitation::MAX_BYTES)?);
    let invite = invitation::parse(&raw)?;
    let bundle = Directory::open(Path::new(BUNDLE), 0, true)?;
    for (name, bytes) in invitation::MEMBERS.iter().zip(&invite.members) {
        bundle.write(name, bytes)?;
    }
    prepare_device(&invite)?;
    redeem_and_render(&invite)?;
    crate::config::convert(&root)?;
    root.remove("invitation")?;
    eprintln!("Invitation accepted. The network is unchanged; the service is still off.\nПриглашение принято. Сеть не изменена; служба пока выключена.");
    Ok(())
}

fn prepare_device(invite: &invitation::Invitation) -> Result<()> {
    quiet(
        CLIENT,
        &[
            "device",
            "prepare",
            "--device-id",
            &invite.device_id,
            "--identity-dir",
            IDENTITY,
            "--device-ca",
            "/etc/aegis/bundle/device-ca.pem",
        ],
    )?;
    quiet(
        CLIENT,
        &[
            "device",
            "bundle-inspect",
            "--bundle-dir",
            BUNDLE,
            "--identity-dir",
            IDENTITY,
        ],
    )
}

fn redeem_and_render(invite: &invitation::Invitation) -> Result<()> {
    quiet(
        CLIENT,
        &[
            "device",
            "redeem",
            "--identity-dir",
            IDENTITY,
            "--bundle-dir",
            BUNDLE,
            "--invitation-file",
            "/etc/aegis/invitation",
        ],
    )?;
    quiet(
        CLIENT,
        &[
            "device",
            "bundle-ready",
            "--device-id",
            &invite.device_id,
            "--bundle-dir",
            BUNDLE,
            "--identity-dir",
            IDENTITY,
        ],
    )?;
    let config = Directory::open(Path::new(CONFIG), 0, true)?;
    config.write("ca.pem", &invite.members[3])?;
    config.write("inner-ca.pem", &invite.members[2])?;
    if !Path::new("/etc/aegis/client.toml").try_exists()? {
        quiet(
            CLIENT,
            &[
                "device",
                "bundle-render",
                "--bundle-dir",
                BUNDLE,
                "--identity-dir",
                IDENTITY,
                "--config-dir",
                CONFIG,
                "--output",
                "/etc/aegis/client.toml",
            ],
        )?;
    }
    Ok(())
}
