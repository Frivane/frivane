//! Один срок для процесса, его группы и обоих pipe; блокирующих join нет.
use crate::{need, Error, Result};
use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const LIMIT: usize = 1_048_576;
struct Group(Child);
impl Drop for Group {
    fn drop(&mut self) {
        // SAFETY: группа создана process_group(0) для принадлежащего нам Child.
        // Не посылаем сигнал группе вызывающего процесса или чужому PID.
        unsafe {
            libc::kill(-(self.0.id() as i32), libc::SIGKILL);
        }
        // После SIGKILL не ждём без срока процесс в непрерываемом kernel I/O.
        let _ = self.0.try_wait();
    }
}

fn nonblocking(fd: &impl AsRawFd) -> Result<()> {
    // SAFETY: дескриптор остаётся жив; fcntl меняет только его флаги.
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    need(
        flags >= 0
            && unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } == 0,
        "Non-blocking pipe was not set\nНе установлен неблокирующий pipe",
    )
}

pub fn run(command: Command, input: &[u8], timeout: Duration) -> Result<String> {
    run_limited(command, input, timeout, LIMIT)
}

// Вложенный gateway запускает nft в отдельной группе. При смерти gateway
// эта команда тоже должна умереть, а не завершить старое apply после seal.
fn parent_death(command: &mut Command) {
    #[cfg(target_os = "linux")]
    {
        let parent = std::process::id();
        // SAFETY: после fork выполняются только async-signal-safe системные
        // вызовы; до exec ребёнок не обращается к разделяемым блокировкам.
        unsafe {
            command.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getppid() as u32 != parent {
                    libc::_exit(127);
                }
                Ok(())
            });
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = command;
}

/// Бюджет охватывает запись, чтение и завершение всей группы процесса.
pub fn run_limited(
    command: Command,
    input: &[u8],
    timeout: Duration,
    limit: usize,
) -> Result<String> {
    supervise(command, input, timeout, limit, Stdio::null())
}

/// То же, но причину отказа команда сама пишет в stderr вызывающего.
pub fn run_explained(command: Command, timeout: Duration, limit: usize) -> Result<String> {
    supervise(command, b"", timeout, limit, Stdio::inherit())
}

fn supervise(
    mut command: Command,
    input: &[u8],
    timeout: Duration,
    limit: usize,
    errors: Stdio,
) -> Result<String> {
    let deadline = Instant::now() + timeout;
    parent_death(&mut command);
    let child = command
        .process_group(0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(errors)
        .spawn()
        .map_err(|_| Error("System command did not start\nНе запущена системная команда"))?;
    let mut group = Group(child);
    let mut stdin = group.0.stdin.take();
    let mut stdout = group
        .0
        .stdout
        .take()
        .ok_or(Error("No command stdout\nНет stdout команды"))?;
    nonblocking(&stdout)?;
    nonblocking(
        stdin
            .as_ref()
            .ok_or(Error("No command stdin\nНет stdin команды"))?,
    )?;
    let mut offset = 0;
    let mut raw = Vec::new();
    let mut eof = false;
    let mut status = None;
    loop {
        need(
            Instant::now() < deadline,
            "System command and its pipe exceeded the deadline; the block is not lifted\nСистемная команда и её pipe превысили срок; запрет не снимается",
        )?;
        let mut progressed = false;
        if offset == input.len() {
            stdin.take();
        }
        if let Some(writer) = stdin.as_mut() {
            match writer.write(&input[offset..]) {
                Ok(0) => {
                    return Err(Error(
                        "Command stdin was not written\nНе записан stdin команды",
                    ))
                }
                Ok(n) => {
                    offset += n;
                    progressed = true;
                }
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
                Err(_) => return Err(Error("Command stdin error\nОшибка stdin команды")),
            }
        }
        if !eof {
            let mut chunk = [0; 8192];
            match stdout.read(&mut chunk) {
                Ok(0) => eof = true,
                Ok(n) => {
                    raw.extend_from_slice(&chunk[..n]);
                    progressed = true;
                }
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
                Err(_) => return Err(Error("Command stdout error\nОшибка stdout команды")),
            }
            need(
                raw.len() <= limit,
                "Command output exceeds the limit\nОтвет команды превышает ограничение",
            )?;
        }
        if status.is_none() {
            status = group
                .0
                .try_wait()
                .map_err(|_| Error("Command status was not read\nНе прочитан статус команды"))?;
        }
        if let Some(status) = status {
            need(
                status.success(),
                "System command failed; the block is not lifted\nСистемная команда отказала; запрет не снимается",
            )?;
            if eof && offset == input.len() {
                return String::from_utf8(raw).map_err(|_| {
                    Error("Command output is not UTF-8\nОтвет команды не является UTF-8")
                });
            }
        }
        if !progressed {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/process_deadline.rs"]
mod tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "../tests/unit/parent_death.rs"]
mod death_tests;
