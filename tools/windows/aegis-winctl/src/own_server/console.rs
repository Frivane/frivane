//! Questions to the person at the keyboard: passwords without echo, the
//! host-key confirmation and the "already installed" choice.
//!
//! The prompts read the console itself (`CONIN$` on Windows, `/dev/tty` on
//! Unix), never stdin: stdin may carry `--password-stdin`. When no console is
//! attached, every question answers "no answer" and the caller refuses with
//! the macOS error code instead of guessing.

use std::io;

use aegis_provision::{Choice, Lang, SecretString, Stage};
use zeroize::Zeroize;

/// Longest line read from the console. Passwords are capped at 1024 bytes by
/// `aegis-provision`; the extra room lets that check, not truncation, refuse.
pub(crate) const LINE_LIMIT: usize = 4096;

/// Which secret a prompt asks for. A terminal only shows the prompt; the
/// aegis-tray window answers from its own fields or asks with its controls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SecretKind {
    /// The SSH password for the login, before connecting.
    Login,
    /// The passphrase of an encrypted key file.
    Passphrase,
    /// Key login worked, sudo wants this user's password.
    Sudo,
}

pub(crate) trait Console: Send {
    /// A person can answer: a console or terminal is attached.
    fn interactive(&self) -> bool;
    /// One line of progress or explanation on stderr. Never a secret.
    fn say(&mut self, text: &str);
    /// One line typed without echo. `Ok(None)` when there is no console.
    fn secret(&mut self, prompt: &str) -> io::Result<Option<SecretString>>;
    /// One visible line, for answers such as «да». `Ok(None)` without a console.
    fn answer(&mut self, prompt: &str) -> io::Result<Option<String>>;

    /// A secret of a known kind. Terminals ask with `prompt`.
    fn secret_for(&mut self, kind: SecretKind, prompt: &str) -> io::Result<Option<SecretString>> {
        let _ = kind;
        self.secret(prompt)
    }
    /// The first-sight host key as one decision, the full fingerprint shown.
    /// `None` keeps the typed «да»/«нет» question (terminals).
    fn host_key_decision(&mut self, fingerprint: &str) -> Option<bool> {
        let _ = fingerprint;
        None
    }
    /// «Обновить / Использовать как есть / Отмена» as one decision. `None`
    /// keeps the typed question (terminals).
    fn existing_decision(&mut self) -> Option<Choice> {
        None
    }
    /// One of the five stages. Terminals print `[n/5] title`.
    fn stage(&mut self, stage: Stage, lang: Lang) {
        self.say(&super::progress_line(stage, lang));
    }
}

/// Strip one trailing LF, CRLF or CR and turn the bytes into a secret. The
/// buffer is wiped in every outcome; invalid UTF-8 is wiped before it is
/// reported.
pub(crate) fn secret_from_line(mut bytes: Vec<u8>) -> io::Result<SecretString> {
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
    }
    if bytes.last() == Some(&b'\r') {
        bytes.pop();
    }
    if bytes.len() > LINE_LIMIT || bytes.contains(&0) {
        bytes.zeroize();
        return Err(io::Error::new(io::ErrorKind::InvalidData, "line"));
    }
    match String::from_utf8(bytes) {
        Ok(text) => Ok(SecretString::new(text)),
        Err(error) => {
            let mut owned = error.into_bytes();
            owned.zeroize();
            Err(io::Error::new(io::ErrorKind::InvalidData, "utf-8"))
        }
    }
}

/// Read at most `LINE_LIMIT + 2` bytes up to a newline into one preallocated
/// buffer, so no reallocation leaves an unwiped copy behind. Windows reads
/// UTF-16 lines with `ReadConsoleW` instead.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn read_line_bounded(
    mut read_byte: impl FnMut() -> io::Result<Option<u8>>,
) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(LINE_LIMIT + 2);
    loop {
        match read_byte() {
            Ok(Some(b'\n')) => break,
            Ok(Some(byte)) => {
                if bytes.len() == LINE_LIMIT + 1 {
                    bytes.zeroize();
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "line"));
                }
                bytes.push(byte);
            }
            Ok(None) => break,
            Err(error) => {
                bytes.zeroize();
                return Err(error);
            }
        }
    }
    Ok(bytes)
}

/// The real console of this process.
pub(crate) fn terminal() -> Box<dyn Console> {
    Box::new(platform::Terminal::open())
}

#[cfg(unix)]
mod platform {
    use super::{read_line_bounded, secret_from_line, Console};
    use aegis_provision::SecretString;
    use std::fs::{File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::os::unix::io::AsRawFd;
    use zeroize::Zeroize;

    pub(crate) struct Terminal {
        tty: Option<File>,
    }

    impl Terminal {
        pub(crate) fn open() -> Self {
            let tty = OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/tty")
                .ok();
            Self { tty }
        }

        fn read_line(&mut self, prompt: &str, echo: bool) -> io::Result<Option<Vec<u8>>> {
            let Some(tty) = self.tty.as_mut() else {
                return Ok(None);
            };
            // Echo goes off before the prompt appears, so nothing typed after
            // the prompt is ever shown.
            let fd = tty.as_raw_fd();
            let guard = if echo { None } else { Some(EchoOff::new(fd)?) };
            tty.write_all(prompt.as_bytes())?;
            tty.flush()?;
            let mut one = [0u8; 1];
            let line = read_line_bounded(|| match tty.read(&mut one)? {
                0 => Ok(None),
                _ => Ok(Some(one[0])),
            });
            one.zeroize();
            drop(guard);
            if !echo {
                let _ = tty.write_all(b"\n");
            }
            line.map(Some)
        }
    }

    /// Echo off for the lifetime of the guard; the saved mode comes back even
    /// when reading fails.
    struct EchoOff {
        fd: i32,
        saved: libc::termios,
    }

    impl EchoOff {
        fn new(fd: i32) -> io::Result<Self> {
            let mut saved = std::mem::MaybeUninit::<libc::termios>::uninit();
            // SAFETY: `fd` is the open /dev/tty and `saved` is writable.
            if unsafe { libc::tcgetattr(fd, saved.as_mut_ptr()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: tcgetattr succeeded and filled the structure.
            let saved = unsafe { saved.assume_init() };
            let mut quiet = saved;
            quiet.c_lflag &= !(libc::ECHO | libc::ECHOE | libc::ECHOK | libc::ECHONL);
            quiet.c_lflag |= libc::ICANON;
            // SAFETY: same descriptor, a copy of its own settings.
            if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &quiet) } != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self { fd, saved })
        }
    }

    impl Drop for EchoOff {
        fn drop(&mut self) {
            // SAFETY: restores the settings read from the same descriptor.
            unsafe {
                libc::tcsetattr(self.fd, libc::TCSANOW, &self.saved);
            }
        }
    }

    impl Console for Terminal {
        fn interactive(&self) -> bool {
            self.tty.is_some()
        }

        fn say(&mut self, text: &str) {
            eprintln!("{text}");
        }

        fn secret(&mut self, prompt: &str) -> io::Result<Option<SecretString>> {
            match self.read_line(prompt, false)? {
                Some(bytes) => secret_from_line(bytes).map(Some),
                None => Ok(None),
            }
        }

        fn answer(&mut self, prompt: &str) -> io::Result<Option<String>> {
            match self.read_line(prompt, true)? {
                Some(bytes) => Ok(Some(String::from_utf8_lossy(&bytes).trim().to_owned())),
                None => Ok(None),
            }
        }
    }
}

#[cfg(windows)]
mod platform {
    use super::{secret_from_line, Console, LINE_LIMIT};
    use aegis_provision::SecretString;
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, ReadConsoleW, SetConsoleMode, WriteConsoleW, CONSOLE_MODE,
        ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT,
    };
    use zeroize::Zeroize;

    pub(crate) struct Terminal {
        input: Option<File>,
        output: Option<File>,
    }

    impl Terminal {
        pub(crate) fn open() -> Self {
            // CONIN$/CONOUT$ are the console itself, even when stdin is a pipe.
            let input = OpenOptions::new()
                .read(true)
                .write(true)
                .open("CONIN$")
                .ok()
                .filter(|file| mode(file).is_ok());
            let output = OpenOptions::new()
                .read(true)
                .write(true)
                .open("CONOUT$")
                .ok();
            Self { input, output }
        }

        fn write(&self, text: &str) -> io::Result<()> {
            let Some(output) = self.output.as_ref() else {
                return Ok(());
            };
            let wide: Vec<u16> = text.encode_utf16().collect();
            let mut written = 0u32;
            // SAFETY: CONOUT$ handle; `wide` holds `len` UTF-16 units.
            let ok = unsafe {
                WriteConsoleW(
                    output.as_raw_handle() as _,
                    wide.as_ptr().cast(),
                    wide.len() as u32,
                    &mut written,
                    std::ptr::null(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        fn read_line(&mut self, prompt: &str, echo: bool) -> io::Result<Option<Vec<u8>>> {
            let Some(input) = self.input.as_ref() else {
                return Ok(None);
            };
            let handle = input.as_raw_handle();
            let saved = mode(input)?;
            let mut wanted = saved | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT;
            if echo {
                wanted |= ENABLE_ECHO_INPUT;
            } else {
                wanted &= !ENABLE_ECHO_INPUT;
            }
            // SAFETY: CONIN$ handle owned by `input`.
            if unsafe { SetConsoleMode(handle as _, wanted) } == 0 {
                return Err(io::Error::last_os_error());
            }
            let restore = Restore { handle, saved };
            // The mode is set before the prompt appears.
            self.write(prompt)?;
            let mut units = vec![0u16; LINE_LIMIT + 2];
            let mut filled = 0usize;
            let result = loop {
                let mut read = 0u32;
                let room = units.len() - filled;
                if room == 0 {
                    break Err(io::Error::new(io::ErrorKind::InvalidData, "line"));
                }
                // SAFETY: `units[filled..]` has `room` writable UTF-16 units.
                let ok = unsafe {
                    ReadConsoleW(
                        handle as _,
                        units[filled..].as_mut_ptr().cast(),
                        room as u32,
                        &mut read,
                        std::ptr::null(),
                    )
                };
                if ok == 0 {
                    break Err(io::Error::last_os_error());
                }
                if read == 0 {
                    break Ok(());
                }
                filled += read as usize;
                if units[..filled].contains(&u16::from(b'\n')) {
                    break Ok(());
                }
            };
            drop(restore);
            if !echo {
                let _ = self.write("\r\n");
            }
            let text = result.and_then(|()| {
                let end = units[..filled]
                    .iter()
                    .position(|unit| *unit == u16::from(b'\n') || *unit == u16::from(b'\r'))
                    .unwrap_or(filled);
                String::from_utf16(&units[..end])
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "utf-16"))
            });
            units.zeroize();
            text.map(|text| Some(text.into_bytes()))
        }
    }

    fn mode(file: &File) -> io::Result<CONSOLE_MODE> {
        let mut mode: CONSOLE_MODE = 0;
        // SAFETY: a console handle owned by `file`.
        if unsafe { GetConsoleMode(file.as_raw_handle() as _, &mut mode) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(mode)
    }

    struct Restore {
        handle: std::os::windows::io::RawHandle,
        saved: CONSOLE_MODE,
    }

    impl Drop for Restore {
        fn drop(&mut self) {
            // SAFETY: the same console handle, its own earlier mode.
            unsafe {
                SetConsoleMode(self.handle as _, self.saved);
            }
        }
    }

    impl Console for Terminal {
        fn interactive(&self) -> bool {
            self.input.is_some()
        }

        fn say(&mut self, text: &str) {
            eprintln!("{text}");
        }

        fn secret(&mut self, prompt: &str) -> io::Result<Option<SecretString>> {
            match self.read_line(prompt, false)? {
                Some(bytes) => secret_from_line(bytes).map(Some),
                None => Ok(None),
            }
        }

        fn answer(&mut self, prompt: &str) -> io::Result<Option<String>> {
            match self.read_line(prompt, true)? {
                Some(mut bytes) => {
                    let text = String::from_utf8_lossy(&bytes).trim().to_owned();
                    bytes.zeroize();
                    Ok(Some(text))
                }
                None => Ok(None),
            }
        }
    }
}
