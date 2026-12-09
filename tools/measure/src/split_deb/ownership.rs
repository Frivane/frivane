use std::io::Read;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

type Drain = Receiver<Result<Vec<u8>, String>>;

pub(super) fn verify(path: &Path, name: &str) -> Result<(), String> {
    let executable = std::env::current_exe().map_err(|e| e.to_string())?;
    let checker = executable.with_file_name(
        if executable.file_stem().and_then(|s| s.to_str()) == Some("aegis-split-deb-package-set") {
            "aegis-deb-ownership"
        } else {
            "verify-deb-archive-ownership"
        },
    );
    let mut child = Command::new(&checker)
        .arg(path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| super::files::io_error(e, &checker))?;
    let deadline = Instant::now() + Duration::from_secs(45);
    let stdout = reader(child.stdout.take().unwrap());
    let stderr = reader(child.stderr.take().unwrap());
    let timeout = format!(
        "Command '[{}, {}]' timed out after 45 seconds",
        super::files::python_repr(&checker.to_string_lossy()),
        super::files::python_repr(&path.to_string_lossy())
    );
    let result = collect(&mut child, stdout, stderr, deadline, &timeout);
    if result.is_err() {
        // Как subprocess.run: завершается и reap только наш непосредственный
        // helper. Потомки не получают сигнал по имени или группе процессов.
        let _ = child.kill();
        let _ = child.wait();
    }
    let (status, stderr) = result?;
    if !status.success() {
        return Err(format!(
            "archive ownership refused: {name}: {}",
            String::from_utf8_lossy(&stderr).trim()
        ));
    }
    Ok(())
}

fn collect(
    child: &mut Child,
    stdout: Drain,
    stderr: Drain,
    deadline: Instant,
    timeout: &str,
) -> Result<(ExitStatus, Vec<u8>), String> {
    let status = loop {
        if Instant::now() >= deadline {
            return Err(timeout.to_owned());
        }
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            break status;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    receive(stdout, deadline, timeout)?;
    Ok((status, receive(stderr, deadline, timeout)?))
}

fn receive(reader: Drain, deadline: Instant, timeout: &str) -> Result<Vec<u8>, String> {
    reader
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .map_err(|error| match error {
            mpsc::RecvTimeoutError::Timeout => timeout.to_owned(),
            mpsc::RecvTimeoutError::Disconnected => "archive ownership reader failed".to_owned(),
        })?
}

fn reader(mut pipe: impl Read + Send + 'static) -> Drain {
    let (sender, receiver) = mpsc::sync_channel(1);
    // Оба канала читаются одновременно. Join после deadline запрещён:
    // потомок helper может удержать pipe даже после выхода родителя. При
    // отказе CLI завершается; оставшийся reader не задерживает выход процесса.
    let _ = std::thread::spawn(move || {
        let mut bytes = vec![];
        let result = pipe
            .read_to_end(&mut bytes)
            .map(|_| bytes)
            .map_err(|e| e.to_string());
        let _ = sender.send(result);
    });
    receiver
}
