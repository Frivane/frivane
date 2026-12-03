use crate::{Result, RELEASE};
use std::{
    io::Read,
    os::unix::process::CommandExt,
    process::{Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

const LIMIT: usize = 1 << 20;

pub fn output_bounded(program: &str, args: &[&str], seconds: u64) -> Result<Output> {
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/bin")
        .env("LANG", "C.UTF-8")
        .env("HOME", "/root")
        .current_dir("/")
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdout = child.stdout.take().ok_or("missing stdout")?;
    let stderr = child.stderr.take().ok_or("missing stderr")?;
    let out = thread::spawn(move || read(stdout));
    let err = thread::spawn(move || read(stderr));
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let mut expired = false;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            expired = true;
            // SAFETY: this is the process group created above for this child.
            unsafe {
                libc::kill(-(child.id() as i32), libc::SIGKILL);
            }
            break child.wait()?;
        }
        thread::sleep(Duration::from_millis(100));
    };
    // Descendants may keep pipes open after their parent exits. Terminate only
    // this owned process group, so readers cannot outlive the bounded action.
    // SAFETY: the group ID belongs to the spawned child, never a searched PID.
    unsafe {
        libc::kill(-(child.id() as i32), libc::SIGKILL);
    }
    let stdout = out.join().map_err(|_| "stdout reader failed")??;
    let stderr = err.join().map_err(|_| "stderr reader failed")??;
    if expired {
        return Err("desktop action timed out; stopped before the next step".into());
    }
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

fn read(mut stream: impl Read) -> std::io::Result<Vec<u8>> {
    let mut result = Vec::new();
    let mut buffer = [0; 8192];
    let mut oversized = false;
    loop {
        let n = stream.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        if result.len() + n <= LIMIT {
            result.extend_from_slice(&buffer[..n]);
        } else {
            oversized = true;
        }
    }
    if oversized {
        return Err(std::io::Error::other(
            "desktop action output exceeded limit",
        ));
    }
    Ok(result)
}

pub fn output(program: &str, args: &[&str]) -> Result<Output> {
    output_bounded(program, args, 1800)
}

pub fn run_bounded(program: &str, args: &[&str], seconds: u64) -> Result<String> {
    let output = output_bounded(program, args, seconds)?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if !output.status.success() {
        return Err(format!("action refused (exit {:?})\n{text}", output.status.code()).into());
    }
    Ok(text)
}

pub fn run(program: &str, args: &[&str]) -> Result<String> {
    run_bounded(program, args, 1800)
}

pub fn installer(args: &[&str]) -> Result<String> {
    let script = format!("{RELEASE}/install.sh");
    let mut full = vec![script.as_str()];
    full.extend_from_slice(args);
    run("/bin/bash", &full)
}

pub fn device(args: &[&str]) -> Result<String> {
    let mut full = vec!["device"];
    full.extend_from_slice(args);
    // Successful enrollment output can contain private material: callers discard
    // it. Failure text is deliberately not returned to UI/logging either.
    let output = output("/usr/local/bin/aegis-client", &full)?;
    if !output.status.success() {
        return Err("device action refused; identity retained for recovery".into());
    }
    Ok(String::new())
}
